# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Read-only local trace inspector and live tail for the Antigravity plugin.

`bqaa_agy.py inspect` and `bqaa_agy.py tail` call `run_inspect` and `run_tail`.
They pick the latest local session from the dry-run spool, the hook state (by
re-reading that session's transcript), or the live spool, or read the one
transcript_full.jsonl or spool envelope file named with --transcript. They
print the rows the plugin writes as a short terminal timeline or as JSON.

Nothing here writes: no files, directories, locks, or state, and no network
calls. Files are opened without following symlinks or Windows junctions, and a
link among the parent directories of a transcript or of the spool and state
directories is refused unless it is the home or temp directory, a parent of
one, or (on POSIX, when not running as root) owned by root. The spool and state
directories, and every directory between them and the home or temp directory
that holds them, must be real directories owned by the user. Every printed
string is stripped of escape sequences, control characters, and the
zero-width, bidi, and other format characters in _DELETED_RE; surrogates
become U+FFFD.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import bisect
import errno
import hashlib
import heapq
import importlib
import inspect
import json
import math
import os
import re
import stat
import tempfile
import time
from collections.abc import Mapping
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

# Looked up at call time so tests can drive `tail` with a fake clock.
_sleep = time.sleep
_monotonic = time.monotonic


def _import_sibling(module_name: str) -> Any | None:
    pkg = __package__
    if pkg:
        try:
            return importlib.import_module(f"{pkg}.{module_name}")
        except ImportError:
            pass
    try:
        return importlib.import_module(module_name)
    except ImportError:
        return None


def _require(module_name: str) -> Any:
    module = _import_sibling(module_name)
    if module is None:
        raise ValueError(f"Required plugin module {module_name}.py is missing")
    return module


_MAX_TRANSCRIPT_BYTES = 256 * 1024 * 1024
_MAX_ENVELOPE_BYTES = 64 * 1024 * 1024
_MAX_STATE_BYTES = 16 * 1024 * 1024
# Same per-line cap as the transcript reader: longer lines are skipped.
_MAX_LINE_BYTES = 4 * 1024 * 1024
_READ_CHUNK_BYTES = 1024 * 1024
# Before reading more of a transcript, tail checks that it still starts with the
# bytes already read: all of them up to this size, sampled windows beyond it (the
# same check the hook makes before it trusts a saved transcript offset).
_MAX_FULL_DIGEST_BYTES = 8 * 1024 * 1024
_DIGEST_WINDOW_BYTES = 256
_MAX_PREVIEW_CHARS = 160
_MAX_ERROR_CHARS = 240
_MAX_NAME_CHARS = 120
_MAX_ID_CHARS = 200
_MAX_MESSAGE_CHARS = 1000
# Same cap as `status` puts on each config warning.
_MAX_WARNING_CHARS = 500
# Previews drop escape sequences and invisible characters chunk by chunk until
# this many visible characters past the display limit are kept, so padding can
# never push a secret out of the text that is redacted. A cut text is longer than
# redact_diagnostic()'s 64 KiB margin, so its guard for a secret cut at the end
# of its window applies.
_REDACT_SCAN_CHARS = 66_560
_STRIP_CHUNK_CHARS = 65_536
_DEFAULT_INSPECT_LIMIT = 100
_DEFAULT_TAIL_LIMIT = 10
_MAX_INTERVAL_S = 3600.0
_MAX_TREE_DEPTH = 32
_BOM = b"\xef\xbb\xbf"
_SOURCES = ("auto", "dry-run", "spool", "state")

_STATE_FILE_RE = re.compile(r"conv-([0-9a-f]{24})\.json")
_EVENT_TYPE_RE = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
# Error text that metadata_only already reduced to codes and a byte count.
_FILTERED_ERROR_RE = re.compile(
    r"(?:(?:error_code|exit_code)=-?[0-9]+ )*\[REDACTED: [0-9]+ bytes\]"
)
# IO_REPARSE_TAG_MOUNT_POINT (NTFS junction) and IO_REPARSE_TAG_SYMLINK.
_LINK_REPARSE_TAGS = frozenset({0xA0000003, 0xA000000C})
_POSIX_TEMP_DIRS = ("/tmp", "/var/tmp", "/usr/tmp")
_PREVIEW_KEYS = (
    "text_summary",
    "text",
    "content",
    "result",
    "response",
    "error",
    "message",
    "output",
    "preview",
)
# (JSON key, text label, usage_metadata key)
_TOKEN_FIELDS = (
    ("prompt", "prompt", "prompt_token_count"),
    ("uncached_input", "uncached", "uncached_input_token_count"),
    ("cached", "cached", "cached_content_token_count"),
    ("cache_write", "cache_write", "cache_creation_input_token_count"),
    ("output", "output", "candidates_token_count"),
    ("total", "total", "total_token_count"),
)
_OVERRIDE_WARNING = (
    "--privacy-mode full overrides the configured privacy_mode=metadata_only for this "
    "preview only; the plugin still writes metadata_only rows."
)
_STORED_META_WARNING = (
    "Some events were stored with privacy_mode=metadata_only and are shown as stored; "
    "--privacy-mode full cannot restore their payloads."
)

# --- terminal sanitization ------------------------------------------------------

_ESCAPE_SEQ_RE = re.compile(
    # CSI (7-bit ESC [ or 8-bit 0x9B): parameter bytes, intermediates, final byte.
    r"(?:\x1b\[|\x9b)[\x30-\x3f]*[\x20-\x2f]*[\x40-\x7e]"
    # OSC, DCS, SOS, PM, and APC strings up to BEL or ST. The body never holds ESC
    # or C1 bytes, so every attempt stops at the next introducer (linear time).
    r"|(?:\x1b[\]PX^_]|[\x90\x98\x9d\x9e\x9f])[^\x07\x1b\x80-\x9f]*(?:\x07|\x1b\\|\x9c)"
    # Any other ESC sequence: intermediates plus a final byte.
    r"|\x1b[\x20-\x2f]*[\x30-\x7e]"
)
_LINE_LIKE_RE = re.compile(r"[\t\n\r\x0b\x0c\x85\u2028\u2029]")
# Deleted outright: the other C0 and C1 controls (ESC included), bidi controls,
# and invisible format characters (zero-width, soft hyphen, word joiners, BOM,
# interlinear annotation, musical formatting, and tag characters).
_DELETED_RE = re.compile(
    r"[\x00-\x08\x0e-\x1f\x7f-\x84\x86-\x9f\xad\u061c\u180e\u200b-\u200f\u202a-\u202e"
    r"\u2060-\u206f\ufeff\ufff9-\ufffb\U0001d173-\U0001d17a\U000e0000-\U000e007f]"
)
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
# Characters that can start a match of _ESCAPE_SEQ_RE.
_ESCAPE_INTRODUCERS = ("\x1b", "\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f")


def _strip_unsafe(text: str) -> str:
    """Removes escape sequences and unsafe characters; line breaks become spaces."""
    cleaned = _ESCAPE_SEQ_RE.sub("", text)
    cleaned = _LINE_LIKE_RE.sub(" ", cleaned)
    cleaned = _DELETED_RE.sub("", cleaned)
    return _SURROGATE_RE.sub("\ufffd", cleaned)


def sanitize_terminal(value: Any) -> str:
    """Returns one safe display line: no escapes, controls, bidi marks, or surrogates."""
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    return " ".join(_strip_unsafe(text).split())


def sanitize_tree(value: Any, _depth: int = 0) -> Any:
    """Applies sanitize_terminal to every string (keys included) in a JSON-like tree."""
    if _depth > _MAX_TREE_DEPTH:
        return None
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        return sanitize_terminal(value)
    if isinstance(value, Mapping):
        return {
            sanitize_terminal(key): sanitize_tree(item, _depth + 1) for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [sanitize_tree(item, _depth + 1) for item in value]
    return sanitize_terminal(value)


def _clip(text: str, limit: int) -> str:
    if limit > 3 and len(text) > limit:
        return text[: limit - 3] + "..."
    return text


def _short(value: Any, limit: int) -> str | None:
    if value is None:
        return None
    return _clip(sanitize_terminal(value), limit) or None


def _name(value: Any) -> str | None:
    return _short(value, _MAX_NAME_CHARS) if isinstance(value, str) else None


def _disp(value: Any) -> str:
    """Safe, bounded text for a path, value, or exception inside a message."""
    if isinstance(value, os.PathLike):
        value = os.fspath(value)
    return _clip(sanitize_terminal(value), _MAX_MESSAGE_CHARS)


def _chunk_end(text: str, start: int, end: int) -> int:
    """Moves a chunk end past an escape sequence that would straddle it."""
    # Sequence bodies hold no introducer except the ESC of an "ESC \" string
    # terminator, and that ESC alone matches as a two-character sequence, so
    # only a match that starts at the last introducer can cross `end`.
    last = max(text.rfind(ch, start, end) for ch in _ESCAPE_INTRODUCERS)
    if last < 0:
        return end
    match = _ESCAPE_SEQ_RE.match(text, last)
    return match.end() if match is not None and match.end() > end else end


def _strip_for_redaction(text: str, limit: int) -> str:
    """Drops escapes and deleted characters until limit + _REDACT_SCAN_CHARS remain.

    Works in chunks that never split an escape sequence, so the kept text is the
    start of what stripping the whole string would give.
    """
    want = limit + _REDACT_SCAN_CHARS
    total = len(text)
    pieces: list[str] = []
    pos = size = 0
    while pos < total and size < want:
        end = min(total, pos + _STRIP_CHUNK_CHARS)
        if end < total:
            end = _chunk_end(text, pos, end)
        piece = _DELETED_RE.sub("", _ESCAPE_SEQ_RE.sub("", text[pos:end]))
        piece = _SURROGATE_RE.sub("\ufffd", piece)
        pieces.append(piece)
        size += len(piece)
        pos = end
    return "".join(pieces)


def _redacted_display(value: Any, limit: int) -> str:
    """Secret-redacted, sanitized, clipped preview text ("" when empty)."""
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    if not text:
        return ""
    # Delete what the display pass deletes *before* redacting, so removing a
    # character afterwards can never join the halves of a secret, and measure
    # the redaction window in visible characters, so padding made of escapes or
    # invisible characters cannot cut a secret off. Line breaks stay until then
    # because some redaction rules stop at the end of a line.
    redacted = _require("sanitize").redact_diagnostic(
        _strip_for_redaction(text, limit), max_chars=limit
    )
    return _clip(sanitize_terminal(redacted), limit)


# --- numbers --------------------------------------------------------------------


def _finite_float(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except (OverflowError, ValueError):
        return None
    return number if math.isfinite(number) else None


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    number = _finite_float(value)
    return int(number) if number is not None else None


def _strict_int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


# --- safe, read-only file access -------------------------------------------------


def _euid() -> int | None:
    for name in ("geteuid", "getuid"):
        fn = getattr(os, name, None)
        if fn is not None:
            return int(fn())
    return None


def _stat_is_link(st: Any) -> bool:
    """True when an lstat() result is a symlink or a Windows junction."""
    return stat.S_ISLNK(st.st_mode) or getattr(st, "st_reparse_tag", 0) in _LINK_REPARSE_TAGS


def _is_link_or_junction(path: Path) -> bool:
    """True for a symlink or a Windows junction (other lstat errors propagate)."""
    if os.path.islink(path):
        return True
    isjunction = getattr(os.path, "isjunction", None)
    if callable(isjunction) and isjunction(path):
        return True
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    return _stat_is_link(st)


def _norm(path: Any) -> str:
    """Absolute, case-normalized form of a path, for comparisons only."""
    return os.path.normcase(os.path.abspath(os.fspath(path)))


def _components(path: Any) -> list[str]:
    """Each directory on the way to `path` (itself included), from the top down.

    The root is left out, and ".." parts are kept so that every entry is a path
    that open() walks through.
    """
    raw = os.fspath(path)
    full = Path(raw) if os.path.isabs(raw) else Path(os.getcwd()) / raw
    parts = full.parts
    found: list[str] = []
    if not parts:
        return found
    current = Path(parts[0])
    for part in parts[1:]:
        current = current / part
        found.append(str(current))
    return found


def _windows_temp_anchors() -> list[str]:
    """The local app data dir and every temp dir config.py may pick on Windows.

    With TMPDIR, TEMP, and TMP unset, the default data dir sits in one of
    these, maybe outside the profile, and _dir_problem() needs it as a
    boundary. None are added when config.py cannot be imported, and then the
    default data dir cannot be found either.
    """
    config = _import_sibling("config")
    local_dir = getattr(config, "_windows_local_app_data", None)
    temp_dirs = getattr(config, "_windows_temp_dirs", None)
    if not (callable(local_dir) and callable(temp_dirs)):
        return []
    found = [local_dir(os.environ), *temp_dirs(os.environ)]
    return [path for path in found if path]


def _is_full_path(path: str) -> bool:
    """Whether `path` is absolute, without NUL, and on Windows names its drive or share.

    A rooted Windows path without a drive, such as \\Temp, is relative to the
    current drive, and os.path.isabs() calls it absolute before Python 3.13.
    """
    if not path or "\x00" in path or not os.path.isabs(path):
        return False
    return os.name != "nt" or bool(os.path.splitdrive(path)[0])


def _anchor_dirs() -> frozenset[str]:
    """Home and temp directories, as given and resolved, normalized by _norm().

    A leading ~ is expanded by _expand_user(), and a value whose ~ cannot be
    expanded is left out instead of being taken relative to the current
    directory, as is any value that _is_full_path() rejects, such as a
    relative HOME, TMPDIR (./~tmp too), or tempfile.tempdir. On Windows, also
    the dirs _windows_temp_anchors() names. Never calls tempfile.gettempdir(),
    whose first call writes a probe file.
    """
    values = [
        (os.environ.get(name) or "").strip()
        for name in ("HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP")
    ]
    # "~" adds the home directory that config.py finds, also with HOME unset.
    values.append("~")
    raw: list[str] = []
    for value in values:
        if not value:
            continue
        if not _has_unexpanded_tilde(value):
            # Kept as given, so a relative one, ./~tmp too, stays relative.
            raw.append(value)
            continue
        try:
            raw.append(os.fspath(_expand_user(value)))
        except ValueError:
            continue
    cached = tempfile.tempdir
    if isinstance(cached, str) and cached:
        raw.append(cached)
    if os.name == "posix":
        raw.extend(_POSIX_TEMP_DIRS)
    elif os.name == "nt":
        raw.extend(_windows_temp_anchors())
    anchors: set[str] = set()
    for item in raw:
        if not _is_full_path(item):
            continue
        for form in (os.path.abspath, os.path.realpath):
            try:
                key = os.path.normcase(form(item))
            except (OSError, ValueError):
                continue
            if os.path.dirname(key) != key:
                anchors.add(key)
    return frozenset(anchors)


def _is_system_link(key: str, st: Any, anchors: frozenset[str]) -> bool:
    """Whether a link among the parent directories of a file may be followed.

    Allowed: the home or temp directory, a parent of one, or (on POSIX, when not
    running as root) a link owned by root.
    """
    if key in anchors or any(anchor.startswith(key + os.sep) for anchor in anchors):
        return True
    euid = _euid()
    return os.name == "posix" and euid is not None and euid != 0 and st.st_uid == 0


def _path_link_problem(path: Any) -> str | None:
    """Why a link among the parent directories of `path` makes it unsafe, or None."""
    anchors: frozenset[str] | None = None
    for comp in _components(path)[:-1]:
        try:
            st = os.lstat(comp)
        except (FileNotFoundError, NotADirectoryError):
            return None
        if not _stat_is_link(st):
            continue
        if anchors is None:
            anchors = _anchor_dirs()
        if not _is_system_link(_norm(comp), st, anchors):
            return f"Refusing symlink or junction in path: {_disp(comp)}"
    return None


def _open_regular(
    path: Path, *, check_owner: bool, check_ancestors: bool = False
) -> tuple[int, os.stat_result]:
    """Opens a regular file read-only without following links; returns (fd, stat)."""
    if check_ancestors:
        problem = _path_link_problem(path)
        if problem is not None:
            raise PermissionError(problem)
    if _is_link_or_junction(path):
        raise PermissionError(f"Refusing symlink or junction: {_disp(path)}")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EMLINK):
            raise PermissionError(f"Refusing symlink or junction: {_disp(path)}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"Refusing non-regular file: {_disp(path)}")
        if check_ancestors:
            # Walk the parents again, so one swapped for a link while the file
            # was being opened is refused as well.
            problem = _path_link_problem(path)
            if problem is not None:
                raise PermissionError(problem)
        # Windows has no O_NOFOLLOW: make sure the path still names the file that
        # was opened, so a link swapped in after the checks above is refused too.
        # Some Windows file systems report 0 for st_ino, which defeats samestat(),
        # so look for a link first.
        after = os.lstat(path)
        if _stat_is_link(after):
            raise PermissionError(
                "Refusing file replaced while opening (now a symlink or junction): "
                f"{_disp(path)}"
            )
        if not os.path.samestat(after, st):
            raise PermissionError(f"Refusing file replaced while opening: {_disp(path)}")
        euid = _euid() if check_owner else None
        if euid is not None and st.st_uid != euid:
            raise PermissionError(f"Refusing file owned by uid {st.st_uid}: {_disp(path)}")
    except BaseException:
        os.close(fd)
        raise
    return fd, st


def _read_span(fd: int, start: int, length: int) -> bytes:
    os.lseek(fd, start, os.SEEK_SET)
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        chunk = os.read(fd, min(remaining, _READ_CHUNK_BYTES))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_whole(
    path: Path, *, max_bytes: int, check_owner: bool, label: str, check_ancestors: bool = False
) -> tuple[bytes, os.stat_result]:
    fd, st = _open_regular(path, check_owner=check_owner, check_ancestors=check_ancestors)
    try:
        if st.st_size > max_bytes:
            raise ValueError(f"{label} {_disp(path)} is larger than {max_bytes} bytes")
        return _read_span(fd, 0, st.st_size), st
    finally:
        os.close(fd)


def _signature(st: Any) -> tuple[int, int, int]:
    return (int(st.st_ino), int(st.st_size), int(st.st_mtime_ns))


def _prefix_digest(
    source: bytes | int, length: int, *, full_limit: int = _MAX_FULL_DIGEST_BYTES
) -> str | None:
    """SHA-256 of the first `length` bytes of `source` (bytes, or an open file).

    Every byte is hashed up to `full_limit`; above it, only the length and three
    windows at the start, middle, and end are, so the cost stays bounded. Returns
    None when `source` is shorter than `length`; raises ValueError when `length`
    is negative.
    """
    if length < 0:
        raise ValueError(f"Digest length must not be negative: {length}")
    if isinstance(source, int):
        fd = source

        def read(start: int, size: int) -> Any:
            return _read_span(fd, start, size)

    else:
        if len(source) < length:
            return None
        view = memoryview(source)

        def read(start: int, size: int) -> Any:
            return view[start:start + size]

    digest = hashlib.sha256()
    if length <= full_limit:
        pos = 0
        while pos < length:
            chunk = read(pos, min(_READ_CHUNK_BYTES, length - pos))
            if not chunk:
                return None
            digest.update(chunk)
            pos += len(chunk)
        return digest.hexdigest()
    digest.update(b"%d:" % length)
    middle = max(0, length // 2 - _DIGEST_WINDOW_BYTES // 2)
    for start in (0, middle, max(0, length - _DIGEST_WINDOW_BYTES)):
        size = min(_DIGEST_WINDOW_BYTES, length - start)
        window = read(start, size)
        if len(window) != size:
            return None
        digest.update(window)
        digest.update(b"\x00")
    return "sampled:" + digest.hexdigest()


def _check_explicit_file(path: Path) -> None:
    problem = _path_link_problem(path)
    if problem is not None:
        raise PermissionError(problem)
    if _is_link_or_junction(path):
        raise PermissionError(f"Refusing symlink or junction: {_disp(path)}")
    if os.path.isdir(path):
        raise ValueError(f"--transcript expects a file, not a directory: {_disp(path)}")
    if not os.path.lexists(path):
        raise FileNotFoundError(f"Transcript file does not exist: {_disp(path)}")


# --- JSON and JSONL parsing ------------------------------------------------------


def _parse_json_bytes(raw: bytes) -> Any:
    try:
        return json.loads(raw.decode("utf-8", errors="replace"))
    except (ValueError, RecursionError):
        return None


def _parse_step_line(raw: bytes) -> dict[str, Any] | None:
    stripped = raw.strip()
    if not stripped:
        return None
    obj = _parse_json_bytes(stripped)
    return obj if isinstance(obj, dict) else None


def _parse_jsonl_chunk(data: bytes, base: int) -> tuple[list[dict[str, Any]], int]:
    """Parses JSONL bytes read at file offset `base`; returns (steps, bytes consumed).

    A final line without a newline is taken only when it already parses as a JSON
    object; otherwise it stays unconsumed until the writer finishes it.
    """
    start = len(_BOM) if base == 0 and data.startswith(_BOM) else 0
    steps: list[dict[str, Any]] = []
    consumed = 0
    last_nl = data.rfind(b"\n")
    if last_nl >= start:
        for segment in data[start:last_nl].split(b"\n"):
            if len(segment) >= _MAX_LINE_BYTES:
                continue
            for raw_line in segment.splitlines():
                step = _parse_step_line(raw_line)
                if step is not None:
                    steps.append(step)
        consumed = last_nl + 1
    tail = data[max(consumed, start):]
    if tail.strip() and len(tail) < _MAX_LINE_BYTES:
        step = _parse_step_line(tail)
        if step is not None:
            steps.append(step)
            consumed = len(data)
    return steps, consumed


def _envelope_or_none(data: bytes) -> dict[str, Any] | None:
    """Returns the spool envelope in `data`, or None when it is not one (JSONL)."""
    body = (data[len(_BOM):] if data.startswith(_BOM) else data).lstrip()
    if not body.startswith(b"{"):
        return None
    first, _, rest = body.partition(b"\n")
    doc = _parse_json_bytes(first)
    if isinstance(doc, dict):
        if rest.strip():
            return None
    else:
        doc = _parse_json_bytes(body)
    if isinstance(doc, dict) and isinstance(doc.get("rows"), list) and "version" in doc:
        return doc
    return None


def _parse_json_col(value: Any) -> Any:
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (ValueError, RecursionError):
            return value
    return value


# --- rows from transcripts --------------------------------------------------------


def infer_conversation_id(transcript_path: Path) -> str:
    """Session id of a transcript file, derived the same way as `bqaa_agy.py import`."""
    parts = transcript_path.resolve().parts
    for idx, part in enumerate(parts):
        if part == ".system_generated" and idx >= 1:
            return parts[idx - 1]
    parent_name = transcript_path.parent.name
    if parent_name and parent_name not in ("logs", ".", "/"):
        return parent_name
    resolved = str(transcript_path.resolve()).encode("utf-8", errors="surrogateescape")
    return hashlib.sha256(resolved).hexdigest()[:16]


class _PrivacyOverride:
    """Config view whose privacy_mode is the requested preview mode."""

    def __init__(self, cfg: Any, privacy_mode: str) -> None:
        self._cfg = cfg
        self.privacy_mode = privacy_mode

    def __getattr__(self, name: str) -> Any:
        return getattr(self._cfg, name)


# steps_to_rows() keyword arguments needed to carry a turn from one call to the next.
_TURN_PARAMS = ("trace_id", "invocation_id", "parent_span_id", "pending_planner_tool_names")
# Step types that become rows (so does every tool step).
_ROW_STEP_TYPES = ("USER_INPUT", "PLANNER_RESPONSE", "ERROR_MESSAGE")


def _converter() -> tuple[Any, dict[str, Any], Any]:
    """Returns steps_to_rows, its import-mode kwargs, and step_is_tool_step or None.

    The last item is None when steps_to_rows cannot carry a turn from one call to
    the next, so that rows can only be built from all the steps at once.
    """
    module = _require("transcript")
    fn = module.steps_to_rows
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        params = {}
    kwargs: dict[str, Any] = {}
    if "writer_mode" in params:
        kwargs["writer_mode"] = "import"
    elif "mode" in params:
        kwargs["mode"] = "import"
    is_tool = getattr(module, "step_is_tool_step", None)
    if not callable(is_tool) or not all(name in params for name in _TURN_PARAMS):
        is_tool = None
    return fn, kwargs, is_tool


def _steps_to_rows(
    steps: list[dict[str, Any]], cfg: Any, conversation_id: str
) -> list[dict[str, Any]]:
    fn, kwargs, _ = _converter()
    return [row for row in fn(list(steps), cfg, conversation_id, **kwargs) if isinstance(row, dict)]


def _turn_ids(conversation_id: str, turn: int) -> dict[str, str]:
    """The ids steps_to_rows() gives the rows of turn `turn` (from 1) of an import."""
    schema_mod = _require("schema")
    return {
        "trace_id": schema_mod.deterministic_span(f"agy:trace:{conversation_id}:{turn}", chars=32),
        "invocation_id": f"{conversation_id}:inv-{turn}",
        "parent_span_id": schema_mod.deterministic_span(
            f"agy:invspan:{conversation_id}:{turn}", chars=16
        ),
    }


class _RowBuilder:
    """Builds the rows of a growing list of steps, converting each step once.

    The rows always equal _steps_to_rows() of all the steps so far. New steps
    are converted a turn at a time, passing the ids of that turn and the queue of
    tool names announced by the last planner step: the state that steps_to_rows()
    carries from one step to the next. When a step fails to convert (and
    steps_to_rows() skips it, maybe after changing that state), when
    steps_to_rows() cannot take that state, or when the last step converted
    before repeats the error of the first new one (steps_to_rows() makes such a
    step an error only when it converts both), every later call converts all
    the steps again instead.
    """

    def __init__(self, cfg: Any, conversation_id: str) -> None:
        self.cfg = cfg
        self.conversation_id = conversation_id
        self.rows: list[dict[str, Any]] = []
        self.done = 0
        self._turn = 0
        self._queue: list[str] = []
        self._fn, self._kwargs, self._is_tool = _converter()
        self._incremental = self._is_tool is not None

    def extend(self, steps: list[dict[str, Any]], end: int) -> list[dict[str, Any]]:
        """Returns the rows of steps[:end].

        `steps` must start with the steps of earlier calls, and `end` never goes down.
        """
        end = min(end, len(steps))
        if end <= self.done:
            return self.rows
        if self._incremental and self._echo_split(steps, end):
            self._incremental = False
        if self._incremental:
            added = self._convert(steps[self.done:end])
            if added is not None:
                self.rows = self.rows + added
                self.done = end
                return self.rows
            self._incremental = False
        self.rows = [
            row
            for row in self._fn(list(steps[:end]), self.cfg, self.conversation_id, **self._kwargs)
            if isinstance(row, dict)
        ]
        self.done = end
        return self.rows

    def _row_step(self, step: Any) -> bool:
        if not isinstance(step, Mapping):
            return False
        return str(step.get("type") or "").upper() in _ROW_STEP_TYPES or bool(self._is_tool(step))

    def _echo_split(self, steps: list[dict[str, Any]], end: int) -> bool:
        """Whether the last row step before steps[done] is an echo of the next one.

        That is a planner step that only repeats the error of the `ERROR_MESSAGE`
        step after it, as `llm_errors.plan_errors` says.
        """
        before = next((p for p in range(self.done - 1, -1, -1) if self._row_step(steps[p])), None)
        after = next((p for p in range(self.done, end) if self._row_step(steps[p])), None)
        if before is None or after is None:
            return False
        kinds = [str(steps[p].get("type") or "").upper() for p in (before, after)]
        if kinds != ["PLANNER_RESPONSE", "ERROR_MESSAGE"]:
            return False
        plan = getattr(_import_sibling("llm_errors"), "plan_errors", None)
        denied = getattr(_import_sibling("transcript"), "_is_denied_tool_error", None)
        if not callable(plan) or not callable(denied):
            return False  # steps_to_rows() makes no step an error either.
        try:
            found = plan(steps[before : after + 1], (), denied=denied)
        except Exception:
            return True  # The rows of all the steps are always right.
        return any(isinstance(v, Mapping) and "error" in v for v in found.values())

    def _convert(self, steps: list[dict[str, Any]]) -> list[dict[str, Any]] | None:
        """Rows of the next steps, or None when all the steps must be converted again."""
        turn = self._turn
        groups: list[tuple[int, list[Mapping[str, Any]]]] = []
        added: list[dict[str, Any]] = []
        try:
            for step in steps:
                if not isinstance(step, Mapping):
                    continue
                kind = str(step.get("type") or "").upper()
                if kind not in _ROW_STEP_TYPES and not self._is_tool(step):
                    continue  # Never a row, and leaves the turn and the queue alone.
                if kind == "USER_INPUT" or turn == 0:
                    # A user step starts the next turn, and the first row step
                    # opens turn 1 whatever its type.
                    turn += 1
                    groups.append((turn, []))
                elif not groups:
                    groups.append((turn, []))
                groups[-1][1].append(step)
            for number, group in groups:
                rows = self._fn(
                    group,
                    self.cfg,
                    self.conversation_id,
                    pending_planner_tool_names=self._queue,
                    **_turn_ids(self.conversation_id, number),
                    **self._kwargs,
                )
                rows = [row for row in rows if isinstance(row, dict)]
                if len(rows) != len(group):
                    return None  # A step failed to convert.
                added.extend(rows)
        except Exception:  # steps_to_rows() skips a step that raises; so does the rebuild.
            return None
        self._turn = turn
        return added


class _TranscriptCursor:
    """Incrementally reads one transcript and builds rows from the new steps only.

    `baseline` is the (inode, size, sampled digest) the transcript had when
    `tail` started, or (None, 0, None) when it did not exist yet: steps read from
    those first bytes were already there, the rest are new. `epoch` counts the
    times the file was found replaced, truncated, or rewritten (also since the
    baseline). Its steps are then numbered from 0 again, so the rows of a later
    epoch are new even when their ids repeat those of an earlier one.
    """

    def __init__(
        self, path: Path, baseline: tuple[int | None, int, str | None] | None = None
    ) -> None:
        self.path = path
        self.offset = 0
        self.inode: int | None = None
        self.steps: list[dict[str, Any]] = []
        self.epoch = 0
        # Whether a step was ever read: the file is then a transcript even while
        # it is empty.
        self.confirmed = False
        # The row builder, and the keys of the rows of the baseline steps (if known).
        self._built: tuple[_RowBuilder, frozenset[str] | None] | None = None
        self._baseline = baseline
        # How many of the steps were there at the baseline, if known.
        self._baseline_steps: int | None = None
        # SHA-256 of the bytes read so far, and their sampled digest once there
        # are too many of them to hash in full at every poll.
        self._hash = hashlib.sha256()
        self._sampled: str | None = None
        # Set by release(): the steps were dropped and must be read again.
        self._released = False

    def _restart(self) -> None:
        """Forgets the steps read so far and every row built from them."""
        self.offset = 0
        self.steps = []
        self._built = None
        self._hash = hashlib.sha256()
        self._sampled = None
        # Read from the start again, which also brings back what release()
        # dropped.
        self._released = False

    def release(self) -> None:
        """Drops the steps and rows to save memory; the next poll reads them again."""
        self.steps = []
        self._built = None
        self._released = True

    def seed(self, data: bytes, st: os.stat_result) -> None:
        self._restart()
        self.inode = int(st.st_ino)
        self._baseline = None
        self._baseline_steps = None
        self._consume(data)
        if self.offset > _MAX_FULL_DIGEST_BYTES:
            self._sampled = _prefix_digest(data, self.offset)

    def _intact(self, fd: int) -> bool:
        """Whether the open file still starts with the bytes read so far."""
        if self.offset == 0:
            return True
        if self.offset <= _MAX_FULL_DIGEST_BYTES:
            expected: str | None = self._hash.hexdigest()
        else:
            expected = self._sampled
        return expected is not None and _prefix_digest(fd, self.offset) == expected

    def poll(self) -> None:
        fd, st = _open_regular(self.path, check_owner=False, check_ancestors=True)
        try:
            size = int(st.st_size)
            if size > _MAX_TRANSCRIPT_BYTES:
                raise ValueError(
                    f"Transcript {_disp(self.path)} is larger than {_MAX_TRANSCRIPT_BYTES} bytes"
                )
            inode = int(st.st_ino)
            # Rotated, truncated, or rewritten in place: the file no longer starts
            # with the bytes read so far. Some file systems report 0 for every
            # inode, so the bytes are checked as well.
            changed = self.inode is not None and (
                inode != self.inode or size < self.offset or not self._intact(fd)
            )
            reread = changed or self._released
            start = 0 if reread else self.offset
            data = _read_span(fd, start, size - start) if size > start else b""
            if reread:
                self._restart()
            if changed:
                # None of its steps was there at the baseline.
                self.epoch += 1
                self._baseline_steps = 0
            self._released = False
            self.inode = inode
            self._take(data)
            self._sampled = None
            if self.offset > _MAX_FULL_DIGEST_BYTES:
                self._sampled = _prefix_digest(fd, self.offset)
        finally:
            os.close(fd)

    def _take(self, data: bytes) -> None:
        """Consumes bytes read at the offset; the first poll splits off the baseline."""
        baseline, self._baseline = self._baseline, None
        if baseline is not None:
            inode, old_size, digest = baseline
            if (
                self.offset == 0
                and inode in (None, self.inode)
                and old_size <= len(data)
                and (old_size == 0 or _prefix_digest(data, old_size, full_limit=0) == digest)
            ):
                self._consume(data[:old_size])
                data = data[self.offset:]
                self._baseline_steps = len(self.steps)
            else:
                # Replaced, truncated, or rewritten since tail started: every step
                # is new, even one numbered like a step that was there then.
                self.epoch += 1
                self._baseline_steps = 0
            # Rows built before this poll did not know where the baseline ends.
            self._built = None
        if data:
            self._consume(data)

    def _consume(self, data: bytes) -> None:
        steps, consumed = _parse_jsonl_chunk(data, self.offset)
        if steps:
            self.confirmed = True
        self.steps.extend(steps)
        self._hash.update(memoryview(data)[:consumed])
        self.offset += consumed

    def rows_for(self, conversation_id: str, cfg: Any) -> list[dict[str, Any]]:
        """Rows of the steps read so far, converting only steps added since the last call."""
        built = self._built
        if built is None or built[0].cfg is not cfg or built[0].conversation_id != conversation_id:
            builder = _RowBuilder(cfg, conversation_id)
            keys: frozenset[Any] | None = None
            if self._baseline_steps is not None:
                old = builder.extend(self.steps, self._baseline_steps)
                keys = frozenset(_SeenRows.tx_baseline_key(row) for row in old)
            built = self._built = (builder, keys)
        return built[0].extend(self.steps, len(self.steps))

    def baseline_keys(self, conversation_id: str, cfg: Any) -> frozenset[Any] | None:
        """Keys of the rows built from the steps there at the baseline, if known."""
        self.rows_for(conversation_id, cfg)
        return self._built[1] if self._built is not None else None


# --- source discovery ---------------------------------------------------------------


_INSPECT_COMMAND_TOOLS = frozenset({
    "run_command",
    "bash",
    "shell",
    "execute_command",
    "command_status",
})
_KNOWN_NON_COMMAND_TOOLS = frozenset({
    "read_file",
    "view_file",
    "view_file_outline",
    "view_code_item",
    "edit_file",
    "write_file",
    "write_to_file",
    "replace_file_content",
    "multi_replace_file_content",
    "code_action",
    "grep_search",
    "code_search",
    "list_dir",
    "list_directory",
    "find_by_name",
    "search_web",
    "read_url_content",
    "view_content_chunk",
    "send_message",
    "invoke_subagent",
    "define_subagent",
    "manage_subagents",
    "manage_task",
    "update_focus",
    "schedule",
    "skill_search",
    "moma_search",
    "call_mcp_tool",
    "mcp_tool",
    "list_resources",
    "read_resource",
})
_READ_FILE_TOOL_NAMES = frozenset({"read_file", "view_file"})
_LIST_DIR_TOOL_NAMES = frozenset({"list_dir", "list_directory"})
_WRITE_FILE_TOOL_NAMES = frozenset({"write_file", "write_to_file"})
_CODE_ACTION_TOOL_NAMES = frozenset({
    "code_action",
    "write_to_file",
    "write_file",
    "edit_file",
    "replace_file_content",
    "multi_replace_file_content",
})
_MCP_GENERIC_TOOL_NAMES = frozenset({"mcp_tool", "call_mcp_tool"})
_MCP_TOOL_NAMES = frozenset({
    "mcp_tool",
    "call_mcp_tool",
    "list_resources",
    "read_resource",
})
_SEARCH_CODE_TOOL_NAMES = frozenset({"grep_search", "code_search"})
_KNOWN_STEP_TYPE_FAMILIES: Mapping[str, str] = {
    "RUN_COMMAND": "run_command",
    "COMMAND_STATUS": "run_command",
    "VIEW_FILE": "read_file",
    "READ_FILE": "read_file",
    "LIST_DIRECTORY": "list_dir",
    "LIST_DIR": "list_dir",
    "CODE_ACTION": "code_action",
    "WRITE_TO_FILE": "code_action",
    "WRITE_FILE": "code_action",
    "EDIT_FILE": "code_action",
    "REPLACE_FILE_CONTENT": "code_action",
    "MULTI_REPLACE_FILE_CONTENT": "code_action",
    "MCP_TOOL": "mcp_tool",
    "CALL_MCP_TOOL": "mcp_tool",
    "GREP_SEARCH": "grep_search",
    "CODE_SEARCH": "grep_search",
    "FIND_BY_NAME": "find_by_name",
    "SEARCH_WEB": "search_web",
    "READ_URL_CONTENT": "read_url_content",
    "VIEW_CONTENT_CHUNK": "view_content_chunk",
    "VIEW_FILE_OUTLINE": "view_file_outline",
    "VIEW_CODE_ITEM": "view_code_item",
}
_KNOWN_BUILTIN_NON_MCP_FAMILIES = frozenset(
    fam for fam in _KNOWN_STEP_TYPE_FAMILIES.values() if fam != "mcp_tool"
)
_UNRESOLVED_TOOL_NAMES = frozenset({"", "generic", "tool", "unknown"})


class _HookCall:
    """Tracks one live hook tool execution (`TOOL_STARTING` and/or provisional `TOOL_COMPLETED`)."""

    __slots__ = (
        "inv",
        "step",
        "span_id",
        "tool_name",
        "tool_call_id",
        "start_key",
        "end_key",
        "provisional_row",
        "exit_code",
        "failed",
        "turn_start_at",
        "first_step",
        "prev_turn_at",
        "earlier_end_at",
        "started",
        "passed",
        "matched",
    )

    def __init__(
        self,
        *,
        inv: str,
        step: int,
        span_id: str,
        tool_name: str,
        tool_call_id: str,
        turn_start_at: float,
        prev_turn_at: float,
        earlier_end_at: float,
        started: bool,
        first_step: int = 0,
        start_key: tuple[Any, ...] | None = None,
        end_key: tuple[Any, ...] | None = None,
        provisional_row: dict[str, Any] | None = None,
        exit_code: int | None = None,
        failed: bool = False,
    ) -> None:
        self.inv = inv
        self.step = step
        self.span_id = span_id
        self.tool_name = tool_name
        self.tool_call_id = tool_call_id
        self.start_key = start_key
        self.end_key = end_key
        self.provisional_row = provisional_row
        self.exit_code = exit_code
        self.failed = failed
        self.turn_start_at = turn_start_at
        self.first_step = first_step
        self.prev_turn_at = prev_turn_at
        self.earlier_end_at = earlier_end_at
        self.started = started
        self.passed = False
        self.matched = False

    @property
    def min_at(self) -> float:
        if self.start_key and self.end_key:
            return min(float(self.start_key[0]), float(self.end_key[0]))
        if self.start_key:
            return float(self.start_key[0])
        if self.end_key:
            return float(self.end_key[0])
        return 0.0

    @property
    def max_at(self) -> float:
        t0 = float(self.start_key[0]) if self.start_key else 0.0
        t1 = float(self.end_key[0]) if self.end_key else 0.0
        return max(t0, t1)

    @property
    def hook_floor(self) -> tuple[Any, ...]:
        if self.start_key and self.end_key:
            return max(self.start_key, self.end_key)
        return self.end_key or self.start_key or ()


def _step_type_compat_key(step_type: str) -> str:
    """Returns the canonical tool-family key for a known step type, or '' if unknown."""
    st = step_type.strip().upper()
    if not st or st in ("GENERIC", "TOOL"):
        return ""
    return _KNOWN_STEP_TYPE_FAMILIES.get(st, "")


def _tool_compat_key(name: str) -> str:
    """Returns the canonical tool-alias key for a tool or step-derived name."""
    raw = name.strip().lower()
    if not raw or raw in _UNRESOLVED_TOOL_NAMES:
        return ""
    if raw in _INSPECT_COMMAND_TOOLS:
        return "run_command"
    if raw in _READ_FILE_TOOL_NAMES:
        return "read_file"
    if raw in _LIST_DIR_TOOL_NAMES:
        return "list_dir"
    if raw in _SEARCH_CODE_TOOL_NAMES:
        return "grep_search"
    if raw in _WRITE_FILE_TOOL_NAMES:
        return "write_file"
    if raw in _MCP_GENERIC_TOOL_NAMES:
        return "mcp_tool"
    return raw


def _mcp_family_compatible(other_raw: str) -> bool:
    other_key = _tool_compat_key(other_raw)
    if not other_key or other_raw in _MCP_TOOL_NAMES or other_raw.startswith("mcp_"):
        return True
    return (
        other_key not in _KNOWN_BUILTIN_NON_MCP_FAMILIES
        and other_raw not in _KNOWN_NON_COMMAND_TOOLS
        and other_raw not in _INSPECT_COMMAND_TOOLS
    )


def _tool_compat_family(name: str) -> str:
    """Returns the canonical compatibility family key for umbrella bucketing."""
    tk = _tool_compat_key(name)
    if not tk:
        return ""
    if tk in _CODE_ACTION_TOOL_NAMES:
        return "code_action"
    if tk in _MCP_TOOL_NAMES or _mcp_family_compatible(tk):
        return "mcp_tool"
    return tk


def _compat_bucket_queries(name: str) -> tuple[tuple[str, ...], str]:
    """Returns `(exact_tks, umbrella_fam)` matching `_tools_compatible`."""
    tk = _tool_compat_key(name)
    if not tk:
        return (), ""
    fam = _tool_compat_family(name)
    if fam in ("code_action", "mcp_tool"):
        if tk == fam:
            return (tk, ""), fam
        return (tk, fam, ""), ""
    return (tk, ""), ""


def _tool_names_compatible(
    a: str, b: str, *, allow_command_aliases: bool = False
) -> bool:
    al = a.strip().lower()
    bl = b.strip().lower()
    if al == bl:
        return True
    if al in _READ_FILE_TOOL_NAMES and bl in _READ_FILE_TOOL_NAMES:
        return True
    if al in _LIST_DIR_TOOL_NAMES and bl in _LIST_DIR_TOOL_NAMES:
        return True
    if al in _SEARCH_CODE_TOOL_NAMES and bl in _SEARCH_CODE_TOOL_NAMES:
        return True
    if al in _WRITE_FILE_TOOL_NAMES and bl in _WRITE_FILE_TOOL_NAMES:
        return True
    if (al == "code_action" and bl in _CODE_ACTION_TOOL_NAMES) or (
        bl == "code_action" and al in _CODE_ACTION_TOOL_NAMES
    ):
        return True
    if (al in _MCP_GENERIC_TOOL_NAMES and _mcp_family_compatible(bl)) or (
        bl in _MCP_GENERIC_TOOL_NAMES and _mcp_family_compatible(al)
    ):
        return True
    if (
        allow_command_aliases
        and al in _INSPECT_COMMAND_TOOLS
        and bl in _INSPECT_COMMAND_TOOLS
    ):
        return True
    return False


def _tools_compatible(a: str, b: str, *, step_type: str = "") -> bool:
    if step_type and not _step_type_compat_key(step_type):
        st_l = step_type.strip().lower()
        if a.strip().lower() == st_l or b.strip().lower() == st_l:
            return True
    ka = _tool_compat_key(a)
    kb = _tool_compat_key(b)
    if not ka or not kb:
        return True
    return _tool_names_compatible(a, b, allow_command_aliases=True)


def _tx_row_tool_name(attrs: Mapping[str, Any], content: Mapping[str, Any]) -> str:
    s_tool = str(attrs.get("tool_name") or content.get("tool") or "").strip().lower()
    s_step_type = str(attrs.get("step_type") or "").strip().upper()
    if s_step_type and s_tool == s_step_type.lower() and not _step_type_compat_key(s_step_type):
        return ""
    return s_tool


def _turn_start_min_sec(call: _HookCall) -> float:
    if call.turn_start_at <= 0.0:
        return 0.0
    start_sec = float(math.floor(call.turn_start_at))
    if call.step >= call.first_step:
        skew_min = max(0.0, start_sec - _TURN_START_SKEW_SEC)
        if call.prev_turn_at > 0.0:
            return max(skew_min, float(math.floor(call.prev_turn_at)))
        return skew_min
    return start_sec


def _call_matches_tx_step(
    call: _HookCall,
    *,
    step_at: float,
    s_inv: str,
    s_span: str,
    s_tool: str,
    s_id: str,
    s_code: int | None,
    s_failed: bool,
    next_call_at: float | None,
) -> bool:
    if call.matched:
        return False
    if call.tool_call_id and s_id and call.tool_call_id != s_id:
        return False
    id_match = bool(call.tool_call_id and s_id and call.tool_call_id == s_id)
    span_match = bool(call.span_id and s_span and call.span_id == s_span)
    if (
        id_match
        and not span_match
        and call.span_id
        and s_span
        and call.inv
        and call.inv == s_inv
    ):
        return False
    exact_span_id_match = bool(span_match and id_match)
    if (id_match or span_match) and call.inv and s_inv and call.inv != s_inv:
        if not exact_span_id_match:
            return False
    if span_match and not id_match:
        if not _tools_compatible(call.tool_name, s_tool) and s_tool not in ("generic", "tool"):
            return False
    elif not id_match and not _tools_compatible(call.tool_name, s_tool):
        return False

    same_inv = bool(call.inv and s_inv and call.inv == s_inv)
    if call.end_key is not None and not (
        (same_inv and (id_match or span_match)) or exact_span_id_match
    ):
        if call.exit_code is not None:
            if s_code is not None and s_code != call.exit_code:
                return False
            if call.exit_code != 0 and not s_failed:
                return False
            if call.exit_code == 0 and s_failed:
                return False
        elif call.failed:
            if not s_failed:
                return False
        else:
            cmd_like = (
                call.tool_name in _INSPECT_COMMAND_TOOLS
                or s_tool in _INSPECT_COMMAND_TOOLS
            )
            if s_failed and not cmd_like:
                return False

    has_subsec = step_at != math.floor(step_at)
    if call.turn_start_at > 0.0:
        start_sec = float(math.floor(call.turn_start_at))
        if step_at + 1e-9 < start_sec:
            if not (
                call.step >= call.first_step
                and (not call.inv or not s_inv or same_inv or exact_span_id_match)
                and step_at + _TURN_START_SKEW_SEC + 1e-9 >= start_sec
                and (call.prev_turn_at <= 0.0 or step_at > call.prev_turn_at)
            ):
                return False
    if id_match or span_match:
        if call.inv and s_inv and call.inv != s_inv:
            if call.end_key is not None and step_at > float(call.end_key[0]) + 1e-9:
                return False
            if next_call_at is not None and next_call_at > 0.0:
                if (
                    math.floor(step_at) >= math.floor(next_call_at)
                    and math.floor(next_call_at) > math.floor(call.max_at)
                ):
                    return False
        return True
    if call.earlier_end_at > 0.0:
        bound = call.earlier_end_at if has_subsec else math.floor(call.earlier_end_at)
        if step_at + 1e-9 < bound:
            return False
    if call.start_key is not None and not same_inv:
        start_at = float(call.start_key[0])
        start_bound = start_at if has_subsec else math.floor(start_at)
        if step_at + 1e-9 < start_bound:
            return False
    if call.end_key is not None and not same_inv:
        if step_at > float(call.end_key[0]) + 1e-9:
            return False
    if next_call_at is not None and next_call_at > 0.0:
        if math.floor(step_at) >= math.floor(next_call_at) and math.floor(next_call_at) > math.floor(call.max_at):
            if call.inv and s_inv and call.inv != s_inv:
                return False
            if not call.inv or not s_inv or s_inv != call.inv:
                return False
        elif call.inv and s_inv and call.inv != s_inv and math.floor(step_at) >= math.floor(next_call_at):
            return False
    if call.passed and call.tool_call_id and not s_id:
        if call.inv and s_inv and call.inv != s_inv:
            return False
    return True


def _is_concurrent_sibling(earlier: _HookCall, later: _HookCall) -> bool:
    """True when two same-invocation calls at the same step overlap in flight
    or represent distinct parallel-batch siblings."""
    if not (earlier.inv and later.inv and earlier.inv == later.inv):
        return False
    if earlier.end_key is None:
        return True
    earlier_end = float(earlier.end_key[0])
    if later.start_key is not None and float(later.start_key[0]) <= earlier_end + 1e-9:
        return True
    if later.start_key is None and later.end_key is not None and float(later.end_key[0]) <= earlier_end + 1e-9:
        return True
    if (
        earlier.tool_call_id
        and later.tool_call_id
        and earlier.tool_call_id != later.tool_call_id
    ):
        return True
    if (
        earlier.tool_name
        and later.tool_name
        and earlier.tool_name != "unknown"
        and later.tool_name != "unknown"
        and not _tools_compatible(earlier.tool_name, later.tool_name)
    ):
        return True
    return False


def _call_outcome_tag(call: _HookCall) -> str:
    if call.end_key is None:
        return "open"
    if call.exit_code is not None:
        return "fail" if call.exit_code != 0 else "ok"
    if call.failed:
        return "fail"
    return "any"


def _query_outcome_tags(
    s_failed: bool, exact_tks: tuple[str, ...], *, include_open: bool
) -> tuple[str, ...]:
    if not s_failed:
        return ("open", "ok", "any") if include_open else ("ok", "any")
    if not exact_tks or "run_command" in exact_tks:
        return ("open", "fail", "any") if include_open else ("fail", "any")
    return ("open", "fail") if include_open else ("fail",)


class _ClosedSegTree:
    """Max-end-timestamp segment tree over sorted call indices."""

    __slots__ = ("indices", "pos_by_idx", "seg_size", "seg")

    def __init__(self, indices: list[int], end_ats: list[float]) -> None:
        self.indices = indices
        self.pos_by_idx = {idx: pos for pos, idx in enumerate(indices)}
        m = len(indices)
        seg_size = 1
        while seg_size < m:
            seg_size <<= 1
        seg = [-1.0] * (2 * seg_size)
        for pos, end_at in enumerate(end_ats):
            seg[seg_size + pos] = end_at
        for node in range(seg_size - 1, 0, -1):
            left = seg[2 * node]
            right = seg[2 * node + 1]
            seg[node] = left if left >= right else right
        self.seg_size = seg_size
        self.seg = seg

    def clear(self, idx_c: int) -> None:
        pos = self.pos_by_idx.get(idx_c)
        if pos is None:
            return
        seg = self.seg
        node = self.seg_size + pos
        seg[node] = -1.0
        node >>= 1
        while node:
            left = seg[2 * node]
            right = seg[2 * node + 1]
            new_val = left if left >= right else right
            if seg[node] == new_val:
                break
            seg[node] = new_val
            node >>= 1

    def next_ge(
        self, start_pos: int, threshold: float, stop_pos: int
    ) -> int | None:
        if start_pos >= stop_pos:
            return None
        seg = self.seg
        seg_size = self.seg_size
        l_idx = seg_size + start_pos
        r_idx = seg_size + stop_pos
        left_nodes: list[int] = []
        right_nodes: list[int] = []
        while l_idx < r_idx:
            if l_idx & 1:
                left_nodes.append(l_idx)
                l_idx += 1
            if r_idx & 1:
                r_idx -= 1
                right_nodes.append(r_idx)
            l_idx >>= 1
            r_idx >>= 1
        node: int | None = None
        for cand_n in left_nodes:
            if seg[cand_n] >= threshold:
                node = cand_n
                break
        if node is None:
            for cand_n in reversed(right_nodes):
                if seg[cand_n] >= threshold:
                    node = cand_n
                    break
        if node is None:
            return None
        while node < seg_size:
            left_child = 2 * node
            node = left_child if seg[left_child] >= threshold else left_child + 1
        return node - seg_size


class _StepCallIndex:
    """Sublinear O(1)/O(log K) matcher over `_HookCall` candidates for one step."""

    def __init__(self, calls: list[_HookCall]) -> None:
        self.calls = calls
        n = len(calls)
        next_diff_inv = [n] * n
        for i in range(n - 2, -1, -1):
            if calls[i].inv and calls[i + 1].inv and calls[i].inv == calls[i + 1].inv:
                next_diff_inv[i] = next_diff_inv[i + 1]
            else:
                next_diff_inv[i] = i + 1
        first_ts = [
            float(c.start_key[0])
            if c.start_key is not None
            else (float(c.end_key[0]) if c.end_key is not None else -math.inf)
            for c in calls
        ]

        def _build_max_ts_tree(indices: list[int]) -> tuple[int, list[float]]:
            m = len(indices)
            size = 1
            while size < m:
                size <<= 1
            tree = [-math.inf] * (2 * size)
            for k, idx in enumerate(indices):
                tree[size + k] = first_ts[idx]
            for k in range(size - 1, 0, -1):
                lv = tree[2 * k]
                rv = tree[2 * k + 1]
                tree[k] = lv if lv >= rv else rv
            return size, tree

        def _first_pos_gt(
            size: int, tree: list[float], m: int, lo: int, thresh: float
        ) -> int:
            if lo >= m:
                return m
            left = lo + size
            right = m + size
            left_nodes: list[int] = []
            right_nodes: list[int] = []
            while left < right:
                if left & 1:
                    left_nodes.append(left)
                    left += 1
                if right & 1:
                    right -= 1
                    right_nodes.append(right)
                left >>= 1
                right >>= 1
            right_nodes.reverse()
            for node in left_nodes + right_nodes:
                if tree[node] <= thresh:
                    continue
                while node < size:
                    lc = 2 * node
                    if tree[lc] > thresh:
                        node = lc
                    else:
                        node = lc + 1
                return node - size
            return m

        next_ats: list[float | None] = [None] * n
        run_start = 0
        while run_start < n:
            c_head = calls[run_start]
            if not c_head.inv:
                next_ats[run_start] = calls[run_start + 1].max_at if run_start + 1 < n else None
                run_start += 1
                continue
            stop_j = next_diff_inv[run_start]
            run_by_tk_cid: dict[tuple[str, str], list[int]] = {}
            run_by_tk: dict[str, list[int]] = {}
            run_by_fam_cid: dict[tuple[str, str], list[int]] = {}
            run_by_fam: dict[str, list[int]] = {}
            run_by_cid: dict[str, list[int]] = {}
            run_all: list[int] = []
            for j in range(run_start, stop_j):
                cj = calls[j]
                tk_j = _tool_compat_key(cj.tool_name)
                fam_j = _tool_compat_family(cj.tool_name)
                cid_j = cj.tool_call_id
                run_by_tk_cid.setdefault((tk_j, cid_j), []).append(j)
                run_by_tk.setdefault(tk_j, []).append(j)
                if fam_j and fam_j != tk_j:
                    run_by_fam_cid.setdefault((fam_j, cid_j), []).append(j)
                    run_by_fam.setdefault(fam_j, []).append(j)
                run_by_cid.setdefault(cid_j, []).append(j)
                run_all.append(j)
            tree_by_tk_cid = {
                k: _build_max_ts_tree(v) for k, v in run_by_tk_cid.items()
            }
            tree_by_tk = {k: _build_max_ts_tree(v) for k, v in run_by_tk.items()}
            tree_by_fam_cid = {
                k: _build_max_ts_tree(v) for k, v in run_by_fam_cid.items()
            }
            tree_by_fam = {k: _build_max_ts_tree(v) for k, v in run_by_fam.items()}
            tree_by_cid = {k: _build_max_ts_tree(v) for k, v in run_by_cid.items()}
            tree_all = _build_max_ts_tree(run_all)
            for i in range(run_start, stop_j):
                c_i = calls[i]
                if c_i.end_key is None:
                    next_ats[i] = calls[stop_j].max_at if stop_j < n else None
                    continue
                e_end = float(c_i.end_key[0])
                thresh = e_end + 1e-9
                tk_i = _tool_compat_key(c_i.tool_name)
                exact_tks, umbrella_fam = _compat_bucket_queries(c_i.tool_name)
                cid_i = c_i.tool_call_id
                cand_lists: list[tuple[list[int], tuple[int, list[float]]]] = []
                if not tk_i and not cid_i:
                    cand_lists.append((run_all, tree_all))
                elif tk_i and not cid_i:
                    for tk_q in exact_tks:
                        lst_q = run_by_tk.get(tk_q)
                        if lst_q:
                            cand_lists.append((lst_q, tree_by_tk[tk_q]))
                    if umbrella_fam:
                        lst_f = run_by_fam.get(umbrella_fam)
                        if lst_f:
                            cand_lists.append((lst_f, tree_by_fam[umbrella_fam]))
                elif not tk_i and cid_i:
                    for cid_q in (cid_i, ""):
                        lst_q = run_by_cid.get(cid_q)
                        if lst_q:
                            cand_lists.append((lst_q, tree_by_cid[cid_q]))
                else:
                    for tk_q in exact_tks:
                        for cid_q in (cid_i, ""):
                            lst_q = run_by_tk_cid.get((tk_q, cid_q))
                            if lst_q:
                                cand_lists.append((lst_q, tree_by_tk_cid[(tk_q, cid_q)]))
                    if umbrella_fam:
                        for cid_q in (cid_i, ""):
                            lst_f = run_by_fam_cid.get((umbrella_fam, cid_q))
                            if lst_f:
                                cand_lists.append((lst_f, tree_by_fam_cid[(umbrella_fam, cid_q)]))
                best_j: int | None = None
                for lst_q, (sz_q, tr_q) in cand_lists:
                    m_q = len(lst_q)
                    lo_q = bisect.bisect_right(lst_q, i)
                    while lo_q < m_q:
                        pos_q = _first_pos_gt(sz_q, tr_q, m_q, lo_q, thresh)
                        if pos_q >= m_q:
                            break
                        cand_j = lst_q[pos_q]
                        if best_j is not None and cand_j >= best_j:
                            break
                        if not _is_concurrent_sibling(c_i, calls[cand_j]):
                            best_j = cand_j
                            break
                        lo_q = pos_q + 1
                if best_j is not None:
                    next_ats[i] = calls[best_j].max_at
                elif stop_j < n:
                    next_ats[i] = calls[stop_j].max_at
                else:
                    next_ats[i] = None
            run_start = stop_j
        self.next_ats = next_ats

        turn_req = [_turn_start_min_sec(c) for c in calls]
        req = [
            max(
                turn_req[i],
                math.floor(c.earlier_end_at) if c.earlier_end_at > 0.0 else 0.0,
            )
            for i, c in enumerate(calls)
        ]
        turn_suffix_min = [0.0] * (n + 1)
        suffix_min = [0.0] * (n + 1)
        if n:
            turn_suffix_min[n - 1] = turn_req[n - 1]
            suffix_min[n - 1] = req[n - 1]
            for i in range(n - 2, -1, -1):
                turn_suffix_min[i] = (
                    turn_req[i]
                    if turn_req[i] < turn_suffix_min[i + 1]
                    else turn_suffix_min[i + 1]
                )
                suffix_min[i] = (
                    req[i] if req[i] < suffix_min[i + 1] else suffix_min[i + 1]
                )
        self.turn_suffix_min_req = turn_suffix_min
        self.suffix_min_req = suffix_min

        self.by_span: dict[str, list[int]] = {}
        self.span_pos: dict[str, int] = {}
        self.by_id: dict[str, list[int]] = {}
        self.id_pos: dict[str, int] = {}
        self.by_inv_out: dict[tuple[str, str], list[int]] = {}
        self.inv_out_pos: dict[tuple[str, str], int] = {}
        self.by_inv_tk: dict[tuple[str, str, str], list[int]] = {}
        self.inv_tk_pos: dict[tuple[str, str, str], int] = {}
        self.by_inv_fam: dict[tuple[str, str, str], list[int]] = {}
        self.inv_fam_pos: dict[tuple[str, str, str], int] = {}
        self.open_indices: list[int] = []
        self.open_pos = 0
        self.open_by_tk: dict[str, list[int]] = {}
        self.open_tk_pos: dict[str, int] = {}
        self.open_by_fam: dict[str, list[int]] = {}
        self.open_fam_pos: dict[str, int] = {}
        self.closed_indices: list[int] = []
        self.closed_ends: list[float] = []
        closed_all_raw: dict[str, tuple[list[int], list[float]]] = {}
        closed_tk_raw: dict[tuple[str, str], tuple[list[int], list[float]]] = {}
        closed_fam_raw: dict[tuple[str, str], tuple[list[int], list[float]]] = {}

        for idx, c in enumerate(calls):
            if c.span_id:
                self.by_span.setdefault(c.span_id, []).append(idx)
            if c.tool_call_id:
                self.by_id.setdefault(c.tool_call_id, []).append(idx)
            tk = _tool_compat_key(c.tool_name)
            fam = _tool_compat_family(c.tool_name)
            has_u = fam in ("code_action", "mcp_tool") and fam != tk
            otag = _call_outcome_tag(c)
            if c.inv:
                self.by_inv_out.setdefault((c.inv, otag), []).append(idx)
                self.by_inv_tk.setdefault((c.inv, tk, otag), []).append(idx)
                if has_u:
                    self.by_inv_fam.setdefault((c.inv, fam, otag), []).append(idx)
            if c.end_key is None:
                self.open_indices.append(idx)
                self.open_by_tk.setdefault(tk, []).append(idx)
                if has_u:
                    self.open_by_fam.setdefault(fam, []).append(idx)
            else:
                end_at = float(c.end_key[0])
                self.closed_indices.append(idx)
                self.closed_ends.append(end_at)
                a_idx, a_end = closed_all_raw.setdefault(otag, ([], []))
                a_idx.append(idx)
                a_end.append(end_at)
                t_idx, t_end = closed_tk_raw.setdefault((tk, otag), ([], []))
                t_idx.append(idx)
                t_end.append(end_at)
                if has_u:
                    f_idx, f_end = closed_fam_raw.setdefault((fam, otag), ([], []))
                    f_idx.append(idx)
                    f_end.append(end_at)

        self._closed_all_trees: dict[str, _ClosedSegTree] = {
            k: _ClosedSegTree(idxs, ends) for k, (idxs, ends) in closed_all_raw.items()
        }
        self._closed_tk_trees: dict[tuple[str, str], _ClosedSegTree] = {
            k: _ClosedSegTree(idxs, ends) for k, (idxs, ends) in closed_tk_raw.items()
        }
        self._closed_fam_trees: dict[tuple[str, str], _ClosedSegTree] = {
            k: _ClosedSegTree(idxs, ends) for k, (idxs, ends) in closed_fam_raw.items()
        }
        self._closed_trees_by_idx: dict[int, list[_ClosedSegTree]] = {}
        for tree in self._closed_all_trees.values():
            for idx in tree.indices:
                self._closed_trees_by_idx.setdefault(idx, []).append(tree)
        for tree in self._closed_tk_trees.values():
            for idx in tree.indices:
                self._closed_trees_by_idx.setdefault(idx, []).append(tree)
        for tree in self._closed_fam_trees.values():
            for idx in tree.indices:
                self._closed_trees_by_idx.setdefault(idx, []).append(tree)

    def _mark_matched(self, idx_c: int) -> _HookCall:
        chosen = self.calls[idx_c]
        chosen.matched = True
        for tree in self._closed_trees_by_idx.get(idx_c, ()):
            tree.clear(idx_c)
        return chosen

    def _first_in_bucket(
        self,
        bucket: dict[Any, list[int]],
        cursors: dict[Any, int],
        lookup_key: Any,
        *,
        step_at: float,
        s_inv: str,
        s_span: str,
        s_tool: str,
        s_id: str,
        s_code: int | None,
        s_failed: bool,
        suffix_min: list[float] | None = None,
        require_same_inv: bool = False,
        stop_idx: int | None = None,
    ) -> int | None:
        if lookup_key is None or lookup_key == "":
            return None
        lst = bucket.get(lookup_key)
        if not lst:
            return None
        calls = self.calls
        next_ats = self.next_ats
        eff_suffix_min = self.suffix_min_req if suffix_min is None else suffix_min
        pos = cursors.get(lookup_key, 0)
        while pos < len(lst) and calls[lst[pos]].matched:
            pos += 1
        cursors[lookup_key] = pos
        for k in range(pos, len(lst)):
            idx_c = lst[k]
            if stop_idx is not None and idx_c >= stop_idx:
                break
            if step_at + 1e-9 < eff_suffix_min[idx_c]:
                break
            cand = calls[idx_c]
            if require_same_inv and not (cand.inv and s_inv and cand.inv == s_inv):
                continue
            if _call_matches_tx_step(
                cand,
                step_at=step_at,
                s_inv=s_inv,
                s_span=s_span,
                s_tool=s_tool,
                s_id=s_id,
                s_code=s_code,
                s_failed=s_failed,
                next_call_at=next_ats[idx_c],
            ):
                return idx_c
        return None

    def _first_in_closed_tree(
        self,
        tree: _ClosedSegTree | None,
        *,
        step_at: float,
        s_inv: str,
        s_span: str,
        s_tool: str,
        s_id: str,
        s_code: int | None,
        s_failed: bool,
        stop_idx: int | None = None,
    ) -> int | None:
        if tree is None or not tree.indices:
            return None
        closed_lst = tree.indices
        stop_pos = (
            bisect.bisect_left(closed_lst, stop_idx)
            if stop_idx is not None
            else len(closed_lst)
        )
        if stop_pos <= 0:
            return None
        calls = self.calls
        next_ats = self.next_ats
        suffix_min = self.suffix_min_req
        threshold = step_at - 1e-9
        c_pos = 0
        while c_pos < stop_pos:
            nxt = tree.next_ge(c_pos, threshold, stop_pos)
            if nxt is None:
                break
            idx_c = closed_lst[nxt]
            if step_at + 1e-9 < suffix_min[idx_c]:
                break
            if _call_matches_tx_step(
                calls[idx_c],
                step_at=step_at,
                s_inv=s_inv,
                s_span=s_span,
                s_tool=s_tool,
                s_id=s_id,
                s_code=s_code,
                s_failed=s_failed,
                next_call_at=next_ats[idx_c],
            ):
                return idx_c
            c_pos = nxt + 1
        return None

    def match(
        self,
        *,
        step_at: float,
        s_inv: str,
        s_span: str,
        s_tool: str,
        s_id: str,
        s_code: int | None,
        s_failed: bool,
    ) -> _HookCall | None:
        calls = self.calls
        # Rank 0: exact span_id or tool_call_id match (prefer same_inv before cross-inv).
        best_r0: int | None = None
        for req_same in ((True, False) if s_inv else (False,)):
            r0_span = self._first_in_bucket(
                self.by_span,
                self.span_pos,
                s_span,
                step_at=step_at,
                s_inv=s_inv,
                s_span=s_span,
                s_tool=s_tool,
                s_id=s_id,
                s_code=s_code,
                s_failed=s_failed,
                suffix_min=self.turn_suffix_min_req,
                require_same_inv=req_same,
            )
            r0_id = self._first_in_bucket(
                self.by_id,
                self.id_pos,
                s_id,
                step_at=step_at,
                s_inv=s_inv,
                s_span=s_span,
                s_tool=s_tool,
                s_id=s_id,
                s_code=s_code,
                s_failed=s_failed,
                suffix_min=self.turn_suffix_min_req,
                require_same_inv=req_same,
                stop_idx=r0_span,
            )
            if r0_span is not None and r0_id is not None:
                best_r0 = r0_span if r0_span <= r0_id else r0_id
            elif r0_span is not None:
                best_r0 = r0_span
            elif r0_id is not None:
                best_r0 = r0_id
            if best_r0 is not None:
                return self._mark_matched(best_r0)

        exact_tks, umbrella_fam = _compat_bucket_queries(s_tool)

        # Rank 1: same-invocation compatible call (bucketed by tool family & outcome).
        if s_inv:
            best_r1: int | None = None
            r1_otags = _query_outcome_tags(s_failed, exact_tks, include_open=True)
            if not exact_tks:
                for otag in r1_otags:
                    cand = self._first_in_bucket(
                        self.by_inv_out,
                        self.inv_out_pos,
                        (s_inv, otag),
                        step_at=step_at,
                        s_inv=s_inv,
                        s_span=s_span,
                        s_tool=s_tool,
                        s_id=s_id,
                        s_code=s_code,
                        s_failed=s_failed,
                        stop_idx=best_r1,
                    )
                    if cand is not None and (best_r1 is None or cand < best_r1):
                        best_r1 = cand
            else:
                for otag in r1_otags:
                    for tk_q in exact_tks:
                        cand = self._first_in_bucket(
                            self.by_inv_tk,
                            self.inv_tk_pos,
                            (s_inv, tk_q, otag),
                            step_at=step_at,
                            s_inv=s_inv,
                            s_span=s_span,
                            s_tool=s_tool,
                            s_id=s_id,
                            s_code=s_code,
                            s_failed=s_failed,
                            stop_idx=best_r1,
                        )
                        if cand is not None and (best_r1 is None or cand < best_r1):
                            best_r1 = cand
                    if umbrella_fam:
                        cand = self._first_in_bucket(
                            self.by_inv_fam,
                            self.inv_fam_pos,
                            (s_inv, umbrella_fam, otag),
                            step_at=step_at,
                            s_inv=s_inv,
                            s_span=s_span,
                            s_tool=s_tool,
                            s_id=s_id,
                            s_code=s_code,
                            s_failed=s_failed,
                            stop_idx=best_r1,
                        )
                        if cand is not None and (best_r1 is None or cand < best_r1):
                            best_r1 = cand
            if best_r1 is not None:
                return self._mark_matched(best_r1)

        # Rank 2: cross-inv or unattributed call (`same_inv` is always False here).
        next_ats = self.next_ats
        suffix_min = self.suffix_min_req
        best_r2: int | None = None

        if not exact_tks:
            open_lst = self.open_indices
            opos = self.open_pos
            while opos < len(open_lst) and calls[open_lst[opos]].matched:
                opos += 1
            self.open_pos = opos
            for k in range(opos, len(open_lst)):
                idx_c = open_lst[k]
                if step_at + 1e-9 < suffix_min[idx_c]:
                    break
                if _call_matches_tx_step(
                    calls[idx_c],
                    step_at=step_at,
                    s_inv=s_inv,
                    s_span=s_span,
                    s_tool=s_tool,
                    s_id=s_id,
                    s_code=s_code,
                    s_failed=s_failed,
                    next_call_at=next_ats[idx_c],
                ):
                    best_r2 = idx_c
                    break
        else:
            for tk_q in exact_tks:
                # Note: tk_q can be "" (wildcard hook call bucket), so use a tuple key or direct lookup.
                lst = self.open_by_tk.get(tk_q)
                if not lst:
                    continue
                opos = self.open_tk_pos.get(tk_q, 0)
                while opos < len(lst) and calls[lst[opos]].matched:
                    opos += 1
                self.open_tk_pos[tk_q] = opos
                for k in range(opos, len(lst)):
                    idx_c = lst[k]
                    if best_r2 is not None and idx_c >= best_r2:
                        break
                    if step_at + 1e-9 < suffix_min[idx_c]:
                        break
                    if _call_matches_tx_step(
                        calls[idx_c],
                        step_at=step_at,
                        s_inv=s_inv,
                        s_span=s_span,
                        s_tool=s_tool,
                        s_id=s_id,
                        s_code=s_code,
                        s_failed=s_failed,
                        next_call_at=next_ats[idx_c],
                    ):
                        best_r2 = idx_c
                        break
            if umbrella_fam:
                cand = self._first_in_bucket(
                    self.open_by_fam,
                    self.open_fam_pos,
                    umbrella_fam,
                    step_at=step_at,
                    s_inv=s_inv,
                    s_span=s_span,
                    s_tool=s_tool,
                    s_id=s_id,
                    s_code=s_code,
                    s_failed=s_failed,
                    stop_idx=best_r2,
                )
                if cand is not None and (best_r2 is None or cand < best_r2):
                    best_r2 = cand

        r2_otags = _query_outcome_tags(s_failed, exact_tks, include_open=False)
        if not exact_tks:
            for otag in r2_otags:
                cand = self._first_in_closed_tree(
                    self._closed_all_trees.get(otag),
                    step_at=step_at,
                    s_inv=s_inv,
                    s_span=s_span,
                    s_tool=s_tool,
                    s_id=s_id,
                    s_code=s_code,
                    s_failed=s_failed,
                    stop_idx=best_r2,
                )
                if cand is not None and (best_r2 is None or cand < best_r2):
                    best_r2 = cand
        else:
            for otag in r2_otags:
                for tk_q in exact_tks:
                    cand = self._first_in_closed_tree(
                        self._closed_tk_trees.get((tk_q, otag)),
                        step_at=step_at,
                        s_inv=s_inv,
                        s_span=s_span,
                        s_tool=s_tool,
                        s_id=s_id,
                        s_code=s_code,
                        s_failed=s_failed,
                        stop_idx=best_r2,
                    )
                    if cand is not None and (best_r2 is None or cand < best_r2):
                        best_r2 = cand
                if umbrella_fam:
                    cand = self._first_in_closed_tree(
                        self._closed_fam_trees.get((umbrella_fam, otag)),
                        step_at=step_at,
                        s_inv=s_inv,
                        s_span=s_span,
                        s_tool=s_tool,
                        s_id=s_id,
                        s_code=s_code,
                        s_failed=s_failed,
                        stop_idx=best_r2,
                    )
                    if cand is not None and (best_r2 is None or cand < best_r2):
                        best_r2 = cand

        if best_r2 is not None:
            return self._mark_matched(best_r2)
        return None


class _StepMaxFenwick:
    """Prefix-maximum Fenwick tree keyed by compressed integer `step_index`."""

    def __init__(self, coords: list[int]) -> None:
        self._coords = coords
        self._tree: list[tuple[Any, ...]] = [()] * (len(coords) + 1)

    def update(self, step: int, val: tuple[Any, ...]) -> None:
        if not val:
            return
        idx = bisect.bisect_left(self._coords, step) + 1
        n = len(self._coords)
        tree = self._tree
        while idx <= n:
            if val > tree[idx]:
                tree[idx] = val
            idx += idx & -idx

    def query_lt(self, step: int) -> tuple[Any, ...]:
        idx = bisect.bisect_left(self._coords, step)
        best: tuple[Any, ...] = ()
        tree = self._tree
        while idx > 0:
            if tree[idx] > best:
                best = tree[idx]
            idx -= idx & -idx
        return best


_TURN_START_SKEW_SEC = 3


def _hook_pair_matches(
    cur: _HookCall,
    *,
    inv: str,
    span_id: str,
    tool_name: str,
    tool_call_id: str,
    allow_partial_id: bool,
) -> bool:
    if inv and cur.inv and inv != cur.inv:
        return False
    if tool_call_id and cur.tool_call_id and tool_call_id != cur.tool_call_id:
        return False
    if span_id and cur.span_id and span_id != cur.span_id:
        return False
    if tool_call_id and cur.tool_call_id and tool_call_id == cur.tool_call_id:
        return True
    if span_id and cur.span_id:
        return span_id == cur.span_id and _tools_compatible(tool_name, cur.tool_name)
    id_ok = (
        (not tool_call_id or not cur.tool_call_id)
        if allow_partial_id
        else (not tool_call_id and not cur.tool_call_id)
    )
    return id_ok and _tools_compatible(tool_name, cur.tool_name)


def _merge_hook_failure_override(
    tx_row: dict[str, Any], override_row: dict[str, Any]
) -> dict[str, Any]:
    """Merges a post-reconciliation hook failure override into its transcript row."""
    merged = dict(tx_row)
    merged["status"] = "ERROR"
    if override_row.get("error_message") and not merged.get("error_message"):
        merged["error_message"] = override_row["error_message"]
    if override_row.get("latency_ms") and not merged.get("latency_ms"):
        merged["latency_ms"] = override_row["latency_ms"]

    raw_ov_attrs = _parse_json_col(override_row.get("attributes"))
    ov_attrs = raw_ov_attrs if isinstance(raw_ov_attrs, dict) else {}
    raw_tx_attrs = _parse_json_col(tx_row.get("attributes"))
    tx_attrs = dict(raw_tx_attrs) if isinstance(raw_tx_attrs, dict) else {}
    ov_code = _strict_int(ov_attrs.get("exit_code"))
    tx_code = _strict_int(tx_attrs.get("exit_code"))
    if ov_code is not None and (
        tx_code is None or (tx_code == 0 and ov_code != 0)
    ):
        tx_attrs["exit_code"] = ov_code
        merged["attributes"] = (
            json.dumps(tx_attrs, separators=(",", ":"))
            if isinstance(tx_row.get("attributes"), str)
            else tx_attrs
        )
    elif ov_code is None and tx_code == 0:
        tx_attrs.pop("exit_code", None)
        merged["attributes"] = (
            json.dumps(tx_attrs, separators=(",", ":"))
            if isinstance(tx_row.get("attributes"), str)
            else tx_attrs
        )

    raw_ov_content = _parse_json_col(override_row.get("content"))
    ov_content = raw_ov_content if isinstance(raw_ov_content, dict) else {}
    raw_tx_content = _parse_json_col(tx_row.get("content"))
    tx_content = dict(raw_tx_content) if isinstance(raw_tx_content, dict) else {}
    ov_c_code = _strict_int(ov_content.get("exit_code"))
    if ov_c_code is None:
        ov_c_code = ov_code
    tx_c_code = _strict_int(tx_content.get("exit_code"))
    if ov_c_code is not None and (
        tx_c_code is None or (tx_c_code == 0 and ov_c_code != 0)
    ):
        tx_content["exit_code"] = ov_c_code
        merged["content"] = (
            json.dumps(tx_content, separators=(",", ":"))
            if isinstance(tx_row.get("content"), str)
            else tx_content
        )
    elif ov_c_code is None and tx_c_code == 0:
        tx_content.pop("exit_code", None)
        merged["content"] = (
            json.dumps(tx_content, separators=(",", ":"))
            if isinstance(tx_row.get("content"), str)
            else tx_content
        )
    return merged


def _timeline(items: list[tuple[tuple[Any, ...], dict[str, Any]]]) -> list[dict[str, Any]]:
    """Rows in the order they happened, without the provisional rows that were replaced.

    A hook row has the time its hook ran. A transcript row has the time its step was
    created, in whole seconds, so by time alone a tool call can end before it starts.
    Such a row goes right after the last row that must come before it: the start of its
    turn or of its tool call, the provisional row it replaces, or, for a model reply,
    the tool calls created before it. Rows only move later, and keep their timestamp.

    A provisional TOOL_COMPLETED row (transcript_pending) is left out only when a
    compatible non-denied transcript TOOL_COMPLETED row for that specific call is
    present, so reused step indices across turns or rotated transcripts never hide
    unrelated provisional rows or drag earlier-turn rows into later turns.
    """
    begun: dict[str, tuple[tuple[Any, ...], int, float]] = {}
    inv_prev_hook: dict[str, float] = {}
    turn_rank: dict[str, int] = {}
    calls_by_step: dict[int, list[_HookCall]] = {}
    active_pool: dict[tuple[int, bool], list[_HookCall]] = {}
    active_by_span: dict[tuple[int, bool, str], list[_HookCall]] = {}
    active_by_cid: dict[tuple[int, bool, str], list[_HookCall]] = {}
    active_by_inv: dict[tuple[int, bool, str], list[_HookCall]] = {}
    active_order: dict[int, int] = {}
    active_popped: set[int] = set()
    active_seq = 0
    unpassed_by_step_inv: dict[int, dict[str, dict[tuple[str, str], list[_HookCall]]]] = {}
    unpassed_tks_by_step_inv: dict[tuple[int, str], dict[str, set[str]]] = {}
    unpassed_cids_by_step_inv: dict[tuple[int, str], dict[str, set[str]]] = {}
    inv_max_seq = 0
    inv_max_heap: dict[tuple[int, str], list[tuple[float, int, _HookCall]]] = {}
    inv_live_max: dict[tuple[int, str], float] = {}
    step_inv_heap: dict[int, list[tuple[float, str]]] = {}
    # Closed-call max trackers per (step, inv) keyed by compatibility buckets;
    # each entry stores (latest_end_at, running_max_at, prev_end_at, prev_max_at).
    closed_by_tk_cid: dict[tuple[int, str, str, str], tuple[float, float, float, float]] = {}
    closed_by_tk: dict[tuple[int, str, str], tuple[float, float, float, float]] = {}
    closed_by_fam_cid: dict[tuple[int, str, str, str], tuple[float, float, float, float]] = {}
    closed_by_fam: dict[tuple[int, str, str], tuple[float, float, float, float]] = {}
    closed_by_cid: dict[tuple[int, str, str], tuple[float, float, float, float]] = {}
    closed_any: dict[tuple[int, str], tuple[float, float, float, float]] = {}
    live_closed_by_tk_cid: dict[tuple[int, str, str, str], dict[int, _HookCall]] = {}
    live_closed_by_tk: dict[tuple[int, str, str], dict[int, _HookCall]] = {}
    live_closed_by_fam_cid: dict[tuple[int, str, str, str], dict[int, _HookCall]] = {}
    live_closed_by_fam: dict[tuple[int, str, str], dict[int, _HookCall]] = {}
    live_closed_by_cid: dict[tuple[int, str, str], dict[int, _HookCall]] = {}
    live_closed_any: dict[tuple[int, str], dict[int, _HookCall]] = {}
    dirty_closed_by_tk_cid: set[tuple[int, str, str, str]] = set()
    dirty_closed_by_tk: set[tuple[int, str, str]] = set()
    dirty_closed_by_fam_cid: set[tuple[int, str, str, str]] = set()
    dirty_closed_by_fam: set[tuple[int, str, str]] = set()
    dirty_closed_by_cid: set[tuple[int, str, str]] = set()
    dirty_closed_any: set[tuple[int, str]] = set()
    hook_llms_by_inv: dict[str, list[tuple[int, tuple[Any, ...], int]]] = {}
    placed: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    tx_steps: list[tuple[tuple[Any, ...], int, str, bool, bool, dict[str, Any], _HookCall | None]] = []
    provisional_calls: list[_HookCall] = []
    failure_overrides: list[
        tuple[tuple[Any, ...], str, int | None, str, str, str, dict[str, Any]]
    ] = []
    last_hook_at = 0.0

    def _note_unpassed(step_num: int, call_inv: str, call: _HookCall) -> None:
        tk = _tool_compat_key(call.tool_name)
        cid = call.tool_call_id
        by_inv = unpassed_by_step_inv.setdefault(step_num, {})
        buckets = by_inv.setdefault(call_inv, {})
        buckets.setdefault((tk, cid), []).append(call)
        si_key = (step_num, call_inv)
        unpassed_tks_by_step_inv.setdefault(si_key, {}).setdefault(tk, set()).add(cid)
        unpassed_cids_by_step_inv.setdefault(si_key, {}).setdefault(cid, set()).add(tk)

    def _rekey_unpassed(
        step_num: int,
        call: _HookCall,
        old_inv: str,
        old_tk: str,
        old_cid: str,
    ) -> None:
        new_inv = call.inv
        new_tk = _tool_compat_key(call.tool_name)
        new_cid = call.tool_call_id
        if (new_inv, new_tk, new_cid) == (old_inv, old_tk, old_cid):
            return
        by_inv = unpassed_by_step_inv.get(step_num)
        if not by_inv:
            return
        old_buckets = by_inv.get(old_inv)
        if not old_buckets:
            return
        old_bkey = (old_tk, old_cid)
        lst_old = old_buckets.get(old_bkey)
        if not lst_old:
            return
        found_idx = -1
        for idx_u, item in enumerate(lst_old):
            if item is call:
                found_idx = idx_u
                break
        if found_idx < 0:
            return
        lst_old.pop(found_idx)
        if not lst_old:
            del old_buckets[old_bkey]
            old_si = (step_num, old_inv)
            old_tk_idx = unpassed_tks_by_step_inv.get(old_si)
            if old_tk_idx and old_tk in old_tk_idx:
                old_tk_idx[old_tk].discard(old_cid)
                if not old_tk_idx[old_tk]:
                    del old_tk_idx[old_tk]
            old_cid_idx = unpassed_cids_by_step_inv.get(old_si)
            if old_cid_idx and old_cid in old_cid_idx:
                old_cid_idx[old_cid].discard(old_tk)
                if not old_cid_idx[old_cid]:
                    del old_cid_idx[old_cid]
        if not old_buckets:
            del by_inv[old_inv]
            old_si = (step_num, old_inv)
            unpassed_tks_by_step_inv.pop(old_si, None)
            unpassed_cids_by_step_inv.pop(old_si, None)
        if not call.passed:
            _note_unpassed(step_num, new_inv, call)

    def _update_closed_bucket(
        store: dict[Any, tuple[float, float, float, float]],
        b_key: Any,
        end_at: float,
        max_at: float,
    ) -> None:
        prev = store.get(b_key)
        if prev is None:
            store[b_key] = (end_at, max_at, 0.0, 0.0)
            return
        cur_end, cur_max, prev_end, prev_max = prev
        if end_at > cur_end + 1e-9:
            new_max = max_at if max_at >= cur_max else cur_max
            store[b_key] = (end_at, new_max, cur_end, cur_max)
        elif abs(end_at - cur_end) <= 1e-9:
            new_max = max_at if max_at >= cur_max else cur_max
            store[b_key] = (cur_end, new_max, prev_end, prev_max)
        else:
            new_cur_max = max_at if max_at >= cur_max else cur_max
            new_prev_max = max_at if max_at >= prev_max else prev_max
            new_prev_end = end_at if end_at > prev_end else prev_end
            store[b_key] = (cur_end, new_cur_max, new_prev_end, new_prev_max)

    def _add_closed_live(
        store: dict[Any, tuple[float, float, float, float]],
        live: dict[Any, dict[int, _HookCall]],
        dirty: set[Any],
        b_key: Any,
        call: _HookCall,
        end_at: float,
        max_at: float,
    ) -> None:
        live.setdefault(b_key, {})[id(call)] = call
        if b_key not in dirty:
            _update_closed_bucket(store, b_key, end_at, max_at)

    def _remove_closed_live(
        store: dict[Any, tuple[float, float, float, float]],
        live: dict[Any, dict[int, _HookCall]],
        dirty: set[Any],
        b_key: Any,
        call: _HookCall,
    ) -> None:
        members = live.get(b_key)
        if not members or id(call) not in members:
            return
        del members[id(call)]
        if not members:
            del live[b_key]
            store.pop(b_key, None)
            dirty.discard(b_key)
        else:
            dirty.add(b_key)

    def _note_closed_inv(step_num: int, call_inv: str, call: _HookCall) -> None:
        if not call_inv or call.end_key is None:
            return
        end_at = float(call.end_key[0])
        max_at = call.max_at
        tk = _tool_compat_key(call.tool_name)
        fam = _tool_compat_family(call.tool_name)
        cid = call.tool_call_id
        _add_closed_live(
            closed_by_tk_cid,
            live_closed_by_tk_cid,
            dirty_closed_by_tk_cid,
            (step_num, call_inv, tk, cid),
            call,
            end_at,
            max_at,
        )
        _add_closed_live(
            closed_by_tk,
            live_closed_by_tk,
            dirty_closed_by_tk,
            (step_num, call_inv, tk),
            call,
            end_at,
            max_at,
        )
        if fam and fam != tk:
            _add_closed_live(
                closed_by_fam_cid,
                live_closed_by_fam_cid,
                dirty_closed_by_fam_cid,
                (step_num, call_inv, fam, cid),
                call,
                end_at,
                max_at,
            )
            _add_closed_live(
                closed_by_fam,
                live_closed_by_fam,
                dirty_closed_by_fam,
                (step_num, call_inv, fam),
                call,
                end_at,
                max_at,
            )
        _add_closed_live(
            closed_by_cid,
            live_closed_by_cid,
            dirty_closed_by_cid,
            (step_num, call_inv, cid),
            call,
            end_at,
            max_at,
        )
        _add_closed_live(
            closed_any,
            live_closed_any,
            dirty_closed_any,
            (step_num, call_inv),
            call,
            end_at,
            max_at,
        )

    def _rekey_closed_inv(
        step_num: int,
        call: _HookCall,
        old_inv: str,
        old_tk: str,
        old_cid: str,
    ) -> None:
        if not old_inv or call.end_key is None:
            return
        new_inv = call.inv
        new_tk = _tool_compat_key(call.tool_name)
        new_cid = call.tool_call_id
        if (new_inv, new_tk, new_cid) == (old_inv, old_tk, old_cid):
            return
        old_fam = _tool_compat_family(old_tk)
        new_fam = _tool_compat_family(new_tk)
        _remove_closed_live(
            closed_by_tk_cid,
            live_closed_by_tk_cid,
            dirty_closed_by_tk_cid,
            (step_num, old_inv, old_tk, old_cid),
            call,
        )
        if (new_inv, new_tk) != (old_inv, old_tk):
            _remove_closed_live(
                closed_by_tk,
                live_closed_by_tk,
                dirty_closed_by_tk,
                (step_num, old_inv, old_tk),
                call,
            )
        if old_fam and old_fam != old_tk:
            if (new_inv, new_fam, new_cid) != (old_inv, old_fam, old_cid) or new_fam == new_tk:
                _remove_closed_live(
                    closed_by_fam_cid,
                    live_closed_by_fam_cid,
                    dirty_closed_by_fam_cid,
                    (step_num, old_inv, old_fam, old_cid),
                    call,
                )
            if (new_inv, new_fam) != (old_inv, old_fam) or new_fam == new_tk:
                _remove_closed_live(
                    closed_by_fam,
                    live_closed_by_fam,
                    dirty_closed_by_fam,
                    (step_num, old_inv, old_fam),
                    call,
                )
        if (new_inv, new_cid) != (old_inv, old_cid):
            _remove_closed_live(
                closed_by_cid,
                live_closed_by_cid,
                dirty_closed_by_cid,
                (step_num, old_inv, old_cid),
                call,
            )
        if new_inv != old_inv:
            _remove_closed_live(
                closed_any,
                live_closed_any,
                dirty_closed_any,
                (step_num, old_inv),
                call,
            )

    def _read_closed_bucket(
        store: dict[Any, tuple[float, float, float, float]],
        live: dict[Any, dict[int, _HookCall]],
        dirty: set[Any],
        b_key: Any,
        cur_at: float,
    ) -> float:
        if b_key in dirty:
            dirty.discard(b_key)
            members = live.get(b_key)
            if not members:
                store.pop(b_key, None)
                return 0.0
            r_cur_end = 0.0
            r_cur_max = 0.0
            for c in members.values():
                if c.end_key is None:
                    continue
                ce = float(c.end_key[0])
                cm = c.max_at
                if ce > r_cur_end:
                    r_cur_end = ce
                if cm > r_cur_max:
                    r_cur_max = cm
            r_prev_end = 0.0
            r_prev_max = 0.0
            for c in members.values():
                if c.end_key is None:
                    continue
                ce = float(c.end_key[0])
                if ce < r_cur_end - 1e-9:
                    cm = c.max_at
                    if ce > r_prev_end:
                        r_prev_end = ce
                    if cm > r_prev_max:
                        r_prev_max = cm
            store[b_key] = (r_cur_end, r_cur_max, r_prev_end, r_prev_max)
        entry = store.get(b_key)
        if entry is None:
            return 0.0
        cur_end, cur_max, prev_end, prev_max = entry
        if cur_end > 0.0 and cur_end + 1e-9 < cur_at:
            return cur_max
        if prev_end > 0.0 and prev_end + 1e-9 < cur_at:
            return prev_max
        return 0.0

    def _inv_live_max(step_num: int, target_inv: str) -> float:
        si = (step_num, target_inv)
        h = inv_max_heap.get(si)
        if not h:
            inv_live_max.pop(si, None)
            return 0.0
        while h:
            neg_at, _, c = h[0]
            if c.inv != target_inv or abs(-neg_at - c.max_at) > 1e-12:
                heapq.heappop(h)
                continue
            val = -neg_at
            inv_live_max[si] = val
            return val
        inv_max_heap.pop(si, None)
        inv_live_max.pop(si, None)
        return 0.0

    def _note_step_inv_max(step_num: int, call_inv: str, call: _HookCall) -> None:
        nonlocal inv_max_seq
        max_at = call.max_at
        if max_at <= 0.0:
            return
        inv_max_seq += 1
        si = (step_num, call_inv)
        heapq.heappush(inv_max_heap.setdefault(si, []), (-max_at, inv_max_seq, call))
        if max_at > inv_live_max.get(si, 0.0):
            inv_live_max[si] = max_at
            heapq.heappush(step_inv_heap.setdefault(step_num, []), (-max_at, call_inv))

    def _refresh_step_inv_max(step_num: int, old_inv: str) -> None:
        new_max = _inv_live_max(step_num, old_inv)
        if new_max > 0.0:
            heapq.heappush(step_inv_heap.setdefault(step_num, []), (-new_max, old_inv))

    def _mark_non_concurrent_passed(
        step_num: int,
        cur_inv: str,
        *,
        has_start: bool,
        cur_at: float,
        cur_tool: str = "",
        cur_cid: str = "",
    ) -> None:
        by_inv = unpassed_by_step_inv.get(step_num)
        if not by_inv:
            return
        cur_tk = _tool_compat_key(cur_tool)
        cur_exact_tks, cur_umbrella_fam = _compat_bucket_queries(cur_tool)
        for other_inv in list(by_inv.keys()):
            if cur_inv and other_inv == cur_inv:
                if has_start:
                    buckets = by_inv[other_inv]
                    si_key = (step_num, other_inv)
                    tk_idx = unpassed_tks_by_step_inv.get(si_key, {})
                    cid_idx = unpassed_cids_by_step_inv.get(si_key, {})
                    cand_keys: list[tuple[str, str]] = []
                    if not cur_tk and not cur_cid:
                        cand_keys = list(buckets.keys())
                    elif cur_tk and not cur_cid:
                        seen_tks: set[str] = set()
                        tks_to_scan = list(cur_exact_tks)
                        if cur_umbrella_fam:
                            for tk_cand in tk_idx:
                                if tk_cand and _tool_compat_family(tk_cand) == cur_umbrella_fam:
                                    tks_to_scan.append(tk_cand)
                        for tk_q in tks_to_scan:
                            if tk_q in seen_tks:
                                continue
                            seen_tks.add(tk_q)
                            for cid_q in list(tk_idx.get(tk_q, ())):
                                cand_keys.append((tk_q, cid_q))
                    elif not cur_tk and cur_cid:
                        for cid_q in (cur_cid, ""):
                            for tk_q in list(cid_idx.get(cid_q, ())):
                                cand_keys.append((tk_q, cid_q))
                    else:
                        seen_pairs: set[tuple[str, str]] = set()
                        for tk_q in cur_exact_tks:
                            for cid_q in (cur_cid, ""):
                                pair_q = (tk_q, cid_q)
                                if pair_q in buckets and pair_q not in seen_pairs:
                                    seen_pairs.add(pair_q)
                                    cand_keys.append(pair_q)
                        if cur_umbrella_fam:
                            for cid_q in (cur_cid, ""):
                                for tk_q in list(cid_idx.get(cid_q, ())):
                                    pair_q = (tk_q, cid_q)
                                    if (
                                        tk_q
                                        and _tool_compat_family(tk_q) == cur_umbrella_fam
                                        and pair_q in buckets
                                        and pair_q not in seen_pairs
                                    ):
                                        seen_pairs.add(pair_q)
                                        cand_keys.append(pair_q)
                    for b_key in cand_keys:
                        lst_b = buckets.get(b_key)
                        if not lst_b:
                            continue
                        kept: list[_HookCall] = []
                        for old_c in lst_b:
                            is_parallel_sib = (
                                bool(
                                    cur_cid
                                    and old_c.tool_call_id
                                    and cur_cid != old_c.tool_call_id
                                )
                                or bool(
                                    cur_tk
                                    and _tool_compat_key(old_c.tool_name)
                                    and not _tools_compatible(cur_tool, old_c.tool_name)
                                )
                            )
                            if (
                                not is_parallel_sib
                                and old_c.end_key is not None
                                and float(old_c.end_key[0]) + 1e-9 < cur_at
                            ):
                                old_c.passed = True
                            else:
                                kept.append(old_c)
                        if kept:
                            buckets[b_key] = kept
                        else:
                            del buckets[b_key]
                            tk_b, cid_b = b_key
                            if tk_b in tk_idx:
                                tk_idx[tk_b].discard(cid_b)
                                if not tk_idx[tk_b]:
                                    del tk_idx[tk_b]
                            if cid_b in cid_idx:
                                cid_idx[cid_b].discard(tk_b)
                                if not cid_idx[cid_b]:
                                    del cid_idx[cid_b]
                    if not buckets:
                        del by_inv[other_inv]
                        unpassed_tks_by_step_inv.pop(si_key, None)
                        unpassed_cids_by_step_inv.pop(si_key, None)
                continue
            popped_buckets = by_inv.pop(other_inv)
            si_other = (step_num, other_inv)
            unpassed_tks_by_step_inv.pop(si_other, None)
            unpassed_cids_by_step_inv.pop(si_other, None)
            for lst_b in popped_buckets.values():
                for old_c in lst_b:
                    old_c.passed = True

    def _earlier_non_concurrent_end(
        step_num: int,
        cur_inv: str,
        *,
        has_start: bool,
        cur_at: float,
        cur_tool: str,
        cur_cid: str,
    ) -> float:
        other_end = 0.0
        sh = step_inv_heap.get(step_num)
        if sh:
            held_same: tuple[float, str] | None = None
            while sh:
                neg_at, r_inv = sh[0]
                live_at = inv_live_max.get((step_num, r_inv), 0.0)
                if live_at <= 0.0 or abs(-neg_at - live_at) > 1e-12:
                    heapq.heappop(sh)
                    continue
                if cur_inv and r_inv == cur_inv:
                    popped = heapq.heappop(sh)
                    if held_same is None:
                        held_same = popped
                    continue
                other_end = -neg_at
                break
            if held_same is not None:
                heapq.heappush(sh, held_same)
        same_end = 0.0
        if cur_inv:
            cur_tk = _tool_compat_key(cur_tool)
            cur_exact_tks, cur_umbrella_fam = _compat_bucket_queries(cur_tool)
            if not cur_tk and not cur_cid:
                same_end = _read_closed_bucket(
                    closed_any, live_closed_any, dirty_closed_any, (step_num, cur_inv), cur_at
                )
            elif cur_tk and not cur_cid:
                for tk_q in cur_exact_tks:
                    v = _read_closed_bucket(
                        closed_by_tk,
                        live_closed_by_tk,
                        dirty_closed_by_tk,
                        (step_num, cur_inv, tk_q),
                        cur_at,
                    )
                    if v > same_end:
                        same_end = v
                if cur_umbrella_fam:
                    v = _read_closed_bucket(
                        closed_by_fam,
                        live_closed_by_fam,
                        dirty_closed_by_fam,
                        (step_num, cur_inv, cur_umbrella_fam),
                        cur_at,
                    )
                    if v > same_end:
                        same_end = v
            elif not cur_tk and cur_cid:
                for cid_q in (cur_cid, ""):
                    v = _read_closed_bucket(
                        closed_by_cid,
                        live_closed_by_cid,
                        dirty_closed_by_cid,
                        (step_num, cur_inv, cid_q),
                        cur_at,
                    )
                    if v > same_end:
                        same_end = v
            else:
                for tk_q in cur_exact_tks:
                    for cid_q in (cur_cid, ""):
                        v = _read_closed_bucket(
                            closed_by_tk_cid,
                            live_closed_by_tk_cid,
                            dirty_closed_by_tk_cid,
                            (step_num, cur_inv, tk_q, cid_q),
                            cur_at,
                        )
                        if v > same_end:
                            same_end = v
                if cur_umbrella_fam:
                    for cid_q in (cur_cid, ""):
                        v = _read_closed_bucket(
                            closed_by_fam_cid,
                            live_closed_by_fam_cid,
                            dirty_closed_by_fam_cid,
                            (step_num, cur_inv, cur_umbrella_fam, cid_q),
                            cur_at,
                        )
                        if v > same_end:
                            same_end = v
        return other_end if other_end >= same_end else same_end

    def _push_active(step_num: int, call: _HookCall, is_started: bool) -> None:
        nonlocal active_seq
        active_seq += 1
        active_order[id(call)] = active_seq
        active_pool.setdefault((step_num, is_started), []).append(call)
        if call.span_id:
            active_by_span.setdefault((step_num, is_started, call.span_id), []).append(call)
        if call.tool_call_id:
            active_by_cid.setdefault((step_num, is_started, call.tool_call_id), []).append(call)
        active_by_inv.setdefault((step_num, is_started, call.inv), []).append(call)

    def _prune_head(lst: list[_HookCall]) -> None:
        idx = 0
        while idx < len(lst) and id(lst[idx]) in active_popped:
            idx += 1
        if idx:
            del lst[:idx]

    def _pop_active_match(
        step_num: int,
        *,
        want_started: bool,
        inv: str,
        span_id: str,
        tool_name: str,
        tool_call_id: str,
        allow_partial_id: bool,
    ) -> _HookCall | None:
        pool = active_pool.get((step_num, want_started))
        if not pool:
            return None
        _prune_head(pool)
        if not pool:
            return None

        def _is_valid(cand: _HookCall) -> bool:
            if id(cand) in active_popped:
                return False
            if want_started:
                if not (cand.started and cand.end_key is None):
                    return False
            else:
                if not (not cand.started and cand.end_key is not None):
                    return False
            return _hook_pair_matches(
                cand,
                inv=inv,
                span_id=span_id,
                tool_name=tool_name,
                tool_call_id=tool_call_id,
                allow_partial_id=allow_partial_id,
            )

        best_exact: _HookCall | None = None
        for bucket, b_key in (
            (active_by_cid, (step_num, want_started, tool_call_id)) if tool_call_id else (None, None),
            (active_by_span, (step_num, want_started, span_id)) if span_id else (None, None),
        ):
            if bucket is None or b_key is None:
                continue
            lst = bucket.get(b_key)
            if not lst:
                continue
            _prune_head(lst)
            for cand in lst:
                if _is_valid(cand):
                    if best_exact is None or active_order[id(cand)] < active_order[id(best_exact)]:
                        best_exact = cand
                    break
        if best_exact is not None:
            active_popped.add(id(best_exact))
            return best_exact

        cand_lists: list[list[_HookCall]] = []
        if inv:
            for inv_k in (inv, ""):
                lst = active_by_inv.get((step_num, want_started, inv_k))
                if lst:
                    _prune_head(lst)
                    if lst:
                        cand_lists.append(lst)
        else:
            cand_lists.append(pool)

        best_fb: _HookCall | None = None
        for lst in cand_lists:
            for cand in lst:
                if _is_valid(cand):
                    if best_fb is None or active_order[id(cand)] < active_order[id(best_fb)]:
                        best_fb = cand
                    break
        if best_fb is not None:
            active_popped.add(id(best_fb))
            return best_fb
        return None

    def _note_inv(inv_id: str, cur_prev: float) -> None:
        if inv_id:
            turn_rank.setdefault(inv_id, len(turn_rank))
            inv_prev_hook.setdefault(inv_id, cur_prev)

    sorted_items = sorted(items, key=lambda item: item[0])
    for key, row in sorted_items:
        attrs = _parse_json_col(row.get("attributes"))
        attrs = attrs if isinstance(attrs, dict) else {}
        content = _parse_json_col(row.get("content"))
        content = content if isinstance(content, dict) else {}
        raw_inv = row.get("invocation_id")
        inv = raw_inv if isinstance(raw_inv, str) else ""
        raw_step = _strict_int(attrs.get("step_index"))
        step = raw_step if raw_step is not None and raw_step >= 0 else None
        kind = row.get("event_type")
        denied = attrs.get("denied") is True
        ended = kind == "TOOL_COMPLETED"
        provisional = ended and attrs.get("transcript_pending") is True
        is_llm = kind in ("LLM_RESPONSE", "LLM_ERROR")
        hook_llm = is_llm and (
            attrs.get("transcript_pending") is True or attrs.get("source") == "hook"
        )
        raw_span = row.get("span_id")
        span_id = raw_span if isinstance(raw_span, str) else ""
        tool_name = str(attrs.get("tool_name") or content.get("tool") or "").strip().lower()
        raw_cid = attrs.get("tool_call_id") or content.get("tool_call_id")
        tool_call_id = raw_cid if isinstance(raw_cid, str) else ""
        exit_code = _strict_int(attrs.get("exit_code"))
        if exit_code is None:
            exit_code = _strict_int(content.get("exit_code"))
        failed = (
            row.get("status") == "ERROR"
            or bool(row.get("error_message"))
            or (exit_code is not None and exit_code != 0)
        )

        if kind == "INVOCATION_STARTING":
            init_raw = _strict_int(attrs.get("initial_num_steps"))
            init_steps = init_raw if init_raw is not None and init_raw >= 0 else 0
            if inv and inv not in begun:
                begun[inv] = (key, init_steps, last_hook_at)
            _note_inv(inv, last_hook_at)
            last_hook_at = max(last_hook_at, float(key[0]))
            placed.append((key, row))
            continue

        if kind in ("TOOL_STARTING", "INVOCATION_COMPLETED") or provisional or hook_llm:
            _note_inv(inv, last_hook_at)

        if hook_llm:
            last_hook_at = max(last_hook_at, float(key[0]))
            if step is not None:
                hook_llms_by_inv.setdefault(inv, []).append(
                    (step, key, math.floor(float(key[0])))
                )
            placed.append((key, row))
            continue

        if kind == "TOOL_STARTING" and step is not None:
            cur = _pop_active_match(
                step,
                want_started=False,
                inv=inv,
                span_id=span_id,
                tool_name=tool_name,
                tool_call_id=tool_call_id,
                allow_partial_id=False,
            )
            if cur is not None:
                old_inv = cur.inv
                old_tk = _tool_compat_key(cur.tool_name)
                old_cid = cur.tool_call_id
                cur.started = True
                cur.start_key = key
                if span_id and not cur.span_id:
                    cur.span_id = span_id
                if tool_name and (not cur.tool_name or cur.tool_name == "unknown"):
                    cur.tool_name = tool_name
                if tool_call_id and not cur.tool_call_id:
                    cur.tool_call_id = tool_call_id
                if inv and not cur.inv:
                    cur.inv = inv
                    b_entry = begun.get(inv)
                    if cur.turn_start_at <= 0.0 and b_entry is not None:
                        cur.turn_start_at = float(b_entry[0][0])
                        cur.first_step = b_entry[1]
                    if cur.prev_turn_at <= 0.0:
                        cur.prev_turn_at = (
                            b_entry[2]
                            if b_entry is not None
                            else inv_prev_hook.get(inv, 0.0)
                        )
                _rekey_unpassed(step, cur, old_inv, old_tk, old_cid)
                _rekey_closed_inv(step, cur, old_inv, old_tk, old_cid)
                eff_inv_s = cur.inv or inv
                _note_closed_inv(step, eff_inv_s, cur)
                if old_inv != cur.inv:
                    _refresh_step_inv_max(step, old_inv)
                _note_step_inv_max(step, eff_inv_s, cur)
            else:
                _mark_non_concurrent_passed(
                    step,
                    inv,
                    has_start=True,
                    cur_at=float(key[0]),
                    cur_tool=tool_name,
                    cur_cid=tool_call_id,
                )
                step_calls = calls_by_step.setdefault(step, [])
                earlier_end = _earlier_non_concurrent_end(
                    step,
                    inv,
                    has_start=True,
                    cur_at=float(key[0]),
                    cur_tool=tool_name,
                    cur_cid=tool_call_id,
                )
                b_entry = begun.get(inv)
                t_start = float(b_entry[0][0]) if b_entry is not None else 0.0
                f_step = b_entry[1] if b_entry is not None else 0
                p_turn = b_entry[2] if b_entry is not None else inv_prev_hook.get(inv, 0.0)
                new_c = _HookCall(
                    inv=inv,
                    step=step,
                    span_id=span_id,
                    tool_name=tool_name,
                    tool_call_id=tool_call_id,
                    turn_start_at=t_start,
                    first_step=f_step,
                    prev_turn_at=p_turn,
                    earlier_end_at=earlier_end,
                    started=True,
                    start_key=key,
                )
                step_calls.append(new_c)
                _push_active(step, new_c, True)
                _note_unpassed(step, inv, new_c)
                _note_step_inv_max(step, inv, new_c)
            last_hook_at = max(last_hook_at, float(key[0]))
            placed.append((key, row))
            continue

        if ended and attrs.get("hook_failure_override") is True and (span_id or tool_call_id):
            _note_inv(inv, last_hook_at)
            last_hook_at = max(last_hook_at, float(key[0]))
            failure_overrides.append((key, inv, step, span_id, tool_call_id, tool_name, row))
            continue

        if provisional and step is not None:
            cur = _pop_active_match(
                step,
                want_started=True,
                inv=inv,
                span_id=span_id,
                tool_name=tool_name,
                tool_call_id=tool_call_id,
                allow_partial_id=True,
            )
            if cur is not None:
                old_inv = cur.inv
                old_tk = _tool_compat_key(cur.tool_name)
                old_cid = cur.tool_call_id
                cur.end_key = key
                cur.provisional_row = row
                cur.exit_code = exit_code
                cur.failed = failed
                if span_id and not cur.span_id:
                    cur.span_id = span_id
                if tool_name and (not cur.tool_name or cur.tool_name == "unknown"):
                    cur.tool_name = tool_name
                if tool_call_id and not cur.tool_call_id:
                    cur.tool_call_id = tool_call_id
                if inv and not cur.inv:
                    cur.inv = inv
                    b_entry = begun.get(inv)
                    if cur.turn_start_at <= 0.0 and b_entry is not None:
                        cur.turn_start_at = float(b_entry[0][0])
                        cur.first_step = b_entry[1]
                    if cur.prev_turn_at <= 0.0:
                        cur.prev_turn_at = (
                            b_entry[2]
                            if b_entry is not None
                            else inv_prev_hook.get(inv, 0.0)
                        )
                _rekey_unpassed(step, cur, old_inv, old_tk, old_cid)
                provisional_calls.append(cur)
                eff_inv_c = cur.inv or inv
                _note_closed_inv(step, eff_inv_c, cur)
                if old_inv != cur.inv:
                    _refresh_step_inv_max(step, old_inv)
                _note_step_inv_max(step, eff_inv_c, cur)
            else:
                _mark_non_concurrent_passed(
                    step,
                    inv,
                    has_start=False,
                    cur_at=float(key[0]),
                    cur_tool=tool_name,
                    cur_cid=tool_call_id,
                )
                step_calls = calls_by_step.setdefault(step, [])
                earlier_end = _earlier_non_concurrent_end(
                    step,
                    inv,
                    has_start=False,
                    cur_at=float(key[0]),
                    cur_tool=tool_name,
                    cur_cid=tool_call_id,
                )
                b_entry = begun.get(inv)
                t_start = float(b_entry[0][0]) if b_entry is not None else 0.0
                f_step = b_entry[1] if b_entry is not None else 0
                p_turn = b_entry[2] if b_entry is not None else inv_prev_hook.get(inv, 0.0)
                new_c = _HookCall(
                    inv=inv,
                    step=step,
                    span_id=span_id,
                    tool_name=tool_name,
                    tool_call_id=tool_call_id,
                    turn_start_at=t_start,
                    first_step=f_step,
                    prev_turn_at=p_turn,
                    earlier_end_at=earlier_end,
                    started=False,
                    end_key=key,
                    provisional_row=row,
                    exit_code=exit_code,
                    failed=failed,
                )
                step_calls.append(new_c)
                provisional_calls.append(new_c)
                _push_active(step, new_c, False)
                _note_unpassed(step, inv, new_c)
                _note_closed_inv(step, inv, new_c)
                _note_step_inv_max(step, inv, new_c)
            last_hook_at = max(last_hook_at, float(key[0]))
            continue

        if kind == "INVOCATION_COMPLETED":
            last_hook_at = max(last_hook_at, float(key[0]))

        if step is None or not (ended or is_llm):
            placed.append((key, row))
            continue

        _note_inv(inv, last_hook_at)
        tx_steps.append((key, step, inv, ended, denied, row, None))

    if failure_overrides:
        def _ov_compatible(
            ov_inv: str,
            ov_step: int | None,
            ov_span: str,
            ov_cid: str,
            ov_tool: str,
            *,
            s_inv: str,
            s_step: int,
            s_span: str,
            s_cid: str,
            s_tool: str,
        ) -> bool:
            span_eq = bool(ov_span and s_span and ov_span == s_span)
            cid_eq = bool(ov_cid and s_cid and ov_cid == s_cid)
            if ov_inv and s_inv and ov_inv != s_inv:
                return False
            if ov_span and s_span and ov_span != s_span:
                return False
            if ov_cid and s_cid and ov_cid != s_cid:
                return False
            if ov_step is not None and ov_step != s_step:
                return False
            if ov_inv and not s_inv and not span_eq:
                return False
            if not (span_eq or cid_eq):
                return False
            if not span_eq and ov_tool and s_tool:
                if (
                    ov_tool not in ("generic", "tool")
                    and s_tool not in ("generic", "tool")
                    and not _tools_compatible(ov_tool, s_tool)
                ):
                    return False
            return True

        tx_ov_meta: dict[int, tuple[str, int, str, str, str]] = {}
        for idx_tx, (_, step, inv, ended, denied, row, _) in enumerate(tx_steps):
            if not (ended and not denied):
                continue
            s_span = row.get("span_id") if isinstance(row.get("span_id"), str) else ""
            raw_tx_attrs = _parse_json_col(row.get("attributes"))
            tx_attrs = raw_tx_attrs if isinstance(raw_tx_attrs, dict) else {}
            raw_tx_content = _parse_json_col(row.get("content"))
            tx_content = raw_tx_content if isinstance(raw_tx_content, dict) else {}
            raw_s_cid = tx_attrs.get("tool_call_id") or tx_content.get("tool_call_id")
            s_cid = raw_s_cid if isinstance(raw_s_cid, str) else ""
            s_tool = _tx_row_tool_name(tx_attrs, tx_content)
            tx_ov_meta[idx_tx] = (inv, step, s_span, s_cid, s_tool)

        merged_override_idxs: set[int] = set()
        merged_tx_idxs: set[int] = set()

        def _consume_dups(
            chosen_idx: int,
            *,
            c_inv: str,
            c_step: int | None,
            c_span: str,
            c_cid: str,
        ) -> None:
            merged_override_idxs.add(chosen_idx)
            for dup_idx, (_, d_inv, d_step, d_span, d_cid, _, _) in enumerate(
                failure_overrides
            ):
                if dup_idx in merged_override_idxs:
                    continue
                if d_inv == c_inv and d_span == c_span and d_cid == c_cid and (
                    c_step is None or d_step is None or d_step == c_step
                ):
                    merged_override_idxs.add(dup_idx)

        # Pass 1: exact span_id matches take priority over call_id-only fallbacks.
        for idx_tx, (s_inv, s_step, s_span, s_cid, s_tool) in tx_ov_meta.items():
            if idx_tx in merged_tx_idxs or not s_span:
                continue
            best_ov: tuple[tuple[int, int, int], int, dict[str, Any], str, int | None, str, str] | None = None
            for ov_idx, (_, ov_inv, ov_step, ov_span, ov_cid, ov_tool, ov_row) in enumerate(
                failure_overrides
            ):
                if ov_idx in merged_override_idxs or not ov_span or ov_span != s_span:
                    continue
                if not _ov_compatible(
                    ov_inv,
                    ov_step,
                    ov_span,
                    ov_cid,
                    ov_tool,
                    s_inv=s_inv,
                    s_step=s_step,
                    s_span=s_span,
                    s_cid=s_cid,
                    s_tool=s_tool,
                ):
                    continue
                score = (
                    1 if (ov_inv and s_inv and ov_inv == s_inv) else 0,
                    1 if (ov_cid and s_cid and ov_cid == s_cid) else 0,
                    ov_idx,
                )
                if best_ov is None or score > best_ov[0]:
                    best_ov = (score, ov_idx, ov_row, ov_inv, ov_step, ov_span, ov_cid)
            if best_ov is not None:
                _, ov_idx_m, ov_row_m, c_inv, c_step, c_span, c_cid = best_ov
                key, step, inv, ended, denied, row, _ = tx_steps[idx_tx]
                tx_steps[idx_tx] = (
                    key,
                    step,
                    inv,
                    ended,
                    denied,
                    _merge_hook_failure_override(row, ov_row_m),
                    None,
                )
                merged_tx_idxs.add(idx_tx)
                _consume_dups(
                    ov_idx_m, c_inv=c_inv, c_step=c_step, c_span=c_span, c_cid=c_cid
                )

        # Pass 2: 1-to-1 call_id matches when neither span_id nor step conflicts.
        for idx_tx, (s_inv, s_step, s_span, s_cid, s_tool) in tx_ov_meta.items():
            if idx_tx in merged_tx_idxs or not s_cid:
                continue
            best_ov2: tuple[tuple[int, int, int], int, dict[str, Any], str, int | None, str, str] | None = None
            for ov_idx, (_, ov_inv, ov_step, ov_span, ov_cid, ov_tool, ov_row) in enumerate(
                failure_overrides
            ):
                if ov_idx in merged_override_idxs or not ov_cid or ov_cid != s_cid:
                    continue
                if not _ov_compatible(
                    ov_inv,
                    ov_step,
                    ov_span,
                    ov_cid,
                    ov_tool,
                    s_inv=s_inv,
                    s_step=s_step,
                    s_span=s_span,
                    s_cid=s_cid,
                    s_tool=s_tool,
                ):
                    continue
                score = (
                    1 if (ov_inv and s_inv and ov_inv == s_inv) else 0,
                    1 if (ov_step is not None and ov_step == s_step) else 0,
                    -ov_idx,
                )
                if best_ov2 is None or score > best_ov2[0]:
                    best_ov2 = (score, ov_idx, ov_row, ov_inv, ov_step, ov_span, ov_cid)
            if best_ov2 is not None:
                _, ov_idx_m, ov_row_m, c_inv, c_step, c_span, c_cid = best_ov2
                key, step, inv, ended, denied, row, _ = tx_steps[idx_tx]
                tx_steps[idx_tx] = (
                    key,
                    step,
                    inv,
                    ended,
                    denied,
                    _merge_hook_failure_override(row, ov_row_m),
                    None,
                )
                merged_tx_idxs.add(idx_tx)
                _consume_dups(
                    ov_idx_m, c_inv=c_inv, c_step=c_step, c_span=c_span, c_cid=c_cid
                )

        for ov_idx, (ov_key, _, _, _, _, _, ov_row) in enumerate(failure_overrides):
            if ov_idx not in merged_override_idxs:
                placed.append((ov_key, ov_row))

    # Match authoritative non-denied transcript TOOL_COMPLETED rows to compatible _HookCalls.
    step_call_idx: dict[int, _StepCallIndex] = {
        s_num: _StepCallIndex(s_calls) for s_num, s_calls in calls_by_step.items() if s_calls
    }
    matched_tx: list[tuple[tuple[Any, ...], int, str, bool, bool, dict[str, Any], _HookCall | None]] = []
    for key, step, inv, ended, denied, row, _ in tx_steps:
        matched_call: _HookCall | None = None
        if ended and not denied:
            s_matcher = step_call_idx.get(step)
            if s_matcher is not None:
                attrs = _parse_json_col(row.get("attributes"))
                attrs = attrs if isinstance(attrs, dict) else {}
                content = _parse_json_col(row.get("content"))
                content = content if isinstance(content, dict) else {}
                s_span = row.get("span_id") if isinstance(row.get("span_id"), str) else ""
                s_tool = _tx_row_tool_name(attrs, content)
                raw_cid = attrs.get("tool_call_id") or content.get("tool_call_id")
                s_id = raw_cid if isinstance(raw_cid, str) else ""
                s_code = _strict_int(attrs.get("exit_code"))
                if s_code is None:
                    s_code = _strict_int(content.get("exit_code"))
                s_failed = (
                    row.get("status") == "ERROR"
                    or bool(row.get("error_message"))
                    or (s_code is not None and s_code != 0)
                )
                matched_call = s_matcher.match(
                    step_at=float(key[0]),
                    s_inv=inv,
                    s_span=s_span,
                    s_tool=s_tool,
                    s_id=s_id,
                    s_code=s_code,
                    s_failed=s_failed,
                )
        matched_tx.append((key, step, inv, ended, denied, row, matched_call))

    # Any provisional call that was NOT replaced stays in the timeline and acts as a tool boundary in its turn.
    unreplaced_by_inv: dict[str, list[tuple[int, tuple[Any, ...], int]]] = {}
    for pcall in provisional_calls:
        if not pcall.matched and pcall.end_key is not None and pcall.provisional_row is not None:
            p_key = pcall.end_key
            if pcall.start_key is not None and p_key < pcall.start_key:
                p_key = pcall.start_key + p_key
            placed.append((p_key, pcall.provisional_row))
            unreplaced_by_inv.setdefault(pcall.inv, []).append(
                (pcall.step, p_key, math.floor(float(pcall.end_key[0])))
            )

    # Sort transcript steps by whole-second creation bucket, turn order, step index, then raw key.
    matched_tx.sort(
        key=lambda item: (
            math.floor(float(item[0][0])),
            turn_rank.get(item[2], 0),
            item[1],
            item[0],
        )
    )

    steps_by_inv: dict[str, set[int]] = {}
    for _, s_val, inv_val, _, _, _, _ in matched_tx:
        steps_by_inv.setdefault(inv_val, set()).add(s_val)
    coords_by_inv: dict[str, list[int]] = {}
    for inv_val, s_set in steps_by_inv.items():
        for h_step, _, _ in hook_llms_by_inv.get(inv_val, ()):
            s_set.add(h_step)
        for u_step, _, _ in unreplaced_by_inv.get(inv_val, ()):
            s_set.add(u_step)
        coords_by_inv[inv_val] = sorted(s_set)

    tx_tool_bit: dict[str, _StepMaxFenwick] = {}
    tx_llm_bit: dict[str, _StepMaxFenwick] = {}
    hook_llm_live_bit: dict[str, _StepMaxFenwick] = {}
    hook_llm_live_cursor: dict[str, int] = {}
    hook_llm_sec_bit: dict[str, _StepMaxFenwick] = {}
    hook_llm_sorted: dict[str, list[tuple[int, int, tuple[Any, ...]]]] = {}
    hook_llm_cursor: dict[str, int] = {}
    unrep_live_bit: dict[str, _StepMaxFenwick] = {}
    unrep_live_cursor: dict[str, int] = {}
    unrep_sec_bit: dict[str, _StepMaxFenwick] = {}
    unrep_sorted: dict[str, list[tuple[int, int, tuple[Any, ...]]]] = {}
    unrep_cursor: dict[str, int] = {}

    for inv_val, coords in coords_by_inv.items():
        h_entries = hook_llms_by_inv.get(inv_val)
        if h_entries:
            if inv_val:
                hook_llm_live_bit[inv_val] = _StepMaxFenwick(coords)
                hook_llm_live_cursor[inv_val] = 0
            hook_llm_sec_bit[inv_val] = _StepMaxFenwick(coords)
            hook_llm_sorted[inv_val] = sorted(
                ((h_sec, h_step, h_key) for h_step, h_key, h_sec in h_entries),
                key=lambda x: x[0],
            )
            hook_llm_cursor[inv_val] = 0
        u_entries = unreplaced_by_inv.get(inv_val)
        if u_entries:
            if inv_val:
                unrep_live_bit[inv_val] = _StepMaxFenwick(coords)
                unrep_live_cursor[inv_val] = 0
            unrep_sec_bit[inv_val] = _StepMaxFenwick(coords)
            unrep_sorted[inv_val] = sorted(
                ((u_sec, u_step, u_key) for u_step, u_key, u_sec in u_entries),
                key=lambda x: x[0],
            )
            unrep_cursor[inv_val] = 0

    for key, step, inv, ended, denied, row, mcall in matched_tx:
        raw_sec = math.floor(float(key[0]))
        b_entry = begun.get(inv)
        floor: tuple[Any, ...] = ()
        in_live_turn = bool(inv)
        if b_entry is not None:
            start_key, first_step, prev_turn_at = b_entry
            start_sec = math.floor(float(start_key[0]))
            step_at = float(key[0])
            anchored = (raw_sec >= start_sec) or (
                step >= first_step
                and raw_sec + _TURN_START_SKEW_SEC >= start_sec
                and (prev_turn_at <= 0.0 or step_at > prev_turn_at)
            )
            if anchored:
                floor = start_key
                in_live_turn = bool(inv)
            else:
                in_live_turn = bool(inv and mcall is not None)

        if ended:
            if mcall is not None:
                floor = max(floor, mcall.hook_floor)
            l_bit = tx_llm_bit.get(inv)
            if l_bit is not None:
                floor = max(floor, l_bit.query_lt(step))
            h_list = hook_llm_sorted.get(inv)
            if h_list is not None:
                h_cur = hook_llm_cursor[inv]
                h_sbit = hook_llm_sec_bit[inv]
                while h_cur < len(h_list) and h_list[h_cur][0] <= raw_sec:
                    _, h_st, h_ky = h_list[h_cur]
                    h_sbit.update(h_st, h_ky)
                    h_cur += 1
                hook_llm_cursor[inv] = h_cur
                floor = max(floor, h_sbit.query_lt(step))
                if in_live_turn:
                    h_lbit = hook_llm_live_bit.get(inv)
                    if h_lbit is not None:
                        h_lcur = hook_llm_live_cursor[inv]
                        while (
                            h_lcur < len(h_list)
                            and h_list[h_lcur][0] <= raw_sec + _TURN_START_SKEW_SEC
                        ):
                            _, h_st, h_ky = h_list[h_lcur]
                            h_lbit.update(h_st, h_ky)
                            h_lcur += 1
                        hook_llm_live_cursor[inv] = h_lcur
                        floor = max(floor, h_lbit.query_lt(step))
        else:
            t_bit = tx_tool_bit.get(inv)
            if t_bit is not None:
                floor = max(floor, t_bit.query_lt(step))
            u_list = unrep_sorted.get(inv)
            if u_list is not None:
                u_cur = unrep_cursor[inv]
                u_sbit = unrep_sec_bit[inv]
                while u_cur < len(u_list) and u_list[u_cur][0] <= raw_sec:
                    _, u_st, u_ky = u_list[u_cur]
                    u_sbit.update(u_st, u_ky)
                    u_cur += 1
                unrep_cursor[inv] = u_cur
                floor = max(floor, u_sbit.query_lt(step))
                if in_live_turn:
                    u_lbit = unrep_live_bit.get(inv)
                    if u_lbit is not None:
                        u_lcur = unrep_live_cursor[inv]
                        while (
                            u_lcur < len(u_list)
                            and u_list[u_lcur][0] <= raw_sec + _TURN_START_SKEW_SEC
                        ):
                            _, u_st, u_ky = u_list[u_lcur]
                            u_lbit.update(u_st, u_ky)
                            u_lcur += 1
                        unrep_live_cursor[inv] = u_lcur
                        floor = max(floor, u_lbit.query_lt(step))

        if key < floor:
            key = floor + key

        coords = coords_by_inv.get(inv)
        if coords and len(coords) > 1:
            if ended:
                t_bit = tx_tool_bit.get(inv)
                if t_bit is None:
                    t_bit = _StepMaxFenwick(coords)
                    tx_tool_bit[inv] = t_bit
                t_bit.update(step, key)
            else:
                l_bit = tx_llm_bit.get(inv)
                if l_bit is None:
                    l_bit = _StepMaxFenwick(coords)
                    tx_llm_bit[inv] = l_bit
                l_bit.update(step, key)
        placed.append((key, row))

    return [row for _, row in sorted(placed, key=lambda item: item[0])]


class _Group:
    """Rows of one session from spool envelopes, kept in timeline order."""

    def __init__(self) -> None:
        self.items: list[tuple[tuple[float, str, int], dict[str, Any]]] = []
        self.activity = -math.inf
        self.paths: set[str] = set()

    def add(self, key: tuple[float, str, int], row: dict[str, Any], path: str) -> None:
        self.items.append((key, row))
        self.activity = max(self.activity, key[0])
        self.paths.add(path)

    def rows(self) -> list[dict[str, Any]]:
        return _timeline(self.items)


class _StateInfo:
    def __init__(
        self,
        session_id: str,
        state_file: Path,
        transcript: Path | None,
        updated_at: float,
        dry_run: bool | None = None,
    ) -> None:
        self.session_id = session_id
        self.state_file = state_file
        self.transcript = transcript
        self.updated_at = updated_at
        # The dry_run setting of the last turn the hook saved (None if unknown).
        self.dry_run = dry_run


class _Selection:
    def __init__(
        self,
        session_id: str | None,
        kind: str,
        paths: list[str],
        rows: list[dict[str, Any]],
        warnings: list[str],
        *,
        known: frozenset[str] = frozenset(),
        baseline: frozenset[Any] | None = None,
        epoch: int = 0,
        hidden: int = 0,
    ) -> None:
        self.session_id = session_id
        self.kind = kind
        self.paths = paths
        self.rows = rows
        self.warnings = warnings
        # Every session that has rows right now (tail uses the first poll's).
        self.known_sessions = known
        # Keys of this session's rows that existed when tail started, if known.
        self.baseline = baseline
        # How often the transcript the rows were built from started over (0 for
        # spool rows): rows of a later epoch are new even when their ids repeat.
        self.epoch = epoch
        # How many provisional rows were left out because their transcript row is there.
        self.hidden = hidden


class _EnvelopeSnapshot:
    def __init__(self, rows: list[dict[str, Any]], fallback: float) -> None:
        self.rows = rows
        self.fallback = fallback


class _ViewOptions:
    def __init__(self, **fields: Any) -> None:
        self.source: str = fields["source"]
        self.transcript: Path | None = fields["transcript"]
        self.session: str | None = fields["session"]
        self.event_types: frozenset[str] | None = fields["event_types"]
        self.limit: int = fields["limit"]
        self.mode: str = fields["mode"]
        self.config_mode: str = fields["config_mode"]
        self.mode_flag: str | None = fields["mode_flag"]


def _view_options(args: Any, cfg: Any, default_limit: int) -> _ViewOptions:
    source = getattr(args, "source", None) or "auto"
    if source not in _SOURCES:
        raise ValueError(f"--source must be one of: {', '.join(_SOURCES)}")
    transcript: Path | None = None
    raw_transcript = getattr(args, "transcript", None)
    if raw_transcript is not None:
        text = str(raw_transcript).strip()
        if not text:
            raise ValueError("--transcript must not be empty")
        if source != "auto":
            raise ValueError("--transcript cannot be combined with --source")
        transcript = _expand_user(text)
    session = getattr(args, "session", None)
    if session is not None:
        session = str(session).strip()
        if not session:
            raise ValueError("--session must not be empty")
    event_types: frozenset[str] | None = None
    raw_types = getattr(args, "event_type", None)
    if raw_types is not None:
        names: set[str] = set()
        for raw in raw_types:
            for part in str(raw).split(","):
                name = part.strip().upper()
                if not name:
                    continue
                if not _EVENT_TYPE_RE.fullmatch(name):
                    raise ValueError(f"Invalid --event-type value: {_disp(part.strip())!r}")
                names.add(name)
        if not names:
            raise ValueError("--event-type must name at least one event type")
        event_types = frozenset(names)
    limit = getattr(args, "limit", None)
    if limit is None:
        limit = default_limit
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        raise ValueError("--limit must be an integer >= 0")
    # Same rule as the writer: only "metadata_only" filters payloads.
    configured = getattr(cfg, "privacy_mode", None)
    config_mode = "metadata_only" if configured == "metadata_only" else "full"
    mode_flag = getattr(args, "privacy_mode", None)
    if mode_flag is not None and mode_flag not in ("full", "metadata_only"):
        raise ValueError("--privacy-mode must be full or metadata_only")
    return _ViewOptions(
        source=source,
        transcript=transcript,
        session=session,
        event_types=event_types,
        limit=limit,
        mode=mode_flag or config_mode,
        config_mode=config_mode,
        mode_flag=mode_flag,
    )


def _row_epoch(schema_mod: Any, row: Mapping[str, Any], fallback: float) -> float:
    ts = row.get("timestamp")
    if isinstance(ts, str):
        parsed = schema_mod.parse_iso_timestamp(ts)
        if parsed is not None:
            try:
                value = parsed.timestamp()
            except (OverflowError, OSError, ValueError):
                return fallback
            if math.isfinite(value):
                return value
    return fallback


def _group_rows(
    groups: dict[str, _Group], rows: list[dict[str, Any]], fallback: float, name: str, path: str
) -> None:
    schema_mod = _require("schema")
    for idx, row in enumerate(rows):
        sid = row.get("session_id")
        sid = sid if isinstance(sid, str) else ""
        group = groups.get(sid)
        if group is None:
            group = groups[sid] = _Group()
        group.add((_row_epoch(schema_mod, row, fallback), name, idx), row, path)


def _envelope_fallback_epoch(doc: Mapping[str, Any], st: os.stat_result) -> float:
    enqueued = _finite_float(doc.get("enqueued_at"))
    return enqueued if enqueued is not None else float(st.st_mtime)


def _state_info(doc: Any, path: Path, name: str, st: os.stat_result) -> _StateInfo:
    if not isinstance(doc, dict):
        raise ValueError("state file is not a JSON object")
    conv = doc.get("conversation_id")
    if not isinstance(conv, str) or not conv:
        raise ValueError("state file has no conversation_id")
    match = _STATE_FILE_RE.fullmatch(name)
    try:
        digest = hashlib.sha256(conv.encode("utf-8")).hexdigest()[:24]
    except UnicodeEncodeError:
        digest = ""
    if match is None or digest != match.group(1):
        raise ValueError("conversation_id does not match the file name")
    updated_at = _finite_float(doc.get("updated_at"))
    raw_path = doc.get("transcript_path")
    transcript = Path(raw_path) if isinstance(raw_path, str) and os.path.isabs(raw_path) else None
    dry_run = doc.get("dry_run")
    return _StateInfo(
        conv,
        path,
        transcript,
        updated_at if updated_at is not None else float(st.st_mtime),
        dry_run if isinstance(dry_run, bool) else None,
    )


def _has_unexpanded_tilde(path: str | os.PathLike[str]) -> bool:
    return os.fspath(path).lstrip().startswith("~")


def _dot_tilde_path(raw: str | os.PathLike[str]) -> str | None:
    """`raw` taken against the current directory if it is ./~name, else None.

    pathlib drops a leading ./ (.\\ on Windows), which would turn ./~name into
    ~name, a path in a home directory. The rest is joined to os.getcwd() as
    given, never normalized, so the system resolves a ".." after a link or a
    missing directory, as it does in ./name/../x. A path that cannot be taken
    against the current directory (it holds a NUL byte, or os.getcwd() gives no
    full path, as when the current directory is gone) is returned in its ~ form,
    so it still reads as a `~` that cannot be expanded.
    """
    if _has_unexpanded_tilde(raw):
        return None
    pure = PureWindowsPath if os.name == "nt" else PurePosixPath
    shortened = os.fspath(pure(raw))
    if not _has_unexpanded_tilde(shortened):
        return None
    if "\x00" not in os.fspath(raw):
        try:
            cwd = os.getcwd()
        except (OSError, ValueError):
            cwd = ""
        if "\x00" not in cwd and pure(cwd).is_absolute():
            # "./" keeps a first part such as "~:x" from reading as a drive.
            return os.fspath(pure(cwd) / f"./{shortened}")
    return shortened


def _expand_user(raw: str) -> Path:
    """Expands a leading ~ the way the plugin config does (HOME, then USERPROFILE).

    Raises ValueError when the ~ cannot be expanded, so that the path is never
    read relative to the current directory instead. A ./~name path names ~name
    in the current directory, so it is taken against that directory (see
    _dot_tilde_path()), with or without config.py, and refused when it cannot
    be.
    """
    anchored = _dot_tilde_path(raw)
    if anchored is not None:
        if _has_unexpanded_tilde(anchored):
            raise ValueError(f"Cannot resolve {_disp(raw)} against the current directory")
        return Path(anchored)
    config_mod = _import_sibling("config")
    expand = getattr(config_mod, "expand_home_path", None) or getattr(
        config_mod, "_expand_path", None
    )
    if not callable(expand):
        if _has_unexpanded_tilde(raw):
            raise ValueError(f"Cannot expand ~ in {_disp(raw)}: config.py is missing")
        return Path(raw)
    try:
        expanded = expand(raw, os.environ)
    except (RuntimeError, KeyError, OSError) as exc:
        raise ValueError(f"Cannot expand ~ in {_disp(raw)}: {_disp(exc)}") from exc
    if _has_unexpanded_tilde(expanded):
        raise ValueError(f"Cannot expand ~ in {_disp(raw)}: home directory not found")
    return Path(expanded)


def _dir_problem(path: Path, *, chain: bool = True) -> str | None:
    """Why a spool or state directory is unsafe to read from, or None.

    The directory itself must be a real directory owned by the user. With
    `chain`, so must every directory between it and the home or temp directory
    that holds it, and a link further up must pass _is_system_link(). Missing
    directories are left to the caller.
    """
    target = _norm(path)
    comps = _components(path) if chain else [os.fspath(path)]
    anchors = _anchor_dirs() if chain else frozenset()
    holders = [a for a in anchors if target == a or target.startswith(a + os.sep)]
    boundary = max(holders, key=len) if holders else None
    euid = _euid()
    for comp in comps:
        key = _norm(comp)
        strict = key == target or (boundary is not None and key.startswith(boundary + os.sep))
        try:
            st = os.lstat(comp)
        except (FileNotFoundError, NotADirectoryError):
            return None
        if _stat_is_link(st):
            if strict or not _is_system_link(key, st, anchors):
                return f"symlink or junction in path: {_disp(comp)}"
            continue
        if not strict:
            continue
        if not stat.S_ISDIR(st.st_mode):
            return f"{_disp(comp)} is not a directory"
        if euid is not None and st.st_uid != euid:
            return f"{_disp(comp)} is owned by uid {st.st_uid}, expected {euid}"
    return None


def _dir_is_safe(path: Path, label: str, warnings: list[str], *, chain: bool = True) -> bool:
    try:
        problem = _dir_problem(path, chain=chain)
    except (OSError, ValueError) as exc:
        warnings.append(f"Skipped unreadable {label} directory {_disp(path)}: {_disp(exc)}")
        return False
    if problem is not None:
        warnings.append(f"Skipped {label} directory {_disp(path)}: {problem}")
        return False
    return True


def _default_spool_root() -> Path:
    """The spool dir resolve_config() picks when none is configured.

    Unlike spool._spool_root(), never calls tempfile.gettempdir(), whose first
    call in a process creates and deletes a file.
    """
    default_dir = getattr(_require("config"), "_default_base_data_dir", None)
    if not callable(default_dir):
        raise ValueError("config.py cannot tell the default spool directory")
    return Path(default_dir(os.environ)) / "spool"


def _baseline_size(path: Path) -> tuple[int | None, int, str | None] | None:
    """(inode, size, digest) of a transcript now, (None, 0, None) if missing, None if unknown.

    The digest only covers sampled windows, so recording the transcript of every
    session when tail starts stays cheap however long they are.
    """
    try:
        fd, st = _open_regular(path, check_owner=False, check_ancestors=True)
    except (FileNotFoundError, NotADirectoryError):
        return (None, 0, None)
    except (OSError, ValueError):
        return None
    try:
        size = int(st.st_size)
        digest = _prefix_digest(fd, size, full_limit=0)
    except OSError:
        return None
    finally:
        os.close(fd)
    return None if digest is None else (int(st.st_ino), size, digest)


class _SourceReader:
    """Finds the selected session's rows; caches unchanged files across tail polls.

    With `track_baseline`, the first read also records which rows (spool) and
    how many transcript bytes (hook state) every session had, so that `tail`
    can tell those rows from ones added later when it switches sessions.
    """

    def __init__(self, cfg: Any, opts: _ViewOptions, *, track_baseline: bool = False) -> None:
        self.cfg = cfg
        self.opts = opts
        # One config for every row built, so that cursors can keep their rows.
        self._view_cfg = _PrivacyOverride(cfg, opts.mode)
        self._envelopes: dict[str, tuple[tuple[int, int, int], Any]] = {}
        self._states: dict[str, tuple[tuple[int, int, int], Any]] = {}
        self._cursors: dict[str, _TranscriptCursor] = {}
        # The one cursor that keeps its steps. The others stay, without steps, for
        # the whole run: each remembers how often its transcript started over
        # while tail followed other sessions.
        self._active: _TranscriptCursor | None = None
        self._explicit: Any = None
        # Signature of the --transcript file when it was last read whole.
        self._explicit_sig: tuple[int, int, int] | None = None
        self._explicit_conv: str | None = None
        self._track = track_baseline
        self._first = True
        self._baseline_keys: dict[str, frozenset[Any]] = {}
        self._baseline_sizes: dict[str, tuple[int | None, int, str | None] | None] = {}

    def _activate(self, cursor: _TranscriptCursor | None) -> None:
        """Makes `cursor` the only one whose steps stay in memory."""
        if self._active is not None and self._active is not cursor:
            self._active.release()
        self._active = cursor

    def collect(self, preferred: str | None = None) -> _Selection:
        if self.opts.transcript is not None:
            selection = self._collect_explicit(preferred)
        else:
            selection = self._collect_discovered(preferred)
        self._first = False
        return selection

    def _record_baseline(
        self, spools: tuple[dict[str, _Group], ...], states: dict[str, _StateInfo]
    ) -> None:
        keys: dict[str, set[Any]] = {}
        for groups in spools:
            for sid, group in groups.items():
                keys.setdefault(sid, set()).update(
                    (_SeenRows.row_sig(row), _row_key(row)) for _, row in group.items
                )
        self._baseline_keys = {sid: frozenset(found) for sid, found in keys.items()}
        self._baseline_sizes = {
            str(info.transcript): _baseline_size(info.transcript)
            for info in states.values()
            if info.transcript is not None
        }

    def _spool_selection(
        self,
        session: str,
        kind: str,
        group: _Group,
        warnings: list[str],
        known: frozenset[str],
    ) -> _Selection:
        baseline = self._baseline_keys.get(session, frozenset()) if self._track else None
        rows = group.rows()
        return _Selection(
            session,
            kind,
            sorted(group.paths),
            rows,
            warnings,
            known=known,
            baseline=baseline,
            hidden=len(group.items) - len(rows),
        )

    # -- --transcript FILE -----------------------------------------------------

    def _load_explicit(self, path: Path, warnings: list[str]) -> None:
        _check_explicit_file(path)
        data, st = _read_whole(
            path,
            max_bytes=_MAX_TRANSCRIPT_BYTES,
            check_owner=False,
            label="Transcript",
            check_ancestors=True,
        )
        self._explicit_sig = _signature(st)
        envelope = _envelope_or_none(data)
        if envelope is not None:
            rows = [row for row in envelope["rows"] if isinstance(row, dict)]
            self._explicit = _EnvelopeSnapshot(rows, _envelope_fallback_epoch(envelope, st))
        elif isinstance(self._explicit, _EnvelopeSnapshot):
            # Most likely read while it was being rewritten: keep the last
            # complete copy, and read the file again once it changes.
            warnings.append(
                f"Spool envelope {_disp(path)} is incomplete or invalid right now; "
                "showing the last complete copy."
            )
        else:
            cursor = _TranscriptCursor(path)
            cursor.seed(data, st)
            self._explicit = cursor

    def _explicit_changed(self, path: Path, warnings: list[str]) -> bool:
        """Whether the --transcript file changed since it was last read whole."""
        try:
            return _signature(os.lstat(path)) != self._explicit_sig
        except OSError as exc:
            warnings.append(
                f"Could not check {_disp(path)} for changes: {_disp(exc)}; "
                "showing what was read before."
            )
            return False

    def _collect_explicit(self, preferred: str | None) -> _Selection:
        path = self.opts.transcript
        assert path is not None
        warnings: list[str] = []
        if self._explicit is None:
            self._load_explicit(path, warnings)
        else:
            current = self._explicit
            try:
                if isinstance(current, _TranscriptCursor) and current.confirmed:
                    # Also while it is empty, so that a file emptied and
                    # written again keeps its epoch.
                    current.poll()
                elif self._explicit_changed(path, warnings):
                    # An envelope, or a file without a complete step yet
                    # (maybe an envelope that was still being written): read
                    # it whole again.
                    self._load_explicit(path, warnings)
            except (OSError, ValueError) as exc:
                # Gone or unreadable for a moment: keep what was read before
                # and try again at the next poll.
                warnings.append(
                    f"Could not read {_disp(path)} again: {_disp(exc)}; "
                    "showing what was read before."
                )
        source = self._explicit
        if isinstance(source, _EnvelopeSnapshot):
            groups: dict[str, _Group] = {}
            _group_rows(groups, source.rows, source.fallback, "", str(path))
            if self._track and self._first:
                self._record_baseline((groups,), {})
            known = frozenset(groups)
            session = self.opts.session
            if session is None:
                if not groups:
                    return _Selection(None, "envelope", [str(path)], [], warnings, known=known)
                session = max(groups, key=lambda sid: (groups[sid].activity, sid == preferred, sid))
            group = groups.get(session)
            if group is None:
                return _Selection(session, "envelope", [str(path)], [], warnings, known=known)
            return self._spool_selection(session, "envelope", group, warnings, known)
        if self._track and not source.confirmed:
            # No step yet, maybe an envelope still being written: wait for it
            # rather than take a session from where the file is.
            return _Selection(None, "none", [str(path)], [], warnings)
        if self._explicit_conv is None:
            self._explicit_conv = infer_conversation_id(path)
        conv = self._explicit_conv
        known = frozenset({conv})
        if self.opts.session is not None and self.opts.session != conv:
            warnings.append(
                f"Transcript {_disp(path)} belongs to session {_disp(conv)}, "
                f"not {_disp(self.opts.session)}."
            )
            return _Selection(
                self.opts.session, "transcript", [str(path)], [], warnings, known=known
            )
        rows = source.rows_for(conv, self._view_cfg)
        return _Selection(
            conv, "transcript", [str(path)], rows, warnings, known=known, epoch=source.epoch
        )

    # -- discovered sources ------------------------------------------------------

    def _spool_root(self, spool_mod: Any, warnings: list[str]) -> Path | None:
        try:
            if str(getattr(self.cfg, "spool_dir", "") or "").strip():
                root = Path(spool_mod._spool_root(self.cfg))
            else:
                root = _default_spool_root()
            if _has_unexpanded_tilde(root):
                # Never read a spool dir relative to the current directory.
                raise ValueError(f"Cannot expand ~ in {_disp(root)}: home directory not found")
            return root
        except (RuntimeError, KeyError, OSError, ValueError) as exc:
            warnings.append(f"Skipped spool directory: {_disp(exc)}")
            return None

    def _collect_discovered(self, preferred: str | None) -> _Selection:
        warnings: list[str] = []
        visited: set[str] = set()
        source = self.opts.source
        dry: dict[str, _Group] = {}
        live: dict[str, _Group] = {}
        states: dict[str, _StateInfo] = {}
        if source != "state":
            spool_mod = _require("spool")
            root = self._spool_root(spool_mod, warnings)
            if root is not None and _dir_is_safe(root, "spool", warnings):
                if source in ("auto", "dry-run"):
                    dry_root = root / spool_mod.DRY_RUN_DIRNAME
                    dry = self._scan_spool_dir(dry_root, warnings, visited)
                if source in ("auto", "spool"):
                    live = self._scan_spool_dir(root, warnings, visited)
        if source in ("auto", "state"):
            states = self._scan_states(warnings, visited)
        self._envelopes = {k: v for k, v in self._envelopes.items() if k in visited}
        self._states = {k: v for k, v in self._states.items() if k in visited}
        if self._track and self._first:
            self._record_baseline((dry, live), states)

        activity: dict[str, float] = {}
        for groups in (dry, live):
            for sid, group in groups.items():
                activity[sid] = max(activity.get(sid, -math.inf), group.activity)
        for sid, info in states.items():
            activity[sid] = max(activity.get(sid, -math.inf), info.updated_at)
        known = frozenset(activity)
        session = self.opts.session
        if session is None:
            if not activity:
                self._activate(None)
                return _Selection(None, "none", [], [], warnings, known=known)
            session = max(activity, key=lambda sid: (activity[sid], sid == preferred, sid))

        dry_group, live_group, info = dry.get(session), live.get(session), states.get(session)
        live_newer = live_group is not None and (
            dry_group is None or live_group.activity > dry_group.activity
        )
        # Dry-run rows are exactly what the plugin would insert, so they win unless
        # the session has gone live since: it has newer live rows, or the hook saved
        # a live (dry_run=false) turn after the last dry-run row. The hook state's
        # transcript holds the whole session, while live pending rows only hold
        # what has not been flushed yet.
        dry_stale = dry_group is not None and (
            live_newer
            or (
                info is not None
                and info.dry_run is False
                and info.updated_at > dry_group.activity
            )
        )
        if dry_group is not None and not dry_stale:
            self._activate(None)
            return self._spool_selection(session, "dry_run_spool", dry_group, warnings, known)
        rows: list[dict[str, Any]] = []
        baseline: frozenset[Any] | None = None
        epoch = 0
        if info is not None and info.transcript is not None:
            try:
                rows, baseline, epoch = self._state_rows(info)
            except (OSError, ValueError) as exc:
                warnings.append(
                    f"Could not read the transcript for session {_disp(session)}: {_disp(exc)}"
                )
                rows, baseline = [], None
                # The cursor still counts how often the transcript started
                # over: report that, not 0.
                cursor = self._cursors.get(str(info.transcript))
                epoch = cursor.epoch if cursor is not None else 0
            if rows:
                if live_group is not None or info.dry_run is False:
                    warnings.append(
                        f"Rows for session {_disp(session)} were rebuilt from its transcript; "
                        "their trace, span, and invocation ids can differ from the rows the "
                        "plugin sends to BigQuery, and a model call has a latency_ms only "
                        "when its transcript step gives one."
                    )
                paths = [str(info.transcript), str(info.state_file)]
                return _Selection(
                    session,
                    "state",
                    paths,
                    rows,
                    warnings,
                    known=known,
                    baseline=baseline,
                    epoch=epoch,
                )
        else:
            self._activate(None)
        if live_group is not None and live_newer:
            # Shown instead of the transcript: drop its steps from memory.
            self._activate(None)
            return self._spool_selection(session, "spool", live_group, warnings, known)
        if dry_group is not None:
            # These rows are stale (fresh ones were returned above) and no live
            # rows are newer, so the hook state saved a live turn after them:
            # fall back to that state.
            warnings.append(
                f"Not showing the older dry-run rows of session {_disp(session)}: the session "
                "switched to live inserts after they were written (--source dry-run shows "
                "them)."
            )
        if info is not None:
            if info.transcript is None:
                warnings.append(
                    f"Hook state for session {_disp(session)} records no transcript path "
                    "(metadata_only state keeps only a path hash); pass --transcript FILE "
                    "to preview its transcript."
                )
                paths = [str(info.state_file)]
            else:
                paths = [str(info.transcript), str(info.state_file)]
            return _Selection(
                session,
                "state",
                paths,
                rows,
                warnings,
                known=known,
                baseline=baseline,
                epoch=epoch,
            )
        return _Selection(session, "none", [], [], warnings, known=known)

    def _state_rows(
        self, info: _StateInfo
    ) -> tuple[list[dict[str, Any]], frozenset[Any] | None, int]:
        """Rows of the session's transcript, the keys of its baseline rows, its epoch."""
        assert info.transcript is not None
        key = str(info.transcript)
        cursor = self._cursors.get(key)
        if cursor is None:
            # A transcript first read after tail started splits its steps at the
            # size recorded then.
            baseline = self._baseline_sizes.get(key) if self._track and not self._first else None
            cursor = self._cursors[key] = _TranscriptCursor(info.transcript, baseline=baseline)
        self._activate(cursor)
        cursor.poll()
        rows = cursor.rows_for(info.session_id, self._view_cfg)
        return rows, cursor.baseline_keys(info.session_id, self._view_cfg), cursor.epoch

    def _scan_spool_dir(
        self, base: Path, warnings: list[str], visited: set[str]
    ) -> dict[str, _Group]:
        groups: dict[str, _Group] = {}
        if not _dir_is_safe(base, "spool", warnings, chain=False):
            return groups
        spool_mod = _require("spool")
        try:
            with spool_mod.open_dir_entries(base) as entries:
                dests = [
                    (
                        entry.name,
                        Path(entry.path),
                        entry.is_symlink(),
                        entry.is_dir(follow_symlinks=False),
                    )
                    for entry in entries
                    if entry.name.startswith("dest-")
                ]
        except OSError as exc:
            warnings.append(f"Skipped unreadable spool directory {_disp(base)}: {_disp(exc)}")
            return groups
        dests.sort(key=lambda item: item[0])
        for _, dest, is_link, is_dir in dests:
            # Directory entries report a Windows junction as neither a symlink
            # nor a directory, so ask lstat() as well.
            try:
                is_link = is_link or _is_link_or_junction(dest)
            except OSError as exc:
                warnings.append(f"Skipped unreadable spool directory {_disp(dest)}: {_disp(exc)}")
                continue
            if is_link:
                warnings.append(f"Skipped symlink or junction: {_disp(dest)}")
                continue
            if not is_dir or not _dir_is_safe(dest, "spool", warnings, chain=False):
                continue
            try:
                files = spool_mod.list_pending_files(dest)
            except OSError as exc:
                warnings.append(f"Skipped unreadable spool directory {_disp(dest)}: {_disp(exc)}")
                continue
            for fpath in files:
                loaded = self._load_envelope(fpath, visited)
                if loaded is None:
                    continue
                rows, fallback, warning = loaded
                if warning:
                    warnings.append(warning)
                    continue
                _group_rows(groups, rows, fallback, fpath.name, str(dest))
        return groups

    def _load_envelope(self, path: Path, visited: set[str]) -> Any:
        key = str(path)
        visited.add(key)
        try:
            signature = _signature(os.lstat(path))
        except FileNotFoundError:
            return None  # Drained between listing and reading.
        except OSError as exc:
            return [], 0.0, f"Skipped unreadable spool file {_disp(path)}: {_disp(exc)}"
        cached = self._envelopes.get(key)
        if cached is not None and cached[0] == signature:
            return cached[1]
        try:
            data, st = _read_whole(
                path, max_bytes=_MAX_ENVELOPE_BYTES, check_owner=True, label="Spool file"
            )
            doc = json.loads(data.decode("utf-8-sig"))
            if not isinstance(doc, dict) or not isinstance(doc.get("rows"), list):
                raise ValueError("not a spool envelope (no rows list)")
            rows = [row for row in doc["rows"] if isinstance(row, dict)]
            result: Any = (rows, _envelope_fallback_epoch(doc, st), None)
        except FileNotFoundError:
            self._envelopes.pop(key, None)
            return None
        except (OSError, ValueError, RecursionError) as exc:
            result = ([], 0.0, f"Skipped unreadable spool file {_disp(path)}: {_disp(exc)}")
        self._envelopes[key] = (signature, result)
        return result

    def _scan_states(self, warnings: list[str], visited: set[str]) -> dict[str, _StateInfo]:
        infos: dict[str, _StateInfo] = {}
        raw_dir = str(getattr(self.cfg, "state_dir", "") or "").strip()
        if not raw_dir:
            return infos
        try:
            state_dir = _expand_user(raw_dir)
        except ValueError as exc:
            warnings.append(f"Skipped state directory: {_disp(exc)}")
            return infos
        if not _dir_is_safe(state_dir, "state", warnings):
            return infos
        try:
            with _require("spool").open_dir_entries(state_dir) as entries:
                found = [
                    (entry.name, Path(entry.path), entry.is_symlink())
                    for entry in entries
                    if _STATE_FILE_RE.fullmatch(entry.name)
                ]
        except OSError as exc:
            warnings.append(f"Skipped unreadable state directory {_disp(state_dir)}: {_disp(exc)}")
            return infos
        found.sort(key=lambda item: item[0])
        for name, path, is_link in found:
            if is_link:
                warnings.append(f"Skipped symlink or junction: {_disp(path)}")
                continue
            info, warning = self._load_state(path, name, visited)
            if warning:
                warnings.append(warning)
            if info is not None:
                infos[info.session_id] = info
        return infos

    def _load_state(self, path: Path, name: str, visited: set[str]) -> Any:
        key = str(path)
        visited.add(key)
        try:
            signature = _signature(os.lstat(path))
        except FileNotFoundError:
            return None, None
        except OSError as exc:
            return None, f"Skipped unreadable state file {_disp(path)}: {_disp(exc)}"
        cached = self._states.get(key)
        if cached is not None and cached[0] == signature:
            return cached[1]
        try:
            data, st = _read_whole(
                path, max_bytes=_MAX_STATE_BYTES, check_owner=True, label="State file"
            )
            doc = json.loads(data.decode("utf-8-sig"))
            result: Any = (_state_info(doc, path, name, st), None)
        except FileNotFoundError:
            self._states.pop(key, None)
            return None, None
        except (OSError, ValueError, RecursionError) as exc:
            result = (None, f"Skipped unreadable state file {_disp(path)}: {_disp(exc)}")
        self._states[key] = (signature, result)
        return result


# --- event views ------------------------------------------------------------------


def _matched_rows(
    rows: list[dict[str, Any]], event_types: frozenset[str] | None
) -> list[dict[str, Any]]:
    if event_types is None:
        return list(rows)
    return [row for row in rows if sanitize_terminal(row.get("event_type")).upper() in event_types]


def _row_key(row: Mapping[str, Any]) -> str:
    event_id = row.get("event_id")
    if isinstance(event_id, str) and event_id:
        return event_id
    try:
        blob = json.dumps(row, sort_keys=True, default=str, ensure_ascii=False)
    except (TypeError, ValueError, RecursionError):
        blob = repr(row)
    return "sha256:" + hashlib.sha256(blob.encode("utf-8", errors="replace")).hexdigest()


def _preview_source(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, dict):
        for key in _PREVIEW_KEYS:
            value = content.get(key)
            if isinstance(value, str) and value.strip():
                return value
    if isinstance(content, (dict, list)):
        if not content:
            return ""
        try:
            return json.dumps(
                content, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str
            )
        except (TypeError, ValueError, RecursionError):
            return ""
    return str(content)


def _scrub_keys(value: Any, is_sensitive: Any, mask: str, depth: int = 0) -> Any:
    """Copy of a JSON-like value with the values of credential-like keys masked."""
    if depth > _MAX_TREE_DEPTH:
        return None
    if isinstance(value, Mapping):
        scrubbed = {}
        for key, item in value.items():
            if is_sensitive(str(key)):
                scrubbed[key] = mask
            else:
                scrubbed[key] = _scrub_keys(item, is_sensitive, mask, depth + 1)
        return scrubbed
    if isinstance(value, (list, tuple)):
        return [_scrub_keys(item, is_sensitive, mask, depth + 1) for item in value]
    return value


def _stored_metadata_only(attrs: Mapping[str, Any], error: str | None) -> bool:
    """Whether a row was written with privacy_mode=metadata_only.

    fit_row_bytes() may replace oversized attributes with a truncated preview (or
    "{}"), which drops the privacy_mode key; then fall back to error text that
    metadata_only filtered, or to the top-level key in that preview.
    """
    if "privacy_mode" in attrs:
        return attrs.get("privacy_mode") == "metadata_only"
    if error is not None and _FILTERED_ERROR_RE.fullmatch(error):
        return True
    preview = attrs.get("preview")
    return (
        attrs.get("truncated") is True
        and isinstance(preview, str)
        and _require("batch_exporter")._preview_top_level_privacy_mode(preview) == "metadata_only"
    )


def _event_view(row: Mapping[str, Any], requested: str) -> tuple[dict[str, Any], bool]:
    """Display fields for one row; also returns whether it was stored metadata_only."""
    content = _parse_json_col(row.get("content"))
    attrs = _parse_json_col(row.get("attributes"))
    if not isinstance(attrs, dict):
        attrs = {}
    latency = _parse_json_col(row.get("latency_ms"))
    error = row.get("error_message")
    if not isinstance(error, str) or not error:
        error = None
    stored_meta = _stored_metadata_only(attrs, error)
    if requested == "metadata_only":
        if content is not None and not isinstance(content, dict):
            content = {"content": content}
        # Keep error text that metadata_only already filtered instead of
        # re-measuring the filtered text itself.
        kept_error = error if error is not None and _FILTERED_ERROR_RE.fullmatch(error) else None
        content, attrs, error = _require("sanitize").apply_privacy_mode(
            content, attrs, None if kept_error is not None else error, "metadata_only"
        )
        if kept_error is not None:
            error = kept_error
    # The plugin masks these values when it writes a row, but an envelope from
    # elsewhere may not have: mask them before any preview is built.
    sanitize_mod = _require("sanitize")
    content = _scrub_keys(content, sanitize_mod.is_sensitive_key, sanitize_mod.REDACTED)
    tool = _name(attrs.get("tool_name"))
    if tool is None and isinstance(content, dict):
        tool = _name(content.get("tool"))
    exit_code = _strict_int(attrs.get("exit_code"))
    if exit_code is None and isinstance(content, dict):
        exit_code = _strict_int(content.get("exit_code"))
    tokens: dict[str, int] = {}
    usage = attrs.get("usage_metadata")
    if isinstance(usage, dict):
        for key, _, usage_key in _TOKEN_FIELDS:
            value = _as_int(usage.get(usage_key))
            if value is not None:
                tokens[key] = value
    latency_view: dict[str, int] = {}
    if isinstance(latency, dict):
        for name, value in latency.items():
            number = _as_int(value)
            label = _clip(sanitize_terminal(name), _MAX_NAME_CHARS)
            if number is not None and label:
                latency_view[label] = number
    redaction = attrs.get("redaction")
    count = redaction.get("values") if isinstance(redaction, dict) else None
    redactions = count if _strict_int(count) is not None and count > 0 else 0
    content_keys: list[str] = []
    if isinstance(content, dict):
        labels = (_clip(sanitize_terminal(key), _MAX_NAME_CHARS) for key in content)
        content_keys = sorted({label for label in labels if label})
    effective = "metadata_only" if stored_meta or requested == "metadata_only" else "full"
    view = {
        "timestamp": _short(row.get("timestamp"), _MAX_ID_CHARS),
        "event_type": _short(row.get("event_type"), _MAX_NAME_CHARS),
        "event_id": _short(row.get("event_id"), _MAX_ID_CHARS),
        "session_id": _short(row.get("session_id"), _MAX_ID_CHARS),
        "invocation_id": _short(row.get("invocation_id"), _MAX_ID_CHARS),
        "trace_id": _short(row.get("trace_id"), _MAX_ID_CHARS),
        "span_id": _short(row.get("span_id"), _MAX_ID_CHARS),
        "parent_span_id": _short(row.get("parent_span_id"), _MAX_ID_CHARS),
        "agent": _short(row.get("agent"), _MAX_NAME_CHARS),
        "status": _short(row.get("status"), _MAX_NAME_CHARS),
        "privacy_mode": effective,
        "model": _name(attrs.get("model")),
        "tool": tool,
        "exit_code": exit_code,
        "tokens": tokens,
        "latency_ms": latency_view,
        "error_message": _redacted_display(error, _MAX_ERROR_CHARS) or None,
        "redactions": redactions,
        "is_truncated": row.get("is_truncated") is True,
        "provisional": attrs.get("transcript_pending") is True,
        "content_keys": content_keys,
        "preview": _redacted_display(_preview_source(content), _MAX_PREVIEW_CHARS),
    }
    return view, stored_meta


def _mode_warnings(opts: _ViewOptions, has_stored_meta: bool) -> list[str]:
    warnings: list[str] = []
    if opts.mode_flag == "full" and opts.config_mode == "metadata_only":
        warnings.append(_OVERRIDE_WARNING)
    if opts.mode == "full" and has_stored_meta:
        warnings.append(_STORED_META_WARNING)
    return warnings


# The settings a config file can hold; kept in sync with config.KNOWN_SETTING_NAMES
# for fallback resolution when config.py is unavailable.
_SETTING_NAMES = frozenset({
    "access_token_command",
    "agy_project",
    "allow_workspace_destination_override",
    "auto_create_table",
    "batch_size",
    "dataset",
    "defaults",
    "dry_run",
    "enabled",
    "gcp_project",
    "http_endpoint",
    "http_timeout_s",
    "load_job_interval_s",
    "load_job_max_bytes",
    "load_job_project",
    "location",
    "max_batch_bytes",
    "max_retry_age_s",
    "max_row_bytes",
    "partition_expiration_days",
    "privacy_mode",
    "projects",
    "record_hostname",
    "spool_dir",
    "state_dir",
    "table",
    "tags",
    "transport",
    "user_id",
    "version",
})
_KEY_WARNING_RE = re.compile(
    r"(Ignored (?:\w+ workspace-local key|unknown (?:global config key|key in (?:global:(?:defaults|project)|config))): )(.*)",
    re.DOTALL,
)


def _redact_config_warning(warning: str, *, config_name: str | None = None) -> str:
    """Redacts unknown config key names and custom config file names."""
    config_mod = _import_sibling("config")
    helper = getattr(config_mod, "redact_config_warning", None) if config_mod is not None else None
    if callable(helper):
        return str(helper(warning, config_name=config_name))
    key = _KEY_WARNING_RE.fullmatch(warning)
    if key is not None:
        if key.group(2) not in _SETTING_NAMES:
            return f"{key.group(1)}[REDACTED] (see status)"
        return warning
    if config_name and config_name != "bqaa.json":
        return re.sub(rf"(config file:? ){re.escape(config_name)}", r"\1(custom path)", warning)
    return warning


def _config_warnings(cfg: Any) -> list[str]:
    """Problems found while loading the config, with unknown keys and custom paths redacted."""
    raw = getattr(cfg, "warnings", None)
    if not isinstance(raw, (list, tuple)) or not raw:
        return []
    raw_cfg_path = getattr(cfg, "config_path", None)
    cfg_path_text = (
        os.fspath(raw_cfg_path)
        if isinstance(raw_cfg_path, (str, os.PathLike))
        else ""
    )
    config_name = (
        os.path.basename(cfg_path_text.replace("\\", "/")) or None
        if cfg_path_text
        else None
    )
    found: list[str] = []
    for item in raw:
        redacted = _redact_config_warning(str(item), config_name=config_name)
        text = _redacted_display(redacted, _MAX_WARNING_CHARS)
        if text and text not in found:
            found.append(text)
    return found


def _event_lines(event: Mapping[str, Any], requested: str) -> list[str]:
    head = [f"#{event['index']}", event.get("timestamp") or "-", event.get("event_type") or "-"]
    if event.get("status"):
        head.append(f"status={event['status']}")
    if event.get("trace_id"):
        head.append(f"trace_id={event['trace_id']}")
    lines = [" ".join(head)]
    detail: list[str] = []
    for key in ("model", "tool"):
        if event.get(key):
            detail.append(f"{key}={event[key]}")
    if event.get("exit_code") is not None:
        detail.append(f"exit_code={event['exit_code']}")
    tokens = event.get("tokens") or {}
    if tokens:
        detail.append(
            "tokens: "
            + " ".join(f"{label}={tokens[key]}" for key, label, _ in _TOKEN_FIELDS if key in tokens)
        )
    latency = event.get("latency_ms") or {}
    if latency:
        parts = []
        for name, value in latency.items():
            label = name[:-3] if name.endswith("_ms") and len(name) > 3 else name
            parts.append(f"{label}={value}ms")
        detail.append("latency: " + " ".join(parts))
    if event.get("redactions"):
        detail.append(f"redactions={event['redactions']}")
    if event.get("is_truncated"):
        detail.append("truncated=yes")
    if event.get("provisional"):
        detail.append("provisional=yes")
    if event.get("privacy_mode") and event["privacy_mode"] != requested:
        detail.append(f"privacy_mode={event['privacy_mode']}")
    if detail:
        lines.append("   " + " ".join(detail))
    if event.get("error_message"):
        lines.append(f"   error: {event['error_message']}")
    if event.get("preview"):
        lines.append(f"   preview: {event['preview']}")
    return lines


# --- output -------------------------------------------------------------------------


def _write_line(text: str, stream: Any = None) -> None:
    stream = sys.stdout if stream is None else stream
    line = text + "\n"
    try:
        stream.write(line)
    except UnicodeEncodeError:
        encoding = getattr(stream, "encoding", None) or "ascii"
        try:
            line = line.encode(encoding, errors="replace").decode(encoding, errors="replace")
        except LookupError:
            line = line.encode("ascii", errors="replace").decode("ascii")
        stream.write(line)


def _write_err(text: str) -> None:
    _write_line(_strip_unsafe(text), sys.stderr)
    sys.stderr.flush()


def _silence_stdout() -> None:
    """Points stdout at the null device after a closed pipe so exit stays quiet."""
    try:
        fd = sys.stdout.fileno()
    except (AttributeError, OSError, ValueError):
        return
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
    except OSError:
        return
    try:
        os.dup2(devnull, fd)
    except OSError:
        pass
    finally:
        os.close(devnull)


def _json_source(kind: str, paths: list[str]) -> dict[str, Any]:
    """The JSON `source` object; unlike sanitize_tree(), keeps the spaces in paths."""
    return {"kind": sanitize_terminal(kind), "paths": [_strip_unsafe(path) for path in paths]}


def _paths_suffix(paths: list[str]) -> str:
    if not paths:
        return ""
    more = f" +{len(paths) - 1} more" if len(paths) > 1 else ""
    return f" ({_disp(paths[0])}{more})"


def _inspect_lines(
    selection: _Selection,
    opts: _ViewOptions,
    events: list[dict[str, Any]],
    matched_count: int,
    warnings: list[str],
) -> list[str]:
    lines: list[str] = []
    if selection.session_id is None:
        lines.append("No local trace events found.")
    else:
        session = _short(selection.session_id, _MAX_ID_CHARS) or "(none)"
        hidden = ""
        if selection.hidden:
            plural = "" if selection.hidden == 1 else "s"
            hidden = f"{selection.hidden} provisional row{plural} hidden, "
        lines.append(
            f"Session: {session} ({len(events)} of {matched_count} matching events, "
            f"{len(selection.rows)} total, {hidden}privacy_mode={opts.mode})"
        )
        lines.append(f"Source: {selection.kind}{_paths_suffix(selection.paths)}")
        if not selection.rows:
            lines.append("No local trace events found.")
        elif not matched_count:
            lines.append("No events match the filters.")
        for event in events:
            lines.extend(_event_lines(event, opts.mode))
    lines.extend(f"warning: {_disp(warning)}" for warning in warnings)
    return lines


def run_inspect(args: Any, cfg: Any) -> int:
    """Prints the selected session as a timeline (or JSON); returns the exit code."""
    opts = _view_options(args, cfg, _DEFAULT_INSPECT_LIMIT)
    try:
        selection = _SourceReader(cfg, opts).collect()
        matched = _matched_rows(selection.rows, opts.event_types)
        first = max(0, len(matched) - opts.limit) if opts.limit > 0 else 0
        events: list[dict[str, Any]] = []
        has_stored_meta = False
        for offset, row in enumerate(matched[first:]):
            view, stored_meta = _event_view(row, opts.mode)
            has_stored_meta = has_stored_meta or stored_meta
            events.append({"index": first + offset + 1, **view})
        warnings = (
            _config_warnings(cfg) + selection.warnings + _mode_warnings(opts, has_stored_meta)
        )
        if bool(getattr(args, "json", False)):
            payload = {
                "action": "inspect",
                "ok": True,
                "session_id": selection.session_id,
                "privacy_mode": opts.mode,
                "config_privacy_mode": opts.config_mode,
                "total_events": len(selection.rows),
                "matched_events": len(matched),
                "event_count": len(events),
                "provisional_hidden": selection.hidden,
                "limit": opts.limit,
                "events": events,
                "warnings": warnings,
            }
            payload = sanitize_tree(payload)
            payload["source"] = _json_source(selection.kind, selection.paths)
            _write_line(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
        else:
            for line in _inspect_lines(selection, opts, events, len(matched), warnings):
                _write_line(_strip_unsafe(line))
        sys.stdout.flush()
    except BrokenPipeError:
        _silence_stdout()
        return 0
    except KeyboardInterrupt:
        return 130
    return 0


# --- tail -----------------------------------------------------------------------------


def _tail_bounds(args: Any) -> tuple[bool, float, float | None, int | None]:
    """Validates --once/--interval/--max-wait/--count before anything is read."""
    once = bool(getattr(args, "once", False))
    raw_interval = getattr(args, "interval", None)
    interval = 1.0 if raw_interval is None else _finite_float(raw_interval)
    if interval is None or not 0 < interval <= _MAX_INTERVAL_S:
        raise ValueError(
            "--interval must be a finite number of seconds greater than 0 and at most 3600"
        )
    max_wait: float | None = None
    raw_wait = getattr(args, "max_wait", None)
    if raw_wait is not None:
        max_wait = _finite_float(raw_wait)
        if max_wait is None or max_wait < 0:
            raise ValueError("--max-wait must be a finite number of seconds >= 0")
    count: int | None = None
    raw_count = getattr(args, "count", None)
    if raw_count is not None:
        if _strict_int(raw_count) is None or raw_count < 1:
            raise ValueError("--count must be an integer >= 1")
        count = raw_count
    if once and (max_wait is not None or count is not None):
        raise ValueError("--once cannot be combined with --max-wait or --count")
    return once, interval, max_wait, count


class _SeenRows:
    """Deduplicates `tail` rows across transcript epochs, spool calls, and source switches."""

    def __init__(self) -> None:
        self.tokens: set[tuple[Any, ...]] = set()
        self._spool_outcomes: dict[tuple[str, str], list[tuple[str, int | None, str, str]]] = {}
        self._pending_spool_bind: dict[tuple[str, str], list[tuple[str, int | None, str, str]]] = {}

    @staticmethod
    def is_spooled_kind(kind: str) -> bool:
        return kind in ("dry_run_spool", "spool", "envelope")

    @staticmethod
    def row_sig(row: Mapping[str, Any]) -> tuple[str, str, str, str, int | None]:
        raw_inv = row.get("invocation_id")
        inv = raw_inv if isinstance(raw_inv, str) else ""
        raw_span = row.get("span_id")
        span = raw_span if isinstance(raw_span, str) else ""
        raw_status = row.get("status")
        status = raw_status if isinstance(raw_status, str) else ""
        parsed_attrs = _parse_json_col(row.get("attributes"))
        attrs = parsed_attrs if isinstance(parsed_attrs, dict) else {}
        parsed_content = _parse_json_col(row.get("content"))
        content = parsed_content if isinstance(parsed_content, dict) else {}
        raw_cid = attrs.get("tool_call_id") or content.get("tool_call_id")
        cid = raw_cid if isinstance(raw_cid, str) else ""
        ec = _strict_int(attrs.get("exit_code"))
        if ec is None:
            ec = _strict_int(content.get("exit_code"))
        return (inv, span, cid, status, ec)

    @staticmethod
    def tx_baseline_key(
        row: Mapping[str, Any],
    ) -> tuple[tuple[str, str, str, int | None], str]:
        sig = _SeenRows.row_sig(row)
        return ((sig[0], sig[2], sig[3], sig[4]), _row_key(row))

    def token(
        self,
        sid: str,
        *,
        spooled: bool,
        epoch: int,
        sig: tuple[str, str, str, str, int | None],
        rk: str,
    ) -> tuple[Any, ...]:
        if spooled:
            return ("spool", sid, rk, sig)
        inv, _, cid, status, ec = sig
        return ("tx", sid, epoch, rk, (inv, cid, status, ec))

    @staticmethod
    def _is_synthetic_turn_inv(sid: str, inv: str) -> bool:
        prefix = f"{sid}:inv-"
        if not sid or not inv.startswith(prefix):
            return False
        suffix = inv[len(prefix) :]
        return suffix.isascii() and suffix.isdigit()

    @staticmethod
    def _outcomes_compatible(
        entry: tuple[str, int | None, str, str],
        *,
        sid: str = "",
        status: str,
        ec: int | None,
        cid: str,
        inv: str,
        allow_blank_state: bool = False,
    ) -> bool:
        e_status, e_ec, e_cid, e_inv = entry
        if e_cid and cid and e_cid != cid:
            return False
        if e_inv and inv and e_inv != inv:
            if _SeenRows._is_synthetic_turn_inv(sid, e_inv) == _SeenRows._is_synthetic_turn_inv(
                sid, inv
            ):
                return False
        if e_status == status and e_ec == ec:
            return True
        return bool(allow_blank_state and not status and ec is None)

    def mark(
        self,
        sid: str,
        *,
        spooled: bool,
        epoch: int,
        sig: tuple[str, str, str, str, int | None],
        rk: str,
    ) -> None:
        tok = self.token(sid, spooled=spooled, epoch=epoch, sig=sig, rk=rk)
        self.tokens.add(tok)
        inv, _, cid, status, ec = sig
        pair = (sid, rk)
        entry = (status, ec, cid, inv)
        if spooled:
            seen_list = self._spool_outcomes.setdefault(pair, [])
            if entry not in seen_list:
                seen_list.append(entry)
            pending = self._pending_spool_bind.get(pair)
            if pending:
                for idx_p, p_entry in enumerate(pending):
                    if self._outcomes_compatible(
                        p_entry, sid=sid, status=status, ec=ec, cid=cid, inv=inv
                    ):
                        pending.pop(idx_p)
                        break
        elif not any(
            self._outcomes_compatible(
                s_entry, sid=sid, status=status, ec=ec, cid=cid, inv=inv
            )
            for s_entry in self._spool_outcomes.get(pair, ())
        ):
            self._pending_spool_bind.setdefault(pair, []).append(entry)

    def check_or_mark(
        self,
        sid: str,
        *,
        spooled: bool,
        epoch: int,
        sig: tuple[str, str, str, str, int | None],
        rk: str,
    ) -> bool:
        """Returns True if already seen, else marks as seen and returns False."""
        tok = self.token(sid, spooled=spooled, epoch=epoch, sig=sig, rk=rk)
        if tok in self.tokens:
            return True
        inv, _, cid, status, ec = sig
        pair = (sid, rk)
        entry = (status, ec, cid, inv)
        if spooled:
            seen_list = self._spool_outcomes.setdefault(pair, [])
            pending = self._pending_spool_bind.get(pair)
            if pending:
                for idx_p, p_entry in enumerate(pending):
                    if self._outcomes_compatible(
                        p_entry, sid=sid, status=status, ec=ec, cid=cid, inv=inv
                    ):
                        pending.pop(idx_p)
                        if entry not in seen_list:
                            seen_list.append(entry)
                        self.tokens.add(tok)
                        return True
            if entry not in seen_list:
                seen_list.append(entry)
            self.tokens.add(tok)
            return False
        seen_entries = self._spool_outcomes.get(pair, ())
        if epoch == 0 and any(
            self._outcomes_compatible(
                s_entry,
                sid=sid,
                status=status,
                ec=ec,
                cid=cid,
                inv=inv,
                allow_blank_state=True,
            )
            for s_entry in seen_entries
        ):
            self.tokens.add(tok)
            return True
        if not any(
            self._outcomes_compatible(
                s_entry, sid=sid, status=status, ec=ec, cid=cid, inv=inv
            )
            for s_entry in seen_entries
        ):
            self._pending_spool_bind.setdefault(pair, []).append(entry)
        self.tokens.add(tok)
        return False


class _TailRun:
    """Output and counters for one `tail` run."""

    def __init__(
        self,
        opts: _ViewOptions,
        *,
        as_json: bool,
        once: bool,
        config_warnings: list[str] | None = None,
    ) -> None:
        self.opts = opts
        self.as_json = as_json
        self.once = once
        self.config_warnings = list(config_warnings or [])
        self.session_id: str | None = None
        self.source: dict[str, Any] = {"kind": "none", "paths": []}
        self.seen_sessions: set[str] = set()
        self._seen = _SeenRows()
        self.seen_keys: set[tuple[Any, ...]] = self._seen.tokens
        self.backlog_events = 0
        self.new_events = 0
        self.polls = 0
        self.stop_reason: str | None = None
        self.warnings: list[str] = []
        self._started = False
        self._known_at_start: frozenset[str] = frozenset()

    def warn(self, message: str) -> None:
        if message in self.warnings:
            return
        self.warnings.append(message)
        if not self.as_json:
            _write_err(f"warning: {_disp(message)}")

    def _header(self, selection: _Selection) -> None:
        if self.as_json:
            return
        if selection.session_id is None:
            _write_err(
                "No local trace events found."
                if self.once
                else "No local trace events found yet; waiting for new ones (Ctrl-C stops)."
            )
            return
        session = _short(selection.session_id, _MAX_ID_CHARS) or "(none)"
        verb = "Showing" if self.once else "Following"
        suffix = "" if self.once else "; press Ctrl-C to stop"
        _write_err(
            f"{verb} session {session} (source: {selection.kind}, "
            f"privacy_mode={self.opts.mode}){suffix}"
        )

    def _announce(self, selection: _Selection) -> None:
        if self.as_json:
            return
        if self.session_id is None:
            self._header(selection)
            return
        session = _short(selection.session_id, _MAX_ID_CHARS) or "(none)"
        _write_err(f"Switched to session {session} (source: {selection.kind})")

    def observe(self, selection: _Selection, count: int | None) -> None:
        initial = not self._started
        sid = selection.session_id
        if initial:
            self._started = True
            self._known_at_start = selection.known_sessions
            self._header(selection)
            for warning in self.config_warnings + _mode_warnings(self.opts, False):
                self.warn(warning)
        elif sid is not None and sid != self.session_id:
            self._announce(selection)
        for warning in selection.warnings:
            self.warn(warning)
        if sid is None:
            return
        self.source = {"kind": selection.kind, "paths": list(selection.paths)}
        self.session_id = sid
        matched = _matched_rows(selection.rows, self.opts.event_types)
        spooled = _SeenRows.is_spooled_kind(selection.kind)
        epoch = selection.epoch
        row_meta = [(_SeenRows.row_sig(row), _row_key(row)) for row in matched]
        if sid not in self.seen_sessions:
            self.seen_sessions.add(sid)
            # Rows that existed when tail started are context: show the last
            # --limit of them. Rows added since are new, so a session that starts
            # (or resumes) while tail runs reports them as new events.
            old: frozenset[Any] | None
            if initial:
                old = None
            elif sid in self._known_at_start:
                old = selection.baseline  # None when unknown: treat all as context.
            else:
                old = frozenset()
            context = [
                i
                for i, (sig_i, rk_i) in enumerate(row_meta)
                if old is None
                or (
                    (sig_i, rk_i) in old
                    if spooled
                    else ((sig_i[0], sig_i[2], sig_i[3], sig_i[4]), rk_i) in old
                )
            ]
            for i in context:
                sig_i, rk_i = row_meta[i]
                self._seen.mark(sid, spooled=spooled, epoch=epoch, sig=sig_i, rk=rk_i)
            if old:
                if spooled:
                    present_sigs = set(row_meta)
                    for b_item in old:
                        if (
                            b_item not in present_sigs
                            and isinstance(b_item, tuple)
                            and len(b_item) == 2
                        ):
                            self._seen.mark(
                                sid, spooled=True, epoch=epoch, sig=b_item[0], rk=b_item[1]
                            )
                else:
                    present_tx = {
                        ((s[0], s[2], s[3], s[4]), rk) for s, rk in row_meta
                    }
                    for b_item in old:
                        if (
                            b_item not in present_tx
                            and isinstance(b_item, tuple)
                            and len(b_item) == 2
                            and isinstance(b_item[0], tuple)
                            and len(b_item[0]) == 4
                            and isinstance(b_item[1], str)
                        ):
                            b_inv, b_cid, b_status, b_ec = b_item[0]
                            self._seen.mark(
                                sid,
                                spooled=False,
                                epoch=epoch,
                                sig=(b_inv, "", b_cid, b_status, b_ec),
                                rk=b_item[1],
                            )
            limit = self.opts.limit
            if limit > 0:
                for i in context[-limit:]:
                    self._emit(matched[i], i + 1, backlog=True)
        elif selection.baseline:
            # Rows that were there when tail started are never new, even when they
            # only show up later (older dry-run rows once live rows drain).
            for sig_i, rk_i in row_meta:
                if (
                    (sig_i, rk_i) in selection.baseline
                    if spooled
                    else ((sig_i[0], sig_i[2], sig_i[3], sig_i[4]), rk_i) in selection.baseline
                ):
                    self._seen.mark(sid, spooled=spooled, epoch=epoch, sig=sig_i, rk=rk_i)
        for idx, (row, (sig_i, rk_i)) in enumerate(zip(matched, row_meta), 1):
            if count is not None and self.new_events >= count:
                break
            if self._seen.check_or_mark(sid, spooled=spooled, epoch=epoch, sig=sig_i, rk=rk_i):
                continue
            self._emit(row, idx, backlog=False)

    def _emit(self, row: Mapping[str, Any], index: int, *, backlog: bool) -> None:
        view, stored_meta = _event_view(row, self.opts.mode)
        if stored_meta and self.opts.mode == "full":
            self.warn(_STORED_META_WARNING)
        event = {"index": index, **view}
        if self.as_json:
            _write_line(
                json.dumps(
                    sanitize_tree({"kind": "event", **event}),
                    sort_keys=True,
                    ensure_ascii=False,
                    separators=(",", ":"),
                )
            )
        else:
            for line in _event_lines(event, self.opts.mode):
                _write_line(_strip_unsafe(line))
        sys.stdout.flush()
        if backlog:
            self.backlog_events += 1
        else:
            self.new_events += 1

    def finish(self) -> None:
        total = self.backlog_events + self.new_events
        if self.as_json:
            summary = {
                "kind": "summary",
                "action": "tail",
                "ok": True,
                "session_id": self.session_id,
                "privacy_mode": self.opts.mode,
                "backlog_events": self.backlog_events,
                "new_events": self.new_events,
                "events_emitted": total,
                "polls": self.polls,
                "stop_reason": self.stop_reason,
                "warnings": self.warnings,
            }
            summary = sanitize_tree(summary)
            summary["source"] = _json_source(self.source["kind"], self.source["paths"])
            _write_line(
                json.dumps(summary, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
            )
            sys.stdout.flush()
        else:
            _write_err(
                f"Stopped ({self.stop_reason}): {total} event(s) shown "
                f"({self.backlog_events} backlog, {self.new_events} new) "
                f"after {self.polls} poll(s)."
            )


def run_tail(args: Any, cfg: Any) -> int:
    """Prints recent events, then polls for new ones; returns the exit code.

    Stops after --once, after --count new events, after --max-wait seconds, or on
    Ctrl-C (exit code 130). JSON mode prints one object per line and a final
    summary line.
    """
    opts = _view_options(args, cfg, _DEFAULT_TAIL_LIMIT)
    once, interval, max_wait, count = _tail_bounds(args)
    reader = _SourceReader(cfg, opts, track_baseline=not once)
    run = _TailRun(
        opts,
        as_json=bool(getattr(args, "json", False)),
        once=once,
        config_warnings=_config_warnings(cfg),
    )
    rc = 0
    try:
        try:
            started = _monotonic()
            selection = reader.collect()
            run.polls = 1
            run.observe(selection, count)
            while True:
                if once:
                    run.stop_reason = "once"
                    break
                if count is not None and run.new_events >= count:
                    run.stop_reason = "count"
                    break
                delay = interval
                if max_wait is not None:
                    remaining = max_wait - (_monotonic() - started)
                    if remaining <= 0:
                        run.stop_reason = "max_wait"
                        break
                    delay = min(interval, remaining)
                _sleep(delay)
                run.polls += 1
                try:
                    selection = reader.collect(preferred=run.session_id)
                except (OSError, ValueError) as exc:
                    run.warn(f"Poll failed: {_disp(exc)}")
                    continue
                run.observe(selection, count)
        except KeyboardInterrupt:
            run.stop_reason = "interrupted"
            rc = 130
        try:
            run.finish()
        except KeyboardInterrupt:
            return 130
    except BrokenPipeError:
        _silence_stdout()
        return 0
    return rc
