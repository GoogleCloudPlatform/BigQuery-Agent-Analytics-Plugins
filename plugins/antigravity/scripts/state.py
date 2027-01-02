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

"""Locked owner-only per-conversation state store and bounded error logger."""

from __future__ import annotations

import contextlib
import dataclasses
import errno
import hashlib
import importlib
import json
import math
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import stat
import time
import types
from typing import Any, Callable, Collection, Iterator, Mapping, Sequence
import uuid

try:
  import fcntl
except ImportError:
  fcntl = None  # Windows fallback

_pkg = __package__ or ""
sanitize_mod = importlib.import_module(f"{_pkg}.sanitize" if _pkg else "sanitize")
schema_mod = importlib.import_module(f"{_pkg}.schema" if _pkg else "schema")

_MAX_EMITTED_STEPS = 4096
_MAX_USER_INPUT_HASHES = 32
_MAX_OPEN_TOOL_SPANS = 256
_MAX_COMPLETED_TOOL_SPANS = 256
_MAX_PENDING_LLM_CALLS = 64
_MAX_PLANNER_STEPS = 64
_MAX_STEP_TOOL_META = 256
_MAX_STEP_TOOL_META_QUEUE_PER_STEP = 16
_MAX_PRIOR_ENDED_BY_TOOL = 32
_MAX_PLANNER_TOOL_NAMES = 64
_MAX_PLANNER_TOOL_CALLS = 64
_MAX_EMITTED_TOOL_STEPS = _MAX_EMITTED_STEPS
_MAX_RECENT_FALLBACKS = 16
_MAX_COMPLETED_EXEC_CALLS = 32
_MAX_STOP_RETRY_REPLIES = 8
_MAX_COMPLETED_TURN_CALLS = 16
_MAX_PRIOR_TRANSCRIPT_PATH_HASHES = 8
_MAX_PRIOR_TRANSCRIPT_OFFSETS = 16
_MAX_PRIOR_TX_META = 32
# Stopped turns whose steps a Stop left on disk, waiting to be written.
_MAX_DEFERRED_TURNS = 4
_DEFERRED_CTX_KEYS = (
    "agentName",
    "parentConversationId",
    "rootConversationId",
    "executionId",
    "modelName",
)
# A stopped turn's invocation ID is kept whole up to this length: that of a
# 512-character conversation ID and its ":inv-<N>" suffix.
_MAX_INV_ID_CHARS = 544
# Failed drains after which a later hook still writes a deferred turn's steps.
_MAX_DEFERRED_DRAIN_FAILS = 2
# Drains cut off with their hook (the hook timeout), each followed by one with a
# quarter of its limits, after which a later hook no longer drains.
_MAX_DEFERRED_DRAIN_KILLS = 4
# The last millisecond of the year 9999, the last that a `datetime` can have.
_MAX_TIME_MS = 253_402_300_799_999
# The start of a path that row path stripping leaves, such as "x-/home/a":
# a slash or backslash that no letter or digit comes right before.
_DEFERRED_PATH_LEFT_RE = re.compile(r"(?<![A-Za-z0-9])[/\\][A-Za-z0-9._~+-]")
# Counters kept in state stop here instead of growing without bound.
_MIN_INT64 = -(1 << 63)
_MAX_INT64 = (1 << 63) - 1
_MAX_ERROR_ECHOES = 4
_MAX_LLM_REPORTS = 16
_MAX_PRIOR_STOPPED_TURNS = 8
_CALL_TRACKING_SCHEMA_KEYS = (
    "pending_llm_call_indices",
    "llm_call_bounds",
    "emitted_planner_call_indices",
    "emitted_planner_step_calls",
    "emitted_planner_step_records",
)
PRE_TOOL_LOCK_TIMEOUT_S = 0.1
DEFAULT_LOCK_TIMEOUT_S = 0.5
# Version 2: last_assistant_text holds only redacted, capped text (or nothing
# under metadata_only). Version 1 files may hold the raw reply.
_STATE_VERSION = 2
_REPLAY_VERSION = 1
_OUTBOX_VERSION = 1
_DEFAULT_REPLAY_TTL_S = 90 * 86_400
_OUTBOX_INFLIGHT_STALE_S = 30.0
_MAX_OUTBOX_BYTES = 16 * 1024 * 1024
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_CONV_STATE_FILE_RE = re.compile(r"^conv-([0-9a-f]{24})\.(json|lock)$")
_REPLAY_STATE_FILE_RE = re.compile(r"^replay-([0-9a-f]{24})\.json$")
_HELD_FILE_RE = re.compile(r"^(?:held|skip)-([0-9a-f]{24})\.json$")
_OUTBOX_PENDING_FILE_RE = re.compile(
    r"^outbox-([0-9a-f]{24})-([0-9]+-[0-9a-f]{8})\.json$"
)
_OUTBOX_INFLIGHT_FILE_RE = re.compile(
    r"^outbox-([0-9a-f]{24})-([0-9]+-[0-9a-f]{8})\.inflight\.json$"
)
_OUTBOX_CLAIM_FILE_RE = re.compile(
    r"^\.claim-(outbox-([0-9a-f]{24})-([0-9]+-[0-9a-f]{8})(?:\.inflight)?\.json)\.[0-9]+\.[0-9a-f]{8}\.tmp$"
)
_OUTBOX_TMP_FILE_RE = re.compile(
    r"^\.outbox-[0-9a-f]{24}-[0-9]+-[0-9a-f]{8}\.[0-9]+\.[0-9a-f]{8}\.tmp$"
)
_OUTBOX_QUARANTINED_FILE_RE = re.compile(
    r"^quarantined-outbox-([0-9a-f]{24})-([0-9]+-[0-9a-f]{8})(?:-[0-9a-f]{8})?(?:\.inflight)?\.json$"
)


class _OversizedStateFileError(OSError):
  """Raised when a state or replay file exceeds the safety byte cap."""


class _PermanentOutboxSpoolError(ValueError):
  """Raised when an outbox's stored spool_dir itself is permanently invalid."""


def _euid() -> int | None:
  geteuid = getattr(os, "geteuid", None)
  return geteuid() if geteuid is not None else None


def _check_private_dir_stat(info: os.stat_result, path: Path) -> None:
  if not stat.S_ISDIR(info.st_mode):
    raise PermissionError(f"Refusing state dir {path}: not a directory")
  euid = _euid()
  if euid is None:
    return
  if info.st_uid != euid:
    raise PermissionError(
        f"Refusing state dir {path}: owned by uid {info.st_uid}, not {euid}"
    )
  if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
    raise PermissionError(
        f"Refusing state dir {path}: writable by group or others"
    )


def _has_unexpanded_tilde(path: str | os.PathLike[str]) -> bool:
  return os.fspath(path).lstrip().startswith("~")


def _dot_tilde_path(raw: str | os.PathLike[str]) -> str | None:
  """``raw`` taken against the current directory if it is ``./~name``, else None.

  pathlib drops a leading ``./`` (``.\\`` on Windows), which would turn
  ``./~name`` into ``~name``, a path in a home directory. The rest is joined to
  ``os.getcwd()`` as given, never normalized, so the system resolves a ``..``
  after a link or a missing directory, as it does in ``./name/../x``. A path
  that cannot be taken against the current directory (it holds a NUL byte, or
  ``os.getcwd()`` gives no full path, as when the current directory is gone) is
  returned in its ``~`` form, which callers refuse as a ``~`` that cannot be
  expanded.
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


def _expand_tilde_user_fallback(
    cleaned: str, env: Mapping[str, str], home_path: Path | None
) -> Path:
  """Expands ``~user``; ``home_path`` is what ``~`` expands to, or None."""
  sep_idx = -1
  for idx, ch in enumerate(cleaned):
    if ch in ("/", "\\"):
      sep_idx = idx
      break
  if sep_idx == -1:
    user_prefix = cleaned
    rest = ""
  else:
    user_prefix = cleaned[:sep_idx]
    rest = cleaned[sep_idx + 1 :]
  target_user = user_prefix[1:]
  if (
      not target_user
      or target_user != target_user.strip()
      or not target_user.strip(" .")
      or target_user.endswith(".")
      or ":" in target_user
  ):
    return Path(cleaned)

  user_dir: Path | None = None
  if os.name == "nt":
    # Windows has no lookup for another account's profile directory, so only
    # the current user's name (USERNAME or USER) expands, to ~ itself.
    names = {(env.get(var) or "").strip().casefold() for var in ("USERNAME", "USER")}
    if target_user.casefold() in names - {""}:
      user_dir = home_path
  else:
    try:
      expanded_user = Path(user_prefix).expanduser()
    except (RuntimeError, KeyError, OSError):
      return Path(cleaned)
    if not _has_unexpanded_tilde(expanded_user) and expanded_user.is_absolute():
      user_dir = expanded_user

  if user_dir is None:
    return Path(cleaned)
  suffix = rest.lstrip("/\\")
  if not suffix:
    return user_dir
  return user_dir / f"./{suffix}"


def _expand_home_path(
    raw: str, env: Mapping[str, str] | None = None
) -> Path:
  """Expands ``~`` / ``~/`` / ``~\\`` identically to ``config.expand_home_path``.

  A ``./~name`` path is taken against the current directory (see
  _dot_tilde_path()), with or without config.py.
  """
  anchored = _dot_tilde_path(raw)
  if anchored is not None:
    return Path(anchored)
  try:
    config_mod = importlib.import_module(f"{_pkg}.config" if _pkg else "config")
  except Exception:
    config_mod = None
  expand_fn = (
      (
          getattr(config_mod, "expand_home_path", None)
          or getattr(config_mod, "_expand_path", None)
      )
      if config_mod is not None
      else None
  )
  if callable(expand_fn):
    return Path(expand_fn(raw, env))
  active_env = os.environ if env is None else env
  cleaned = raw.strip()
  if cleaned.startswith("~"):
    home = (active_env.get("HOME") or "").strip() or (
        active_env.get("USERPROFILE") or ""
    ).strip()
    if not home and os.name == "nt":
      homedrive = (active_env.get("HOMEDRIVE") or "").strip()
      homepath = (active_env.get("HOMEPATH") or "").strip()
      if homedrive and homepath and homepath[:1] in ("/", "\\"):
        home = homedrive + homepath
    if (
        not home
        and os.name != "nt"
        and active_env is os.environ
        and "HOME" not in active_env
    ):
      # Only the live environment with HOME unset may use the passwd home.
      try:
        import pwd  # noqa: PLC0415

        home = pwd.getpwuid(os.getuid()).pw_dir or ""
      except (ImportError, KeyError, OSError, AttributeError, TypeError):
        home = ""
    home_path: Path | None = None
    if home and "\x00" not in home:
      candidate_home = Path(home)
      if candidate_home.is_absolute():
        home_path = candidate_home
    if cleaned != "~" and not cleaned.startswith(("~/", "~\\")):
      return _expand_tilde_user_fallback(cleaned, active_env, home_path)
    if home_path is None:
      return Path(cleaned)
    if cleaned == "~":
      return home_path
    suffix = cleaned[2:].lstrip("/\\")
    return home_path / f"./{suffix}" if suffix else home_path
  return Path(raw)


def ensure_private_dir(
    path: str | os.PathLike[str],
    *,
    env: Mapping[str, str] | None = None,
) -> Path:
  """Creates or validates an owner-only (0o700) non-symlink directory."""
  directory = (
      path
      if isinstance(path, Path) and not _has_unexpanded_tilde(path)
      else _expand_home_path(os.fspath(path), env=env)
  )
  if _has_unexpanded_tilde(directory):
    raise PermissionError(
        f"Refusing state dir {directory}: unresolved home directory"
    )
  missing: list[Path] = []
  cur = directory
  while not os.path.lexists(cur):
    missing.append(cur)
    if cur.parent == cur:
      break
    cur = cur.parent
  for comp in reversed(missing):
    try:
      os.mkdir(comp, 0o700)
    except FileExistsError:
      pass

  if os.path.islink(directory):
    raise PermissionError(f"Refusing state dir {directory}: it is a symlink")
  flags = (
      os.O_RDONLY
      | getattr(os, "O_DIRECTORY", 0)
      | getattr(os, "O_NOFOLLOW", 0)
      | getattr(os, "O_CLOEXEC", 0)
  )
  if hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW"):
    try:
      fd = os.open(directory, flags)
    except OSError as exc:
      if exc.errno in (errno.ELOOP, errno.EMLINK, errno.ENOTDIR):
        raise PermissionError(
            f"Refusing state dir {directory}: symlink or non-directory"
        ) from exc
      raise
    try:
      info = os.fstat(fd)
      _check_private_dir_stat(info, directory)
      if os.name == "posix" and (stat.S_IMODE(info.st_mode) & 0o077):
        if hasattr(os, "fchmod"):
          os.fchmod(fd, 0o700)
        else:
          os.chmod(directory, 0o700)
        info_after = os.fstat(fd)
        if stat.S_IMODE(info_after.st_mode) & 0o077:
          raise PermissionError(
              f"Refusing state dir {directory}: unable to tighten permissions to 0o700"
          )
    finally:
      os.close(fd)
  else:
    info = os.lstat(directory)
    _check_private_dir_stat(info, directory)
    if os.name == "posix" and (stat.S_IMODE(info.st_mode) & 0o077):
      os.chmod(directory, 0o700)
      info_after = os.lstat(directory)
      if stat.S_IMODE(info_after.st_mode) & 0o077:
        raise PermissionError(
            f"Refusing state dir {directory}: unable to tighten permissions to 0o700"
        )
  return directory


def may_be_private_dir(
    path: str | os.PathLike[str], *, env: Mapping[str, str] | None = None
) -> bool:
  """Whether ensure_private_dir may ever have accepted ``path``; changes nothing.

  Not one that is there but is no directory of this user, so that no file in
  it is one of this module's. A missing one may be created later.
  """
  try:
    directory = _expand_home_path(os.fspath(path), env=env)
    if _has_unexpanded_tilde(directory):
      return False
    _check_private_dir_stat(os.lstat(directory), directory)
  except FileNotFoundError:
    return True
  except (OSError, RuntimeError, ValueError):
    return False
  return True


def may_be_writable_dir(
    path: str | os.PathLike[str], *, env: Mapping[str, str] | None = None
) -> bool:
  """Whether a file may be written in ``path`` now; changes nothing.

  As may_be_private_dir, and this user may write there: in it, or where it
  would be created while it is not there. Not one that is read-only, or on a
  file system mounted read-only. A full disk is not told.
  """
  try:
    directory = _expand_home_path(os.fspath(path), env=env)
    if _has_unexpanded_tilde(directory):
      return False
    found = directory
    while not os.path.lexists(found):
      if found.parent == found:
        return False
      found = found.parent
    if found == directory:
      _check_private_dir_stat(os.lstat(directory), directory)
    elif not os.path.isdir(found):
      return False
    return os.access(found, os.W_OK | os.X_OK)
  except (OSError, RuntimeError, ValueError):
    return False


def _conv_digest(conversation_id: str) -> str:
  return hashlib.sha256(conversation_id.encode("utf-8")).hexdigest()[:24]


def _state_prefix(conversation_id: str) -> str:
  return f"conv-{_conv_digest(conversation_id)}"


def path_hash(path_str: str) -> str:
  """Returns a content-free short SHA-256 digest for a file path."""
  return hashlib.sha256(path_str.encode("utf-8")).hexdigest()[:24] if path_str else ""


def _is_hex_hash(value: Any) -> bool:
  return (
      isinstance(value, str)
      and 1 <= len(value) <= 64
      and all(ch in _HEX_CHARS for ch in value)
  )


_ALLOWED_PRIVACY_MODES = frozenset({"full", "metadata_only"})


def _sanitize_privacy_mode(raw: Any) -> str | None:
  if not isinstance(raw, str):
    return None
  cleaned = raw.strip().lower()
  return cleaned if cleaned in _ALLOWED_PRIVACY_MODES else None


# The most child workspaces a conversation lists, and the most directory levels
# below its owner workspace one may lie at to be found again by hashes alone.
_MAX_CHILD_ROOTS = 32
_MAX_CHILD_CHAIN = 32


def _sanitize_child_roots(
    raw: Any, *, privacy_mode: str | None = None
) -> list[dict[str, Any]]:
  """Returns the valid ``child_workspace_roots`` entries, oldest first.

  Each entry names a child workspace the conversation ran steps in: ``h`` is
  the hash of its path; ``r`` the path itself, never kept under metadata_only;
  ``c`` the hashes of each directory from just below the owner workspace down
  to it; ``o`` the hash of that owner, kept without ``c`` for a child kept
  only by the hash of its own path, which is searched for below the owner;
  ``b`` whether its policy could not be read when last checked; ``p``
  whether an event that sent nothing ran since its policy was last read, so
  steps run in it may wait for that policy; and ``d``, kept only when set,
  whether a Stop read every step left since an event last ran in it. Only
  the last entry for a child is kept.
  """
  if not isinstance(raw, list):
    return []
  out: dict[str, dict[str, Any]] = {}
  for item in raw[-_MAX_CHILD_ROOTS:]:
    if not isinstance(item, Mapping) or not _is_hex_hash(item.get("h")):
      continue
    h = str(item["h"])
    r = item.get("r")
    keep_r = (
        privacy_mode != "metadata_only"
        and isinstance(r, str)
        and bool(r.strip())
        and len(r) <= 1024
        and "\x00" not in r
        and os.path.isabs(r)
    )
    raw_c = item.get("c")
    c = (
        [str(x) for x in raw_c]
        if isinstance(raw_c, list)
        and len(raw_c) <= _MAX_CHILD_CHAIN
        and all(_is_hex_hash(x) for x in raw_c)
        else []
    )
    o = item.get("o")
    out.pop(h, None)
    out[h] = {
        "h": h,
        "r": r if keep_r else "",
        "c": c,
        "o": str(o) if _is_hex_hash(o) else "",
        "b": item.get("b") is True,
        "p": item.get("p") is True,
    }
    if item.get("d") is True:
      out[h]["d"] = True
  return list(out.values())


def _same_below_owner(owner_real: str, path_abs: str, path_real: str) -> bool:
  """Whether a path resolves to where it lies below the owner workspace.

  The owner is the first directory on the way down ``path_abs`` that
  resolves to ``owner_real``. ``path_real``, what ``path_abs`` resolves to,
  must lie below ``owner_real`` as ``path_abs`` lies below that directory.
  So a link above the owner, or to it, is followed as the owner is, while no
  link from the owner down to the path may lead elsewhere. False when the
  owner is not known, or the path does not lie below it.
  """
  if not owner_real or not path_abs:
    return False
  try:
    parts = Path(path_abs).parts
    for depth in range(1, len(parts) + 1):
      anchor = os.path.join(*parts[:depth])
      if os.path.normpath(os.path.realpath(anchor)) != owner_real:
        continue
      rel = os.path.relpath(path_abs, anchor)
      return os.path.normpath(os.path.join(owner_real, rel)) == path_real
  except (OSError, ValueError):
    return False
  return False


def _child_dir_hashes(
    owner: str, child: str, hash_fn: Callable[[str], str], max_depth: int
) -> list[str]:
  """Hashes of each directory from just below ``owner`` down to ``child``.

  Empty when ``child`` is not strictly under ``owner`` or lies more than
  ``max_depth`` levels below it.
  """
  try:
    rel = os.path.relpath(child, owner)
  except ValueError:
    return []
  parts = Path(rel).parts
  if (
      not parts
      or rel == os.curdir
      or parts[0] == os.pardir
      or len(parts) > max_depth
      or os.path.join(owner, *parts) != child
  ):
    return []
  hashes: list[str] = []
  cur = owner
  try:
    for part in parts:
      cur = os.path.join(cur, part)
      hashes.append(hash_fn(cur))
  except UnicodeError:
    return []
  return hashes


# How many directory entries finding one child workspace again from the hashes
# of its path may read in all (see _find_child_dir and _scan_for_child_dir).
_MAX_CHILD_SCAN = 4096


def _missing_below_directories(path: str) -> bool:
  """Whether the nearest thing that exists above a missing ``path`` is a directory.

  Only then was ``path`` removed. Below anything else, such as a file put in
  the place of a directory above it, what became of it cannot be told. Windows
  reports both the same way, so the directories above are looked at.
  """
  for above in Path(path).parents:
    try:
      return stat.S_ISDIR(os.lstat(above).st_mode)
    except (FileNotFoundError, NotADirectoryError):
      continue
    except (OSError, ValueError):
      return False
  return False


def _find_child_dir(
    owner: str,
    hashes: Sequence[str],
    hash_fn: Callable[[str], str],
    *,
    is_link: Callable[[str], bool],
    scan_cap: int = _MAX_CHILD_SCAN,
) -> tuple[str, str]:
  """Finds the directory below ``owner`` whose path hashes to ``hashes``.

  Returns ("found", path); ("gone", "") when no such directory is there; or
  ("lost", "") when that cannot be told: a link or junction on the way, or
  anything else that is no directory above the last one, a directory that
  cannot be listed, or more than ``scan_cap`` entries read.
  """
  cur = owner
  scanned = 0
  for depth, want in enumerate(hashes, start=1):
    match = ""
    try:
      with os.scandir(cur) as entries:
        for entry in entries:
          scanned += 1
          if scanned > scan_cap:
            return "lost", ""
          try:
            if hash_fn(os.path.join(cur, entry.name)) == want:
              match = os.path.join(cur, entry.name)
              break
          except UnicodeError:
            continue
    except FileNotFoundError:
      return ("gone" if _missing_below_directories(cur) else "lost"), ""
    except OSError:
      return "lost", ""
    if not match:
      return "gone", ""
    try:
      if is_link(match):
        return "lost", ""
      if not stat.S_ISDIR(os.lstat(match).st_mode):
        return ("gone" if depth == len(hashes) else "lost"), ""
    except FileNotFoundError:
      return "gone", ""
    except OSError:
      return "lost", ""
    cur = match
  return "found", cur


def _scan_for_child_dir(
    owner: str,
    want: str,
    hash_fn: Callable[[str], str],
    *,
    is_link: Callable[[str], bool],
    scan_cap: int = _MAX_CHILD_SCAN,
    max_depth: int = _MAX_CHILD_CHAIN,
) -> str:
  """Searches below ``owner`` for the directory whose path hashes to ``want``.

  For a child kept only by the hash of its own path. The search goes level by
  level, at most ``max_depth`` levels down, reads at most ``scan_cap``
  entries in all, and never enters a link or junction. Returns its path, or
  "" when it is not found that way, or the entry that matches is no plain
  directory.
  """
  queue: list[tuple[str, int]] = [(owner, 0)]
  scanned = 0
  idx = 0
  while idx < len(queue):
    cur, depth = queue[idx]
    idx += 1
    try:
      with os.scandir(cur) as entries:
        for entry in entries:
          scanned += 1
          if scanned > scan_cap:
            return ""
          path = os.path.join(cur, entry.name)
          try:
            hit = hash_fn(path) == want
          except UnicodeError:
            continue
          try:
            is_dir = entry.is_dir(follow_symlinks=False) and not is_link(path)
          except OSError:
            is_dir = False
          if hit:
            return path if is_dir else ""
          if is_dir and depth + 1 < max_depth:
            queue.append((path, depth + 1))
    except OSError:
      # A directory that cannot be listed is not searched.
      continue
  return ""


def _find_listed_child(
    owner: str,
    entry: Mapping[str, Any],
    hash_fn: Callable[[str], str],
    *,
    is_link: Callable[[str], bool],
) -> tuple[str, str]:
  """Finds a child that ``entry`` keeps only by hashes, below ``owner``.

  Returns what _find_child_dir does, or ("unknown", "") when ``owner`` is not
  known, so the child cannot be looked for. One listed below another owner,
  or by no hash to find it with, is lost. One kept by the hash of its own
  path alone is searched for (see _scan_for_child_dir); not found that way,
  it is lost too, as it cannot be told whether it is gone.
  """
  if not entry["c"] and not entry["o"]:
    return "lost", ""
  if not owner:
    return "unknown", ""
  try:
    if entry["o"] != hash_fn(owner):
      return "lost", ""
    if entry["c"]:
      where, path = _find_child_dir(owner, entry["c"], hash_fn, is_link=is_link)
    else:
      path = _scan_for_child_dir(owner, entry["h"], hash_fn, is_link=is_link)
      where = "found" if path else "lost"
    if where == "found" and hash_fn(path) != entry["h"]:
      return "lost", ""
  except UnicodeError:
    return "lost", ""
  return where, path


def _owner_root_of(roots: Sequence[str], owner_hash: str) -> str:
  """The owner workspace among ``roots``, or above one of them, by its hash.

  Under metadata_only no path of the owner is kept, so it is found only as a
  workspace found on disk otherwise whose path, or that of a directory above
  it, hashes to ``owner_hash``. "" when none does.
  """
  if not owner_hash:
    return ""
  for root in roots:
    if path_hash(root) == owner_hash:
      return root
  for root in roots:
    for above in Path(root).parents:
      if path_hash(str(above)) == owner_hash:
        return str(above)
  return ""


# The most transcripts a conversation keeps track of as holding steps that wait
# for limits, or a held turn it must skip, before it fails closed for good.
_MAX_HELD_TRANSCRIPTS = 16
# The largest held marker read (see read_held_marker): one that holds as much
# as it may, with _MAX_NOTED_ASKS of each transcript, is smaller.
_MAX_HELD_MARKER_BYTES = 8192
# The most executions a held marker, skip record, limited turn, or state holds
# back (see execution_hash).
_MAX_HELD_EXECUTIONS = 8
# The most writes of other held markers and skip records a skip record keeps
# the tags of, as taken in whole (see share_held_records).
_MAX_ABSORBED_TAGS = 8
# The largest stamp that is read, of when a size was told or a request was
# noted with no size (see _new_stamp).
_MAX_STAMP = 10**13 - 1
# How many hex digits a request noted keeps of the hash of the execution whose
# event noted it (see _split_request).
_NOTER_DIGITS = 8
# The most turns whose requests are kept of one transcript while they have yet
# to be written (see held_turns).
_MAX_NOTED_ASKS = 8
# What follows a turn kept that no policy held or blocked (see held_turns).
_WAITED = "~"


def _is_held_marker_tag(value: Any) -> bool:
  """Whether ``value`` is a tag a held marker is written with: 32 hex digits."""
  return (
      isinstance(value, str)
      and len(value) == 32
      and all(c in "0123456789abcdef" for c in value)
  )


def _sanitize_transcript_hashes(raw: Any) -> tuple[list[str], bool]:
  """The valid transcript path hashes ``raw`` holds, and whether one is lost.

  At most ``_MAX_HELD_TRANSCRIPTS`` of the last are kept, each once. A value
  that is no list, an entry that is no hash, or more entries than kept counts
  as lost: a transcript it stood for is no longer known.
  """
  if raw is None:
    return [], False
  if not isinstance(raw, list):
    return [], True
  over = len(raw) > _MAX_HELD_TRANSCRIPTS
  out: list[str] = []
  for item in raw[-_MAX_HELD_TRANSCRIPTS:]:
    if not _is_hex_hash(item):
      over = True
      continue
    if item in out:
      out.remove(item)
    out.append(str(item))
  return out, over


def _sanitize_held_until(raw: Any) -> tuple[dict[str, dict[str, Any]], bool]:
  """The valid ``held_until_request`` entries, and whether one is lost.

  Each names, by the hash of its path, a transcript whose steps are dropped up
  to a request: the one ``h`` is the hash of, or any when that is empty. Once
  a read found it, ``e`` is where that read ended, so one that starts there or
  later drops nothing. With ``a`` it held nothing when the turn started, so it
  is read from its start until that request is found. ``p`` is where a line
  starts that the held turn had begun, which is no request of a later one. An
  entry that makes no sense, or more of them than are kept, counts as lost.
  """
  if raw is None:
    return {}, False
  if not isinstance(raw, dict):
    return {}, True
  lost = len(raw) > _MAX_HELD_TRANSCRIPTS
  out: dict[str, dict[str, Any]] = {}
  for key, item in list(raw.items())[-_MAX_HELD_TRANSCRIPTS:]:
    until = item.get("h") if isinstance(item, dict) else None
    if not _is_hex_hash(key) or not (until == "" or _is_hex_hash(until)):
      lost = True
      continue
    entry: dict[str, Any] = {"h": until}
    for name in ("e", "p"):
      offset = item.get(name)
      if isinstance(offset, int) and not isinstance(offset, bool) and offset >= 0:
        entry[name] = offset
    if item.get("a") is True:
      entry["a"] = True
    out[key] = entry
  return out, lost


def _sanitize_sizes(
    raw: Any, hashes: Sequence[str], *, allow_zero: bool = True
) -> dict[str, int]:
  """The sizes ``raw`` holds for ``hashes``, 0 for one that was empty.

  One with none was not told: a SessionStart tells no size, as the request
  of the next turn may be written by then. Without ``allow_zero`` one of 0
  is left out as well, as a state skipped nothing of an empty transcript.
  """
  if not isinstance(raw, dict):
    return {}
  return {
      h: raw[h]
      for h in hashes
      if isinstance(raw.get(h), int)
      and not isinstance(raw[h], bool)
      and raw[h] >= (0 if allow_zero else 1)
  }


def _is_stamp(value: Any) -> bool:
  """Whether ``value`` is a stamp that is read: over 0, up to _MAX_STAMP."""
  return (
      isinstance(value, int)
      and not isinstance(value, bool)
      and 0 < value <= _MAX_STAMP
  )


def _listed_stamps(
    raw: Any, listed: Any, sizes: Mapping[str, int]
) -> dict[str, int]:
  """When each of ``sizes`` was told, by the stamps ``raw`` holds.

  ``raw`` holds, by place, the stamp of each transcript ``listed`` holds (see
  _new_stamp), 0 for one with none, or a pair of that and when a request was
  noted there since (see _listed_noted). Only one over 0, and no larger than
  _MAX_STAMP, of a transcript with a size counts, the last where one is
  listed twice. None does where the two are no lists of one length, as which
  goes with which is then not known.
  """
  if (
      not isinstance(raw, list)
      or not isinstance(listed, list)
      or len(raw) != len(listed)
  ):
    return {}
  out: dict[str, int] = {}
  for held_hash, stamp in zip(listed, raw):
    if not _is_hex_hash(held_hash) or held_hash not in sizes:
      continue
    if isinstance(stamp, list) and len(stamp) == 2:
      stamp = stamp[0]
    if _is_stamp(stamp):
      out[held_hash] = stamp
    else:
      out.pop(held_hash, None)
  return out


def _listed_noted(
    raw: Any,
    listed: Any,
    requests: Mapping[str, str],
    stamps: Mapping[str, int],
) -> dict[str, int]:
  """When each of ``requests`` was noted by an event that told no size.

  ``raw`` holds that, by place in ``listed``, after the stamp of the size in
  a pair (see _listed_stamps). How large the transcript was then is not
  known, so only a size told since tells that the request was written (see
  newest_held_requests). Only one later than the stamp in ``stamps`` counts,
  as one told since is where it is looked for from, and no larger than
  _MAX_STAMP; the last where one is listed twice. None does where the two
  are no lists of one length.
  """
  if (
      not isinstance(raw, list)
      or not isinstance(listed, list)
      or len(raw) != len(listed)
  ):
    return {}
  out: dict[str, int] = {}
  for held_hash, stamp in zip(listed, raw):
    if not _is_hex_hash(held_hash) or held_hash not in requests:
      continue
    noted = stamp[1] if isinstance(stamp, list) and len(stamp) == 2 else 0
    if _is_stamp(noted) and noted > stamps.get(held_hash, 0):
      out[held_hash] = noted
    else:
      out.pop(held_hash, None)
  return out


def _listed_told(
    hashes: Sequence[str],
    sizes: Mapping[str, int],
    stamps: Mapping[str, int],
    requests: Mapping[str, str],
    noted: Mapping[str, int],
) -> list[Any]:
  """What ``s`` holds, by place in ``hashes`` (see _listed_stamps).

  Of each, the stamp of its size, 0 for none, or, where ``noted`` holds when
  its request was noted later by an event that told no size, a pair of the
  two (see _listed_noted).
  """
  told: list[Any] = []
  for held_hash in hashes:
    stamp = stamps.get(held_hash, 0) if held_hash in sizes else 0
    noted_at = noted.get(held_hash, 0) if held_hash in requests else 0
    told.append([stamp, noted_at] if noted_at > stamp else stamp)
  return told


def _sanitize_grown(
    raw: Any, sizes: Mapping[str, int]
) -> dict[str, int] | None:
  """The sizes ``raw`` holds that transcripts grew to (see add_to_skip_record).

  Each is more than 0, and no more than ``sizes`` holds for it, so of a
  transcript the record lists, as only those have one there. None for
  anything else, as what grew is then not known.
  """
  if raw is None:
    return {}
  if not isinstance(raw, dict):
    return None
  out: dict[str, int] = {}
  for held_hash, size in raw.items():
    if (
        not isinstance(size, int)
        or isinstance(size, bool)
        or not 0 < size <= sizes.get(held_hash, 0)
    ):
      return None
    out[held_hash] = size
  return out


def _split_request(value: Any) -> tuple[str, str]:
  """The request a value of ``r`` holds, and what it keeps of its turns.

  A request noted is kept as its hash, a colon and what is kept of each turn
  that was asked it (see held_turns), or as its hash alone for one noted by an
  event of no execution. Anything else is a request that is not known, which
  keeps none: so an older version reads one of several turns. Where turns were
  asked several, or one that is not told, what each was asked takes the place
  of the turns.
  """
  turns = held_turns(value) if isinstance(value, str) else []
  if not 0 < len(turns) <= _MAX_NOTED_ASKS:
    return "", ""
  for request, turn in turns:
    noter = turn.removesuffix(_WAITED)
    if (request and not _is_hex_hash(request)) or (
        noter and (len(noter) != _NOTER_DIGITS or not _is_hex_hash(noter))
    ):
      return "", ""
  if value.startswith("?"):
    return "", value
  request, _colon, kept = value.partition(":")
  return request, kept


def joined_request(request: str, kept: str) -> str:
  """The value of ``r`` that _split_request splits into the two."""
  return f"{request}:{kept}" if request and kept else request or kept


def held_turns(noted: str) -> list[tuple[str, str]]:
  """Each turn ``noted`` tells of: the hash of what it was asked, and the turn.

  The turn asked first comes first, as it writes its request first: each line
  that holds that request is of one turn (see turns_left). A turn is kept as
  the first _NOTER_DIGITS of the hash of its execution (see execution_hash),
  or of its own where it tells none; empty where neither is known. With a
  ``~`` after it, no policy held or blocked it, as one that only waited for a
  held turn. A request noted that is known has each turn after a colon; where
  several turns were asked different ones, or a turn start did not tell its
  own, each request follows a ``?``, empty for one not told, with its turn
  after a colon. None for a request noted by a step alone, as that tells
  nothing of what its turn was asked (see note_held_request).
  """
  if noted.startswith("?"):
    asks = [ask.partition(":") for ask in noted[1:].split("?")]
    return [(request, turn) for request, _colon, turn in asks]
  request, _colon, kept = noted.partition(":")
  return [(request, turn) for turn in kept.split(":")] if request else []


def held_asks(noted: str) -> list[str]:
  """What each turn ``noted`` tells of was asked (see held_turns)."""
  return [request for request, _turn in held_turns(noted)]


def joined_turns(turns: Sequence[tuple[str, str]]) -> str:
  """What held_turns reads ``turns`` from, of a request that is not known."""
  return "".join(
      f"?{request}:{turn}" if turn else f"?{request}" for request, turn in turns
  )


def noted_turns(turns: Sequence[tuple[str, str]]) -> str:
  """What held_turns reads ``turns`` from, known where all were asked one."""
  requests = {request for request, _turn in turns}
  request = requests.pop() if len(requests) == 1 else ""
  return joined_request(request, _kept_turns(request, turns))


def _joined_asks(*noted: str) -> str:
  """All the turns each of ``noted`` tells of (see held_turns)."""
  turns: list[tuple[str, str]] = []
  for one in noted:
    turns = _merge_turns(turns, held_turns(one))
  return joined_turns(turns)


def _merge_turns(
    known: Sequence[tuple[str, str]], more: Sequence[tuple[str, str]]
) -> list[tuple[str, str]]:
  """The turns of both (see held_turns), each once, in the order of each.

  One that either tells was held or blocked was. One of ``more`` with no
  execution is one ``known`` holds that was asked the same, where there is
  one. Past _MAX_NOTED_ASKS those that only waited are dropped first, and
  then the oldest of those asked what most were: each call of one held turn
  may count as a turn, and would else drop the others.
  """

  def place(asked: tuple[str, str]) -> int | None:
    request, turn = asked
    noter = turn.removesuffix(_WAITED)
    for i, (other, other_turn) in enumerate(out):
      if other == request and noter in ("", other_turn.removesuffix(_WAITED)):
        return i
    return None

  out = list(known)
  for i, asked in enumerate(more):
    at = place(asked)
    if at is None:
      # Before the next one both hold.
      later = (place(other) for other in more[i + 1 :])
      out.insert(next((j for j in later if j is not None), len(out)), asked)
    elif _WAITED not in asked[1]:
      out[at] = (asked[0], out[at][1].removesuffix(_WAITED))
  while len(out) > _MAX_NOTED_ASKS:
    waited = (i for i, (_request, turn) in enumerate(out) if _WAITED in turn)
    asks = [request for request, _turn in out]
    del out[next(waited, asks.index(max(asks, key=asks.count)))]
  return out


def turns_left(
    turns: Sequence[tuple[str, str]], written: Callable[[str], int]
) -> list[tuple[str, str]]:
  """Those of ``turns`` that have yet to write their request (see held_turns).

  ``written`` tells how many lines hold the request a hash is of, or any when
  that is empty. Each line is of one turn: the first that was asked that, or
  that does not tell what it was asked.
  """
  lines = {request: 0 for request, _turn in turns}
  for request in lines:
    lines[request] = int(written(request))
  if "" in lines:
    told = sum(count for request, count in lines.items() if request)
    lines[""] = max(lines[""], told)
  left: list[tuple[str, str]] = []
  for request, turn in turns:
    if min(lines[request], lines.get("", lines[request])) <= 0:
      left.append((request, turn))
      continue
    lines[request] -= 1
    if request and "" in lines:
      lines[""] -= 1
  return left


def has_waited(turn: str) -> bool:
  """Whether no policy held or blocked a turn kept (see held_turns)."""
  return turn.endswith(_WAITED)


def may_be_held_request(request_hash: str | None, noted: str | None) -> bool:
  """Whether a request may be one a held turn has still to write.

  ``noted`` is what is noted of that one (see held_turns): None when there is
  none, and empty when it is not known. A turn that only waited for a held
  one holds back none, else no later one would start once a held turn never
  writes its request.
  """
  if request_hash is None or noted is None:
    return False
  turns = held_turns(noted)
  if turns and all(has_waited(turn) for _request, turn in turns):
    return False
  return not (request_hash and turns) or noted.startswith("?") or (
      turns[0][0] == request_hash
  )


def _sanitize_requests(
    raw: Any,
    hashes: Sequence[str],
    noters_out: dict[str, str] | None = None,
    keep_asks: bool = False,
) -> dict[str, str]:
  """The request ``raw`` holds for each of ``hashes`` (see note_held_request).

  ``noters_out`` takes what is kept of the noter of each that is known, where
  it has one: the last turn that was asked it, or with ``keep_asks`` what is
  kept of each turn, also of a request that is not known (see held_turns).
  """
  if not isinstance(raw, dict):
    return {}
  out: dict[str, str] = {}
  for held_hash in hashes:
    if held_hash in raw:
      out[held_hash], kept = _split_request(raw[held_hash])
      if not keep_asks:
        kept = _last_noter(out[held_hash], kept)
      if kept and noters_out is not None:
        noters_out[held_hash] = kept
  return out


def _last_noter(request: str, kept: str) -> str:
  """The noter of a request known, of the turns kept of it (see held_turns)."""
  return kept.split(":")[-1].removesuffix(_WAITED) if request else ""


def _encode_requests(
    requests: Mapping[str, str], noters: Mapping[str, str]
) -> dict[str, str]:
  """What ``r`` holds of ``requests``, each with its turns (see held_turns)."""
  return {
      held_hash: joined_request(request, noters.get(held_hash, ""))
      for held_hash, request in requests.items()
  }


def _merge_note(
    requests: dict[str, str],
    noters: dict[str, str],
    held_hash: str,
    request: str,
    kept: str,
) -> None:
  """Adds to ``requests`` and ``noters`` what else is noted of a transcript.

  A request is known only where both know the same. The turns of both are
  kept, those of what is added first (see _merge_turns).
  """
  if held_hash in requests:
    known = requests[held_hash]
    told = [
        joined_request(request, kept),
        joined_request(known, noters.get(held_hash, "")),
    ]
    listed = [turn for one in told for _request, turn in held_turns(one)]
    if listed and all(has_waited(turn) for turn in listed):
      # What is not known is of a held turn, which neither lists.
      told = [one or "?" for one in told]
    turns = held_turns(_joined_asks(*told))
    request = request if request == known else ""
    kept = _kept_turns(request, turns)
  requests[held_hash] = request
  if kept:
    noters[held_hash] = kept
  else:
    noters.pop(held_hash, None)


def _kept_turns(request: str, turns: Sequence[tuple[str, str]]) -> str:
  """What is kept of ``turns`` with a request, empty where it is not known."""
  if not request:
    return joined_turns(turns)
  return ":".join(turn for _request, turn in turns)


def execution_hash(execution_id: str) -> str:
  """What is kept of the executionId of an event a policy held or blocked.

  Events of that execution may still come once a later turn has started, and
  carry its text inline (see handle_hook). Only a hash is kept, of as much of
  the id as a state keeps; empty for none.
  """
  text = str(execution_id or "")[:128]
  if not text:
    return ""
  return hashlib.sha256(
      text.encode("utf-8", errors="surrogatepass")
  ).hexdigest()[:24]


def turn_id(execution: str) -> str:
  """What a request noted keeps of an execution's hash (see held_turns)."""
  if len(execution) < _NOTER_DIGITS or not _is_hex_hash(execution):
    return ""
  return execution[:_NOTER_DIGITS]


def _merge_tags(*known: Any) -> list[str]:
  """The held marker tags the lists in ``known`` hold, the last kept.

  Each is kept once, at its last place; past _MAX_ABSORBED_TAGS the oldest
  are dropped. What is no list, or no tag, is left out.
  """
  out: list[str] = []
  for tags in known:
    if not isinstance(tags, (list, tuple)):
      continue
    for tag in tags:
      if _is_held_marker_tag(tag):
        if tag in out:
          out.remove(tag)
        out.append(tag)
  return out[-_MAX_ABSORBED_TAGS:]


def merge_execution_hashes(*known: Any) -> list[str]:
  """The execution hashes the lists in ``known`` hold, the last kept.

  Each is kept once, at its last place; past _MAX_HELD_EXECUTIONS the oldest
  are dropped. What is no list, or no hash, is left out.
  """
  out: list[str] = []
  for hashes in known:
    if not isinstance(hashes, (list, tuple)):
      continue
    for held in hashes:
      if _is_hex_hash(held):
        if held in out:
          out.remove(held)
        out.append(held)
  return out[-_MAX_HELD_EXECUTIONS:]


# How many lines of a transcript, by the hash of its path, hold a request a
# held turn was noted to have yet to write (see note_held_request): the one the
# hash given is of, or any when that is empty, in a line that starts from the
# first size given on, and ends before the second.
RequestWritten = Callable[[str, str, int, int], int]


def note_held_request(
    requests: dict[str, str],
    transcript_hash: str,
    request_hash: str | None,
    ran_steps: bool,
    size: int,
    known_size: int,
    written: RequestWritten | None = None,
    *,
    noters: dict[str, str] | None = None,
    executions: Sequence[str] = (),
    keep_asks: bool = False,
) -> None:
  """Notes in ``requests`` what a turn that may not be sent has yet to write.

  By transcript, the hash of the request of that turn while the transcript
  does not hold it, or empty when it is not known or there are several. Until
  it is written, only another request can tell the next turn from that one.
  ``request_hash`` is None for an event that starts no turn, or one whose
  request is written; one that ``ran_steps`` with a ``size`` of 0, as in an
  empty transcript or where it tells no size, still tells that a turn has.
  ``noters`` keeps, by transcript, what is kept of the execution whose event
  noted the request known there (see _split_request), and ``executions`` are
  those of the event, by their hashes (see execution_hash). Only one of that
  execution, or of none, keeps that request where it ran steps: one of
  another may be of another turn, whose request is not known, also where the
  transcript grew since. One that notes it anew is kept as its noter. A
  ``size`` over ``known_size``, how large the transcript was when last named,
  tells that the request was written since, as it comes first. With
  ``written``, only once that finds it there: what else may be written first,
  as a system message or a late reply of the turn before, tells nothing.
  With ``keep_asks``, ``noters`` keeps each turn that was asked a request,
  known or not, until that turn has written it (see held_turns): two may be
  asked the same. ``request_hash`` then tells the turns that asked, as
  held_turns reads them, in the order they start; one with no execution is of
  that of the event. ``?`` is that of a turn start that does not tell it.
  """
  if not transcript_hash:
    return
  kept_by = {} if noters is None else noters
  noted = requests.get(transcript_hash)
  turns = held_turns(
      joined_request(noted or "", kept_by.pop(transcript_hash, ""))
  )
  if size > known_size and noted is not None:
    left = (
        turns_left(
            turns or [("", "")],
            lambda ask: written(transcript_hash, ask, known_size, size),
        )
        if written is not None
        else []
    )
    if not left:
      requests.pop(transcript_hash)
    turns = left if turns else []
  known = requests.get(transcript_hash)
  ran_in = sorted({held for held in executions if held})
  # What is kept of the execution of the event: none where it has several.
  mine = turn_id(ran_in[0]) if len(ran_in) == 1 else ""
  # Whether the event is of the execution that noted what is known, or none.
  of_noter = not ran_in or bool(
      mine and mine in (turn.removesuffix(_WAITED) for _request, turn in turns)
  )
  if request_hash is not None:
    asked = [
        (ask, mine + turn if turn[:1] in ("", _WAITED) else turn)
        for ask, turn in held_turns(request_hash)
    ]
    texts = {ask for ask, _turn in asked}
    request = texts.pop() if len(texts) == 1 else ""
    if known == "" and not turns and asked:
      # What is not known is of a turn before, which was held.
      turns = [("", "")]
    requests[transcript_hash] = request if known in (None, request) else ""
    turns = _merge_turns(turns, asked)
  elif ran_steps and (
      (known is None and size == 0) or (known and not of_noter)
  ):
    requests[transcript_hash] = ""
  if transcript_hash in requests:
    request = requests[transcript_hash]
    kept = _kept_turns(request, turns)
    if not keep_asks:
      kept = _last_noter(request, kept)
    if kept:
      kept_by[transcript_hash] = kept


def merge_held_asks(*noted: Mapping[str, str]) -> dict[str, str]:
  """All that ``noted`` say (see note_held_request), with each turn asked.

  Each of ``noted``, and what is returned, holds a request with its turns, as
  held_turns reads them.
  """
  out: dict[str, str] = {}
  noters: dict[str, str] = {}
  for requests in noted:
    for held_hash, value in requests.items():
      _merge_note(out, noters, held_hash, *_split_request(value))
  return _encode_requests(out, noters)


def merge_held_sizes(*known: Mapping[str, int]) -> dict[str, int]:
  """The largest size each transcript was known to have.

  As what each grew to while a skip record kept its tag (see
  add_to_skip_record).
  """
  out: dict[str, int] = {}
  for sizes in known:
    for held_hash, size in sizes.items():
      out[held_hash] = max(size, out.get(held_hash, 0))
  return out


# The last stamp this process gave (see _new_stamp).
_last_stamp = 0


def _new_stamp(known: int = 0) -> int:
  """A stamp of when a size is told now: milliseconds since the epoch.

  It takes the time, later than the time it took before in this process,
  and is later than ``known`` too: the stamp the file it goes to holds of
  that transcript, and the held marker or skip record next to it, as those
  are written under one lock, in the order their sizes were told. Each file
  keeps, with each size, its stamp, so where they are merged the one told
  last counts (see newest_held_sizes). None is larger than _MAX_STAMP, so
  one after a stamp that large is no later.
  """
  global _last_stamp
  _last_stamp = max(time.time_ns() // 1_000_000, _last_stamp + 1)
  return min(max(_last_stamp, known + 1), _MAX_STAMP)


def newest_held_sizes(
    *told: tuple[Mapping[str, int], Mapping[str, int]],
) -> tuple[dict[str, int], dict[str, int]]:
  """The size each transcript was told to have last, and its stamp.

  Each of ``told`` holds sizes, and the stamp of when each was told (see
  _new_stamp), as a held marker, a skip record or a limited turn keeps them.
  Of each transcript the size told last counts, as one smaller than told
  before is another file in its place, and what was seen last need not be
  merged last: one kept in another directory may be older. Of two told at
  once, or with no stamp, the larger counts, as a held turn may still write
  what it asked while a transcript is no larger than that; one with no stamp
  counts as told before any with one.
  """
  sizes: dict[str, int] = {}
  stamps: dict[str, int] = {}
  for known, known_stamps in told:
    for held_hash, size in known.items():
      stamp = known_stamps.get(held_hash, 0)
      if held_hash not in sizes or (stamp, size) > (
          stamps[held_hash],
          sizes[held_hash],
      ):
        sizes[held_hash] = size
        stamps[held_hash] = stamp
  return sizes, {h: s for h, s in stamps.items() if s}


def newest_held_requests(
    *told: tuple[Any, ...],
    written: RequestWritten | None = None,
    sized: Sequence[tuple[Mapping[str, int], Mapping[str, int]]] | None = None,
    noted_out: dict[str, int] | None = None,
    asks_out: dict[str, str] | None = None,
) -> dict[str, str]:
  """What the requests noted in ``told`` say together (see note_held_request).

  Each of ``told`` holds sizes, the stamp of when each was told (see
  newest_held_sizes), and the requests noted with them, as a held marker, a
  skip record or a limited turn keeps them, and may hold as well when each
  request was noted by an event that told no size (see _listed_noted). A
  request noted is found written since only by a size told later: one told
  before, or at once, may be of a transcript that did not hold it yet. It is
  looked for once, from the size noted with it to the size told last, as a
  turn start tells a retry of the held turn by a request written before that
  (see ``written``); from the start where a size told since is smaller than
  the one told before it, as that is another file. One noted while no size
  was told is looked for only from the first size told after that, as how
  large the transcript was then is not known, so a request written before
  it may be one written before the note. Of two told at once, the larger
  counts, as in newest_held_sizes. With ``sized``, only the sizes it holds,
  each with its stamp, tell that: those a turn start takes that size from.
  Where what is noted differs, the request is not known. ``noted_out``
  takes, by transcript, the latest stamp of when a request kept was noted
  while no size was told, and ``asks_out`` what is kept of the turns that were
  asked each, where each of ``told`` holds that as well (see held_turns).
  """
  measured = (
      [(known[0], known[1]) for known in told] if sized is None else sized
  )
  out: dict[str, str] = {}
  asks = {} if asks_out is None else asks_out
  for sizes, stamps, requests, *rest in told:
    unsized = rest[0] if rest else {}
    noters = rest[1] if len(rest) > 1 else {}
    for held_hash, request in requests.items():
      noted_at = stamps.get(held_hash, 0)
      unsized_at = unsized.get(held_hash, 0)
      if unsized_at <= noted_at:
        unsized_at = 0
      # By stamp, the largest size told after the note.
      later: dict[int, int] = {}
      for known, known_stamps in measured:
        stamp = known_stamps.get(held_hash, 0)
        if held_hash in known and stamp > max(noted_at, unsized_at):
          later[stamp] = max(known[held_hash], later.get(stamp, 0))
      order = sorted(later)
      if unsized_at and order:
        known_size = last = later[order.pop(0)]
      else:
        known_size = last = sizes.get(held_hash, 0)
      noted = {held_hash: request}
      kept = {held_hash: noters.get(held_hash, "")}
      if order:
        for stamp in order:
          if later[stamp] < last:
            known_size = 0
          last = later[stamp]
        note_held_request(
            noted,
            held_hash,
            None,
            False,
            last,
            known_size,
            written,
            noters=kept,
            keep_asks=True,
        )
      if noted_out is not None and unsized_at and held_hash in noted:
        noted_out[held_hash] = max(unsized_at, noted_out.get(held_hash, 0))
      if held_hash in noted:
        kept_of = kept.get(held_hash, "")
        _merge_note(out, asks, held_hash, noted[held_hash], kept_of)
  return out


def noted_by_another(
    told: Sequence[tuple[Any, ...]],
    transcript_hash: str,
    executions: Sequence[str],
    *,
    size: int | None = None,
    written: RequestWritten | None = None,
) -> bool:
  """Whether ``told`` notes a request no one of ``executions`` noted.

  Each of ``told`` holds what newest_held_requests takes of a held marker, a
  skip record or a limited turn, and then what is kept of the noter of each
  request known (see held_turns). An event that ran steps in the
  transcript ``transcript_hash`` is the hash of, while one of them notes
  there a request known that an event of another execution, or of none,
  noted, may be of another turn, whose request is not known (see
  note_held_request). So what that event notes says so, also where nothing
  was noted, as else the request would count where the two are merged.
  ``executions`` are those of the event, by their hashes (see
  execution_hash): one of none notes nothing so. A request found written
  since counts neither (see newest_held_requests for ``written``), also by
  ``size``, how large the transcript is now, where that is known, as told
  after all ``told`` holds.
  """
  ran_in = sorted({held for held in executions if held})
  if not transcript_hash or not ran_in:
    return False
  # What is kept of the execution of the event: none where it has several.
  mine = turn_id(ran_in[0]) if len(ran_in) == 1 else ""
  sized = [(known[0], known[1]) for known in told]
  if size is not None:
    sized.append(({transcript_hash: size}, {transcript_hash: _MAX_STAMP}))
  # By request known, what is kept of each execution that noted it. One only
  # turns that waited were asked is of no held turn.
  noted_by: dict[str, set[str]] = {}
  for known in told:
    kept: dict[str, str] = {}
    request = newest_held_requests(
        known, written=written, sized=sized, asks_out=kept
    ).get(transcript_hash)
    turns = kept.get(transcript_hash, "").split(":")
    if request and not all(has_waited(turn) for turn in turns):
      noted_by.setdefault(request, set()).update(
          turn.removesuffix(_WAITED) for turn in turns
      )
  return any(not mine or mine not in by for by in noted_by.values())


def limited_turn_stamps(limited: Mapping[str, Any]) -> dict[str, int]:
  """When each size ``limited`` holds was told (see limit_turn)."""
  sizes = limited.get("z")
  return _listed_stamps(
      limited.get("s"),
      limited.get("t"),
      sizes if isinstance(sizes, dict) else {},
  )


def limited_turn_requests(
    limited: Mapping[str, Any],
    noters_out: dict[str, str] | None = None,
    keep_asks: bool = False,
) -> dict[str, str]:
  """The requests ``limited`` notes (see limit_turn and note_held_request).

  ``noters_out`` takes what is kept of the noter of each that is known,
  where it has one, and with ``keep_asks`` what was asked of each that is not
  (see _sanitize_requests).
  """
  raw = limited.get("r")
  if not isinstance(raw, dict):
    return {}
  return _sanitize_requests(
      raw, [h for h in raw if _is_hex_hash(h)], noters_out, keep_asks
  )


def limited_turn_noted(limited: Mapping[str, Any]) -> dict[str, int]:
  """When each request ``limited`` holds was noted while no size was told.

  See limit_turn and _listed_noted.
  """
  requests = limited.get("r")
  return _listed_noted(
      limited.get("s"),
      limited.get("t"),
      requests if isinstance(requests, dict) else {},
      limited_turn_stamps(limited),
  )


def _sanitize_limited_turn(raw: Any) -> tuple[dict[str, Any], bool]:
  """The valid ``limited_turn`` (see limit_turn), and whether part is lost."""
  if raw is None:
    return {}, False
  if not isinstance(raw, dict):
    return {}, True
  hashes, lost = _sanitize_transcript_hashes(raw.get("t"))
  limits = {key: True for key in ("d", "w") if raw.get(key) is True}
  if not limits:
    return {}, True
  out: dict[str, Any] = {"t": hashes, **limits}
  sizes = _sanitize_sizes(raw.get("z"), hashes)
  noters: dict[str, str] = {}
  requests = _sanitize_requests(raw.get("r"), hashes, noters, True)
  stamps = _listed_stamps(raw.get("s"), raw.get("t"), sizes)
  told = _listed_told(
      hashes,
      sizes,
      stamps,
      requests,
      _listed_noted(raw.get("s"), raw.get("t"), requests, stamps),
  )
  if sizes:
    out["z"] = sizes
  if any(told):
    out["s"] = told
  if requests:
    out["r"] = _encode_requests(requests, noters)
  executions = merge_execution_hashes(raw.get("e"))
  if executions:
    out["e"] = executions
  return out, lost


def _first_told_from(size: int, read_to: int | None) -> int:
  """Where a request noted with no size told is looked for from.

  ``size`` is the first told since: what is before it may be of a turn before
  the one noted, so none is looked for there. Where that is the only one held
  since the transcript was read, ``read_to`` tells how far it was read: what
  follows is of that turn.
  """
  return size if read_to is None else min(size, read_to)


def limit_turn(
    state: dict[str, Any],
    transcript_hash: str = "",
    size: int = 0,
    *,
    dry_run: bool = False,
    without_text: bool = False,
    request_hash: str | None = None,
    ran_steps: bool = False,
    execution: str = "",
    request_written: RequestWritten | None = None,
    current_size: bool = False,
    read_to: int | None = None,
) -> None:
  """Notes in ``state`` that the turn in progress ran steps under limits.

  An event that a policy blocks leaves the steps of its turn for a later one.
  What the turn ran then keeps its limits whatever the conversation is later
  under, also what it writes late or what is read of it again: ``limited_turn``
  holds them until the next turn starts, which skips what this one left (see
  handle_hook). With ``dry_run`` (``d``) its events are dry-run; else, with
  ``without_text`` (``w``), as for one a policy that could not be read blocked,
  they send no text. Those set before stay. ``t`` lists the transcripts its
  events named, ``z`` how large each was then, where that is known, ``r`` the
  request the turn has yet to write (see note_held_request for
  ``request_written``), and ``e`` the executions its events ran in, by the
  hash ``execution`` is of the one of this event (see execution_hash). With
  ``current_size``, as of an event that tells how large the transcript is
  now, a smaller ``size`` is another file, read from its start: ``z`` keeps
  that size, 0 for an empty one, and a request noted there is looked for in
  all of it. Else a ``size`` of 0 keeps the one known. ``s`` holds, by place
  in ``t``, the stamp of when each size was told (see newest_held_sizes):
  now with ``current_size``, else none, as of where a read ended, which
  counts as told before any size an event told. Where an event that tells
  no size, with a ``size`` of 0 and no ``current_size``, names a request or
  ran steps, ``s`` holds as well when it noted the request there, in a pair
  with that stamp (see _listed_noted), also where that was noted already:
  how large the transcript was then is not known, and steps it ran may be
  written after a size told since, so the request is looked for only from
  the size told first after that. ``r`` keeps with a request known what is
  kept of the execution whose event noted it (see _split_request), as one of
  another may be of another turn (see note_held_request).
  """
  raw = state.get("limited_turn")
  limited = dict(raw) if isinstance(raw, dict) else {}
  stamps = limited_turn_stamps(limited)
  noted = limited_turn_noted(limited)
  unsized_at = noted.pop(transcript_hash, 0)
  hashes = [h for h in limited.get("t") or [] if h != transcript_hash]
  sizes = dict(limited.get("z") or {})
  known_size = sizes.get(transcript_hash, 0)
  if unsized_at:
    # The first size told since the note is where it is looked for from, but
    # where only one turn may be noted since the transcript was read.
    alone = (
        transcript_hash not in sizes
        and len({*(limited.get("e") or ()), execution} - {""}) < 2
    )
    known_size = _first_told_from(size, read_to if alone else None)
  elif current_size and size < known_size:
    known_size = 0
  # A later event of the turn that is not blocked lists one only with room.
  if _is_hex_hash(transcript_hash) and (
      dry_run or without_text or len(hashes) < _MAX_HELD_TRANSCRIPTS
  ):
    hashes.append(transcript_hash)
    if size > 0 or current_size:
      sizes[transcript_hash] = size
      known_stamp = stamps.pop(transcript_hash, 0)
      if current_size:
        stamps[transcript_hash] = _new_stamp(max(known_stamp, unsized_at))
  if len(hashes) > _MAX_HELD_TRANSCRIPTS:
    del hashes[: len(hashes) - _MAX_HELD_TRANSCRIPTS]
    state["held_transcript_hashes_overflowed"] = True
  out: dict[str, Any] = {"t": hashes}
  if dry_run or limited.get("d"):
    out["d"] = True
  if without_text or limited.get("w"):
    out["w"] = True
  sizes = _sanitize_sizes(sizes, hashes)
  if sizes:
    out["z"] = sizes
  noters: dict[str, str] = {}
  requests = limited_turn_requests(limited, noters, True)
  note_held_request(
      requests,
      transcript_hash,
      request_hash,
      ran_steps,
      size,
      known_size,
      request_written,
      noters=noters,
      executions=[execution] if execution else [],
      keep_asks=True,
  )
  if transcript_hash in requests and not current_size:
    if not size and (request_hash is not None or ran_steps):
      noted[transcript_hash] = _new_stamp(
          max(unsized_at, stamps.get(transcript_hash, 0))
      )
    elif unsized_at:
      noted[transcript_hash] = unsized_at
  requests = _sanitize_requests(requests, hashes)
  told = _listed_told(hashes, sizes, stamps, requests, noted)
  if any(told):
    out["s"] = told
  if requests:
    out["r"] = _encode_requests(requests, noters)
  executions = merge_execution_hashes(
      limited.get("e"), [execution] if execution else []
  )
  if executions:
    out["e"] = executions
  state["limited_turn"] = out


def _sanitize_unwritten(raw: Any) -> dict[str, Any]:
  """The valid ``turn_request_unwritten`` (see _put_held_transcripts)."""
  if not isinstance(raw, dict):
    return {}
  asked = joined_request(*_split_request(raw.get("a")))
  held_hash, size, stamp = raw.get("t"), raw.get("z"), raw.get("s")
  if not asked or not _is_stamp(stamp):
    return {}
  return {
      "a": asked,
      "t": held_hash if _is_hex_hash(held_hash) else "",
      "z": size if type(size) is int and size > 0 else 0,
      "s": stamp,
  }


def _put_held_transcripts(
    target: dict[str, Any], source: Mapping[str, Any]
) -> None:
  """Copies the transcripts ``source`` keeps track of into ``target``, cleaned.

  ``held_transcript_hashes`` lists transcripts that hold steps a blocked event
  left, which keep their limits until each is read to its end.
  ``skip_transcript_hashes`` lists transcripts a held turn ran in before the
  conversation had state; each is read only from where it ends when first
  read. ``held_transcript_hashes_overflowed`` records that one was lost track
  of, so the conversation stays restricted for good. ``held_marker_tag`` is
  the tag of the held marker the last turn start skipped such a turn for
  (see read_held_marker_with_tag). ``held_until_request`` lists transcripts
  such a turn may still write steps to, dropped up to the next turn's request
  (see _sanitize_held_until), ``skip_transcript_sizes`` how large each of
  ``skip_transcript_hashes`` was when that turn last named it, and
  ``skip_transcript_requests`` the request it had yet to write (see
  note_held_request and held_asks). ``held_unnamed`` records that none was known when it was
  skipped, so the next one named is skipped as well. ``limited_turn`` holds the
  limits of the turn in progress (see limit_turn).
  ``blocked_execution_hashes`` lists the executions of turns that ended held or
  blocked, whose late events send nothing (see execution_hash).
  ``turn_request_unwritten`` holds what the turn in progress was asked (``a``,
  see held_turns), while its transcript did not hold that as it started, after
  each turn before that had yet to write the same, that transcript, how large
  it was then, and the stamp of when (see handle_hook).
  """
  held, held_over = _sanitize_transcript_hashes(
      source.get("held_transcript_hashes")
  )
  skip, skip_over = _sanitize_transcript_hashes(
      source.get("skip_transcript_hashes")
  )
  until, until_over = _sanitize_held_until(source.get("held_until_request"))
  limited, limited_over = _sanitize_limited_turn(source.get("limited_turn"))
  asks: dict[str, str] = {}
  requests = _sanitize_requests(
      source.get("skip_transcript_requests"), skip, asks, True
  )
  overflowed = (
      source.get("held_transcript_hashes_overflowed") is True
      or held_over
      or skip_over
      or until_over
      or limited_over
  )
  tag = source.get("held_marker_tag")
  for key, value in (
      ("held_transcript_hashes", held),
      ("held_transcript_hashes_overflowed", overflowed),
      ("skip_transcript_hashes", skip),
      (
          "skip_transcript_sizes",
          _sanitize_sizes(
              source.get("skip_transcript_sizes"), skip, allow_zero=False
          ),
      ),
      (
          "skip_transcript_requests",
          _encode_requests(requests, asks),
      ),
      ("held_unnamed", source.get("held_unnamed") is True),
      ("held_until_request", until),
      ("limited_turn", limited),
      ("held_marker_tag", tag if _is_held_marker_tag(tag) else ""),
      (
          "blocked_execution_hashes",
          merge_execution_hashes(source.get("blocked_execution_hashes")),
      ),
      (
          "turn_request_unwritten",
          _sanitize_unwritten(source.get("turn_request_unwritten")),
      ),
  ):
    if value:
      target[key] = value
    else:
      target.pop(key, None)


def _note_legacy_child_roots(
    merged: dict[str, Any], parsed: Mapping[str, Any]
) -> None:
  """Marks ``merged`` as loaded from a file saved before children were listed.

  Such a file names only the last child workspace the conversation ran in,
  and under metadata_only only by the hash of its path, so the hook searches
  for it (see handle_hook). The mark is never saved.
  """
  if "child_workspace_roots" in parsed:
    merged.pop("_legacy_child_roots", None)
  else:
    merged["_legacy_child_roots"] = True


def _has_call_tracking_schema(parsed: Mapping[str, Any]) -> bool:
  raw_flag = parsed.get("call_tracking_v2")
  if raw_flag is True:
    return True
  return any(bool(parsed.get(k)) for k in _CALL_TRACKING_SCHEMA_KEYS)


def _default_state(conversation_id: str) -> dict[str, Any]:
  return {
      "version": _STATE_VERSION,
      "call_tracking_v2": True,
      "conversation_id": conversation_id,
      "privacy_mode": "",
      "dry_run": False,
      "workspace_root": "",
      "workspace_root_hash": "",
      "effective_workspace_root": "",
      "effective_workspace_root_hash": "",
      "child_workspace_roots": [],
      "owner_destination_key": "",
      "config_path": "",
      "updated_at": 0.0,
      "session_started": False,
      "invocation_num": 0,
      "max_invocation_num": 0,
      "invocation_id": "",
      "trace_id": "",
      "invocation_span_id": "",
      "invocation_start_ms": 0,
      "turn_started_ms": 0,
      "turn_active": False,
      "turn_awaiting_user_input": False,
      "turn_preseeded": False,
      "turn_preseed_textless": False,
      "turn_preseed_user_step_index": None,
      "backlog_post_inv_seen": False,
      "turn_had_post_inv": False,
      "turn_had_tx_planner": False,
      "turn_emitted_tx_count": 0,
      "turn_transcript_rotated": False,
      "turn_user_hash": "",
      "turn_execution_id": "",
      "pre_inv_step_baseline": 0,
      "fallback_seq": 0,
      "current_call_index": None,
      "pending_llm_call_indices": [],
      "llm_call_bounds": {},
      "llm_timing": {},
      "emitted_planner_call_indices": [],
      "emitted_planner_step_calls": {},
      "emitted_planner_step_records": {},
      "recent_fallbacks": [],
      "completed_exec_calls": [],
      "last_turn_completed_calls": [],
      "last_stopped_turn": {},
      "prior_stopped_turns": [],
      "turn_completed_tools": [],
      "deferred_turns": [],
      "stop_retry_replies": {},
      "stop_retry_destinations": {},
      "last_assistant_text": "",
      "last_assistant_text_bytes": 0,
      "last_assistant_text_truncated": False,
      "last_model": "",
      "open_tool_spans": {},
      "completed_tool_spans": {},
      "step_tool_meta": {},
      "step_tool_meta_queue": {},
      "pending_planner_tool_names": [],
      "planner_tool_calls": {},
      "used_planner_slots": {},
      "explicit_used_planner_slots": {},
      "transcript_offset": 0,
      "transcript_inode": 0,
      "transcript_prefix_digest": "",
      "transcript_path": "",
      "transcript_path_hash": "",
      "oversized_line_warn": {},
      "prior_transcript_path_hashes": [],
      "prior_transcript_offsets": {},
      "prior_tx_user_hashes": [],
      "prior_tx_exec_fps": [],
      "emitted_steps": [],
      "emitted_tool_steps": [],
      "emitted_tool_spans": [],
      "reconciled_tool_spans": [],
      "unhooked_tool_steps": {},
      "emitted_tool_sigs": {},
      "emitted_planner_steps": [],
      "awaiting_emitted_steps": [],
      "pending_hook_user_hashes": [],
      "pending_hook_turns": [],
      "transcript_emitted_user_hashes": [],
  }


_EXEC_INV_SEP_RE = re.compile(r":inv-([0-9]+)\|(.*)$")


def _split_inv_num(inv_id: Any) -> int | None:
  if not isinstance(inv_id, str) or ":inv-" not in inv_id:
    return None
  tail = inv_id.rsplit(":inv-", 1)[1]
  if tail.isascii() and tail.isdigit():
    val = int(tail)
    if val > 0:
      return val
  return None


def _scrub_stopped_turn_for_checkpoint(lst: dict[str, Any]) -> dict[str, Any]:
  if not lst:
    return {}
  inv_n = _split_inv_num(lst.get("i"))
  if inv_n is None:
    return {}
  out = dict(lst)
  out.pop("i", None)
  out["inv_n"] = inv_n
  return out


def _scrub_inv_field_for_checkpoint(
    item: dict[str, Any], *, key: str = "i"
) -> dict[str, Any]:
  out = dict(item)
  if key not in out:
    return out
  inv_n = _split_inv_num(out.pop(key, None))
  if inv_n is not None:
    out["inv_n"] = inv_n
  return out


def _scrub_completed_exec_entry(entry: str, conv_id: Any = None) -> str:
  if isinstance(conv_id, str) and conv_id:
    prefix = f"{conv_id}:inv-"
    if entry.startswith(prefix):
      tail = entry[len(conv_id) + 1 :]
      inv_part = tail.split("|", 1)[0][4:] if "|" in tail else ""
      if inv_part.isascii() and inv_part.isdigit() and int(inv_part) > 0:
        return tail
  if "|" in entry:
    m = _EXEC_INV_SEP_RE.search(entry)
    if m and int(m.group(1)) > 0:
      return f"inv-{int(m.group(1))}|{m.group(2)}"
  return entry


_STOP_RETRY_KEY_SUFFIX_RE = re.compile(r"inv-([0-9]+):exec-([0-9]+)\Z")


def _scrub_stop_retry_key(key: str, conv_id: Any = None) -> str:
  if isinstance(conv_id, str) and conv_id:
    prefix = f"{conv_id}:inv-"
    if key.startswith(prefix):
      tail = key[len(conv_id) + 1 :]
      if _STOP_RETRY_KEY_SUFFIX_RE.fullmatch(tail):
        return tail
  m = _STOP_RETRY_KEY_SUFFIX_RE.search(key)
  if m:
    prefix_end = m.start()
    if prefix_end == 0 or key[prefix_end - 1] == ":":
      return f"inv-{int(m.group(1))}:exec-{int(m.group(2))}"
  return key


def _restore_stop_retry_key(key: str, conversation_id: str) -> str:
  if (
      conversation_id
      and key.startswith("inv-")
      and _STOP_RETRY_KEY_SUFFIX_RE.fullmatch(key)
  ):
    return f"{conversation_id}:{key}"
  return key


def _sanitize_completed_tool_entries(
    raw: Any, *, privacy_mode: str | None = None
) -> list[dict[str, Any]]:
  if not isinstance(raw, list):
    return []
  out: list[dict[str, Any]] = []
  for item in raw[-32:]:
    if not isinstance(item, Mapping):
      continue
    entry: dict[str, Any] = {}
    st_val = item.get("st")
    if isinstance(st_val, int) and not isinstance(st_val, bool) and st_val >= 0:
      entry["st"] = st_val
    cid_val = item.get("id")
    if isinstance(cid_val, str) and cid_val:
      entry["id"] = cid_val[:128]
    sp_val = item.get("sp")
    if isinstance(sp_val, str) and sp_val:
      entry["sp"] = sp_val[:64]
    name_val = item.get("n")
    if isinstance(name_val, str) and name_val:
      entry["n"] = name_val[:128]
    if item.get("f") is True:
      entry["f"] = True
    if item.get("h") is True:
      entry["h"] = True
    ec_val = item.get("ec")
    if (
        isinstance(ec_val, int)
        and not isinstance(ec_val, bool)
        and _MIN_INT64 <= ec_val <= _MAX_INT64
    ):
      entry["ec"] = ec_val
    for eh_key in ("eh", "eh2"):
      eh_val = item.get(eh_key)
      if (
          privacy_mode != "metadata_only"
          and isinstance(eh_val, str)
          and len(eh_val) == 16
          and _is_hex_hash(eh_val)
      ):
        entry[eh_key] = eh_val
    if "sp" in entry or "id" in entry or "st" in entry:
      out.append(entry)
  return out


def _sanitize_last_stopped_turn(
    raw: Any, *, privacy_mode: str | None = None
) -> dict[str, Any]:
  if not isinstance(raw, Mapping):
    return {}
  inv_id = raw.get("i")
  trace_id = raw.get("t")
  span_id = raw.get("s")
  if (
      not isinstance(inv_id, str)
      or not inv_id
      or not _is_hex_hash(trace_id)
      or not _is_hex_hash(span_id)
  ):
    return {}
  raw_x = raw.get("x")
  raw_c = _sanitize_call_index(raw.get("c"))
  raw_rb = raw.get("rb")
  rb = (
      raw_rb
      if isinstance(raw_rb, int) and not isinstance(raw_rb, bool) and raw_rb >= 0
      else 0
  )
  raw_rh = raw.get("rh")
  rh = ""
  if isinstance(raw_rh, str) and raw_rh:
    if raw_rh.startswith("bytes:") or (
        privacy_mode != "metadata_only" and _is_hex_hash(raw_rh)
    ):
      rh = raw_rh[:64]
  raw_fb_eid = raw.get("fb_event_id")
  clean_unidx: list[dict[str, Any]] = []
  raw_unidx = raw.get("unindexed_fbs")
  if isinstance(raw_unidx, list):
    for entry in raw_unidx[-8:]:
      if not isinstance(entry, Mapping):
        continue
      u_e = entry.get("e")
      if not _is_hex_hash(u_e):
        continue
      u_rb_raw = entry.get("rb")
      u_rb = (
          u_rb_raw
          if isinstance(u_rb_raw, int)
          and not isinstance(u_rb_raw, bool)
          and u_rb_raw >= 0
          else 0
      )
      u_rh_raw = entry.get("rh")
      u_rh = ""
      if isinstance(u_rh_raw, str) and u_rh_raw:
        if u_rh_raw.startswith("bytes:") or (
            privacy_mode != "metadata_only" and _is_hex_hash(u_rh_raw)
        ):
          u_rh = u_rh_raw[:64]
      clean_unidx_entry: dict[str, Any] = {"rh": u_rh, "rb": u_rb, "e": str(u_e)}
      u_p = entry.get("p")
      if isinstance(u_p, int) and not isinstance(u_p, bool) and u_p >= 0:
        clean_unidx_entry["p"] = u_p
      if entry.get("dr") is True:
        clean_unidx_entry["dr"] = True
      if _sanitize_outcome(entry.get("er")) is not None:
        clean_unidx_entry["er"] = entry["er"]
      u_m = entry.get("m")
      if isinstance(u_m, str) and u_m.strip():
        clean_unidx_entry["m"] = u_m.strip()[:64]
      for tk in ("in", "out", "th", "ca", "tc"):
        tv = entry.get(tk)
        if isinstance(tv, int) and not isinstance(tv, bool) and tv >= 0:
          clean_unidx_entry[tk] = tv
      clean_unidx.append(clean_unidx_entry)
  clean_lst: dict[str, Any] = {
      "i": inv_id[:_MAX_INV_ID_CHARS],
      "t": str(trace_id),
      "s": str(span_id),
      "x": str(raw_x) if _is_hex_hash(raw_x) else "",
      "has_x": bool(raw.get("has_x") is True),
      "c": raw_c,
      "empty_tx": bool(raw.get("empty_tx") is True),
      "rb": rb,
      "rh": rh,
      "emitted_fb": bool(raw.get("emitted_fb") is True),
      "fb_event_id": str(raw_fb_eid) if _is_hex_hash(raw_fb_eid) else "",
      "unindexed_fbs": clean_unidx,
  }
  if raw.get("dr") is True:
    clean_lst["dr"] = True
  if raw.get("df") is True:
    clean_lst["df"] = True
  if _sanitize_outcome(raw.get("er")) is not None:
    clean_lst["er"] = raw["er"]
  if "du" in raw and isinstance(raw.get("du"), bool):
    clean_lst["du"] = bool(raw.get("du"))
  raw_uh = raw.get("uh")
  if _is_hex_hash(raw_uh):
    clean_lst["uh"] = str(raw_uh)
  raw_tx = raw.get("tx")
  if _is_hex_hash(raw_tx):
    clean_lst["tx"] = str(raw_tx)
  raw_en = raw.get("en")
  if isinstance(raw_en, int) and not isinstance(raw_en, bool) and raw_en > 0:
    clean_lst["en"] = raw_en
  raw_ec = raw.get("ec")
  if isinstance(raw_ec, list):
    clean_ec = sorted({
        int(x)
        for x in raw_ec
        if isinstance(x, int) and not isinstance(x, bool) and x >= 0
    })[-32:]
    if clean_ec:
      clean_lst["ec"] = clean_ec
  raw_et = raw.get("et")
  if isinstance(raw_et, int) and not isinstance(raw_et, bool) and raw_et > 0:
    clean_lst["et"] = raw_et
  clean_tl = _sanitize_completed_tool_entries(
      raw.get("tl"), privacy_mode=privacy_mode
  )
  if clean_tl:
    clean_lst["tl"] = clean_tl
  return clean_lst


def _sanitize_prior_stopped_turns(
    raw: Any, *, privacy_mode: str | None = None, conversation_id: str = ""
) -> list[dict[str, Any]]:
  if not isinstance(raw, list):
    return []
  dedup: dict[tuple[str, str], dict[str, Any]] = {}
  for item in raw:
    if not isinstance(item, Mapping):
      continue
    cand = item
    if conversation_id and not cand.get("i"):
      inv_n = cand.get("inv_n")
      if isinstance(inv_n, int) and not isinstance(inv_n, bool) and inv_n > 0:
        cand = {**cand, "i": f"{conversation_id}:inv-{inv_n}"}
    clean = _sanitize_last_stopped_turn(cand, privacy_mode=privacy_mode)
    if clean:
      key = (str(clean.get("t") or ""), str(clean.get("i") or ""))
      dedup.pop(key, None)
      dedup[key] = clean
  return list(dedup.values())[-_MAX_PRIOR_STOPPED_TURNS:]


def _deferred_text(value: Any, privacy_mode: str | None) -> str:
  """Returns a hook field of a deferred turn as it may be kept on disk.

  As in rows, secrets are redacted, and paths too under metadata_only. The
  secrets go first, so that a path cannot hide the key before one. Under
  metadata_only, a field that still has a path after that is not kept. It
  is "" too for a field longer than 256 characters before or after.
  """
  if not isinstance(value, str) or not 1 <= len(value) <= 256:
    return ""
  value = sanitize_mod.redact_text(value)
  if privacy_mode == "metadata_only":
    value = sanitize_mod.strip_absolute_paths(value)
    if _DEFERRED_PATH_LEFT_RE.search(value):
      return ""
  return value if len(value) <= 256 else ""


def _set_deferred_hook_fields(
    out: dict[str, Any],
    exec_id: Any,
    ctx: Any,
    privacy_mode: str | None,
) -> None:
  """Sets a deferred turn's execution ID (`x`) and hook fields (`ctx`).

  An execution ID that redaction or the privacy mode would change is kept
  only as the fingerprint (`xf`) that the turn's completed calls get.
  """
  if isinstance(exec_id, str) and exec_id:
    if _deferred_text(exec_id, privacy_mode) == exec_id:
      out["x"] = exec_id
    else:
      out["xf"] = hashlib.sha256(
          exec_id.encode("utf-8", errors="replace")
      ).hexdigest()[:12]
  if isinstance(ctx, Mapping):
    clean_ctx = {
        k: _deferred_text(ctx.get(k), privacy_mode) for k in _DEFERRED_CTX_KEYS
    }
    clean_ctx = {k: v for k, v in clean_ctx.items() if v}
    if clean_ctx:
      out["ctx"] = clean_ctx


def _sanitize_deferred_turns(
    raw: Any, *, privacy_mode: str | None = None
) -> list[dict[str, Any]]:
  """Keeps the well-formed stopped turns that still have steps on disk.

  Each one is a turn whose Stop left steps unread: its IDs (`i`, `t`, `s`),
  the transcript's path hash (`tx`) and inode (`ino`), and the file's size at
  the Stop (`e`), which ends the turn's steps. `pc` holds the model calls of
  its unwritten replies in their order (None for no call), and `pi` whether
  each was inferred. Steps whose line ends after `r` still need theirs: they
  come from `pp`, the calls that were still pending, with their step bounds
  in `pb`. `f` counts the drains that failed, and `k` those cut off with their
  hook (see mark_deferred_drain). `uh`, `x` (or its fingerprint `xf`) and `ctx`
  are the turn's prompt hash, execution ID and hook fields. `ar` is there when
  the turn's answer is still to be written: the number (`n`) and time in ms
  (`at`) of its Stop, and the last reply known, as in `stop_retry_replies`.
  `fe` is the index of the reply that only repeats the error of a failed Stop,
  and `ed` the digest of that error (llm_errors.error_digest), under `full` only.
  The oldest comes first and each one ends after the one before.
  """
  if not isinstance(raw, list):
    return []
  out: list[dict[str, Any]] = []
  for entry in raw:
    if len(out) >= _MAX_DEFERRED_TURNS:
      break
    if not isinstance(entry, Mapping):
      continue
    inv_id, ino, end = entry.get("i"), entry.get("ino"), entry.get("e")
    if (
        not isinstance(inv_id, str)
        or not 1 <= len(inv_id) <= _MAX_INV_ID_CHARS
        or not all(_is_hex_hash(entry.get(k)) for k in ("t", "s", "tx"))
        or not all(
            isinstance(v, int) and not isinstance(v, bool) and 0 < v <= _MAX_INT64
            for v in (ino, end)
        )
        or (out and end <= out[-1]["e"])
    ):
      continue
    raw_calls = entry.get("pc")
    calls: list[int | None] = [
        c
        if isinstance(c, int) and not isinstance(c, bool) and 0 <= c <= _MAX_INT64
        else None
        for c in (raw_calls if isinstance(raw_calls, list) else ())
    ]
    raw_inferred = entry.get("pi")
    inferred = raw_inferred if isinstance(raw_inferred, list) else []
    clean: dict[str, Any] = {
        "i": inv_id,
        "t": str(entry["t"]),
        "s": str(entry["s"]),
        "tx": str(entry["tx"]),
        "ino": ino,
        "e": end,
        "pc": calls[:_MAX_PENDING_LLM_CALLS],
        "pi": [
            k < len(inferred) and inferred[k] is True
            for k in range(min(len(calls), _MAX_PENDING_LLM_CALLS))
        ],
    }
    raw_r = entry.get("r")
    # Calls cut from `pc` leave later steps without theirs: none can be planned.
    if (
        isinstance(raw_r, int)
        and not isinstance(raw_r, bool)
        and 0 <= raw_r <= end
        and len(calls) <= _MAX_PENDING_LLM_CALLS
    ):
      clean["r"] = raw_r
      raw_pending = entry.get("pp")
      if isinstance(raw_pending, list):
        pending: list[int] = []
        for c in raw_pending[:_MAX_PENDING_LLM_CALLS]:
          if (
              isinstance(c, int)
              and not isinstance(c, bool)
              and 0 <= c <= _MAX_INT64
              and c not in pending
          ):
            pending.append(c)
        clean["pp"] = pending
        wanted = {str(c) for c in pending}
        bounds = {
            k: v
            for k, v in _sanitize_llm_call_bounds(entry.get("pb")).items()
            if k in wanted
        }
        if bounds:
          clean["pb"] = bounds
    raw_fails = entry.get("f")
    if (
        isinstance(raw_fails, int)
        and not isinstance(raw_fails, bool)
        and 1 <= raw_fails <= _MAX_DEFERRED_DRAIN_FAILS
    ):
      clean["f"] = raw_fails
    raw_kills = entry.get("k")
    if (
        isinstance(raw_kills, int)
        and not isinstance(raw_kills, bool)
        and raw_kills >= 1
    ):
      clean["k"] = min(raw_kills, _MAX_DEFERRED_DRAIN_KILLS + 1)
    answer = entry.get("ar")
    if isinstance(answer, Mapping) and all(
        isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= cap
        for v, cap in (
            (answer.get("n"), _MAX_INT64),
            (answer.get("at"), _MAX_TIME_MS),
        )
    ):
      known = _sanitize_stop_retry_replies(
          {"ar": dict(answer)}, privacy_mode=privacy_mode
      ).get("ar", {})
      clean["ar"] = {
          "n": answer["n"],
          "at": answer["at"],
          **{k: known[k] for k in ("text", "bytes", "truncated") if k in known},
      }
    echo = entry.get("fe")
    if isinstance(echo, int) and not isinstance(echo, bool) and 0 <= echo <= _MAX_INT64:
      clean["fe"] = echo
      digest = entry.get("ed")
      if privacy_mode != "metadata_only" and _is_hex_hash(digest):
        clean["ed"] = digest
    if _is_hex_hash(entry.get("uh")):
      clean["uh"] = str(entry["uh"])
    _set_deferred_hook_fields(
        clean, entry.get("x"), entry.get("ctx"), privacy_mode
    )
    raw_fp = entry.get("xf")
    if "x" not in clean and _is_hex_hash(raw_fp) and len(raw_fp) == 12:
      clean.setdefault("xf", str(raw_fp))
    out.append(clean)
  return out


def _sanitize_oversized_line_warn(raw: Any) -> dict[str, Any]:
  """Keeps the last oversized-line warning record only if it is well formed.

  It holds the inode (`i`) and offset (`o`) of the last line reported, when
  that line went to errors.log (`t`), and how many were held back since (`n`).
  """
  if not isinstance(raw, Mapping):
    return {}
  ino, off, cnt, when = raw.get("i"), raw.get("o"), raw.get("n"), raw.get("t")
  if not all(
      isinstance(v, int) and not isinstance(v, bool) and v >= 0
      for v in (ino, off, cnt)
  ):
    return {}
  if (
      not isinstance(when, (int, float))
      or isinstance(when, bool)
      or not math.isfinite(when)
      or when < 0
  ):
    return {}
  return {"i": ino, "o": off, "t": float(when), "n": min(cnt, _MAX_INT64)}


def _sanitize_open_tool_spans(raw: Any) -> dict[str, dict[str, Any]]:
  if not isinstance(raw, dict):
    return {}
  out: dict[str, dict[str, Any]] = {}
  items = list(raw.items())[-_MAX_OPEN_TOOL_SPANS:]
  for k, v in items:
    if not isinstance(k, str) or not k or not isinstance(v, dict):
      continue
    span_id = v.get("span_id")
    started_ms = v.get("started_ms")
    name = v.get("name")
    step_idx = v.get("step_idx")
    clean_step = (
        step_idx
        if isinstance(step_idx, int)
        and not isinstance(step_idx, bool)
        and step_idx >= 0
        else None
    )
    entry: dict[str, Any] = {
        "span_id": str(span_id)[:64] if isinstance(span_id, str) else "",
        "started_ms": (
            started_ms
            if isinstance(started_ms, int)
            and not isinstance(started_ms, bool)
            and 0 <= started_ms <= _MAX_TIME_MS
            else 0
        ),
        "name": str(name)[:128] if isinstance(name, str) else "unknown",
        "step_idx": clean_step,
    }
    for id_key, max_len in (
        ("tool_call_id", 128),
        ("trace_id", 64),
        ("invocation_id", 128),
        ("parent_span_id", 64),
    ):
      val = v.get(id_key)
      if isinstance(val, str) and val:
        entry[id_key] = val[:max_len]
    turn_ms = v.get("turn_ms")
    if (
        isinstance(turn_ms, int)
        and not isinstance(turn_ms, bool)
        and 0 <= turn_ms <= _MAX_TIME_MS
    ):
      entry["turn_ms"] = turn_ms
    exec_fp = v.get("exec_fp")
    if (
        isinstance(exec_fp, str)
        and len(exec_fp) == 24
        and _is_hex_hash(exec_fp)
    ):
      entry["exec_fp"] = exec_fp
    out[k[:128]] = entry
  return out


def _sanitize_completed_tool_spans(raw: Any) -> dict[str, dict[str, Any]]:
  if not isinstance(raw, dict):
    return {}
  out: dict[str, dict[str, Any]] = {}
  items = list(raw.items())[-_MAX_COMPLETED_TOOL_SPANS:]
  for k, v in items:
    if not isinstance(k, str) or not k or not isinstance(v, dict):
      continue
    span_id = v.get("span_id")
    completed_ms = v.get("completed_ms")
    name = v.get("name")
    step_idx = v.get("step_idx")
    clean_step = (
        step_idx
        if isinstance(step_idx, int)
        and not isinstance(step_idx, bool)
        and step_idx >= 0
        else None
    )
    entry: dict[str, Any] = {
        "span_id": str(span_id)[:64] if isinstance(span_id, str) else "",
        "completed_ms": (
            completed_ms
            if isinstance(completed_ms, int)
            and not isinstance(completed_ms, bool)
            and 0 <= completed_ms <= _MAX_TIME_MS
            else 0
        ),
        "name": str(name)[:128] if isinstance(name, str) else "unknown",
        "step_idx": clean_step,
    }
    for id_key, max_len in (
        ("tool_call_id", 128),
        ("trace_id", 64),
        ("invocation_id", 128),
        ("parent_span_id", 64),
    ):
      val = v.get(id_key)
      if isinstance(val, str) and val:
        entry[id_key] = val[:max_len]
    turn_ms = v.get("turn_ms")
    if (
        isinstance(turn_ms, int)
        and not isinstance(turn_ms, bool)
        and 0 <= turn_ms <= _MAX_TIME_MS
    ):
      entry["turn_ms"] = turn_ms
    ec = v.get("exit_code")
    if (
        isinstance(ec, int)
        and not isinstance(ec, bool)
        and _MIN_INT64 <= ec <= _MAX_INT64
    ):
      entry["exit_code"] = ec
    failed = v.get("failed")
    if isinstance(failed, bool):
      entry["failed"] = failed
    out[k[:128]] = entry
  return out


def _sanitize_outcome(raw: Any) -> int | None:
  """Returns a saved report outcome `er`: 0, 1 or 2 (see llm_errors), else None."""
  if isinstance(raw, int) and not isinstance(raw, bool) and 0 <= raw <= 2:
    return raw
  return None


def _sanitize_error_echoes(
    raw: Any, *, privacy_mode: str | None = None
) -> list[dict[str, Any]]:
  """Returns the saved echoes of failed calls (see llm_links), `full` only.

  Each is `{pe, pi, tx, ed}`: the echo's event id, its step index, its
  transcript and the digest of its error, and `ci`, its call number, if known.
  """
  if privacy_mode == "metadata_only" or not isinstance(raw, list):
    return []
  out: list[dict[str, Any]] = []
  for item in raw:
    pi = item.get("pi") if isinstance(item, Mapping) else None
    if _sanitize_step_index(pi) is None:
      continue
    if all(_is_hex_hash(item.get(k)) for k in ("pe", "tx", "ed")):
      echo = {k: item[k] for k in ("pe", "pi", "tx", "ed")}
      if _sanitize_call_index(item.get("ci")) is not None:
        echo["ci"] = item["ci"]
      out.append(echo)
  return out[-_MAX_ERROR_ECHOES:]


def _sanitize_llm_reports(
    raw: Any, *, privacy_mode: str | None = None
) -> list[dict[str, Any]]:
  """Returns the saved reports of model calls (see llm_links).

  Each has `t`, `tx` and `er`: digests of its turn and transcript, and its
  outcome; and, if known, `n` and `p`, where its call starts, `b`, the start
  that the hook knew for its call when it has neither, `c`, its call number,
  `e`, the event id of its hook row, `id`, `ud` and `md`, digests of its
  call, prompt and model, `k`, whether a step took it, `nc`, whether another
  call of its turn started after it, and `dr`, whether a dry run kept it.
  Only `full` keeps `o` and `ed`, digests of its reply or error.
  """
  if not isinstance(raw, list):
    return []
  digests = ("e", "md", "id", "ud")
  if privacy_mode != "metadata_only":
    digests += ("o", "ed")
  out: list[dict[str, Any]] = []
  for item in raw:
    er = item.get("er") if isinstance(item, Mapping) else None
    if _sanitize_outcome(er) is None:
      continue
    if not (_is_hex_hash(item.get("t")) and _is_hex_hash(item.get("tx"))):
      continue
    entry = {"t": item["t"], "tx": item["tx"], "er": item["er"]}
    for k in ("n", "p", "b"):
      if _sanitize_step_index(item.get(k)) is not None:
        entry[k] = item[k]
    if _sanitize_call_index(item.get("c")) is not None:
      entry["c"] = item["c"]
    for k in digests:
      if _is_hex_hash(item.get(k)):
        entry[k] = item[k]
    for k in ("k", "nc", "dr"):
      if item.get(k) is True:
        entry[k] = True
    out.append(entry)
  return out[-_MAX_LLM_REPORTS:]


def _sanitize_call_index(raw: Any) -> int | None:
  if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0:
    return raw
  return None


def _sanitize_call_index_list(raw: Any) -> list[int]:
  if not isinstance(raw, list):
    return []
  return [
      x
      for x in raw[-_MAX_PENDING_LLM_CALLS:]
      if isinstance(x, int) and not isinstance(x, bool) and x >= 0
  ]


def _sanitize_step_index(raw: Any) -> int | None:
  if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0:
    return raw
  return None


def _sanitize_step_call_map(raw: Any) -> dict[str, int]:
  if not isinstance(raw, dict):
    return {}
  parsed_items: dict[int, int] = {}
  for k, v in raw.items():
    if isinstance(k, bool) or not isinstance(k, (int, str)):
      continue
    try:
      step_i = int(k)
    except (TypeError, ValueError):
      continue
    if step_i >= 0 and isinstance(v, int) and not isinstance(v, bool) and v >= 0:
      parsed_items[step_i] = v
  return {
      str(step_i): parsed_items[step_i]
      for step_i in sorted(parsed_items)[-_MAX_PLANNER_STEPS:]
  }


def _sanitize_planner_step_records(
    raw: Any,
    *,
    privacy_mode: str | None = None,
) -> dict[str, dict[str, Any]]:
  if not isinstance(raw, dict):
    return {}
  parsed_items: dict[int, dict[str, Any]] = {}
  for k, v in raw.items():
    if isinstance(k, bool) or not isinstance(k, (int, str)):
      continue
    if not isinstance(v, Mapping):
      continue
    try:
      step_i = int(k)
    except (TypeError, ValueError):
      continue
    if step_i < 0:
      continue
    call_num = v.get("c")
    if not (
        isinstance(call_num, int)
        and not isinstance(call_num, bool)
        and call_num >= -1
    ):
      continue
    clean: dict[str, Any] = {"c": call_num}
    if privacy_mode != "metadata_only":
      raw_f = v.get("f")
      if (
          isinstance(raw_f, str)
          and 0 < len(raw_f) <= 48
          and not raw_f.startswith("bytes:")
      ):
        clean["f"] = raw_f
    raw_m = v.get("m")
    if isinstance(raw_m, str) and raw_m.strip():
      clean["m"] = raw_m.strip()[:64]
    for tk in ("in", "out", "th", "ca", "tc"):
      tv = v.get(tk)
      if isinstance(tv, int) and not isinstance(tv, bool) and tv >= 0:
        clean[tk] = tv
    parsed_items[step_i] = clean
  return {
      str(step_i): parsed_items[step_i]
      for step_i in sorted(parsed_items)[-_MAX_PLANNER_STEPS:]
  }


def _sanitize_llm_call_bounds(raw: Any) -> dict[str, dict[str, int]]:
  if not isinstance(raw, dict):
    return {}
  out: dict[str, dict[str, int]] = {}
  for k, v in list(raw.items())[-_MAX_PENDING_LLM_CALLS:]:
    if not isinstance(v, dict):
      continue
    try:
      call_i = int(k)
    except (TypeError, ValueError):
      continue
    if call_i < 0:
      continue
    entry: dict[str, int] = {}
    for bkey in ("min", "exact"):
      bval = v.get(bkey)
      if isinstance(bval, int) and not isinstance(bval, bool) and bval >= 0:
        entry[bkey] = bval
    tf_val = v.get("text_fallback")
    if isinstance(tf_val, int) and not isinstance(tf_val, bool) and tf_val == 1:
      entry["text_fallback"] = 1
    if entry:
      out[str(call_i)] = entry
  return out


def _sanitize_step_tool_meta_entry(
    v: Any, *, privacy_mode: str | None = None
) -> dict[str, Any] | None:
  if not isinstance(v, dict):
    return None
  entry: dict[str, Any] = {}
  if isinstance(v.get("tool_name"), str) and v["tool_name"]:
    entry["tool_name"] = v["tool_name"][:128]
  if isinstance(v.get("tool_call_id"), str) and v["tool_call_id"]:
    entry["tool_call_id"] = v["tool_call_id"][:128]
  if isinstance(v.get("span_id"), str) and v["span_id"]:
    entry["span_id"] = v["span_id"][:64]
  if isinstance(v.get("trace_id"), str) and v["trace_id"]:
    entry["trace_id"] = v["trace_id"][:64]
  inv_n = v.get("inv_n")
  if isinstance(inv_n, int) and not isinstance(inv_n, bool) and inv_n > 0:
    entry["inv_n"] = inv_n
  if _is_hex_hash(v.get("parent_span_id")):
    entry["parent_span_id"] = v["parent_span_id"]
  efp = v.get("exec_fp")
  if isinstance(efp, str) and len(efp) == 24 and _is_hex_hash(efp):
    entry["exec_fp"] = efp
  lat = v.get("latency_ms")
  if isinstance(lat, dict):
    clean_lat = {
        str(lk)[:32]: int(lv)
        for lk, lv in lat.items()
        if isinstance(lv, int)
        and not isinstance(lv, bool)
        and 0 <= lv <= _MAX_INT64
    }
    if clean_lat:
      entry["latency_ms"] = clean_lat
  ec = v.get("exit_code")
  if (
      isinstance(ec, int)
      and not isinstance(ec, bool)
      and _MIN_INT64 <= ec <= _MAX_INT64
  ):
    entry["exit_code"] = ec
  if isinstance(v.get("failed"), bool):
    entry["failed"] = v["failed"]
  raw_hook_err = v.get("hook_error")
  if (
      isinstance(raw_hook_err, str)
      and raw_hook_err
      and privacy_mode != "metadata_only"
  ):
    entry["hook_error"] = sanitize_mod.redact_text(raw_hook_err)[:256]
  for eh_key in ("eh", "eh2"):
    eh_val = v.get(eh_key)
    if (
        privacy_mode != "metadata_only"
        and isinstance(eh_val, str)
        and len(eh_val) == 16
        and _is_hex_hash(eh_val)
    ):
      entry[eh_key] = eh_val
  for bkey in (
      "stale",
      "unnumbered_bleed",
      "reconciled",
      "reused_step",
      "reconciled_failed",
      "unsure_failed_line",
      "opened",
      "prior_tx_caught_up",
  ):
    if v.get(bkey) is True:
      entry[bkey] = True
  for tkey in (
      "turn_ms",
      "after_ms",
      "same_id_after_ms",
      "ended_ms",
      "stopped_ms",
      "stale_ms",
  ):
    tval = v.get(tkey)
    if (
        isinstance(tval, int)
        and not isinstance(tval, bool)
        and 0 <= tval <= _MAX_TIME_MS
    ):
      entry[tkey] = tval
  raw_prior = v.get("prior_ended_by_tool")
  if isinstance(raw_prior, dict):
    clean_prior: dict[str, int] = {}
    for pk, pv in list(raw_prior.items())[-_MAX_PRIOR_ENDED_BY_TOOL:]:
      if (
          isinstance(pk, str)
          and pk
          and len(pk) <= 260
          and isinstance(pv, int)
          and not isinstance(pv, bool)
          and 0 < pv <= _MAX_TIME_MS
      ):
        clean_prior[pk] = pv
    if clean_prior:
      entry["prior_ended_by_tool"] = clean_prior
  return entry or None


def _sanitize_step_tool_meta(
    raw: Any, *, privacy_mode: str | None = None
) -> dict[str, dict[str, Any]]:
  if not isinstance(raw, dict):
    return {}
  out: dict[str, dict[str, Any]] = {}
  items = list(raw.items())[-_MAX_STEP_TOOL_META:]
  for k, v in items:
    if not (
        isinstance(k, str)
        and k.isascii()
        and k.isdigit()
        and len(k) <= 19
        and isinstance(v, dict)
    ):
      continue
    step_num = int(k)
    if step_num > _MAX_INT64:
      continue
    entry = _sanitize_step_tool_meta_entry(v, privacy_mode=privacy_mode)
    if entry:
      out[str(step_num)] = entry
  return out


def _sanitize_step_tool_meta_queue(
    raw: Any, *, privacy_mode: str | None = None
) -> dict[str, list[dict[str, Any]]]:
  if not isinstance(raw, Mapping):
    return {}
  out: dict[str, list[dict[str, Any]]] = {}
  items = list(raw.items())[-_MAX_STEP_TOOL_META:]
  for k, v in items:
    if not (
        isinstance(k, str)
        and k.isascii()
        and k.isdigit()
        and len(k) <= 19
        and isinstance(v, list)
    ):
      continue
    step_num = int(k)
    if step_num > _MAX_INT64:
      continue
    clean_list: list[dict[str, Any]] = []
    span_pos: dict[str, int] = {}
    for item in v:
      entry = _sanitize_step_tool_meta_entry(item, privacy_mode=privacy_mode)
      if not entry:
        continue
      s_id = str(entry.get("span_id") or "")
      if s_id and s_id in span_pos:
        clean_list[span_pos[s_id]] = entry
      else:
        if s_id:
          span_pos[s_id] = len(clean_list)
        clean_list.append(entry)
    if clean_list:
      out[str(step_num)] = clean_list[-_MAX_STEP_TOOL_META_QUEUE_PER_STEP:]
  return out


def _sanitize_planner_tool_calls(
    raw: Any,
) -> dict[str, list[dict[str, str]]]:
  if not isinstance(raw, Mapping):
    return {}
  parsed_items: dict[int, list[dict[str, str]]] = {}
  for k, v in raw.items():
    if not (
        isinstance(k, str)
        and k.isascii()
        and k.isdigit()
        and len(k) <= 19
        and isinstance(v, list)
    ):
      continue
    step_i = int(k)
    if step_i > _MAX_INT64:
      continue
    clean_calls: list[dict[str, str]] = []
    for item in v[:_MAX_PLANNER_TOOL_NAMES]:
      if not isinstance(item, Mapping):
        continue
      name = item.get("name")
      cid = item.get("id")
      clean_name = name[:128] if isinstance(name, str) and name else ""
      clean_id = cid[:128] if isinstance(cid, str) and cid else ""
      if clean_name or clean_id:
        slot: dict[str, str] = {"name": clean_name}
        if clean_id:
          slot["id"] = clean_id
        clean_calls.append(slot)
    parsed_items[step_i] = clean_calls
  return {
      str(step_i): parsed_items[step_i]
      for step_i in sorted(parsed_items)[-_MAX_PLANNER_TOOL_CALLS:]
  }


def _sanitize_used_planner_slots(
    raw: Any,
    *,
    planner_tool_calls: Mapping[str, Sequence[Any]] | None = None,
) -> dict[str, list[int]]:
  if not isinstance(raw, Mapping):
    return {}
  parsed_items: dict[int, list[int]] = {}
  for k, v in raw.items():
    if not (
        isinstance(k, str)
        and k.isascii()
        and k.isdigit()
        and len(k) <= 19
        and isinstance(v, list)
    ):
      continue
    step_i = int(k)
    if step_i > _MAX_INT64:
      continue
    slot_cap = _MAX_PLANNER_TOOL_NAMES
    if isinstance(planner_tool_calls, Mapping):
      slots = planner_tool_calls.get(str(step_i))
      if not isinstance(slots, Sequence):
        continue
      slot_cap = min(slot_cap, len(slots))
    clean_slots = sorted({
        int(x)
        for x in v
        if isinstance(x, int) and not isinstance(x, bool) and 0 <= x < slot_cap
    })
    if clean_slots:
      parsed_items[step_i] = clean_slots
  return {
      str(step_i): parsed_items[step_i]
      for step_i in sorted(parsed_items)[-_MAX_PLANNER_TOOL_CALLS:]
  }


def _sanitize_emitted_tool_steps(raw: Any) -> list[int]:
  if not isinstance(raw, list):
    return []
  return sorted({
      x
      for x in raw
      if isinstance(x, int) and not isinstance(x, bool) and 0 <= x <= _MAX_INT64
  })[-_MAX_EMITTED_TOOL_STEPS:]


def _sanitize_emitted_tool_spans(raw: Any) -> list[str]:
  if not isinstance(raw, list):
    return []
  out: list[str] = []
  seen: set[str] = set()
  for item in raw[-_MAX_EMITTED_TOOL_STEPS:]:
    if isinstance(item, str) and 0 < len(item) <= 64 and item not in seen:
      seen.add(item)
      out.append(item)
  return out


def _sanitize_unhooked_tool_steps(raw: Any) -> dict[str, str]:
  if not isinstance(raw, Mapping):
    return {}
  parsed_items: dict[int, str] = {}
  for k, v in raw.items():
    if not (isinstance(k, str) and k.isascii() and k.isdigit() and len(k) <= 19):
      continue
    step_i = int(k)
    if not (0 <= step_i <= _MAX_INT64):
      continue
    if isinstance(v, str) and 0 < len(v) <= 128:
      parsed_items[step_i] = v
  return {
      str(step_i): parsed_items[step_i]
      for step_i in sorted(parsed_items)[-_MAX_STEP_TOOL_META:]
  }


_EMITTED_TOOL_SIG_META_RE = re.compile(r"^m:[0-9a-f]{16}$")
_EMITTED_TOOL_SIG_FULL_DUAL_RE = re.compile(
    r"^f:[0-9a-f]{16}:([0-9a-f]{16})$"
)
_EMITTED_TOOL_SIG_FULL_LEGACY_RE = re.compile(r"^f:[0-9a-f]{16}$")


def _sanitize_emitted_tool_sigs(
    raw: Any, *, privacy_mode: str | None = None
) -> dict[str, str]:
  if not isinstance(raw, Mapping):
    return {}
  cleaned: dict[str, str] = {}
  for k, v in raw.items():
    if not (isinstance(k, str) and k.isascii() and k.isdigit() and len(k) <= 19):
      continue
    step_i = int(k)
    if not (0 <= step_i <= _MAX_INT64):
      continue
    if not isinstance(v, str):
      continue
    norm_sig: str | None = None
    if _EMITTED_TOOL_SIG_META_RE.match(v):
      norm_sig = v
    else:
      dual_match = _EMITTED_TOOL_SIG_FULL_DUAL_RE.match(v)
      if dual_match is not None:
        norm_sig = (
            f"m:{dual_match.group(1)}"
            if privacy_mode == "metadata_only"
            else v
        )
      elif (
          privacy_mode != "metadata_only"
          and _EMITTED_TOOL_SIG_FULL_LEGACY_RE.match(v)
      ):
        norm_sig = v
    if norm_sig is None:
      continue
    s_key = str(step_i)
    cleaned.pop(s_key, None)
    cleaned[s_key] = norm_sig
  if len(cleaned) > _MAX_EMITTED_TOOL_STEPS:
    keep = list(cleaned.keys())[-_MAX_EMITTED_TOOL_STEPS:]
    cleaned = {k: cleaned[k] for k in keep}
  return cleaned


def _sanitize_pending_hook_turns(raw: Any) -> list[dict[str, Any]]:
  if not isinstance(raw, list):
    return []
  out: list[dict[str, Any]] = []
  for item in raw[-_MAX_USER_INPUT_HASHES:]:
    if not isinstance(item, dict):
      continue
    h = item.get("h")
    n = item.get("n")
    t = item.get("t")
    s = item.get("s")
    if (
        _is_hex_hash(h)
        and isinstance(n, int)
        and not isinstance(n, bool)
        and n > 0
        and _is_hex_hash(t)
        and _is_hex_hash(s)
    ):
      out.append({"h": h, "n": n, "t": t, "s": s})
  return out


def _sanitize_planner_tool_names(raw: Any) -> list[str]:
  if not isinstance(raw, list):
    return []
  return [
      str(x)[:128]
      for x in raw[-_MAX_PLANNER_TOOL_NAMES:]
      if isinstance(x, str) and x
  ]


def _sanitize_recent_fallbacks(raw: Any) -> list[dict[str, Any]]:
  if not isinstance(raw, list):
    return []
  out: list[dict[str, Any]] = []
  for item in raw[-_MAX_RECENT_FALLBACKS:]:
    if not isinstance(item, dict):
      continue
    call_num = item.get("c")
    inv_id = item.get("i")
    trace_id = item.get("t")
    span_id = item.get("s")
    fp = item.get("f")
    ev_id = item.get("e")
    if (
        isinstance(call_num, int)
        and not isinstance(call_num, bool)
        and call_num >= 0
        and isinstance(inv_id, str)
        and inv_id
        and _is_hex_hash(trace_id)
        and _is_hex_hash(span_id)
        and _is_hex_hash(fp)
        and _is_hex_hash(ev_id)
    ):
      clean_fb: dict[str, Any] = {
          "c": call_num,
          "i": inv_id[:128],
          "t": trace_id,
          "s": span_id,
          "f": fp,
          "e": ev_id,
      }
      raw_x = item.get("x")
      if _is_hex_hash(raw_x):
        clean_fb["x"] = str(raw_x)
      raw_uh = item.get("uh")
      if _is_hex_hash(raw_uh):
        clean_fb["uh"] = str(raw_uh)
      raw_p = item.get("p")
      if isinstance(raw_p, int) and not isinstance(raw_p, bool) and raw_p >= 0:
        clean_fb["p"] = raw_p
      raw_o = item.get("o")
      if isinstance(raw_o, str) and 0 < len(raw_o) <= 48:
        clean_fb["o"] = raw_o
      if item.get("dr") is True:
        clean_fb["dr"] = True
      if _sanitize_outcome(item.get("er")) is not None:
        clean_fb["er"] = item["er"]
      raw_m = item.get("m")
      if isinstance(raw_m, str) and raw_m.strip():
        clean_fb["m"] = raw_m.strip()[:64]
      for tk in ("in", "out", "th", "ca", "tc"):
        tv = item.get(tk)
        if isinstance(tv, int) and not isinstance(tv, bool) and tv >= 0:
          clean_fb[tk] = tv
      out.append(clean_fb)
  return out


def _sanitize_completed_exec_calls(raw: Any) -> list[str]:
  if not isinstance(raw, list):
    return []
  out: list[str] = []
  for item in raw[-_MAX_COMPLETED_EXEC_CALLS:]:
    if isinstance(item, str) and 0 < len(item) <= 256 and item not in out:
      out.append(item)
  return out


def _sanitize_prior_transcript_path_hashes(raw: Any) -> list[str]:
  if not isinstance(raw, list):
    return []
  out: list[str] = []
  for item in raw:
    if _is_hex_hash(item):
      val = str(item)
      if val not in out:
        out.append(val)
  return out[-_MAX_PRIOR_TRANSCRIPT_PATH_HASHES:]


def _is_valid_prefix_digest(val: Any) -> bool:
  """True for versioned full/sampled prefix digests (`v2:`/`v2s:` + 16 hex) or legacy 16-hex digests."""
  if not isinstance(val, str) or not val:
    return False
  for prefix in ("v2:", "v2s:"):
    if val.startswith(prefix):
      rest = val[len(prefix) :]
      return len(rest) == 16 and _is_hex_hash(rest)
  return len(val) == 16 and _is_hex_hash(val)


def _sanitize_prior_transcript_offsets(
    raw: Any,
    *,
    privacy_mode: str | None = None,
) -> dict[str, int | dict[str, int | str]]:
  if not isinstance(raw, dict):
    return {}
  strip_digest = privacy_mode == "metadata_only"
  out: dict[str, int | dict[str, int | str]] = {}
  for k, v in raw.items():
    if not _is_hex_hash(k):
      continue
    key = str(k)
    if isinstance(v, int) and not isinstance(v, bool) and v >= 0:
      out.pop(key, None)
      out[key] = v
    elif isinstance(v, dict):
      raw_off = v.get("o")
      raw_ino = v.get("i", 0)
      raw_dig = v.get("d")
      has_dig = (
          (not strip_digest)
          and ("d" in v and raw_dig not in (None, ""))
          and _is_valid_prefix_digest(raw_dig)
      )
      if (
          isinstance(raw_off, int)
          and not isinstance(raw_off, bool)
          and raw_off >= 0
          and isinstance(raw_ino, int)
          and not isinstance(raw_ino, bool)
          and raw_ino >= 0
      ):
        entry: dict[str, int | str] = {"o": raw_off}
        if raw_ino > 0:
          entry["i"] = raw_ino
        if has_dig:
          entry["d"] = str(raw_dig)
        out.pop(key, None)
        out[key] = entry
  if len(out) > _MAX_PRIOR_TRANSCRIPT_OFFSETS:
    keys = list(out.keys())[-_MAX_PRIOR_TRANSCRIPT_OFFSETS:]
    out = {k: out[k] for k in keys}
  return out


def _sanitize_prior_tx_meta(raw: Any) -> list[str]:
  if not isinstance(raw, list):
    return []
  out: list[str] = []
  for item in raw:
    if _is_hex_hash(item):
      val = str(item)
      if val not in out:
        out.append(val)
  return out[-_MAX_PRIOR_TX_META:]


def _normalize_unexpanded_tilde_literal(raw: str) -> str:
  """Canonicalizes an unexpanded tilde path using POSIX separators across OSes."""
  text = raw.strip()
  if not text.startswith("~"):
    return text
  sep_idx = -1
  for idx, ch in enumerate(text):
    if ch in ("/", "\\"):
      sep_idx = idx
      break
  if sep_idx == -1:
    return text
  prefix = text[:sep_idx]
  rest = text[sep_idx:]
  parts = [
      seg for seg in rest.replace("\\", "/").split("/") if seg and seg != "."
  ]
  return f"{prefix}/{'/'.join(parts)}" if parts else prefix


def _canonical_root_hash(
    raw: Any, env: Mapping[str, str] | None = None
) -> str:
  if not isinstance(raw, str):
    return ""
  cleaned = raw.strip()
  if not cleaned:
    return ""
  # Hash NUL roots before any Path conversion: Windows pathlib renders "/" as a
  # backslash, and POSIX ~user lookups raise ValueError on NUL bytes.
  if "\x00" in cleaned:
    return path_hash(_normalize_unexpanded_tilde_literal(cleaned))
  expanded = str(_expand_home_path(cleaned, env=env))
  if _has_unexpanded_tilde(expanded):
    if not cleaned.startswith("~"):
      # A ./~ root that cannot be taken against the current directory hashes
      # as given, as ./sub would, never as the home-relative ~ path.
      return path_hash(cleaned)
    return path_hash(_normalize_unexpanded_tilde_literal(expanded))
  try:
    abs_p = os.path.normpath(os.path.abspath(expanded))
    if os.path.islink(abs_p):
      parent_dir = os.path.dirname(abs_p)
      leaf_name = os.path.basename(abs_p)
      try:
        real_parent = os.path.normpath(os.path.realpath(parent_dir))
      except (OSError, ValueError):
        real_parent = parent_dir
      return path_hash(os.path.join(real_parent, leaf_name))
    real_p = os.path.normpath(os.path.realpath(abs_p))
    return path_hash(real_p)
  except (OSError, ValueError):
    # Non-tilde roots hash verbatim so the result is host-independent.
    return path_hash(expanded if cleaned.startswith("~") else cleaned)


def _sanitize_completed_turn_calls(raw: Any) -> list[dict[str, Any]]:
  if not isinstance(raw, list):
    return []
  out: list[dict[str, Any]] = []
  for item in raw[-_MAX_COMPLETED_TURN_CALLS:]:
    if not isinstance(item, dict):
      continue
    call_num = item.get("c")
    full_sig = item.get("f")
    out_sig = item.get("o")
    if (
        isinstance(call_num, int)
        and not isinstance(call_num, bool)
        and call_num >= -1
        and isinstance(full_sig, str)
        and 0 < len(full_sig) <= 48
        and isinstance(out_sig, str)
        and 0 < len(out_sig) <= 48
    ):
      clean: dict[str, Any] = {"c": call_num, "f": full_sig, "o": out_sig}
      raw_m = item.get("m")
      if isinstance(raw_m, str) and raw_m.strip():
        clean["m"] = raw_m.strip()[:64]
      raw_x = item.get("x")
      if _is_hex_hash(raw_x):
        clean["x"] = str(raw_x)
      raw_i = item.get("i")
      if isinstance(raw_i, str) and raw_i.strip():
        clean["i"] = raw_i.strip()[:128]
      raw_uh = item.get("uh")
      if _is_hex_hash(raw_uh):
        clean["uh"] = str(raw_uh)
      for tk in ("in", "out", "th", "ca", "tc", "p"):
        tv = item.get(tk)
        if isinstance(tv, int) and not isinstance(tv, bool) and tv >= 0:
          clean[tk] = tv
      if item.get("dr") is True:
        clean["dr"] = True
      if _sanitize_outcome(item.get("er")) is not None:
        clean["er"] = item["er"]
      out.append(clean)
  return out


def _sanitize_stop_retry_replies(
    raw: Any,
    *,
    privacy_mode: str | None = None,
    is_legacy: bool = False,
) -> dict[str, dict[str, Any]]:
  if not isinstance(raw, dict):
    return {}
  out: dict[str, dict[str, Any]] = {}
  for key, val in list(raw.items())[-_MAX_STOP_RETRY_REPLIES:]:
    if not isinstance(key, str) or not (0 < len(key) <= 160):
      continue
    if not isinstance(val, dict):
      continue
    raw_text = val.get("text")
    text = raw_text if isinstance(raw_text, str) else ""
    raw_bytes = val.get("bytes")
    nbytes = (
        raw_bytes
        if isinstance(raw_bytes, int)
        and not isinstance(raw_bytes, bool)
        and raw_bytes >= 0
        else 0
    )
    truncated = bool(val.get("truncated") is True)
    if text and nbytes <= 0:
      nbytes = len(text.encode("utf-8", errors="replace"))
    if privacy_mode == "metadata_only":
      text = ""
      truncated = False
    elif text:
      tmp_reply = {
          "last_assistant_text": text,
          "last_assistant_text_truncated": truncated,
      }
      _re_redact_loaded_reply_text(tmp_reply, is_legacy=is_legacy)
      text = str(tmp_reply.get("last_assistant_text") or "")
      truncated = bool(tmp_reply.get("last_assistant_text_truncated"))
    if text or nbytes > 0:
      clean_retry: dict[str, Any] = {
          "text": text,
          "bytes": nbytes,
          "truncated": truncated,
      }
      if val.get("dry_run") is True:
        clean_retry["dry_run"] = True
      out[key] = clean_retry
  return out


def _is_dest_key(val: Any) -> bool:
  return (
      isinstance(val, str)
      and val.startswith("dest-")
      and len(val) > 5
      and _is_hex_hash(val[5:])
  )


def _sanitize_stop_retry_destinations(raw: Any) -> dict[str, str]:
  if not isinstance(raw, dict):
    return {}
  out: dict[str, str] = {}
  for key, val in list(raw.items())[-_MAX_STOP_RETRY_REPLIES:]:
    if not isinstance(key, str) or not (0 < len(key) <= 160):
      continue
    if _is_dest_key(val):
      out[key] = str(val)
  return out


def _read_json_nofollow(
    path: Path,
    *,
    max_bytes: int = 16 * 1024 * 1024,
    raise_on_io_error: bool = False,
) -> dict[str, Any] | None:
  flags = (
      os.O_RDONLY
      | getattr(os, "O_BINARY", 0)
      | getattr(os, "O_NOFOLLOW", 0)
      | getattr(os, "O_CLOEXEC", 0)
      | getattr(os, "O_NONBLOCK", 0)
  )
  if os.path.islink(path):
    raise PermissionError(f"Refusing symlink state file: {path}")
  fd: int | None = None
  try:
    fd = os.open(path, flags)
  except FileNotFoundError:
    raise
  except OSError as exc:
    if exc.errno in (errno.ELOOP, errno.EMLINK):
      raise PermissionError(f"Refusing symlink state file: {path}") from exc
    if raise_on_io_error:
      raise
    return None
  try:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
      raise PermissionError(f"Refusing non-regular state file: {path}")
    if info.st_size > max_bytes:
      if raise_on_io_error:
        raise _OversizedStateFileError(
            f"State file exceeds {max_bytes} bytes: {path}"
        )
      return None
    handle = os.fdopen(fd, "rb")
    fd = None
    with handle:
      raw_bytes = handle.read(max_bytes + 1)
    if len(raw_bytes) > max_bytes:
      if raise_on_io_error:
        raise _OversizedStateFileError(
            f"State file exceeds {max_bytes} bytes: {path}"
        )
      return None
    try:
      raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
      return None
  except PermissionError:
    raise
  except OSError:
    if raise_on_io_error:
      raise
    return None
  except Exception:
    return None
  finally:
    if fd is not None:
      try:
        os.close(fd)
      except OSError:
        pass
  try:
    parsed = json.loads(raw_text)
  except Exception:
    return None
  return parsed if isinstance(parsed, dict) else None


def _read_replay_file(
    replay_path: Path,
    conversation_id: str,
    *,
    privacy_mode: str | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
  merged = _default_state(conversation_id)
  try:
    parsed = _read_json_nofollow(replay_path, raise_on_io_error=True)
  except FileNotFoundError:
    return merged
  if parsed is None:
    return merged
  offset = parsed.get("transcript_offset")
  if isinstance(offset, int) and not isinstance(offset, bool) and offset >= 0:
    merged["transcript_offset"] = offset
  inode = parsed.get("transcript_inode")
  if isinstance(inode, int) and not isinstance(inode, bool) and inode >= 0:
    merged["transcript_inode"] = inode
  prefix_dig = parsed.get("transcript_prefix_digest")
  if privacy_mode != "metadata_only" and _is_valid_prefix_digest(prefix_dig):
    merged["transcript_prefix_digest"] = str(prefix_dig)
  tpath_hash = parsed.get("transcript_path_hash")
  if _is_hex_hash(tpath_hash):
    merged["transcript_path_hash"] = tpath_hash
  merged["prior_transcript_path_hashes"] = _sanitize_prior_transcript_path_hashes(
      parsed.get("prior_transcript_path_hashes")
  )
  merged["prior_transcript_offsets"] = _sanitize_prior_transcript_offsets(
      parsed.get("prior_transcript_offsets"),
      privacy_mode=privacy_mode,
  )
  merged["prior_tx_user_hashes"] = _sanitize_prior_tx_meta(
      parsed.get("prior_tx_user_hashes")
  )
  merged["prior_tx_exec_fps"] = _sanitize_prior_tx_meta(
      parsed.get("prior_tx_exec_fps")
  )
  inv_num = parsed.get("invocation_num")
  if isinstance(inv_num, int) and not isinstance(inv_num, bool) and inv_num >= 0:
    merged["invocation_num"] = inv_num
  max_inv_num = parsed.get("max_invocation_num")
  if (
      isinstance(max_inv_num, int)
      and not isinstance(max_inv_num, bool)
      and max_inv_num >= 0
  ):
    merged["max_invocation_num"] = max(max_inv_num, merged["invocation_num"])
  else:
    merged["max_invocation_num"] = merged["invocation_num"]
  inv_start = parsed.get("invocation_start_ms")
  if isinstance(inv_start, int) and not isinstance(inv_start, bool) and inv_start >= 0:
    merged["invocation_start_ms"] = inv_start
  turn_started = parsed.get("turn_started_ms")
  if (
      isinstance(turn_started, int)
      and not isinstance(turn_started, bool)
      and 0 <= turn_started <= _MAX_TIME_MS
  ):
    merged["turn_started_ms"] = turn_started
  baseline = parsed.get("pre_inv_step_baseline")
  if isinstance(baseline, int) and not isinstance(baseline, bool) and baseline >= 0:
    merged["pre_inv_step_baseline"] = baseline
  trace_id = parsed.get("trace_id")
  inv_span = parsed.get("invocation_span_id")
  if _is_hex_hash(trace_id) and _is_hex_hash(inv_span) and merged["invocation_num"] > 0:
    merged["trace_id"] = trace_id
    merged["invocation_span_id"] = inv_span
    merged["invocation_id"] = f"{conversation_id}:inv-{merged['invocation_num']}"
  turn_active = parsed.get("turn_active")
  if isinstance(turn_active, bool):
    merged["turn_active"] = turn_active
  turn_awaiting_user = parsed.get("turn_awaiting_user_input")
  if isinstance(turn_awaiting_user, bool):
    merged["turn_awaiting_user_input"] = turn_awaiting_user
  turn_preseeded = parsed.get("turn_preseeded")
  if isinstance(turn_preseeded, bool):
    merged["turn_preseeded"] = turn_preseeded
  turn_preseed_textless = parsed.get("turn_preseed_textless")
  if isinstance(turn_preseed_textless, bool):
    merged["turn_preseed_textless"] = turn_preseed_textless
  merged["turn_preseed_user_step_index"] = _sanitize_step_index(
      parsed.get("turn_preseed_user_step_index")
  )
  backlog_post = parsed.get("backlog_post_inv_seen")
  if isinstance(backlog_post, bool):
    merged["backlog_post_inv_seen"] = backlog_post
  turn_had_post = parsed.get("turn_had_post_inv")
  if isinstance(turn_had_post, bool):
    merged["turn_had_post_inv"] = turn_had_post
  turn_had_tx = parsed.get("turn_had_tx_planner")
  if isinstance(turn_had_tx, bool):
    merged["turn_had_tx_planner"] = turn_had_tx
  turn_emitted_tx = parsed.get("turn_emitted_tx_count")
  if (
      isinstance(turn_emitted_tx, int)
      and not isinstance(turn_emitted_tx, bool)
      and turn_emitted_tx >= 0
  ):
    merged["turn_emitted_tx_count"] = turn_emitted_tx
  turn_tx_rotated = parsed.get("turn_transcript_rotated")
  if isinstance(turn_tx_rotated, bool):
    merged["turn_transcript_rotated"] = turn_tx_rotated
  turn_user_hash = parsed.get("turn_user_hash")
  if _is_hex_hash(turn_user_hash):
    merged["turn_user_hash"] = turn_user_hash
  raw_turn_exec = parsed.get("turn_execution_id")
  if isinstance(raw_turn_exec, str) and raw_turn_exec:
    merged["turn_execution_id"] = raw_turn_exec[:128]
  reply_bytes = parsed.get("last_assistant_text_bytes")
  if (
      isinstance(reply_bytes, int)
      and not isinstance(reply_bytes, bool)
      and reply_bytes >= 0
  ):
    merged["last_assistant_text_bytes"] = reply_bytes
  reply_truncated = parsed.get("last_assistant_text_truncated")
  if isinstance(reply_truncated, bool):
    merged["last_assistant_text_truncated"] = reply_truncated
  reply_text = parsed.get("last_assistant_text")
  if (
      privacy_mode != "metadata_only"
      and isinstance(reply_text, str)
      and reply_text
  ):
    merged["last_assistant_text"] = reply_text
    _re_redact_loaded_reply_text(merged, is_legacy=False)
  elif privacy_mode == "metadata_only":
    _drop_text_for_privacy_mode(merged, privacy_mode, env=env)
  last_model = parsed.get("last_model")
  if isinstance(last_model, str) and last_model:
    merged["last_model"] = last_model[:128]
  fallback_seq = parsed.get("fallback_seq")
  if (
      isinstance(fallback_seq, int)
      and not isinstance(fallback_seq, bool)
      and fallback_seq >= 0
  ):
    merged["fallback_seq"] = fallback_seq
  merged["current_call_index"] = _sanitize_call_index(
      parsed.get("current_call_index")
  )
  merged["pending_llm_call_indices"] = _sanitize_call_index_list(
      parsed.get("pending_llm_call_indices")
  )
  merged["llm_call_bounds"] = _sanitize_llm_call_bounds(
      parsed.get("llm_call_bounds")
  )
  merged["emitted_planner_call_indices"] = _sanitize_call_index_list(
      parsed.get("emitted_planner_call_indices")
  )
  merged["emitted_planner_step_calls"] = _sanitize_step_call_map(
      parsed.get("emitted_planner_step_calls")
  )
  replay_pm_early = _sanitize_privacy_mode(parsed.get("privacy_mode"))
  eff_pm_early = (
      "metadata_only"
      if (privacy_mode == "metadata_only" or replay_pm_early == "metadata_only")
      else (_sanitize_privacy_mode(privacy_mode) or replay_pm_early)
  )
  merged["emitted_planner_step_records"] = _sanitize_planner_step_records(
      parsed.get("emitted_planner_step_records"),
      privacy_mode=eff_pm_early,
  )
  merged["call_tracking_v2"] = _has_call_tracking_schema(parsed)
  raw_recent_fb = parsed.get("recent_fallbacks")
  if isinstance(raw_recent_fb, list):
    expanded_fb: list[Any] = []
    for item in raw_recent_fb:
      if isinstance(item, Mapping) and not item.get("i"):
        raw_inv_n = item.get("inv_n")
        if (
            isinstance(raw_inv_n, int)
            and not isinstance(raw_inv_n, bool)
            and raw_inv_n > 0
        ):
          item_copy = dict(item)
          item_copy["i"] = f"{conversation_id}:inv-{raw_inv_n}"
          expanded_fb.append(item_copy)
          continue
      expanded_fb.append(item)
    merged["recent_fallbacks"] = _sanitize_recent_fallbacks(expanded_fb)
  else:
    merged["recent_fallbacks"] = []
  raw_completed_exec = parsed.get("completed_exec_calls")
  if isinstance(raw_completed_exec, list):
    expanded_exec: list[Any] = []
    for item in raw_completed_exec:
      inv_part = item.split("|", 1)[0][4:] if isinstance(item, str) and "|" in item else ""
      if (
          isinstance(item, str)
          and item.startswith("inv-")
          and "|" in item
          and inv_part.isascii()
          and inv_part.isdigit()
      ):
        expanded_exec.append(f"{conversation_id}:{item}")
      else:
        expanded_exec.append(item)
    merged["completed_exec_calls"] = _sanitize_completed_exec_calls(
        expanded_exec
    )
  else:
    merged["completed_exec_calls"] = []
  raw_completed_turn = parsed.get("last_turn_completed_calls")
  if isinstance(raw_completed_turn, list):
    expanded_turn: list[Any] = []
    for item in raw_completed_turn:
      if isinstance(item, Mapping) and not item.get("i"):
        raw_inv_n = item.get("inv_n")
        if (
            isinstance(raw_inv_n, int)
            and not isinstance(raw_inv_n, bool)
            and raw_inv_n > 0
        ):
          item_copy = dict(item)
          item_copy["i"] = f"{conversation_id}:inv-{raw_inv_n}"
          expanded_turn.append(item_copy)
          continue
      expanded_turn.append(item)
    merged["last_turn_completed_calls"] = _sanitize_completed_turn_calls(
        expanded_turn
    )
  else:
    merged["last_turn_completed_calls"] = []
  replay_pm = _sanitize_privacy_mode(parsed.get("privacy_mode"))
  if replay_pm is not None:
    merged["privacy_mode"] = replay_pm
  if parsed.get("dry_run") is True:
    merged["dry_run"] = True
  if parsed.get("held_steps") is True:
    merged["held_steps"] = True
  _put_held_transcripts(merged, parsed)
  replay_ws_hash = parsed.get("workspace_root_hash")
  if _is_hex_hash(replay_ws_hash):
    merged["workspace_root_hash"] = str(replay_ws_hash)
  replay_eff_ws_hash = parsed.get("effective_workspace_root_hash")
  if _is_hex_hash(replay_eff_ws_hash):
    merged["effective_workspace_root_hash"] = str(replay_eff_ws_hash)
  replay_owner_dest = parsed.get("owner_destination_key")
  if _is_dest_key(replay_owner_dest):
    merged["owner_destination_key"] = str(replay_owner_dest)
  effective_replay_pm = (
      "metadata_only"
      if (privacy_mode == "metadata_only" or replay_pm == "metadata_only")
      else (_sanitize_privacy_mode(privacy_mode) or replay_pm)
  )
  if effective_replay_pm != "metadata_only":
    replay_ws_root = parsed.get("workspace_root")
    if isinstance(replay_ws_root, str) and replay_ws_root.strip():
      stripped_ws_root = replay_ws_root.strip()
      merged["workspace_root"] = stripped_ws_root[:1024]
      if not merged["workspace_root_hash"]:
        merged["workspace_root_hash"] = _canonical_root_hash(
            stripped_ws_root, env=env
        )
    replay_eff_ws = parsed.get("effective_workspace_root")
    if isinstance(replay_eff_ws, str) and replay_eff_ws.strip():
      stripped_eff_ws = replay_eff_ws.strip()
      merged["effective_workspace_root"] = stripped_eff_ws[:1024]
      if not merged["effective_workspace_root_hash"]:
        merged["effective_workspace_root_hash"] = _canonical_root_hash(
            stripped_eff_ws, env=env
        )
    replay_cfg_path = parsed.get("config_path")
    if isinstance(replay_cfg_path, str) and replay_cfg_path.strip():
      merged["config_path"] = replay_cfg_path.strip()[:1024]
  merged["child_workspace_roots"] = _sanitize_child_roots(
      parsed.get("child_workspace_roots"), privacy_mode=effective_replay_pm
  )
  _note_legacy_child_roots(merged, parsed)
  raw_stop_retries = parsed.get("stop_retry_replies")
  expanded_stop_retries = (
      {
          _restore_stop_retry_key(k, conversation_id): v
          for k, v in raw_stop_retries.items()
          if isinstance(k, str)
      }
      if isinstance(raw_stop_retries, Mapping)
      else raw_stop_retries
  )
  merged["stop_retry_replies"] = _sanitize_stop_retry_replies(
      expanded_stop_retries,
      privacy_mode=effective_replay_pm,
  )
  raw_stop_dests = parsed.get("stop_retry_destinations")
  expanded_stop_dests = (
      {
          _restore_stop_retry_key(k, conversation_id): v
          for k, v in raw_stop_dests.items()
          if isinstance(k, str)
      }
      if isinstance(raw_stop_dests, Mapping)
      else raw_stop_dests
  )
  merged["stop_retry_destinations"] = _sanitize_stop_retry_destinations(
      expanded_stop_dests
  )
  raw_lst = parsed.get("last_stopped_turn")
  if isinstance(raw_lst, Mapping) and not raw_lst.get("i"):
    raw_inv_n = raw_lst.get("inv_n")
    if (
        isinstance(raw_inv_n, int)
        and not isinstance(raw_inv_n, bool)
        and raw_inv_n > 0
    ):
      raw_lst = dict(raw_lst)
      raw_lst["i"] = f"{conversation_id}:inv-{raw_inv_n}"
  merged["last_stopped_turn"] = _sanitize_last_stopped_turn(
      raw_lst,
      privacy_mode=effective_replay_pm,
  )
  merged["prior_stopped_turns"] = _sanitize_prior_stopped_turns(
      parsed.get("prior_stopped_turns"), privacy_mode=effective_replay_pm, conversation_id=conversation_id
  )
  if effective_replay_pm == "metadata_only":
    _drop_text_for_privacy_mode(merged, "metadata_only", env=env)
  emitted = parsed.get("emitted_steps")
  if isinstance(emitted, list):
    merged["emitted_steps"] = [
        x for x in emitted if isinstance(x, int) and not isinstance(x, bool)
    ][-_MAX_EMITTED_STEPS:]
  p_steps = parsed.get("emitted_planner_steps")
  if isinstance(p_steps, list):
    merged["emitted_planner_steps"] = sorted({
        x for x in p_steps if isinstance(x, int) and not isinstance(x, bool)
    })[-_MAX_PLANNER_STEPS:]
  a_steps = parsed.get("awaiting_emitted_steps")
  if isinstance(a_steps, list):
    merged["awaiting_emitted_steps"] = [
        x
        for x in a_steps
        if isinstance(x, int) and not isinstance(x, bool) and x >= 0
    ][-_MAX_PLANNER_STEPS:]
  pending_hashes = parsed.get("pending_hook_user_hashes")
  if isinstance(pending_hashes, list):
    merged["pending_hook_user_hashes"] = [
        x for x in pending_hashes if _is_hex_hash(x)
    ][-_MAX_USER_INPUT_HASHES:]
  merged["pending_hook_turns"] = _sanitize_pending_hook_turns(
      parsed.get("pending_hook_turns")
  )
  if merged["turn_preseeded"]:
    t_hashes = parsed.get("transcript_emitted_user_hashes")
    if isinstance(t_hashes, list):
      merged["transcript_emitted_user_hashes"] = [
          x for x in t_hashes if _is_hex_hash(x)
      ][-_MAX_USER_INPUT_HASHES:]
  raw_ots = parsed.get("open_tool_spans")
  if isinstance(raw_ots, Mapping):
    expanded_ots: dict[str, Any] = {}
    for k, v in raw_ots.items():
      if isinstance(v, Mapping) and not v.get("invocation_id"):
        raw_inv_n = v.get("inv_n")
        if (
            isinstance(raw_inv_n, int)
            and not isinstance(raw_inv_n, bool)
            and raw_inv_n > 0
        ):
          v_copy = dict(v)
          v_copy["invocation_id"] = f"{conversation_id}:inv-{raw_inv_n}"
          expanded_ots[k] = v_copy
          continue
      expanded_ots[k] = v
    merged["open_tool_spans"] = _sanitize_open_tool_spans(expanded_ots)
  else:
    merged["open_tool_spans"] = {}
  raw_cts = parsed.get("completed_tool_spans")
  if isinstance(raw_cts, Mapping):
    expanded_cts: dict[str, Any] = {}
    for k, v in raw_cts.items():
      if isinstance(v, Mapping) and not v.get("invocation_id"):
        raw_inv_n = v.get("inv_n")
        if (
            isinstance(raw_inv_n, int)
            and not isinstance(raw_inv_n, bool)
            and raw_inv_n > 0
        ):
          v_copy = dict(v)
          v_copy["invocation_id"] = f"{conversation_id}:inv-{raw_inv_n}"
          expanded_cts[k] = v_copy
          continue
      expanded_cts[k] = v
    merged["completed_tool_spans"] = _sanitize_completed_tool_spans(
        expanded_cts
    )
  else:
    merged["completed_tool_spans"] = {}
  merged["step_tool_meta"] = _sanitize_step_tool_meta(
      parsed.get("step_tool_meta"), privacy_mode=effective_replay_pm
  )
  merged["step_tool_meta_queue"] = _sanitize_step_tool_meta_queue(
      parsed.get("step_tool_meta_queue"), privacy_mode=effective_replay_pm
  )
  merged["pending_planner_tool_names"] = _sanitize_planner_tool_names(
      parsed.get("pending_planner_tool_names")
  )
  merged["planner_tool_calls"] = _sanitize_planner_tool_calls(
      parsed.get("planner_tool_calls")
  )
  merged["used_planner_slots"] = _sanitize_used_planner_slots(
      parsed.get("used_planner_slots"),
      planner_tool_calls=merged["planner_tool_calls"],
  )
  merged["explicit_used_planner_slots"] = _sanitize_used_planner_slots(
      parsed.get("explicit_used_planner_slots"),
      planner_tool_calls=merged["planner_tool_calls"],
  )
  merged["emitted_tool_steps"] = _sanitize_emitted_tool_steps(
      parsed.get("emitted_tool_steps")
  )
  merged["emitted_tool_spans"] = _sanitize_emitted_tool_spans(
      parsed.get("emitted_tool_spans")
  )
  merged["reconciled_tool_spans"] = _sanitize_emitted_tool_spans(
      parsed.get("reconciled_tool_spans")
  )
  merged["unhooked_tool_steps"] = _sanitize_unhooked_tool_steps(
      parsed.get("unhooked_tool_steps")
  )
  merged["emitted_tool_sigs"] = _sanitize_emitted_tool_sigs(
      parsed.get("emitted_tool_sigs"), privacy_mode=effective_replay_pm
  )
  merged["turn_completed_tools"] = _sanitize_completed_tool_entries(
      parsed.get("turn_completed_tools"), privacy_mode=effective_replay_pm
  )
  _migrate_legacy_reconciled_tool_spans(merged, parsed)
  return merged


def _migrate_legacy_reconciled_tool_spans(
    merged: dict[str, Any], parsed: Mapping[str, Any]
) -> None:
  """Seeds reconciled and emitted tool spans when loading legacy state."""
  if "reconciled_tool_spans" in parsed:
    return
  emitted_steps = {
      x
      for x in merged.get("emitted_steps", [])
      if isinstance(x, int) and not isinstance(x, bool)
  }
  if not emitted_steps:
    return
  open_spans = merged.get("open_tool_spans")
  open_span_ids: set[str] = set()
  open_step_keys: set[str] = set()
  if isinstance(open_spans, Mapping):
    for key, entry in open_spans.items():
      if isinstance(key, str) and key.startswith("step:"):
        open_step_keys.add(key[5:])
      if isinstance(entry, Mapping):
        sp = entry.get("span_id")
        if isinstance(sp, str) and sp:
          open_span_ids.add(sp)
  step_meta = merged.get("step_tool_meta")
  if not isinstance(step_meta, Mapping):
    return
  rec_spans = merged.setdefault("reconciled_tool_spans", [])
  emit_spans = merged.setdefault("emitted_tool_spans", [])
  for s_key, entry in step_meta.items():
    if not isinstance(s_key, str) or not isinstance(entry, Mapping):
      continue
    try:
      s_idx = int(s_key)
    except ValueError:
      continue
    if s_idx not in emitted_steps:
      continue
    span_id = entry.get("span_id")
    if not isinstance(span_id, str) or not span_id:
      continue
    if span_id in open_span_ids or s_key in open_step_keys:
      continue
    if span_id not in rec_spans:
      rec_spans.append(span_id)
    if span_id not in emit_spans:
      emit_spans.append(span_id)
  if len(rec_spans) > _MAX_EMITTED_TOOL_STEPS:
    del rec_spans[:-_MAX_EMITTED_TOOL_STEPS]
  if len(emit_spans) > _MAX_EMITTED_TOOL_STEPS:
    del emit_spans[:-_MAX_EMITTED_TOOL_STEPS]


def _read_state_file(
    path: Path,
    conversation_id: str,
    *,
    privacy_mode: str | None = None,
    replay_path: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
  try:
    parsed = _read_json_nofollow(path, raise_on_io_error=True)
  except FileNotFoundError:
    if replay_path is not None:
      return _read_replay_file(
          replay_path, conversation_id, privacy_mode=privacy_mode, env=env
      )
    return _default_state(conversation_id)
  if parsed is None:
    if replay_path is not None:
      return _read_replay_file(
          replay_path, conversation_id, privacy_mode=privacy_mode, env=env
      )
    return _default_state(conversation_id)
  merged = _default_state(conversation_id)
  merged.update(parsed)
  merged["call_tracking_v2"] = _has_call_tracking_schema(parsed)
  merged["recent_fallbacks"] = _sanitize_recent_fallbacks(
      merged.get("recent_fallbacks")
  )
  merged["completed_exec_calls"] = _sanitize_completed_exec_calls(
      merged.get("completed_exec_calls")
  )
  merged["prior_transcript_path_hashes"] = _sanitize_prior_transcript_path_hashes(
      merged.get("prior_transcript_path_hashes")
  )
  merged["prior_transcript_offsets"] = _sanitize_prior_transcript_offsets(
      merged.get("prior_transcript_offsets"),
      privacy_mode=privacy_mode,
  )
  raw_tx_dig = merged.get("transcript_prefix_digest")
  merged["transcript_prefix_digest"] = (
      str(raw_tx_dig)
      if privacy_mode != "metadata_only" and _is_valid_prefix_digest(raw_tx_dig)
      else ""
  )
  merged["prior_tx_user_hashes"] = _sanitize_prior_tx_meta(
      merged.get("prior_tx_user_hashes")
  )
  merged["prior_tx_exec_fps"] = _sanitize_prior_tx_meta(
      merged.get("prior_tx_exec_fps")
  )
  merged["last_turn_completed_calls"] = _sanitize_completed_turn_calls(
      merged.get("last_turn_completed_calls")
  )
  merged["privacy_mode"] = _sanitize_privacy_mode(merged.get("privacy_mode")) or ""
  merged["dry_run"] = bool(merged.get("dry_run") is True)
  if merged.get("held_steps") is not True:
    merged.pop("held_steps", None)
  _put_held_transcripts(merged, merged)
  raw_ws_root = merged.get("workspace_root")
  merged["workspace_root"] = (
      raw_ws_root[:1024]
      if isinstance(raw_ws_root, str) and raw_ws_root.strip()
      else ""
  )
  raw_eff_ws = merged.get("effective_workspace_root")
  merged["effective_workspace_root"] = (
      raw_eff_ws[:1024]
      if isinstance(raw_eff_ws, str) and raw_eff_ws.strip()
      else ""
  )
  raw_cfg_path = merged.get("config_path")
  merged["config_path"] = (
      raw_cfg_path[:1024]
      if isinstance(raw_cfg_path, str) and raw_cfg_path.strip()
      else ""
  )
  raw_ws_hash = merged.get("workspace_root_hash")
  if _is_hex_hash(raw_ws_hash):
    merged["workspace_root_hash"] = str(raw_ws_hash)
  else:
    merged["workspace_root_hash"] = ""
  raw_eff_ws_hash = merged.get("effective_workspace_root_hash")
  if _is_hex_hash(raw_eff_ws_hash):
    merged["effective_workspace_root_hash"] = str(raw_eff_ws_hash)
  else:
    merged["effective_workspace_root_hash"] = ""
  raw_owner_dest = merged.get("owner_destination_key")
  merged["owner_destination_key"] = (
      str(raw_owner_dest) if _is_dest_key(raw_owner_dest) else ""
  )
  merged["last_stopped_turn"] = _sanitize_last_stopped_turn(
      merged.get("last_stopped_turn"),
      privacy_mode=merged.get("privacy_mode") or None,
  )
  merged["prior_stopped_turns"] = _sanitize_prior_stopped_turns(
      merged.get("prior_stopped_turns"),
      privacy_mode="metadata_only" if privacy_mode == "metadata_only" else (merged.get("privacy_mode") or None),
  )
  merged["oversized_line_warn"] = _sanitize_oversized_line_warn(
      merged.get("oversized_line_warn")
  )
  merged["deferred_turns"] = _sanitize_deferred_turns(
      merged.get("deferred_turns"),
      privacy_mode=merged.get("privacy_mode") or None,
  )
  raw_turn_started = merged.get("turn_started_ms")
  merged["turn_started_ms"] = (
      raw_turn_started
      if isinstance(raw_turn_started, int)
      and not isinstance(raw_turn_started, bool)
      and 0 <= raw_turn_started <= _MAX_TIME_MS
      else 0
  )
  merged["open_tool_spans"] = _sanitize_open_tool_spans(
      merged.get("open_tool_spans")
  )
  merged["completed_tool_spans"] = _sanitize_completed_tool_spans(
      merged.get("completed_tool_spans")
  )
  if not isinstance(merged.get("pending_planner_tool_names"), list):
    merged["pending_planner_tool_names"] = []
  merged["planner_tool_calls"] = _sanitize_planner_tool_calls(
      merged.get("planner_tool_calls")
  )
  merged["used_planner_slots"] = _sanitize_used_planner_slots(
      merged.get("used_planner_slots"),
      planner_tool_calls=merged["planner_tool_calls"],
  )
  merged["explicit_used_planner_slots"] = _sanitize_used_planner_slots(
      merged.get("explicit_used_planner_slots"),
      planner_tool_calls=merged["planner_tool_calls"],
  )
  if not isinstance(merged.get("emitted_steps"), list):
    merged["emitted_steps"] = []
  merged["emitted_tool_steps"] = _sanitize_emitted_tool_steps(
      merged.get("emitted_tool_steps")
  )
  merged["emitted_tool_spans"] = _sanitize_emitted_tool_spans(
      merged.get("emitted_tool_spans")
  )
  merged["reconciled_tool_spans"] = _sanitize_emitted_tool_spans(
      merged.get("reconciled_tool_spans")
  )
  merged["unhooked_tool_steps"] = _sanitize_unhooked_tool_steps(
      merged.get("unhooked_tool_steps")
  )
  merged["turn_completed_tools"] = _sanitize_completed_tool_entries(
      merged.get("turn_completed_tools"),
      privacy_mode=merged.get("privacy_mode") or None,
  )
  raw_p_steps = merged.get("emitted_planner_steps")
  merged["emitted_planner_steps"] = (
      sorted({
          x for x in raw_p_steps if isinstance(x, int) and not isinstance(x, bool)
      })[-_MAX_PLANNER_STEPS:]
      if isinstance(raw_p_steps, list)
      else []
  )
  raw_await_steps = merged.get("awaiting_emitted_steps")
  merged["awaiting_emitted_steps"] = (
      [
          x
          for x in raw_await_steps
          if isinstance(x, int) and not isinstance(x, bool) and x >= 0
      ][-_MAX_PLANNER_STEPS:]
      if isinstance(raw_await_steps, list)
      else []
  )
  if not isinstance(merged.get("pending_hook_user_hashes"), list):
    merged["pending_hook_user_hashes"] = []
  if not isinstance(merged.get("pending_hook_turns"), list):
    merged["pending_hook_turns"] = []
  if not isinstance(merged.get("transcript_emitted_user_hashes"), list):
    merged["transcript_emitted_user_hashes"] = []
  merged["pending_llm_call_indices"] = _sanitize_call_index_list(
      merged.get("pending_llm_call_indices")
  )
  merged["llm_call_bounds"] = _sanitize_llm_call_bounds(
      merged.get("llm_call_bounds")
  )
  merged["emitted_planner_call_indices"] = _sanitize_call_index_list(
      merged.get("emitted_planner_call_indices")
  )
  merged["emitted_planner_step_calls"] = _sanitize_step_call_map(
      merged.get("emitted_planner_step_calls")
  )
  eff_pm_load = (
      "metadata_only"
      if (
          privacy_mode == "metadata_only"
          or merged.get("privacy_mode") == "metadata_only"
      )
      else (privacy_mode or merged.get("privacy_mode") or None)
  )
  merged["step_tool_meta"] = _sanitize_step_tool_meta(
      merged.get("step_tool_meta"), privacy_mode=eff_pm_load
  )
  merged["step_tool_meta_queue"] = _sanitize_step_tool_meta_queue(
      merged.get("step_tool_meta_queue"), privacy_mode=eff_pm_load
  )
  _migrate_legacy_reconciled_tool_spans(merged, parsed)
  merged["emitted_tool_sigs"] = _sanitize_emitted_tool_sigs(
      merged.get("emitted_tool_sigs"), privacy_mode=eff_pm_load
  )
  merged["emitted_planner_step_records"] = _sanitize_planner_step_records(
      merged.get("emitted_planner_step_records"),
      privacy_mode=eff_pm_load,
  )
  error_echoes = _sanitize_error_echoes(
      merged.pop("error_echoes", None), privacy_mode=eff_pm_load
  )
  if error_echoes:
    merged["error_echoes"] = error_echoes
  llm_reports = _sanitize_llm_reports(
      merged.pop("llm_reports", None), privacy_mode=eff_pm_load
  )
  if llm_reports:
    merged["llm_reports"] = llm_reports
  merged["current_call_index"] = _sanitize_call_index(
      merged.get("current_call_index")
  )
  raw_turn_exec = merged.get("turn_execution_id")
  merged["turn_execution_id"] = (
      raw_turn_exec[:128]
      if isinstance(raw_turn_exec, str) and raw_turn_exec
      else ""
  )
  merged["turn_awaiting_user_input"] = bool(
      merged.get("turn_awaiting_user_input") is True
  )
  merged["turn_preseed_textless"] = bool(
      merged.get("turn_preseed_textless") is True
  )
  merged["turn_preseed_user_step_index"] = _sanitize_step_index(
      merged.get("turn_preseed_user_step_index")
  )
  merged["turn_had_post_inv"] = bool(merged.get("turn_had_post_inv") is True)
  merged["turn_had_tx_planner"] = bool(
      merged.get("turn_had_tx_planner") is True
  )
  raw_turn_tx_cnt = merged.get("turn_emitted_tx_count")
  merged["turn_emitted_tx_count"] = (
      int(raw_turn_tx_cnt)
      if isinstance(raw_turn_tx_cnt, int)
      and not isinstance(raw_turn_tx_cnt, bool)
      and raw_turn_tx_cnt >= 0
      else 0
  )
  merged["turn_transcript_rotated"] = bool(
      merged.get("turn_transcript_rotated") is True
  )
  raw_inv_num = merged.get("invocation_num")
  inv_num_loaded = (
      int(raw_inv_num)
      if isinstance(raw_inv_num, int)
      and not isinstance(raw_inv_num, bool)
      and int(raw_inv_num) >= 0
      else 0
  )
  merged["invocation_num"] = inv_num_loaded
  raw_max_inv = merged.get("max_invocation_num")
  if (
      isinstance(raw_max_inv, int)
      and not isinstance(raw_max_inv, bool)
      and raw_max_inv >= 0
  ):
    merged["max_invocation_num"] = max(raw_max_inv, inv_num_loaded)
  else:
    merged["max_invocation_num"] = inv_num_loaded
  merged["backlog_post_inv_seen"] = bool(
      merged.get("backlog_post_inv_seen") is True
  )
  if not isinstance(merged.get("last_assistant_text"), str):
    merged["last_assistant_text"] = ""
  version = parsed.get("version")
  is_legacy = (
      not isinstance(version, int)
      or isinstance(version, bool)
      or version < _STATE_VERSION
  )
  if is_legacy:
    merged["version"] = _STATE_VERSION
  stored_pm = _sanitize_privacy_mode(merged.get("privacy_mode"))
  effective_load_pm = (
      "metadata_only"
      if (
          privacy_mode == "metadata_only"
          or (privacy_mode is None and stored_pm == "metadata_only")
      )
      else (_sanitize_privacy_mode(privacy_mode) or stored_pm)
  )
  merged["stop_retry_replies"] = _sanitize_stop_retry_replies(
      merged.get("stop_retry_replies"),
      privacy_mode=effective_load_pm,
      is_legacy=is_legacy,
  )
  merged["stop_retry_destinations"] = _sanitize_stop_retry_destinations(
      merged.get("stop_retry_destinations")
  )
  merged["child_workspace_roots"] = _sanitize_child_roots(
      merged.get("child_workspace_roots"), privacy_mode=effective_load_pm
  )
  _note_legacy_child_roots(merged, parsed)
  if effective_load_pm == "metadata_only":
    _drop_text_for_privacy_mode(merged, "metadata_only", env=env)
  else:
    # Re-redact idempotently on every load (bounded <= 32 KiB) so even a
    # downgrade/upgrade cycle (v2 -> 0.1.0 -> v2) cannot leave raw secrets.
    _re_redact_loaded_reply_text(merged, is_legacy=is_legacy)
  return merged


def _re_redact_loaded_reply_text(state: dict[str, Any], *, is_legacy: bool) -> None:
  text = state["last_assistant_text"]
  if not text:
    if is_legacy:
      state["last_assistant_text_truncated"] = False
    return
  prior_truncated = (
      False if is_legacy else bool(state.get("last_assistant_text_truncated"))
  )
  suffix = sanitize_mod._TRUNC_SUFFIX
  stats = sanitize_mod.SanitizeStats()
  if (
      not is_legacy
      and text.endswith(suffix)
      and len(text) <= schema_mod.MAX_FIELD_CHARS + len(suffix)
  ):
    body = text[: -len(suffix)]
    redacted = sanitize_mod.redact_text(body, stats=stats)
    if len(redacted) > schema_mod.MAX_FIELD_CHARS:
      state["last_assistant_text"] = sanitize_mod.sanitize_string(
          body, max_chars=schema_mod.MAX_FIELD_CHARS, stats=stats
      )
    else:
      state["last_assistant_text"] = redacted + suffix
    state["last_assistant_text_truncated"] = True
    return
  state["last_assistant_text"] = sanitize_mod.sanitize_string(
      text, max_chars=schema_mod.MAX_FIELD_CHARS, stats=stats
  )
  state["last_assistant_text_truncated"] = prior_truncated or stats.truncated


def _store_redacted_reply_text(state: dict[str, Any], text: str) -> None:
  stats = sanitize_mod.SanitizeStats()
  state["last_assistant_text"] = sanitize_mod.sanitize_string(
      text, max_chars=schema_mod.MAX_FIELD_CHARS, stats=stats
  )
  state["last_assistant_text_truncated"] = stats.truncated


def remember_reply_text(
    state: dict[str, Any], text: str, privacy_mode: str | None
) -> None:
  """Keeps the latest reply for the Stop-time AGENT_RESPONSE fallback.

  The raw byte count is always kept. Under metadata_only the text itself is
  never kept; otherwise it gets the same redaction and per-field cap as row
  content before it can reach the state file.
  """
  if not text:
    return
  state["last_assistant_text_bytes"] = len(text.encode("utf-8", errors="replace"))
  if privacy_mode == "metadata_only":
    state["last_assistant_text"] = ""
    state["last_assistant_text_truncated"] = False
    return
  _store_redacted_reply_text(state, text)


def _drop_text_for_privacy_mode(
    state: dict[str, Any],
    privacy_mode: str | None,
    *,
    env: Mapping[str, str] | None = None,
) -> None:
  # metadata_only keeps only byte counts and opaque hashes — never plaintext
  # reply text or filesystem paths on disk.
  if privacy_mode == "metadata_only":
    raw_owner = state.get("workspace_root")
    owner_named = raw_owner.strip() if isinstance(raw_owner, str) else ""
    for path_key, hash_key in (
        ("workspace_root", "workspace_root_hash"),
        ("effective_workspace_root", "effective_workspace_root_hash"),
        ("transcript_path", "transcript_path_hash"),
    ):
      raw_val = state.get(path_key)
      if isinstance(raw_val, str) and raw_val.strip():
        cleaned_val = raw_val.strip()
        if path_key in ("workspace_root", "effective_workspace_root"):
          # NUL roots are never expanded, matching _canonical_root_hash.
          exp_val = (
              cleaned_val
              if "\x00" in cleaned_val
              else str(_expand_home_path(cleaned_val, env=env))
          )
          if _has_unexpanded_tilde(exp_val):
            state["_unexpanded_tilde_root_scrubbed"] = True
            saved_h = state.get(hash_key)
            if (
                path_key == "effective_workspace_root"
                and cleaned_val != owner_named
                and not (
                    _is_hex_hash(saved_h)
                    and saved_h == state.get("workspace_root_hash")
                )
            ):
              # A last workspace other than the owner whose ~ cannot be
              # expanded is a child no path of which is known, so the hook
              # fails closed on it (see handle_hook). The mark is never saved.
              state["_unexpanded_tilde_child_scrubbed"] = True
          if not _is_hex_hash(state.get(hash_key)):
            canon_h = _canonical_root_hash(cleaned_val, env=env)
            if canon_h:
              state[hash_key] = canon_h
        elif not _is_hex_hash(state.get(hash_key)):
          state[hash_key] = path_hash(cleaned_val)
      state[path_key] = ""
    state["config_path"] = ""
    state["transcript_prefix_digest"] = ""
    if "child_workspace_roots" in state:
      state["child_workspace_roots"] = _sanitize_child_roots(
          state.get("child_workspace_roots"), privacy_mode="metadata_only"
      )
    prior_offsets = state.get("prior_transcript_offsets")
    if isinstance(prior_offsets, dict):
      state["prior_transcript_offsets"] = _sanitize_prior_transcript_offsets(
          prior_offsets, privacy_mode="metadata_only"
      )
    if state.get("last_stopped_turn"):
      state["last_stopped_turn"] = _sanitize_last_stopped_turn(
          state.get("last_stopped_turn"), privacy_mode="metadata_only"
      )
    if state.get("prior_stopped_turns"):
      state["prior_stopped_turns"] = _sanitize_prior_stopped_turns(state.get("prior_stopped_turns"), privacy_mode="metadata_only")
    if state.get("deferred_turns"):
      state["deferred_turns"] = _sanitize_deferred_turns(
          state.get("deferred_turns"), privacy_mode="metadata_only"
      )
    step_recs_drop = state.get("emitted_planner_step_records")
    if isinstance(step_recs_drop, dict):
      state["emitted_planner_step_records"] = _sanitize_planner_step_records(
          step_recs_drop, privacy_mode="metadata_only"
      )
    tool_meta_drop = state.get("step_tool_meta")
    if isinstance(tool_meta_drop, dict):
      state["step_tool_meta"] = _sanitize_step_tool_meta(
          tool_meta_drop, privacy_mode="metadata_only"
      )
    tool_meta_queue_drop = state.get("step_tool_meta_queue")
    if isinstance(tool_meta_queue_drop, dict):
      state["step_tool_meta_queue"] = _sanitize_step_tool_meta_queue(
          tool_meta_queue_drop, privacy_mode="metadata_only"
      )
    tool_sigs_drop = state.get("emitted_tool_sigs")
    if isinstance(tool_sigs_drop, dict):
      state["emitted_tool_sigs"] = _sanitize_emitted_tool_sigs(
          tool_sigs_drop, privacy_mode="metadata_only"
      )
    turn_tools_drop = state.get("turn_completed_tools")
    if isinstance(turn_tools_drop, list):
      state["turn_completed_tools"] = _sanitize_completed_tool_entries(
          turn_tools_drop, privacy_mode="metadata_only"
      )
    _drop_reply_signatures(state)
    _drop_reply_text(state)
    _drop_reply_digests(state)


def _drop_reply_signatures(state: dict[str, Any]) -> None:
  """Drops what the latencies of LLM calls keep that is no metadata_only.

  Only full keeps signatures of a reply or of an error there, and what was kept
  under another mode is not read under this one (see llm_timing.sanitize), so
  all of it goes. It is cleared where it is, as a hook may go on with it. What
  tells that a conversation is new tells nothing of a reply, and stays.
  """
  timing = state.get("llm_timing")
  if not isinstance(timing, dict):
    if "llm_timing" in state:
      state["llm_timing"] = {}
    return
  calls = timing.get("calls")
  if set(timing) - {"new"} and (
      timing.get("privacy_mode") != "metadata_only"
      or not isinstance(calls, list)
      or any(
          not isinstance(call, dict) or {"text", "thought", "error"} & set(call)
          for call in calls
      )
  ):
    timing.clear()


def _drop_reply_text(state: dict[str, Any]) -> None:
  """Drops the reply text kept for a later event, but not how long it was."""
  state["last_assistant_text"] = ""
  state["last_assistant_text_truncated"] = False
  retries = state.get("stop_retry_replies")
  if isinstance(retries, dict):
    for entry in retries.values():
      if isinstance(entry, dict):
        entry["text"] = ""
        entry["truncated"] = False


def _drop_reply_digests(state: dict[str, Any]) -> None:
  """Replaces what a `full` hook kept of reply text, which only `full` may keep.

  `llm_timing` goes through its own sanitizer, which starts over from one that
  was saved under `full`. A fallback entry or completed call that a `full` hook
  saved keeps its ids, so a retry still finds the row that it repeats, but its
  reply digests become digests of those ids. This mode compares byte counts,
  which such a digest never equals, and two such entries only match when their
  ids agree. The echoes of failed calls, digests of their errors, are dropped,
  and so are the digests of the replies and errors of saved reports.
  """
  state.pop("error_echoes", None)
  reports = state.get("llm_reports")
  for report in reports if isinstance(reports, list) else ():
    if isinstance(report, dict):
      report.pop("o", None)
      report.pop("ed", None)
  timing = state.get("llm_timing")
  if isinstance(timing, Mapping) and timing and timing.get("new") is not True:
    try:
      state["llm_timing"] = importlib.import_module(
          f"{_pkg}.llm_timing" if _pkg else "llm_timing"
      ).sanitize(timing, "metadata_only")
    except Exception:
      # Then earlier calls are unknown, as after any lost state.
      state["llm_timing"] = {}
  # Only `full` saves `o` on a fallback entry; its `f` is a digest in both modes.
  for key, marks, sizes in (
      ("recent_fallbacks", ("o",), {"f": 12}),
      ("last_turn_completed_calls", ("f", "o"), {"f": 16, "o": 16}),
  ):
    entries = state.get(key)
    for entry in entries if isinstance(entries, list) else ():
      if not isinstance(entry, dict) or all(
          str(entry.get(k) or "bytes:").startswith("bytes:") for k in marks
      ):
        continue
      ids = repr([entry.get(k) for k in ("c", "i", "x", "p", "e")])
      entry.pop("o", None)
      for k, size in sizes.items():
        entry[k] = hashlib.sha256(f"{k}\0{ids}".encode("utf-8")).hexdigest()[:size]


def _fsync_dir(target_dir: Path) -> None:
  """Best-effort POSIX directory metadata fsync after an atomic rename."""
  if os.name != "posix":
    return
  flags = (
      os.O_RDONLY
      | getattr(os, "O_DIRECTORY", 0)
      | getattr(os, "O_NOFOLLOW", 0)
      | getattr(os, "O_CLOEXEC", 0)
  )
  dir_fd = -1
  try:
    dir_fd = os.open(str(target_dir), flags)
    os.fsync(dir_fd)
  except OSError:
    return
  finally:
    if dir_fd >= 0:
      try:
        os.close(dir_fd)
      except OSError:
        pass


def _write_raw_bytes_atomic(path: Path, data: bytes) -> bytes:
  tmp_path = path.parent / f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
  flags = (
      os.O_WRONLY
      | getattr(os, "O_BINARY", 0)
      | os.O_CREAT
      | os.O_EXCL
      | getattr(os, "O_NOFOLLOW", 0)
      | getattr(os, "O_CLOEXEC", 0)
  )
  fd: int | None = os.open(tmp_path, flags, 0o600)
  try:
    handle = os.fdopen(fd, "wb")
    fd = None
    with handle:
      handle.write(data)
      handle.flush()
      if hasattr(os, "fchmod"):
        os.fchmod(handle.fileno(), 0o600)
      os.fsync(handle.fileno())
    os.replace(tmp_path, path)
    _fsync_dir(path.parent)
    return data
  except BaseException:
    if fd is not None:
      try:
        os.close(fd)
      except OSError:
        pass
    try:
      os.unlink(tmp_path)
    except OSError:
      pass
    raise


def _write_json_atomic(path: Path, doc: dict[str, Any]) -> bytes:
  payload = json.dumps(doc, ensure_ascii=False, separators=(",", ":")) + "\n"
  return _write_raw_bytes_atomic(path, payload.encode("utf-8"))


def _write_state_atomic(path: Path, state: dict[str, Any]) -> bytes:
  # Enforce bounded growth before persisting.
  _put_held_transcripts(state, state)
  emitted = state.get("emitted_steps")
  if isinstance(emitted, list) and len(emitted) > _MAX_EMITTED_STEPS:
    state["emitted_steps"] = emitted[-_MAX_EMITTED_STEPS:]

  p_steps = state.get("emitted_planner_steps")
  if isinstance(p_steps, list):
    state["emitted_planner_steps"] = sorted({
        x for x in p_steps if isinstance(x, int) and not isinstance(x, bool)
    })[-_MAX_PLANNER_STEPS:]

  u_hashes = state.get("pending_hook_user_hashes")
  if isinstance(u_hashes, list) and len(u_hashes) > _MAX_USER_INPUT_HASHES:
    state["pending_hook_user_hashes"] = u_hashes[-_MAX_USER_INPUT_HASHES:]

  u_turns = state.get("pending_hook_turns")
  if isinstance(u_turns, list) and len(u_turns) > _MAX_USER_INPUT_HASHES:
    state["pending_hook_turns"] = u_turns[-_MAX_USER_INPUT_HASHES:]

  t_hashes = state.get("transcript_emitted_user_hashes")
  if isinstance(t_hashes, list) and len(t_hashes) > _MAX_USER_INPUT_HASHES:
    state["transcript_emitted_user_hashes"] = t_hashes[-_MAX_USER_INPUT_HASHES:]

  spans = state.get("open_tool_spans")
  if isinstance(spans, dict) and len(spans) > _MAX_OPEN_TOOL_SPANS:
    keys = list(spans.keys())[-_MAX_OPEN_TOOL_SPANS:]
    state["open_tool_spans"] = {k: spans[k] for k in keys}

  cspans = state.get("completed_tool_spans")
  if isinstance(cspans, dict) and len(cspans) > _MAX_COMPLETED_TOOL_SPANS:
    keys = list(cspans.keys())[-_MAX_COMPLETED_TOOL_SPANS:]
    state["completed_tool_spans"] = {k: cspans[k] for k in keys}

  call_hist = state.get("pending_llm_call_indices")
  if isinstance(call_hist, list) and len(call_hist) > _MAX_PENDING_LLM_CALLS:
    state["pending_llm_call_indices"] = call_hist[-_MAX_PENDING_LLM_CALLS:]

  call_bounds = state.get("llm_call_bounds")
  if isinstance(call_bounds, dict) and len(call_bounds) > _MAX_PENDING_LLM_CALLS:
    keys = list(call_bounds.keys())[-_MAX_PENDING_LLM_CALLS:]
    state["llm_call_bounds"] = {k: call_bounds[k] for k in keys}

  emitted_calls = state.get("emitted_planner_call_indices")
  if isinstance(emitted_calls, list) and len(emitted_calls) > _MAX_PENDING_LLM_CALLS:
    state["emitted_planner_call_indices"] = emitted_calls[-_MAX_PENDING_LLM_CALLS:]

  step_calls = state.get("emitted_planner_step_calls")
  if isinstance(step_calls, dict):
    state["emitted_planner_step_calls"] = _sanitize_step_call_map(step_calls)
  else:
    state["emitted_planner_step_calls"] = {}

  save_pm_records = _sanitize_privacy_mode(state.get("privacy_mode"))
  step_recs = state.get("emitted_planner_step_records")
  if isinstance(step_recs, dict):
    state["emitted_planner_step_records"] = _sanitize_planner_step_records(
        step_recs,
        privacy_mode=save_pm_records,
    )
  else:
    state["emitted_planner_step_records"] = {}

  rec_fbs = state.get("recent_fallbacks")
  if isinstance(rec_fbs, list) and len(rec_fbs) > _MAX_RECENT_FALLBACKS:
    state["recent_fallbacks"] = rec_fbs[-_MAX_RECENT_FALLBACKS:]

  comp_execs = state.get("completed_exec_calls")
  if isinstance(comp_execs, list) and len(comp_execs) > _MAX_COMPLETED_EXEC_CALLS:
    state["completed_exec_calls"] = comp_execs[-_MAX_COMPLETED_EXEC_CALLS:]

  prior_tx_hashes = state.get("prior_transcript_path_hashes")
  if (
      isinstance(prior_tx_hashes, list)
      and len(prior_tx_hashes) > _MAX_PRIOR_TRANSCRIPT_PATH_HASHES
  ):
    state["prior_transcript_path_hashes"] = prior_tx_hashes[
        -_MAX_PRIOR_TRANSCRIPT_PATH_HASHES:
    ]

  if state.get("turn_transcript_rotated") or state.get("_active_cursor_reset"):
    # Where the calls of saved reports start no longer holds (llm_links).
    reports = state.get("llm_reports")
    for report in reports if isinstance(reports, list) else ():
      if isinstance(report, dict):
        report.pop("n", None)
        report.pop("p", None)
        report.pop("b", None)
  state.pop("_active_cursor_reset", None)
  state.pop("_unexpanded_tilde_root_scrubbed", None)
  state.pop("_tx_hold", None)
  state.pop("_unexpanded_tilde_child_scrubbed", None)
  state.pop("_legacy_child_roots", None)
  save_privacy_mode = _sanitize_privacy_mode(state.get("privacy_mode"))
  if save_privacy_mode == "metadata_only":
    state["transcript_prefix_digest"] = ""
  prior_tx_offsets = state.get("prior_transcript_offsets")
  if isinstance(prior_tx_offsets, dict):
    state["prior_transcript_offsets"] = _sanitize_prior_transcript_offsets(
        prior_tx_offsets,
        privacy_mode=save_privacy_mode,
    )

  prior_tx_uhs = state.get("prior_tx_user_hashes")
  if isinstance(prior_tx_uhs, list) and len(prior_tx_uhs) > _MAX_PRIOR_TX_META:
    state["prior_tx_user_hashes"] = prior_tx_uhs[-_MAX_PRIOR_TX_META:]

  prior_tx_fps = state.get("prior_tx_exec_fps")
  if isinstance(prior_tx_fps, list) and len(prior_tx_fps) > _MAX_PRIOR_TX_META:
    state["prior_tx_exec_fps"] = prior_tx_fps[-_MAX_PRIOR_TX_META:]

  comp_turn = state.get("last_turn_completed_calls")
  if isinstance(comp_turn, list) and len(comp_turn) > _MAX_COMPLETED_TURN_CALLS:
    state["last_turn_completed_calls"] = comp_turn[-_MAX_COMPLETED_TURN_CALLS:]

  stop_retries = state.get("stop_retry_replies")
  if isinstance(stop_retries, dict) and len(stop_retries) > _MAX_STOP_RETRY_REPLIES:
    keys = list(stop_retries.keys())[-_MAX_STOP_RETRY_REPLIES:]
    state["stop_retry_replies"] = {k: stop_retries[k] for k in keys}

  stop_dests = state.get("stop_retry_destinations")
  if isinstance(stop_dests, dict) and len(stop_dests) > _MAX_STOP_RETRY_REPLIES:
    keys = list(stop_dests.keys())[-_MAX_STOP_RETRY_REPLIES:]
    state["stop_retry_destinations"] = {k: stop_dests[k] for k in keys}

  await_steps = state.get("awaiting_emitted_steps")
  if isinstance(await_steps, list) and len(await_steps) > _MAX_PLANNER_STEPS:
    state["awaiting_emitted_steps"] = await_steps[-_MAX_PLANNER_STEPS:]

  if "step_tool_meta" in state:
    state["step_tool_meta"] = _sanitize_step_tool_meta(
        state.get("step_tool_meta"), privacy_mode=save_pm_records
    )
  if "step_tool_meta_queue" in state:
    state["step_tool_meta_queue"] = _sanitize_step_tool_meta_queue(
        state.get("step_tool_meta_queue"), privacy_mode=save_pm_records
    )
  if "planner_tool_calls" in state:
    state["planner_tool_calls"] = _sanitize_planner_tool_calls(
        state.get("planner_tool_calls")
    )
  if "used_planner_slots" in state:
    state["used_planner_slots"] = _sanitize_used_planner_slots(
        state.get("used_planner_slots"),
        planner_tool_calls=(
            state.get("planner_tool_calls")
            if isinstance(state.get("planner_tool_calls"), Mapping)
            else None
        ),
    )
  if "explicit_used_planner_slots" in state:
    state["explicit_used_planner_slots"] = _sanitize_used_planner_slots(
        state.get("explicit_used_planner_slots"),
        planner_tool_calls=(
            state.get("planner_tool_calls")
            if isinstance(state.get("planner_tool_calls"), Mapping)
            else None
        ),
    )
  if "emitted_tool_steps" in state:
    state["emitted_tool_steps"] = _sanitize_emitted_tool_steps(
        state.get("emitted_tool_steps")
    )
  if "emitted_tool_spans" in state:
    state["emitted_tool_spans"] = _sanitize_emitted_tool_spans(
        state.get("emitted_tool_spans")
    )
  if "reconciled_tool_spans" in state:
    state["reconciled_tool_spans"] = _sanitize_emitted_tool_spans(
        state.get("reconciled_tool_spans")
    )
  if "turn_completed_tools" in state:
    state["turn_completed_tools"] = _sanitize_completed_tool_entries(
        state.get("turn_completed_tools"), privacy_mode=save_pm_records
    )
  if save_pm_records == "metadata_only" and state.get("last_stopped_turn"):
    state["last_stopped_turn"] = _sanitize_last_stopped_turn(
        state.get("last_stopped_turn"), privacy_mode="metadata_only"
    )
  if "prior_stopped_turns" in state:
    state["prior_stopped_turns"] = _sanitize_prior_stopped_turns(state.get("prior_stopped_turns"), privacy_mode=save_pm_records)
  if "unhooked_tool_steps" in state:
    state["unhooked_tool_steps"] = _sanitize_unhooked_tool_steps(
        state.get("unhooked_tool_steps")
    )
  if "emitted_tool_sigs" in state:
    state["emitted_tool_sigs"] = _sanitize_emitted_tool_sigs(
        state.get("emitted_tool_sigs"), privacy_mode=save_pm_records
    )

  planner_tools = state.get("pending_planner_tool_names")
  if (
      isinstance(planner_tools, list)
      and len(planner_tools) > _MAX_PLANNER_TOOL_NAMES
  ):
    state["pending_planner_tool_names"] = planner_tools[
        -_MAX_PLANNER_TOOL_NAMES:
    ]

  if "oversized_line_warn" in state:
    state["oversized_line_warn"] = _sanitize_oversized_line_warn(
        state.get("oversized_line_warn")
    )
  if "deferred_turns" in state:
    state["deferred_turns"] = _sanitize_deferred_turns(
        state.get("deferred_turns"), privacy_mode=save_privacy_mode
    )

  state["updated_at"] = time.time()
  return _write_json_atomic(path, state)


def _acquire_flock_bounded(lock_fd: int, timeout_s: float = 0.1) -> bool:
  """Tries non-blocking exclusive flock with a bounded retry loop."""
  if fcntl is None:
    return True
  deadline = time.monotonic() + max(0.0, timeout_s)
  while True:
    try:
      fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
      return True
    except BlockingIOError:
      if time.monotonic() >= deadline:
        return False
      time.sleep(0.005)


def snapshot_raw_state_file(
    state_dir: str | os.PathLike[str],
    conversation_id: str,
    *,
    env: Mapping[str, str] | None = None,
) -> bytes | None:
  """Returns the exact raw bytes of ``conv-<digest>.json`` or ``None`` if absent."""
  directory = ensure_private_dir(state_dir, env=env)
  digest = _conv_digest(conversation_id or "default")
  state_path = directory / f"conv-{digest}.json"
  flags = (
      os.O_RDONLY
      | getattr(os, "O_BINARY", 0)
      | getattr(os, "O_NOFOLLOW", 0)
      | getattr(os, "O_CLOEXEC", 0)
  )
  try:
    fd = os.open(state_path, flags)
  except FileNotFoundError:
    return None
  try:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
      return None
    with os.fdopen(fd, "rb") as handle:
      fd = -1
      return handle.read()
  finally:
    if fd >= 0:
      try:
        os.close(fd)
      except OSError:
        pass


def conversation_state_exists(
    state_dir: str | os.PathLike[str],
    conversation_id: str,
    *,
    env: Mapping[str, str] | None = None,
) -> bool:
  """Returns True when ``conv-<digest>.json`` is a regular file.

  Unlike the helpers that read or write state, this never creates or repairs
  the state directory, so asking leaves nothing on disk.
  """
  path = _existing_state_path(state_dir, "conv", conversation_id, env=env)
  try:
    return path is not None and stat.S_ISREG(os.lstat(path).st_mode)
  except (OSError, ValueError):
    return False


def _existing_state_path(
    state_dir: str | os.PathLike[str],
    kind: str,
    conversation_id: str,
    *,
    env: Mapping[str, str] | None = None,
) -> Path | None:
  """Returns ``<kind>-<digest>.json`` in ``state_dir``, creating nothing.

  None when the directory keeps a `~` whose home directory cannot be found.
  """
  try:
    directory = (
        state_dir
        if isinstance(state_dir, Path) and not _has_unexpanded_tilde(state_dir)
        else _expand_home_path(os.fspath(state_dir), env=env)
    )
    if _has_unexpanded_tilde(directory):
      return None
    digest = _conv_digest(conversation_id or "default")
  except (OSError, RuntimeError, ValueError):
    return None
  return directory / f"{kind}-{digest}.json"


def replay_checkpoint_exists(
    state_dir: str | os.PathLike[str],
    conversation_id: str,
    *,
    env: Mapping[str, str] | None = None,
) -> bool:
  """Returns True when ``replay-<digest>.json`` is a regular file of a JSON object.

  Like conversation_state_exists, this creates and repairs nothing.
  """
  path = _existing_state_path(state_dir, "replay", conversation_id, env=env)
  try:
    return (
        path is not None
        and stat.S_ISREG(os.lstat(path).st_mode)
        and _read_json_nofollow(path) is not None
    )
  except Exception:
    return False


@contextlib.contextmanager
def _held_marker_lock(directory: Path, timeout_s: float) -> Iterator[bool]:
  """Keeps held markers in ``directory`` from changing meanwhile; best effort.

  The lock is taken on the directory itself, never through a link, so it
  leaves no file. Yields whether it is held: not when it cannot be taken
  within ``timeout_s``. Where files cannot be locked there is nothing to wait
  for.
  """
  if fcntl is None:
    yield True
    return
  fd = -1
  held = False
  try:
    fd = os.open(
        directory,
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0),
    )
    held = _acquire_flock_bounded(fd, timeout_s=timeout_s)
  except OSError:
    held = False
  try:
    yield held
  finally:
    if fd >= 0:
      if held:
        try:
          fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
          pass
      try:
        os.close(fd)
      except OSError:
        pass


# What a held marker holds (see read_held_marker_with_tag): the transcripts it
# lists, whether it lost track of one, its tag, and the size of each listed
# that an event told (see _sanitize_sizes).
_HeldMarker = tuple[list[str], bool, str, dict[str, int]]
# What a held marker or skip record holds for noted_by_another.
_HeldNotes = tuple[
    dict[str, int],
    dict[str, int],
    dict[str, str],
    dict[str, int],
    dict[str, str],
    str,
]


def _held_doc(
    path: Path | None,
) -> tuple[
    _HeldMarker | None, dict[str, str], list[str], list[str], dict[str, int]
]:
  """What _held_doc_with_stamps returns, but the stamps."""
  marker, requests, executions, absorbed, grown, _stamps = (
      _held_doc_with_stamps(path)
  )
  return marker, requests, executions, absorbed, grown


def _held_doc_with_stamps(
    path: Path | None,
) -> tuple[
    _HeldMarker | None,
    dict[str, str],
    list[str],
    list[str],
    dict[str, int],
    dict[str, int],
]:
  """What _held_doc_with_notes returns, but when each request was noted."""
  marker, requests, executions, absorbed, grown, stamps, _noted = (
      _held_doc_with_notes(path)
  )
  return marker, requests, executions, absorbed, grown, stamps


def _held_doc_with_notes(
    path: Path | None,
    *,
    noters_out: dict[str, str] | None = None,
    keep_asks: bool = False,
) -> tuple[
    _HeldMarker | None,
    dict[str, str],
    list[str],
    list[str],
    dict[str, int],
    dict[str, int],
    dict[str, int],
]:
  """What the held marker or skip record at ``path`` holds, read at once.

  Its marker (see read_held_marker_with_tag), the requests it notes (see
  note_held_request), the executions it holds back (see execution_hash), the
  tags of the writes it holds all of (see share_held_records), what the
  transcripts it lists grew to since it took its tag (see
  read_skip_record_with_grown), none for one that makes no sense, the stamp
  of when each size it holds was told (see newest_held_sizes), and when each
  request it notes was noted by an event that told no size (see
  _listed_noted). Where what grew makes no sense, the marker has no tag: no
  state then counts as having skipped it, and it takes a new tag when it is
  written again. Two reads could each see another write of it.
  ``noters_out`` takes what is kept of the noter of each request known that
  has one, and with ``keep_asks`` what was asked of each that is not (see
  _sanitize_requests).
  """
  lost: _HeldMarker = ([], True, "", {})
  if path is None:
    return None, {}, [], [], {}, {}, {}
  try:
    if not stat.S_ISREG(os.lstat(path).st_mode):
      return None, {}, [], [], {}, {}, {}
  except FileNotFoundError:
    return None, {}, [], [], {}, {}, {}
  except (OSError, ValueError):
    return lost, {}, [], [], {}, {}, {}
  try:
    doc = _read_json_nofollow(path, max_bytes=_MAX_HELD_MARKER_BYTES)
  except (OSError, ValueError):
    # It went away, or something else took its place, while it was read.
    return None, {}, [], [], {}, {}, {}
  if doc is None:
    return lost, {}, [], [], {}, {}, {}
  raw_requests = doc.get("r")
  requests = (
      _sanitize_requests(
          raw_requests,
          [h for h in raw_requests if _is_hex_hash(h)],
          noters_out,
          keep_asks,
      )
      if isinstance(raw_requests, dict)
      else {}
  )
  executions = merge_execution_hashes(doc.get("e"))
  version = doc.get("version")
  raw = doc.get("t")
  if (
      not isinstance(version, int)
      or isinstance(version, bool)
      or version != 1
      or not isinstance(raw, list)
  ):
    return lost, requests, executions, [], {}, {}, {}
  hashes, over = _sanitize_transcript_hashes(raw)
  tag = doc.get("n")
  sizes = _sanitize_sizes(doc.get("z"), hashes)
  grown = _sanitize_grown(doc.get("g"), sizes)
  marker: _HeldMarker = (
      hashes,
      over or doc.get("x", False) is not False,
      tag if _is_held_marker_tag(tag) and grown is not None else "",
      sizes,
  )
  stamps = _listed_stamps(doc.get("s"), raw, sizes)
  return (
      marker,
      requests,
      executions,
      _merge_tags(doc.get("a")),
      grown or {},
      stamps,
      _listed_noted(doc.get("s"), raw, requests, stamps),
  )


def _held_marker_doc(path: Path | None) -> _HeldMarker | None:
  """Reads the held marker at ``path`` (see read_held_marker_with_tag)."""
  return _held_doc(path)[0]


def _held_requests_doc(path: Path | None) -> dict[str, str]:
  """What a held marker or skip record holds of note_held_request."""
  return _held_doc(path)[1]


def _write_held_marker(
    path: Path,
    marker: _HeldMarker,
    requests: Mapping[str, str],
    executions: Sequence[str] = (),
    absorbed: Sequence[str] = (),
    grown: Mapping[str, int] | None = None,
    stamps: Mapping[str, int] | None = None,
    noted: Mapping[str, int] | None = None,
    *,
    noters: Mapping[str, str] | None = None,
) -> None:
  """Writes what _held_doc_with_notes reads, the last transcripts it lists.

  ``s`` holds, by place in ``t``, the stamp of when each size was told, 0
  for one with none, or a pair of that and when ``noted`` holds its request
  was noted, where that is later (see _listed_told), and is left out when
  none has either. ``r`` holds each request known with what ``noters`` keeps
  of its noter, where it has one (see _split_request).
  """
  hashes, over, tag, sizes = marker
  over = over or len(hashes) > _MAX_HELD_TRANSCRIPTS
  hashes = hashes[-_MAX_HELD_TRANSCRIPTS:]
  doc: dict[str, Any] = {"version": 1, "t": hashes}
  if over:
    doc["x"] = True
  kept_sizes = {h: sizes[h] for h in hashes if h in sizes}
  if kept_sizes:
    doc["z"] = kept_sizes
  kept_requests = {h: requests[h] for h in hashes if h in requests}
  told = _listed_told(
      hashes, kept_sizes, stamps or {}, kept_requests, noted or {}
  )
  if any(told):
    doc["s"] = told
  kept_grown = {h: grown[h] for h in hashes if h in (grown or {})}
  if kept_grown:
    doc["g"] = kept_grown
  if kept_requests:
    doc["r"] = _encode_requests(kept_requests, noters or {})
  kept_executions = merge_execution_hashes(list(executions))
  if kept_executions:
    doc["e"] = kept_executions
  kept_absorbed = _merge_tags([t for t in absorbed if t != tag])
  if kept_absorbed:
    doc["a"] = kept_absorbed
  doc["n"] = tag
  _write_json_atomic(path, doc)


def new_held_marker_tag() -> str:
  """A random tag for a held marker or skip record written now."""
  return os.urandom(16).hex()


def transcript_size(transcript_path: str) -> int:
  """How large a transcript is; 0 when it is no regular file."""
  if not transcript_path:
    return 0
  try:
    info = os.lstat(transcript_path)
  except (OSError, ValueError):
    return 0
  return int(info.st_size) if stat.S_ISREG(info.st_mode) else 0


def mark_transcript_held(
    state_dir: str | os.PathLike[str],
    conversation_id: str,
    transcript_path: str = "",
    *,
    env: Mapping[str, str] | None = None,
    lock_timeout_s: float = DEFAULT_LOCK_TIMEOUT_S,
    note_size: bool = True,
    request_hash: str | None = None,
    ran_steps: bool = False,
    execution: str = "",
    request_written: RequestWritten | None = None,
    transcript_hash: str = "",
    read_to: int | None = None,
) -> bool:
  """Records that a conversation ran steps no policy allowed.

  An event that sends nothing because a policy it needs cannot be read, or
  because its workspace opted out, leaves its steps in its transcript, and a
  later event that is traced would read them there: from its start in a
  conversation with no state. With this marker the events left of that turn
  send nothing, and the next turn's start skips what its transcript holds by
  then, and what is still written to it before its request. Each transcript
  the marker lists, but that one when it was empty, is then read only from
  where it ends whenever it would be read from its start. The marker lists
  the hash of each transcript such an event names, the last
  _MAX_HELD_TRANSCRIPTS of them; past that it records that one was lost track
  of (see read_held_marker). With ``note_size`` it keeps how large the
  transcript is as well, as a request found before that is one of the held
  turn, and the request that turn has yet to write (see note_held_request for
  ``request_hash``, ``ran_steps`` and ``request_written``). One smaller than
  it kept is another file, read from its start, so it keeps that size, 0 for
  one emptied, and looks for such a request in all of it. It keeps the hash
  ``execution`` is of the execution of the event too, as later events of that
  one send nothing (see execution_hash). Rewriting it keeps it fresh for the
  sweep, and gives it a new random tag, so what was read of it before tells
  whether it was written since (see read_held_marker_with_tag). It is written
  only under a lock that unlink_held_marker takes too, so what is marked while
  the marker is removed is not lost: while that lock cannot be taken within
  ``lock_timeout_s`` nothing is written, and the caller keeps the turn
  elsewhere. A size it keeps has the stamp of when it was told (see
  newest_held_sizes), later than the size or the note it or the skip record
  next to it holds of that transcript, as both are written under that lock.
  With no ``transcript_path``, it lists the one ``transcript_hash`` is the
  hash of, as an event that names none left its steps in the one read last,
  but keeps no size of it: where the event names a request or ran steps, the
  request noted there keeps when it was noted, as late as that, also where
  it was noted already (see _listed_noted), as only a size told after that
  tells it is written. A request it notes keeps what is kept of the
  execution whose event noted it, as one of another may be of another turn
  (see note_held_request). So where the event ran steps but notes nothing,
  while the skip record next to it notes there a request an event of
  another execution noted, the marker notes that the request is not known,
  as the two are merged (see noted_by_another); the caller tells that of
  what is kept elsewhere by ``request_hash``. Best effort: nothing is
  raised. Returns whether it was written.
  """
  measured = note_size and bool(transcript_path)
  size = transcript_size(transcript_path) if measured else 0
  try:
    directory = ensure_private_dir(state_dir, env=env)
    digest = _conv_digest(conversation_id or "default")
    path = directory / f"held-{digest}.json"
    with _held_marker_lock(directory, lock_timeout_s) as locked:
      if not locked:
        return False
      noters: dict[str, str] = {}
      seen, requests, executions, _absorbed, _grown, stamps, noted = (
          _held_doc_with_notes(path, noters_out=noters, keep_asks=True)
      )
      hashes, over, _, sizes = seen if seen is not None else ([], False, "", {})
      if transcript_path:
        held = path_hash(transcript_path)
      else:
        held = transcript_hash if _is_hex_hash(transcript_hash) else ""
      if held:
        if held in hashes:
          hashes.remove(held)
        hashes.append(held)
        # The skip record next to it, written under this lock as well.
        beside_noters: dict[str, str] = {}
        beside = _held_doc_with_notes(
            directory / f"skip-{digest}.json",
            noters_out=beside_noters,
            keep_asks=True,
        )
        unsized_at = noted.pop(held, 0)
        known_size = sizes.get(held, 0)
        if unsized_at and measured:
          # The first size told since the note is where it is looked for
          # from (see newest_held_requests), but where the turn noted is the
          # only one held since the transcript was read.
          alone = (
              held not in sizes
              and held not in (beside[0][3] if beside[0] is not None else {})
              and len({*executions, execution} - {""}) < 2
          )
          known_size = _first_told_from(size, read_to if alone else None)
        elif measured and size < known_size:
          known_size = 0
        note_held_request(
            requests,
            held,
            request_hash,
            ran_steps,
            size,
            known_size,
            request_written,
            noters=noters,
            executions=[execution] if execution else [],
            keep_asks=True,
        )
        if (
            request_hash is None
            and ran_steps
            and held not in requests
            and noted_by_another(
                [(
                    beside[0][3] if beside[0] is not None else {},
                    beside[5],
                    beside[1],
                    beside[6],
                    beside_noters,
                )],
                held,
                [execution] if execution else [],
                size=size if measured else None,
                written=request_written,
            )
        ):
          # The record notes there what another execution was asked.
          requests[held] = ""
        notes = held in requests and (request_hash is not None or ran_steps)
        if measured or notes:
          told = max(
              stamps.get(held, 0),
              unsized_at,
              beside[5].get(held, 0),
              beside[6].get(held, 0),
          )
          if measured:
            sizes[held] = size
            stamps[held] = _new_stamp(told)
          else:
            noted[held] = _new_stamp(told)
        elif unsized_at and held in requests:
          noted[held] = unsized_at
      _write_held_marker(
          path,
          (hashes, over, new_held_marker_tag(), sizes),
          requests,
          merge_execution_hashes(executions, [execution] if execution else []),
          stamps=stamps,
          noted=noted,
          noters=noters,
      )
      return True
  except (OSError, RuntimeError, ValueError):
    return False


def read_held_marker(
    state_dir: str | os.PathLike[str],
    conversation_id: str,
    *,
    env: Mapping[str, str] | None = None,
) -> tuple[list[str], bool] | None:
  """The transcripts ``held-<digest>.json`` lists, and whether it lost one.

  None when there is no marker: nothing, a link, or anything but a regular
  file in its place. A marker that cannot be read or makes no sense lists no
  transcript and counts as having lost track of one. Creates nothing.
  """
  seen = read_held_marker_with_tag(state_dir, conversation_id, env=env)
  return None if seen is None else (seen[0], seen[1])


def read_held_marker_with_tag(
    state_dir: str | os.PathLike[str],
    conversation_id: str,
    *,
    env: Mapping[str, str] | None = None,
) -> _HeldMarker | None:
  """What read_held_marker returns, the marker's tag, and transcript sizes.

  Each write gives the marker a new random tag, so two reads that return the
  same tag read the same write. A marker with no such tag, as one that cannot
  be read, returns an empty one. The sizes are, by transcript, how large each
  was when the last event of the held turn named it, where that is known.
  """
  return _held_marker_doc(
      _existing_state_path(state_dir, "held", conversation_id, env=env)
  )


def read_skip_record(
    state_dir: str | os.PathLike[str],
    conversation_id: str,
    *,
    env: Mapping[str, str] | None = None,
) -> _HeldMarker | None:
  """What ``skip-<digest>.json`` holds, as read_held_marker_with_tag does.

  A turn start skips a held turn only in the state its own config names. A
  conversation may have, or start, another one elsewhere, which knows nothing
  of that turn, once an event names no workspace or a config names another
  state_dir. So this record of what was skipped outlives the held marker, and
  holds such a state back as the marker does, until a turn starts there. One
  that keeps the tag of the record skipped it already. Creates nothing.
  """
  return _held_marker_doc(
      _existing_state_path(state_dir, "skip", conversation_id, env=env)
  )


def read_skip_record_with_absorbed(
    state_dir: str | os.PathLike[str],
    conversation_id: str,
    *,
    env: Mapping[str, str] | None = None,
) -> tuple[_HeldMarker | None, list[str]]:
  """What read_skip_record returns, and the tags of the writes it holds all of.

  A held marker or record written with one of those holds nothing the record
  does not (see share_held_records), so a state that skipped the record
  skipped that too. Both are of one read.
  """
  doc = _held_doc(_existing_state_path(state_dir, "skip", conversation_id, env=env))
  return doc[0], doc[3]


def read_skip_record_with_grown(
    state_dir: str | os.PathLike[str],
    conversation_id: str,
    *,
    env: Mapping[str, str] | None = None,
) -> tuple[_HeldMarker | None, list[str], dict[str, int]]:
  """What read_skip_record_with_absorbed returns, and what transcripts grew to.

  That is the size each transcript the record lists grew to while it kept
  its tag, where that is more than the record knew when it took it (see
  add_to_skip_record). A state that keeps the tag skipped a transcript only
  as far as it was when a turn started there, or read it to since, so one
  that grew past that holds such a state back as the record holds back one
  that did not skip it. All are of one read.
  """
  doc = _held_doc(
      _existing_state_path(state_dir, "skip", conversation_id, env=env)
  )
  return doc[0], doc[3], doc[4]


def read_skip_record_with_stamps(
    state_dir: str | os.PathLike[str],
    conversation_id: str,
    *,
    env: Mapping[str, str] | None = None,
) -> tuple[_HeldMarker | None, list[str], dict[str, int], dict[str, int]]:
  """What read_skip_record_with_grown returns, and when each size was told.

  That is the stamp of each size the record holds (see newest_held_sizes).
  All are of one read.
  """
  doc = _held_doc_with_stamps(
      _existing_state_path(state_dir, "skip", conversation_id, env=env)
  )
  return doc[0], doc[3], doc[4], doc[5]


def read_held_marker_with_stamps(
    state_dir: str | os.PathLike[str],
    conversation_id: str,
    *,
    env: Mapping[str, str] | None = None,
) -> tuple[_HeldMarker | None, dict[str, int]]:
  """What read_held_marker_with_tag returns, and when each size was told.

  That is the stamp of each size the marker holds (see newest_held_sizes).
  Both are of one read.
  """
  doc = _held_doc_with_stamps(
      _existing_state_path(state_dir, "held", conversation_id, env=env)
  )
  return doc[0], doc[5]


def read_held_requests_with_stamps(
    state_dir: str | os.PathLike[str],
    conversation_id: str,
    *,
    env: Mapping[str, str] | None = None,
) -> list[_HeldNotes]:
  """What the held marker and skip record there hold for newest_held_requests.

  Of each, the sizes it holds, when each was told, the requests it notes,
  when each was noted by an event that told no size (see _listed_noted),
  what is kept of the noter of each known (see noted_by_another), and its
  tag, empty for none, as of one read.
  """
  told: list[_HeldNotes] = []
  for kind in ("held", "skip"):
    noters: dict[str, str] = {}
    marker, requests, _executions, _absorbed, _grown, stamps, noted = (
        _held_doc_with_notes(
            _existing_state_path(state_dir, kind, conversation_id, env=env),
            noters_out=noters,
            keep_asks=True,
        )
    )
    told.append((
        marker[3] if marker is not None else {},
        stamps,
        requests,
        noted,
        noters,
        marker[2] if marker is not None else "",
    ))
  return told


def read_held_requests(
    state_dir: str | os.PathLike[str],
    conversation_id: str,
    *,
    env: Mapping[str, str] | None = None,
    request_written: RequestWritten | None = None,
) -> dict[str, str]:
  """What the held marker and skip record there hold of note_held_request.

  A request either notes is written since only where a size the other told
  later says so (see newest_held_requests).
  """
  return newest_held_requests(
      *read_held_requests_with_stamps(state_dir, conversation_id, env=env),
      written=request_written,
  )


def read_held_executions(
    state_dir: str | os.PathLike[str],
    conversation_id: str,
    *,
    env: Mapping[str, str] | None = None,
) -> list[str]:
  """The executions the skip record and held marker there hold back."""
  return merge_execution_hashes(
      *(
          _held_doc(
              _existing_state_path(state_dir, kind, conversation_id, env=env)
          )[2]
          for kind in ("skip", "held")
      )
  )


def add_to_skip_record(
    state_dir: str | os.PathLike[str],
    conversation_id: str,
    marker: _HeldMarker,
    seen: _HeldMarker | None,
    *,
    env: Mapping[str, str] | None = None,
    lock_timeout_s: float = DEFAULT_LOCK_TIMEOUT_S,
    request_hash: str | None = None,
    ran_steps: bool = False,
    executions: Sequence[str] = (),
    request_written: RequestWritten | None = None,
    absorbed: Sequence[str] = (),
    held_dir: str | os.PathLike[str] | None = None,
    renew_tag: bool = False,
    current_sizes: bool = False,
    stamps: Mapping[str, int] | None = None,
) -> bool:
  """Adds what ``marker`` lists to the skip record (see read_skip_record).

  ``seen`` is the record as the caller read it. The record takes the tag of
  ``marker``, or a new one when it was written since, as the state that keeps
  that tag did not skip what was added; with no tag it keeps its own, so a
  state that skipped it before still counts as having done so. With
  ``renew_tag`` it does so only where this adds to it no transcript, request
  or execution, nor that one was lost track of, and a request it noted is
  not found written since: else it takes a new tag, as a state that skipped
  it before did not skip that. A larger size of a transcript it lists keeps
  the tag, but while it does, the record notes the size each grew to (see
  read_skip_record_with_grown): a state that skipped it before skipped that
  transcript only as far as it was then, or read it to since. That is gone
  once it takes another tag, as no state skipped it with that one yet. Of
  each transcript the record keeps the size told last (see
  newest_held_sizes): with ``renew_tag``, as of an event that tells how large
  each is now, or ``current_sizes``, as of a blocked event, whose new tag the
  record takes then anyway, the sizes of ``marker`` are told now, later than
  the size or the note the record or the held marker next to it holds of
  each, as both are written under its lock; else ``stamps`` holds when each
  was told, as a held marker keeps it. So a size a marker tells that was told
  before one the record holds changes nothing.
  A smaller one told after is another file, read from its start: the record
  keeps that size, 0 for an empty one, looks for a request it noted there in
  all of it, and takes a new tag where it would else keep its own.
  Nothing is written while the lock of its directory cannot be taken within
  ``lock_timeout_s``: another hook may write the record meanwhile, and what
  either adds would be lost. The requests a held marker there says are not
  written yet are kept too, and that of the event (see note_held_request for
  ``request_hash``, ``ran_steps`` and ``request_written``). One the record or
  that held marker noted counts as written since only where a size of
  ``marker`` or the record told after it says so (see newest_held_requests).
  Where the event names a request or ran steps, in a transcript ``marker``
  tells no size of, the record keeps when it noted the request there, also
  where that was noted already, later than what the record and the held
  markers it reads hold of that transcript, as it keeps that of each kept
  that was noted so (see _listed_noted).
  The ``executions`` that marker holds back are kept too, and those of a
  held marker there (see execution_hash). A request kept keeps what is kept
  of the execution whose event noted it, where the record or that held
  marker keeps that, as an event of another may be of another turn, whose
  request is not known (see note_held_request). So where the event ran
  steps but notes nothing in a transcript, while the held marker read notes
  there a request an event of another execution noted, the record notes
  that the request is not known, as it would else take that one from the
  marker (see noted_by_another). The record notes the
  tag it had when it takes another, as it still holds all that was written
  with that (see share_held_records), and each of ``absorbed`` a held marker
  there is still written with: the tag of one ``marker`` holds all of, as
  what a turn start skipped of it. The held marker meant is the one kept
  with the record, or the one in ``held_dir`` when given, as one a turn
  start read in another directory. That one is read again here, without its
  lock where it is kept elsewhere, and may be gone, written since or not
  readable for now. So nothing is written then unless it is still the write
  the caller read: one with the tag of each of ``absorbed``, or, with none,
  one that can be read. What it holds would else be left out, and the
  caller removes it only while it has the tag it read (see
  unlink_held_marker). Best effort, as mark_transcript_held is; returns
  whether it was written.
  """
  try:
    directory = ensure_private_dir(state_dir, env=env)
    digest = _conv_digest(conversation_id or "default")
    path = directory / f"skip-{digest}.json"
    held_path = (
        directory / f"held-{digest}.json"
        if held_dir is None
        else _existing_state_path(held_dir, "held", conversation_id, env=env)
    )
    with _held_marker_lock(directory, lock_timeout_s) as locked:
      if not locked:
        return False
      cur_noters: dict[str, str] = {}
      cur, noted, kept, had, grown, cur_stamps, cur_noted = (
          _held_doc_with_notes(path, noters_out=cur_noters, keep_asks=True)
      )
      hashes, over, tag, sizes = cur if cur is not None else ([], False, "", {})
      if marker[2]:
        tag = marker[2] if cur == seen else ""
      held_noters: dict[str, str] = {}
      (
          held,
          held_requests,
          held_executions,
          _absorbed,
          _grown,
          held_stamps,
          held_noted,
      ) = _held_doc_with_notes(
          held_path, noters_out=held_noters, keep_asks=True
      )
      if held_dir is not None and (
          held is None
          or held == ([], True, "", {})
          or any(t != held[2] for t in absorbed)
      ):
        return False
      # The sizes and notes of the held marker written under this lock.
      beside_stamps, beside_noted = (
          (held_stamps, held_noted)
          if held_dir is None
          else _held_doc_with_notes(directory / f"held-{digest}.json")[5:]
      )
      if renew_tag or current_sizes:
        told = {
            h: _new_stamp(
                max(
                    cur_stamps.get(h, 0),
                    cur_noted.get(h, 0),
                    beside_stamps.get(h, 0),
                    beside_noted.get(h, 0),
                )
            )
            for h in marker[3]
        }
      else:
        told = dict(stamps or {})
      new_sizes, new_stamps = newest_held_sizes(
          (sizes, cur_stamps), (marker[3], told)
      )
      # One smaller than the record knew is another file, as a hook then
      # reads it from its start: what was known of it is dropped.
      shrunk = {h for h, s in new_sizes.items() if s < sizes.get(h, 0)}
      merged = (
          [*(h for h in hashes if h not in marker[0]), *marker[0]],
          bool(over or marker[1]),
          tag or new_held_marker_tag(),
          new_sizes,
      )
      # Only a size the record takes its own from tells that a request noted
      # is written since, and only one told after it.
      measured = ((sizes, cur_stamps), (marker[3], told))
      # When each request kept was noted by an event that told no size.
      unsized: dict[str, int] = {}
      noters: dict[str, str] = {}
      requests = newest_held_requests(
          (sizes, cur_stamps, noted, cur_noted, cur_noters),
          written=request_written,
          sized=measured,
          noted_out=unsized,
          asks_out=noters,
      )
      beside_noters: dict[str, str] = {}
      beside_requests = newest_held_requests(
          (
              held[3] if held is not None else {},
              held_stamps,
              held_requests,
              held_noted,
              held_noters,
          ),
          written=request_written,
          sized=measured,
          noted_out=unsized,
          asks_out=beside_noters,
      )
      for h, request in beside_requests.items():
        if request and requests.get(h) == request and not noters.get(h):
          # Those the held marker keeps noted it in the record as well.
          _merge_note(requests, noters, h, request, beside_noters.get(h, ""))
      for added in marker[0]:
        size = marker[3].get(added, 0)
        note_held_request(
            requests,
            added,
            request_hash,
            ran_steps,
            size,
            size,
            noters=noters,
            executions=executions,
            keep_asks=True,
        )
        if (
            request_hash is None
            and ran_steps
            and added not in requests
            and noted_by_another(
                [(
                    held[3] if held is not None else {},
                    held_stamps,
                    held_requests,
                    held_noted,
                    held_noters,
                )],
                added,
                executions,
                size=(
                    marker[3].get(added)
                    if renew_tag or current_sizes
                    else None
                ),
                written=request_written,
            )
        ):
          # The held marker notes there what another execution was asked,
          # which the record would else take from it (see below).
          requests[added] = ""
        if (
            added not in marker[3]
            and added in requests
            and (request_hash is not None or ran_steps)
        ):
          unsized[added] = _new_stamp(
              max(
                  unsized.get(added, 0),
                  cur_noted.get(added, 0),
                  new_stamps.get(added, 0),
                  held_stamps.get(added, 0),
                  held_noted.get(added, 0),
                  beside_stamps.get(added, 0),
                  beside_noted.get(added, 0),
              )
          )
      for h, request in beside_requests.items():
        _merge_note(requests, noters, h, request, beside_noters.get(h, ""))
      unsized = {
          h: at
          for h, at in unsized.items()
          if h in requests and at > new_stamps.get(h, 0)
      }
      all_executions = merge_execution_hashes(
          kept, list(executions), held_executions
      )
      if renew_tag and (
          shrunk
          or set(merged[0]) != set(hashes)
          or merged[1] != over
          or requests != noted
          or noters != cur_noters
          or set(all_executions) != set(kept)
      ):
        merged = (merged[0], merged[1], new_held_marker_tag(), merged[3])
      elif shrunk and cur is not None and merged[2] == cur[2]:
        # A state that skipped the record skipped what was in that file, but
        # nothing written to the one in its place.
        merged = (merged[0], merged[1], new_held_marker_tag(), merged[3])
      if cur is not None and merged[2] == cur[2]:
        grown = merge_held_sizes(
            grown, {h: s for h, s in merged[3].items() if s > sizes.get(h, 0)}
        )
      else:
        grown = {}
      taken = [
          t
          for t in _merge_tags(
              had,
              [cur[2]] if cur is not None else [],
              [t for t in absorbed if held is not None and t == held[2]],
          )
          if t != merged[2]
      ]
      if (
          merged != cur
          or requests != noted
          or noters != cur_noters
          or all_executions != kept
          or set(taken) != set(had)
          or new_stamps != cur_stamps
          or unsized != cur_noted
      ):
        _write_held_marker(
            path,
            merged,
            requests,
            all_executions,
            taken,
            grown,
            new_stamps,
            unsized,
            noters=noters,
        )
      return True
  except (OSError, RuntimeError, ValueError):
    return False


def share_held_records(
    from_dir: str | os.PathLike[str],
    to_dir: str | os.PathLike[str],
    conversation_id: str,
    *,
    env: Mapping[str, str] | None = None,
    lock_timeout_s: float = DEFAULT_LOCK_TIMEOUT_S,
    request_written: RequestWritten | None = None,
    remove: bool = True,
    unshared: list[str] | None = None,
) -> _HeldMarker | None:
  """Adds what is held in ``from_dir`` to the skip record in ``to_dir``.

  The states of a conversation look in more than one directory, and keep what
  a held turn left in the first of them they can write to, ``to_dir``. What
  another one holds, as kept there while that could not be written, is added
  to the record there, which tells them (see read_skip_record), with the
  requests noted (see note_held_request) and the size of each transcript
  told last. The record takes a new tag when a held marker or record it did
  not take yet is added, even when that adds nothing it does not hold: a state
  that keeps its tag did not skip a turn held since. With none, it takes the
  tag of what is added. It notes the tags of the writes it holds all of, its
  own before too (see read_skip_record_with_absorbed). The requests of one it
  took already are not added again: a turn start may have found them written
  since. The executions either holds back are added too (see execution_hash),
  and ``request_written`` tells which request noted is written by then. The
  marker in ``from_dir`` stays for the state there; the record is removed if
  not written since, but only with ``remove``: as once ``to_dir`` is the one
  directory every state reads. Returns that marker when the record in
  ``to_dir`` holds all of it. Best effort: what cannot be written there stays
  where it is, and its kind is added to ``unshared``. So does what the record
  does not hold yet while the lock of ``to_dir`` is not free: it is not written
  then, as another hook may write it meanwhile and what it adds would be lost.
  Nothing is done when both name the same directory. Only a file is added:
  where ``from_dir`` cannot be looked in, as when a file took its place, the
  states that read it hold back what it may hold meanwhile (see _held_doc),
  which the record would else keep for good. A record copied whole keeps
  what it notes its transcripts grew to as well, as it keeps its tag (see
  read_skip_record_with_grown). Each size keeps the stamp of when it was
  told last (see newest_held_sizes): where only that is later, the record
  takes it, and keeps all else, its tag too. A request either noted counts
  as written since only where a size the other told after it says so (see
  newest_held_requests). One an event that told no size noted keeps when
  (see _listed_noted).
  """
  shared: _HeldMarker | None = None
  for kind in ("held", "skip"):
    path = _existing_state_path(from_dir, kind, conversation_id, env=env)
    try:
      if path is None or not stat.S_ISREG(os.lstat(path).st_mode):
        continue
    except (OSError, ValueError):
      continue
    seen_noters: dict[str, str] = {}
    seen = _held_doc_with_notes(path, noters_out=seen_noters, keep_asks=True)
    (
        marker,
        held_requests,
        held_executions,
        held_absorbed,
        held_grown,
        held_stamps,
        held_noted,
    ) = seen
    if marker is None:
      continue
    # Whether the record in to_dir holds all of it by now.
    complete = False
    try:
      directory = ensure_private_dir(to_dir, env=env)
      if same_directory(path.parent, directory):
        # Another name of it: the record would be removed as shared.
        break
      to_path = directory / f"skip-{_conv_digest(conversation_id or 'default')}.json"
      with _held_marker_lock(directory, lock_timeout_s) as to_locked:
        cur_noters: dict[str, str] = {}
        cur, noted, kept, had, cur_grown, cur_stamps, cur_noted = (
            _held_doc_with_notes(
                to_path, noters_out=cur_noters, keep_asks=True
            )
        )
        taken = bool(
            marker[2]
            and cur is not None
            and (marker[2] == cur[2] or marker[2] in had)
        )
        # When each request kept was noted by an event that told no size.
        unsized: dict[str, int] = {}
        noters: dict[str, str] = {}
        requests = newest_held_requests(
            (
                cur[3] if cur is not None else {},
                cur_stamps,
                noted,
                cur_noted,
                cur_noters,
            ),
            (
                marker[3],
                held_stamps,
                {} if taken else held_requests,
                held_noted,
                seen_noters,
            ),
            written=request_written,
            noted_out=unsized,
            asks_out=noters,
        )
        executions = merge_execution_hashes(kept, held_executions)
        merged = marker
        merged_stamps = held_stamps
        absorbed: list[str] = []
        if cur is not None:
          sizes, merged_stamps = newest_held_sizes(
              (cur[3], cur_stamps), (marker[3], held_stamps)
          )
          merged = (
              [*(h for h in cur[0] if h not in marker[0]), *marker[0]],
              cur[1] or marker[1],
              "",
              sizes,
          )
          absorbed = [*had, cur[2]]
        unsized = {
            h: at
            for h, at in unsized.items()
            if h in requests and at > merged_stamps.get(h, 0)
        }
        if (
            cur is None
            or (marker[2] and not taken)
            or set(merged[0]) != set(cur[0])
            or (merged[1], merged[3], requests, noters, executions)
            != (cur[1], cur[3], noted, cur_noters, kept)
        ):
          # Only under the lock: another hook may write the record meanwhile,
          # and what either adds would be lost.
          if to_locked:
            absorbed += [*(held_absorbed if kind == "skip" else ()), marker[2]]
            tag = merged[2] or new_held_marker_tag()
            _write_held_marker(
                to_path,
                (merged[0], merged[1], tag, merged[3]),
                requests,
                executions,
                absorbed,
                held_grown if merged[2] else {},
                merged_stamps,
                unsized,
                noters=noters,
            )
            complete = True
        elif cur is not None and (merged_stamps, unsized) != (
            cur_stamps,
            cur_noted,
        ):
          # It holds all of it, but a size it holds was told again since, or
          # a request it notes was noted since by an event that told no size:
          # it takes that stamp, and keeps all else, its tag too, as a size
          # told between the two would else count as told last.
          if to_locked:
            _write_held_marker(
                to_path,
                cur,
                noted,
                kept,
                had,
                cur_grown,
                merged_stamps,
                unsized,
                noters=cur_noters,
            )
            complete = True
        else:
          complete = True
      if not complete and unshared is not None:
        unshared.append(kind)
      if not to_locked:
        continue
      if kind == "held":
        shared = marker
        continue
      if not remove:
        continue
      with _held_marker_lock(path.parent, lock_timeout_s) as from_locked:
        again: dict[str, str] = {}
        if (
            from_locked
            and _held_doc_with_notes(path, noters_out=again, keep_asks=True)
            == seen
            and again == seen_noters
        ):
          os.unlink(path)
    except (OSError, RuntimeError, ValueError):
      if not complete and unshared is not None:
        unshared.append(kind)
  return shared


def same_directory(
    first: str | os.PathLike[str], second: str | os.PathLike[str]
) -> bool:
  """Whether two paths name one directory, as through ``..`` or a link.

  Where either is not there, whether both lead to the same place.
  """
  try:
    return os.path.samefile(first, second)
  except (OSError, ValueError):
    pass
  try:
    return os.path.realpath(first) == os.path.realpath(second)
  except (OSError, ValueError):
    return False


def unlink_held_marker(
    state_dir: str | os.PathLike[str],
    conversation_id: str,
    *,
    env: Mapping[str, str] | None = None,
    seen: tuple[Sequence[str], bool] | _HeldMarker | None = None,
    lock_timeout_s: float = DEFAULT_LOCK_TIMEOUT_S,
) -> None:
  """Removes ``held-<digest>.json`` when it is a regular file; best effort.

  With ``seen``, what read_held_marker or read_held_marker_with_tag returned
  earlier, it is removed only while it was not written since, so a
  transcript marked held since then is not forgotten: while it has the tag
  that was read, when one was; else while it lists nothing more than was
  read, and, when that was read with its tag, has none. That is checked
  under the lock mark_transcript_held rewrites it under; one that cannot be
  taken within ``lock_timeout_s`` leaves the marker.
  """
  path = _existing_state_path(state_dir, "held", conversation_id, env=env)
  if path is None:
    return
  try:
    with _held_marker_lock(path.parent, lock_timeout_s) as held:
      if not held or not stat.S_ISREG(os.lstat(path).st_mode):
        return
      if seen is not None:
        now = _held_marker_doc(path)
        if now is None:
          return
        seen_tag = seen[2] if len(seen) > 2 else None
        if seen_tag:
          if now[2] != seen_tag:
            return
        elif (
            (seen_tag is not None and now[2])
            or not set(now[0]) <= set(seen[0])
            or (now[1] and not seen[1])
        ):
          return
      os.unlink(path)
  except (OSError, ValueError):
    pass


def unlink_replay_if_present(
    state_dir: str | os.PathLike[str],
    conversation_id: str,
    *,
    env: Mapping[str, str] | None = None,
) -> None:
  """Removes ``replay-<digest>.json`` after durable enqueue completes."""
  directory = ensure_private_dir(state_dir, env=env)
  digest = _conv_digest(conversation_id or "default")
  replay_path = directory / f"replay-{digest}.json"
  if os.path.lexists(replay_path) and not os.path.islink(replay_path):
    try:
      os.unlink(replay_path)
    except OSError:
      pass


def commit_locked_state(
    state_dir: str | os.PathLike[str],
    conversation_id: str,
    state: dict[str, Any],
    *,
    privacy_mode: str | None = None,
    unlink_replay: bool = True,
    env: Mapping[str, str] | None = None,
) -> bytes | None:
  """Persists ``state`` atomically while the caller holds the conversation lock."""
  directory = ensure_private_dir(state_dir, env=env)
  digest = _conv_digest(conversation_id or "default")
  state_path = directory / f"conv-{digest}.json"
  normalized_pm = _sanitize_privacy_mode(privacy_mode)
  if normalized_pm is not None:
    if _sanitize_privacy_mode(state.get("privacy_mode")) != "metadata_only":
      state["privacy_mode"] = normalized_pm
  save_pm = (
      "metadata_only"
      if (
          normalized_pm == "metadata_only"
          or _sanitize_privacy_mode(state.get("privacy_mode")) == "metadata_only"
      )
      else (normalized_pm or _sanitize_privacy_mode(state.get("privacy_mode")))
  )
  if save_pm == "metadata_only":
    state["privacy_mode"] = "metadata_only"
  _drop_text_for_privacy_mode(state, save_pm, env=env)
  written = _write_state_atomic(state_path, state)
  if unlink_replay:
    unlink_replay_if_present(state_dir, conversation_id, env=env)
  return written


def mark_deferred_drain(
    state_dir: str | os.PathLike[str],
    conversation_id: str,
    kills: int,
    *,
    env: Mapping[str, str] | None = None,
) -> None:
  """Saves `kills` as the `k` of the oldest deferred turn, and nothing else.

  A hook does this before it drains `deferred_turns`, with one more than it
  found, while it holds the conversation lock. What it saves at its end puts
  the count back, so only a hook that was killed before leaves the higher one,
  and the next hook tries less.
  """
  raw = snapshot_raw_state_file(state_dir, conversation_id, env=env)
  doc = json.loads(raw) if raw else None
  turns = doc.get("deferred_turns") if isinstance(doc, dict) else None
  if isinstance(turns, list) and turns and isinstance(turns[0], dict):
    turns[0]["k"] = kills
    digest = _conv_digest(conversation_id or "default")
    path = ensure_private_dir(state_dir, env=env) / f"conv-{digest}.json"
    _write_json_atomic(path, doc)


def _sanitize_rollback_bytes(
    raw_bytes: bytes | None,
    *,
    privacy_mode: str | None = None,
    env: Mapping[str, str] | None = None,
) -> bytes | None:
  """Sanitizes rollback snapshot bytes under the active ``privacy_mode``."""
  if raw_bytes is None:
    return None
  try:
    parsed = json.loads(raw_bytes.decode("utf-8"))
  except Exception:
    return None if privacy_mode == "metadata_only" else raw_bytes
  if not isinstance(parsed, dict):
    return None if privacy_mode == "metadata_only" else raw_bytes
  raw_text = parsed.get("last_assistant_text")
  if privacy_mode == "metadata_only":
    if isinstance(raw_text, str) and raw_text:
      cur_bytes = parsed.get("last_assistant_text_bytes")
      if (
          not isinstance(cur_bytes, int)
          or isinstance(cur_bytes, bool)
          or cur_bytes <= 0
      ):
        parsed["last_assistant_text_bytes"] = len(
            raw_text.encode("utf-8", errors="replace")
        )
    parsed["privacy_mode"] = "metadata_only"
    _drop_text_for_privacy_mode(parsed, privacy_mode, env=env)
    for transient_key in (
        "_active_cursor_reset",
        "_unexpanded_tilde_root_scrubbed",
        "_unexpanded_tilde_child_scrubbed",
        "_tx_hold",
    ):
      parsed.pop(transient_key, None)
    return (
        json.dumps(parsed, ensure_ascii=False, separators=(",", ":")) + "\n"
    ).encode("utf-8")
  if isinstance(raw_text, str) and raw_text:
    version = parsed.get("version")
    is_legacy = (
        not isinstance(version, int)
        or isinstance(version, bool)
        or version < _STATE_VERSION
    )
    sanitized = dict(parsed)
    if is_legacy:
      sanitized["version"] = _STATE_VERSION
    _re_redact_loaded_reply_text(sanitized, is_legacy=is_legacy)
    if (
        is_legacy
        or sanitized.get("last_assistant_text") != raw_text
        or sanitized.get("last_assistant_text_truncated")
        != parsed.get("last_assistant_text_truncated")
    ):
      return (
          json.dumps(sanitized, ensure_ascii=False, separators=(",", ":"))
          + "\n"
      ).encode("utf-8")
  return raw_bytes


def rollback_locked_state(
    state_dir: str | os.PathLike[str],
    conversation_id: str,
    *,
    expected_bytes: bytes,
    previous_raw_bytes: bytes | None,
    privacy_mode: str | None = None,
    env: Mapping[str, str] | None = None,
) -> bool:
  """Restores ``previous_raw_bytes`` iff ``conv-<digest>.json`` still matches ``expected_bytes``."""
  directory = ensure_private_dir(state_dir, env=env)
  digest = _conv_digest(conversation_id or "default")
  state_path = directory / f"conv-{digest}.json"
  current_bytes = snapshot_raw_state_file(state_dir, conversation_id, env=env)
  if current_bytes != expected_bytes:
    return False
  restored_bytes = _sanitize_rollback_bytes(
      previous_raw_bytes, privacy_mode=privacy_mode, env=env
  )
  if restored_bytes is None:
    try:
      os.unlink(state_path)
    except FileNotFoundError:
      pass
    return True
  _write_raw_bytes_atomic(state_path, restored_bytes)
  return True


@dataclasses.dataclass
class OutboxHandle:
  """Tracks an in-flight durable outbox batch staged inside ``state_dir``."""

  path: Path
  pending_path: Path
  batch_id: str
  lock_fd: int | None = None
  ino: int | None = None
  dev: int | None = None
  extra_handles: list[OutboxHandle] = dataclasses.field(default_factory=list)

  def all_paths(self) -> tuple[Path, ...]:
    return (self.path, *(h.path for h in self.extra_handles))


def _close_outbox_fd(handle: OutboxHandle) -> None:
  fd = handle.lock_fd
  if fd is None:
    return
  handle.lock_fd = None
  if fcntl is not None:
    try:
      fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
      pass
  try:
    os.close(fd)
  except OSError:
    pass


def _unlink_regular_matching_inode(
    path: Path,
    *,
    ino: int | None = None,
    dev: int | None = None,
) -> bool:
  try:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
      return False
    if ino is not None and dev is not None and (
        st.st_ino != ino or st.st_dev != dev
    ):
      return False
    os.unlink(path)
    return True
  except FileNotFoundError:
    return False
  except OSError:
    return False


def _normalized_spool_dir_for_outbox(
    cfg: Any, *, env: Mapping[str, str] | None = None
) -> str:
  raw = str(getattr(cfg, "spool_dir", "") or "").strip()
  if not raw or "\x00" in raw:
    return ""
  expanded = str(_expand_home_path(raw, env=env))
  if _has_unexpanded_tilde(expanded):
    return ""
  return os.path.abspath(expanded)


def _parse_optional_retention_days(val: Any) -> int | None:
  if isinstance(val, bool) or val is None:
    return None
  if isinstance(val, int) and 1 <= val <= 36_500:
    return val
  if isinstance(val, str):
    cleaned = val.strip()
    if cleaned and len(cleaned) <= 10 and cleaned.isascii() and cleaned.isdigit():
      parsed = int(cleaned)
      if 1 <= parsed <= 36_500:
        return parsed
  return None


def _serialize_outbox_envelope(
    *,
    batch_id: str,
    conversation_id: str,
    created_at: float,
    cfg: Any,
    rows: Sequence[Mapping[str, Any]],
    env: Mapping[str, str] | None = None,
) -> bytes:
  dest_meta: dict[str, Any] = {
      "project": str(getattr(cfg, "gcp_project", "") or ""),
      "dataset": str(getattr(cfg, "dataset", "") or ""),
      "table": str(getattr(cfg, "table", "") or ""),
      "location": str(getattr(cfg, "location", "US") or "US"),
      "auto_create_table": bool(getattr(cfg, "auto_create_table", True)),
  }
  if hasattr(cfg, "partition_expiration_days"):
    dest_meta["partition_expiration_days"] = _parse_optional_retention_days(
        getattr(cfg, "partition_expiration_days", None)
    )
  envelope: dict[str, Any] = {
      "version": _OUTBOX_VERSION,
      "batch_id": batch_id,
      "conversation_id": conversation_id,
      "created_at": created_at,
      "privacy_mode": str(getattr(cfg, "privacy_mode", "full") or "full"),
      "dry_run": bool(getattr(cfg, "dry_run", False)),
      "spool_dir": _normalized_spool_dir_for_outbox(cfg, env=env),
      "destination": dest_meta,
      "rows": [dict(r) for r in rows],
  }
  return (
      json.dumps(envelope, ensure_ascii=False, separators=(",", ":")) + "\n"
  ).encode("utf-8")


def _stage_single_inflight_outbox(
    directory: Path,
    digest: str,
    batch_id: str,
    payload: bytes,
) -> OutboxHandle:
  inflight_path = directory / f"outbox-{digest}-{batch_id}.inflight.json"
  pending_path = directory / f"outbox-{digest}-{batch_id}.json"
  tmp_path = (
      directory
      / f".outbox-{digest}-{batch_id}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
  )
  flags = (
      os.O_RDWR
      | getattr(os, "O_BINARY", 0)
      | os.O_CREAT
      | os.O_EXCL
      | getattr(os, "O_NOFOLLOW", 0)
      | getattr(os, "O_CLOEXEC", 0)
  )
  fd: int | None = os.open(tmp_path, flags, 0o600)
  locked = False
  published = False
  try:
    if hasattr(os, "fchmod"):
      os.fchmod(fd, 0o600)
    view = memoryview(payload)
    written = 0
    while written < len(payload):
      n = os.write(fd, view[written:])
      if n <= 0:
        raise OSError(errno.EIO, "Short write staging outbox batch")
      written += n
    os.fsync(fd)
    if fcntl is not None:
      fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
      locked = True
    finfo = os.fstat(fd)
    if fcntl is None:
      # Windows opens files without FILE_SHARE_DELETE, so os.replace fails if
      # fd remains open across the atomic publish rename.
      closing_fd, fd = fd, None
      os.close(closing_fd)
    os.replace(tmp_path, inflight_path)
    published = True
    _fsync_dir(directory)
    handle = OutboxHandle(
        path=inflight_path,
        pending_path=pending_path,
        batch_id=batch_id,
        lock_fd=fd,
        ino=finfo.st_ino,
        dev=finfo.st_dev,
    )
    fd = None
    return handle
  except BaseException:
    if not published:
      try:
        os.unlink(tmp_path)
      except OSError:
        pass
    if fd is not None:
      if locked and fcntl is not None:
        try:
          fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
          pass
      try:
        os.close(fd)
      except OSError:
        pass
    raise


def stage_inflight_outbox(
    state_dir: str | os.PathLike[str],
    conversation_id: str,
    rows: Sequence[Mapping[str, Any]],
    *,
    cfg: Any,
    max_bytes: int = _MAX_OUTBOX_BYTES,
    env: Mapping[str, str] | None = None,
) -> OutboxHandle:
  """Persists a durable 0o600 in-flight outbox batch before releasing conv_lock.

  On POSIX, acquires a non-blocking exclusive flock on the underlying inode
  before publishing ``outbox-<digest>-<batch_id>.inflight.json`` so parallel
  hooks never race to recover a batch that is still actively being published.
  Splits multi-row batches that exceed ``max_bytes`` across multiple outbox
  files so every staged file stays within the drain read cap; raises
  ``_OversizedStateFileError`` if a single row exceeds ``max_bytes``.
  """
  directory = ensure_private_dir(state_dir, env=env)
  digest = _conv_digest(conversation_id or "default")
  now_wall = time.time()
  base_ms = int(now_wall * 1000)
  first_batch_id = f"{base_ms:013d}-{uuid.uuid4().hex[:8]}"
  full_payload = _serialize_outbox_envelope(
      batch_id=first_batch_id,
      conversation_id=conversation_id,
      created_at=now_wall,
      cfg=cfg,
      rows=rows,
      env=env,
  )
  if len(full_payload) <= max_bytes:
    return _stage_single_inflight_outbox(
        directory, digest, first_batch_id, full_payload
    )

  if not rows:
    raise _OversizedStateFileError(
        f"Empty outbox envelope ({len(full_payload)} bytes) exceeds {max_bytes} bytes"
    )

  # Split oversized multi-row batches into chunks each <= max_bytes.
  chunk_payloads: list[tuple[str, bytes]] = []
  cur_rows: list[Mapping[str, Any]] = []
  base_overhead = len(
      _serialize_outbox_envelope(
          batch_id=first_batch_id,
          conversation_id=conversation_id,
          created_at=now_wall,
          cfg=cfg,
          rows=[],
          env=env,
      )
  )
  cur_est = base_overhead
  for row in rows:
    row_bytes = len(
        json.dumps(dict(row), ensure_ascii=False, separators=(",", ":")).encode(
            "utf-8"
        )
    ) + 1
    if base_overhead + row_bytes > max_bytes:
      single_bid = f"{base_ms + len(chunk_payloads):013d}-{uuid.uuid4().hex[:8]}"
      single_payload = _serialize_outbox_envelope(
          batch_id=single_bid,
          conversation_id=conversation_id,
          created_at=now_wall,
          cfg=cfg,
          rows=[row],
          env=env,
      )
      if len(single_payload) > max_bytes:
        raise _OversizedStateFileError(
            f"Single outbox row exceeds {max_bytes} bytes"
        )
    if cur_rows and cur_est + row_bytes > max_bytes:
      cid = f"{base_ms + len(chunk_payloads):013d}-{uuid.uuid4().hex[:8]}"
      cpayload = _serialize_outbox_envelope(
          batch_id=cid,
          conversation_id=conversation_id,
          created_at=now_wall,
          cfg=cfg,
          rows=cur_rows,
          env=env,
      )
      if len(cpayload) > max_bytes:
        raise _OversizedStateFileError(
            f"Staged outbox chunk exceeds {max_bytes} bytes"
        )
      chunk_payloads.append((cid, cpayload))
      cur_rows = []
      cur_est = base_overhead
    cur_rows.append(row)
    cur_est += row_bytes
  if cur_rows:
    cid = f"{base_ms + len(chunk_payloads):013d}-{uuid.uuid4().hex[:8]}"
    cpayload = _serialize_outbox_envelope(
        batch_id=cid,
        conversation_id=conversation_id,
        created_at=now_wall,
        cfg=cfg,
        rows=cur_rows,
        env=env,
    )
    if len(cpayload) > max_bytes:
      raise _OversizedStateFileError(
          f"Staged outbox chunk exceeds {max_bytes} bytes"
      )
    chunk_payloads.append((cid, cpayload))

  staged_handles: list[OutboxHandle] = []
  try:
    for cid, cpayload in chunk_payloads:
      staged_handles.append(
          _stage_single_inflight_outbox(directory, digest, cid, cpayload)
      )
  except BaseException:
    for sh in staged_handles:
      discard_inflight_outbox(sh)
    raise
  if not staged_handles:
    raise _OversizedStateFileError(
        f"Staged outbox envelope exceeds {max_bytes} bytes"
    )
  primary = staged_handles[0]
  primary.extra_handles = staged_handles[1:]
  return primary


def discard_inflight_outbox(handle: OutboxHandle) -> None:
  """Unlinks an in-flight outbox batch after publish success or clean CAS rollback."""
  all_handles = [handle, *handle.extra_handles]
  handle.extra_handles = []
  for item in all_handles:
    try:
      _unlink_regular_matching_inode(item.path, ino=item.ino, dev=item.dev)
    finally:
      _close_outbox_fd(item)


def promote_inflight_outbox_to_pending(handle: OutboxHandle) -> Path:
  """Promotes a failed in-flight outbox batch to durable pending recovery status."""
  all_handles = [handle, *handle.extra_handles]
  handle.extra_handles = []
  primary_target = handle.path
  for idx, item in enumerate(all_handles):
    target = item.path
    try:
      try:
        st = os.lstat(item.path)
        same_inode = stat.S_ISREG(st.st_mode) and (
            item.ino is None
            or item.dev is None
            or (st.st_ino == item.ino and st.st_dev == item.dev)
        )
        if same_inode and not os.path.islink(item.pending_path):
          os.replace(item.path, item.pending_path)
          _fsync_dir(item.pending_path.parent)
          target = item.pending_path
      except OSError:
        pass
    finally:
      _close_outbox_fd(item)
    if idx == 0:
      primary_target = target
  return primary_target


def sanitize_outbox_rows_for_privacy(
    rows: Sequence[Mapping[str, Any]],
    *,
    source_privacy_mode: str | None,
    active_privacy_mode: str | None,
    max_row_bytes: int = 512 * 1024,
) -> list[dict[str, Any]]:
  """Scrubs full-mode outbox rows when drained under ``metadata_only``."""
  copied = [dict(r) for r in rows]
  if active_privacy_mode != "metadata_only" or source_privacy_mode == "metadata_only":
    return copied
  out: list[dict[str, Any]] = []
  for row in copied:
    raw_content = row.get("content")
    content_obj: Any = None
    if isinstance(raw_content, str) and raw_content:
      try:
        content_obj = json.loads(raw_content)
      except ValueError:
        content_obj = {"text": raw_content}
    elif raw_content is not None:
      content_obj = raw_content

    raw_attrs = row.get("attributes")
    attrs_obj: dict[str, Any] = {}
    if isinstance(raw_attrs, str) and raw_attrs:
      try:
        parsed_attrs = json.loads(raw_attrs)
        if isinstance(parsed_attrs, dict):
          attrs_obj = parsed_attrs
      except ValueError:
        attrs_obj = {}
    elif isinstance(raw_attrs, dict):
      attrs_obj = dict(raw_attrs)
    attrs_obj["privacy_mode"] = "metadata_only"

    raw_err = row.get("error_message")
    err_str = str(raw_err) if raw_err is not None else None
    filtered_content, filtered_attrs, filtered_err = (
        sanitize_mod.apply_privacy_mode(
            content_obj, attrs_obj, err_str, "metadata_only"
        )
    )
    row["content"] = (
        None
        if filtered_content is None
        else json.dumps(filtered_content, ensure_ascii=False, separators=(",", ":"))
    )
    row["content_parts"] = []
    row["attributes"] = json.dumps(
        filtered_attrs if isinstance(filtered_attrs, dict) else {},
        ensure_ascii=False,
        separators=(",", ":"),
    )
    row["error_message"] = filtered_err
    fitted = sanitize_mod.fit_row_bytes(row, max_row_bytes)
    out.append(schema_mod.preserve_metadata_only_marker(fitted, max_row_bytes))
  return out


def _resolve_validated_outbox_spool_dir(
    cfg: Any,
    env: Mapping[str, Any],
    spool_mod: Any | None = None,
    *,
    proc_env: Mapping[str, str] | None = None,
) -> str:
  raw_stored = env.get("spool_dir")
  stored = str(raw_stored or "").strip() if raw_stored is not None else ""
  if not stored:
    raw_cfg_spool = str(getattr(cfg, "spool_dir", "") or "").strip()
    if not raw_cfg_spool:
      return ""
    exp_cfg_spool = str(_expand_home_path(raw_cfg_spool, env=proc_env))
    if _has_unexpanded_tilde(exp_cfg_spool):
      raise PermissionError(
          f"Cannot resolve home directory for outbox spool_dir: {exp_cfg_spool}"
      )
    return exp_cfg_spool
  if "\x00" in stored:
    raise _PermanentOutboxSpoolError(
        "Refusing outbox spool_dir containing NUL byte"
    )
  expanded = str(_expand_home_path(stored, env=proc_env))
  if _has_unexpanded_tilde(expanded):
    raise PermissionError(
        f"Cannot resolve home directory for outbox spool_dir: {expanded}"
    )
  mod = spool_mod
  if mod is None:
    mod = importlib.import_module(f"{_pkg}.spool" if _pkg else "spool")
  cfg_spool = _normalized_spool_dir_for_outbox(cfg, env=proc_env)
  if not os.path.isabs(expanded):
    # Legacy outbox files written before config.py absolutized spool_dir can
    # carry a relative spool_dir (e.g. "spool" or "./spool"). Recover them
    # into the caller's validated configured spool_dir rather than failing.
    # Validation failures on the caller's own cfg.spool_dir raise PermissionError
    # (not _PermanentOutboxSpoolError) so fixing permissions recovers the rows.
    if not cfg_spool:
      raw_cfg_spool = str(getattr(cfg, "spool_dir", "") or "").strip()
      if not raw_cfg_spool:
        return ""
      exp_cfg_spool = str(_expand_home_path(raw_cfg_spool, env=proc_env))
      if _has_unexpanded_tilde(exp_cfg_spool):
        raise PermissionError(
            f"Cannot resolve home directory for outbox spool_dir: {exp_cfg_spool}"
        )
      return exp_cfg_spool
    cfg_target = Path(cfg_spool)
    if os.path.islink(cfg_target):
      raise PermissionError(f"Refusing symlink outbox spool_dir: {cfg_target}")
    if os.path.lexists(cfg_target):
      st = mod._validate_dir_no_symlink(cfg_target)
      if os.name == "posix" and (stat.S_IMODE(st.st_mode) & stat.S_IWOTH):
        raise PermissionError(
            f"Refusing world-writable outbox spool_dir: {cfg_target}"
        )
    return cfg_spool
  target = Path(os.path.abspath(expanded))
  target_abs = str(target)
  if os.path.islink(target):
    matches_cfg_spool = bool(cfg_spool and target_abs == cfg_spool)
    if cfg_spool and not matches_cfg_spool:
      try:
        matches_cfg_spool = os.path.realpath(target_abs) == os.path.realpath(
            cfg_spool
        )
      except OSError:
        matches_cfg_spool = False
    if matches_cfg_spool:
      raise PermissionError(f"Refusing symlink outbox spool_dir: {target}")
    raise _PermanentOutboxSpoolError(
        f"Refusing symlink outbox spool_dir: {target}"
    )

  # When the stored spool_dir matches the caller's own configured cfg.spool_dir
  # (exact abspath or canonical non-leaf-symlink realpath), trust the user's
  # configured ancestor chain (e.g. symlinked $HOME or /var/tmp) identically to
  # normal enqueue while still rejecting leaf symlinks, non-directories, wrong
  # ownership, and world-writable targets before returning cfg_spool. Failures
  # here raise PermissionError/OSError (not _PermanentOutboxSpoolError) so
  # fixable mistakes on the user's own spool_dir (e.g. chmod 700) recover rows.
  if cfg_spool and not os.path.islink(cfg_spool):
    matches_cfg_spool = target_abs == cfg_spool
    if not matches_cfg_spool:
      try:
        matches_cfg_spool = os.path.realpath(target_abs) == os.path.realpath(
            cfg_spool
        )
      except OSError:
        matches_cfg_spool = False
    if matches_cfg_spool:
      cfg_target = Path(cfg_spool)
      if os.path.lexists(cfg_target):
        st = mod._validate_dir_no_symlink(cfg_target)
        if os.name == "posix" and (stat.S_IMODE(st.st_mode) & stat.S_IWOTH):
          raise PermissionError(
              f"Refusing world-writable outbox spool_dir: {cfg_target}"
          )
      return cfg_spool

  # Collect recognized OS temp roots (e.g. /tmp, TMPDIR, macOS /var/folders/...
  # and /private/tmp) so OS-managed temp roots and their symlinked prefixes
  # (/var -> /private/var) are allowed while rejecting any user-controlled
  # symlinked or world-writable ancestor of a non-existent spool_dir.
  allowed_temp_roots: set[Path] = set(mod._temp_roots())
  if os.name == "posix":
    for sys_tmp in (Path("/tmp"), Path("/private/tmp")):
      if os.path.lexists(sys_tmp):
        allowed_temp_roots.add(sys_tmp)
        try:
          allowed_temp_roots.add(sys_tmp.resolve())
        except OSError:
          pass
  temp_root_ancestors: set[Path] = set(allowed_temp_roots)
  for tr in allowed_temp_roots:
    temp_root_ancestors.update(tr.parents)

  # Walk down to the deepest existing component of target (target itself if it
  # exists, otherwise its nearest existing ancestor) and validate every
  # existing path component from filesystem root downward.
  deepest_existing = target
  while not os.path.lexists(deepest_existing):
    if deepest_existing.parent == deepest_existing:
      break
    deepest_existing = deepest_existing.parent

  chain: list[Path] = []
  cur = deepest_existing
  while True:
    chain.append(cur)
    if cur.parent == cur:
      break
    cur = cur.parent
  chain.reverse()

  euid = _euid()
  for comp in chain:
    st = os.lstat(comp)
    is_root = comp.parent == comp
    is_os_temp_or_ancestor = is_root or comp in temp_root_ancestors
    if stat.S_ISLNK(st.st_mode):
      if comp == target or not is_os_temp_or_ancestor:
        raise _PermanentOutboxSpoolError(
            f"Refusing symlink component in outbox spool_dir: {comp}"
        )
      continue
    if not stat.S_ISDIR(st.st_mode):
      raise _PermanentOutboxSpoolError(
          f"Refusing non-directory component in outbox spool_dir: {comp}"
      )
    if os.name == "posix":
      mode = stat.S_IMODE(st.st_mode)
      if mode & stat.S_IWOTH:
        is_sticky_os_temp = (
            bool(mode & stat.S_ISVTX)
            and comp != target
            and comp in allowed_temp_roots
        )
        if not is_sticky_os_temp:
          raise _PermanentOutboxSpoolError(
              f"Refusing world-writable component in outbox spool_dir: {comp} ({oct(mode)})"
          )
      if euid is not None:
        if comp == target or (
            comp == deepest_existing and not is_os_temp_or_ancestor
        ):
          if st.st_uid != euid:
            raise _PermanentOutboxSpoolError(
                f"Outbox spool_dir component {comp} is owned by uid {st.st_uid}, expected {euid}"
            )
        elif not is_root and st.st_uid not in (0, euid):
          raise _PermanentOutboxSpoolError(
              f"Outbox spool_dir ancestor {comp} is owned by uid {st.st_uid}, expected 0 or {euid}"
          )
  return str(target)


def _build_outbox_target_cfg(
    cfg: Any,
    env: Mapping[str, Any],
    *,
    spool_mod: Any | None = None,
    proc_env: Mapping[str, str] | None = None,
) -> Any:
  dest = env.get("destination")
  dest_map = dest if isinstance(dest, Mapping) else {}
  validated_spool_dir = _resolve_validated_outbox_spool_dir(
      cfg, env, spool_mod=spool_mod, proc_env=proc_env
  )
  target_kwargs: dict[str, Any] = {
      "gcp_project": str(
          dest_map.get("project")
          if dest_map.get("project") is not None
          else getattr(cfg, "gcp_project", "") or ""
      ),
      "dataset": str(
          dest_map.get("dataset")
          if dest_map.get("dataset") is not None
          else getattr(cfg, "dataset", "") or ""
      ),
      "table": str(
          dest_map.get("table")
          if dest_map.get("table") is not None
          else getattr(cfg, "table", "agent_events") or "agent_events"
      ),
      "location": str(
          dest_map.get("location")
          if dest_map.get("location") is not None
          else getattr(cfg, "location", "US") or "US"
      ),
      "auto_create_table": bool(
          dest_map.get(
              "auto_create_table", getattr(cfg, "auto_create_table", True)
          )
      ),
      "dry_run": bool(env.get("dry_run", getattr(cfg, "dry_run", False))),
      "spool_dir": validated_spool_dir,
      "batch_size": int(getattr(cfg, "batch_size", 200) or 200),
      "max_batch_bytes": int(
          getattr(cfg, "max_batch_bytes", 3 * 1024 * 1024) or 3 * 1024 * 1024
      ),
      "max_row_bytes": int(
          getattr(cfg, "max_row_bytes", 512 * 1024) or 512 * 1024
      ),
      "privacy_mode": str(getattr(cfg, "privacy_mode", "full") or "full"),
  }
  if "partition_expiration_days" in dest_map:
    target_kwargs["partition_expiration_days"] = _parse_optional_retention_days(
        dest_map.get("partition_expiration_days")
    )
  elif hasattr(cfg, "partition_expiration_days") and _outbox_target_is_cfg_destination(
      target_kwargs, cfg
  ):
    # A record written before retention was recorded inherits the caller's
    # retention only for the caller's own destination. For any other table the
    # attribute stays unset, so the spool envelope carries no retention either.
    target_kwargs["partition_expiration_days"] = _parse_optional_retention_days(
        getattr(cfg, "partition_expiration_days", None)
    )
  return types.SimpleNamespace(**target_kwargs)


def _outbox_target_is_cfg_destination(
    target_kwargs: Mapping[str, Any], cfg: Any
) -> bool:
  """Returns True if the replay target is ``cfg``'s own (project, dataset, table)."""

  def _norm(value: Any, default: str = "") -> str:
    return str(value or "").strip() or default

  return (
      _norm(target_kwargs.get("gcp_project"))
      == _norm(getattr(cfg, "gcp_project", ""))
      and _norm(target_kwargs.get("dataset")) == _norm(getattr(cfg, "dataset", ""))
      and _norm(target_kwargs.get("table"), "agent_events")
      == _norm(getattr(cfg, "table", ""), "agent_events")
  )


def _outbox_matches_cfg_destination(
    cfg: Any,
    env: Mapping[str, Any],
    *,
    proc_env: Mapping[str, str] | None = None,
) -> bool:
  if bool(env.get("dry_run", False)) != bool(getattr(cfg, "dry_run", False)):
    return False
  stored_spool = str(env.get("spool_dir") or "").strip()
  raw_cfg_spool = str(getattr(cfg, "spool_dir", "") or "").strip()
  cfg_spool = _normalized_spool_dir_for_outbox(cfg, env=proc_env)
  if raw_cfg_spool and not cfg_spool:
    return False
  if stored_spool and "\x00" not in stored_spool:
    exp_stored = str(_expand_home_path(stored_spool, env=proc_env))
    if _has_unexpanded_tilde(exp_stored):
      return False
    if cfg_spool and os.path.isabs(exp_stored):
      abs_stored = os.path.abspath(exp_stored)
      if os.path.islink(abs_stored) or os.path.islink(cfg_spool):
        if abs_stored != cfg_spool:
          return False
      else:
        try:
          real_stored = os.path.realpath(abs_stored)
          real_cfg = os.path.realpath(cfg_spool)
        except OSError:
          real_stored, real_cfg = abs_stored, cfg_spool
        if real_stored != real_cfg:
          return False
  dest = env.get("destination")
  dest_map = dest if isinstance(dest, Mapping) else {}
  return (
      str(dest_map.get("project") or "") == str(getattr(cfg, "gcp_project", "") or "")
      and str(dest_map.get("dataset") or "") == str(getattr(cfg, "dataset", "") or "")
      and str(dest_map.get("table") or "agent_events")
      == str(getattr(cfg, "table", "agent_events") or "agent_events")
  )


def _quarantine_outbox_file(
    directory: Path,
    src_path: Path,
    base_name: str,
    *,
    ino: int | None = None,
    dev: int | None = None,
) -> Path | None:
  """Atomically moves a permanently invalid outbox file to a unique quarantined name.

  Never overwrites an existing regular file, symlink, or directory at the
  quarantine destination; when ``quarantined-<base_name>`` already exists,
  generates a unique sibling suffix before ``.json`` / ``.inflight.json``.
  """
  if base_name.endswith(".inflight.json"):
    stem = base_name[: -len(".inflight.json")]
    suffix = ".inflight.json"
  elif base_name.endswith(".json"):
    stem = base_name[: -len(".json")]
    suffix = ".json"
  else:
    stem = base_name
    suffix = ""

  try:
    st = os.lstat(src_path)
    if not stat.S_ISREG(st.st_mode):
      return None
    if ino is not None and dev is not None and (
        st.st_ino != ino or st.st_dev != dev
    ):
      return None

    for attempt in range(16):
      cand_name = (
          f"quarantined-{base_name}"
          if attempt == 0
          else f"quarantined-{stem}-{uuid.uuid4().hex[:8]}{suffix}"
      )
      q_path = directory / cand_name
      # Primary path: atomic hard-link + unlink of the verified source inode.
      # os.link fails atomically with FileExistsError if q_path already exists
      # (regular file, symlink, or directory), eliminating TOCTOU overwrites.
      if hasattr(os, "link"):
        try:
          os.link(src_path, q_path)
        except FileExistsError:
          continue
        except OSError as exc:
          if exc.errno not in (
              errno.EXDEV,
              errno.EPERM,
              errno.ENOTSUP,
              errno.EOPNOTSUPP,
          ):
            return None
        else:
          unlinked = _unlink_regular_matching_inode(
              src_path, ino=st.st_ino, dev=st.st_dev
          )
          if not unlinked and os.path.lexists(src_path):
            _unlink_regular_matching_inode(
                q_path, ino=st.st_ino, dev=st.st_dev
            )
            return None
          _fsync_dir(directory)
          return q_path

      # Fallback for filesystems without hard-link support: atomically reserve
      # q_path with O_CREAT|O_EXCL|O_NOFOLLOW, copy bytes + fsync, then unlink.
      open_dst_flags = (
          os.O_CREAT
          | os.O_EXCL
          | os.O_WRONLY
          | getattr(os, "O_BINARY", 0)
          | getattr(os, "O_NOFOLLOW", 0)
          | getattr(os, "O_CLOEXEC", 0)
      )
      dst_fd: int | None = None
      try:
        dst_fd = os.open(q_path, open_dst_flags, 0o600)
      except FileExistsError:
        continue
      except OSError:
        return None
      try:
        open_src_flags = (
            os.O_RDONLY
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        src_fd = os.open(src_path, open_src_flags)
        try:
          src_finfo = os.fstat(src_fd)
          if (
              not stat.S_ISREG(src_finfo.st_mode)
              or src_finfo.st_ino != st.st_ino
              or src_finfo.st_dev != st.st_dev
          ):
            raise OSError("Source outbox inode changed during quarantine copy")
          while True:
            chunk = os.read(src_fd, 65536)
            if not chunk:
              break
            view = memoryview(chunk)
            while view:
              written = os.write(dst_fd, view)
              view = view[written:]
        finally:
          os.close(src_fd)
        # Preserve source timestamps so the EXDEV copy fallback does not reset
        # mtime and grant an extra cleanup TTL window.
        src_ns = (src_finfo.st_atime_ns, src_finfo.st_mtime_ns)
        if os.utime in os.supports_fd:
          try:
            os.utime(dst_fd, ns=src_ns)
          except OSError:
            pass
        os.fsync(dst_fd)
      except OSError:
        os.close(dst_fd)
        dst_fd = None
        try:
          os.unlink(q_path)
        except OSError:
          pass
        return None
      os.close(dst_fd)
      dst_fd = None
      if os.utime not in os.supports_fd:
        # Best-effort path fallback on platforms lacking fd-based os.utime:
        # timestamps are restored after close without a trailing fsync.
        try:
          if os.utime in os.supports_follow_symlinks:
            os.utime(q_path, ns=src_ns, follow_symlinks=False)
          else:
            os.utime(q_path, ns=src_ns)
        except OSError:
          pass
      unlinked = _unlink_regular_matching_inode(
          src_path, ino=st.st_ino, dev=st.st_dev
      )
      if not unlinked and os.path.lexists(src_path):
        try:
          os.unlink(q_path)
        except OSError:
          pass
        return None
      _fsync_dir(directory)
      return q_path
    return None
  except OSError:
    return None


def outbox_status(
    state_dir: str | os.PathLike[str],
    *,
    env: Mapping[str, str] | None = None,
) -> dict[str, int]:
  """Returns counts of pending and quarantined outbox files in ``state_dir``."""
  counts = {"pending_files": 0, "quarantined_files": 0}
  target = _expand_home_path(os.fspath(state_dir), env=env)
  if _has_unexpanded_tilde(target) or not os.path.lexists(target):
    return counts
  try:
    directory = ensure_private_dir(target, env=env)
    for entry in os.listdir(directory):
      if _OUTBOX_QUARANTINED_FILE_RE.match(entry) is not None:
        try:
          if stat.S_ISREG(os.lstat(directory / entry).st_mode):
            counts["quarantined_files"] += 1
        except OSError:
          pass
      elif (
          _OUTBOX_PENDING_FILE_RE.match(entry) is not None
          or _OUTBOX_INFLIGHT_FILE_RE.match(entry) is not None
      ):
        try:
          if stat.S_ISREG(os.lstat(directory / entry).st_mode):
            counts["pending_files"] += 1
        except OSError:
          pass
  except OSError:
    return counts
  return counts


def drain_pending_outbox(
    state_dir: str | os.PathLike[str],
    cfg: Any,
    *,
    conversation_id: str | None = None,
    enqueue_fn: Callable[[Any, list[dict[str, Any]]], Any] | None = None,
    match_all_destinations: bool = False,
    inflight_stale_s: float = _OUTBOX_INFLIGHT_STALE_S,
    exclude_paths: Collection[Path] | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, int]:
  """Publishes surviving durable outbox batches into spool idempotently."""
  summary = {
      "recovered_files": 0,
      "recovered_rows": 0,
      "failed_files": 0,
      "skipped_files": 0,
      "quarantined_files": 0,
  }
  target = _expand_home_path(os.fspath(state_dir), env=env)
  if _has_unexpanded_tilde(target) or not os.path.lexists(target):
    return summary
  directory = ensure_private_dir(target, env=env)
  filter_digest = (
      _conv_digest(conversation_id or "default")
      if conversation_id is not None
      else None
  )
  excluded_names = {Path(p).name for p in (exclude_paths or ())}

  candidates: list[tuple[str, Path, bool, bool, str]] = []
  for entry in sorted(os.listdir(directory)):
    if entry in excluded_names:
      continue
    pm = _OUTBOX_PENDING_FILE_RE.match(entry)
    if pm is not None:
      digest, batch_id = pm.group(1), pm.group(2)
      if filter_digest is None or digest == filter_digest:
        candidates.append((batch_id, directory / entry, False, False, entry))
      continue
    im = _OUTBOX_INFLIGHT_FILE_RE.match(entry)
    if im is not None:
      digest, batch_id = im.group(1), im.group(2)
      if filter_digest is None or digest == filter_digest:
        candidates.append((batch_id, directory / entry, True, False, entry))
      continue
    cm = _OUTBOX_CLAIM_FILE_RE.match(entry)
    if cm is not None:
      orig_name, digest, batch_id = cm.group(1), cm.group(2), cm.group(3)
      if filter_digest is None or digest == filter_digest:
        candidates.append((batch_id, directory / entry, False, True, orig_name))
  candidates.sort(key=lambda item: (item[0], item[2], item[3], item[1].name))
  if not candidates:
    return summary

  spool_mod = None
  if enqueue_fn is None:
    spool_mod = importlib.import_module(f"{_pkg}.spool" if _pkg else "spool")

  open_flags = (
      os.O_RDWR
      | getattr(os, "O_BINARY", 0)
      | getattr(os, "O_NOFOLLOW", 0)
      | getattr(os, "O_CLOEXEC", 0)
      | getattr(os, "O_NONBLOCK", 0)
  )
  now = time.time()
  active_privacy = str(getattr(cfg, "privacy_mode", "full") or "full")
  active_dry_run = bool(getattr(cfg, "dry_run", False))
  max_row_bytes = int(getattr(cfg, "max_row_bytes", 512 * 1024) or 512 * 1024)

  for batch_id, path, is_inflight, is_claim, claim_base_name in candidates:
    if fcntl is not None:
      fd: int | None = None
      locked = False
      try:
        try:
          fd = os.open(path, open_flags)
        except FileNotFoundError:
          continue
        except OSError as exc:
          summary["failed_files"] += 1
          append_error_log(
              directory, f"Outbox open error ({path.name}): {exc}"
          )
          continue
        try:
          fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
          locked = True
        except BlockingIOError:
          continue
        finfo = os.fstat(fd)
        if not stat.S_ISREG(finfo.st_mode):
          summary["skipped_files"] += 1
          continue
        euid = _euid()
        if euid is not None and finfo.st_uid != euid:
          summary["failed_files"] += 1
          continue
        if is_claim and (now - finfo.st_mtime) < inflight_stale_s:
          continue
        try:
          pinfo = os.lstat(path)
        except FileNotFoundError:
          continue
        if (
            not stat.S_ISREG(pinfo.st_mode)
            or pinfo.st_ino != finfo.st_ino
            or pinfo.st_dev != finfo.st_dev
        ):
          continue
        if finfo.st_size > _MAX_OUTBOX_BYTES:
          summary["failed_files"] += 1
          append_error_log(
              directory,
              f"Outbox oversized ({path.name}: {finfo.st_size} > {_MAX_OUTBOX_BYTES} bytes); removed",
          )
          _unlink_regular_matching_inode(
              path, ino=finfo.st_ino, dev=finfo.st_dev
          )
          continue
        chunks: list[bytes] = []
        os.lseek(fd, 0, os.SEEK_SET)
        total_read = 0
        oversized = False
        while True:
          chunk = os.read(fd, 65536)
          if not chunk:
            break
          total_read += len(chunk)
          if total_read > _MAX_OUTBOX_BYTES:
            oversized = True
            break
          chunks.append(chunk)
        if oversized:
          summary["failed_files"] += 1
          append_error_log(
              directory,
              f"Outbox oversized ({path.name}: > {_MAX_OUTBOX_BYTES} bytes); removed",
          )
          _unlink_regular_matching_inode(
              path, ino=finfo.st_ino, dev=finfo.st_dev
          )
          continue
        raw_bytes = b"".join(chunks)
        try:
          envelope_doc = json.loads(raw_bytes.decode("utf-8"))
        except Exception as exc:
          summary["failed_files"] += 1
          append_error_log(
              directory,
              f"Outbox corrupt JSON ({path.name}: {type(exc).__name__}); removed",
          )
          _unlink_regular_matching_inode(
              path, ino=finfo.st_ino, dev=finfo.st_dev
          )
          continue
        if not isinstance(envelope_doc, dict):
          summary["failed_files"] += 1
          append_error_log(
              directory,
              f"Outbox envelope not a JSON object ({path.name}); removed",
          )
          _unlink_regular_matching_inode(
              path, ino=finfo.st_ino, dev=finfo.st_dev
          )
          continue
        raw_rows = envelope_doc.get("rows")
        if isinstance(raw_rows, list) and not raw_rows:
          summary["skipped_files"] += 1
          _unlink_regular_matching_inode(
              path, ino=finfo.st_ino, dev=finfo.st_dev
          )
          continue
        if not isinstance(raw_rows, list) or not all(
            isinstance(r, Mapping) for r in raw_rows
        ):
          summary["failed_files"] += 1
          append_error_log(
              directory,
              f"Outbox malformed rows ({path.name}); removed",
          )
          _unlink_regular_matching_inode(
              path, ino=finfo.st_ino, dev=finfo.st_dev
          )
          continue
        env_dry_run = bool(envelope_doc.get("dry_run", False))
        if env_dry_run != active_dry_run:
          continue
        if conversation_id is None and not match_all_destinations:
          if not _outbox_matches_cfg_destination(
              cfg, envelope_doc, proc_env=env
          ):
            continue
        try:
          target_cfg = _build_outbox_target_cfg(
              cfg, envelope_doc, spool_mod=spool_mod, proc_env=env
          )
        except _PermanentOutboxSpoolError as exc:
          summary["failed_files"] += 1
          q_path = _quarantine_outbox_file(
              directory,
              path,
              claim_base_name,
              ino=finfo.st_ino,
              dev=finfo.st_dev,
          )
          if q_path is not None:
            summary["quarantined_files"] += 1
            append_error_log(
                directory,
                f"Outbox spool_dir validation error ({path.name}); quarantined as {q_path.name}: {exc}",
            )
          else:
            append_error_log(
                directory,
                f"Outbox spool_dir validation error ({path.name}): {exc}",
            )
          continue
        except Exception as exc:
          summary["failed_files"] += 1
          append_error_log(
              directory,
              f"Outbox spool_dir validation error ({path.name}): {exc}",
          )
          continue
        if not target_cfg.dry_run and (
            not target_cfg.gcp_project or not target_cfg.dataset
        ):
          continue
        safe_rows = sanitize_outbox_rows_for_privacy(
            raw_rows,
            source_privacy_mode=str(
                envelope_doc.get("privacy_mode") or "full"
            ),
            active_privacy_mode=active_privacy,
            max_row_bytes=max_row_bytes,
        )
        eff_batch_id = str(envelope_doc.get("batch_id") or batch_id)
        try:
          if enqueue_fn is not None:
            enqueue_fn(target_cfg, safe_rows)
          else:
            assert spool_mod is not None
            spool_mod.enqueue_rows(target_cfg, safe_rows, batch_id=eff_batch_id)
        except Exception as exc:
          summary["failed_files"] += 1
          append_error_log(
              directory,
              f"Outbox replay enqueue error ({type(exc).__name__}): {exc}",
          )
          continue
        _unlink_regular_matching_inode(
            path, ino=finfo.st_ino, dev=finfo.st_dev
        )
        summary["recovered_files"] += 1
        summary["recovered_rows"] += len(safe_rows)
      finally:
        if fd is not None:
          if locked:
            try:
              fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
              pass
          try:
            os.close(fd)
          except OSError:
            pass
    else:
      try:
        st_info = os.lstat(path)
      except FileNotFoundError:
        continue
      except OSError as exc:
        summary["failed_files"] += 1
        append_error_log(directory, f"Outbox stat error ({path.name}): {exc}")
        continue
      if stat.S_ISLNK(st_info.st_mode):
        summary["failed_files"] += 1
        append_error_log(
            directory, f"Outbox open error ({path.name}): refusing symlink"
        )
        continue
      if not stat.S_ISREG(st_info.st_mode):
        summary["skipped_files"] += 1
        continue
      euid = _euid()
      if euid is not None and st_info.st_uid != euid:
        summary["failed_files"] += 1
        append_error_log(
            directory,
            f"Outbox ownership error ({path.name}): uid {st_info.st_uid} != {euid}",
        )
        continue
      if (is_inflight or is_claim) and (now - st_info.st_mtime) < inflight_stale_s:
        continue
      claim_path = (
          directory
          / f".claim-{claim_base_name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
      )
      try:
        os.replace(path, claim_path)
      except FileNotFoundError:
        continue
      except OSError as exc:
        summary["failed_files"] += 1
        append_error_log(directory, f"Outbox claim error ({path.name}): {exc}")
        continue
      try:
        if os.utime in getattr(os, "supports_follow_symlinks", ()):
          os.utime(claim_path, None, follow_symlinks=False)
        elif not os.path.islink(claim_path):
          os.utime(claim_path, None)
      except (OSError, NotImplementedError):
        pass
      restore_claim = True
      quarantined_claim = False
      try:
        parsed_env = _read_json_nofollow(
            claim_path,
            max_bytes=_MAX_OUTBOX_BYTES,
            raise_on_io_error=True,
        )
        if not isinstance(parsed_env, dict):
          summary["failed_files"] += 1
          append_error_log(
              directory,
              f"Outbox corrupt JSON or non-object ({path.name}); removed",
          )
          restore_claim = False
          continue
        raw_rows = parsed_env.get("rows")
        if isinstance(raw_rows, list) and not raw_rows:
          summary["skipped_files"] += 1
          restore_claim = False
          continue
        if not isinstance(raw_rows, list) or not all(
            isinstance(r, Mapping) for r in raw_rows
        ):
          summary["failed_files"] += 1
          append_error_log(
              directory,
              f"Outbox malformed rows ({path.name}); removed",
          )
          restore_claim = False
          continue
        env_dry_run = bool(parsed_env.get("dry_run", False))
        if env_dry_run != active_dry_run:
          continue
        if conversation_id is None and not match_all_destinations:
          if not _outbox_matches_cfg_destination(
              cfg, parsed_env, proc_env=env
          ):
            continue
        try:
          target_cfg = _build_outbox_target_cfg(
              cfg, parsed_env, spool_mod=spool_mod, proc_env=env
          )
        except _PermanentOutboxSpoolError as exc:
          summary["failed_files"] += 1
          q_path = _quarantine_outbox_file(
              directory, claim_path, claim_base_name
          )
          if q_path is not None:
            summary["quarantined_files"] += 1
            restore_claim = False
            quarantined_claim = True
            append_error_log(
                directory,
                f"Outbox spool_dir validation error ({path.name}); quarantined as {q_path.name}: {exc}",
            )
          else:
            append_error_log(
                directory,
                f"Outbox spool_dir validation error ({path.name}): {exc}",
            )
          continue
        except Exception as exc:
          summary["failed_files"] += 1
          append_error_log(
              directory,
              f"Outbox spool_dir validation error ({path.name}): {exc}",
          )
          continue
        if not target_cfg.dry_run and (
            not target_cfg.gcp_project or not target_cfg.dataset
        ):
          continue
        safe_rows = sanitize_outbox_rows_for_privacy(
            raw_rows,
            source_privacy_mode=str(parsed_env.get("privacy_mode") or "full"),
            active_privacy_mode=active_privacy,
            max_row_bytes=max_row_bytes,
        )
        eff_batch_id = str(parsed_env.get("batch_id") or batch_id)
        if enqueue_fn is not None:
          enqueue_fn(target_cfg, safe_rows)
        else:
          assert spool_mod is not None
          spool_mod.enqueue_rows(target_cfg, safe_rows, batch_id=eff_batch_id)
        restore_claim = False
        summary["recovered_files"] += 1
        summary["recovered_rows"] += len(safe_rows)
      except _OversizedStateFileError as exc:
        summary["failed_files"] += 1
        append_error_log(
            directory,
            f"Outbox oversized ({path.name}: {exc}); removed",
        )
        restore_claim = False
      except Exception as exc:
        summary["failed_files"] += 1
        append_error_log(
            directory,
            f"Outbox replay enqueue error ({type(exc).__name__}): {exc}",
        )
      finally:
        if restore_claim:
          try:
            if os.utime in getattr(os, "supports_follow_symlinks", ()):
              os.utime(
                  claim_path,
                  ns=(st_info.st_atime_ns, st_info.st_mtime_ns),
                  follow_symlinks=False,
              )
            elif not os.path.islink(claim_path):
              os.utime(
                  claim_path, ns=(st_info.st_atime_ns, st_info.st_mtime_ns)
              )
          except (OSError, NotImplementedError):
            pass
          try:
            os.replace(claim_path, path)
          except OSError:
            pass
        elif not quarantined_claim:
          try:
            os.unlink(claim_path)
          except OSError:
            pass

  return summary


@contextlib.contextmanager
def locked_conversation_state(
    state_dir: str | os.PathLike[str],
    conversation_id: str,
    *,
    lock_timeout_s: float = DEFAULT_LOCK_TIMEOUT_S,
    privacy_mode: str | None = None,
    write_back: bool = True,
    env: Mapping[str, str] | None = None,
) -> Iterator[dict[str, Any]]:
  """Acquires a bounded per-conversation lock and loads state, saving when write_back is True."""
  directory = ensure_private_dir(state_dir, env=env)
  digest = _conv_digest(conversation_id or "default")
  lock_path = directory / f"conv-{digest}.lock"
  state_path = directory / f"conv-{digest}.json"
  replay_path = directory / f"replay-{digest}.json"
  # Every hook leaves a lock file. Without any of these files the conversation
  # is new, as far as this directory can tell.
  is_new = not any(os.path.lexists(p) for p in (lock_path, state_path, replay_path))

  lock_flags = (
      os.O_RDWR
      | os.O_CREAT
      | getattr(os, "O_NOFOLLOW", 0)
      | getattr(os, "O_CLOEXEC", 0)
  )
  deadline = time.monotonic() + max(0.0, lock_timeout_s)
  lock_fd: int | None = None
  acquired = False
  try:
    while True:
      cand_fd = os.open(lock_path, lock_flags, 0o600)
      remaining = max(0.0, deadline - time.monotonic())
      if not _acquire_flock_bounded(cand_fd, timeout_s=remaining):
        try:
          os.close(cand_fd)
        except OSError:
          pass
        raise TimeoutError(
            f"Timed out acquiring conversation state lock after {lock_timeout_s:.3f}s"
        )
      # Verify the locked fd is still the live directory entry in case
      # cleanup_stale_states unlinked it before flock succeeded.
      try:
        fd_info = os.fstat(cand_fd)
        path_info = os.lstat(lock_path)
        same_inode = (
            stat.S_ISREG(path_info.st_mode)
            and fd_info.st_ino == path_info.st_ino
            and fd_info.st_dev == path_info.st_dev
        )
      except OSError:
        same_inode = False
      if same_inode:
        lock_fd = cand_fd
        acquired = True
        break
      if fcntl is not None:
        try:
          fcntl.flock(cand_fd, fcntl.LOCK_UN)
        except OSError:
          pass
      try:
        os.close(cand_fd)
      except OSError:
        pass
      if time.monotonic() >= deadline:
        raise TimeoutError(
            f"Timed out acquiring conversation state lock after {lock_timeout_s:.3f}s"
        )
    try:
      if os.utime in getattr(os, "supports_fd", set()):
        os.utime(lock_fd, None)
      else:
        os.utime(lock_path, None)
    except OSError:
      pass
    state = _read_state_file(
        state_path,
        conversation_id,
        privacy_mode=privacy_mode,
        replay_path=replay_path,
        env=env,
    )
    # Applied on load and again before saving, so neither an older file nor
    # a caller can put reply text on disk under metadata_only.
    load_pm = (
        _sanitize_privacy_mode(privacy_mode)
        or _sanitize_privacy_mode(state.get("privacy_mode"))
    )
    _drop_text_for_privacy_mode(state, load_pm, env=env)
    if is_new and not state.get("llm_timing"):
      state["llm_timing"] = {"new": True}
    yield state
    if write_back:
      commit_locked_state(
          state_dir,
          conversation_id,
          state,
          privacy_mode=privacy_mode,
          unlink_replay=True,
          env=env,
      )
  finally:
    if lock_fd is not None:
      if acquired and fcntl is not None:
        try:
          fcntl.flock(lock_fd, fcntl.LOCK_UN)
        except OSError:
          pass
      try:
        os.close(lock_fd)
      except OSError:
        pass


def _logged_since(log_path: Path, message: str, since: float) -> bool:
  """Whether the end of errors.log at `log_path` has `message` from `since` on.

  Only the last 64 KiB are read, and a line stamped with a time still to come
  does not count.
  """
  flags = (
      os.O_RDONLY
      | getattr(os, "O_NOFOLLOW", 0)
      | getattr(os, "O_CLOEXEC", 0)
      | getattr(os, "O_NONBLOCK", 0)
  )
  try:
    fd = os.open(log_path, flags)
  except OSError:
    return False
  chunks: list[bytes] = []
  try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
      return False
    os.lseek(fd, max(0, st.st_size - 65_536), os.SEEK_SET)
    left = 65_536
    while left > 0:
      chunk = os.read(fd, left)
      if not chunk:
        break
      chunks.append(chunk)
      left -= len(chunk)
  except OSError:
    return False
  finally:
    os.close(fd)
  now = time.time()
  for raw in b"".join(chunks).decode("utf-8", "replace").splitlines():
    stamp, sep, text = raw[1:].partition("] ")
    if not raw.startswith("[") or not sep or text != message:
      continue
    when = schema_mod.parse_iso_timestamp(stamp)
    if when is not None and since <= when.timestamp() <= now:
      return True
  return False


def append_error_log(
    state_dir: str | os.PathLike[str],
    message: str,
    *,
    max_bytes: int = 262_144,
    env: Mapping[str, str] | None = None,
    once_per_s: float = 0.0,
) -> None:
  """Appends a single redacted diagnostic line to <state_dir>/errors.log.

  With `once_per_s`, the line is left out when the same line was logged less
  than that many seconds ago, so a check that fails on every hook event does
  not fill the log.
  """
  try:
    directory = ensure_private_dir(state_dir, env=env)
    log_path = directory / "errors.log"
    if os.path.islink(log_path):
      return
    clean_msg = sanitize_mod.redact_diagnostic(str(message), max_chars=2048)
    if once_per_s > 0 and _logged_since(
        log_path, clean_msg, time.time() - once_per_s
    ):
      return
    try:
      st = os.lstat(log_path)
      if stat.S_ISREG(st.st_mode) and st.st_size >= max_bytes:
        backup = directory / "errors.log.1"
        if not os.path.islink(backup):
          os.replace(log_path, backup)
    except FileNotFoundError:
      pass

    line = f"[{schema_mod.iso_timestamp()}] {clean_msg}\n"
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_APPEND
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd: int | None = os.open(log_path, flags, 0o600)
    try:
      if hasattr(os, "fchmod"):
        os.fchmod(fd, 0o600)
      handle = os.fdopen(fd, "a", encoding="utf-8")
      fd = None
      with handle:
        handle.write(line)
    finally:
      if fd is not None:
        try:
          os.close(fd)
        except OSError:
          pass
  except BaseException:
    pass


_SWEEP_PATH_ENV_KEYS = frozenset({
    "HOME",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "XDG_CONFIG_HOME",
    "APPDATA",
    "LOCALAPPDATA",
    "TMPDIR",
    "TEMP",
    "TMP",
    "PATH",
    "USER",
    "USERNAME",
})


def _matching_global_project_roots(
    target_hashes: set[str],
    *,
    global_cfg: Mapping[str, Any] | None,
    env: Mapping[str, str],
    config_mod: Any,
) -> tuple[list[str], bool]:
  """Finds global.projects keys matching hashed state roots without storing paths."""
  if not target_hashes or not isinstance(global_cfg, Mapping):
    return [], False
  projects_sec = global_cfg.get("projects")
  if not isinstance(projects_sec, Mapping):
    return [], False
  matched: list[str] = []
  has_symlink = False
  for raw_prefix in projects_sec:
    if not isinstance(raw_prefix, str) or not raw_prefix.strip():
      continue
    cleaned_raw = raw_prefix.strip()
    try:
      expand_fn = getattr(config_mod, "expand_home_path", None) or config_mod._expand_path
      expanded = str(expand_fn(cleaned_raw, env))
      if _has_unexpanded_tilde(expanded):
        # As in config.resolve_config, a `~user` key that cannot be expanded
        # names no directory, so it cannot match a saved workspace root.
        continue
      abs_norm = os.path.normpath(os.path.abspath(expanded))
      real_norm = os.path.normpath(os.path.realpath(abs_norm))
    except (OSError, RuntimeError, ValueError):
      continue
    norm_tilde = (
        _normalize_unexpanded_tilde_literal(cleaned_raw)
        if cleaned_raw.startswith("~")
        else ""
    )
    candidates = [real_norm, abs_norm, cleaned_raw]
    if norm_tilde and norm_tilde not in candidates:
      candidates.append(norm_tilde)
    if any(path_hash(cand) in target_hashes for cand in candidates):
      if (
          os.path.islink(abs_norm)
          or os.path.islink(real_norm)
          or (real_norm != abs_norm and path_hash(real_norm) not in target_hashes)
      ):
        has_symlink = True
      if real_norm not in matched and not os.path.islink(real_norm):
        matched.append(real_norm)
  matched.sort(key=lambda p: (len(Path(p).parts), len(p), p))
  return matched, has_symlink


def _global_projects_has_unexpanded_tilde(
    global_cfg: Mapping[str, Any] | None,
    *,
    env: Mapping[str, str],
    config_mod: Any,
) -> bool:
  """Returns True if any global.projects key remains an unexpanded tilde."""
  if not isinstance(global_cfg, Mapping):
    return False
  projects_sec = global_cfg.get("projects")
  if not isinstance(projects_sec, Mapping):
    return False
  expand_fn = getattr(config_mod, "expand_home_path", None) or config_mod._expand_path
  for raw_prefix in projects_sec:
    if not isinstance(raw_prefix, str) or not raw_prefix.strip():
      continue
    if _has_unexpanded_tilde(str(expand_fn(raw_prefix.strip(), env))):
      return True
  return False


def _resolve_state_current_policy(
    raw_state: Mapping[str, Any],
    *,
    env: Mapping[str, str] | None = None,
    config_path: str | None = None,
    refused_out: set[str] | None = None,
    resolved_out: dict[str, str] | None = None,
    scanned_out: dict[str, str] | None = None,
    pending_out: set[str] | None = None,
    child_dry_run_out: list[bool] | None = None,
) -> tuple[str | None, bool]:
  """Re-resolves current disk privacy_mode & dry_run for a paused conversation.

  With ``refused_out``, a workspace whose own config cannot be read adds the
  hash of its path there and counts only with what the layers that could be
  read set, so the caller can have its policy checked again later. Without
  it, such a workspace counts as metadata_only and dry-run. With
  ``resolved_out``, each workspace path found on disk is added there under
  the hash of that path. With ``scanned_out``, a child the conversation kept
  only as the last one it ran in, found by a search below the owner, is added
  there under the hash of its path, so the caller can list it. With
  ``pending_out``, such a child that cannot be searched for, as the owner
  cannot be found, adds that hash there instead of failing closed, so the
  caller can list it to be checked by a later event that finds the owner.
  With ``child_dry_run_out``, True is added there when a workspace other than
  the owner forces dry_run, or a child fails closed to it.
  """
  owner_root = raw_state.get("workspace_root")
  child_root = raw_state.get("effective_workspace_root")
  saved_cfg = raw_state.get("config_path")
  eff_cfg_path = (
      saved_cfg.strip()
      if isinstance(saved_cfg, str) and saved_cfg.strip()
      else (
          config_path.strip()
          if isinstance(config_path, str) and config_path.strip()
          else None
      )
  )
  # Isolate disk policy evaluation from the sweeping process's BQAA_* shell
  # overrides so another conversation's sweep never flips this conversation's
  # privacy_mode or dry_run against its own disk configs.
  src_env = env if env is not None else os.environ
  clean_env = {k: v for k, v in src_env.items() if k in _SWEEP_PATH_ENV_KEYS}
  if os.name != "nt" and src_env is os.environ and "HOME" not in src_env:
    # The filtered copy is no longer the live environment, so carry over the
    # passwd home the hook itself resolves `~` against when HOME is unset.
    passwd_home = _expand_home_path("~", env=src_env)
    if not _has_unexpanded_tilde(passwd_home):
      clean_env["HOME"] = str(passwd_home)
  roots: list[str] = []
  has_symlink_root = False
  raw_owner_hash = raw_state.get("workspace_root_hash")
  raw_eff_hash = raw_state.get("effective_workspace_root_hash")
  child_entries = _sanitize_child_roots(raw_state.get("child_workspace_roots"))
  # A child whose policy could not be read when last checked, and whose path
  # is kept but cannot be checked again here, fails closed. One kept only by
  # the hashes of its path is looked for further down.
  blocked_child_unchecked = False
  for entry in child_entries:
    child_r = entry["r"]
    if entry["b"] and child_r:
      try:
        checkable = (
            not os.path.islink(child_r)
            and os.path.isdir(child_r)
            and os.path.normpath(os.path.realpath(child_r))
            == os.path.normpath(child_r)
        )
      except (OSError, ValueError):
        checkable = False
      if not checkable:
        blocked_child_unchecked = True
  stored_dry_run = bool(raw_state.get("dry_run") is True)
  # A state saved before children were listed keeps only the last workspace
  # the conversation ran in. Unless that is the owner, it is a child whose
  # steps may not be sent yet, as is each child listed with its path; one of
  # them reached through a link cannot be checked, so the conversation fails
  # closed. So does a last workspace below the owner named by a ~ that cannot
  # be expanded, listed or not: no path of it is known to list. The owner
  # reached through a link, or a last workspace the list stands for, only
  # counts as metadata_only. A path kept without its hash that resolves
  # elsewhere than where it lies below the owner is reached through a link.
  legacy_list = "child_workspace_roots" not in raw_state
  eff_below_owner = bool(
      isinstance(child_root, str)
      and child_root.strip()
      and child_root.strip()
      != (owner_root.strip() if isinstance(owner_root, str) else "")
      and not (_is_hex_hash(raw_eff_hash) and raw_eff_hash == raw_owner_hash)
  )
  eff_is_child = legacy_list and eff_below_owner
  covered_hashes: set[str] = set()
  owner_real = ""
  for role, raw_r, saved_h in (
      ("owner", owner_root, raw_owner_hash),
      ("last", child_root, raw_eff_hash),
      *(("child", e["r"], e["h"]) for e in child_entries if e["r"]),
  ):
    is_child = role == "child" or (role == "last" and eff_is_child)
    below_owner = role == "child" or (role == "last" and eff_below_owner)
    if isinstance(raw_r, str) and raw_r.strip():
      cleaned = raw_r.strip()
      exp_cleaned = (
          str(_expand_home_path(cleaned, env=clean_env))
          if cleaned.startswith("~")
          else cleaned
      )
      if _has_unexpanded_tilde(exp_cleaned):
        has_symlink_root = True
        blocked_child_unchecked = blocked_child_unchecked or below_owner
        continue
      abs_cleaned = os.path.normpath(os.path.abspath(exp_cleaned))
      real_cleaned = os.path.normpath(os.path.realpath(abs_cleaned))
      saved_h_str = saved_h.strip() if isinstance(saved_h, str) else ""
      if (
          os.path.islink(abs_cleaned)
          or os.path.islink(real_cleaned)
          or (
              real_cleaned != abs_cleaned
              and (
                  path_hash(real_cleaned) != saved_h_str
                  if saved_h_str
                  else (
                      below_owner
                      and not _same_below_owner(
                          owner_real, abs_cleaned, real_cleaned
                      )
                  )
              )
          )
      ):
        has_symlink_root = True
        blocked_child_unchecked = blocked_child_unchecked or is_child
        continue
      if role == "owner":
        owner_real = real_cleaned
      covered_hashes.add(path_hash(abs_cleaned))
      if real_cleaned not in roots:
        roots.append(real_cleaned)
  child_dry_run = False

  def note_child_dry_run() -> None:
    nonlocal child_dry_run
    child_dry_run = True
    if child_dry_run_out is not None and not child_dry_run_out:
      child_dry_run_out.append(True)

  try:
    config_mod = importlib.import_module(f"{_pkg}.config" if _pkg else "config")
  except Exception:
    if blocked_child_unchecked or any(not e["r"] for e in child_entries):
      note_child_dry_run()
    return "metadata_only", bool(stored_dry_run or child_dry_run)
  live_pm: str | None = "metadata_only" if has_symlink_root else None
  live_dry_run = False
  gpath = (
      config_mod._expand_path(eff_cfg_path, clean_env)
      if eff_cfg_path is not None
      else config_mod.default_global_config_path(clean_env)
  )
  # A global config that cannot be read (a link to nothing included), or whose
  # home-relative path cannot be resolved, may hold an opt-out or limits: the
  # conversation stays metadata_only with its stored dry_run, and no global
  # project rule is matched. The workspace configs are still read below, so a
  # dry_run one of them sets is kept. A missing file is no refusal.
  global_unreadable = _has_unexpanded_tilde(gpath)
  global_cfg: dict[str, Any] | None = None
  global_explicitly_disabled = False
  if not global_unreadable:
    global_cfg, global_warn = config_mod._read_json_dict(
        gpath, reject_symlink=False
    )
    global_unreadable = global_cfg is None and bool(global_warn)
  if global_cfg is not None:
    defaults_sec = global_cfg.get("defaults")
    defaults_enabled = (
        config_mod._parse_enabled(defaults_sec.get("enabled"))[0]
        if isinstance(defaults_sec, Mapping) and "enabled" in defaults_sec
        else None
    )
    top_enabled = (
        config_mod._parse_enabled(global_cfg.get("enabled"))[0]
        if "enabled" in global_cfg
        else None
    )
    global_explicitly_disabled = (defaults_enabled is False) or (
        top_enabled is False
    )
  covered_hashes.update(path_hash(r) for r in roots)
  uncovered_hashes = {
      str(h)
      for h in (raw_owner_hash, raw_eff_hash, *(e["h"] for e in child_entries))
      if _is_hex_hash(h) and str(h) not in covered_hashes
  }
  if uncovered_hashes and global_cfg is not None:
    hashed_roots, hashed_symlink = _matching_global_project_roots(
        uncovered_hashes,
        global_cfg=global_cfg,
        env=clean_env,
        config_mod=config_mod,
    )
    if hashed_symlink:
      live_pm = "metadata_only"
    resolved_hashes: set[str] = set()
    for hr in hashed_roots:
      resolved_hashes.add(path_hash(hr))
      if hr not in roots:
        roots.append(hr)
    if (
        not uncovered_hashes.issubset(resolved_hashes)
        and _global_projects_has_unexpanded_tilde(
            global_cfg, env=clean_env, config_mod=config_mod
        )
    ):
      live_pm = "metadata_only"
  # A child kept only by the hashes of its path, as under metadata_only, is
  # found again below the owner, itself found as a workspace found above or
  # its own directory, so its policy is checked. A child kept only as the last
  # one the conversation ran in, by a state saved before children were
  # listed, is searched for below the owner; once they are listed, the list
  # holds each child that may still matter, and one it no longer lists was
  # forgotten. Steps run in one that cannot be found may still wait to be
  # sent, so the conversation fails closed; one known to be gone is
  # forgotten, unless its policy could not be read when last checked. While
  # the owner cannot be found, as when the global config cannot be read,
  # nothing about a child is told, so none of what it fails closed to is
  # kept: the child stays listed, and a later event checks it (see
  # handle_hook).
  found_hashes = covered_hashes | {path_hash(r) for r in roots}
  owner_hash = (
      str(raw_owner_hash)
      if _is_hex_hash(raw_owner_hash)
      else _canonical_root_hash(owner_root, env=clean_env)
  )
  owner_path = _owner_root_of(roots, owner_hash)
  if owner_path and owner_path not in roots:
    roots.append(owner_path)
    found_hashes.add(owner_hash)

  def is_link(path: str) -> bool:
    return bool(config_mod._is_symlink_or_junction(Path(path))[0])

  for entry in child_entries:
    if entry["r"] or entry["h"] in found_hashes:
      continue
    where, path = _find_listed_child(
        owner_path, entry, path_hash, is_link=is_link
    )
    if where == "found":
      roots.append(path)
      found_hashes.add(entry["h"])
    elif where == "lost" or (where == "gone" and entry["b"]):
      live_pm = "metadata_only"
      live_dry_run = True
      note_child_dry_run()
  eff_hash = str(raw_eff_hash) if _is_hex_hash(raw_eff_hash) else ""
  if (
      legacy_list
      and eff_hash
      and eff_hash != owner_hash
      and eff_hash not in found_hashes
      and eff_hash not in {e["h"] for e in child_entries}
      and not (isinstance(child_root, str) and child_root.strip())
  ):
    scanned = (
        _scan_for_child_dir(owner_path, eff_hash, path_hash, is_link=is_link)
        if owner_path
        else ""
    )
    if scanned:
      roots.append(scanned)
      found_hashes.add(eff_hash)
      if scanned_out is not None:
        scanned_out[eff_hash] = scanned
    elif not owner_path and pending_out is not None:
      pending_out.add(eff_hash)
    else:
      live_pm = "metadata_only"
      live_dry_run = True
      note_child_dry_run()
  if resolved_out is not None:
    for r in roots:
      resolved_out.setdefault(path_hash(r), r)
  if global_unreadable:
    live_pm = "metadata_only"
    if stored_dry_run:
      live_dry_run = True
  probe_env = dict(clean_env)
  if not global_explicitly_disabled:
    probe_env["BQAA_TRACE_ENABLED"] = "true"
  probe_env.setdefault("BQAA_PROJECT_ID", "probe-project")
  owner_roots = {r for r in (owner_real, owner_path) if r}

  def is_owner_root(path: str) -> bool:
    return path in owner_roots or bool(
        owner_hash and path_hash(path) == owner_hash
    )

  resolve_targets: list[list[str] | None] = [[r] for r in roots] if roots else [None]
  for ws_arg in resolve_targets:
    try:
      rcfg = config_mod.resolve_config(
          workspace_paths=ws_arg, env=probe_env, config_path=eff_cfg_path
      )
    except Exception:
      live_pm = "metadata_only"
      continue
    refused = bool(getattr(rcfg, "refused", False))
    if refused and ws_arg is not None and refused_out is not None:
      # What a config that cannot be read fails closed to is no policy: kept,
      # it would hold after the file is fixed.
      refused_out.add(path_hash(ws_arg[0]))
      readable_pm = getattr(rcfg, "readable_privacy_mode", "metadata_only")
      if readable_pm == "metadata_only":
        live_pm = "metadata_only"
      elif live_pm is None:
        live_pm = _sanitize_privacy_mode(readable_pm)
      if getattr(rcfg, "readable_dry_run", True):
        live_dry_run = True
        if not is_owner_root(ws_arg[0]):
          note_child_dry_run()
      continue
    if rcfg.privacy_mode == "metadata_only" or not rcfg.enabled:
      live_pm = "metadata_only"
    elif live_pm is None and ws_arg is not None:
      live_pm = _sanitize_privacy_mode(rcfg.privacy_mode)
    # A dry_run that only a global config it cannot read forced is not kept:
    # that file may set none once it can be read again.
    if (
        rcfg.dry_run
        if refused
        else getattr(rcfg, "readable_dry_run", rcfg.dry_run)
    ):
      live_dry_run = True
      if ws_arg is not None and not is_owner_root(ws_arg[0]):
        note_child_dry_run()
  if not roots:
    # Legacy owner-less state has no verifiable owner workspace on disk; fail
    # closed to metadata_only so an upgraded tightened workspace never leaks.
    live_pm = "metadata_only"
  if blocked_child_unchecked:
    live_pm = "metadata_only"
    live_dry_run = True
    note_child_dry_run()
  return live_pm, live_dry_run


def _build_replay_checkpoint(
    raw_state: dict[str, Any],
    *,
    privacy_mode: str | None = None,
    owner_workspace_hash: str | None = None,
    env: Mapping[str, str] | None = None,
    config_path: str | None = None,
) -> dict[str, Any] | None:
  """Extracts a replay checkpoint before expiring stale state."""
  offset_raw = raw_state.get("transcript_offset")
  offset = (
      offset_raw
      if isinstance(offset_raw, int) and not isinstance(offset_raw, bool) and offset_raw >= 0
      else 0
  )
  inode_raw = raw_state.get("transcript_inode")
  inode = (
      inode_raw
      if isinstance(inode_raw, int) and not isinstance(inode_raw, bool) and inode_raw >= 0
      else 0
  )
  tx_dig_raw = raw_state.get("transcript_prefix_digest")
  tx_prefix_dig = (
      str(tx_dig_raw) if _is_valid_prefix_digest(tx_dig_raw) else ""
  )
  tpath_raw = raw_state.get("transcript_path")
  if isinstance(tpath_raw, str) and tpath_raw:
    tpath_hash = path_hash(tpath_raw)
  elif _is_hex_hash(raw_state.get("transcript_path_hash")):
    tpath_hash = str(raw_state["transcript_path_hash"])
  else:
    tpath_hash = ""
  inv_raw = raw_state.get("invocation_num")
  inv_num = (
      inv_raw
      if isinstance(inv_raw, int) and not isinstance(inv_raw, bool) and inv_raw >= 0
      else 0
  )
  max_inv_raw = raw_state.get("max_invocation_num")
  max_inv_num = (
      max(max_inv_raw, inv_num)
      if isinstance(max_inv_raw, int)
      and not isinstance(max_inv_raw, bool)
      and max_inv_raw >= 0
      else inv_num
  )
  inv_start_raw = raw_state.get("invocation_start_ms")
  inv_start_ms = (
      inv_start_raw
      if isinstance(inv_start_raw, int)
      and not isinstance(inv_start_raw, bool)
      and inv_start_raw >= 0
      else 0
  )
  turn_started_raw = raw_state.get("turn_started_ms")
  turn_started_ms = (
      turn_started_raw
      if isinstance(turn_started_raw, int)
      and not isinstance(turn_started_raw, bool)
      and 0 <= turn_started_raw <= _MAX_TIME_MS
      else 0
  )
  baseline_raw = raw_state.get("pre_inv_step_baseline")
  baseline = (
      baseline_raw
      if isinstance(baseline_raw, int)
      and not isinstance(baseline_raw, bool)
      and baseline_raw >= 0
      else 0
  )
  trace_id = (
      str(raw_state["trace_id"])
      if _is_hex_hash(raw_state.get("trace_id"))
      else ""
  )
  inv_span = (
      str(raw_state["invocation_span_id"])
      if _is_hex_hash(raw_state.get("invocation_span_id"))
      else ""
  )
  turn_active = bool(raw_state.get("turn_active") is True)
  turn_awaiting_user = bool(raw_state.get("turn_awaiting_user_input") is True)
  turn_preseeded = bool(raw_state.get("turn_preseeded") is True)
  turn_preseed_textless = bool(raw_state.get("turn_preseed_textless") is True)
  turn_preseed_user_step_index = _sanitize_step_index(
      raw_state.get("turn_preseed_user_step_index")
  )
  backlog_post = bool(raw_state.get("backlog_post_inv_seen") is True)
  turn_user_hash = (
      str(raw_state["turn_user_hash"])
      if _is_hex_hash(raw_state.get("turn_user_hash"))
      else ""
  )
  raw_turn_exec = raw_state.get("turn_execution_id")
  turn_execution_id = (
      raw_turn_exec[:128]
      if isinstance(raw_turn_exec, str) and raw_turn_exec
      else ""
  )
  reply_bytes_raw = raw_state.get("last_assistant_text_bytes")
  reply_bytes = (
      reply_bytes_raw
      if isinstance(reply_bytes_raw, int)
      and not isinstance(reply_bytes_raw, bool)
      and reply_bytes_raw >= 0
      else 0
  )
  reply_truncated = bool(raw_state.get("last_assistant_text_truncated") is True)
  raw_reply = raw_state.get("last_assistant_text")
  replay_reply_text = ""
  owner_privacy_mode = _sanitize_privacy_mode(raw_state.get("privacy_mode"))
  sweeper_pm = _sanitize_privacy_mode(privacy_mode)
  raw_owner_hash = raw_state.get("workspace_root_hash")
  raw_owner_root = raw_state.get("workspace_root")
  raw_eff_hash = raw_state.get("effective_workspace_root_hash")
  raw_eff_root = raw_state.get("effective_workspace_root")
  raw_cfg_path = raw_state.get("config_path")
  if _is_hex_hash(raw_owner_hash):
    saved_owner_hash = str(raw_owner_hash)
  else:
    saved_owner_hash = _canonical_root_hash(raw_owner_root, env=env)
  if _is_hex_hash(raw_eff_hash):
    saved_eff_hash = str(raw_eff_hash)
  else:
    saved_eff_hash = _canonical_root_hash(raw_eff_root, env=env)
  sweeper_owner_hash = (
      str(owner_workspace_hash) if _is_hex_hash(owner_workspace_hash) else ""
  )
  refused_hashes: set[str] = set()
  resolved_roots: dict[str, str] = {}
  scanned_roots: dict[str, str] = {}
  pending_roots: set[str] = set()
  child_dry_flag: list[bool] = []
  live_pm, live_dry_run = _resolve_state_current_policy(
      raw_state,
      env=env,
      config_path=config_path,
      refused_out=refused_hashes,
      resolved_out=resolved_roots,
      scanned_out=scanned_roots,
      pending_out=pending_roots,
      child_dry_run_out=child_dry_flag,
  )
  # A workspace whose own config cannot be read now is listed as a child whose
  # policy waits to be checked again, as a blocked event lists it, instead of
  # what that config fails closed to being kept, with the hashes of its path
  # below the owner so it is found again under metadata_only, which keeps no
  # path. So is a child kept only as the last one the conversation ran in that
  # a search found, or that could not be searched for, as the owner could not
  # be found: that one is listed by the hash of its path, to be searched for
  # by a later event. With no room left to list it, the conversation fails
  # closed.
  listed_hashes = {
      e["h"] for e in _sanitize_child_roots(raw_state.get("child_workspace_roots"))
  }
  add_eff_root = bool(
      saved_eff_hash
      and (
          saved_eff_hash in refused_hashes
          or saved_eff_hash in scanned_roots
          or saved_eff_hash in pending_roots
      )
      and saved_eff_hash != saved_owner_hash
      and saved_eff_hash not in listed_hashes
  )
  if add_eff_root and len(listed_hashes) >= _MAX_CHILD_ROOTS:
    add_eff_root = False
    live_pm = "metadata_only"
    live_dry_run = True
    child_dry_flag.append(True)
  child_dry_run = bool(child_dry_flag)
  if owner_privacy_mode == "metadata_only":
    effective_privacy_mode: str | None = "metadata_only"
  elif live_pm == "metadata_only":
    effective_privacy_mode = "metadata_only"
  elif not saved_owner_hash and not saved_eff_hash:
    effective_privacy_mode = "metadata_only"
  elif live_pm == "full":
    effective_privacy_mode = "full"
  elif (
      saved_owner_hash
      and sweeper_owner_hash
      and saved_owner_hash == sweeper_owner_hash
      and sweeper_pm == "metadata_only"
  ):
    effective_privacy_mode = "metadata_only"
  elif owner_privacy_mode is not None:
    effective_privacy_mode = owner_privacy_mode
  else:
    effective_privacy_mode = sweeper_pm
  effective_dry_run = bool(raw_state.get("dry_run") is True) or live_dry_run
  held_steps = raw_state.get("held_steps") is True
  held_keys: dict[str, Any] = {}
  _put_held_transcripts(held_keys, raw_state)
  child_roots = _sanitize_child_roots(
      raw_state.get("child_workspace_roots"),
      privacy_mode=effective_privacy_mode,
  )
  if add_eff_root:
    owner_path = resolved_roots.get(saved_owner_hash, "")
    eff_path = resolved_roots.get(saved_eff_hash, "")
    chain = (
        _child_dir_hashes(owner_path, eff_path, path_hash, _MAX_CHILD_CHAIN)
        if owner_path and eff_path
        else []
    )
    pending = saved_eff_hash in pending_roots
    child_roots = _sanitize_child_roots(
        [
            *child_roots,
            {
                "h": saved_eff_hash,
                "r": raw_eff_root,
                "c": chain,
                "o": saved_owner_hash if chain or pending else "",
                "b": saved_eff_hash in refused_hashes,
                "p": pending,
            },
        ],
        privacy_mode=effective_privacy_mode,
    )
  for entry in child_roots:
    if entry["h"] in refused_hashes:
      entry["b"] = True
  raw_ver = raw_state.get("version")
  is_legacy_src = (
      not isinstance(raw_ver, int)
      or isinstance(raw_ver, bool)
      or raw_ver < _STATE_VERSION
  )
  # Only a paused/active turn in full mode keeps redacted reply text for a
  # deferred Stop fallback; metadata_only drops reply text and keeps only bytes.
  # Always prefer the owning conversation's saved privacy policy over the
  # sweeping workspace's privacy_mode so another workspace's metadata_only Stop
  # never wipes a full-mode conversation's saved reply.
  if effective_privacy_mode == "metadata_only":
    reply_truncated = False
    tx_prefix_dig = ""
  elif (turn_active or turn_preseeded) and isinstance(raw_reply, str) and raw_reply:
    tmp_reply = {
        "last_assistant_text": raw_reply,
        "last_assistant_text_truncated": reply_truncated,
    }
    _re_redact_loaded_reply_text(tmp_reply, is_legacy=is_legacy_src)
    replay_reply_text = str(tmp_reply.get("last_assistant_text") or "")
    reply_truncated = bool(tmp_reply.get("last_assistant_text_truncated"))
    if reply_bytes <= 0:
      reply_bytes = len(raw_reply.encode("utf-8", errors="replace"))
  last_model_raw = raw_state.get("last_model")
  last_model = (
      last_model_raw[:128]
      if isinstance(last_model_raw, str) and last_model_raw
      else ""
  )
  fallback_seq_raw = raw_state.get("fallback_seq")
  fallback_seq = (
      fallback_seq_raw
      if isinstance(fallback_seq_raw, int)
      and not isinstance(fallback_seq_raw, bool)
      and fallback_seq_raw >= 0
      else 0
  )
  current_call_idx = _sanitize_call_index(raw_state.get("current_call_index"))
  pending_llm_calls = _sanitize_call_index_list(
      raw_state.get("pending_llm_call_indices")
  )
  llm_call_bounds = _sanitize_llm_call_bounds(
      raw_state.get("llm_call_bounds")
  )
  emitted_planner_calls = _sanitize_call_index_list(
      raw_state.get("emitted_planner_call_indices")
  )
  emitted_planner_step_calls = _sanitize_step_call_map(
      raw_state.get("emitted_planner_step_calls")
  )
  emitted_planner_step_records = _sanitize_planner_step_records(
      raw_state.get("emitted_planner_step_records"),
      privacy_mode=effective_privacy_mode,
  )
  call_tracking_v2 = _has_call_tracking_schema(raw_state)
  raw_conv_id = raw_state.get("conversation_id")
  recent_fallbacks = _sanitize_recent_fallbacks(
      raw_state.get("recent_fallbacks")
  )
  completed_turn_calls = _sanitize_completed_turn_calls(
      raw_state.get("last_turn_completed_calls")
  )
  if effective_privacy_mode == "metadata_only":
    # Their digests come from the ids, so this goes before the scrub of "i".
    _drop_reply_digests({
        "recent_fallbacks": recent_fallbacks,
        "last_turn_completed_calls": completed_turn_calls,
    })
  recent_fallbacks = [
      _scrub_inv_field_for_checkpoint(fb, key="i") for fb in recent_fallbacks
  ]
  completed_exec_calls = [
      _scrub_completed_exec_entry(entry, conv_id=raw_conv_id)
      for entry in _sanitize_completed_exec_calls(
          raw_state.get("completed_exec_calls")
      )
  ]
  prior_tx_path_hashes = _sanitize_prior_transcript_path_hashes(
      raw_state.get("prior_transcript_path_hashes")
  )
  prior_tx_offsets = _sanitize_prior_transcript_offsets(
      raw_state.get("prior_transcript_offsets"),
      privacy_mode=effective_privacy_mode,
  )
  prior_tx_user_hashes = _sanitize_prior_tx_meta(
      raw_state.get("prior_tx_user_hashes")
  )
  prior_tx_exec_fps = _sanitize_prior_tx_meta(
      raw_state.get("prior_tx_exec_fps")
  )
  completed_turn_calls = [
      _scrub_inv_field_for_checkpoint(c_item, key="i")
      for c_item in completed_turn_calls
  ]
  stop_retry_replies = {
      _scrub_stop_retry_key(k, raw_conv_id): v
      for k, v in _sanitize_stop_retry_replies(
          raw_state.get("stop_retry_replies"),
          privacy_mode=effective_privacy_mode,
          is_legacy=is_legacy_src,
      ).items()
  }
  stop_retry_destinations = {
      _scrub_stop_retry_key(k, raw_conv_id): v
      for k, v in _sanitize_stop_retry_destinations(
          raw_state.get("stop_retry_destinations")
      ).items()
  }
  emitted_raw = raw_state.get("emitted_steps")
  emitted_steps = (
      [x for x in emitted_raw if isinstance(x, int) and not isinstance(x, bool)][-_MAX_EMITTED_STEPS:]
      if isinstance(emitted_raw, list)
      else []
  )
  planner_raw = raw_state.get("emitted_planner_steps")
  emitted_planner_steps = (
      sorted({
          x for x in planner_raw if isinstance(x, int) and not isinstance(x, bool)
      })[-_MAX_PLANNER_STEPS:]
      if isinstance(planner_raw, list)
      else []
  )
  await_raw = raw_state.get("awaiting_emitted_steps")
  awaiting_emitted_steps = (
      [
          x
          for x in await_raw
          if isinstance(x, int) and not isinstance(x, bool) and x >= 0
      ][-_MAX_PLANNER_STEPS:]
      if isinstance(await_raw, list)
      else []
  )
  pending_raw = raw_state.get("pending_hook_user_hashes")
  pending_hashes = (
      [x for x in pending_raw if _is_hex_hash(x)][-_MAX_USER_INPUT_HASHES:]
      if isinstance(pending_raw, list)
      else []
  )
  pending_turns = _sanitize_pending_hook_turns(raw_state.get("pending_hook_turns"))
  t_emitted_raw = raw_state.get("transcript_emitted_user_hashes")
  t_emitted_hashes = (
      [x for x in t_emitted_raw if _is_hex_hash(x)][-_MAX_USER_INPUT_HASHES:]
      if turn_preseeded and isinstance(t_emitted_raw, list)
      else []
  )
  open_spans = {
      k: _scrub_inv_field_for_checkpoint(v, key="invocation_id")
      for k, v in _sanitize_open_tool_spans(
          raw_state.get("open_tool_spans")
      ).items()
  }
  completed_spans = {
      k: _scrub_inv_field_for_checkpoint(v, key="invocation_id")
      for k, v in _sanitize_completed_tool_spans(
          raw_state.get("completed_tool_spans")
      ).items()
  }
  tool_meta = _sanitize_step_tool_meta(
      raw_state.get("step_tool_meta"), privacy_mode=effective_privacy_mode
  )
  tool_meta_queue = _sanitize_step_tool_meta_queue(
      raw_state.get("step_tool_meta_queue"), privacy_mode=effective_privacy_mode
  )
  planner_tool_names = _sanitize_planner_tool_names(
      raw_state.get("pending_planner_tool_names")
  )
  planner_tool_calls = _sanitize_planner_tool_calls(
      raw_state.get("planner_tool_calls")
  )
  used_planner_slots = _sanitize_used_planner_slots(
      raw_state.get("used_planner_slots"),
      planner_tool_calls=planner_tool_calls,
  )
  explicit_used_planner_slots = _sanitize_used_planner_slots(
      raw_state.get("explicit_used_planner_slots"),
      planner_tool_calls=planner_tool_calls,
  )
  emitted_tool_steps = _sanitize_emitted_tool_steps(
      raw_state.get("emitted_tool_steps")
  )
  emitted_tool_spans = _sanitize_emitted_tool_spans(
      raw_state.get("emitted_tool_spans")
  )
  reconciled_tool_spans = _sanitize_emitted_tool_spans(
      raw_state.get("reconciled_tool_spans")
  )
  unhooked_tool_steps = _sanitize_unhooked_tool_steps(
      raw_state.get("unhooked_tool_steps")
  )
  emitted_tool_sigs = _sanitize_emitted_tool_sigs(
      raw_state.get("emitted_tool_sigs"), privacy_mode=effective_privacy_mode
  )
  turn_completed_tools = _sanitize_completed_tool_entries(
      raw_state.get("turn_completed_tools"), privacy_mode=effective_privacy_mode
  )
  turn_had_post_inv = bool(raw_state.get("turn_had_post_inv") is True)
  turn_had_tx_planner = bool(raw_state.get("turn_had_tx_planner") is True)
  raw_turn_emitted_tx = raw_state.get("turn_emitted_tx_count")
  turn_emitted_tx_count = (
      int(raw_turn_emitted_tx)
      if isinstance(raw_turn_emitted_tx, int)
      and not isinstance(raw_turn_emitted_tx, bool)
      and raw_turn_emitted_tx >= 0
      else 0
  )
  turn_transcript_rotated = bool(
      raw_state.get("turn_transcript_rotated") is True
  )
  last_stopped_turn = _scrub_stopped_turn_for_checkpoint(
      _sanitize_last_stopped_turn(
          raw_state.get("last_stopped_turn"),
          privacy_mode=effective_privacy_mode,
      )
  )
  prior_stopped_turns = [
      s for s in (
          _scrub_stopped_turn_for_checkpoint(x)
          for x in _sanitize_prior_stopped_turns(raw_state.get("prior_stopped_turns"), privacy_mode=effective_privacy_mode)
      ) if s
  ]
  if live_dry_run and (
      raw_state.get("dry_run") is not True or held_steps or child_dry_run
  ):
    # A dry_run set here holds, as one a blocked event sets does, until the
    # steps left unread are read: those in the transcript read last, and in
    # each the conversation left before it was read to its end. An idle
    # SessionStart must not lift it before then, nor may the conversation
    # start over with no state, which reads its transcript from the start
    # under no such limit. One already kept until held steps are read binds
    # these too, as they may hold steps run where it is set now. An idle
    # SessionStart lifts one kept otherwise, so one a child forces is held
    # even then; one only the owner's own policy sets is checked again by
    # each event.
    held_steps = True
    held = list(held_keys.get("held_transcript_hashes") or [])
    for unread in (*prior_tx_offsets, tpath_hash):
      if unread and unread not in held:
        held.append(unread)
    if len(held) > _MAX_HELD_TRANSCRIPTS:
      del held[: len(held) - _MAX_HELD_TRANSCRIPTS]
      held_keys["held_transcript_hashes_overflowed"] = True
    if held:
      held_keys["held_transcript_hashes"] = held
    # What the turn wrote last keeps it as well, also what it writes late.
    limit_turn(held_keys, tpath_hash, offset, dry_run=True)
  # Starting over reads the transcript from its start under no limits. So a
  # conversation that keeps dry_run or metadata_only, or names a last
  # workspace other than the owner in a state saved before children were
  # listed, keeps a checkpoint even before any of its transcript was read.
  eff_named = raw_eff_root.strip() if isinstance(raw_eff_root, str) else ""
  owner_named = (
      raw_owner_root.strip() if isinstance(raw_owner_root, str) else ""
  )
  legacy_child = bool(
      "child_workspace_roots" not in raw_state
      and (eff_named or saved_eff_hash)
      and not (saved_eff_hash and saved_eff_hash == saved_owner_hash)
      and not (eff_named and eff_named == owner_named)
  )
  keeps_limits = bool(
      effective_dry_run
      or owner_privacy_mode == "metadata_only"
      or (
          effective_privacy_mode == "metadata_only"
          and (saved_owner_hash or saved_eff_hash)
      )
      or legacy_child
  )
  if (
      offset == 0
      and inv_num == 0
      and max_inv_num == 0
      and not turn_active
      and not turn_preseeded
      and not backlog_post
      and not turn_had_post_inv
      and not turn_had_tx_planner
      and turn_emitted_tx_count == 0
      and not turn_transcript_rotated
      and not last_stopped_turn
      and not prior_stopped_turns
      and reply_bytes == 0
      and not replay_reply_text
      and not last_model
      and fallback_seq == 0
      and current_call_idx is None
      and not pending_llm_calls
      and not llm_call_bounds
      and not emitted_planner_calls
      and not emitted_planner_step_calls
      and not emitted_planner_step_records
      and not recent_fallbacks
      and not completed_exec_calls
      and not prior_tx_path_hashes
      and not prior_tx_offsets
      and not prior_tx_user_hashes
      and not prior_tx_exec_fps
      and not completed_turn_calls
      and not stop_retry_replies
      and not emitted_steps
      and not emitted_planner_steps
      and not awaiting_emitted_steps
      and not pending_hashes
      and not pending_turns
      and not open_spans
      and not completed_spans
      and not tool_meta
      and not tool_meta_queue
      and not planner_tool_calls
      and not used_planner_slots
      and not explicit_used_planner_slots
      and not emitted_tool_steps
      and not emitted_tool_spans
      and not reconciled_tool_spans
      and not unhooked_tool_steps
      and not emitted_tool_sigs
      and not turn_completed_tools
      and not child_roots
      and not held_steps
      and not held_keys
      and not keeps_limits
  ):
    return None
  ckpt: dict[str, Any] = {
      "version": _REPLAY_VERSION,
      "transcript_offset": offset,
      "transcript_inode": inode,
      "transcript_prefix_digest": tx_prefix_dig,
      "transcript_path_hash": tpath_hash,
      "prior_transcript_path_hashes": prior_tx_path_hashes,
      "prior_transcript_offsets": prior_tx_offsets,
      "prior_tx_user_hashes": prior_tx_user_hashes,
      "prior_tx_exec_fps": prior_tx_exec_fps,
      "invocation_num": inv_num,
      "max_invocation_num": max_inv_num,
      "invocation_start_ms": inv_start_ms,
      "pre_inv_step_baseline": baseline,
      "trace_id": trace_id,
      "invocation_span_id": inv_span,
      "turn_active": turn_active,
      "turn_awaiting_user_input": turn_awaiting_user,
      "turn_preseeded": turn_preseeded,
      "turn_preseed_textless": turn_preseed_textless,
      "turn_preseed_user_step_index": turn_preseed_user_step_index,
      "backlog_post_inv_seen": backlog_post,
      "turn_had_post_inv": turn_had_post_inv,
      "turn_had_tx_planner": turn_had_tx_planner,
      "turn_emitted_tx_count": turn_emitted_tx_count,
      "turn_transcript_rotated": turn_transcript_rotated,
      "turn_user_hash": turn_user_hash,
      "turn_execution_id": turn_execution_id,
      "last_assistant_text_bytes": reply_bytes,
      "last_assistant_text_truncated": reply_truncated,
      "last_model": last_model,
      "fallback_seq": fallback_seq,
      "current_call_index": current_call_idx,
      "pending_llm_call_indices": pending_llm_calls,
      "llm_call_bounds": llm_call_bounds,
      "emitted_planner_call_indices": emitted_planner_calls,
      "emitted_planner_step_calls": emitted_planner_step_calls,
      "emitted_planner_step_records": emitted_planner_step_records,
      "call_tracking_v2": call_tracking_v2,
      "recent_fallbacks": recent_fallbacks,
      "completed_exec_calls": completed_exec_calls,
      "last_turn_completed_calls": completed_turn_calls,
      "last_stopped_turn": last_stopped_turn,
      "stop_retry_replies": stop_retry_replies,
      "emitted_steps": emitted_steps,
      "emitted_planner_steps": emitted_planner_steps,
      "awaiting_emitted_steps": awaiting_emitted_steps,
      "pending_hook_user_hashes": pending_hashes,
      "pending_hook_turns": pending_turns,
      "transcript_emitted_user_hashes": t_emitted_hashes,
      "open_tool_spans": open_spans,
      "completed_tool_spans": completed_spans,
      "step_tool_meta": tool_meta,
      "pending_planner_tool_names": planner_tool_names,
  }
  if tool_meta_queue:
    ckpt["step_tool_meta_queue"] = tool_meta_queue
  if turn_started_ms:
    ckpt["turn_started_ms"] = turn_started_ms
  if planner_tool_calls:
    ckpt["planner_tool_calls"] = planner_tool_calls
  if used_planner_slots:
    ckpt["used_planner_slots"] = used_planner_slots
  if explicit_used_planner_slots:
    ckpt["explicit_used_planner_slots"] = explicit_used_planner_slots
  if turn_completed_tools:
    ckpt["turn_completed_tools"] = turn_completed_tools
  if prior_stopped_turns:
    ckpt["prior_stopped_turns"] = prior_stopped_turns
  if emitted_tool_steps:
    ckpt["emitted_tool_steps"] = emitted_tool_steps
  if emitted_tool_spans:
    ckpt["emitted_tool_spans"] = emitted_tool_spans
  if reconciled_tool_spans or "reconciled_tool_spans" in raw_state:
    # Kept even when empty, so replay recovery does not mistake an active
    # state with unreconciled provisional spans for a legacy state file.
    ckpt["reconciled_tool_spans"] = reconciled_tool_spans
  if unhooked_tool_steps:
    ckpt["unhooked_tool_steps"] = unhooked_tool_steps
  if emitted_tool_sigs:
    ckpt["emitted_tool_sigs"] = emitted_tool_sigs
  if replay_reply_text:
    ckpt["last_assistant_text"] = replay_reply_text
  ckpt_pm = (
      "metadata_only"
      if effective_privacy_mode == "metadata_only"
      else owner_privacy_mode
  )
  if ckpt_pm is not None:
    ckpt["privacy_mode"] = ckpt_pm
  if effective_dry_run:
    ckpt["dry_run"] = True
  if held_steps:
    ckpt["held_steps"] = True
  ckpt.update(held_keys)
  if saved_owner_hash:
    ckpt["workspace_root_hash"] = saved_owner_hash
  if saved_eff_hash:
    ckpt["effective_workspace_root_hash"] = saved_eff_hash
  if child_roots or "child_workspace_roots" in raw_state:
    # Kept even when empty, so the state it is loaded into is not taken for
    # one saved before children were listed (see _note_legacy_child_roots).
    ckpt["child_workspace_roots"] = child_roots
  raw_owner_dest = raw_state.get("owner_destination_key")
  if _is_dest_key(raw_owner_dest):
    ckpt["owner_destination_key"] = str(raw_owner_dest)
  if stop_retry_destinations:
    ckpt["stop_retry_destinations"] = stop_retry_destinations
  if ckpt_pm != "metadata_only":
    if isinstance(raw_owner_root, str) and raw_owner_root.strip():
      ckpt["workspace_root"] = raw_owner_root.strip()[:1024]
    if isinstance(raw_eff_root, str) and raw_eff_root.strip():
      ckpt["effective_workspace_root"] = raw_eff_root.strip()[:1024]
    if isinstance(raw_cfg_path, str) and raw_cfg_path.strip():
      ckpt["config_path"] = raw_cfg_path.strip()[:1024]
  return ckpt


def _preserve_replay_checkpoint(
    directory: Path,
    digest: str,
    json_path: Path,
    *,
    privacy_mode: str | None = None,
    owner_workspace_hash: str | None = None,
    env: Mapping[str, str] | None = None,
    config_path: str | None = None,
) -> bool:
  """Persists a replay checkpoint; returns False so callers keep source on failure."""
  if not digest:
    return False
  try:
    parsed = _read_json_nofollow(json_path, raise_on_io_error=True)
  except FileNotFoundError:
    return True
  except Exception:
    return False
  if parsed is None:
    return False
  ckpt = _build_replay_checkpoint(
      parsed,
      privacy_mode=privacy_mode,
      owner_workspace_hash=owner_workspace_hash,
      env=env,
      config_path=config_path,
  )
  if ckpt is None:
    return True
  try:
    _write_json_atomic(directory / f"replay-{digest}.json", ckpt)
  except Exception:
    return False
  return True


def _unlink_lock_if_same_inode(
    lock_path: Path, lock_info: os.stat_result
) -> bool:
  try:
    live_lock = os.lstat(lock_path)
    if (
        stat.S_ISREG(live_lock.st_mode)
        and live_lock.st_ino == lock_info.st_ino
        and live_lock.st_dev == lock_info.st_dev
    ):
      os.unlink(lock_path)
      return True
  except OSError:
    pass
  return False


def _remove_unneeded_held_markers(
    directory: Path,
    held_files: Sequence[tuple[str, Path]],
    cutoff: float,
    state_dirs: Sequence[Path],
) -> int:
  """Removes the held markers among ``held_files`` that are not needed.

  That is one (see mark_transcript_held) not written since ``cutoff`` of a
  conversation that has nothing saved in ``state_dirs``. It is removed under
  the lock it is rewritten under, and only while that still holds then, so
  one marked again meanwhile is kept. Returns how many were removed.
  """

  def _unneeded(digest: str, hpath: Path) -> bool:
    try:
      cur_st = os.lstat(hpath)
    except OSError:
      return False
    return (
        stat.S_ISREG(cur_st.st_mode)
        and cur_st.st_mtime < cutoff
        and not any(
            os.path.lexists(state_dir / name)
            for state_dir in state_dirs
            for name in (
                f"conv-{digest}.json",
                f"conv-{digest}.lock",
                f"replay-{digest}.json",
            )
        )
    )

  unneeded = [held for held in held_files if _unneeded(*held)]
  if not unneeded:
    return 0
  removed = 0
  with _held_marker_lock(directory, DEFAULT_LOCK_TIMEOUT_S) as locked:
    for digest, hpath in unneeded if locked else ():
      if not _unneeded(digest, hpath):
        continue
      try:
        os.unlink(hpath)
        removed += 1
      except OSError:
        continue
  return removed


def cleanup_held_markers(
    held_dir: str | os.PathLike[str],
    state_dir: str | os.PathLike[str] = "",
    *,
    ttl_s: int = _DEFAULT_REPLAY_TTL_S,
    env: Mapping[str, str] | None = None,
) -> int:
  """Removes held markers in ``held_dir`` past ``ttl_s`` that are not needed.

  For a directory cleanup_stale_states does not sweep: held markers are kept
  apart from the state in ``state_dir`` when a config names that, and an
  event that sends nothing sweeps no state (see mark_transcript_held).
  Creates nothing; returns how many were removed.
  """
  try:
    directory = _expand_home_path(os.fspath(held_dir), env=env)
    if _has_unexpanded_tilde(directory) or not stat.S_ISDIR(
        os.lstat(directory).st_mode
    ):
      return 0
    state_dirs = [directory]
    if state_dir:
      state_dirs.append(_expand_home_path(os.fspath(state_dir), env=env))
    held_files = [
        (hm.group(1), directory / entry)
        for entry in os.listdir(directory)
        for hm in (_HELD_FILE_RE.match(entry),)
        if hm is not None
    ]
    return _remove_unneeded_held_markers(
        directory, held_files, time.time() - ttl_s, state_dirs
    )
  except (OSError, RuntimeError, ValueError):
    return 0


def cleanup_stale_states(
    state_dir: str | os.PathLike[str],
    ttl_s: int = 7 * 86_400,
    replay_ttl_s: int = _DEFAULT_REPLAY_TTL_S,
    *,
    privacy_mode: str | None = None,
    owner_workspace_hash: str | None = None,
    env: Mapping[str, str] | None = None,
    config_path: str | None = None,
) -> int:
  """Expires stale conversation state/lock pairs into replay checkpoints."""
  removed = 0
  target = _expand_home_path(os.fspath(state_dir), env=env)
  if _has_unexpanded_tilde(target) or not os.path.lexists(target):
    return 0
  try:
    directory = ensure_private_dir(target, env=env)
    now = time.time()
    cutoff = now - ttl_s
    replay_cutoff = now - max(ttl_s, replay_ttl_s)
    groups: dict[str, dict[str, tuple[Path, os.stat_result]]] = {}
    replay_files: list[tuple[str, Path, os.stat_result]] = []
    held_files: list[tuple[str, Path]] = []
    for entry in os.listdir(directory):
      rm = _REPLAY_STATE_FILE_RE.match(entry)
      hm = _HELD_FILE_RE.match(entry)
      if hm is not None:
        held_files.append((hm.group(1), directory / entry))
        continue
      if rm is not None:
        full = directory / entry
        try:
          st = os.lstat(full)
        except OSError:
          continue
        if stat.S_ISREG(st.st_mode):
          replay_files.append((rm.group(1), full, st))
        continue
      cm = _CONV_STATE_FILE_RE.match(entry)
      if cm is None:
        continue
      prefix, kind = f"conv-{cm.group(1)}", cm.group(2)
      full = directory / entry
      try:
        st = os.lstat(full)
      except OSError:
        continue
      if not stat.S_ISREG(st.st_mode):
        continue
      groups.setdefault(prefix, {})[kind] = (full, st)

    def _preserve(cur_digest: str, cur_json_path: Path) -> bool:
      if (
          privacy_mode is not None
          or owner_workspace_hash is not None
          or env is not None
          or config_path is not None
      ):
        return _preserve_replay_checkpoint(
            directory,
            cur_digest,
            cur_json_path,
            privacy_mode=privacy_mode,
            owner_workspace_hash=owner_workspace_hash,
            env=env,
            config_path=config_path,
        )
      return _preserve_replay_checkpoint(directory, cur_digest, cur_json_path)

    lock_open_flags = (
        os.O_RDWR
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    for prefix, files in groups.items():
      digest = prefix[5:] if prefix.startswith("conv-") else ""
      json_entry = files.get("json")
      lock_entry = files.get("lock")
      # Treat each conversation's .json and .lock as a pair: if either file
      # is fresh, never unlink its sibling.
      if json_entry is not None and json_entry[1].st_mtime >= cutoff:
        continue
      if lock_entry is not None and lock_entry[1].st_mtime >= cutoff:
        continue

      json_path = directory / f"{prefix}.json"
      lock_path = directory / f"{prefix}.lock"
      if fcntl is not None:
        probe_fd: int | None = None
        info: os.stat_result | None = None
        locked = False
        created_lock = False
        same_inode = False
        try:
          if lock_entry is not None:
            _, lock_st = lock_entry
            probe_fd = os.open(lock_path, lock_open_flags)
            info = os.fstat(probe_fd)
            if not stat.S_ISREG(info.st_mode) or info.st_ino != lock_st.st_ino:
              continue
          else:
            try:
              probe_fd = os.open(
                  lock_path, lock_open_flags | os.O_CREAT | os.O_EXCL, 0o600
              )
              created_lock = True
            except FileExistsError:
              probe_fd = os.open(lock_path, lock_open_flags)
            info = os.fstat(probe_fd)
            if not stat.S_ISREG(info.st_mode):
              continue

          try:
            fcntl.flock(probe_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked = True
          except BlockingIOError:
            continue

          # Verify the locked fd is still the live directory entry before
          # inspecting or unlinking state files.
          try:
            path_info = os.lstat(lock_path)
            same_inode = (
                stat.S_ISREG(path_info.st_mode)
                and info.st_ino == path_info.st_ino
                and info.st_dev == path_info.st_dev
            )
          except OSError:
            same_inode = False
          if not same_inode:
            continue

          # Re-check freshness under the lock so a concurrent hook that just
          # updated .json or refreshed .lock is never unlinked.
          if not created_lock and os.fstat(probe_fd).st_mtime >= cutoff:
            continue
          has_json = False
          try:
            jst = os.lstat(json_path)
            if not stat.S_ISREG(jst.st_mode) or jst.st_mtime >= cutoff:
              if created_lock:
                _unlink_lock_if_same_inode(lock_path, info)
              continue
            has_json = True
          except FileNotFoundError:
            has_json = False
          if has_json:
            preserved = _preserve(digest, json_path)
            if not preserved:
              if created_lock:
                _unlink_lock_if_same_inode(lock_path, info)
              continue
            try:
              os.unlink(json_path)
              removed += 1
            except FileNotFoundError:
              pass
          if _unlink_lock_if_same_inode(lock_path, info) and lock_entry is not None:
            removed += 1
        except OSError:
          if created_lock and locked and same_inode and info is not None:
            _unlink_lock_if_same_inode(lock_path, info)
          continue
        finally:
          if probe_fd is not None:
            if locked:
              try:
                fcntl.flock(probe_fd, fcntl.LOCK_UN)
              except OSError:
                pass
            try:
              os.close(probe_fd)
            except OSError:
              pass
      else:
        for entry_pair in (json_entry, lock_entry):
          if entry_pair is None:
            continue
          fpath, _ = entry_pair
          try:
            st = os.lstat(fpath)
            if stat.S_ISREG(st.st_mode) and st.st_mtime < cutoff:
              if fpath == json_path:
                preserved = _preserve(digest, json_path)
                if not preserved:
                  break
              os.unlink(fpath)
              removed += 1
          except OSError:
            continue

    for digest, rpath, rst in replay_files:
      if rst.st_mtime >= replay_cutoff:
        continue
      conv_prefix = f"conv-{digest}"
      if os.path.lexists(directory / f"{conv_prefix}.json") or os.path.lexists(
          directory / f"{conv_prefix}.lock"
      ):
        continue
      try:
        cur_st = os.lstat(rpath)
        if stat.S_ISREG(cur_st.st_mode) and cur_st.st_mtime < replay_cutoff:
          os.unlink(rpath)
          removed += 1
      except OSError:
        continue

    removed += _remove_unneeded_held_markers(
        directory, held_files, replay_cutoff, (directory,)
    )

    for entry in os.listdir(directory):
      if (
          _OUTBOX_PENDING_FILE_RE.match(entry) is None
          and _OUTBOX_INFLIGHT_FILE_RE.match(entry) is None
          and _OUTBOX_CLAIM_FILE_RE.match(entry) is None
          and _OUTBOX_TMP_FILE_RE.match(entry) is None
          and _OUTBOX_QUARANTINED_FILE_RE.match(entry) is None
      ):
        continue
      opath = directory / entry
      try:
        ost = os.lstat(opath)
      except OSError:
        continue
      if not stat.S_ISREG(ost.st_mode) or ost.st_mtime >= cutoff:
        continue
      if fcntl is not None:
        ofd: int | None = None
        olocked = False
        try:
          ofd = os.open(opath, lock_open_flags)
          fcntl.flock(ofd, fcntl.LOCK_EX | fcntl.LOCK_NB)
          olocked = True
          oinfo = os.fstat(ofd)
          if (
              stat.S_ISREG(oinfo.st_mode)
              and oinfo.st_mtime < cutoff
              and _unlink_regular_matching_inode(
                  opath, ino=oinfo.st_ino, dev=oinfo.st_dev
              )
          ):
            removed += 1
        except (BlockingIOError, OSError):
          continue
        finally:
          if ofd is not None:
            if olocked:
              try:
                fcntl.flock(ofd, fcntl.LOCK_UN)
              except OSError:
                pass
            try:
              os.close(ofd)
            except OSError:
              pass
      else:
        if _unlink_regular_matching_inode(
            opath, ino=ost.st_ino, dev=ost.st_dev
        ):
          removed += 1
  except OSError:
    pass
  return removed
