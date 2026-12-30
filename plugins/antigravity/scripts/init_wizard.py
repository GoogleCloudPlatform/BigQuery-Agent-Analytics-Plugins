#!/usr/bin/env python3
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

"""Guided onboarding wizard for BigQuery Agent Analytics (``bqaa_agy.py init``).

Stdlib-only (Python 3.9+) workflow that walks through GCP project/dataset/table
selection, ``agy_project`` naming, ``privacy_mode``, optional partition
retention (``partition_expiration_days`` for auto-created tables), atomic
``0600`` config persistence with symlink/junction refusal, ``doctor --live``
validation, and a synthetic ``AGENT_STARTING`` smoke-event delivery check.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import copy
import dataclasses
import errno
import importlib
import json
import os
import re
import secrets
import shutil
import stat
import tempfile
import time
import uuid
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Callable, Mapping, TextIO

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))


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


def _config_bound(name: str, fallback: int) -> int:
    """Return an integer constant from config.py, or ``fallback`` without it."""
    value = getattr(_import_sibling("config"), name, fallback)
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return fallback


MIN_PARTITION_EXPIRATION_DAYS = _config_bound("MIN_PARTITION_EXPIRATION_DAYS", 1)
MAX_PARTITION_EXPIRATION_DAYS = _config_bound("MAX_PARTITION_EXPIRATION_DAYS", 36_500)
_MAX_CONFIG_BYTES = 1_048_576
_MAX_JSON_NESTING_DEPTH = 64
_CLEAR_EXPIRATION_TOKENS = frozenset({"none", "off"})
_GCP_PROJECT_STANDARD_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
_GCP_PROJECT_DOMAIN_RE = re.compile(
    r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]:[a-z][a-z0-9-]{0,28}[a-z0-9]$"
)
_DATASET_ID_RE = re.compile(r"^[A-Za-z0-9_]{1,1024}$")
_TABLE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,1024}$")
_LOCATION_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,62}[A-Za-z0-9]\Z", re.ASCII)
_AGY_PROJECT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_UNSIGNED_INT_RE = re.compile(r"^[0-9]+$")
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_MAX_PROMPT_ATTEMPTS = 3
# Boolean spellings config.py accepts for dry_run.
_TRUTHY = frozenset({"true", "1", "yes", "on"})
_FALSY = frozenset({"false", "0", "no", "off"})
# Environment variables that override the values init prompts for, in the
# order config.py checks them; the first non-empty one in a group applies.
_ENV_OVERRIDE_GROUPS = (
    ("BQAA_PROJECT_ID", "GCP_PROJECT_ID", "GOOGLE_CLOUD_PROJECT"),
    ("BQAA_DATASET", "BQ_DATASET"),
    ("BQAA_TABLE", "BQ_TABLE"),
    ("BQAA_LOCATION", "BQ_LOCATION"),
    ("BQAA_AGY_PROJECT",),
    ("BQAA_PRIVACY_MODE",),
    ("BQAA_PARTITION_EXPIRATION_DAYS",),
)


def _sanitize_text(text: str) -> str:
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    cleaned = _CONTROL_CHARS_RE.sub(" ", cleaned)
    return " ".join(cleaned.split())


def _sanitize_line(line: str) -> str:
    cleaned = _ANSI_ESCAPE_RE.sub("", line)
    return _CONTROL_CHARS_RE.sub(" ", cleaned)


def _redact(text: str, max_chars: int = 500) -> str:
    bq_rest = _import_sibling("bigquery_rest")
    if bq_rest is not None and callable(getattr(bq_rest, "redact_diagnostic", None)):
        return str(bq_rest.redact_diagnostic(text, max_chars=max_chars))
    return _sanitize_text(text)[:max_chars]


def _safe_repr(value: Any, max_chars: int = 120) -> str:
    if isinstance(value, str):
        return repr(_sanitize_text(_redact(value, max_chars=max_chars)))
    return _sanitize_text(_redact(repr(value), max_chars=max_chars))


def validate_gcp_project(value: Any) -> str:
    """Validate a GCP project ID (standard 6-30 chars or domain-scoped)."""
    if not isinstance(value, str):
        raise ValueError("gcp_project must be a string")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("gcp_project is required")
    if len(cleaned) > 64 or ".." in cleaned:
        raise ValueError(f"Invalid gcp_project: {_safe_repr(cleaned)}")
    if _GCP_PROJECT_STANDARD_RE.match(cleaned) or _GCP_PROJECT_DOMAIN_RE.match(cleaned):
        return cleaned
    raise ValueError(
        f"Invalid gcp_project {_safe_repr(cleaned)}: expected 6-30 lowercase letters, "
        "digits, and hyphens starting with a letter"
    )


def validate_dataset_id(value: Any) -> str:
    """Validate a BigQuery dataset ID (letters, digits, underscores; 1-1024 chars)."""
    if not isinstance(value, str):
        raise ValueError("dataset must be a string")
    cleaned = value.strip()
    if not cleaned or not _DATASET_ID_RE.match(cleaned):
        raise ValueError(
            f"Invalid dataset {_safe_repr(cleaned)}: expected 1-1024 letters, digits, or underscores"
        )
    return cleaned


def validate_table_id(value: Any) -> str:
    """Validate a BigQuery table ID (letters, digits, underscores, hyphens; 1-1024 chars)."""
    if not isinstance(value, str):
        raise ValueError("table must be a string")
    cleaned = value.strip()
    if not cleaned or not _TABLE_ID_RE.match(cleaned):
        raise ValueError(
            f"Invalid table {_safe_repr(cleaned)}: expected 1-1024 letters, digits, underscores, or hyphens"
        )
    return cleaned


def validate_location(value: Any) -> str:
    """Validate a BigQuery dataset location/region (e.g. ``US``, ``EU``, ``us-central1``)."""
    if not isinstance(value, str):
        raise ValueError("location must be a string")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(
            "location must not be empty (expected region/multi-region name such as US, EU, or us-central1)"
        )
    if "--" in cleaned or not _LOCATION_RE.match(cleaned):
        raise ValueError(
            f"Invalid location {_safe_repr(cleaned)}: "
            "expected region/multi-region name such as US, EU, or us-central1"
        )
    return cleaned


def validate_agy_project(value: Any) -> str:
    """Validate an Antigravity workspace project label (1-128 safe chars)."""
    if not isinstance(value, str):
        raise ValueError("agy_project must be a string")
    cleaned = value.strip()
    if not cleaned or not _AGY_PROJECT_RE.match(cleaned):
        raise ValueError(
            f"Invalid agy_project {_safe_repr(cleaned)}: expected 1-128 characters in "
            "[A-Za-z0-9._-] starting with an alphanumeric character"
        )
    return cleaned


def validate_privacy_mode(value: Any) -> str:
    """Validate privacy_mode ('full' or 'metadata_only')."""
    if not isinstance(value, str):
        raise ValueError("privacy_mode must be 'full' or 'metadata_only'")
    cleaned = value.strip().lower()
    if cleaned in ("full", "metadata_only"):
        return cleaned
    raise ValueError(
        f"Invalid privacy_mode {_safe_repr(value)}: expected 'full' or 'metadata_only'"
    )


def _retention_range_error() -> ValueError:
    return ValueError(
        "Invalid partition_expiration_days: expected integer in "
        f"{MIN_PARTITION_EXPIRATION_DAYS}..{MAX_PARTITION_EXPIRATION_DAYS}, "
        "blank, or 'none'/'off'"
    )


def validate_partition_expiration_days(value: Any) -> int | None:
    """Validate optional partition_expiration_days.

    None, blank, ``'none'``, and ``'off'`` mean no expiration. Any other value
    must be an integer from ``MIN_PARTITION_EXPIRATION_DAYS`` to
    ``MAX_PARTITION_EXPIRATION_DAYS``.
    """
    if isinstance(value, str) and value.strip().lower() in _CLEAR_EXPIRATION_TOKENS:
        return None
    config_mod = _import_sibling("config")
    parser = (
        getattr(config_mod, "parse_partition_expiration_days", None)
        if config_mod is not None
        else None
    )
    if callable(parser):
        parsed, invalid = parser(value, allow_none=True)
        if invalid:
            raise _retention_range_error()
        return parsed

    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError(
            "Invalid partition_expiration_days: boolean is not allowed"
        )
    if isinstance(value, int):
        if MIN_PARTITION_EXPIRATION_DAYS <= value <= MAX_PARTITION_EXPIRATION_DAYS:
            return value
        raise _retention_range_error()
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None
        if len(stripped) > 10 or not _UNSIGNED_INT_RE.match(stripped):
            raise _retention_range_error()
        parsed_int = int(stripped)
        if MIN_PARTITION_EXPIRATION_DAYS <= parsed_int <= MAX_PARTITION_EXPIRATION_DAYS:
            return parsed_int
        raise _retention_range_error()
    raise _retention_range_error()


def _default_agy_project_for_workspace(workspace: Path) -> str:
    raw = re.sub(r"[^A-Za-z0-9._-]+", "-", (workspace.name or "").strip()).strip(".-")
    if not raw or not raw[0].isalnum():
        return "antigravity"
    return raw[:128]


def _supports_dir_fd_atomic() -> bool:
    supports_dir_fd = getattr(os, "supports_dir_fd", set())
    supports_follow = getattr(os, "supports_follow_symlinks", set())
    return (
        os.name != "nt"
        and hasattr(os, "O_NOFOLLOW")
        and hasattr(os, "O_DIRECTORY")
        and os.open in supports_dir_fd
        and os.stat in supports_dir_fd
        and os.stat in supports_follow
        and os.unlink in supports_dir_fd
        and os.rename in supports_dir_fd
    )


def _fsync_dir_best_effort(*, dir_fd: int | None = None, path: Path | None = None) -> None:
    """Flush a directory entry after an atomic rename, where the platform allows it.

    Some filesystems reject a directory fsync (EINVAL, EPERM) and Windows cannot
    open a directory as a file descriptor, so every ``OSError`` is ignored.
    """
    owned_fd = -1
    try:
        if dir_fd is None:
            if path is None:
                return
            # Resolve the path as os.replace() did, so the directory that
            # received the new entry is the one flushed.
            owned_fd = os.open(
                str(path),
                os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0),
            )
            dir_fd = owned_fd
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        if owned_fd >= 0:
            try:
                os.close(owned_fd)
            except OSError:
                pass


def _is_symlink_or_junction(path: Path, st: os.stat_result | None = None) -> bool:
    """Return True if ``path`` is a symlink or a Windows NTFS junction/reparse point."""
    if st is None:
        st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        return True
    isjunction = getattr(os.path, "isjunction", None)
    if callable(isjunction):
        try:
            if isjunction(path):
                return True
        except OSError:
            pass
    if os.name == "nt" and getattr(st, "st_reparse_tag", 0) != 0:
        return True
    return False


def _trusted_system_ancestors(env: Mapping[str, str] | None = None) -> set[Path]:
    """Return OS-level path components that may legitimately be symlinks.

    These are HOME/USERPROFILE themselves and their ancestors (for example a
    home directory that links to another volume, or ``/home`` when it is a
    link), the macOS ``/var``, ``/tmp``, and ``/etc`` links, and root-owned
    symlinks on the way to the temp directory. A home value counts only when
    it is absolute, and is used as given (on Windows, HOMEDRIVE plus HOMEPATH
    counts too); a relative one, or one that starts with ``~``, adds nothing.
    Nothing below HOME is trusted, so a symlinked ``~/.gemini``,
    ``~/.gemini/config``, or ``bqaa.json`` is still refused. A directory is
    never trusted just because TMPDIR, TEMP, or TMP points at or below it, so
    a user-created symlink stays refused wherever those variables point.
    """
    trusted: set[Path] = set()
    active_env = env if env is not None else os.environ
    home_candidates: list[str] = []
    for var in ("HOME", "USERPROFILE"):
        raw = (active_env.get(var) or "").strip()
        if raw:
            home_candidates.append(raw)
    homedrive = (active_env.get("HOMEDRIVE") or "").strip()
    homepath = (active_env.get("HOMEPATH") or "").strip()
    if os.name == "nt" and homedrive and homepath and homepath[:1] in ("/", "\\"):
        home_candidates.append(homedrive + homepath)
    for raw in home_candidates:
        if _has_unexpanded_tilde(raw):
            continue
        raw_path = Path(raw)
        if not raw_path.is_absolute():
            continue
        try:
            p = Path(os.path.normpath(raw))
            if not p.is_absolute():
                continue
            trusted.add(p)
            for anc in p.parents:
                trusted.add(anc)
        except OSError:
            pass
    trusted.update(_root_owned_temp_symlinks(active_env))
    if sys.platform == "darwin":
        for sys_dir in ("/var", "/tmp", "/etc"):
            trusted.add(Path(sys_dir))
    return trusted


def _root_owned_temp_symlinks(env: Mapping[str, str]) -> set[Path]:
    """Return root-owned symlinks on the path to the temp directory (POSIX only).

    These are OS-managed links such as a ``/tmp`` mount alias. Nothing is
    returned on Windows, or when running as root, where ownership cannot tell
    an OS link apart from one the current user created. A relative TMPDIR,
    TEMP, or TMP value (``./~tmp`` included) is never taken against the
    current directory here, so it adds nothing. Such a value, in ``env`` or in
    ``os.environ``, also keeps tempfile.gettempdir() from being called, as that
    would take it against the current directory and write a probe file there.
    """
    found: set[Path] = set()
    geteuid = getattr(os, "geteuid", None)
    if os.name == "nt" or not callable(geteuid):
        return found
    try:
        if geteuid() == 0:
            return found
    except OSError:
        return found
    candidates: list[str] = []
    # tempfile.gettempdir() reads os.environ as given (unstripped) and takes a
    # value that is not a full path, ~ included, against the current directory.
    may_probe = True
    for var in ("TMPDIR", "TEMP", "TMP"):
        raw = (env.get(var) or "").strip()
        if raw:
            if not os.path.isabs(raw):
                may_probe = False
            candidates.append(raw)
        amb = os.environ.get(var) or ""
        if amb and not os.path.isabs(amb):
            may_probe = False
    if may_probe:
        try:
            sys_tmp = tempfile.gettempdir()
        except OSError:
            sys_tmp = ""
        if sys_tmp and not _has_unexpanded_tilde(sys_tmp):
            candidates.append(sys_tmp)
    for raw in candidates:
        try:
            # Only a ~ value is expanded, so a relative one stays relative.
            expanded = _expand_user_path(raw, env) if _has_unexpanded_tilde(raw) else raw
            if _has_unexpanded_tilde(expanded):
                continue
            if not Path(expanded).is_absolute():
                continue
            p = Path(os.path.normpath(expanded))
        except (OSError, ValueError):
            continue
        for comp in (p, *p.parents):
            if comp.parent == comp:
                continue
            try:
                st = os.lstat(comp)
            except (OSError, ValueError):
                continue
            if stat.S_ISLNK(st.st_mode) and st.st_uid == 0:
                found.add(comp)
    return found


def _has_parent_traversal_segment(raw_path: str) -> bool:
    """Return True for a NUL byte or any ``..`` segment, including ``C:..``."""
    if "\x00" in raw_path:
        return True
    for part in re.split(r"[\\/]", raw_path):
        # A drive-relative segment such as ``C:..`` climbs like a bare ``..``.
        if part == ".." or re.sub(r"^[A-Za-z]:", "", part, count=1) == "..":
            return True
    return False


def _has_unexpanded_tilde(path: str | os.PathLike[str]) -> bool:
    """Return True when ``path`` still begins with an unexpanded ``~`` prefix."""
    return os.fspath(path).lstrip().startswith("~")


def _dot_tilde_path(raw: str | os.PathLike[str]) -> str | None:
    """Return ``raw`` taken against the current directory if it is ``./~name``.

    pathlib drops a leading ``./`` (``.\\`` on Windows), which would turn
    ``./~name`` into ``~name``, a path in a home directory. The rest is joined
    to ``os.getcwd()`` as given, never normalized, so the system resolves a
    ``..`` after a link or a missing directory, as it does in ``./name/../x``. A
    path that cannot be taken against the current directory (it holds a NUL
    byte, or ``os.getcwd()`` gives no full path, as when the current directory
    is gone) is returned in its ``~`` form, which callers refuse as a ``~`` that
    cannot be expanded. Any other path gives None.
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
    cleaned: str, env_map: Mapping[str, str], home_path: Path | None
) -> str:
    """Expand ``~user``; ``home_path`` is what ``~`` expands to, or None."""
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
        return cleaned
    user_dir: Path | None = None
    if os.name == "nt":
        # Windows has no lookup for another account's profile directory, so only
        # the current user's name (USERNAME or USER) expands, to ~ itself.
        names = {
            (env_map.get(var) or "").strip().casefold() for var in ("USERNAME", "USER")
        }
        if target_user.casefold() in names - {""}:
            user_dir = home_path
    else:
        try:
            expanded_user = Path(user_prefix).expanduser()
        except (RuntimeError, KeyError, OSError):
            return cleaned
        if not _has_unexpanded_tilde(expanded_user) and expanded_user.is_absolute():
            user_dir = expanded_user
    if user_dir is None:
        return cleaned
    suffix = rest.lstrip("/\\")
    if not suffix:
        return str(user_dir)
    return str(user_dir / f"./{suffix}")


def _expand_user_path(raw: str, env: Mapping[str, str] | None = None) -> str:
    """Expand leading '~' via config.expand_home_path (with matching fallback).

    A ``./~name`` path is taken against the current directory (see
    _dot_tilde_path()), with or without config.py.
    """
    anchored = _dot_tilde_path(raw)
    if anchored is not None:
        return anchored
    active_env = env if env is not None else os.environ
    config_mod = _import_sibling("config")
    expand_fn = (
        getattr(config_mod, "expand_home_path", None) if config_mod is not None else None
    )
    if callable(expand_fn):
        return str(expand_fn(raw, active_env))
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
            candidate = Path(home)
            if candidate.is_absolute():
                home_path = candidate
        if cleaned != "~" and not cleaned.startswith(("~/", "~\\")):
            return _expand_tilde_user_fallback(cleaned, active_env, home_path)
        if home_path is None:
            return cleaned
        if cleaned == "~":
            return str(home_path)
        suffix = cleaned[2:].lstrip("/\\")
        if not suffix:
            return str(home_path)
        return str(home_path / f"./{suffix}")
    return raw


def _require_resolved_workspace_path(
    workspace: Path, env: Mapping[str, str] | None = None
) -> Path:
    """Expand leading '~' on ``workspace`` and fail closed if unresolvable."""
    expanded = _expand_user_path(str(workspace), env)
    if _has_unexpanded_tilde(expanded):
        raise ValueError(
            f"Cannot resolve home directory for workspace: {expanded}"
        )
    return Path(os.path.abspath(expanded))


def _normalize_safe_config_path(
    config_path: Path, *, env: Mapping[str, str] | None = None
) -> tuple[Path, Path, str]:
    """Reject '..' traversal and unresolvable '~' before normalizing ``config_path``."""
    raw = str(config_path)
    if _has_parent_traversal_segment(raw):
        raise ValueError(
            f"Refusing config path with '..' traversal segment: {config_path} "
            "(pass --config with a resolved non-symlink path)"
        )
    if not config_path.name or config_path.name in (".", ".."):
        raise ValueError(f"Invalid config file path: {config_path}")
    expanded = _expand_user_path(raw, env)
    if _has_unexpanded_tilde(expanded):
        raise ValueError(
            f"Cannot resolve home directory for config path: {expanded}"
        )
    if _has_parent_traversal_segment(expanded):
        raise ValueError(
            f"Refusing config path with '..' traversal segment: {config_path} "
            "(pass --config with a resolved non-symlink path)"
        )
    abs_path = Path(os.path.abspath(expanded))
    name = abs_path.name
    if not name or name in (".", ".."):
        raise ValueError(f"Invalid config file path: {config_path}")
    return abs_path, abs_path.parent, name


def _validate_and_ensure_ancestors(
    parent: Path,
    *,
    create: bool,
    env: Mapping[str, str] | None = None,
) -> bool:
    """Validate every non-root ancestor component for symlinks/junctions.

    When ``create=True``, creates missing directories with mode ``0o700``.
    Returns True if ``parent`` exists after the check/creation, False otherwise.
    """
    raw_parent = str(parent)
    if _has_parent_traversal_segment(raw_parent):
        raise ValueError(
            f"Refusing config directory with '..' traversal segment: {parent} "
            "(pass --config with a resolved non-symlink path)"
        )
    abs_parent = Path(os.path.abspath(raw_parent))
    trusted = _trusted_system_ancestors(env)
    chain = list(reversed(abs_parent.parents)) + [abs_parent]

    for comp in chain:
        if comp.parent == comp:
            # Filesystem anchor (e.g. "/" or "C:\\").
            continue
        try:
            st = os.lstat(comp)
        except FileNotFoundError:
            if not create:
                return False
            try:
                os.mkdir(comp, 0o700)
            except FileExistsError:
                st_after = os.lstat(comp)
                if _is_symlink_or_junction(comp, st_after):
                    raise OSError(
                        f"Refusing symlink or junction config directory: {comp} "
                        "(pass --config with a resolved non-symlink path)"
                    )
                if not stat.S_ISDIR(st_after.st_mode):
                    raise OSError(f"Refusing non-directory config parent: {comp}")
            continue
        if comp in trusted:
            continue
        if _is_symlink_or_junction(comp, st):
            raise OSError(
                f"Refusing symlink or junction config directory: {comp} "
                "(pass --config with a resolved non-symlink path)"
            )
        if not stat.S_ISDIR(st.st_mode):
            raise OSError(f"Refusing non-directory config parent: {comp}")
    return True


def _ensure_parent_dir_nofollow(
    parent: Path, *, env: Mapping[str, str] | None = None
) -> None:
    """Create missing parent directories without crossing or targeting symlinks/junctions."""
    _validate_and_ensure_ancestors(parent, create=True, env=env)


def _read_bounded_fd(rfd: int, config_path: Path) -> bytes:
    """Read an already-opened regular config fd, enforcing S_ISREG and 1 MiB cap.

    Always takes ownership of ``rfd`` and closes it on every normal or error path.
    """
    rfh = None
    try:
        st_r = os.fstat(rfd)
        if not stat.S_ISREG(st_r.st_mode):
            raise OSError(f"Refusing non-regular config file: {config_path}")
        if st_r.st_size > _MAX_CONFIG_BYTES:
            raise ValueError(f"Existing config file is too large: {config_path}")
        rfh = os.fdopen(rfd, "rb")
    except BaseException:
        if rfh is None:
            try:
                os.close(rfd)
            except OSError:
                pass
        raise
    with rfh:
        data = rfh.read(_MAX_CONFIG_BYTES + 1)
    if len(data) > _MAX_CONFIG_BYTES:
        raise ValueError(f"Existing config file is too large: {config_path}")
    return data


def _assert_json_max_depth(
    obj: Any, path: Path, *, max_depth: int = _MAX_JSON_NESTING_DEPTH
) -> None:
    """Iteratively enforce a container nesting depth cap without recursion."""
    stack: list[tuple[Any, int]] = [(obj, 1)]
    while stack:
        cur, depth = stack.pop()
        if isinstance(cur, dict):
            if depth > max_depth:
                raise ValueError(
                    f"Existing config {path} contains invalid JSON: "
                    "maximum nesting depth exceeded"
                )
            next_depth = depth + 1
            for val in cur.values():
                if isinstance(val, (dict, list)):
                    stack.append((val, next_depth))
        elif isinstance(cur, list):
            if depth > max_depth:
                raise ValueError(
                    f"Existing config {path} contains invalid JSON: "
                    "maximum nesting depth exceeded"
                )
            next_depth = depth + 1
            for item in cur:
                if isinstance(item, (dict, list)):
                    stack.append((item, next_depth))


def _parse_existing_config_bytes(raw: bytes, path: Path) -> dict[str, Any]:
    if not raw.strip():
        return {"version": 1, "defaults": {}, "projects": {}}
    try:
        text = raw.removeprefix(b"\xef\xbb\xbf").decode("utf-8")
        parsed = json.loads(text)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(
            f"Existing config {path} contains invalid JSON: {_redact(str(exc), max_chars=200)}"
        ) from exc
    _assert_json_max_depth(parsed, path)
    if not isinstance(parsed, dict):
        raise ValueError(f"Existing config {path} must contain a JSON object")
    parsed.setdefault("version", 1)
    if "defaults" not in parsed or parsed["defaults"] is None:
        parsed["defaults"] = {}
    elif not isinstance(parsed["defaults"], dict):
        raise ValueError(f"Existing config {path} has non-object 'defaults'")
    if "projects" not in parsed or parsed["projects"] is None:
        parsed["projects"] = {}
    elif not isinstance(parsed["projects"], dict):
        raise ValueError(f"Existing config {path} has non-object 'projects'")
    return parsed


def _read_existing_config_safe(
    config_path: Path, *, env: Mapping[str, str] | None = None
) -> tuple[dict[str, Any], bool]:
    """Read and validate an existing config file without following symlinks or creating dirs."""
    abs_path, abs_parent, name = _normalize_safe_config_path(config_path, env=env)

    parent_exists = _validate_and_ensure_ancestors(abs_parent, create=False, env=env)
    if not parent_exists:
        return {"version": 1, "defaults": {}, "projects": {}}, False

    o_binary = getattr(os, "O_BINARY", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    # A FIFO swapped in after the stat check must not block open();
    # _read_bounded_fd then refuses it as non-regular.
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    trusted = _trusted_system_ancestors(env)

    if _supports_dir_fd_atomic():
        dir_flags = os.O_RDONLY | os.O_DIRECTORY | o_cloexec
        if abs_parent not in trusted:
            dir_flags |= os.O_NOFOLLOW
        try:
            dir_fd = os.open(str(abs_parent), dir_flags)
        except FileNotFoundError:
            return {"version": 1, "defaults": {}, "projects": {}}, False
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise OSError(
                    f"Refusing symlink or non-directory config parent: {abs_parent} "
                    "(pass --config with a resolved non-symlink path)"
                ) from exc
            raise
        try:
            try:
                st_leaf = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            except FileNotFoundError:
                return {"version": 1, "defaults": {}, "projects": {}}, False
            if stat.S_ISLNK(st_leaf.st_mode):
                raise OSError(f"Refusing symlink config file: {abs_path}")
            if not stat.S_ISREG(st_leaf.st_mode):
                raise OSError(f"Refusing non-regular config file: {abs_path}")
            rfd = os.open(
                name,
                os.O_RDONLY | os.O_NOFOLLOW | o_nonblock | o_binary | o_cloexec,
                dir_fd=dir_fd,
            )
            raw = _read_bounded_fd(rfd, abs_path)
            return _parse_existing_config_bytes(raw, abs_path), True
        finally:
            try:
                os.close(dir_fd)
            except OSError:
                pass

    try:
        st_leaf = os.lstat(abs_path)
    except FileNotFoundError:
        return {"version": 1, "defaults": {}, "projects": {}}, False
    if _is_symlink_or_junction(abs_path, st_leaf):
        raise OSError(f"Refusing symlink or junction config file: {abs_path}")
    if not stat.S_ISREG(st_leaf.st_mode):
        raise OSError(f"Refusing non-regular config file: {abs_path}")
    rfd = os.open(str(abs_path), os.O_RDONLY | o_nonblock | o_binary | o_cloexec)
    raw = _read_bounded_fd(rfd, abs_path)
    return _parse_existing_config_bytes(raw, abs_path), True


def _serialize_config_payload(data: Mapping[str, Any], path: Path) -> bytes:
    """Serialize config exactly as written, refusing output above the 1 MiB cap.

    Keys keep their existing order and new keys are appended, so a save never
    reorders the file. Which project rule applies never depends on key order:
    ``config._match_project_rule`` ranks equally specific rules by what they
    resolve to and then by spelling. The same cap applies when reading, so a
    write must never produce a file that the next read would refuse.
    """
    payload = (
        json.dumps(data, indent=2, sort_keys=False, ensure_ascii=False) + "\n"
    ).encode("utf-8")
    if len(payload) > _MAX_CONFIG_BYTES:
        raise ValueError(
            f"Refusing to write config larger than 1 MiB ({len(payload)} bytes): {path}"
        )
    return payload


# Entry fields that ``init`` reports back. Everything else in an entry (for
# example ``access_token_command``, ``http_endpoint``, ``tags``) may hold
# credentials or private values, so it is never echoed.
_PUBLIC_ENTRY_FIELDS = (
    "enabled",
    "dry_run",
    "gcp_project",
    "dataset",
    "table",
    "location",
    "agy_project",
    "privacy_mode",
    "auto_create_table",
    "partition_expiration_days",
)

# Entry fields that ``init`` itself sets or clears.
_INIT_MANAGED_FIELDS = frozenset({
    "enabled",
    "dry_run",
    "gcp_project",
    "dataset",
    "table",
    "location",
    "agy_project",
    "privacy_mode",
    "partition_expiration_days",
})


_PUBLIC_CONTAINER_MAX_ITEMS = 32


def _public_scalar(value: Any) -> tuple[bool, Any]:
    """Return ``(True, sanitized)`` for a JSON scalar, else ``(False, None)``."""
    if value is None or isinstance(value, (bool, int, float)):
        return True, value
    if isinstance(value, str):
        return True, _sanitize_text(_redact(value, max_chars=8192))
    return False, None


def _public_entry_value(value: Any) -> Any:
    ok, scalar = _public_scalar(value)
    if ok:
        return scalar
    # A small flat list or object (for example a hand-edited ``[30]``) is
    # echoed as JSON with every string sanitized; anything else is a bounded repr.
    if isinstance(value, list) and len(value) <= _PUBLIC_CONTAINER_MAX_ITEMS:
        items = [_public_scalar(item) for item in value]
        if all(item_ok for item_ok, _ in items):
            return [item for _, item in items]
    if isinstance(value, dict) and len(value) <= _PUBLIC_CONTAINER_MAX_ITEMS:
        pairs = [(_public_scalar(k), _public_scalar(v)) for k, v in value.items()]
        if all(
            key_ok and isinstance(key, str) and val_ok
            for (key_ok, key), (val_ok, _) in pairs
        ):
            return {key: val for (_, key), (_, val) in pairs}
    return _safe_repr(value, max_chars=256)


def _public_entry_view(entry: Mapping[str, Any] | None) -> dict[str, Any]:
    """Return only the allowlisted, sanitized fields of a config entry."""
    if not isinstance(entry, Mapping):
        return {}
    return {
        name: _public_entry_value(entry[name])
        for name in _PUBLIC_ENTRY_FIELDS
        if name in entry
    }


def _same_workspace_path(
    key: str, workspace: Path, env: Mapping[str, str]
) -> bool:
    """Return True if project rule ``key`` names ``workspace`` itself."""
    key_expanded = _expand_user_path(key, env)
    ws_expanded = _expand_user_path(str(workspace), env)
    if _has_unexpanded_tilde(key_expanded) or _has_unexpanded_tilde(ws_expanded):
        return False
    config_mod = _import_sibling("config")
    normalize = (
        getattr(config_mod, "_normalize_path", None) if config_mod is not None else None
    )
    try:
        if callable(normalize):
            key_norm = str(normalize(key, env))
            ws_norm = str(normalize(str(workspace), env))
        else:
            key_norm = os.path.normpath(os.path.abspath(key_expanded))
            ws_norm = os.path.normpath(os.path.abspath(ws_expanded))
        if _has_unexpanded_tilde(key_norm) or _has_unexpanded_tilde(ws_norm):
            return False
        if os.path.normcase(key_norm) == os.path.normcase(ws_norm):
            return True
        return os.path.normcase(os.path.realpath(key_norm)) == os.path.normcase(
            os.path.realpath(ws_norm)
        )
    except (OSError, ValueError, RuntimeError):
        return False


@dataclasses.dataclass(frozen=True)
class _ProjectRuleFloor:
    """What a project rule inherits when it leaves a setting out.

    ``workspace_override`` is the inherited allow_workspace_destination_override
    and ``workspace_gcp_project`` the project the workspace-local config would
    supply; together they decide whether that config can enable a rule.
    """

    enabled: bool = False
    dry_run: bool = False
    privacy_mode: str = "full"
    gcp_project: str = ""
    workspace_override: bool = False
    workspace_gcp_project: str = ""


def _project_rule_floor(
    data: Mapping[str, Any], env: Mapping[str, str], *, workspace: Path
) -> _ProjectRuleFloor:
    """Return what project rules for ``workspace`` inherit from ``data`` and ``env``.

    ``config.resolve_config`` ranks equally specific project rules by what they
    resolve to on top of the built-in values, the saved top-level
    ``allow_workspace_destination_override`` and ``defaults``, and the
    environment, so a rule that leaves ``enabled``, ``dry_run``, or
    ``privacy_mode`` out is ranked by the inherited value. Under
    ``BQAA_TRACE_ENABLED=true`` a project from the workspace-local config can
    enable such a rule, so the floor also carries that project, read as the
    resolver reads it. Matching with the same floor keeps ``init`` on the rule the
    hooks apply. ``data`` is passed to the resolver as it is, so a ``defaults``
    value that is not a dict is ignored here as the resolvers ignore it.
    ``BQAA_TRACE_ENABLED`` is left out: the resolver applies it only after
    choosing a rule, and ``_match_project_rule`` reads it from the environment it
    is given.
    """
    config_mod = _import_sibling("config")
    resolve = getattr(config_mod, "resolve_config", None) if config_mod is not None else None
    if not callable(resolve):
        return _ProjectRuleFloor()
    # Without a workspace neither project rules nor workspace-local config apply;
    # with global_config given, config_path is only a label and is never read.
    base = resolve(
        workspace_paths=None,
        cwd=None,
        env={key: value for key, value in env.items() if key != "BQAA_TRACE_ENABLED"},
        config_path=os.devnull,
        global_config={
            key: data[key]
            for key in ("allow_workspace_destination_override", "defaults")
            if key in data
        },
    )
    workspace_project = ""
    read_workspace = getattr(config_mod, "_read_workspace_config", None)
    project_of = getattr(config_mod, "_workspace_gcp_project", None)
    if callable(read_workspace) and callable(project_of):
        found = read_workspace(str(workspace), env)
        if found is not None:
            workspace_project = str(project_of(found[1]) or "")
    return _ProjectRuleFloor(
        enabled=bool(getattr(base, "enabled", False)),
        dry_run=bool(getattr(base, "dry_run", False)),
        privacy_mode=str(getattr(base, "privacy_mode", "full") or "full"),
        gcp_project=str(getattr(base, "gcp_project", "") or ""),
        workspace_override=bool(getattr(base, "allow_workspace_destination_override", False)),
        workspace_gcp_project=workspace_project,
    )


def _resolve_project_target(
    projects: Mapping[str, Any],
    workspace: Path,
    env: Mapping[str, str],
    *,
    base_enabled: bool = False,
    base_dry_run: bool = False,
    base_privacy_mode: str = "full",
    base_gcp_project: str = "",
    base_workspace_override: bool = False,
    workspace_gcp_project: str = "",
) -> tuple[str, str, str | None, dict[str, Any] | None]:
    """Find the project rule that ``init`` should update for ``workspace``.

    Returns ``(write_key, relation, matched_key, matched_entry)``. ``relation``
    is ``"exact"`` (a rule keyed by this path), ``"alias"`` (a rule naming the
    same directory differently, e.g. ``~/work/svc``; it is updated in place),
    ``"parent"`` (a broader prefix rule; a new entry is added), or ``"new"``.
    The ``base_*`` and ``workspace_gcp_project`` values come from
    ``_project_rule_floor``.
    """
    ws_key = str(workspace)
    config_mod = _import_sibling("config")
    matcher = (
        getattr(config_mod, "_match_project_rule", None)
        if config_mod is not None
        else None
    )
    if not callable(matcher):
        entry = projects.get(ws_key)
        if isinstance(entry, dict):
            return ws_key, "exact", ws_key, entry
        return ws_key, "new", None, None
    matched = matcher(
        projects,
        ws_key,
        env,
        base_enabled=base_enabled,
        base_dry_run=base_dry_run,
        base_privacy_mode=base_privacy_mode,
        base_gcp_project=base_gcp_project,
        base_workspace_override=base_workspace_override,
        workspace_gcp_project=workspace_gcp_project,
    )
    if matched is None:
        return ws_key, "new", None, None
    matched_key, matched_entry = matched
    if matched_key == ws_key:
        return ws_key, "exact", matched_key, matched_entry
    if _same_workspace_path(matched_key, workspace, env):
        return matched_key, "alias", matched_key, matched_entry
    return ws_key, "parent", matched_key, matched_entry


def _assert_project_entry_effective(
    projects: Mapping[str, Any],
    write_key: str,
    workspace: Path,
    env: Mapping[str, str],
    *,
    base_enabled: bool = False,
    base_dry_run: bool = False,
    base_privacy_mode: str = "full",
    base_gcp_project: str = "",
    base_workspace_override: bool = False,
    workspace_gcp_project: str = "",
) -> None:
    """Refuse a project entry that another rule would shadow once saved.

    The ``base_*`` and ``workspace_gcp_project`` values come from
    ``_project_rule_floor``.
    """
    config_mod = _import_sibling("config")
    matcher = (
        getattr(config_mod, "_match_project_rule", None)
        if config_mod is not None
        else None
    )
    if not callable(matcher):
        return
    matched = matcher(
        projects,
        str(workspace),
        env,
        base_enabled=base_enabled,
        base_dry_run=base_dry_run,
        base_privacy_mode=base_privacy_mode,
        base_gcp_project=base_gcp_project,
        base_workspace_override=base_workspace_override,
        workspace_gcp_project=workspace_gcp_project,
    )
    if matched is not None and matched[0] == write_key:
        return
    shadow = matched[0] if matched is not None else "<none>"
    raise ValueError(
        f"Refusing to write project entry {_safe_repr(write_key, 512)}: it would "
        f"be shadowed by project rule {_safe_repr(str(shadow), 512)} "
        "(edit or remove that rule in the config file; global defaults cannot "
        "override a project rule)"
    )


def _stored_init_defaults(
    existing_data: Mapping[str, Any],
    *,
    is_global: bool,
    matched_entry: Mapping[str, Any] | None,
) -> dict[str, str]:
    """Return the values already saved for this scope, ignoring the environment.

    Global scope reads ``defaults``. Project scope reads ``defaults`` overlaid
    by the project rule that currently applies to the workspace.
    """
    layers: list[Mapping[str, Any]] = []
    defaults = existing_data.get("defaults")
    if isinstance(defaults, Mapping):
        layers.append(defaults)
    if not is_global and isinstance(matched_entry, Mapping):
        layers.append(matched_entry)
    stored: dict[str, str] = {}
    for layer in layers:
        for name in ("gcp_project", "dataset", "table", "location", "agy_project"):
            raw = layer.get(name)
            if isinstance(raw, str) and raw.strip():
                stored[name] = raw.strip()
        saved_privacy, _ = _entry_privacy_mode(layer)
        if saved_privacy is not None:
            stored["privacy_mode"] = saved_privacy
    return stored


_RETENTION_ENV_WARNING_PREFIX = "Ignored BQAA_PARTITION_EXPIRATION_DAYS"


def _validate_effective_config(cfg: Any, *, destination: bool = True) -> None:
    """Fail closed when the effective config cannot be used as resolved.

    Raises ``ValueError`` for an invalid ``BQAA_PARTITION_EXPIRATION_DAYS``
    (which the hooks would silently ignore) and, when ``destination`` is set,
    for an invalid effective project, dataset, or table, for example from an
    environment variable that overrides a valid saved value.
    """
    for warning in list(getattr(cfg, "warnings", ()) or ()):
        text = str(warning)
        if text.startswith(_RETENTION_ENV_WARNING_PREFIX):
            raise ValueError(
                f"{_sanitize_text(_redact(text, max_chars=300))}; unset "
                "BQAA_PARTITION_EXPIRATION_DAYS or set a valid value before running init"
            )
    if not destination:
        return
    checks = (
        ("gcp_project", getattr(cfg, "gcp_project", ""), validate_gcp_project),
        ("dataset", getattr(cfg, "dataset", ""), validate_dataset_id),
        (
            "table",
            str(getattr(cfg, "table", "") or "").strip() or "agent_events",
            validate_table_id,
        ),
        (
            "location",
            str(getattr(cfg, "location", "") or "").strip() or "US",
            validate_location,
        ),
    )
    for name, value, validator in checks:
        try:
            validator(value if isinstance(value, str) else str(value or ""))
        except ValueError as exc:
            raise ValueError(
                f"Effective {name} (from environment or higher-precedence config) is "
                f"invalid: {_sanitize_text(_redact(str(exc), max_chars=400))}"
            ) from None


def _dry_run_state(value: Any) -> str:
    """Classify a saved ``dry_run`` value as ``on``, ``off``, ``unset``, or ``invalid``.

    Booleans and the spellings config.py accepts are ``on``/``off``; None and
    blank strings are ``unset``; anything else is ``invalid``, which config.py
    treats as true (it fails closed).
    """
    if value is None:
        return "unset"
    if isinstance(value, bool):
        return "on" if value else "off"
    if isinstance(value, str):
        low = value.strip().lower()
        if not low:
            return "unset"
        if low in _TRUTHY:
            return "on"
        if low in _FALSY:
            return "off"
    return "invalid"


def _relative_dir_settings(section: Mapping[str, Any]) -> list[str]:
    """Return which of ``spool_dir`` and ``state_dir`` config.py ignores as relative."""
    is_relative = getattr(_import_sibling("config"), "_is_relative_dir", None)
    if not callable(is_relative):
        return []
    return [
        name
        for name in ("spool_dir", "state_dir")
        if isinstance(section.get(name), str)
        and section[name].strip()
        and is_relative(section[name].strip())
    ]


def _merge_config_entry(
    data: dict[str, Any],
    *,
    workspace: Path,
    is_global: bool,
    gcp_project: str,
    dataset: str,
    table: str,
    agy_project: str,
    privacy_mode: str | None,
    partition_expiration_days: int | None,
    location: str | None = None,
    explicit_partition_expiration: bool = True,
    clear_partition_expiration: bool = False,
    clear_dry_run: bool = True,
    write_agy_project: bool | None = None,
    write_privacy_mode: bool = True,
    write_location: bool | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[str, str | None, dict[str, Any]]:
    """Merge init's fields into ``data`` in place.

    Returns ``(scope, project_key, section)``; ``project_key`` is None for the
    global scope. A project rule that already names this workspace, directly
    or through an alias such as ``~/work/svc``, is updated in place rather than
    duplicated. A new entry under a broader parent rule starts as a copy of
    that rule, so settings init does not manage (``access_token_command``,
    ``auto_create_table``, ``tags``, ...) keep applying to the workspace.
    With ``clear_dry_run``, a project entry drops its own ``dry_run: true``
    (including one copied from a parent rule); an explicit false or an
    unrecognized value stays, and global ``defaults`` always keep ``dry_run``
    because every workspace inherits them. Raises ``ValueError``, leaving
    ``data`` unchanged, if another rule would shadow the entry once saved, such
    as an entry that loses its tie with another key for the same directory once
    it drops ``dry_run: true``.
    """
    updates: dict[str, Any] = {
        "enabled": True,
        "gcp_project": gcp_project,
        "dataset": dataset,
        "table": table,
    }
    should_write_location = (
        (location is not None)
        if write_location is None
        else (write_location and location is not None)
    )
    if should_write_location and location is not None:
        updates["location"] = location
    if write_privacy_mode and privacy_mode is not None:
        updates["privacy_mode"] = privacy_mode
    should_write_agy = (not is_global) if write_agy_project is None else write_agy_project
    if should_write_agy:
        updates["agy_project"] = agy_project

    def _apply_updates(section: dict[str, Any], *, project_scope: bool) -> None:
        section.update(updates)
        if (
            clear_dry_run
            and project_scope
            and _dry_run_state(section.get("dry_run")) == "on"
        ):
            section.pop("dry_run", None)
        if partition_expiration_days is not None:
            section["partition_expiration_days"] = partition_expiration_days
        elif clear_partition_expiration or (
            explicit_partition_expiration and partition_expiration_days is None
        ):
            if project_scope:
                # Persist an explicit null at project scope. Project rules take
                # precedence over BQAA_PARTITION_EXPIRATION_DAYS and global
                # defaults, and the longest matching rule shadows broader parent
                # rules, so the null keeps all of them from re-enabling
                # retention for this workspace.
                section["partition_expiration_days"] = None
            else:
                section.pop("partition_expiration_days", None)

    if is_global:
        section = dict(data.get("defaults") or {})
        _apply_updates(section, project_scope=False)
        data["defaults"] = section
        return "global", None, section

    active_env = env if env is not None else os.environ
    projects = dict(data.get("projects") or {})
    floor = _project_rule_floor(data, active_env, workspace=workspace)
    write_key, relation, _matched_key, matched_entry = _resolve_project_target(
        projects,
        workspace,
        active_env,
        base_enabled=floor.enabled,
        base_dry_run=floor.dry_run,
        base_privacy_mode=floor.privacy_mode,
        base_gcp_project=floor.gcp_project,
        base_workspace_override=floor.workspace_override,
        workspace_gcp_project=floor.workspace_gcp_project,
    )
    if relation in ("exact", "alias") and isinstance(matched_entry, Mapping):
        section = dict(matched_entry)
    elif relation == "parent" and isinstance(matched_entry, Mapping):
        section = copy.deepcopy(dict(matched_entry))
        # Never copy an ignored (invalid) parent value into a new entry.
        for name in _relative_dir_settings(section):
            section.pop(name)
        if "partition_expiration_days" in section:
            _days, invalid = _parse_persisted_retention_value(
                section["partition_expiration_days"]
            )
            if invalid:
                section.pop("partition_expiration_days", None)
        # An unrecognized privacy_mode is saved as the mode it counts as: without
        # it, the new entry would be looser than the parent rule.
        section.pop("privacy_mode", None)
        parent_privacy, _ = _entry_privacy_mode(matched_entry)
        if parent_privacy is not None:
            section["privacy_mode"] = parent_privacy
    else:
        existing_entry = projects.get(write_key)
        section = dict(existing_entry) if isinstance(existing_entry, dict) else {}
    _apply_updates(section, project_scope=True)
    projects[write_key] = section
    _assert_project_entry_effective(
        projects,
        write_key,
        workspace,
        active_env,
        base_enabled=floor.enabled,
        base_dry_run=floor.dry_run,
        base_privacy_mode=floor.privacy_mode,
        base_gcp_project=floor.gcp_project,
        base_workspace_override=floor.workspace_override,
        workspace_gcp_project=floor.workspace_gcp_project,
    )
    data["projects"] = projects
    return "project", write_key, section


def write_init_config(
    config_path: Path,
    *,
    workspace: Path,
    is_global: bool,
    gcp_project: str,
    dataset: str,
    table: str,
    agy_project: str,
    privacy_mode: str | None,
    partition_expiration_days: int | None,
    location: str | None = None,
    explicit_partition_expiration: bool = True,
    clear_partition_expiration: bool = False,
    clear_dry_run: bool = True,
    write_agy_project: bool | None = None,
    write_privacy_mode: bool = True,
    write_location: bool | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[str, dict[str, Any], dict[str, Any]]:
    """Atomically merge and persist config with ``0600`` mode, refusing symlinks/junctions.

    ``privacy_mode`` is written only when ``write_privacy_mode`` is set and the
    value is not None. The serialized file must stay within the 1 MiB cap.
    Returns ``(scope, updated_entry, full_config_dict)``.
    """
    active_env = env if env is not None else os.environ
    abs_path, abs_parent, name = _normalize_safe_config_path(config_path, env=active_env)
    if not is_global:
        workspace = _require_resolved_workspace_path(workspace, env=active_env)

    _ensure_parent_dir_nofollow(abs_parent, env=active_env)

    o_binary = getattr(os, "O_BINARY", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    trusted = _trusted_system_ancestors(env)

    if _supports_dir_fd_atomic():
        dir_flags = os.O_RDONLY | os.O_DIRECTORY | o_cloexec
        if abs_parent not in trusted:
            dir_flags |= os.O_NOFOLLOW
        try:
            dir_fd = os.open(str(abs_parent), dir_flags)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise OSError(
                    f"Refusing symlink or non-directory config parent: {abs_parent} "
                    "(pass --config with a resolved non-symlink path)"
                ) from exc
            raise
        tmp_name: str | None = None
        wfd = -1
        try:
            existing_bytes = b""
            try:
                st_leaf = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            except FileNotFoundError:
                st_leaf = None
            if st_leaf is not None:
                if stat.S_ISLNK(st_leaf.st_mode):
                    raise OSError(f"Refusing symlink config file: {abs_path}")
                if not stat.S_ISREG(st_leaf.st_mode):
                    raise OSError(f"Refusing non-regular config file: {abs_path}")
                rfd = os.open(
                    name,
                    os.O_RDONLY | os.O_NOFOLLOW | o_nonblock | o_binary | o_cloexec,
                    dir_fd=dir_fd,
                )
                existing_bytes = _read_bounded_fd(rfd, abs_path)

            data = _parse_existing_config_bytes(existing_bytes, abs_path)
            scope, _key, entry = _merge_config_entry(
                data,
                workspace=workspace,
                is_global=is_global,
                gcp_project=gcp_project,
                dataset=dataset,
                table=table,
                location=location,
                agy_project=agy_project,
                privacy_mode=privacy_mode,
                partition_expiration_days=partition_expiration_days,
                explicit_partition_expiration=explicit_partition_expiration,
                clear_partition_expiration=clear_partition_expiration,
                clear_dry_run=clear_dry_run,
                write_agy_project=write_agy_project,
                write_privacy_mode=write_privacy_mode,
                write_location=write_location,
                env=env,
            )
            payload = _serialize_config_payload(data, abs_path)

            tmp_name = f".{name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
            wflags = (
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | os.O_NOFOLLOW
                | o_binary
                | o_cloexec
            )
            wfd = os.open(tmp_name, wflags, 0o600, dir_fd=dir_fd)
            with os.fdopen(wfd, "wb") as wfh:
                wfd = -1
                wfh.write(payload)
                wfh.flush()
                try:
                    os.fsync(wfh.fileno())
                except OSError:
                    pass
                if hasattr(os, "fchmod"):
                    try:
                        os.fchmod(wfh.fileno(), 0o600)
                    except OSError:
                        pass

            try:
                st_post = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            except FileNotFoundError:
                st_post = None
            if st_post is not None and (
                stat.S_ISLNK(st_post.st_mode) or not stat.S_ISREG(st_post.st_mode)
            ):
                raise OSError(f"Refusing symlink or non-regular config file: {abs_path}")

            os.rename(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            tmp_name = None
            _fsync_dir_best_effort(dir_fd=dir_fd)
            return scope, entry, data
        except BaseException:
            if wfd >= 0:
                try:
                    os.close(wfd)
                except OSError:
                    pass
            if tmp_name is not None:
                try:
                    os.unlink(tmp_name, dir_fd=dir_fd)
                except OSError:
                    pass
            raise
        finally:
            try:
                os.close(dir_fd)
            except OSError:
                pass

    # Non-POSIX (Windows) fallback with symlink/junction refusal and 1 MiB cap.
    if abs_parent in trusted:
        st_parent = os.stat(abs_parent)
        if not stat.S_ISDIR(st_parent.st_mode):
            raise OSError(f"Refusing non-directory config parent: {abs_parent}")
    else:
        st_parent = os.lstat(abs_parent)
        if _is_symlink_or_junction(abs_parent, st_parent) or not stat.S_ISDIR(st_parent.st_mode):
            raise OSError(
                f"Refusing symlink or non-directory config parent: {abs_parent} "
                "(pass --config with a resolved non-symlink path)"
            )

    existing_bytes = b""
    try:
        st_leaf = os.lstat(abs_path)
    except FileNotFoundError:
        st_leaf = None
    if st_leaf is not None:
        if _is_symlink_or_junction(abs_path, st_leaf):
            raise OSError(f"Refusing symlink or junction config file: {abs_path}")
        if not stat.S_ISREG(st_leaf.st_mode):
            raise OSError(f"Refusing non-regular config file: {abs_path}")
        rfd = os.open(str(abs_path), os.O_RDONLY | o_nonblock | o_binary | o_cloexec)
        existing_bytes = _read_bounded_fd(rfd, abs_path)

    data = _parse_existing_config_bytes(existing_bytes, abs_path)
    scope, _key, entry = _merge_config_entry(
        data,
        workspace=workspace,
        is_global=is_global,
        gcp_project=gcp_project,
        dataset=dataset,
        table=table,
        location=location,
        agy_project=agy_project,
        privacy_mode=privacy_mode,
        partition_expiration_days=partition_expiration_days,
        explicit_partition_expiration=explicit_partition_expiration,
        clear_partition_expiration=clear_partition_expiration,
        clear_dry_run=clear_dry_run,
        write_agy_project=write_agy_project,
        write_privacy_mode=write_privacy_mode,
        write_location=write_location,
        env=env,
    )
    payload = _serialize_config_payload(data, abs_path)

    tmp_path = abs_parent / f".{name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    wfd = os.open(
        str(tmp_path),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_binary | o_cloexec,
        0o600,
    )
    try:
        with os.fdopen(wfd, "wb") as wfh:
            wfd = -1
            wfh.write(payload)
            wfh.flush()
            try:
                os.fsync(wfh.fileno())
            except OSError:
                pass
            if hasattr(os, "fchmod"):
                try:
                    os.fchmod(wfh.fileno(), 0o600)
                except OSError:
                    pass
        try:
            st_post = os.lstat(abs_path)
        except FileNotFoundError:
            st_post = None
        if st_post is not None and (
            _is_symlink_or_junction(abs_path, st_post)
            or not stat.S_ISREG(st_post.st_mode)
        ):
            raise OSError(
                f"Refusing symlink, junction, or non-regular config file: {abs_path}"
            )
        os.replace(str(tmp_path), str(abs_path))
        _fsync_dir_best_effort(path=abs_parent)
        return scope, entry, data
    except BaseException:
        if wfd >= 0:
            try:
                os.close(wfd)
            except OSError:
                pass
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def _prompt_field(
    *,
    label: str,
    default: str | None,
    validator: Callable[[Any], Any],
    stdin: TextIO,
    prompt_out: TextIO,
) -> tuple[Any, bool]:
    """Prompt up to ``_MAX_PROMPT_ATTEMPTS`` times.

    Returns ``(validated_value, was_explicitly_entered)``.
    """
    safe_default = (
        _sanitize_text(_redact(default, max_chars=256))
        if default not in (None, "")
        else ""
    )
    suffix = f" [{safe_default}]" if safe_default else ""
    for attempt in range(_MAX_PROMPT_ATTEMPTS):
        prompt_out.write(f"{label}{suffix}: ")
        prompt_out.flush()
        line = stdin.readline()
        if line == "":
            raise ValueError(
                f"EOF while prompting for {label} (pass --non-interactive to accept defaults)"
            )
        raw = line.strip()
        explicit = bool(raw)
        candidate = raw if raw else (default if default is not None else "")
        try:
            return validator(candidate), explicit
        except ValueError as exc:
            if attempt + 1 >= _MAX_PROMPT_ATTEMPTS:
                raise
            safe_err = _sanitize_text(_redact(str(exc), max_chars=300))
            prompt_out.write(f"  invalid input: {safe_err}\n")
            prompt_out.flush()
    raise ValueError(f"Exhausted prompt attempts for {label}")


def build_smoke_event_row(
    cfg: Any,
    *,
    agy_project: str,
    privacy_mode: str,
) -> dict[str, Any]:
    """Build a sanitized 17-column ``agent_events`` v2 synthetic smoke row."""
    schema_mod = _import_sibling("schema")
    session_id = f"bqaa-init-smoke-{uuid.uuid4().hex[:12]}"
    invocation_id = f"smoke-{uuid.uuid4().hex[:12]}"
    event_id = f"smoke-{uuid.uuid4().hex[:24]}"
    attrs: dict[str, Any] = {
        "smoke": True,
        "synthetic": True,
        "source": "bqaa_agy_init",
        "agy_project": agy_project,
    }
    if schema_mod is not None and callable(getattr(schema_mod, "make_row", None)):
        return dict(
            schema_mod.make_row(
                event_type="AGENT_STARTING",
                agent=agy_project,
                session_id=session_id,
                invocation_id=invocation_id,
                event_id=event_id,
                content={"text": "bqaa init synthetic smoke event"},
                attributes=attrs,
                status="OK",
                privacy_mode=privacy_mode,
                writer_mode="init-smoke",
                cfg=cfg,
            )
        )
    from datetime import datetime, timezone  # noqa: PLC0415

    now_iso = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    content_col = (
        None
        if privacy_mode == "metadata_only"
        else json.dumps({"text": "bqaa init synthetic smoke event"}, separators=(",", ":"))
    )
    return {
        "timestamp": now_iso,
        "event_id": event_id,
        "event_type": "AGENT_STARTING",
        "agent": agy_project,
        "session_id": session_id,
        "invocation_id": invocation_id,
        "user_id": getattr(cfg, "user_id", None) or None,
        "trace_id": None,
        "span_id": None,
        "parent_span_id": None,
        "content": content_col,
        "content_parts": [],
        "attributes": json.dumps(attrs, separators=(",", ":")),
        "latency_ms": None,
        "status": "OK",
        "error_message": None,
        "is_truncated": False,
    }


def _invalid_enabled_warnings(cfg: Any) -> list[str]:
    """The warnings about an unrecognized ``enabled`` in ``cfg``, as ``doctor`` finds them."""
    find = getattr(_import_sibling("bqaa_agy"), "_invalid_enabled_warnings", None)
    return list(find(cfg)) if callable(find) else []


def _run_doctor_checks(
    *,
    cfg: Any,
    plugin_root: Path,
    gcp_project: str,
    dataset: str,
    table: str,
    live: bool,
    env: Mapping[str, str],
    plugin_data_info: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    def _record(
        name: str,
        ok: bool,
        detail: str,
        *,
        advisory: bool = False,
        redact_detail: bool = True,
    ) -> None:
        safe_detail = _redact(detail, max_chars=500) if redact_detail else detail[:500]
        checks.append({
            "name": name,
            "ok": bool(ok),
            "advisory": bool(advisory),
            "detail": _sanitize_text(safe_detail),
        })

    cli_mod = _import_sibling("bqaa_agy")
    spool_mod = _import_sibling("spool")
    bq_rest = _import_sibling("bigquery_rest")

    _record(
        "python_version",
        sys.version_info >= (3, 9),
        f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        redact_detail=False,
    )

    if cli_mod is not None and callable(getattr(cli_mod, "_check_plugin_manifest", None)):
        m_ok, m_detail = cli_mod._check_plugin_manifest(plugin_root)
        _record("plugin_manifest", m_ok, m_detail)
    else:
        _record("plugin_manifest", False, "plugin manifest validator unavailable")

    if cli_mod is not None and callable(getattr(cli_mod, "_check_hooks_json", None)):
        h_ok, h_detail = cli_mod._check_hooks_json(plugin_root)
        _record("hooks_config", h_ok, h_detail)
    else:
        _record("hooks_config", False, "hooks.json validator unavailable")

    cfg_enabled = bool(getattr(cfg, "enabled", False))
    agy_project = str(getattr(cfg, "agy_project", "") or "")
    invalid_enabled = _invalid_enabled_warnings(cfg)
    if invalid_enabled:
        # Same check as `doctor`, which would fail on the config init just saved.
        _record("enabled", False, "; ".join(invalid_enabled), advisory=not cfg_enabled)
    if cfg_enabled and (not gcp_project or not dataset):
        _record(
            "config_resolution",
            False,
            "logging is enabled but gcp_project or dataset is empty",
            redact_detail=False,
        )
    elif not gcp_project or not dataset:
        missing = [
            name
            for name, val in (("gcp_project", gcp_project), ("dataset", dataset))
            if not val
        ]
        missing_text = " and ".join(missing)
        verb = "are" if len(missing) > 1 else "is"
        _record(
            "config_resolution",
            False,
            f"enabled={cfg_enabled}, agy_project={agy_project}, "
            f"dest={gcp_project or '<unset>'}.{dataset or '<unset>'}.{table} "
            f"(tracing is disabled; {missing_text} {verb} unset)",
            advisory=True,
            redact_detail=True,
        )
    else:
        _record(
            "config_resolution",
            True,
            f"enabled={cfg_enabled}, agy_project={agy_project}, "
            f"dest={gcp_project or '<unset>'}.{dataset or '<unset>'}.{table}",
            redact_detail=True,
        )

    info = plugin_data_info if isinstance(plugin_data_info, Mapping) else {}
    raw_candidates = [str(c) for c in (info.get("candidates") or ()) if c]
    if len(raw_candidates) > 1:
        # Same advisory as `doctor`: hooks may spool to a different directory.
        term_sanitize = (
            getattr(cli_mod, "_sanitize_terminal_text", None)
            if cli_mod is not None
            else None
        )
        if not callable(term_sanitize):
            term_sanitize = _sanitize_text
        selected_safe = term_sanitize(str(info.get("path") or ""))
        candidates_safe = ", ".join(term_sanitize(c) for c in raw_candidates)
        spool_explicit_fn = (
            getattr(cli_mod, "_spool_root_is_explicit", None)
            if cli_mod is not None
            else None
        )
        spool_explicit = bool(spool_explicit_fn(cfg)) if callable(spool_explicit_fn) else False
        if spool_explicit:
            adv_detail = (
                f"Multiple host plugin data directories found ({len(raw_candidates)}); "
                f"selected {selected_safe} (candidates: {candidates_safe}), "
                "but spool is set by spool_dir or BQAA_SPOOL_DIR"
            )
        else:
            adv_detail = (
                f"Multiple host plugin data directories found ({len(raw_candidates)}); "
                f"selected {selected_safe} (candidates: {candidates_safe}). "
                "Pass --plugin-data, set PLUGIN_DATA, or set spool_dir / BQAA_SPOOL_DIR"
            )
        _record("plugin_data_discovery", False, adv_detail, advisory=True)

    # As in `doctor`; the directories used instead are checked next.
    relative_dirs = list(getattr(cfg, "relative_dir_warnings", None) or [])
    if relative_dirs:
        _record("data_dirs", False, "; ".join(relative_dirs), redact_detail=False)

    if spool_mod is not None and callable(getattr(spool_mod, "check_dir_security", None)):
        spool_root = spool_mod._spool_root(cfg)
        dest_dir = spool_mod.destination_dir(cfg)
        sp_ok, sp_msg = spool_mod.check_dir_security(spool_root)
        if not sp_ok:
            _record("spool_permissions", False, f"{spool_root}: {sp_msg}")
        else:
            d_ok, d_msg = spool_mod.check_dir_security(dest_dir, root_boundary=spool_root)
            _record("spool_permissions", d_ok, f"{dest_dir}: {d_msg}")
        state_dir_raw = str(getattr(cfg, "state_dir", "") or "").strip()
        if state_dir_raw:
            state_dir_expanded = _expand_user_path(state_dir_raw, env)
            if _has_unexpanded_tilde(state_dir_expanded):
                _record(
                    "state_permissions",
                    False,
                    f"{state_dir_raw}: cannot resolve home directory",
                )
            else:
                st_ok, st_msg = spool_mod.check_dir_security(
                    Path(state_dir_expanded)
                )
                _record("state_permissions", st_ok, f"{state_dir_raw}: {st_msg}")

    live_result: dict[str, Any] | None = None
    if live:
        if not gcp_project or not dataset:
            _record(
                "live_bigquery",
                False,
                "cannot run live check without gcp_project and dataset configured",
                redact_detail=False,
            )
        elif bq_rest is None:
            _record("live_bigquery", False, "bigquery_rest module unavailable", redact_detail=False)
        else:
            client = bq_rest.BigQueryRestClient.from_config(cfg, env=env)
            res = client.check_access(gcp_project, dataset, table)
            live_result = dict(res)
            auto_create = bool(getattr(cfg, "auto_create_table", True))
            live_ok = (
                bool(res.get("token_ok"))
                and bool(res.get("dataset_exists"))
                and (bool(res.get("table_exists")) or auto_create)
                and not res.get("error")
            )
            detail = (
                f"token_ok={bool(res.get('token_ok'))} "
                f"dataset_exists={bool(res.get('dataset_exists'))} "
                f"table_exists={bool(res.get('table_exists'))}"
            )
            if res.get("error"):
                detail = f"{detail} error={_redact(str(res['error']), max_chars=400)}"
            _record("live_bigquery", live_ok, detail, redact_detail=False)
    else:
        has_token_env = bool((env.get("BQAA_ACCESS_TOKEN") or "").strip())
        raw_token_cmd = getattr(cfg, "access_token_command", None)
        token_cmd: list[str] = []
        token_cmd_malformed = bool(getattr(cfg, "access_token_command_malformed", False))
        if cli_mod is not None and callable(getattr(cli_mod, "_split_command_parts", None)):
            parsed_cmd, parsed_malformed = cli_mod._split_command_parts(raw_token_cmd)
            if parsed_malformed:
                token_cmd_malformed = True
            else:
                token_cmd = list(parsed_cmd)
        elif isinstance(raw_token_cmd, list):
            token_cmd = [str(x) for x in raw_token_cmd if isinstance(x, str) and x]
        if token_cmd_malformed:
            token_cmd = []

        search_path = env.get("PATH")
        has_cmd = bool(token_cmd) and shutil.which(token_cmd[0], path=search_path) is not None
        has_adc = False
        adc_note = ""
        if bq_rest is not None and callable(getattr(bq_rest, "_find_adc_path", None)):
            adc_path = bq_rest._find_adc_path(env)
            if cli_mod is not None and callable(getattr(cli_mod, "_inspect_adc_file", None)):
                has_adc, adc_note = cli_mod._inspect_adc_file(adc_path)
            else:
                has_adc = bool(adc_path is not None and adc_path.is_file())
        has_gcloud = shutil.which("gcloud", path=search_path) is not None

        if has_token_env:
            cred_ok = True
        elif token_cmd_malformed:
            cred_ok = False
        elif token_cmd:
            cred_ok = has_cmd
        else:
            cred_ok = has_adc or has_gcloud

        cred_detail = (
            f"bqaa_env_set={has_token_env} cmd={has_cmd} adc={has_adc} gcloud={has_gcloud}"
        )
        if token_cmd_malformed:
            cred_detail += " (access_token_command has invalid shell quoting)"
        elif token_cmd and not has_cmd:
            cred_detail += " (access_token_command executable not found)"
        elif not has_token_env and not token_cmd and adc_note:
            cred_detail += f" ({_redact(adc_note, max_chars=200)})"
        _record(
            "credentials_detected",
            cred_ok,
            cred_detail,
            advisory=not cfg_enabled,
            redact_detail=False,
        )

    overall_ok = all(c["ok"] or c["advisory"] for c in checks)
    return {
        "ok": overall_ok,
        "live": live,
        "live_skipped": not live,
        "table_exists": (
            bool(live_result.get("table_exists"))
            if isinstance(live_result, dict)
            else None
        ),
        "checks": checks,
    }


def run_smoke_round_trip(
    *,
    cfg: Any,
    gcp_project: str,
    dataset: str,
    table: str,
    agy_project: str,
    privacy_mode: str,
    dry_run: bool,
    table_exists: bool | None = None,
    env: Mapping[str, str] | None = None,
    max_post_create_retries: int = 4,
    retry_base_delay_s: float = 0.5,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Send (or dry-run build) a synthetic ``AGENT_STARTING`` smoke row and verify insertAll ack.

    Retries bounded post-create HTTP 404 responses with short exponential backoff
    to tolerate BigQuery streaming metadata propagation lag on newly created tables.
    ``table_created`` is True only when this run's ``tables.insert`` returned 2xx;
    an HTTP 409 (the table already exists) leaves it False.
    """
    row = build_smoke_event_row(
        cfg, agy_project=agy_project, privacy_mode=privacy_mode
    )
    eff_dry_run = bool(dry_run or getattr(cfg, "dry_run", False))
    if eff_dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "sent": False,
            "table_created": False,
            "event_id": row["event_id"],
            "event_type": row["event_type"],
        }

    bq_rest = _import_sibling("bigquery_rest")
    if bq_rest is None:
        return {
            "ok": False,
            "dry_run": False,
            "sent": False,
            "table_created": False,
            "error": "bigquery_rest module unavailable",
            "event_id": row["event_id"],
            "event_type": row["event_type"],
        }

    active_env = env if env is not None else os.environ
    client = bq_rest.BigQueryRestClient.from_config(cfg, env=active_env)
    auto_create = bool(getattr(cfg, "auto_create_table", True))
    exp_days = getattr(cfg, "partition_expiration_days", None)

    # ``table_ensured``: a create call succeeded (2xx or 409), so later attempts
    # must not POST /tables again and table 404s are treated as propagation lag.
    # ``table_created``: this run actually created the table (2xx only).
    table_ensured = False
    table_created = False
    if table_exists is False and auto_create:
        create_outcome = client.ensure_table(
            gcp_project,
            dataset,
            table,
            partition_expiration_days=exp_days,
        )
        if create_outcome.kind != "ok":
            return {
                "ok": False,
                "dry_run": False,
                "sent": False,
                "table_created": False,
                "kind": create_outcome.kind,
                "status_code": create_outcome.status_code,
                "error": _sanitize_text(
                    _redact(
                        create_outcome.message
                        or f"table creation failed ({create_outcome.kind})",
                        max_chars=500,
                    )
                ),
                "event_id": row["event_id"],
                "event_type": row["event_type"],
            }
        table_ensured = True
        table_created = bool(getattr(create_outcome, "table_created", False))

    max_retries = max(0, int(max_post_create_retries))
    outcome: Any = None
    attempts = 0
    for attempt in range(max_retries + 1):
        attempts = attempt + 1
        allow_auto_create_on_insert = bool(
            auto_create and not table_ensured and attempt == 0
        )
        outcome = client.insert_rows(
            gcp_project,
            dataset,
            table,
            [row],
            auto_create_table=allow_auto_create_on_insert,
            partition_expiration_days=exp_days,
        )
        if getattr(outcome, "table_created", False):
            table_ensured = True
            table_created = True
        if outcome.kind == "ok":
            return {
                "ok": True,
                "dry_run": False,
                "sent": True,
                "table_created": table_created,
                "attempts": attempts,
                "status_code": outcome.status_code,
                "event_id": row["event_id"],
                "event_type": row["event_type"],
            }
        # If insert_rows created (or found) the table on attempt 0 and hit
        # immediate post-create streaming lag, it returns kind="retry",
        # status_code=404. Mark the table ensured so backoff retries skip a
        # redundant POST /tables while still retrying non-dataset table 404s.
        if (
            allow_auto_create_on_insert
            and outcome.kind == "retry"
            and outcome.status_code == 404
            and not getattr(outcome, "dataset_missing", False)
        ):
            table_ensured = True
        is_post_create_table_404 = (
            table_ensured
            and outcome.status_code == 404
            and not getattr(outcome, "dataset_missing", False)
            and outcome.kind in ("retry", "rejected")
        )
        if is_post_create_table_404 and attempt < max_retries:
            delay = min(max(0.0, float(retry_base_delay_s)) * (2 ** attempt), 4.0)
            sleep_fn(delay)
            continue
        break

    return {
        "ok": False,
        "dry_run": False,
        "sent": False,
        "table_created": table_created,
        "attempts": attempts,
        "kind": outcome.kind if outcome is not None else "retry",
        "status_code": outcome.status_code if outcome is not None else None,
        "error": _sanitize_text(
            _redact(
                (outcome.message if outcome is not None else "")
                or f"smoke insert failed ({outcome.kind if outcome is not None else 'unknown'})",
                max_chars=500,
            )
        ),
        "event_id": row["event_id"],
        "event_type": row["event_type"],
    }


def _build_planned_config(
    base_cfg: Any,
    *,
    gcp_project: str,
    dataset: str,
    table: str,
    location: str = "US",
    agy_project: str,
    privacy_mode: str,
    partition_expiration_days: int | None,
    dry_run: bool,
) -> Any:
    """Fallback planned config builder when ``config.resolve_config`` is unavailable."""
    if base_cfg is not None and dataclasses.is_dataclass(base_cfg):
        kwargs: dict[str, Any] = {
            "enabled": True,
            "gcp_project": gcp_project,
            "dataset": dataset,
            "table": table,
            "agy_project": agy_project,
            "privacy_mode": privacy_mode,
            "dry_run": bool(dry_run or getattr(base_cfg, "dry_run", False)),
        }
        field_names = {f.name for f in dataclasses.fields(base_cfg)}
        if "location" in field_names:
            kwargs["location"] = location
        if "partition_expiration_days" in field_names:
            kwargs["partition_expiration_days"] = partition_expiration_days
        return dataclasses.replace(base_cfg, **kwargs)

    @dataclasses.dataclass
    class _PlannedConfig:
        enabled: bool = True
        dry_run: bool = False
        agy_project: str = "antigravity"
        gcp_project: str = ""
        dataset: str = "agent_analytics"
        table: str = "agent_events"
        location: str = "US"
        privacy_mode: str = "full"
        auto_create_table: bool = True
        partition_expiration_days: int | None = None
        tags: dict[str, str] = dataclasses.field(default_factory=dict)
        user_id: str = ""
        max_row_bytes: int = 512 * 1024
        http_timeout_s: float = 15.0
        access_token_command: list[str] = dataclasses.field(default_factory=list)
        access_token_command_malformed: bool = False
        spool_dir: str = ""
        state_dir: str = ""
        source_chain: list[str] = dataclasses.field(default_factory=list)
        warnings: list[str] = dataclasses.field(default_factory=list)

    return _PlannedConfig(
        enabled=True,
        dry_run=dry_run,
        agy_project=agy_project,
        gcp_project=gcp_project,
        dataset=dataset,
        table=table,
        location=location,
        privacy_mode=privacy_mode,
        partition_expiration_days=partition_expiration_days,
    )


def _parse_persisted_retention_value(val: Any) -> tuple[int | None, bool]:
    """Parse a persisted ``partition_expiration_days`` value into ``(days, invalid)``.

    Delegates to ``config.parse_partition_expiration_days(..., allow_none=True)``
    with a bounded ASCII stdlib fallback so invalid values and oversized digit
    strings are distinguished from explicit ``null``/blank clears without raising.
    """
    config_mod = _import_sibling("config")
    parser = (
        getattr(config_mod, "parse_partition_expiration_days", None)
        if config_mod is not None
        else None
    )
    if callable(parser):
        days, invalid = parser(val, allow_none=True)
        return days, bool(invalid)

    if val is None:
        return None, False
    if isinstance(val, bool):
        return None, True
    if isinstance(val, int):
        if MIN_PARTITION_EXPIRATION_DAYS <= val <= MAX_PARTITION_EXPIRATION_DAYS:
            return val, False
        return None, True
    if isinstance(val, str):
        cleaned = val.strip()
        if not cleaned:
            return None, False
        if len(cleaned) <= 10 and cleaned.isascii() and cleaned.isdigit():
            parsed = int(cleaned)
            if MIN_PARTITION_EXPIRATION_DAYS <= parsed <= MAX_PARTITION_EXPIRATION_DAYS:
                return parsed, False
        return None, True
    return None, True


def _extract_persisted_retention(
    existing_data: Mapping[str, Any],
    *,
    workspace: Path,
    is_global: bool,
    env: Mapping[str, str] | None = None,
) -> tuple[int | None, str, bool, str | None]:
    """Inspect existing on-disk config for persisted ``partition_expiration_days``.

    Returns ``(persisted_value, target_state, inherited_from_defaults, invalid_source)``
    where ``target_state`` is one of ``"valid_int"``, ``"explicit_null"``,
    ``"invalid_exact"``, or ``"absent"`` and ``invalid_source`` is ``"defaults"``,
    ``"project"``, ``"parent_project"``, or ``None``.
    """
    defaults = existing_data.get("defaults")
    defaults_dict = defaults if isinstance(defaults, Mapping) else {}
    projects = existing_data.get("projects")
    projects_dict = projects if isinstance(projects, Mapping) else {}

    if is_global:
        if "partition_expiration_days" in defaults_dict:
            val, invalid = _parse_persisted_retention_value(
                defaults_dict.get("partition_expiration_days")
            )
            if invalid:
                return None, "invalid_exact", False, "defaults"
            if val is not None:
                return val, "valid_int", False, None
            return None, "explicit_null", False, None
        return None, "absent", False, None

    def _defaults_fallback(
        target_state: str, invalid_source: str | None
    ) -> tuple[int | None, str, bool, str | None]:
        if "partition_expiration_days" in defaults_dict:
            d_val, d_invalid = _parse_persisted_retention_value(
                defaults_dict.get("partition_expiration_days")
            )
            if not d_invalid and d_val is not None:
                return d_val, target_state, True, invalid_source
            if d_invalid and invalid_source is None:
                return None, target_state, False, "defaults"
        return None, target_state, False, invalid_source

    # The entry init will update is the rule that applies to this workspace once
    # saved: the exact key, an alias of the same directory (both updated in
    # place), or a broader parent rule that a new child entry copies.
    active_env = env if env is not None else os.environ
    floor = _project_rule_floor(existing_data, active_env, workspace=workspace)
    _write_key, relation, _matched_key, matched_entry = _resolve_project_target(
        projects_dict,
        workspace,
        active_env,
        base_enabled=floor.enabled,
        base_dry_run=floor.dry_run,
        base_privacy_mode=floor.privacy_mode,
        base_gcp_project=floor.gcp_project,
        base_workspace_override=floor.workspace_override,
        workspace_gcp_project=floor.workspace_gcp_project,
    )
    has_value = (
        isinstance(matched_entry, Mapping)
        and "partition_expiration_days" in matched_entry
    )
    if relation in ("exact", "alias") and has_value:
        val, invalid = _parse_persisted_retention_value(
            matched_entry.get("partition_expiration_days")
        )
        if invalid:
            return _defaults_fallback("invalid_exact", "project")
        if val is not None:
            return val, "valid_int", False, None
        return None, "explicit_null", False, None

    # Preserve valid retention (or explicit null) from an active parent prefix
    # rule so creating a more-specific child entry does not silently drop it.
    # Invalid values in a parent rule are ignored (falling through to lower layers).
    invalid_source: str | None = None
    if relation == "parent" and has_value:
        val, invalid = _parse_persisted_retention_value(
            matched_entry.get("partition_expiration_days")
        )
        if invalid:
            invalid_source = "parent_project"
        elif val is not None:
            return val, "valid_int", False, None
        else:
            return None, "explicit_null", False, None

    return _defaults_fallback("absent", invalid_source)


def _collect_override_warnings(
    *,
    scope: str,
    written_project: str,
    written_dataset: str,
    written_table: str,
    written_location: str | None = None,
    written_agy: str,
    written_agy_explicit: bool = False,
    written_privacy: str | None,
    written_exp: int | None,
    written_exp_explicit: bool,
    resolved_cfg: Any,
) -> list[str]:
    # First, as one may be why telemetry is off.
    warnings = _invalid_enabled_warnings(resolved_cfg)
    scope_label = "written global default" if scope == "global" else "written project entry"

    eff_enabled = bool(getattr(resolved_cfg, "enabled", True))
    eff_project = str(getattr(resolved_cfg, "gcp_project", "") or "")
    eff_dataset = str(getattr(resolved_cfg, "dataset", "") or "")
    eff_table = str(getattr(resolved_cfg, "table", "agent_events") or "agent_events")
    eff_location = str(getattr(resolved_cfg, "location", "US") or "US")
    eff_agy = str(getattr(resolved_cfg, "agy_project", "") or "")
    eff_privacy = str(getattr(resolved_cfg, "privacy_mode", "full") or "full")
    eff_exp = getattr(resolved_cfg, "partition_expiration_days", None)
    source_chain = list(getattr(resolved_cfg, "source_chain", ()) or ())

    safe_eff_project = _sanitize_text(_redact(eff_project, max_chars=256))
    safe_eff_dataset = _sanitize_text(_redact(eff_dataset, max_chars=256))
    safe_eff_table = _sanitize_text(_redact(eff_table, max_chars=256))
    safe_eff_location = _sanitize_text(_redact(eff_location, max_chars=256))
    safe_eff_agy = _sanitize_text(_redact(eff_agy, max_chars=256))
    safe_eff_privacy = _sanitize_text(_redact(eff_privacy, max_chars=256))

    if not eff_enabled:
        if "env:kill_switch" in source_chain:
            warnings.append(
                "Telemetry is currently disabled by BQAA_TRACE_ENABLED (set to false or "
                "to an unrecognized value); live smoke delivery skipped."
            )
        elif any(str(s).startswith("workspace:") for s in source_chain):
            warnings.append(
                "Telemetry is currently disabled by workspace-local config; "
                "live smoke delivery skipped."
            )
        else:
            warnings.append(
                "Telemetry resolved to enabled=false; live smoke delivery skipped."
            )

    if eff_project != written_project:
        warnings.append(
            f"Effective gcp_project is {safe_eff_project!r}, overriding {scope_label} "
            f"{written_project!r} (via environment or higher-precedence config)."
        )
    if eff_dataset != written_dataset:
        warnings.append(
            f"Effective dataset is {safe_eff_dataset!r}, overriding {scope_label} "
            f"{written_dataset!r} (via environment or higher-precedence config)."
        )
    if eff_table != written_table:
        warnings.append(
            f"Effective table is {safe_eff_table!r}, overriding {scope_label} "
            f"{written_table!r} (via environment or higher-precedence config)."
        )
    if written_location is not None and eff_location != written_location:
        warnings.append(
            f"Effective location is {safe_eff_location!r}, overriding {scope_label} "
            f"{written_location!r} (via environment or higher-precedence config)."
        )
    # The hooks record a cleaned label, so compare against that form.
    if (scope != "global" or written_agy_explicit) and eff_agy != _clean_agy_project(
        written_agy
    ):
        override_src = (
            "environment or workspace-local config"
            if scope == "global"
            else "workspace-local config"
        )
        warnings.append(
            f"Effective agy_project is {safe_eff_agy!r}, overriding {scope_label} "
            f"{_safe_repr(written_agy, 128)} (via {override_src})."
        )
    if written_privacy is not None and eff_privacy != written_privacy:
        warnings.append(
            f"Effective privacy_mode is {safe_eff_privacy!r}, overriding {scope_label} "
            f"{written_privacy!r} (via environment or workspace-local tighten-only policy)."
        )
    if eff_exp != written_exp and (written_exp_explicit or eff_exp is not None):
        warnings.append(
            f"Effective partition_expiration_days is {eff_exp!r}, overriding {scope_label} "
            f"{written_exp!r} (via environment or higher-precedence config)."
        )
    return warnings


def _entry_location(section: Any) -> str | None:
    """Return the non-blank ``location`` saved in ``section``, else None."""
    raw = section.get("location") if isinstance(section, Mapping) else None
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    return None


def _entry_privacy_mode(section: Any) -> tuple[str | None, bool]:
    """Return the ``privacy_mode`` saved in ``section``, if any, and whether it is malformed.

    None and blank strings count as unset. A malformed value counts as
    ``metadata_only``, as in config.py, which fails closed.
    """
    raw = section.get("privacy_mode") if isinstance(section, Mapping) else None
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return None, False
    try:
        return validate_privacy_mode(raw), False
    except ValueError:
        return "metadata_only", True


def _clean_agy_project(raw: str) -> str:
    """Return the label the hooks record for an ``agy_project`` value."""
    config_mod = _import_sibling("config")
    sanitize = (
        getattr(config_mod, "_sanitize_agy_project", None) if config_mod is not None else None
    )
    if callable(sanitize):
        return str(sanitize(raw))
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", raw.strip()).strip("-")
    return cleaned[:128] if cleaned else "antigravity"


def _preserved_agy_label(raw: Any) -> str | None:
    """Return a saved ``agy_project`` label that init keeps as written, else None.

    The hooks accept any label and record its cleaned form, so a saved label
    is kept even when it would fail the strict check for new input. A blank
    label, one that cleans to nothing, and the generic ``antigravity`` label
    are not kept; the workspace folder name is used instead.
    """
    if not isinstance(raw, str):
        return None
    stripped = raw.strip()
    if not stripped or _clean_agy_project(stripped) == "antigravity":
        return None
    return stripped


def _saved_dry_run_plan(
    *,
    is_global: bool,
    relation: str,
    matched_key: str | None,
    matched_entry: Mapping[str, Any] | None,
    defaults: Any,
) -> tuple[str, str, Any] | None:
    """Describe what saving does with a ``dry_run`` value in the rule init updates.

    Returns ``(action, where, raw)``, or None when there is nothing to report.
    ``action`` is ``keep`` (global defaults keep ``dry_run: true``), ``clear``
    (the workspace's own entry drops it), ``skip_copy`` (a new entry does not
    copy it from a parent rule), ``keep_invalid`` (an unrecognized value
    stays), or ``copy_invalid`` (a new entry copies an unrecognized value from
    a parent rule).
    """
    section: Any
    if is_global:
        section = defaults
        where = 'global "defaults"'
    elif relation in ("exact", "alias", "parent") and matched_key is not None:
        section = matched_entry
        kind = "parent project rule" if relation == "parent" else "project entry"
        where = f"{kind} {_safe_repr(str(matched_key), 128)}"
    else:
        return None
    if not isinstance(section, Mapping) or "dry_run" not in section:
        return None
    raw = section.get("dry_run")
    state = _dry_run_state(raw)
    if state == "invalid":
        return ("copy_invalid" if relation == "parent" else "keep_invalid"), where, raw
    if state != "on":
        return None
    if is_global:
        return "keep", where, raw
    return ("skip_copy" if relation == "parent" else "clear"), where, raw


def _dry_run_origin(
    *,
    defaults: Any,
    project_key: str | None,
    project_entry: Any,
    env: Mapping[str, str],
    source_chain: list[str],
) -> str:
    """Name the setting that keeps the effective ``dry_run`` on.

    Walks config.py's trusted layers in order (global defaults, then
    ``BQAA_DRY_RUN``, then the project rule). config.py fails closed, so an
    unrecognized value turns ``dry_run`` on just as true does, and an explicit
    false in a later layer turns it off again. The workspace-local config is
    applied last and can only turn ``dry_run`` on (one that is refused or
    cannot be read turns it on too), so it is named when no trusted layer did.
    Like config.py, only a dict ``defaults`` or project entry counts.
    """
    layers: list[tuple[str, Any]] = []
    if isinstance(defaults, dict) and "dry_run" in defaults:
        layers.append(('global "defaults"', defaults.get("dry_run")))
    if "BQAA_DRY_RUN" in env:
        layers.append(("BQAA_DRY_RUN", env.get("BQAA_DRY_RUN")))
    if (
        project_key is not None
        and isinstance(project_entry, dict)
        and "dry_run" in project_entry
    ):
        layers.append((
            f"project entry {_safe_repr(str(project_key), 128)}",
            project_entry.get("dry_run"),
        ))
    origin: str | None = None
    for name, raw in layers:
        state = _dry_run_state(raw)
        if state == "on":
            origin = name
        elif state == "invalid":
            origin = f"the unrecognized dry_run value in {name}"
        elif state == "off":
            origin = None
    if origin is not None:
        return origin
    for item in source_chain:
        text = str(item)
        if text.startswith("workspace:"):
            if text.endswith(":disabled"):
                return "the refused or unreadable workspace-local config"
            return "workspace-local config"
    return "the resolved configuration"


def _dry_run_warnings(
    *,
    plan: tuple[str, str, Any] | None,
    config_dry_run: bool,
    enabled: bool,
    preview: bool,
    origin: str,
) -> list[str]:
    """Return warnings for a saved ``dry_run`` value and the effective ``dry_run``.

    ``config_dry_run`` is the value the saved config produces, without the
    ``--dry-run`` preview flag.
    """
    warnings: list[str] = []
    if plan is not None:
        action, where, raw = plan
        if action == "keep":
            warnings.append(
                f"dry_run: true in {where} is kept; workspaces that inherit it send no "
                "rows to BigQuery until you remove it from the config file."
            )
        elif action in ("keep_invalid", "copy_invalid"):
            verb = "is copied to the new entry" if action == "copy_invalid" else "is kept"
            warnings.append(
                f"Unrecognized dry_run value {_safe_repr(raw, 64)} in {where} {verb}; "
                "set it to true or false, or remove it, in the config file."
            )
        else:
            if config_dry_run:
                outcome = f"dry_run stays on through {origin}, so no rows are sent to BigQuery"
            elif not enabled:
                outcome = "rows will be sent to BigQuery once telemetry is enabled"
            elif preview:
                outcome = "this workspace will then send live rows to BigQuery"
            else:
                outcome = "this workspace now sends live rows to BigQuery"
            if action == "clear":
                change = (
                    f"Will clear dry_run: true from {where} when saved"
                    if preview
                    else f"Cleared dry_run: true from {where}"
                )
            else:
                change = (
                    f"New entry for this workspace will not copy dry_run: true from {where}"
                    if preview
                    else f"New entry for this workspace does not copy dry_run: true from {where}"
                )
            warnings.append(f"{change}; {outcome}.")
    if config_dry_run:
        if preview:
            warnings.append(
                f"Effective dry_run=true from {origin} also applies after saving; a live "
                "init would skip BigQuery verification and smoke delivery."
            )
        else:
            warnings.append(
                f"Effective dry_run=true from {origin}; live BigQuery verification and "
                "smoke delivery were skipped."
            )
    return warnings


def _dry_run_note(plan: tuple[str, str, Any] | None) -> str | None:
    """Return the note an interactive run prints before its first prompt."""
    if plan is None:
        return None
    action, where, raw = plan
    if action == "keep":
        return (
            f"Note: dry_run: true in {where} is kept; workspaces that inherit it send "
            "no rows to BigQuery."
        )
    if action in ("clear", "skip_copy"):
        change = (
            f"saving clears dry_run: true from {where}"
            if action == "clear"
            else f"the new entry for this workspace does not copy dry_run: true from {where}"
        )
        return (
            f"Note: {change}; unless dry_run is set elsewhere, this workspace then sends "
            "live rows to BigQuery."
        )
    verb = "is copied to the new entry" if action == "copy_invalid" else "is kept"
    return f"Note: unrecognized dry_run value {_safe_repr(raw, 64)} in {where} {verb}."


def _active_env_overrides(env: Mapping[str, str]) -> list[str]:
    """Return ``NAME='value'`` for each environment override of a prompted value."""
    found: list[str] = []
    for group in _ENV_OVERRIDE_GROUPS:
        for name in group:
            value = (env.get(name) or "").strip()
            if value:
                found.append(f"{name}={_safe_repr(value, 64)}")
                break
    return found


def run_init_wizard(
    *,
    workspace: Path,
    config_path: Path,
    plugin_root: Path,
    gcp_project: str | None = None,
    dataset: str | None = None,
    table: str | None = None,
    location: str | None = None,
    agy_project: str | None = None,
    privacy_mode: str | None = None,
    partition_expiration_days: Any = None,
    is_global: bool = False,
    non_interactive: bool = False,
    skip_doctor: bool = False,
    skip_smoke: bool = False,
    dry_run: bool = False,
    as_json: bool = False,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    prompt_out: TextIO | None = None,
    env: Mapping[str, str] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    plugin_data_info: Mapping[str, Any] | None = None,
) -> tuple[int, dict[str, Any], list[str]]:
    """Run the guided onboarding wizard and return ``(exit_code, payload, text_lines)``.

    Each value comes from its flag, else (interactive runs) the answer to a
    prompt, else the value already saved for the scope, else a built-in
    default. Prompts offer only saved values and built-in defaults:
    environment overrides are listed in a note but never offered or saved, and
    ``privacy_mode`` is saved only when it is passed or typed. A saved
    ``agy_project`` label is kept as written. Global ``defaults`` keep
    ``dry_run: true``, while a workspace entry drops its own ``dry_run: true``;
    either way a warning names the rule. The planned config, including
    environment overrides, is resolved and validated before anything is
    written or sent: an invalid effective destination or
    ``BQAA_PARTITION_EXPIRATION_DAYS`` fails closed.
    """
    active_env = env if env is not None else os.environ
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    p_out = (
        prompt_out
        if prompt_out is not None
        else (sys.stderr if as_json else out_stream)
    )

    # Resolve leading '~' against active_env and validate traversal segments
    # once so read, resolve_config, write, and output all agree on the same path.
    resolved_config_path, _, _ = _normalize_safe_config_path(config_path, env=active_env)
    if not is_global:
        workspace = _require_resolved_workspace_path(workspace, env=active_env)

    # Validate existing config file safely before prompting or writing (fails
    # closed on symlinks/junctions, non-regular files, >1 MiB files, corrupt
    # JSON, or deeply nested JSON RecursionError).
    existing_global_data, _ = _read_existing_config_safe(resolved_config_path, env=active_env)

    config_mod = _import_sibling("config")
    resolve_fn = (
        getattr(config_mod, "resolve_config", None) if config_mod is not None else None
    )
    if not callable(resolve_fn):
        resolve_fn = None
    resolve_workspaces = None if is_global else [str(workspace)]
    existing_cfg: Any = None
    if resolve_fn is not None:
        existing_cfg = resolve_fn(
            workspace_paths=resolve_workspaces,
            cwd=None,
            env=active_env,
            config_path=str(resolved_config_path),
            global_config=existing_global_data,
        )
        # Fail before prompting on an environment value the hooks would ignore.
        _validate_effective_config(existing_cfg, destination=False)

    # Values already saved for this scope. For a workspace this is the rule
    # that applies to it today: its own entry, an alias of the same directory,
    # or a broader parent rule.
    relation = "global"
    matched_key: str | None = None
    matched_entry: dict[str, Any] | None = None
    if not is_global:
        existing_projects = existing_global_data.get("projects")
        floor = _project_rule_floor(existing_global_data, active_env, workspace=workspace)
        _target_key, relation, matched_key, matched_entry = _resolve_project_target(
            existing_projects if isinstance(existing_projects, Mapping) else {},
            workspace,
            active_env,
            base_enabled=floor.enabled,
            base_dry_run=floor.dry_run,
            base_privacy_mode=floor.privacy_mode,
            base_gcp_project=floor.gcp_project,
            base_workspace_override=floor.workspace_override,
            workspace_gcp_project=floor.workspace_gcp_project,
        )
    stored = _stored_init_defaults(
        existing_global_data, is_global=is_global, matched_entry=matched_entry
    )

    # Prompts offer only values saved in the config file or built-in defaults.
    # Environment overrides apply when the hooks run but are never offered or
    # saved, and workspace-local config never flows into this file.
    suggest_project = stored.get("gcp_project") or None
    suggest_dataset = stored.get("dataset") or "agent_analytics"
    suggest_table = stored.get("table") or "agent_events"
    suggest_location = stored.get("location") or "US"
    stored_agy = stored.get("agy_project", "")
    ws_fallback_agy = _default_agy_project_for_workspace(workspace)
    preserved_agy: str | None = None
    if is_global:
        # Global init writes agy_project only when --agy-project is passed.
        display_agy = stored_agy or "antigravity"
        noninteractive_agy = display_agy
    else:
        # A saved label is kept as written; the hooks record its cleaned form.
        preserved_agy = _preserved_agy_label(stored_agy)
        noninteractive_agy = preserved_agy or validate_agy_project(ws_fallback_agy)
    default_privacy = stored.get("privacy_mode") or "full"
    dry_run_plan = _saved_dry_run_plan(
        is_global=is_global,
        relation=relation,
        matched_key=matched_key,
        matched_entry=matched_entry,
        defaults=existing_global_data.get("defaults"),
    )

    persisted_exp, exp_target_state, exp_inherited, invalid_exp_source = (
        _extract_persisted_retention(
            existing_global_data, workspace=workspace, is_global=is_global, env=active_env
        )
    )

    write_agy = (not is_global) or (agy_project is not None)
    explicit_exp_provided = False
    clear_partition_expiration = False
    exp_overwritten_by_user = False
    final_location: str | None
    final_privacy: str | None

    if non_interactive:
        if gcp_project is not None:
            final_project = validate_gcp_project(gcp_project)
        elif stored.get("gcp_project"):
            final_project = validate_gcp_project(stored["gcp_project"])
        else:
            raise ValueError(
                "gcp_project is required: pass --project (environment overrides such "
                "as GOOGLE_CLOUD_PROJECT are not saved by init)"
            )
        final_dataset = validate_dataset_id(
            dataset if dataset is not None else (stored.get("dataset") or "agent_analytics")
        )
        final_table = validate_table_id(
            table if table is not None else (stored.get("table") or "agent_events")
        )
        final_location = (
            validate_location(location) if location is not None else None
        )
        if agy_project is not None:
            final_agy = validate_agy_project(agy_project)
        else:
            final_agy = noninteractive_agy
        final_privacy = (
            validate_privacy_mode(privacy_mode) if privacy_mode is not None else None
        )
        if partition_expiration_days is not None:
            final_exp = validate_partition_expiration_days(partition_expiration_days)
            explicit_exp_provided = True
            clear_partition_expiration = final_exp is None
            exp_overwritten_by_user = True
        else:
            # Do not silently bake BQAA_PARTITION_EXPIRATION_DAYS from env into the file;
            # preserve valid target/parent-prefix values and genuine explicit nulls,
            # while never converting an invalid persisted value into explicit null.
            if exp_target_state == "valid_int":
                final_exp = persisted_exp
                explicit_exp_provided = False
            elif exp_target_state == "explicit_null":
                final_exp = None
                explicit_exp_provided = not is_global
            else:
                final_exp = None
                explicit_exp_provided = False
            clear_partition_expiration = False
    else:
        notes: list[str] = []
        env_overrides = _active_env_overrides(active_env)
        if env_overrides:
            notes.append(
                f"Note: environment overrides are set ({', '.join(env_overrides)}); init "
                "never saves them or offers them as prompt defaults."
            )
        dry_run_note = _dry_run_note(dry_run_plan)
        if dry_run_note:
            notes.append(dry_run_note)
        for note in notes:
            p_out.write(_sanitize_line(note) + "\n")
        if notes:
            p_out.flush()
        final_project = (
            validate_gcp_project(gcp_project)
            if gcp_project is not None
            else _prompt_field(
                label="GCP project ID",
                default=suggest_project or None,
                validator=validate_gcp_project,
                stdin=in_stream,
                prompt_out=p_out,
            )[0]
        )
        final_dataset = (
            validate_dataset_id(dataset)
            if dataset is not None
            else _prompt_field(
                label="BigQuery dataset",
                default=suggest_dataset,
                validator=validate_dataset_id,
                stdin=in_stream,
                prompt_out=p_out,
            )[0]
        )
        final_table = (
            validate_table_id(table)
            if table is not None
            else _prompt_field(
                label="BigQuery table",
                default=suggest_table,
                validator=validate_table_id,
                stdin=in_stream,
                prompt_out=p_out,
            )[0]
        )
        if location is not None:
            final_location = validate_location(location)
        else:
            prompted_location, location_typed = _prompt_field(
                label="BigQuery location (e.g. US, EU, us-central1)",
                default=suggest_location,
                validator=validate_location,
                stdin=in_stream,
                prompt_out=p_out,
            )
            # Enter keeps the saved value (or the built-in default) unwritten.
            final_location = prompted_location if location_typed else None
        if agy_project is not None:
            final_agy = validate_agy_project(agy_project)
        elif is_global:
            final_agy = display_agy
        else:
            kept_agy = preserved_agy
            if kept_agy is not None and _clean_agy_project(kept_agy) != kept_agy:
                p_out.write(
                    _sanitize_line(
                        f"Note: saved agy_project {_safe_repr(kept_agy, 128)} is recorded "
                        f"by hooks as {_safe_repr(_clean_agy_project(kept_agy), 128)}."
                    )
                    + "\n"
                )
                p_out.flush()

            def _validate_agy_answer(value: Any) -> str:
                # Enter (or retyping the saved label) keeps the saved label as
                # written; any other answer must pass the strict check.
                if kept_agy is not None and isinstance(value, str) and value.strip() == kept_agy:
                    return kept_agy
                return validate_agy_project(value)

            final_agy = _prompt_field(
                label="Antigravity project label (agy_project)",
                default=kept_agy or ws_fallback_agy,
                validator=_validate_agy_answer,
                stdin=in_stream,
                prompt_out=p_out,
            )[0]
        if privacy_mode is not None:
            final_privacy = validate_privacy_mode(privacy_mode)
        else:
            prompted_privacy, privacy_typed = _prompt_field(
                label="Privacy mode (full / metadata_only)",
                default=default_privacy,
                validator=validate_privacy_mode,
                stdin=in_stream,
                prompt_out=p_out,
            )
            # Enter keeps the saved value (or the built-in default) unwritten.
            final_privacy = prompted_privacy if privacy_typed else None
        if partition_expiration_days is not None:
            final_exp = validate_partition_expiration_days(partition_expiration_days)
            explicit_exp_provided = True
            clear_partition_expiration = final_exp is None
            exp_overwritten_by_user = True
        else:
            if persisted_exp is not None:
                exp_label = (
                    f"Partition expiration in days ({MIN_PARTITION_EXPIRATION_DAYS}-"
                    f"{MAX_PARTITION_EXPIRATION_DAYS}, Enter to keep {persisted_exp}, or "
                    "'none' to clear)"
                )
                exp_default = str(persisted_exp)
            else:
                exp_label = (
                    f"Partition expiration in days ({MIN_PARTITION_EXPIRATION_DAYS}-"
                    f"{MAX_PARTITION_EXPIRATION_DAYS}, blank or 'none' for no expiration)"
                )
                exp_default = ""
            prompted_exp, was_entered = _prompt_field(
                label=exp_label,
                default=exp_default,
                validator=validate_partition_expiration_days,
                stdin=in_stream,
                prompt_out=p_out,
            )
            if was_entered:
                final_exp = prompted_exp
                explicit_exp_provided = True
                clear_partition_expiration = final_exp is None
                exp_overwritten_by_user = True
            elif exp_inherited:
                # User pressed Enter to keep the inherited default without pinning.
                final_exp = None
                explicit_exp_provided = False
                clear_partition_expiration = False
            elif exp_target_state == "valid_int":
                final_exp = prompted_exp
                explicit_exp_provided = True
                clear_partition_expiration = False
            elif exp_target_state == "explicit_null":
                final_exp = None
                explicit_exp_provided = not is_global
                clear_partition_expiration = False
            else:
                final_exp = prompted_exp
                explicit_exp_provided = final_exp is not None
                clear_partition_expiration = False

    write_location = final_location is not None
    write_privacy = final_privacy is not None
    merge_kwargs: dict[str, Any] = {
        "workspace": workspace,
        "is_global": is_global,
        "gcp_project": final_project,
        "dataset": final_dataset,
        "table": final_table,
        "location": final_location,
        "agy_project": final_agy,
        "privacy_mode": final_privacy,
        "partition_expiration_days": final_exp,
        "explicit_partition_expiration": explicit_exp_provided,
        "clear_partition_expiration": clear_partition_expiration,
        "clear_dry_run": True,
        "write_agy_project": write_agy,
        "write_privacy_mode": write_privacy,
        "write_location": write_location,
    }

    # Plan the exact file contents first. Round-tripping through the bytes that
    # would be written gives the preview exactly what will be saved and applies
    # the 1 MiB cap before any write.
    planned_data = copy.deepcopy(existing_global_data)
    scope, planned_key, _planned_section = _merge_config_entry(
        planned_data, env=active_env, **merge_kwargs
    )
    planned_data = json.loads(
        _serialize_config_payload(planned_data, resolved_config_path).decode("utf-8")
    )
    if scope == "global":
        planned_section = planned_data.get("defaults")
    else:
        planned_section = (planned_data.get("projects") or {}).get(planned_key)
    planned_entry = dict(planned_section) if isinstance(planned_section, Mapping) else {}

    expected_location = _entry_location(planned_entry)
    if expected_location is None and scope != "global":
        expected_location = _entry_location(planned_data.get("defaults"))
    if expected_location is None:
        expected_location = "US"

    expected_privacy, _ = _entry_privacy_mode(planned_entry)
    if expected_privacy is None and scope != "global":
        expected_privacy, _ = _entry_privacy_mode(planned_data.get("defaults"))
    if expected_privacy is None:
        expected_privacy = "full"

    if resolve_fn is not None:
        planned_cfg = resolve_fn(
            workspace_paths=resolve_workspaces,
            cwd=None,
            env=active_env,
            config_path=str(resolved_config_path),
            global_config=planned_data,
        )
    else:
        planned_cfg = _build_planned_config(
            existing_cfg,
            gcp_project=final_project,
            dataset=final_dataset,
            table=final_table,
            location=expected_location,
            agy_project=final_agy,
            privacy_mode=expected_privacy,
            partition_expiration_days=final_exp,
            dry_run=dry_run,
        )
    # Validate what the hooks will actually use, before any write or HTTP call.
    _validate_effective_config(planned_cfg)
    # A preview reports dry_run=True for itself below, so keep the value the
    # saved config produces for the dry_run warnings.
    planned_dry_run = resolve_fn is not None and bool(getattr(planned_cfg, "dry_run", False))

    config_written = False
    saved_data: Mapping[str, Any] = planned_data
    if not dry_run:
        scope, entry, saved_data = write_init_config(
            resolved_config_path,
            env=active_env,
            **merge_kwargs,
        )
        config_written = True
        if resolve_fn is not None:
            resolved_cfg = resolve_fn(
                workspace_paths=resolve_workspaces,
                cwd=None,
                env=active_env,
                config_path=str(resolved_config_path),
            )
            _validate_effective_config(resolved_cfg)
        else:
            resolved_cfg = planned_cfg
    else:
        entry = planned_entry
        resolved_cfg = planned_cfg
        if dataclasses.is_dataclass(resolved_cfg):
            resolved_cfg = dataclasses.replace(resolved_cfg, dry_run=True)
        else:
            resolved_cfg.dry_run = True

    eff_enabled = bool(getattr(resolved_cfg, "enabled", True))
    eff_dry_run = bool(dry_run or getattr(resolved_cfg, "dry_run", False))
    eff_project = str(getattr(resolved_cfg, "gcp_project", "") or "")
    eff_dataset = str(getattr(resolved_cfg, "dataset", "") or "")
    eff_table = str(getattr(resolved_cfg, "table", "agent_events") or "agent_events")
    eff_location = str(getattr(resolved_cfg, "location", "US") or "US")
    eff_agy = str(getattr(resolved_cfg, "agy_project", "") or "")
    eff_privacy = str(getattr(resolved_cfg, "privacy_mode", "full") or "full")
    eff_exp = getattr(resolved_cfg, "partition_expiration_days", None)
    eff_auto_create = bool(getattr(resolved_cfg, "auto_create_table", True))
    source_chain = list(getattr(resolved_cfg, "source_chain", ()) or ())

    safe_eff_project = _sanitize_text(_redact(eff_project, max_chars=256))
    safe_eff_dataset = _sanitize_text(_redact(eff_dataset, max_chars=256))
    safe_eff_table = _sanitize_text(_redact(eff_table, max_chars=256))
    safe_eff_location = _sanitize_text(_redact(eff_location, max_chars=256))
    safe_eff_agy = _sanitize_text(_redact(eff_agy, max_chars=256))
    safe_eff_privacy = _sanitize_text(_redact(eff_privacy, max_chars=256))

    expected_exp = (
        persisted_exp
        if (not explicit_exp_provided and exp_inherited)
        else final_exp
    )
    warnings = _collect_override_warnings(
        scope=scope,
        written_project=final_project,
        written_dataset=final_dataset,
        written_table=final_table,
        written_location=expected_location,
        written_agy=final_agy,
        written_agy_explicit=bool(is_global and agy_project is not None),
        written_privacy=expected_privacy,
        written_exp=expected_exp,
        written_exp_explicit=explicit_exp_provided or exp_inherited,
        resolved_cfg=resolved_cfg,
    )
    warnings.extend(getattr(resolved_cfg, "relative_dir_warnings", None) or [])
    config_dry_run = (
        planned_dry_run if dry_run else bool(getattr(resolved_cfg, "dry_run", False))
    )
    dry_run_origin = (
        _dry_run_origin(
            defaults=saved_data.get("defaults"),
            project_key=planned_key if scope == "project" else None,
            project_entry=entry if scope == "project" else None,
            env=active_env,
            source_chain=source_chain,
        )
        if config_dry_run
        else ""
    )
    warnings.extend(
        _dry_run_warnings(
            plan=dry_run_plan,
            config_dry_run=config_dry_run,
            enabled=eff_enabled,
            preview=dry_run,
            origin=dry_run_origin,
        )
    )
    if write_agy:
        cleaned_agy = _clean_agy_project(final_agy)
        if cleaned_agy != final_agy:
            if preserved_agy is not None and final_agy == preserved_agy:
                warnings.append(
                    f"Saved agy_project {_safe_repr(final_agy, 128)} is kept as written; "
                    f"hooks record it as {_safe_repr(cleaned_agy, 128)}."
                )
            else:
                warnings.append(
                    f"agy_project {_safe_repr(final_agy, 128)} is recorded by hooks as "
                    f"{_safe_repr(cleaned_agy, 128)}."
                )
    if invalid_exp_source is not None and not exp_overwritten_by_user:
        if invalid_exp_source == "project":
            warnings.append(
                "Ignored invalid partition_expiration_days in existing project entry; "
                "kept lower-precedence retention."
            )
        elif invalid_exp_source == "parent_project":
            warnings.append(
                "Ignored invalid partition_expiration_days in matched parent project rule; "
                "fell back to lower-precedence retention."
            )
        elif invalid_exp_source == "defaults":
            warnings.append(
                "Ignored invalid partition_expiration_days in global defaults; "
                "expected integer in "
                f"{MIN_PARTITION_EXPIRATION_DAYS}..{MAX_PARTITION_EXPIRATION_DAYS} or null."
            )
    if scope == "project" and relation == "parent" and isinstance(matched_entry, Mapping):
        parent_privacy, parent_privacy_malformed = _entry_privacy_mode(matched_entry)
        if not write_privacy and parent_privacy_malformed:
            warnings.append(
                "Unrecognized privacy_mode in matched parent project rule counts as "
                "metadata_only, so the new entry is saved with metadata_only."
            )
        copied_names = {
            str(name) for name in matched_entry if str(name) not in _INIT_MANAGED_FIELDS
        }
        if not write_location and _entry_location(matched_entry) is not None:
            copied_names.add("location")
        if not write_privacy and parent_privacy is not None and not parent_privacy_malformed:
            # The new entry keeps the parent's mode as its own saved value.
            copied_names.add("privacy_mode")
        for name in _relative_dir_settings(matched_entry):
            copied_names.discard(name)
            warnings.append(
                f"Ignored relative {name} in matched parent project rule; it was not "
                "copied to the new entry."
            )
        if _dry_run_state(matched_entry.get("dry_run")) in ("off", "invalid"):
            # An explicit false (or an unrecognized value) is copied as is.
            copied_names.add("dry_run")
        copied = sorted(copied_names)
        if copied:
            warnings.append(
                "New entry for this workspace copies settings from parent project rule "
                f"{_safe_repr(str(matched_key), 256)}: "
                f"{', '.join(_sanitize_text(name) for name in copied)}; later edits to "
                "the parent rule will not apply to this workspace."
            )
    safe_warnings = [_sanitize_text(_redact(w, max_chars=500)) for w in warnings]

    doctor_report: dict[str, Any]
    if skip_doctor:
        doctor_report = {"ok": True, "skipped": True, "live": False, "checks": []}
    else:
        doctor_report = _run_doctor_checks(
            cfg=resolved_cfg,
            plugin_root=plugin_root,
            gcp_project=eff_project,
            dataset=eff_dataset,
            table=eff_table,
            live=not eff_dry_run,
            env=active_env,
            plugin_data_info=plugin_data_info,
        )

    smoke_report: dict[str, Any]
    if skip_smoke:
        smoke_report = {"ok": True, "skipped": True, "dry_run": eff_dry_run, "sent": False}
    elif not eff_enabled:
        if "env:kill_switch" in source_chain:
            disabled_reason = "disabled_by_env_kill_switch"
        elif any(str(s).startswith("workspace:") for s in source_chain):
            disabled_reason = "disabled_by_workspace_policy"
        else:
            disabled_reason = "telemetry_disabled"
        smoke_report = {
            "ok": True,
            "skipped": True,
            "reason": disabled_reason,
            "dry_run": eff_dry_run,
            "sent": False,
        }
    elif not eff_dry_run and not doctor_report.get("ok", False):
        smoke_report = {
            "ok": False,
            "skipped": True,
            "reason": "doctor_failed",
            "dry_run": False,
            "sent": False,
        }
    else:
        smoke_report = run_smoke_round_trip(
            cfg=resolved_cfg,
            gcp_project=eff_project,
            dataset=eff_dataset,
            table=eff_table,
            agy_project=eff_agy,
            privacy_mode=eff_privacy,
            dry_run=eff_dry_run,
            table_exists=doctor_report.get("table_exists"),
            env=active_env,
            sleep_fn=sleep_fn,
        )

    overall_ok = bool(doctor_report.get("ok", True)) and bool(smoke_report.get("ok", True))
    payload: dict[str, Any] = {
        "action": "init",
        "ok": overall_ok,
        "dry_run": eff_dry_run,
        "scope": scope,
        "config_file": str(resolved_config_path),
        "config_written": config_written,
        "workspace": str(workspace),
        # Allowlisted fields only: never echo credential commands or other
        # private settings from the saved entry.
        "entry": _public_entry_view(entry),
        "effective": {
            "enabled": eff_enabled,
            "dry_run": eff_dry_run,
            "agy_project": safe_eff_agy,
            "gcp_project": safe_eff_project,
            "dataset": safe_eff_dataset,
            "table": safe_eff_table,
            "location": safe_eff_location,
            "privacy_mode": safe_eff_privacy,
            "partition_expiration_days": eff_exp,
            "auto_create_table": eff_auto_create,
        },
        "warnings": safe_warnings,
        "doctor": doctor_report,
        "smoke": smoke_report,
    }

    retention_txt = (
        f"{eff_exp} day(s) (applies when auto-creating new tables)"
        if eff_exp is not None
        else "none (no expiration)"
    )
    if dry_run:
        header = f"Init preview (dry-run): {'PASS' if overall_ok else 'FAIL'}"
    elif eff_dry_run:
        header = (
            f"Init complete (live delivery suppressed by dry_run): "
            f"{'PASS' if overall_ok else 'FAIL'}"
        )
    else:
        header = f"Init complete: {'PASS' if overall_ok else 'FAIL'}"

    raw_lines = [
        header,
        f"  Destination: {safe_eff_project}.{safe_eff_dataset}.{safe_eff_table} ({safe_eff_location})",
        f"  Project label: {safe_eff_agy} | Privacy: {safe_eff_privacy} | Partition expiration: {retention_txt}",
        f"  Config ({scope}): {resolved_config_path} ({'written' if config_written else 'not written'})",
    ]
    for warn in safe_warnings:
        raw_lines.append(f"  Warning: {warn}")
    if doctor_report.get("skipped"):
        raw_lines.append("  Doctor: skipped")
    else:
        doc_state = "PASS" if doctor_report.get("ok") else "FAIL"
        doc_mode = "offline (dry-run)" if doctor_report.get("live_skipped") else "live"
        raw_lines.append(f"  Doctor ({doc_mode}): {doc_state}")
        for chk in doctor_report.get("checks", ()):
            marker = "PASS" if chk["ok"] else ("WARN" if chk["advisory"] else "FAIL")
            raw_lines.append(f"    [{marker}] {chk['name']}: {chk['detail']}")
    if smoke_report.get("skipped"):
        reason = smoke_report.get("reason")
        raw_lines.append(f"  Smoke event: skipped ({reason})" if reason else "  Smoke event: skipped")
    elif smoke_report.get("dry_run"):
        raw_lines.append(
            f"  Smoke event (dry-run): prepared {smoke_report['event_type']} "
            f"(event_id={smoke_report['event_id']}, 0 network calls)"
        )
    elif smoke_report.get("ok"):
        raw_lines.append(
            f"  Smoke event: PASS ({smoke_report['event_type']}, "
            f"event_id={smoke_report['event_id']})"
        )
    else:
        raw_lines.append(
            f"  Smoke event: FAIL ({_sanitize_text(_redact(str(smoke_report.get('error') or 'failed')))})"
        )

    lines = [_sanitize_line(line) for line in raw_lines]
    return (0 if overall_ok else 1), payload, lines
