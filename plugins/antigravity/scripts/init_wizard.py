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
validation, and a synthetic ``AGENT_START`` smoke-event delivery check.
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
from pathlib import Path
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


MAX_PARTITION_EXPIRATION_DAYS = 36_500
_MAX_CONFIG_BYTES = 1_048_576
_MAX_JSON_NESTING_DEPTH = 64
_CLEAR_EXPIRATION_TOKENS = frozenset({"none", "off"})
_GCP_PROJECT_STANDARD_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
_GCP_PROJECT_DOMAIN_RE = re.compile(
    r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]:[a-z][a-z0-9-]{0,28}[a-z0-9]$"
)
_DATASET_ID_RE = re.compile(r"^[A-Za-z0-9_]{1,1024}$")
_TABLE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,1024}$")
_AGY_PROJECT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_UNSIGNED_INT_RE = re.compile(r"^[0-9]+$")
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_MAX_PROMPT_ATTEMPTS = 3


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


def validate_partition_expiration_days(value: Any) -> int | None:
    """Validate optional partition_expiration_days (None/blank/'none'/'off' or 1..36500)."""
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
            raise ValueError(
                "Invalid partition_expiration_days: expected integer in "
                f"1..{MAX_PARTITION_EXPIRATION_DAYS}, blank, or 'none'/'off'"
            )
        return parsed

    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError(
            "Invalid partition_expiration_days: boolean is not allowed"
        )
    if isinstance(value, int):
        if 1 <= value <= MAX_PARTITION_EXPIRATION_DAYS:
            return value
        raise ValueError(
            "Invalid partition_expiration_days: expected integer in "
            f"1..{MAX_PARTITION_EXPIRATION_DAYS}, blank, or 'none'/'off'"
        )
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None
        if len(stripped) > 10 or not _UNSIGNED_INT_RE.match(stripped):
            raise ValueError(
                "Invalid partition_expiration_days: expected integer in "
                f"1..{MAX_PARTITION_EXPIRATION_DAYS}, blank, or 'none'/'off'"
            )
        parsed_int = int(stripped)
        if 1 <= parsed_int <= MAX_PARTITION_EXPIRATION_DAYS:
            return parsed_int
        raise ValueError(
            "Invalid partition_expiration_days: expected integer in "
            f"1..{MAX_PARTITION_EXPIRATION_DAYS}, blank, or 'none'/'off'"
        )
    raise ValueError(
        "Invalid partition_expiration_days: expected integer in "
        f"1..{MAX_PARTITION_EXPIRATION_DAYS}, blank, or 'none'/'off'"
    )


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
    """Return OS-level prefix ancestors (e.g., ``/var`` on macOS, ``/home`` above HOME)
    that may legitimately be OS symlinks without indicating config path traversal."""
    trusted: set[Path] = set()
    active_env = env if env is not None else os.environ
    for var in ("HOME", "USERPROFILE"):
        raw = (active_env.get(var) or "").strip()
        if raw:
            try:
                p = Path(os.path.abspath(_expand_user_path(raw, active_env)))
                for anc in p.parents:
                    trusted.add(anc)
            except OSError:
                pass
    tmp_candidates: list[str] = []
    for var in ("TMPDIR", "TEMP", "TMP"):
        raw = (active_env.get(var) or "").strip()
        if raw:
            tmp_candidates.append(raw)
    try:
        tmp_candidates.append(tempfile.gettempdir())
    except OSError:
        pass
    for raw in tmp_candidates:
        try:
            p = Path(os.path.abspath(_expand_user_path(raw, active_env)))
            # On macOS, /tmp and /var are OS symlinks; skip ancestors strictly above
            # the temp root (plus the root itself only when it is /tmp).
            for anc in p.parents:
                trusted.add(anc)
            if p == Path("/tmp"):
                trusted.add(p)
        except OSError:
            pass
    if sys.platform == "darwin":
        for sys_dir in ("/var", "/tmp", "/etc"):
            trusted.add(Path(sys_dir))
    return trusted


def _has_parent_traversal_segment(raw_path: str) -> bool:
    if "\x00" in raw_path:
        return True
    return any(part == ".." for part in re.split(r"[\\/]", raw_path))


def _expand_user_path(raw: str, env: Mapping[str, str] | None = None) -> str:
    """Expand leading '~' against env HOME/USERPROFILE (matching config.py)."""
    active_env = env if env is not None else os.environ
    if raw == "~" or raw.startswith("~/") or raw.startswith("~\\"):
        home = (active_env.get("HOME") or active_env.get("USERPROFILE") or "").strip()
        if home:
            if raw == "~":
                return home
            return str(Path(home) / raw[2:].lstrip("/\\"))
    try:
        return os.path.expanduser(raw)
    except (RuntimeError, OSError):
        return raw


def _normalize_safe_config_path(
    config_path: Path, *, env: Mapping[str, str] | None = None
) -> tuple[Path, Path, str]:
    """Reject '..' traversal segments before normalizing ``config_path``."""
    raw = str(config_path)
    if _has_parent_traversal_segment(raw):
        raise ValueError(
            f"Refusing config path with '..' traversal segment: {config_path} "
            "(pass --config with a resolved non-symlink path)"
        )
    if not config_path.name or config_path.name in (".", ".."):
        raise ValueError(f"Invalid config file path: {config_path}")
    abs_path = Path(os.path.abspath(_expand_user_path(raw, env)))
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
                os.O_RDONLY | os.O_NOFOLLOW | o_binary | o_cloexec,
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
    rfd = os.open(str(abs_path), os.O_RDONLY | o_binary | o_cloexec)
    raw = _read_bounded_fd(rfd, abs_path)
    return _parse_existing_config_bytes(raw, abs_path), True


def _merge_config_entry(
    data: dict[str, Any],
    *,
    workspace: Path,
    is_global: bool,
    gcp_project: str,
    dataset: str,
    table: str,
    agy_project: str,
    privacy_mode: str,
    partition_expiration_days: int | None,
    explicit_partition_expiration: bool = True,
    clear_partition_expiration: bool = False,
    clear_dry_run: bool = True,
    write_agy_project: bool | None = None,
) -> tuple[str, dict[str, Any]]:
    updates: dict[str, Any] = {
        "enabled": True,
        "gcp_project": gcp_project,
        "dataset": dataset,
        "table": table,
        "privacy_mode": privacy_mode,
    }
    should_write_agy = (not is_global) if write_agy_project is None else write_agy_project
    if should_write_agy:
        updates["agy_project"] = agy_project

    if is_global:
        section = dict(data.get("defaults") or {})
        section.update(updates)
        if clear_dry_run:
            section.pop("dry_run", None)
        if partition_expiration_days is not None:
            section["partition_expiration_days"] = partition_expiration_days
        elif clear_partition_expiration or (
            explicit_partition_expiration and partition_expiration_days is None
        ):
            section.pop("partition_expiration_days", None)
        data["defaults"] = section
        return "global", section

    projects = dict(data.get("projects") or {})
    key = str(workspace)
    existing_entry = projects.get(key)
    section = dict(existing_entry) if isinstance(existing_entry, dict) else {}
    section.update(updates)
    if clear_dry_run:
        section.pop("dry_run", None)
    if partition_expiration_days is not None:
        section["partition_expiration_days"] = partition_expiration_days
    elif clear_partition_expiration or (
        explicit_partition_expiration and partition_expiration_days is None
    ):
        # Always persist explicit null at project scope so a cleared workspace
        # overrides BQAA_PARTITION_EXPIRATION_DAYS, parent prefix rules, and
        # current or future global defaults.
        section["partition_expiration_days"] = None
    projects[key] = section
    data["projects"] = projects
    return "project", section


def write_init_config(
    config_path: Path,
    *,
    workspace: Path,
    is_global: bool,
    gcp_project: str,
    dataset: str,
    table: str,
    agy_project: str,
    privacy_mode: str,
    partition_expiration_days: int | None,
    explicit_partition_expiration: bool = True,
    clear_partition_expiration: bool = False,
    clear_dry_run: bool = True,
    write_agy_project: bool | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[str, dict[str, Any], dict[str, Any]]:
    """Atomically merge and persist config with ``0600`` mode, refusing symlinks/junctions.

    Returns ``(scope, updated_entry, full_config_dict)``.
    """
    abs_path, abs_parent, name = _normalize_safe_config_path(config_path, env=env)

    _ensure_parent_dir_nofollow(abs_parent, env=env)

    o_binary = getattr(os, "O_BINARY", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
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
                    os.O_RDONLY | os.O_NOFOLLOW | o_binary | o_cloexec,
                    dir_fd=dir_fd,
                )
                existing_bytes = _read_bounded_fd(rfd, abs_path)

            data = _parse_existing_config_bytes(existing_bytes, abs_path)
            scope, entry = _merge_config_entry(
                data,
                workspace=workspace,
                is_global=is_global,
                gcp_project=gcp_project,
                dataset=dataset,
                table=table,
                agy_project=agy_project,
                privacy_mode=privacy_mode,
                partition_expiration_days=partition_expiration_days,
                explicit_partition_expiration=explicit_partition_expiration,
                clear_partition_expiration=clear_partition_expiration,
                clear_dry_run=clear_dry_run,
                write_agy_project=write_agy_project,
            )
            payload = (
                json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
            ).encode("utf-8")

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
        rfd = os.open(str(abs_path), os.O_RDONLY | o_binary | o_cloexec)
        existing_bytes = _read_bounded_fd(rfd, abs_path)

    data = _parse_existing_config_bytes(existing_bytes, abs_path)
    scope, entry = _merge_config_entry(
        data,
        workspace=workspace,
        is_global=is_global,
        gcp_project=gcp_project,
        dataset=dataset,
        table=table,
        agy_project=agy_project,
        privacy_mode=privacy_mode,
        partition_expiration_days=partition_expiration_days,
        explicit_partition_expiration=explicit_partition_expiration,
        clear_partition_expiration=clear_partition_expiration,
        clear_dry_run=clear_dry_run,
        write_agy_project=write_agy_project,
    )
    payload = (
        json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    ).encode("utf-8")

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
                event_type="AGENT_START",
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
        "event_type": "AGENT_START",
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


def _run_doctor_checks(
    *,
    cfg: Any,
    plugin_root: Path,
    gcp_project: str,
    dataset: str,
    table: str,
    live: bool,
    env: Mapping[str, str],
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
    if cfg_enabled and (not gcp_project or not dataset):
        _record(
            "config_resolution",
            False,
            "logging is enabled but gcp_project or dataset is empty",
            redact_detail=False,
        )
    else:
        _record(
            "config_resolution",
            True,
            f"enabled={cfg_enabled}, agy_project={agy_project}, "
            f"dest={gcp_project or '<unset>'}.{dataset or '<unset>'}.{table}",
            redact_detail=True,
        )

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
            st_ok, st_msg = spool_mod.check_dir_security(
                Path(_expand_user_path(state_dir_raw, env))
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
    """Send (or dry-run build) a synthetic ``AGENT_START`` smoke row and verify insertAll ack.

    Retries bounded post-create HTTP 404 responses with short exponential backoff
    to tolerate BigQuery streaming metadata propagation lag on newly created tables.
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
        table_created = True

    max_retries = max(0, int(max_post_create_retries))
    outcome: Any = None
    attempts = 0
    for attempt in range(max_retries + 1):
        attempts = attempt + 1
        allow_auto_create_on_insert = bool(
            auto_create and not table_created and attempt == 0
        )
        outcome = client.insert_rows(
            gcp_project,
            dataset,
            table,
            [row],
            auto_create_table=allow_auto_create_on_insert,
            partition_expiration_days=exp_days,
        )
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
        # If insert_rows auto-created the table on attempt 0 and hit immediate
        # post-create streaming lag, it returns kind="retry", status_code=404.
        # Record table_created=True so backoff retries skip redundant
        # POST /tables while still retrying non-dataset table 404s.
        if (
            allow_auto_create_on_insert
            and outcome.kind == "retry"
            and outcome.status_code == 404
            and not getattr(outcome, "dataset_missing", False)
        ):
            table_created = True
        is_post_create_table_404 = (
            table_created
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
        if 1 <= val <= MAX_PARTITION_EXPIRATION_DAYS:
            return val, False
        return None, True
    if isinstance(val, str):
        cleaned = val.strip()
        if not cleaned:
            return None, False
        if len(cleaned) <= 10 and cleaned.isascii() and cleaned.isdigit():
            parsed = int(cleaned)
            if 1 <= parsed <= MAX_PARTITION_EXPIRATION_DAYS:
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

    ws_entry = projects_dict.get(str(workspace))
    if isinstance(ws_entry, Mapping) and "partition_expiration_days" in ws_entry:
        val, invalid = _parse_persisted_retention_value(
            ws_entry.get("partition_expiration_days")
        )
        if invalid:
            return _defaults_fallback("invalid_exact", "project")
        if val is not None:
            return val, "valid_int", False, None
        return None, "explicit_null", False, None

    # Preserve valid retention (or explicit null) from an active parent or alias
    # prefix rule so creating a more-specific child entry does not silently drop it.
    # Invalid values in a parent rule are ignored (falling through to lower layers).
    invalid_source: str | None = None
    config_mod = _import_sibling("config")
    matcher = (
        getattr(config_mod, "_match_project_rule", None)
        if config_mod is not None
        else None
    )
    if callable(matcher) and projects_dict:
        active_env = env if env is not None else os.environ
        matched = matcher(projects_dict, str(workspace), active_env)
        if matched is not None:
            _matched_key, matched_entry = matched
            if isinstance(matched_entry, Mapping) and "partition_expiration_days" in matched_entry:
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
    written_agy: str,
    written_agy_explicit: bool = False,
    written_privacy: str,
    written_exp: int | None,
    written_exp_explicit: bool,
    resolved_cfg: Any,
    cli_dry_run: bool,
) -> list[str]:
    warnings: list[str] = []
    scope_label = "written global default" if scope == "global" else "written project entry"

    eff_enabled = bool(getattr(resolved_cfg, "enabled", True))
    eff_dry_run = bool(getattr(resolved_cfg, "dry_run", False))
    eff_project = str(getattr(resolved_cfg, "gcp_project", "") or "")
    eff_dataset = str(getattr(resolved_cfg, "dataset", "") or "")
    eff_table = str(getattr(resolved_cfg, "table", "agent_events") or "agent_events")
    eff_agy = str(getattr(resolved_cfg, "agy_project", "") or "")
    eff_privacy = str(getattr(resolved_cfg, "privacy_mode", "full") or "full")
    eff_exp = getattr(resolved_cfg, "partition_expiration_days", None)
    source_chain = list(getattr(resolved_cfg, "source_chain", ()) or ())

    safe_eff_project = _sanitize_text(_redact(eff_project, max_chars=256))
    safe_eff_dataset = _sanitize_text(_redact(eff_dataset, max_chars=256))
    safe_eff_table = _sanitize_text(_redact(eff_table, max_chars=256))
    safe_eff_agy = _sanitize_text(_redact(eff_agy, max_chars=256))
    safe_eff_privacy = _sanitize_text(_redact(eff_privacy, max_chars=256))

    if not eff_enabled:
        if "env:kill_switch" in source_chain:
            warnings.append(
                "Telemetry is currently disabled by BQAA_TRACE_ENABLED=false; "
                "live smoke delivery skipped."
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

    if eff_dry_run and not cli_dry_run:
        warnings.append(
            "Effective dry_run=true (from environment or workspace-local config); "
            "live BigQuery verification and smoke delivery were skipped."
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
    if (scope != "global" or written_agy_explicit) and eff_agy != written_agy:
        override_src = (
            "environment or workspace-local config"
            if scope == "global"
            else "workspace-local config"
        )
        warnings.append(
            f"Effective agy_project is {safe_eff_agy!r}, overriding {scope_label} "
            f"{written_agy!r} (via {override_src})."
        )
    if eff_privacy != written_privacy:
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


def run_init_wizard(
    *,
    workspace: Path,
    config_path: Path,
    plugin_root: Path,
    gcp_project: str | None = None,
    dataset: str | None = None,
    table: str | None = None,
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
) -> tuple[int, dict[str, Any], list[str]]:
    """Run the guided onboarding wizard and return ``(exit_code, payload, text_lines)``."""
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

    # Validate existing config file safely before prompting or writing (fails
    # closed on symlinks/junctions, non-regular files, >1 MiB files, corrupt
    # JSON, or deeply nested JSON RecursionError).
    existing_global_data, _ = _read_existing_config_safe(resolved_config_path, env=active_env)

    config_mod = _import_sibling("config")
    resolve_workspaces = None if is_global else [str(workspace)]
    existing_cfg: Any = None
    if config_mod is not None and callable(getattr(config_mod, "resolve_config", None)):
        existing_cfg = config_mod.resolve_config(
            workspace_paths=resolve_workspaces,
            cwd=None,
            env=active_env,
            config_path=str(resolved_config_path),
            _global_cfg_override=existing_global_data,
        )

    default_project = (
        str(getattr(existing_cfg, "gcp_project", "") or "").strip()
        or (
            active_env.get("BQAA_PROJECT_ID")
            or active_env.get("GCP_PROJECT_ID")
            or active_env.get("GOOGLE_CLOUD_PROJECT")
            or ""
        ).strip()
    )
    default_dataset = (
        str(getattr(existing_cfg, "dataset", "") or "").strip() or "agent_analytics"
    )
    default_table = (
        str(getattr(existing_cfg, "table", "") or "").strip() or "agent_events"
    )
    existing_agy = str(getattr(existing_cfg, "agy_project", "") or "").strip()
    if is_global:
        default_agy = existing_agy or "antigravity"
    else:
        ws_fallback_agy = _default_agy_project_for_workspace(workspace)
        if existing_agy and existing_agy != "antigravity" and _AGY_PROJECT_RE.match(existing_agy):
            default_agy = existing_agy
        else:
            default_agy = ws_fallback_agy
    default_privacy = (
        str(getattr(existing_cfg, "privacy_mode", "") or "").strip() or "full"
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

    if non_interactive:
        final_project = validate_gcp_project(
            gcp_project if gcp_project is not None else default_project
        )
        final_dataset = validate_dataset_id(
            dataset if dataset is not None else default_dataset
        )
        final_table = validate_table_id(
            table if table is not None else default_table
        )
        if write_agy:
            final_agy = validate_agy_project(
                agy_project if agy_project is not None else default_agy
            )
        else:
            final_agy = default_agy
        final_privacy = validate_privacy_mode(
            privacy_mode if privacy_mode is not None else default_privacy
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
        final_project = (
            validate_gcp_project(gcp_project)
            if gcp_project is not None
            else _prompt_field(
                label="GCP project ID",
                default=default_project or None,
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
                default=default_dataset,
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
                default=default_table,
                validator=validate_table_id,
                stdin=in_stream,
                prompt_out=p_out,
            )[0]
        )
        if is_global:
            final_agy = (
                validate_agy_project(agy_project)
                if agy_project is not None
                else default_agy
            )
        else:
            final_agy = (
                validate_agy_project(agy_project)
                if agy_project is not None
                else _prompt_field(
                    label="Antigravity project label (agy_project)",
                    default=default_agy,
                    validator=validate_agy_project,
                    stdin=in_stream,
                    prompt_out=p_out,
                )[0]
            )
        final_privacy = (
            validate_privacy_mode(privacy_mode)
            if privacy_mode is not None
            else _prompt_field(
                label="Privacy mode (full / metadata_only)",
                default=default_privacy,
                validator=validate_privacy_mode,
                stdin=in_stream,
                prompt_out=p_out,
            )[0]
        )
        if partition_expiration_days is not None:
            final_exp = validate_partition_expiration_days(partition_expiration_days)
            explicit_exp_provided = True
            clear_partition_expiration = final_exp is None
            exp_overwritten_by_user = True
        else:
            if persisted_exp is not None:
                exp_label = (
                    f"Partition expiration in days (1-36500, Enter to keep "
                    f"{persisted_exp}, or 'none' to clear)"
                )
                exp_default = str(persisted_exp)
            else:
                exp_label = (
                    "Partition expiration in days (1-36500, blank or 'none' for no expiration)"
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

    config_written = False
    if not dry_run:
        scope, entry, _ = write_init_config(
            resolved_config_path,
            workspace=workspace,
            is_global=is_global,
            gcp_project=final_project,
            dataset=final_dataset,
            table=final_table,
            agy_project=final_agy,
            privacy_mode=final_privacy,
            partition_expiration_days=final_exp,
            explicit_partition_expiration=explicit_exp_provided,
            clear_partition_expiration=clear_partition_expiration,
            clear_dry_run=True,
            write_agy_project=write_agy,
            env=active_env,
        )
        config_written = True
        if config_mod is not None and callable(getattr(config_mod, "resolve_config", None)):
            resolved_cfg = config_mod.resolve_config(
                workspace_paths=resolve_workspaces,
                cwd=None,
                env=active_env,
                config_path=str(resolved_config_path),
            )
        else:
            resolved_cfg = _build_planned_config(
                existing_cfg,
                gcp_project=final_project,
                dataset=final_dataset,
                table=final_table,
                agy_project=final_agy,
                privacy_mode=final_privacy,
                partition_expiration_days=final_exp,
                dry_run=False,
            )
    else:
        planned_data = copy.deepcopy(existing_global_data)
        scope, entry = _merge_config_entry(
            planned_data,
            workspace=workspace,
            is_global=is_global,
            gcp_project=final_project,
            dataset=final_dataset,
            table=final_table,
            agy_project=final_agy,
            privacy_mode=final_privacy,
            partition_expiration_days=final_exp,
            explicit_partition_expiration=explicit_exp_provided,
            clear_partition_expiration=clear_partition_expiration,
            clear_dry_run=True,
            write_agy_project=write_agy,
        )
        if config_mod is not None and callable(getattr(config_mod, "resolve_config", None)):
            resolved_cfg = config_mod.resolve_config(
                workspace_paths=resolve_workspaces,
                cwd=None,
                env=active_env,
                config_path=str(resolved_config_path),
                _global_cfg_override=planned_data,
            )
            if dataclasses.is_dataclass(resolved_cfg):
                resolved_cfg = dataclasses.replace(resolved_cfg, dry_run=True)
            else:
                resolved_cfg.dry_run = True
        else:
            resolved_cfg = _build_planned_config(
                existing_cfg,
                gcp_project=final_project,
                dataset=final_dataset,
                table=final_table,
                agy_project=final_agy,
                privacy_mode=final_privacy,
                partition_expiration_days=final_exp,
                dry_run=True,
            )

    eff_enabled = bool(getattr(resolved_cfg, "enabled", True))
    eff_dry_run = bool(dry_run or getattr(resolved_cfg, "dry_run", False))
    eff_project = str(getattr(resolved_cfg, "gcp_project", "") or "")
    eff_dataset = str(getattr(resolved_cfg, "dataset", "") or "")
    eff_table = str(getattr(resolved_cfg, "table", "agent_events") or "agent_events")
    eff_agy = str(getattr(resolved_cfg, "agy_project", "") or "")
    eff_privacy = str(getattr(resolved_cfg, "privacy_mode", "full") or "full")
    eff_exp = getattr(resolved_cfg, "partition_expiration_days", None)
    eff_auto_create = bool(getattr(resolved_cfg, "auto_create_table", True))
    source_chain = list(getattr(resolved_cfg, "source_chain", ()) or ())

    safe_eff_project = _sanitize_text(_redact(eff_project, max_chars=256))
    safe_eff_dataset = _sanitize_text(_redact(eff_dataset, max_chars=256))
    safe_eff_table = _sanitize_text(_redact(eff_table, max_chars=256))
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
        written_agy=final_agy,
        written_agy_explicit=bool(is_global and agy_project is not None),
        written_privacy=final_privacy,
        written_exp=expected_exp,
        written_exp_explicit=explicit_exp_provided or exp_inherited,
        resolved_cfg=resolved_cfg,
        cli_dry_run=dry_run,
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
                f"expected integer in 1..{MAX_PARTITION_EXPIRATION_DAYS} or null."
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
        "entry": entry,
        "effective": {
            "enabled": eff_enabled,
            "dry_run": eff_dry_run,
            "agy_project": safe_eff_agy,
            "gcp_project": safe_eff_project,
            "dataset": safe_eff_dataset,
            "table": safe_eff_table,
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
        f"  Destination: {safe_eff_project}.{safe_eff_dataset}.{safe_eff_table}",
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
