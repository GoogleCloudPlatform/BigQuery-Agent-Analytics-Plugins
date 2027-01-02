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

"""Zero-dependency operator CLI for the Antigravity BigQuery Agent Analytics plugin."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import copy
import dataclasses
import errno
import getpass
import hashlib
import importlib
import inspect
import json
import math
import os
import re
import secrets
import shlex
import shutil
import stat
import tempfile
import time
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Mapping, Sequence

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    _fcntl = None

_HAS_EXCLUSIVE_LOCK = _fcntl is not None
_TRANSPORTS = ("insert_all", "load_job")
_DEFAULT_TRANSPORT = "insert_all"
_DEFAULT_LOAD_JOB_INTERVAL_S = 3600
_MIN_LOAD_JOB_INTERVAL_S = 300
_MAX_LOAD_JOB_INTERVAL_S = 21_600
_DEFAULT_LOAD_JOB_MAX_BYTES = 4 * 1024 * 1024
_MIN_LOAD_JOB_MAX_BYTES = 64 * 1024
_HARD_LOAD_JOB_MAX_BYTES = 5 * 1024 * 1024 - 64 * 1024

_SCRIPTS_DIR = Path(__file__).resolve().parent
_PLUGIN_ROOT = _SCRIPTS_DIR.parent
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


_bq_rest = _import_sibling("bigquery_rest")
_sanitize = _import_sibling("sanitize")
_spool = _import_sibling("spool")
_drainer = _import_sibling("drainer")
_state = _import_sibling("state")

_KEBAB_NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
_WORKSPACE_LOCAL_CANDIDATES = (
    Path(".agents") / "bqaa.json",
    Path("_agents") / "bqaa.json",
    Path(".bqaa.json"),
)
_WORKSPACE_ALLOWED_KEYS = frozenset({
    "enabled",
    "agy_project",
    "gcp_project",
    "dataset",
    "table",
    "location",
    "privacy_mode",
    "tags",
    "auto_create_table",
    "dry_run",
})
_GLOBAL_TOP_LEVEL_KEYS = frozenset({
    "version",
    "defaults",
    "projects",
    "allow_workspace_destination_override",
})
_GLOBAL_LAYER_KEYS = frozenset({
    *_WORKSPACE_ALLOWED_KEYS,
    "allow_workspace_destination_override",
    "partition_expiration_days",
    "user_id",
    "record_hostname",
    "access_token_command",
    "spool_dir",
    "state_dir",
    "http_endpoint",
    "batch_size",
    "max_batch_bytes",
    "max_row_bytes",
    "max_retry_age_s",
    "http_timeout_s",
    "transport",
    "load_job_interval_s",
    "load_job_max_bytes",
    "load_job_project",
})
_KNOWN_MANIFEST_KEYS = frozenset({
    "name",
    "displayName",
    "version",
    "description",
    "author",
    "homepage",
    "repository",
    "license",
    "keywords",
    "category",
    "logo",
    "suggestedPrompts",
    "hooks",
    "skills",
    "rules",
    "agents",
    "workflows",
    "mcpServers",
    "commands",
})


def _sanitize_project_name(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", (name or "").strip()).strip("-")
    if not cleaned:
        return "antigravity"
    return cleaned[:128]


def _has_unexpanded_tilde(path: str | os.PathLike[str]) -> bool:
    return os.fspath(path).lstrip().startswith("~")


def _normalize_workspace(workspace: str | None, env: Mapping[str, str] | None = None) -> Path:
    active_env = env if env is not None else os.environ
    raw = workspace or os.getcwd()
    # Expand `~` against HOME, then USERPROFILE, as config.py does for project keys
    # (os.path.expanduser ignores HOME on Windows). A `~` that cannot be expanded
    # is returned as it is, never made relative to the current directory;
    # _require_resolved_workspace() reports it as an error.
    expanded = _expand_user_path(raw, active_env)
    if _has_unexpanded_tilde(expanded):
        return Path(expanded)
    return Path(os.path.abspath(expanded))


def _global_config_path(explicit: str | None = None, env: Mapping[str, str] | None = None) -> Path:
    active_env = env if env is not None else os.environ
    # A blank or whitespace-only value counts as unset, never as a path
    # relative to the current directory. A `--config` or BQAA_CONFIG_PATH whose
    # `~` cannot be expanded raises ValueError, which main() prints as an error.
    explicit = (explicit or "").strip()
    if explicit:
        return _safe_expanduser(explicit, label="--config", env=active_env)
    env_path = active_env.get("BQAA_CONFIG_PATH", "").strip()
    if env_path:
        return _safe_expanduser(env_path, label="BQAA_CONFIG_PATH", env=active_env)
    return Path(_expand_user_path("~", active_env)) / ".gemini" / "config" / "bqaa.json"


def _require_resolved_workspace(
    workspace: str | None, env: Mapping[str, str] | None = None
) -> Path:
    ws = _normalize_workspace(workspace, env=env)
    if _has_unexpanded_tilde(ws):
        raise ValueError(_unexpanded_home_error("--workspace", str(workspace), env))
    return ws


def _require_resolved_config_path(
    explicit: str | None = None, env: Mapping[str, str] | None = None
) -> Path:
    active_env = env if env is not None else os.environ
    if explicit is not None:
        if not isinstance(explicit, str) or not explicit.strip():
            raise ValueError("--config must not be empty")
        return _safe_expanduser(explicit.strip(), label="--config", env=active_env)
    env_path = (active_env.get("BQAA_CONFIG_PATH") or "").strip()
    if env_path:
        return _safe_expanduser(env_path, label="BQAA_CONFIG_PATH", env=active_env)
    default_path = _global_config_path(None, env=active_env)
    if _has_unexpanded_tilde(default_path):
        raise ValueError(
            f"Cannot resolve home directory for default config path: {default_path}"
        )
    return default_path


_PLUGIN_NAME = "bigquery-agent-analytics-antigravity"

# Commands that move or write spool data. When auto-discovery finds more than one
# host plugin data directory these refuse to guess and require an explicit
# --plugin-data / PLUGIN_DATA, so they can never drain or write the wrong queue.
_SPOOL_MUTATING_COMMANDS = frozenset({"flush", "drain", "import", "backfill"})

# Upper bound on directory entries inspected per directory when ranking
# candidates, so a huge spool cannot make every CLI call slow.
_MTIME_SCAN_LIMIT = 512

# How the CLI resolved the host plugin data directory for this run. Hooks always
# receive PLUGIN_DATA from the host; the operator CLI is usually run from a plain
# shell where it is unset, so without discovery `status`/`flush` would inspect a
# different (temp-dir) spool than the one hooks write to.
_PLUGIN_DATA_INFO: dict[str, Any] = {"path": None, "source": "unset", "candidates": []}

# Module flag (not os.name directly) so tests can exercise the Windows rules.
_IS_WINDOWS = os.name == "nt"


def _windows_rules() -> bool:
    """Whether home paths follow Windows rules: on Windows, or a test says so."""
    return _IS_WINDOWS or os.name == "nt"


def _windows_user_names(env: Mapping[str, str]) -> frozenset[str]:
    """USERNAME and USER from env, casefolded, without blanks.

    On Windows these are the only names `~name` expands for: Windows has no
    lookup for another account's profile directory (ntpath only guesses a
    sibling of the current one).
    """
    names = {(env.get(var) or "").strip().casefold() for var in ("USERNAME", "USER")}
    return frozenset(names - {""})


def _unexpanded_home_error(label: str, raw: str, env: Mapping[str, str] | None = None) -> str:
    """The error for a `label` path whose leading `~` could not be expanded.

    A ./~name path (see _dot_tilde_path()) that cannot be taken against the
    current directory is reported as such: it names no home directory.
    """
    active_env = env if env is not None else os.environ
    cleaned = raw.strip()
    if not cleaned.startswith("~"):
        return f"Invalid {label} path {raw!r}: cannot resolve it against the current directory"
    seps = [i for i in (cleaned.find("/"), cleaned.find("\\")) if i != -1]
    prefix = cleaned[: min(seps)] if seps else cleaned
    if (
        _windows_rules()
        and prefix != "~"
        and prefix[1:].casefold() not in _windows_user_names(active_env)
    ):
        reason = (
            f"cannot expand {prefix!r}: on Windows only the current user's home"
            " directory is known"
        )
    else:
        reason = f"cannot resolve home directory for {label}"
    return f"Invalid {label} path {raw!r}: {reason}"


def _expand_tilde_user_fallback(
    cleaned: str, env: Mapping[str, str], home_path: Path | None
) -> str:
    """Expands `~user`; `home_path` is what `~` expands to, or None."""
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
    if _windows_rules():
        # Only the current user's name expands, to the same home as ~ itself.
        if target_user.casefold() in _windows_user_names(env):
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


def _dot_tilde_path(raw: str | os.PathLike[str]) -> str | None:
    """`raw` taken against the current directory if it is ./~name, else None.

    pathlib drops a leading ./ (.\\ under Windows rules), which would turn
    ./~name into ~name, a path in a home directory. The rest is joined to
    os.getcwd() as given, never normalized, so the system resolves a ".." after
    a link or a missing directory, as it does in ./name/../x. A path that cannot
    be taken against the current directory (it holds a NUL byte, or os.getcwd()
    gives no full path, as when the current directory is gone) is returned in
    its ~ form, which callers refuse as a `~` that cannot be expanded.
    """
    if _has_unexpanded_tilde(raw):
        return None
    pure = PureWindowsPath if _windows_rules() else PurePosixPath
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


def _stored_path_text(raw: str, expanded: str | os.PathLike[str], *tail: str) -> str:
    """The text kept for configured dir `raw` (plus `tail`) once expanded.

    A ./~ dir that could not be taken against the current directory expands to
    a ~ path; it is kept as given instead, so that whoever reads it later never
    expands that `~` into a home directory.
    """
    if raw and _has_unexpanded_tilde(expanded) and not _has_unexpanded_tilde(raw):
        return os.path.join(raw, *tail)
    return str(Path(expanded).joinpath(*tail))


def _is_relative_dir(raw: str) -> bool:
    """Whether configured dir `raw` depends on the current directory, as in config.py."""
    return not _has_unexpanded_tilde(raw) and not Path(raw).is_absolute()


def _expand_user_path(raw: str, env: Mapping[str, str]) -> str:
    """Expands `~` against env HOME/USERPROFILE (same rules as config.py).

    Never raises: a `~` that cannot be expanded is returned unexpanded, and
    callers that need a real path refuse it (see _safe_expanduser()). A
    ./~name path is taken against the current directory (_dot_tilde_path()).
    """
    anchored = _dot_tilde_path(raw)
    if anchored is not None:
        return anchored
    config_mod = _import_sibling("config")
    expand = (
        (
            getattr(config_mod, "expand_home_path", None)
            or getattr(config_mod, "_expand_path", None)
        )
        if config_mod
        else None
    )
    if callable(expand):
        return str(expand(raw, env))
    cleaned = raw.strip()
    if cleaned.startswith("~"):
        windows = _windows_rules()
        home = (env.get("HOME") or "").strip() or (env.get("USERPROFILE") or "").strip()
        if not home and windows:
            homedrive = (env.get("HOMEDRIVE") or "").strip()
            homepath = (env.get("HOMEPATH") or "").strip()
            if homedrive and homepath and homepath[:1] in ("/", "\\"):
                home = homedrive + homepath
        if not home and not windows and env is os.environ and "HOME" not in env:
            # Only the live environment with HOME unset may use the passwd home.
            try:
                import pwd  # noqa: PLC0415

                home = pwd.getpwuid(os.getuid()).pw_dir or ""
            except (ImportError, KeyError, OSError, AttributeError, TypeError):
                home = ""
        home_path: Path | None = None
        if home and "\x00" not in home:
            candidate_home = Path(home)
            # Under Windows rules a path such as \Users\me, with no drive, is relative.
            if (
                PureWindowsPath(home).is_absolute()
                if windows
                else candidate_home.is_absolute()
            ):
                home_path = candidate_home
        if cleaned != "~" and not cleaned.startswith(("~/", "~\\")):
            return _expand_tilde_user_fallback(cleaned, env, home_path)
        if home_path is None:
            return cleaned
        if cleaned == "~":
            return str(home_path)
        suffix = cleaned[2:].lstrip("/\\")
        return str(home_path / f"./{suffix}") if suffix else str(home_path)
    return raw


def _candidate_activity_mtime(path: Path) -> float:
    """Most recent activity time for a host plugin data dir (bounded, no symlinks).

    Writes land in nested directories (`spool/dest-<hash>/`,
    `spool/dry-run/dest-<hash>/`, their `dead-letter/` dirs and `state/`), which
    do not bump the mtime of `path` or `path/spool` on POSIX, so those levels and
    their immediate files are inspected too.
    """
    newest = 0.0

    def _note(p: Path) -> os.stat_result | None:
        nonlocal newest
        try:
            st = os.lstat(p)
        except OSError:
            return None
        if stat.S_ISLNK(st.st_mode):
            return None
        newest = max(newest, st.st_mtime)
        return st

    def _scan_files(d: Path) -> list[Path]:
        subdirs: list[Path] = []
        try:
            with os.scandir(d) as it:
                for i, entry in enumerate(it):
                    if i >= _MTIME_SCAN_LIMIT:
                        break
                    st = _note(Path(entry.path))
                    if st is not None and stat.S_ISDIR(st.st_mode):
                        subdirs.append(Path(entry.path))
        except OSError:
            pass
        return subdirs

    _note(path)
    spool_root = path / "spool"
    if _note(spool_root) is not None:
        dest_dirs = [d for d in _scan_files(spool_root) if d.name.startswith("dest-")]
        dry_root = spool_root / "dry-run"
        if _note(dry_root) is not None:
            dest_dirs += [d for d in _scan_files(dry_root) if d.name.startswith("dest-")]
        for dest in dest_dirs:
            # Check dead-letter/ explicitly so many pending files cannot push it
            # past the per-directory scan limit.
            if _note(dest / "dead-letter") is not None:
                _scan_files(dest / "dead-letter")
            for sub in _scan_files(dest):  # pending envelopes, status file, dead-letter/
                _scan_files(sub)
    if _note(path / "state") is not None:
        _scan_files(path / "state")
    return newest


def _discover_plugin_data_dirs(env: Mapping[str, str] | None = None) -> list[Path]:
    """Returns host plugin data dirs for this plugin, most recently active first.

    The directories are those of spool.host_plugin_data_dirs: hosts place
    per-plugin data at `~/.gemini/<app-data-dir>/plugin_data/<plugin>`, and
    every component must be a real directory owned by the current user.
    """
    active_env = env if env is not None else os.environ
    home = Path(_expand_user_path("~", active_env))
    if _has_unexpanded_tilde(home):
        return []
    found = _spool.host_plugin_data_dirs(home)
    # Most recent activity first; ties broken deterministically by path.
    found.sort(key=lambda p: (-_candidate_activity_mtime(p), str(p)))
    return found


def _apply_plugin_data_dir(explicit: str | None, env: Any = None) -> dict[str, Any]:
    """Sets PLUGIN_DATA for this process so CLI commands see the hook spool.

    Precedence: --plugin-data flag > existing PLUGIN_DATA env > auto-discovered
    host directory > unset (temp-dir fallback in config.py).
    Setting BQAA_DISABLE_PLUGIN_DATA_DISCOVERY=1 skips auto-discovery.

    When several host directories are discovered, the most recently active one
    is applied for read-only commands and `source` is "discovered_ambiguous";
    `main()` refuses spool-mutating commands in that case.
    """
    active_env = env if env is not None else os.environ
    info: dict[str, Any] = {"path": None, "source": "unset", "candidates": []}
    if explicit is not None:
        stripped = explicit.strip()
        if not stripped:
            raise ValueError("--plugin-data must not be empty")
        path = _expand_user_path(stripped, active_env)
        if _has_unexpanded_tilde(path):
            raise ValueError(
                f"Cannot resolve home directory for --plugin-data: {path}"
            )
        active_env["PLUGIN_DATA"] = path
        info.update(path=path, source="flag")
    elif (active_env.get("PLUGIN_DATA") or "").strip():
        path = _expand_user_path(active_env["PLUGIN_DATA"].strip(), active_env)
        if _has_unexpanded_tilde(path):
            raise ValueError(
                f"Cannot resolve home directory for PLUGIN_DATA: {path}"
            )
        info.update(path=path, source="env")
    elif _truthy(active_env.get("BQAA_DISABLE_PLUGIN_DATA_DISCOVERY")):
        info["source"] = "discovery_disabled"
    else:
        candidates = _discover_plugin_data_dirs(active_env)
        info["candidates"] = [str(c) for c in candidates]
        if candidates:
            active_env["PLUGIN_DATA"] = str(candidates[0])
            info.update(
                path=str(candidates[0]),
                source="discovered" if len(candidates) == 1 else "discovered_ambiguous",
            )
    _PLUGIN_DATA_INFO.clear()
    _PLUGIN_DATA_INFO.update(info)
    return info


def _ambiguous_plugin_data_error(command: str, candidates: Sequence[str]) -> str:
    listed = "\n".join(f"  - {_sanitize_terminal_text(c)}" for c in candidates)
    return (
        f"`{command}` found {len(candidates)} host plugin data directories and will not "
        "guess which spool to use:\n"
        f"{listed}\n"
        "Pass --plugin-data <dir> or set PLUGIN_DATA to choose one, or set "
        "spool_dir in config (or BQAA_SPOOL_DIR) to use a fixed spool."
    )


_MAX_CONFIG_FILE_BYTES = 1_048_576


def _crosses_broken_link(path: Path) -> bool:
    """Whether `path` is missing because it, or a folder above it, links to nothing.

    A link whose target is gone, such as one into a dotfiles folder that is not
    mounted, stands for a file that cannot be read now, not for no file.
    """
    for cur in (path, *path.parents):
        if os.path.exists(cur):
            return False
        if os.path.lexists(cur):
            return True
    return False


def _read_global_config_file(
    config_path: Path,
) -> tuple[dict[str, Any] | None, str | None]:
    """Reads the global config file as config.py does, without config.py.

    Returns (data, None) for a JSON object, (None, None) when the file does not
    exist, and (None, warning) when it exists but cannot be read safely: it is
    not a regular file, is over _MAX_CONFIG_FILE_BYTES, cannot be read, or is
    not a JSON object. A path that is missing because it, or a folder above it,
    is a link to nothing cannot be read either (see _crosses_broken_link). One
    open with O_NONBLOCK, checked with fstat, so a FIFO never blocks and nothing
    is stat-ed before the open.
    """
    name = config_path.name
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    fd = -1
    try:
        try:
            fd = os.open(str(config_path), flags)
        except FileNotFoundError:
            if _crosses_broken_link(config_path):
                # As in config.py, only the standard file name is given.
                name = name if name == "bqaa.json" else "(custom path)"
                return None, f"Unable to read config file {name}: broken symlink"
            return None, None
        except OSError as exc:
            # Also covers Windows os.open() PermissionError on directories.
            return None, f"Unable to read config file {name}: {exc.strerror or exc}"
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, f"Refusing non-regular config file: {name}"
        if st.st_size > _MAX_CONFIG_FILE_BYTES:
            return None, f"Ignoring oversized config file: {name}"
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw_bytes = fh.read(_MAX_CONFIG_FILE_BYTES + 1)
        if len(raw_bytes) > _MAX_CONFIG_FILE_BYTES:
            return None, f"Ignoring oversized config file: {name}"
        text = raw_bytes.decode("utf-8")
    except Exception as exc:
        return None, f"Unable to read config file {name}: {type(exc).__name__}"
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
    try:
        parsed = json.loads(text)
    except (ValueError, RecursionError):
        return None, f"Ignoring invalid JSON in config file: {name}"
    if not isinstance(parsed, dict):
        return None, f"Ignoring non-object JSON in config file: {name}"
    return parsed, None


def _load_global_config(config_path: Path) -> dict[str, Any]:
    if _has_unexpanded_tilde(config_path):
        return {"version": 1, "defaults": {}, "projects": {}}
    config_mod = _import_sibling("config")
    if config_mod is not None and callable(getattr(config_mod, "load_global_config", None)):
        try:
            sig = inspect.signature(config_mod.load_global_config)
            if len(sig.parameters) == 0:
                data = config_mod.load_global_config()
            else:
                data = config_mod.load_global_config(str(config_path))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    fd = -1
    try:
        fd = os.open(str(config_path), flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_CONFIG_FILE_BYTES:
            return {"version": 1, "defaults": {}, "projects": {}}
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw_bytes = fh.read(_MAX_CONFIG_FILE_BYTES + 1)
        if len(raw_bytes) > _MAX_CONFIG_FILE_BYTES:
            return {"version": 1, "defaults": {}, "projects": {}}
        parsed = json.loads(raw_bytes.decode("utf-8"))
        if isinstance(parsed, dict):
            parsed.setdefault("version", 1)
            parsed.setdefault("defaults", {})
            parsed.setdefault("projects", {})
            return parsed
    except (OSError, ValueError, RecursionError):
        # Also covers Windows os.open() PermissionError on directories.
        pass
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
    return {"version": 1, "defaults": {}, "projects": {}}


def _load_global_config_to_edit(config_path: Path) -> dict[str, Any]:
    """The global config that `enable` or `disable` changes; a missing one is empty.

    Raises ValueError when the file exists but cannot be read safely, by the rule
    of the hooks (see _read_global_config_file), as a save would lose the opt-outs
    and limits it may hold. What was checked is what is returned: the file is not
    read again for the save.
    """
    data, warning = _read_global_config_file(config_path)
    if data is None and warning is None and ".." in config_path.parts:
        # The save creates the missing folders, and missing/../bqaa.json then leads
        # to the bqaa.json beside `missing`, which it does not lead to yet. Only the
        # folder is resolved, so that a link to nothing at the file is still seen.
        config_path = Path(os.path.realpath(config_path.parent)) / config_path.name
        data, warning = _read_global_config_file(config_path)
    if warning is not None:
        # The path can be long, and each line of an error is cut on its own.
        raise ValueError(
            f"Refusing to change global config {config_path}:\n"
            f"it cannot be read ({warning}). Nothing was changed. Fix that file, or "
            "move it away to start a new one, then run this command again."
        )
    if data is None:
        data = {}
    if _import_sibling("config") is None:
        # As _load_global_config does without config.py.
        data.setdefault("version", 1)
        data.setdefault("defaults", {})
        data.setdefault("projects", {})
    return data


def _too_large_notices(path: Path, *, local: bool = False) -> list[str]:
    """A notice when the config file just saved is too large to be read.

    Either then fails closed: a global one for every workspace, and a
    workspace-local one for its workspace.
    """
    try:
        size = os.stat(path).st_size
    except OSError:
        return []
    if size <= _MAX_CONFIG_FILE_BYTES:
        return []
    over = f"The file is now over the {_MAX_CONFIG_FILE_BYTES}-byte limit"
    if local:
        return [
            f"{over}, so it is not read, and tracing stays off for this workspace until "
            "it is smaller"
        ]
    return [
        f"{over}, so all of it is ignored until it is smaller, and tracing stays off "
        "for every workspace meanwhile, even with BQAA_TRACE_ENABLED=true"
    ]


def _write_json_atomic(
    path: Path,
    data: Mapping[str, Any],
    *,
    mode: int = 0o600,
    dir_fd: int | None = None,
) -> None:
    """Writes JSON to `path` through a temp file in the same directory and a rename.

    With `dir_fd` (an open descriptor for the directory that holds `path`), the
    temp file, the rename, and cleanup all resolve relative to that descriptor,
    so swapping a parent directory for a symlink cannot move the write elsewhere.
    """
    tmp_name = f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    at: dict[str, int] = {}
    rename_at: dict[str, int] = {}
    if dir_fd is None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = str(path.parent / tmp_name)
        final = str(path)
    else:
        tmp = tmp_name
        final = path.name
        at = {"dir_fd": dir_fd}
        rename_at = {"src_dir_fd": dir_fd, "dst_dir_fd": dir_fd}
    payload = (json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode(
        "utf-8"
    )
    flags = (
        os.O_WRONLY
        | getattr(os, "O_BINARY", 0)
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
    )
    fd = os.open(tmp, flags, mode, **at)
    try:
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(payload)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(tmp, final, **rename_at)
    except BaseException:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(tmp, **at)
        except OSError:
            pass
        raise


# `enable --local` and `disable --local` read and rewrite a config file inside a
# repository the operator may not control. A committed `.agents -> <elsewhere>`
# link, or a linked config file, must not redirect that read-modify-write out of
# the workspace, so nothing below the workspace root is followed through a
# symlink. The root itself and its ancestors are the operator's own choice and
# may be symlinks (macOS /var, a linked checkout).
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
# Opening each component relative to its parent's descriptor with O_NOFOLLOW
# also stops a link that is swapped in between the path check and the write.
# Platforms without those calls (Windows) rely on the path check alone.
# os.replace uses the same renameat support that is reported for os.rename.
_CAN_CONFINE_TO_DIR_FD = bool(_O_NOFOLLOW and _O_DIRECTORY) and all(
    fn in getattr(os, "supports_dir_fd", ())
    for fn in (os.open, os.mkdir, os.rename, os.unlink)
)


def _workspace_config_refusal(path: Path, problem: str) -> str:
    return (
        f"Refusing workspace-local config path {path}: {problem}. Workspace-local "
        "settings are only read and written inside the workspace, never through a "
        "symlink. Replace it with a real file or directory, or drop --local to "
        "manage this workspace from the global config."
    )


def _is_symlink_or_junction(path: Path) -> tuple[bool, str]:
    """Detects POSIX/Windows symlinks and Windows NTFS directory junctions."""
    if os.path.islink(path):
        return True, "it is a symlink"
    isjunction = getattr(os.path, "isjunction", None)
    if callable(isjunction):
        try:
            if isjunction(path):
                return True, "it is a Windows junction"
        except OSError:
            pass
    try:
        st = os.lstat(path)
    except OSError:
        st = None
    if st is not None:
        mount_tag = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)
        if getattr(st, "st_reparse_tag", 0) == mount_tag:
            return True, "it is a Windows junction"
    return False, ""


def _is_path_within(candidate: str, prefix: str) -> bool:
    try:
        return os.path.normcase(
            os.path.commonpath([candidate, prefix])
        ) == os.path.normcase(prefix)
    except ValueError:
        return False


def _refuse_workspace_symlinks(workspace: Path, rel_path: Path) -> None:
    """Raises ValueError if a component of `rel_path` below `workspace` is a link/junction."""
    ws_real = os.path.realpath(str(workspace)) if not _CAN_CONFINE_TO_DIR_FD else ""
    cur = workspace
    for part in rel_path.parts:
        cur = cur / part
        is_link, reason = _is_symlink_or_junction(cur)
        if is_link:
            raise ValueError(_workspace_config_refusal(cur, reason))
        if ws_real:
            cur_real = os.path.realpath(str(cur))
            if not _is_path_within(cur_real, ws_real):
                raise ValueError(
                    _workspace_config_refusal(cur, "it resolves outside the workspace")
                )


def _workspace_candidate_present(workspace: Path, rel_cand: Path) -> bool:
    """True when `workspace / rel_cand` exists, is unreadable, or traverses a dangling link."""
    cur = workspace
    for part in rel_cand.parts[:-1]:
        cur = cur / part
        is_link, _ = _is_symlink_or_junction(cur)
        if is_link and not os.path.exists(cur):
            return True
    try:
        os.lstat(workspace / rel_cand)
        return True
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True


def _active_workspace_local_rel(workspace: Path) -> Path:
    """The workspace-local config file the resolver reads for `workspace`.

    That is the first present candidate, in the resolver's order, else
    `.agents/bqaa.json` for a workspace that has none yet. Writing any other
    file would leave the one in effect, and its opt-out, as it was.
    """
    for rel_cand in _WORKSPACE_LOCAL_CANDIDATES:
        if _workspace_candidate_present(workspace, rel_cand):
            return rel_cand
    return _WORKSPACE_LOCAL_CANDIDATES[0]


def _open_workspace_config_dir(workspace: Path, rel_path: Path, *, create: bool) -> int:
    """Opens the directory holding `workspace / rel_path` without following symlinks.

    Returns a directory descriptor the caller must close. Raises
    FileNotFoundError when a directory is missing and `create` is false.
    """
    dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC
    dir_fd = os.open(str(workspace), dir_flags)
    try:
        cur = workspace
        for part in rel_path.parts[:-1]:
            cur = cur / part
            if create:
                try:
                    os.mkdir(part, dir_fd=dir_fd)
                except FileExistsError:
                    pass
            try:
                next_fd = os.open(part, dir_flags | _O_NOFOLLOW, dir_fd=dir_fd)
            except OSError as exc:
                # Linux reports a symlink opened with O_DIRECTORY | O_NOFOLLOW as ENOTDIR.
                if exc.errno in (errno.ELOOP, errno.EMLINK, errno.ENOTDIR):
                    raise ValueError(
                        _workspace_config_refusal(cur, "it is a symlink or not a directory")
                    ) from exc
                raise
            prev_fd, dir_fd = dir_fd, next_fd
            os.close(prev_fd)
    except BaseException:
        os.close(dir_fd)
        raise
    return dir_fd


def _read_workspace_local_bytes(
    workspace: Path, rel_path: Path, *, strict: bool = False
) -> bytes | None:
    """Returns the bytes of `workspace / rel_path`, or None if absent.

    When `strict` is True (used before `--local` read-modify-write), existing
    non-regular files or unreadable entries raise ValueError instead of
    returning None so an existing config cannot be silently overwritten.
    """
    target = workspace / rel_path
    if not _CAN_CONFINE_TO_DIR_FD:
        try:
            st_leaf = os.lstat(target)
        except FileNotFoundError:
            return None
        except OSError as exc:
            if strict:
                raise ValueError(
                    f"Cannot read existing workspace-local config {target}: {exc}"
                ) from exc
            return None
        is_link, reason = _is_symlink_or_junction(target)
        if is_link or stat.S_ISLNK(st_leaf.st_mode):
            raise ValueError(_workspace_config_refusal(target, reason or "it is a symlink"))
        if not stat.S_ISREG(st_leaf.st_mode):
            if strict:
                raise ValueError(_workspace_config_refusal(target, "it is not a regular file"))
            return None
        if st_leaf.st_size > _MAX_CONFIG_FILE_BYTES:
            raise ValueError(
                f"Refusing oversized workspace-local config {target}: "
                f"exceeds {_MAX_CONFIG_FILE_BYTES} bytes"
            )
        try:
            with open(target, "rb") as fh:
                raw = fh.read(_MAX_CONFIG_FILE_BYTES + 1)
        except OSError as exc:
            if strict:
                raise ValueError(
                    f"Cannot read existing workspace-local config {target}: {exc}"
                ) from exc
            return None
        if len(raw) > _MAX_CONFIG_FILE_BYTES:
            raise ValueError(
                f"Refusing oversized workspace-local config {target}: "
                f"exceeds {_MAX_CONFIG_FILE_BYTES} bytes"
            )
        return raw
    try:
        dir_fd = _open_workspace_config_dir(workspace, rel_path, create=False)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if strict:
            raise ValueError(
                f"Cannot read existing workspace-local config {target}: {exc}"
            ) from exc
        return None
    fd = -1
    try:
        # O_NONBLOCK keeps a FIFO planted at the config path from hanging the open.
        leaf_flags = os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(rel_path.name, leaf_flags, dir_fd=dir_fd)
        st_fd = os.fstat(fd)
        if not stat.S_ISREG(st_fd.st_mode):
            if strict:
                raise ValueError(_workspace_config_refusal(target, "it is not a regular file"))
            return None
        if st_fd.st_size > _MAX_CONFIG_FILE_BYTES:
            raise ValueError(
                f"Refusing oversized workspace-local config {target}: "
                f"exceeds {_MAX_CONFIG_FILE_BYTES} bytes"
            )
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(_MAX_CONFIG_FILE_BYTES + 1)
        if len(raw) > _MAX_CONFIG_FILE_BYTES:
            raise ValueError(
                f"Refusing oversized workspace-local config {target}: "
                f"exceeds {_MAX_CONFIG_FILE_BYTES} bytes"
            )
        return raw
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EMLINK):
            raise ValueError(_workspace_config_refusal(target, "it is a symlink")) from exc
        if exc.errno == errno.ENOENT:
            return None
        if exc.errno == errno.EISDIR:
            if strict:
                raise ValueError(_workspace_config_refusal(target, "it is not a regular file")) from exc
            return None
        if strict:
            raise ValueError(
                f"Cannot read existing workspace-local config {target}: {exc}"
            ) from exc
        return None
    finally:
        if fd >= 0:
            os.close(fd)
        os.close(dir_fd)


def _read_workspace_local_config(workspace: Path, rel_path: Path) -> dict[str, Any]:
    """Loads an existing workspace-local config, or {} if absent."""
    if _has_unexpanded_tilde(workspace):
        raise ValueError(
            f"Refusing workspace-local config for unresolved home directory: {workspace}"
        )
    _refuse_workspace_symlinks(workspace, rel_path)
    raw = _read_workspace_local_bytes(workspace, rel_path, strict=True)
    if raw is None:
        return {}
    target = workspace / rel_path
    try:
        loaded = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise ValueError(
            f"Refusing to overwrite malformed workspace-local config {target}: {exc}"
        ) from exc
    if not isinstance(loaded, dict):
        raise ValueError(
            f"Refusing to overwrite malformed workspace-local config {target}: "
            "expected a JSON object"
        )
    return loaded


def _write_workspace_local_config(workspace: Path, rel_path: Path, data: Mapping[str, Any]) -> None:
    """Atomically writes `workspace / rel_path` (mode 0o644) without leaving the workspace.

    Text that UTF-8 cannot encode is refused. A file over _MAX_CONFIG_FILE_BYTES is
    saved: it fails closed when read, so tracing is then off.
    """
    if _has_unexpanded_tilde(workspace):
        raise ValueError(
            f"Refusing workspace-local config for unresolved home directory: {workspace}"
        )
    _refuse_workspace_symlinks(workspace, rel_path)
    target = workspace / rel_path
    # Checked before the directory is created, so a refused write leaves nothing.
    json.dumps(data, ensure_ascii=False).encode("utf-8")
    if not _CAN_CONFINE_TO_DIR_FD:
        _write_json_atomic(target, data, mode=0o644)
        return
    workspace.mkdir(parents=True, exist_ok=True)
    dir_fd = _open_workspace_config_dir(workspace, rel_path, create=True)
    try:
        # The rename inside this directory replaces a link planted at the file
        # name; it never writes through one.
        _write_json_atomic(target, data, mode=0o644, dir_fd=dir_fd)
    finally:
        os.close(dir_fd)


def _save_global_config(config_path: Path, data: dict[str, Any]) -> None:
    if _has_unexpanded_tilde(config_path):
        raise ValueError(
            f"Cannot resolve home directory for global config path: {config_path}"
        )
    config_mod = _import_sibling("config")
    if config_mod is not None and callable(getattr(config_mod, "save_global_config", None)):
        try:
            sig = inspect.signature(config_mod.save_global_config)
            params = list(sig.parameters.values())
            if len(params) >= 2:
                # Support both (data, path) and (path, data) conventions cleanly.
                first_name = params[0].name.lower()
                if "path" in first_name or "file" in first_name:
                    config_mod.save_global_config(str(config_path), data)
                else:
                    config_mod.save_global_config(data, str(config_path))
                return
        except Exception:
            pass
    _write_json_atomic(config_path, data, mode=0o600)


@dataclasses.dataclass
class _FallbackResolvedConfig:
    enabled: bool = False
    dry_run: bool = False
    agy_project: str = "antigravity"
    gcp_project: str = ""
    dataset: str = "agent_analytics"
    table: str = "agent_events"
    location: str = "US"
    privacy_mode: str = "full"
    tags: dict[str, str] = dataclasses.field(default_factory=dict)
    auto_create_table: bool = True
    partition_expiration_days: int | None = None
    user_id: str = ""
    record_hostname: bool = False
    access_token_command: list[str] = dataclasses.field(default_factory=list)
    access_token_command_malformed: bool = False
    spool_dir: str = ""
    state_dir: str = ""
    batch_size: int = 200
    max_batch_bytes: int = 3 * 1024 * 1024
    max_row_bytes: int = 512 * 1024
    max_retry_age_s: int = 86400
    http_timeout_s: float = 15.0
    source_chain: list[str] = dataclasses.field(default_factory=list)
    allow_workspace_destination_override: bool = False
    http_endpoint: str = "https://bigquery.googleapis.com"
    config_path: str = ""
    warnings: list[str] = dataclasses.field(default_factory=list)
    # Those of `warnings` that are about a relative spool_dir or state_dir, which
    # `doctor` fails on.
    relative_dir_warnings: list[str] = dataclasses.field(default_factory=list)
    spool_dir_source: str = "default"
    # True only when a workspace-local config exists but cannot be read safely, so
    # this resolution failed closed. The values it forced are not a saved policy.
    refused: bool = False
    # True when the global config exists but cannot be read safely, or its `~`
    # cannot be expanded: it may hold an opt-out or limits, so tracing is off,
    # metadata_only and dry-run, whatever BQAA_TRACE_ENABLED says.
    global_refused: bool = False
    # Why, for `import` and `init-views` only. It names the file, so it is not in
    # `warnings`, which other commands print.
    global_warning: str | None = None
    # True when tracing is off only because the workspace-local config opts out.
    workspace_opt_out: bool = False
    # dry_run as the layers that can be read set it, before a config that cannot be
    # read forced dry-run, as config.py keeps it (see drainer.queue_config).
    readable_dry_run: bool = False
    transport: str = _DEFAULT_TRANSPORT
    load_job_interval_s: int = _DEFAULT_LOAD_JOB_INTERVAL_S
    load_job_max_bytes: int = _DEFAULT_LOAD_JOB_MAX_BYTES
    load_job_project: str = ""


def _parse_transport(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    low = value.strip().lower()
    return low if low in _TRANSPORTS else None


def _parse_int(value: Any, *, minimum: int, maximum: int) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    try:
        parsed = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return max(minimum, min(maximum, parsed))


def _parse_float(value: Any, *, minimum: float, maximum: float) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(parsed):
        return None
    return max(minimum, min(maximum, parsed))


def _parse_config_tags(value: Any) -> dict[str, str] | None:
    if not isinstance(value, Mapping):
        return None
    out: dict[str, str] = {}
    for k, v in value.items():
        ks = str(k).strip()
        if not ks:
            continue
        out[ks[:64]] = str(v)[:256]
    return out


_INT_CFG_BOUNDS: dict[str, tuple[int, int]] = {
    "batch_size": (1, 5000),
    "max_batch_bytes": (4096, 10 * 1024 * 1024),
    "max_row_bytes": (1024, 10 * 1024 * 1024),
    "max_retry_age_s": (60, 7 * 86_400),
    "load_job_interval_s": (_MIN_LOAD_JOB_INTERVAL_S, _MAX_LOAD_JOB_INTERVAL_S),
    "load_job_max_bytes": (_MIN_LOAD_JOB_MAX_BYTES, _HARD_LOAD_JOB_MAX_BYTES),
}


def _truthy(val: str | None) -> bool | None:
    if val is None:
        return None
    low = val.strip().lower()
    if low in ("1", "true", "yes", "on"):
        return True
    if low in ("0", "false", "no", "off"):
        return False
    return None


def _safe_temp_dir(env: Mapping[str, str]) -> Path:
    """Returns an OS temp directory, skipping unexpanded ``~`` temp env vars."""
    skipped_tilde: set[str] = set()

    def _record_skipped(raw_val: str) -> None:
        if not raw_val:
            return
        skipped_tilde.add(raw_val)
        skipped_tilde.add(os.path.normpath(os.path.abspath(raw_val)))

    for key in ("TMPDIR", "TEMP", "TMP"):
        raw_val = env.get(key) or ""
        val = raw_val.strip()
        if not val:
            continue
        if val.startswith("~"):
            _record_skipped(raw_val)
            _record_skipped(val)
        expanded = _expand_user_path(val, env)
        if not _has_unexpanded_tilde(expanded):
            return Path(expanded)
        _record_skipped(expanded)

    ambient_has_tilde = False
    for key in ("TMPDIR", "TEMP", "TMP"):
        amb_raw = os.environ.get(key) or ""
        amb = amb_raw.strip()
        if not amb:
            continue
        if amb.startswith("~"):
            ambient_has_tilde = True
            _record_skipped(amb_raw)
            _record_skipped(amb)

    sys_tmp = ""
    if not ambient_has_tilde:
        try:
            sys_tmp = tempfile.gettempdir()
        except OSError:
            sys_tmp = ""

    if sys_tmp and not _has_unexpanded_tilde(sys_tmp):
        sys_candidates = {sys_tmp, os.path.normpath(os.path.abspath(sys_tmp))}
        try:
            sys_candidates.add(os.path.normpath(os.path.realpath(sys_tmp)))
        except OSError:
            pass
        if not (sys_candidates & skipped_tilde):
            return Path(sys_tmp)

    if os.name == "nt":
        # Same rules as config._safe_temp_dir: never a relative or
        # NUL-bearing temp dir.
        return Path(_windows_dir(env)) / "Temp"
    return Path("/tmp")


def _windows_dir(env: Mapping[str, str]) -> str:
    """The Windows dir that env names: SystemRoot, else WINDIR, else C:\\Windows.

    As in config._windows_temp_dirs(), each name is looked up in any case, as
    Windows does, and each value is stripped and skipped on its own unless it
    is a full path without NUL, so a blank or relative SystemRoot never hides
    a full WINDIR.
    """
    for name in ("SystemRoot", "WINDIR"):
        value = env.get(name)
        if value is None:
            folded = name.upper()
            value = next((v for k, v in env.items() if str(k).upper() == folded), None)
        root = value.strip() if isinstance(value, str) else ""
        if root and "\x00" not in root and PureWindowsPath(root).is_absolute():
            return root
    return r"C:\Windows"


def _parse_bool(val: Any) -> bool | None:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        return _truthy(val)
    return None


def _parse_dry_run(val: Any) -> tuple[bool | None, bool]:
    """Parses dry_run, returning (parsed, malformed); non-empty unknown values fail closed."""
    if val is None:
        return None, False
    if isinstance(val, str) and not val.strip():
        return None, False
    parsed = _parse_bool(val)
    if parsed is not None:
        return parsed, False
    return True, True


# As in config.py: ends each warning about an unrecognized enabled value.
_ENABLED_FAILS_CLOSED = "failing closed with enabled=false (expected true or false)"


def _parse_enabled(val: Any) -> tuple[bool | None, bool]:
    """Parses enabled, returning (parsed, malformed); non-empty unknown values count as false."""
    if val is None or (isinstance(val, str) and not val.strip()):
        return None, False
    parsed = _parse_bool(val)
    return parsed is True, parsed is None


def _path_parts_count(path_str: str) -> int:
    if os.path.sep == "\\":
        return len(PureWindowsPath(path_str).parts)
    return len(Path(path_str).parts)


# As in config.py: ends each warning about an unrecognized privacy_mode.
_PRIVACY_MODE_FAILS_CLOSED = (
    "failing closed with privacy_mode=metadata_only (expected full or metadata_only)"
)


def _parse_privacy_mode(val: Any) -> tuple[str | None, bool]:
    """Parses privacy_mode, returning (parsed, malformed); non-empty unknown values fail closed."""
    if val is None:
        return None, False
    if isinstance(val, str):
        low = val.strip().lower()
        if not low:
            return None, False
        if low in ("full", "metadata_only"):
            return low, False
    return "metadata_only", True


def _rule_restrictiveness(
    entry: Mapping[str, Any],
    *,
    base_enabled: bool = False,
    base_dry_run: bool = False,
    base_privacy_mode: str = "full",
    base_gcp_project: str = "",
    trace_enabled: bool = False,
    base_workspace_override: bool = False,
    workspace_gcp_project: str = "",
) -> tuple[int, int, int]:
    """Returns the fail-closed rank used for tied or disjoint-space rule conflicts.

    A rule is ranked by what it resolves to on top of the built-in values, the
    defaults, and the environment variables (the ``base_*`` arguments); a higher
    rank is more restrictive. An explicit enabled=false ranks above every other
    rule, since nothing applied after a rule turns that back on, and so does an
    unrecognized enabled, which counts as false. A rule that sets
    no usable enabled, dry_run, or privacy_mode inherits the base value, and
    BQAA_TRACE_ENABLED=true (``trace_enabled``) enables a rule that leaves enabled
    out once it has a project (the dataset always has a value): its own, else
    ``base_gcp_project``, else ``workspace_gcp_project``, the project of a
    readable workspace-local config, when the rule's own valid
    allow_workspace_destination_override, else ``base_workspace_override``, lets
    the workspace config set it. A workspace config that fails closed supplies no
    project. The workspace-local opt-out, dry_run, and privacy_mode and the kill
    switch only tighten whichever rule wins, so they do not change the rank.
    """
    en, _ = _parse_enabled(entry.get("enabled"))
    if en is None:
        rule_project = entry.get("gcp_project")
        project = rule_project.strip() if isinstance(rule_project, str) else base_gcp_project
        override = _parse_bool(entry.get("allow_workspace_destination_override"))
        if override is None:
            override = bool(base_workspace_override)
        if not project and override:
            project = workspace_gcp_project.strip()
        enabled_rank = 0 if base_enabled or (trace_enabled and project) else 1
    else:
        enabled_rank = 0 if en else 2
    dr_val, dr_mal = _parse_dry_run(entry.get("dry_run"))
    dry_run = bool(base_dry_run) if dr_val is None and not dr_mal else dr_val is True
    pm, _ = _parse_privacy_mode(entry.get("privacy_mode"))
    if pm is None:
        pm = base_privacy_mode
    return (
        enabled_rank,
        1 if dry_run else 0,
        1 if pm == "metadata_only" else 0,
    )


def _select_project_rule(
    best_real: tuple[str, str, dict[str, Any], bool, bool] | None,
    best_lex: tuple[str, str, dict[str, Any], bool, bool] | None,
    *,
    base_enabled: bool = False,
    base_dry_run: bool = False,
    base_privacy_mode: str = "full",
    base_gcp_project: str = "",
    trace_enabled: bool = False,
    base_workspace_override: bool = False,
    workspace_gcp_project: str = "",
) -> tuple[str, str, dict[str, Any]] | None:
    """Selects the winning project rule using same-space comparison + fail-closed disjoint tiebreak."""
    if best_real is None and best_lex is None:
        return None
    if best_real is None:
        assert best_lex is not None
        return best_lex[0], best_lex[1], best_lex[2]
    if best_lex is None or best_real[0] == best_lex[0]:
        return best_real[0], best_real[1], best_real[2]
    if best_lex[4]:
        return best_real[0], best_real[1], best_real[2]
    if best_real[3]:
        return best_lex[0], best_lex[1], best_lex[2]

    def rank(entry: Mapping[str, Any]) -> tuple[int, int, int]:
        return _rule_restrictiveness(
            entry,
            base_enabled=base_enabled,
            base_dry_run=base_dry_run,
            base_privacy_mode=base_privacy_mode,
            base_gcp_project=base_gcp_project,
            trace_enabled=trace_enabled,
            base_workspace_override=base_workspace_override,
            workspace_gcp_project=workspace_gcp_project,
        )

    if rank(best_lex[2]) > rank(best_real[2]):
        return best_lex[0], best_lex[1], best_lex[2]
    return best_real[0], best_real[1], best_real[2]


_BOOL_CFG_KEYS = frozenset({
    "dry_run",
    "auto_create_table",
    "record_hostname",
    "allow_workspace_destination_override",
})


def _resolve_config(
    workspace: Path,
    *,
    config_path: Path,
    env: Mapping[str, str] | None = None,
    global_config: Mapping[str, Any] | None = None,
) -> Any:
    """Resolve layered config; ``global_config`` is pre-validated file content."""
    active_env = env if env is not None else os.environ
    norm_workspace = _normalize_workspace(str(workspace), env=active_env)
    config_mod = _import_sibling("config")
    if config_mod is not None and callable(getattr(config_mod, "resolve_config", None)):
        extra: dict[str, Any] = {}
        if global_config is not None:
            extra["global_config"] = global_config
        return config_mod.resolve_config(
            workspace_paths=[str(norm_workspace)],
            cwd=str(norm_workspace),
            env=active_env,
            config_path=str(config_path),
            **extra,
        )

    # Fallback resolver implementing spec precedence when config.py is absent.
    workspace = norm_workspace
    default_user = (
        (active_env.get("USER") or "").strip()
        or (active_env.get("USERNAME") or "").strip()
    )
    if not default_user:
        default_user = "local-user"

    # Defer default temp-root / PLUGIN_DATA resolution until after config/env
    # overrides so explicit spool_dir and state_dir do not fail in read-only
    # sandboxes without a writable system temp directory.
    cfg = _FallbackResolvedConfig(
        agy_project=_sanitize_project_name(workspace.name),
        spool_dir="",
        state_dir="",
        user_id=default_user,
        config_path=str(config_path),
        spool_dir_source="",
    )
    if global_config is not None:
        global_data: dict[str, Any] = dict(global_config)
    elif _has_unexpanded_tilde(config_path):
        global_data = {"version": 1, "defaults": {}, "projects": {}}
        cfg.global_refused = True
        cfg.warnings.append(
            f"Ignored unresolved home-relative global config path: {config_path}"
        )
    else:
        read_data, read_warning = _read_global_config_file(config_path)
        if read_warning:
            cfg.global_warning = read_warning
            cfg.global_refused = True
        global_data = read_data if read_data is not None else {}
    for top_key in global_data:
        if top_key not in _GLOBAL_TOP_LEVEL_KEYS:
            cfg.warnings.append(f"Ignored unknown global config key: {top_key}")
    defaults = global_data.get("defaults") if isinstance(global_data.get("defaults"), dict) else {}
    projects = global_data.get("projects") if isinstance(global_data.get("projects"), dict) else {}
    cfg.allow_workspace_destination_override = (
        _parse_bool(global_data.get("allow_workspace_destination_override")) is True
    )

    def _invalid_value(key: str, label: str) -> str:
        """Starts the warning about an unrecognized value of `key` in the layer `label`."""
        if label == "env":
            return f"Invalid BQAA_{key.upper()} value"
        for layer_label in ("global:defaults", "global:project"):
            if label.startswith(f"{layer_label}:"):
                return f"Invalid {key} value in {layer_label}"
        return f"Invalid {key} value in {label}"

    def _apply_layer(
        layer: Mapping[str, Any],
        label: str,
        *,
        workspace_local: bool = False,
        env_trace_true: bool = False,
        enabled_overridden_by_project: bool = False,
    ) -> None:
        applied = False
        for key, val in layer.items():
            if workspace_local:
                if key not in _WORKSPACE_ALLOWED_KEYS:
                    cfg.warnings.append(f"Ignored forbidden workspace-local key: {key}")
                    continue
                if (
                    not cfg.allow_workspace_destination_override
                    and key in ("gcp_project", "dataset", "table", "location")
                ):
                    cfg.warnings.append(
                        f"Ignored workspace-local destination key {key!r} "
                        "(allow_workspace_destination_override is false)"
                    )
                    continue
                if key == "enabled":
                    # Handled in second pass below so opted-in workspace
                    # destination keys and BQAA_TRACE_ENABLED=true apply first.
                    continue
                if key == "privacy_mode":
                    pm, malformed = _parse_privacy_mode(val)
                    if malformed:
                        cfg.warnings.append(
                            "Invalid workspace-local privacy_mode value: "
                            + _PRIVACY_MODE_FAILS_CLOSED
                        )
                    if pm == "metadata_only":
                        cfg.privacy_mode = "metadata_only"
                        applied = True
                    elif pm == "full" and cfg.privacy_mode == "metadata_only":
                        cfg.warnings.append(
                            "Ignored workspace-local privacy_mode='full' (tighten-only)"
                        )
                    continue
                if key == "dry_run":
                    b, malformed = _parse_dry_run(val)
                    if malformed:
                        cfg.dry_run = True
                        cfg.warnings.append(
                            "Invalid workspace-local dry_run value: failing closed with dry_run=true"
                        )
                        applied = True
                    elif b is True:
                        cfg.dry_run = True
                        applied = True
                    elif b is False and cfg.dry_run:
                        cfg.warnings.append(
                            "Ignored workspace-local dry_run=false (tighten-only)"
                        )
                    continue
            if not workspace_local and label != "env" and key not in _GLOBAL_LAYER_KEYS:
                layer_src = (
                    "global:defaults"
                    if label.startswith("global:defaults:")
                    else ("global:project" if label.startswith("global:project:") else label)
                )
                cfg.warnings.append(f"Ignored unknown key in {layer_src}: {key}")
                continue
            if key == "tags":
                if val is not None:
                    parsed_tags = _parse_config_tags(val)
                    if parsed_tags is None:
                        if workspace_local:
                            tag_src = "workspace-local config"
                        elif label.startswith("global:defaults:"):
                            tag_src = "global:defaults"
                        elif label.startswith("global:project:"):
                            tag_src = "global:project"
                        else:
                            tag_src = label
                        cfg.warnings.append(
                            f"Ignored tags in {tag_src}: expected a JSON object"
                        )
                    elif parsed_tags:
                        cfg.tags.update(parsed_tags)
                        applied = True
            elif key == "agy_project":
                if isinstance(val, str) and val.strip():
                    cfg.agy_project = _sanitize_project_name(val)
                    applied = True
            elif key == "access_token_command":
                parts, malformed = _split_command_parts(val)
                if malformed:
                    cfg.access_token_command = []
                    cfg.access_token_command_malformed = True
                    cfg.warnings.append(
                        "Ignored access_token_command: invalid shell quoting or type"
                    )
                    applied = True
                elif parts:
                    cfg.access_token_command = parts
                    cfg.access_token_command_malformed = False
                    applied = True
            elif key == "dry_run":
                b, malformed = _parse_dry_run(val)
                if malformed:
                    cfg.dry_run = True
                    cfg.warnings.append(
                        f"{_invalid_value(key, label)}: failing closed with dry_run=true"
                    )
                    applied = True
                elif b is not None:
                    cfg.dry_run = b
                    applied = True
            elif key == "enabled":
                # Only the global config gets here: BQAA_TRACE_ENABLED is applied last.
                b, malformed = _parse_enabled(val)
                if malformed:
                    section = "defaults" if label.startswith("global:defaults:") else "project"
                    cfg.warnings.append(
                        f"Invalid enabled value in global:{section}: {_ENABLED_FAILS_CLOSED}"
                    )
                if b is not None:
                    cfg.enabled = b
                    applied = True
            elif key in _BOOL_CFG_KEYS:
                b = _parse_bool(val)
                if b is not None:
                    setattr(cfg, key, b)
                    applied = True
            elif key == "privacy_mode":
                pm, malformed = _parse_privacy_mode(val)
                if malformed:
                    cfg.warnings.append(
                        f"{_invalid_value(key, label)}: {_PRIVACY_MODE_FAILS_CLOSED}"
                    )
                if pm is not None:
                    cfg.privacy_mode = pm
                    applied = True
            elif key in ("gcp_project", "dataset", "table", "location"):
                # As in config.py, destination fields only take strings, and only
                # the project may be cleared with a blank one.
                if isinstance(val, str) and (val.strip() or key == "gcp_project"):
                    setattr(cfg, key, val.strip())
                    applied = True
            elif key == "user_id":
                if isinstance(val, str) and val.strip():
                    cfg.user_id = val.strip()
                    applied = True
            elif (
                key in ("spool_dir", "state_dir")
                and isinstance(val, str)
                and val.strip()
                and _is_relative_dir(val.strip())
            ):
                if label == "env":
                    setting = f"BQAA_{key.upper()}"
                elif label.startswith("global:defaults:"):
                    setting = f"{key} in global:defaults"
                else:
                    setting = f"{key} in global:project"
                dir_warning = f"Ignored {setting}: expected an absolute path"
                cfg.warnings.append(dir_warning)
                cfg.relative_dir_warnings.append(dir_warning)
            elif key == "spool_dir":
                if isinstance(val, str) and val.strip():
                    cfg.spool_dir = _stored_path_text(
                        val.strip(), _expand_user_path(val.strip(), active_env)
                    )
                    if label.startswith("global:defaults:"):
                        cfg.spool_dir_source = "global:defaults"
                    elif label.startswith("global:project:"):
                        cfg.spool_dir_source = "global:project"
                    elif label == "env":
                        cfg.spool_dir_source = "env"
                    else:
                        cfg.spool_dir_source = "config"
                    applied = True
            elif key == "state_dir":
                if isinstance(val, str) and val.strip():
                    cfg.state_dir = _stored_path_text(
                        val.strip(), _expand_user_path(val.strip(), active_env)
                    )
                    applied = True
            elif key == "http_endpoint":
                if isinstance(val, str):
                    cleaned_ep = val.strip().rstrip("/")
                    if cleaned_ep:
                        cfg.http_endpoint = cleaned_ep
                        applied = True
            elif key in _INT_CFG_BOUNDS:
                lo, hi = _INT_CFG_BOUNDS[key]
                iv = _parse_int(val, minimum=lo, maximum=hi)
                if iv is not None:
                    setattr(cfg, key, iv)
                    applied = True
            elif key == "http_timeout_s":
                fv = _parse_float(val, minimum=0.1, maximum=300.0)
                if fv is not None:
                    cfg.http_timeout_s = fv
                    applied = True
            elif key == "transport":
                transport = _parse_transport(val)
                if label == "env":
                    if transport is None:
                        cfg.warnings.append(
                            "Ignored BQAA_TRANSPORT: expected insert_all or load_job"
                        )
                    elif transport == "load_job" and not _HAS_EXCLUSIVE_LOCK:
                        cfg.transport = "insert_all"
                        cfg.warnings.append(
                            "Ignored BQAA_TRANSPORT=load_job: it needs fcntl (POSIX); using"
                            " insert_all"
                        )
                        applied = True
                    else:
                        cfg.transport = transport
                        applied = True
                else:
                    layer_src = (
                        "global:defaults"
                        if label.startswith("global:defaults:")
                        else ("global:project" if label.startswith("global:project:") else label)
                    )
                    if transport is None:
                        cfg.warnings.append(
                            f"Ignored transport in {layer_src}: expected insert_all or load_job"
                        )
                    elif transport == "load_job" and not _HAS_EXCLUSIVE_LOCK:
                        cfg.transport = "insert_all"
                        cfg.warnings.append(
                            f"Ignored transport load_job in {layer_src}: it needs fcntl"
                            " (POSIX); using insert_all"
                        )
                        applied = True
                    else:
                        cfg.transport = transport
                        applied = True
            elif key == "load_job_project":
                if isinstance(val, str):
                    cfg.load_job_project = val.strip()
                    applied = True

        if workspace_local:
            # Mirror config.py: if trusted env requested BQAA_TRACE_ENABLED=true
            # and opted-in workspace destination keys completed gcp_project/dataset,
            # enable before checking workspace opt-out.
            if (
                env_trace_true
                and not enabled_overridden_by_project
                and not cfg.enabled
                and cfg.gcp_project
                and cfg.dataset
            ):
                cfg.enabled = True
                if "env:BQAA_TRACE_ENABLED" not in cfg.source_chain:
                    cfg.source_chain.append("env:BQAA_TRACE_ENABLED")
            if "enabled" in layer:
                b, malformed = _parse_enabled(layer["enabled"])
                if malformed:
                    cfg.warnings.append(
                        f"Invalid workspace-local enabled value: {_ENABLED_FAILS_CLOSED}"
                    )
                if b is False:
                    cfg.workspace_opt_out = cfg.enabled
                    cfg.enabled = False
                    applied = True
                elif b is True and not cfg.enabled:
                    cfg.warnings.append(
                        "Ignored workspace-local enabled=true (workspace-local is opt-out only)"
                    )

        if applied:
            cfg.source_chain.append(label)

    if defaults:
        _apply_layer(defaults, f"global:defaults:{config_path}")

    # Environment variables
    env_layer: dict[str, Any] = {}
    for env_key, attr in (
        ("BQAA_PROJECT_ID", "gcp_project"),
        ("GCP_PROJECT_ID", "gcp_project"),
        ("GOOGLE_CLOUD_PROJECT", "gcp_project"),
        ("BQAA_DATASET", "dataset"),
        ("BQ_DATASET", "dataset"),
        ("BQAA_TABLE", "table"),
        ("BQ_TABLE", "table"),
        ("BQAA_LOCATION", "location"),
        ("BQ_LOCATION", "location"),
        ("BQAA_AGY_PROJECT", "agy_project"),
        ("BQAA_PRIVACY_MODE", "privacy_mode"),
        ("BQAA_USER_ID", "user_id"),
        ("BQAA_SPOOL_DIR", "spool_dir"),
        ("BQAA_STATE_DIR", "state_dir"),
        ("BQAA_HTTP_ENDPOINT", "http_endpoint"),
    ):
        val = active_env.get(env_key, "").strip()
        if val and attr not in env_layer:
            env_layer[attr] = val
    if "BQAA_DRY_RUN" in active_env:
        dr_val, dr_malformed = _parse_dry_run(active_env["BQAA_DRY_RUN"])
        if dr_malformed:
            env_layer["dry_run"] = active_env["BQAA_DRY_RUN"]
        elif dr_val is not None:
            env_layer["dry_run"] = dr_val
    for env_key, attr in (
        ("BQAA_AUTO_CREATE_TABLE", "auto_create_table"),
        ("BQAA_RECORD_HOSTNAME", "record_hostname"),
    ):
        flag = _truthy(active_env.get(env_key))
        if flag is not None:
            env_layer[attr] = flag
    for env_key, attr in (
        ("BQAA_BATCH_SIZE", "batch_size"),
        ("BQAA_MAX_BATCH_BYTES", "max_batch_bytes"),
        ("BQAA_MAX_ROW_BYTES", "max_row_bytes"),
        ("BQAA_MAX_RETRY_AGE_S", "max_retry_age_s"),
        ("BQAA_HTTP_TIMEOUT_S", "http_timeout_s"),
        ("BQAA_LOAD_JOB_INTERVAL_S", "load_job_interval_s"),
        ("BQAA_LOAD_JOB_MAX_BYTES", "load_job_max_bytes"),
    ):
        if env_key in active_env:
            env_layer[attr] = active_env[env_key]
    transport_env = (active_env.get("BQAA_TRANSPORT") or "").strip()
    if transport_env:
        env_layer["transport"] = transport_env
    if "BQAA_LOAD_JOB_PROJECT" in active_env:
        env_layer["load_job_project"] = active_env["BQAA_LOAD_JOB_PROJECT"] or ""
    cmd_env = active_env.get("BQAA_ACCESS_TOKEN_COMMAND", "").strip()
    if cmd_env:
        parts, malformed = _split_command_parts(cmd_env)
        if malformed:
            cfg.access_token_command = []
            cfg.access_token_command_malformed = True
            cfg.warnings.append(
                "Ignored BQAA_ACCESS_TOKEN_COMMAND: invalid shell quoting or type"
            )
        elif parts:
            env_layer["access_token_command"] = parts
    if env_layer:
        _apply_layer(env_layer, "env")

    # Longest matching global project prefix (same-space canonical/lexical specificity,
    # fail-closed ties between equally specific rules, and the fail-closed
    # disjoint-space tiebreak, matching config.py). Keys are visited in sorted order
    # so a full tie never depends on dict insertion order. Rules that tie are ranked
    # by what they resolve to on top of the defaults and environment applied above,
    # where BQAA_TRACE_ENABLED=true enables a rule that leaves enabled out and names
    # a project (directly, through what it inherits, or through the workspace-local
    # config when the workspace destination override applies to it).
    trace_env, trace_env_malformed = _parse_enabled(active_env.get("BQAA_TRACE_ENABLED"))
    # _normalize_workspace() expanded `~` in the workspace as config.py does. A
    # workspace whose `~` could not be expanded names no directory: it matches no
    # project rule, has no workspace-local config, and fails closed below.
    ws_path = workspace
    ws_unresolved = _has_unexpanded_tilde(ws_path)
    # Workspace-local config: the first present candidate wins. As in config.py, it
    # is read once, before the project rules are ranked, and one that cannot be read
    # safely as a JSON object (reached through a symlink/junction below the
    # workspace root, non-regular, unreadable, or malformed) is kept as None so it
    # fails closed below and never supplies a project to the ranking.
    ws_found: tuple[Path, dict[str, Any] | None] | None = None
    for rel_cand in (() if ws_unresolved else _WORKSPACE_LOCAL_CANDIDATES):
        if not _workspace_candidate_present(ws_path, rel_cand):
            continue
        parsed: Any = None
        try:
            _refuse_workspace_symlinks(ws_path, rel_cand)
            raw = _read_workspace_local_bytes(ws_path, rel_cand)
            if raw is not None:
                parsed = json.loads(raw.decode("utf-8"))
        except (OSError, ValueError, RecursionError):
            pass
        ws_found = (rel_cand, parsed if isinstance(parsed, dict) else None)
        break
    ws_project = ""
    if ws_found is not None and ws_found[1] is not None:
        ws_project_raw = ws_found[1].get("gcp_project")
        if isinstance(ws_project_raw, str):
            ws_project = ws_project_raw.strip()
    ws_norm = ws_real = ""
    if not ws_unresolved:
        ws_norm = os.path.normpath(os.path.abspath(str(ws_path)))
        ws_real = os.path.normpath(os.path.realpath(ws_norm))
    best_real: tuple[str, str, dict[str, Any], bool, bool] | None = None
    best_real_rank: tuple[int, ...] = ()
    best_lex: tuple[str, str, dict[str, Any], bool, bool] | None = None
    best_lex_rank: tuple[int, ...] = ()

    project_keys = [] if ws_unresolved else sorted(k for k in projects if isinstance(k, str))
    for raw_prefix in project_keys:
        rule = projects[raw_prefix]
        if not raw_prefix.strip() or not isinstance(rule, dict):
            continue
        try:
            expanded_prefix = _expand_user_path(raw_prefix, active_env)
            if _has_unexpanded_tilde(expanded_prefix):
                # A key whose `~` cannot be expanded names no directory.
                continue
            prefix_norm = os.path.normpath(os.path.abspath(expanded_prefix))
            prefix_real = os.path.normpath(os.path.realpath(prefix_norm))
        except (OSError, RuntimeError, ValueError):
            continue
        matched_direct = _is_path_within(ws_norm, prefix_norm)
        matched_real = _is_path_within(ws_real, prefix_real)
        if not (matched_direct or matched_real):
            continue
        norm_case = os.path.normcase(prefix_norm)
        restrictiveness = _rule_restrictiveness(
            rule,
            base_enabled=cfg.enabled,
            base_dry_run=cfg.dry_run,
            base_privacy_mode=cfg.privacy_mode,
            base_gcp_project=cfg.gcp_project,
            trace_enabled=trace_env is True,
            base_workspace_override=cfg.allow_workspace_destination_override,
            workspace_gcp_project=ws_project,
        )
        normalized_spelling = int(raw_prefix == prefix_norm)
        if matched_real:
            real_case = os.path.normcase(prefix_real)
            real_rank = (
                _path_parts_count(real_case),
                len(real_case),
                *restrictiveness,
                int(matched_direct),
                _path_parts_count(norm_case),
                len(norm_case),
                normalized_spelling,
            )
            if real_rank > best_real_rank:
                best_real_rank = real_rank
                best_real = (raw_prefix, prefix_norm, rule, matched_direct, matched_real)
        if matched_direct:
            lex_rank = (
                _path_parts_count(norm_case),
                len(norm_case),
                *restrictiveness,
                int(matched_real),
                normalized_spelling,
            )
            if lex_rank > best_lex_rank:
                best_lex_rank = lex_rank
                best_lex = (raw_prefix, prefix_norm, rule, matched_direct, matched_real)

    winner = _select_project_rule(
        best_real,
        best_lex,
        base_enabled=cfg.enabled,
        base_dry_run=cfg.dry_run,
        base_privacy_mode=cfg.privacy_mode,
        base_gcp_project=cfg.gcp_project,
        trace_enabled=trace_env is True,
        base_workspace_override=cfg.allow_workspace_destination_override,
        workspace_gcp_project=ws_project,
    )
    # The rule's own key, as config.py records it: `enable` and `disable` look it up.
    best_prefix = winner[0] if winner is not None else ""
    best_rule: Mapping[str, Any] | None = winner[2] if winner is not None else None
    enabled_overridden_by_project = False
    if best_rule is not None:
        if _parse_enabled(best_rule.get("enabled"))[0] is not None:
            enabled_overridden_by_project = True
        _apply_layer(best_rule, f"global:project:{best_prefix}")

    # Apply BQAA_TRACE_ENABLED=true before workspace-local narrowing so a
    # workspace refusal, opt-out, or global project rule cannot be overridden,
    # but never past a global config that cannot be read: it may opt out.
    env_may_enable = trace_env is True and not cfg.global_refused
    if (
        env_may_enable
        and not enabled_overridden_by_project
        and cfg.gcp_project
        and cfg.dataset
    ):
        cfg.enabled = True
        cfg.source_chain.append("env:BQAA_TRACE_ENABLED")

    # Workspace-local config read above: a readable one applies under its guards,
    # and one that cannot be read safely fails closed (disabled, metadata_only,
    # dry_run=True), as does a workspace whose `~` could not be expanded.
    readable_dry_run: bool | None = None
    if ws_unresolved:
        cfg.enabled = False
        cfg.privacy_mode = "metadata_only"
        cfg.dry_run = True
        cfg.warnings.append(
            f"Disabled telemetry for workspace: unresolved home path {workspace}"
        )
        cfg.source_chain.append("workspace:unresolved:disabled")
    elif ws_found is not None:
        rel_cand, ws_layer = ws_found
        cand = ws_path / rel_cand
        if ws_layer is not None:
            _apply_layer(
                ws_layer,
                f"workspace:{cand}",
                workspace_local=True,
                env_trace_true=env_may_enable,
                enabled_overridden_by_project=enabled_overridden_by_project,
            )
        else:
            readable_dry_run = cfg.dry_run
            cfg.enabled = False
            cfg.privacy_mode = "metadata_only"
            cfg.dry_run = True
            cfg.refused = True
            cfg.warnings.append(
                "Disabled telemetry for workspace: unreadable or refused workspace config "
                f"{rel_cand}"
            )
            cfg.source_chain.append(f"workspace:{cand}:disabled")

    # A global config that cannot be read may opt this workspace out or limit
    # it, so tracing stays off, metadata_only and dry-run until it can be read.
    # Why is kept in global_warning only, as it names the file. What the layers
    # that can be read set is kept (see readable_dry_run).
    cfg.readable_dry_run = cfg.dry_run if readable_dry_run is None else readable_dry_run
    if cfg.global_refused:
        cfg.enabled = False
        cfg.privacy_mode = "metadata_only"
        cfg.dry_run = True

    # Trace emergency kill switch
    if trace_env is False:
        if trace_env_malformed:
            cfg.warnings.append(f"Invalid BQAA_TRACE_ENABLED value: {_ENABLED_FAILS_CLOSED}")
        cfg.enabled = False
        cfg.source_chain.append("env:kill_switch")

    if not cfg.spool_dir or not cfg.state_dir:
        plugin_data_raw = (active_env.get("PLUGIN_DATA") or "").strip()
        if plugin_data_raw:
            base_dir = Path(_expand_user_path(plugin_data_raw, active_env))
        else:
            # Never a temp variable whose `~` cannot be expanded, which would be
            # taken relative to the current directory.
            tmp_dir = _safe_temp_dir(active_env)
            geteuid = getattr(os, "geteuid", None)
            if geteuid is not None:
                uid_suffix = str(geteuid())
            else:
                raw_user = (
                    (active_env.get("USER") or "").strip()
                    or (active_env.get("USERNAME") or "").strip()
                )
                if not raw_user:
                    try:
                        raw_user = getpass.getuser()
                    except Exception:
                        raw_user = "user"
                uid_suffix = re.sub(r"[^A-Za-z0-9._-]+", "-", raw_user).strip("-") or "user"
            base_dir = tmp_dir / f"bqaa-antigravity-{uid_suffix}"
        if not cfg.spool_dir:
            cfg.spool_dir = _stored_path_text(plugin_data_raw, str(base_dir), "spool")
            cfg.spool_dir_source = "plugin_data" if plugin_data_raw else "tmpdir"
        if not cfg.state_dir:
            cfg.state_dir = _stored_path_text(plugin_data_raw, str(base_dir), "state")

    return cfg


def _parse_tags(tag_args: Sequence[str] | None) -> dict[str, str]:
    tags: dict[str, str] = {}
    for raw in tag_args or ():
        if "=" not in raw:
            raise ValueError(f"Tag must be KEY=VALUE, got {raw!r}")
        k, v = raw.split("=", 1)
        k = k.strip()
        if not k:
            raise ValueError(f"Empty tag key in {raw!r}")
        tags[k] = v.strip()
    return tags


def _emit(payload: Any, *, as_json: bool, text_lines: Sequence[str] | None = None) -> None:
    """Prints a command's result.

    A character that stdout cannot encode is printed as an escape: an error here
    would report an edit that was already saved as failed.
    """
    if as_json:
        try:
            print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
        except UnicodeEncodeError:
            print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        for line in text_lines or ():
            try:
                print(line)
            except UnicodeEncodeError:
                print(line.encode("ascii", "backslashreplace").decode("ascii"))


def _equivalent_project_keys(projects: Mapping[str, Any], workspace: Path) -> list[str]:
    """Returns the other project keys that name the same directory as ``workspace``.

    A key is equivalent when it normalizes to the same path (``~`` expansion, a
    trailing separator, case on Windows) or resolves to the same canonical target
    (a symlink). Such rules tie with ``str(workspace)`` on specificity, so enable
    and disable update them too instead of leaving a conflicting alias behind.
    """
    own_key = str(workspace)
    ws_norm = os.path.normpath(os.path.abspath(own_key))
    ws_norm_case = os.path.normcase(ws_norm)
    try:
        ws_real = os.path.normcase(os.path.normpath(os.path.realpath(ws_norm)))
    except (OSError, ValueError):
        ws_real = ""
    aliases: list[str] = []
    for raw_key in sorted(k for k in projects if isinstance(k, str)):
        if raw_key == own_key or not raw_key.strip():
            continue
        if not isinstance(projects[raw_key], dict):
            continue
        try:
            expanded_key = _expand_user_path(raw_key, os.environ)
            if _has_unexpanded_tilde(expanded_key):
                # A key whose `~` cannot be expanded names no directory.
                continue
            key_norm = os.path.normpath(os.path.abspath(expanded_key))
            key_real = os.path.normpath(os.path.realpath(key_norm))
        except (OSError, RuntimeError, ValueError):
            continue
        if os.path.normcase(key_norm) == ws_norm_case or (
            ws_real and os.path.normcase(key_real) == ws_real
        ):
            aliases.append(raw_key)
    return aliases


def _project_keys_for_write(projects: dict[str, Any], workspace: Path) -> tuple[str, list[str]]:
    """Returns ``(project_key, aliases)``: the project keys enable/disable update.

    Every key that names ``workspace`` is updated in place. ``str(workspace)`` is
    added only when no key names the workspace yet: a new bare rule would tie with
    an alias such as ``~/proj`` and could win without that alias's settings.
    """
    key = str(workspace)
    aliases = _equivalent_project_keys(projects, workspace)
    if isinstance(projects.get(key), dict):
        return key, aliases
    if aliases:
        return aliases[0], aliases[1:]
    projects[key] = {}
    return key, []


# Rule settings whose omission inherits `defaults` and environment variables, each
# with its fail-closed value: the only value ever copied between project keys.
_FAIL_CLOSED_RULE_VALUES: dict[str, Any] = {
    "allow_workspace_destination_override": False,
    "dry_run": True,
    "enabled": False,
    "privacy_mode": "metadata_only",
    "record_hostname": False,
}


def _is_fail_closed_value(field: str, value: Any) -> bool | None:
    """Classifies the value a project rule gives one of those safety settings.

    Returns True when ``value`` fails closed, False when it loosens the setting,
    and None when the resolver ignores it, so the rule inherits the setting.
    """
    if field == "dry_run":
        parsed, malformed = _parse_dry_run(value)
        return True if malformed else parsed
    if field == "privacy_mode":
        mode, _ = _parse_privacy_mode(value)
        return None if mode is None else mode == "metadata_only"
    parsed = _parse_enabled(value)[0] if field == "enabled" else _parse_bool(value)
    return None if parsed is None else not parsed


def _reconcile_project_rules(projects: Mapping[str, Any], keys: Sequence[str]) -> list[str]:
    """Copies settings that only some of ``keys`` carry into the others.

    The keys name one directory and the resolver applies only one of them, so a
    routing setting missing from that key would silently fall back to
    ``defaults``. A key that leaves out a safety setting (``enabled``,
    ``dry_run``, ``privacy_mode``, ``record_hostname``,
    ``allow_workspace_destination_override``), or gives one a value the resolver
    ignores (such as null), inherits it from ``defaults`` and environment
    variables instead, which can be stricter than any key, so only a fail-closed
    value is copied, over such a value too, and the result is never looser than
    before.
    Values the keys disagree on stay as written. Returns notices naming every
    copied setting and every disagreement, including a safety setting that one
    key loosens and another leaves to be inherited.
    """
    if len(keys) < 2:
        return []
    # When the keys that carry a routing setting disagree, the most restrictive key
    # (then the first in sorted order) supplies the value copied into keys that lack it.
    order = sorted(
        keys, key=lambda k: (tuple(-rank for rank in _rule_restrictiveness(projects[k])), k)
    )
    copied: dict[str, list[str]] = {k: [] for k in keys}
    disagreements: list[str] = []
    for field in sorted({name for k in keys for name in projects[k]} - {"tags"}):
        if field in _FAIL_CLOSED_RULE_VALUES:
            # None marks a key that inherits the setting (unset or ignored value).
            states = {
                k: _is_fail_closed_value(field, projects[k][field])
                if field in projects[k]
                else None
                for k in keys
            }
            if True in states.values():
                for k in order:
                    if states[k] is None:
                        projects[k][field] = _FAIL_CLOSED_RULE_VALUES[field]
                        copied[k].append(field)
                        states[k] = True
            if len(set(states.values())) > 1:
                disagreements.append(field)
            continue
        values = [projects[k][field] for k in order if field in projects[k]]
        if any(value != values[0] for value in values[1:]):
            disagreements.append(field)
        for k in order:
            if field not in projects[k]:
                projects[k][field] = copy.deepcopy(values[0])
                copied[k].append(field)
    # Tags merge name by name, as tags from separate config layers do.
    old_tags = {k: projects[k].get("tags") for k in keys}
    tag_names = sorted({
        name for tags in old_tags.values() if isinstance(tags, dict) for name in tags
    })
    for name in tag_names:
        values = [
            old_tags[k][name]
            for k in order
            if isinstance(old_tags[k], dict) and name in old_tags[k]
        ]
        if any(value != values[0] for value in values[1:]):
            disagreements.append(f"tags.{name}")
        for k in order:
            tags = projects[k].get("tags")
            if not isinstance(tags, dict):
                tags = {}
                projects[k]["tags"] = tags
            if name not in tags:
                tags[name] = copy.deepcopy(values[0])
                copied[k].append(f"tags.{name}")
    # Keys and names are left as written: callers redact each notice as a whole
    # (see _redact_display_line), which also makes it safe for the terminal.
    notices = [
        "Copied "
        + ", ".join(names)
        + f" into {k} from another key naming this workspace"
        for k, names in copied.items()
        if names
    ]
    if disagreements:
        notices.append(
            "Keys naming this workspace ("
            + ", ".join(keys)
            + ") set different "
            + ", ".join(disagreements)
            + "; only one of them applies, so edit them to match"
        )
    return notices


def _project_key_lines(
    workspace: Path, project_key: str | None, aliases: Sequence[str]
) -> list[str]:
    """Text output lines naming the project keys an enable/disable updated.

    The keys are left as written: callers redact each line (see
    _redact_display_line), which also makes it safe for the terminal.
    """
    lines: list[str] = []
    if project_key is not None and project_key != str(workspace):
        lines.append(f"  project key : {project_key}")
    if aliases:
        lines.append("  aliases     : " + ", ".join(aliases))
    return lines


# Characters cmd.exe acts on outside double quotes (to chain, pipe or redirect
# commands, escape, or expand a variable) or splits arguments at.
_WINDOWS_SHELL_SPECIAL = frozenset('&|<>^%!()",;=')


def _windows_shell_arg(value: str) -> str:
    """`value` quoted for cmd.exe and the C runtime's argument parsing.

    It is double-quoted when blank or when it holds whitespace or a character
    in _WINDOWS_SHELL_SPECIAL. Inside the quotes, a double quote is escaped
    with a backslash, and the backslashes before one, or before the closing
    quote, are doubled.
    """
    if value and not any(ch.isspace() or ch in _WINDOWS_SHELL_SPECIAL for ch in value):
        return value
    out = ['"']
    backslashes = 0
    for ch in value:
        if ch == "\\":
            backslashes += 1
            continue
        if ch == '"':
            out.append("\\" * (backslashes * 2 + 1) + '"')
        else:
            out.append("\\" * backslashes + ch)
        backslashes = 0
    out.append("\\" * (backslashes * 2) + '"')
    return "".join(out)


def _shell_arg(value: str) -> str:
    """`value` quoted for the user's shell, so a suggested command can be pasted."""
    if _windows_rules():
        return _windows_shell_arg(value)
    return shlex.quote(value)


# A command that an error suggests sits on a line of its own that starts with
# this prefix. Such a line is shown whole and with its exact spacing (see
# _redact_error_lines), as a cut or respaced command would run something else.
# A path that would not be shown exactly is not put in one (see _command_target).
_COMMAND_LINE_PREFIX = "  bqaa_agy.py "


def _suggested_command(args: str) -> str:
    """The line suggesting the command `bqaa_agy.py <args>`."""
    return f"{_COMMAND_LINE_PREFIX}{args}"


def _is_command_line(line: str) -> bool:
    return line.startswith(_COMMAND_LINE_PREFIX)


# Kept by _windows_shell_arg's double quotes, but still expanded inside them, or
# read as a quote, by cmd.exe or PowerShell.
_WINDOWS_EXPANDED = frozenset("%$`\u2018\u2019\u201a\u201b\u201c\u201d\u201e")


def _shown_exactly(path: str, args: str) -> bool:
    """Whether a copied command would still name `path`, quoted in `args`.

    Not when the path holds a character that is not shown, that a terminal or a
    copy may lose, or that the shell expands even in quotes, or a secret, which
    is redacted.
    """
    if not path.isprintable() or _INVISIBLE_CHARS_RE.search(path):
        return False
    if _windows_rules() and any(ch in _WINDOWS_EXPANDED for ch in path):
        return False
    for stream in (sys.stdout, sys.stderr):
        try:
            path.encode(getattr(stream, "encoding", None) or "utf-8")
        except (LookupError, UnicodeEncodeError):
            return False
    line = _suggested_command(f"disable --local{args}")
    return _redact_message_lines(line, label="command") == [line]


def _command_target(workspace: Path, config_arg: str | None) -> str | None:
    """The arguments a suggested command names its files with, or None for no command.

    The command must act on the same workspace, and on the same config file when
    --config was passed, as the command that suggests it. Only for a message that
    names the workspace anyway: a path may be private, so the config file, which no
    such message names, is a placeholder. When the workspace would not be shown
    exactly, a copied command could change another one and still succeed, so none
    is suggested (see _NO_COMMAND_NOTE).
    """
    args = f" --workspace {_shell_arg(str(workspace))}"
    if config_arg is not None:
        args += " --config <config>"
    return args if _shown_exactly(str(workspace), args) else None


# Said instead of a command that _command_target or _local_destination_refusal
# rules out.
_NO_COMMAND_NOTE = (
    "(No command to copy is given, as a path or value in it holds a secret or a "
    "character that may not be shown or copied exactly.)"
)


def _with_exact_commands(message: str) -> str:
    """`message`, without its suggested commands if one would not be shown exactly.

    Each was checked on its own (see _command_target), but the text around it,
    such as an unusual path, can still make redaction mask a part of it.
    """
    lines = message.split("\n")
    shown = _redact_message_lines(message, label="message")
    if all(line in shown for line in lines if _is_command_line(line)):
        return message
    return "\n".join(
        [*(line for line in lines if not _is_command_line(line)), _NO_COMMAND_NOTE]
    )


def _enable_notice(text: str, target_args: str | None) -> str:
    """`text`, then the project-scope `enable` command if it is shown exactly."""
    if target_args is not None:
        command = f"bqaa_agy.py enable{target_args}"
        if _redact_display_line(f"{text} {command}").endswith(f" {command}"):
            return f"{text} {command}"
    return f"{text} enable without the workspace-local scope. {_NO_COMMAND_NOTE}"


def _option_arg(flag: str, value: str) -> str:
    """` flag value` for a suggested command, with `value` quoted for the shell.

    A value that starts with "-" is joined to its flag with "=", as argparse
    would take it for another option otherwise.
    """
    if value.startswith("-"):
        return f" {flag}={_shell_arg(value)}"
    return f" {flag} {_shell_arg(value)}"


def _local_destination_refusal(
    args: argparse.Namespace, workspace: Path, target_args: str | None, cfg_path: Path
) -> str | None:
    """Why `enable --local` refuses its destination flags, or None when it takes them.

    A workspace-local config ignores the destination unless the global config
    sets allow_workspace_destination_override for the workspace (at the top
    level, in defaults, or in the project rule that applies), so only then is it
    written there. Otherwise the error suggests the same command without --local,
    which sets it in the workspace's project rule, when that command would be
    shown exactly: it repeats each value given, which is checked as a path is
    (see _command_target). While the global config cannot be read, whether it
    sets the override is unknown, and no command is given: `enable` without
    --local refuses that file too. Each line of an error is cut on its own
    (see _ERROR_MAX_LINE_CHARS), so the workspace path, which can be long, ends
    the first line, and what to do next is on a later line that holds no path
    or warning.
    """
    destination = [
        (flag, value)
        for flag, value in (
            ("--gcp-project", args.gcp_project),
            ("--dataset", args.dataset),
            ("--table", args.table),
            ("--location", args.location),
        )
        if value is not None
    ]
    if not destination:
        return None
    data, warning = _read_global_config_file(cfg_path)
    if warning is None:
        resolved = _resolve_config(workspace, config_path=cfg_path, global_config=data or {})
        if getattr(resolved, "allow_workspace_destination_override", False) is True:
            return None
    options = [
        *destination,
        *(
            (flag, value)
            for flag, value in (
                ("--agy-project", args.agy_project),
                ("--privacy-mode", args.privacy_mode),
            )
            if value is not None
        ),
        *(("--tag", tag) for tag in args.tag or ()),
    ]
    switches = [
        flag
        for flag, on in (
            ("--no-auto-create-table", args.no_auto_create_table),
            ("--dry-run", args.dry_run),
        )
        if on
    ]
    text = (
        "Refusing enable --local with destination flag(s) "
        f"({', '.join(flag for flag, _ in destination)}) for workspace {workspace}:\n"
        "workspace-local configs ignore destination keys unless "
        "\"allow_workspace_destination_override\": true is set in the global config."
    )
    if warning is not None:
        return (
            f"{text}\nThe global config cannot be read ({warning}), so whether it is "
            "set is unknown.\nNothing was changed. Fix that file (see status), then "
            "run this command again."
        )
    text += (
        " Nothing was changed. To route this workspace to a BigQuery destination, "
        "run the same command without --local"
    )
    args_shown = [_option_arg(flag, value) for flag, value in options]
    if target_args is None or not all(
        _shown_exactly(value, shown) for (_, value), shown in zip(options, args_shown)
    ):
        return f"{text}.\n{_NO_COMMAND_NOTE}"
    command = "".join(["enable", target_args, *args_shown, *(f" {s}" for s in switches)])
    message = f"{text}:\n{_suggested_command(command)}"
    if _with_exact_commands(message) != message:
        return f"{text}.\n{_NO_COMMAND_NOTE}"
    return message


def _names_a_credential(key: str) -> bool:
    """Whether a setting's name says its value is secret.

    Without sanitize.py, any name but those of the workspace-local settings does.
    """
    if _sanitize is None:
        return key not in _WORKSPACE_ALLOWED_KEYS
    return bool(_sanitize.is_sensitive_key(key))


# Settings nested deeper than this are not printed.
_MAX_SHOWN_DEPTH = 32


def _scrub_settings(value: Any, depth: int = 0) -> Any:
    """Config settings made safe to print: credentials in them are masked.

    A value under a key that names a credential is masked whole, as is one nested
    too deeply to look through, and any other text, keys included, is redacted as
    an error is.
    """
    if depth > _MAX_SHOWN_DEPTH:
        return "[REDACTED]"
    if isinstance(value, Mapping):
        return {
            _redact_display_line(str(key)): (
                "[REDACTED]"
                if _names_a_credential(str(key))
                else _scrub_settings(item, depth + 1)
            )
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_scrub_settings(item, depth + 1) for item in value]
    return _redact_display_line(value) if isinstance(value, str) else value


def _masked_userinfo(value: Any) -> Any:
    """The URL `value` with the user name and password in it masked, if any.

    As in https://[REDACTED]@host/path: what comes before the last @ of the host
    part is masked. The host part follows the scheme and its ://, or a leading //
    when there is no scheme, and ends at the first /, ?, or #. A scheme holds none
    of /?#@, so a :// in a path, query, or fragment does not end one. A value
    that is not text is returned as it is.
    """
    if not isinstance(value, str):
        return value
    scheme, sep, rest = value.partition("://")
    if not sep or any(c in scheme for c in "/?#@"):
        scheme, sep, rest = "", "", value
        if rest.startswith("//"):
            sep, rest = "//", rest[2:]
    end = min([len(rest)] + [i for i in map(rest.find, "/?#") if i != -1])
    host = rest[:end]
    if "@" not in host:
        return value
    return f"{scheme}{sep}[REDACTED]@{host.rpartition('@')[2]}{rest[end:]}"


def _copy_parent_rule(
    data: Mapping[str, Any],
    projects: dict[str, Any],
    new_key: str,
    workspace: Path,
    cfg_path: Path,
) -> list[str]:
    """Starts the new rule ``projects[new_key]`` as a copy of a parent folder's rule.

    The rule that applied to ``workspace`` until now is replaced by the new one,
    so without a copy its dry_run, privacy_mode, destination, endpoint, token
    command, and other settings would silently stop applying. Every setting is
    copied but ``enabled``, which `enable` and `disable` set, and
    ``agy_project``, which `enable` sets for the workspace.

    Both resolvers name the rule that applied by its own key. Another key for the
    same folder (``~/proj``, a trailing separator, a symlink) did not apply, and
    its settings are not copied, but a fail-closed safety setting it gives that
    the rule that applied leaves to be inherited (leaves out, or gives a value
    the resolver ignores, such as null) is, as _reconcile_project_rules copies
    one between such keys, so the new rule is never looser than both.
    Returns notices naming the settings copied and the ones left out.
    """
    before = {k: v for k, v in projects.items() if k != new_key}
    prior = _resolve_config(
        workspace, config_path=cfg_path, global_config={**data, "projects": before}
    )
    label = "global:project:"
    parent_key = next(
        (
            str(source)[len(label):]
            for source in getattr(prior, "source_chain", None) or ()
            if str(source).startswith(label)
        ),
        None,
    )
    if parent_key is None or not isinstance(before.get(parent_key), dict):
        return []
    inherited = {
        k: copy.deepcopy(v)
        for k, v in before[parent_key].items()
        if k not in ("enabled", "agy_project")
    }
    folder = Path(_expand_user_path(parent_key, os.environ))
    others = [] if _has_unexpanded_tilde(folder) else sorted(
        k
        for k in {str(folder), *_equivalent_project_keys(before, folder)}
        if k != parent_key and isinstance(before.get(k), dict)
    )
    final = dict(inherited)
    taken: dict[str, list[str]] = {k: [] for k in others}
    for field, closed in _FAIL_CLOSED_RULE_VALUES.items():
        # A value the resolver ignores leaves the setting to be inherited, as
        # leaving it out does.
        if field == "enabled" or (
            field in inherited and _is_fail_closed_value(field, inherited[field]) is not None
        ):
            continue
        for k in others:
            if field in before[k] and _is_fail_closed_value(field, before[k][field]) is True:
                final[field] = closed
                taken[k].append(field)
    replaced = {field for names in taken.values() for field in names}
    kept = sorted(field for field in inherited if field not in replaced)
    notices: list[str] = []
    if kept:
        notices.append(
            f"Copied {', '.join(kept)} from the project rule for {parent_key}, "
            "which applied to this workspace until now: a project rule replaces the one "
            "of a parent folder"
        )
    missing = object()
    for k in others:
        left = sorted(
            field
            for field, value in before[k].items()
            if field not in ("enabled", "agy_project", *taken[k])
            and final.get(field, missing) != value
        )
        parts = [f"copied its fail-closed {', '.join(taken[k])}"] if taken[k] else []
        if left:
            parts.append(f"left out its {', '.join(left)}")
        if parts:
            notices.append(
                f"The project rule for {k} names the same folder as {parent_key} but did "
                f"not apply: {', and '.join(parts)}"
            )
    projects[new_key].update(final)
    return notices


def _destination_problems(
    gcp_project: str | None, dataset: str | None, table: str | None, location: str | None
) -> list[str]:
    """What makes each of these names invalid; one that is not set is skipped.

    Two values may only hold a secret together, so redact what is printed.
    """
    problems: list[str] = []
    for value, validate in (
        (gcp_project, _bq_rest.validate_gcp_project),
        (dataset, _bq_rest.validate_dataset_id),
        (table, _bq_rest.validate_table_id),
        (location, _bq_rest.validate_location),
    ):
        if not value:
            continue
        try:
            validate(value)
        except ValueError as exc:
            problems.append(str(exc))
    return problems


def _cmd_enable(args: argparse.Namespace) -> int:
    blank = [
        flag
        for flag, value in (
            ("--gcp-project", args.gcp_project),
            ("--dataset", args.dataset),
            ("--table", args.table),
            ("--location", args.location),
        )
        if value is not None and not value.strip()
    ]
    if blank:
        raise ValueError(
            f"Refusing enable with a blank value for {', '.join(blank)}: give a "
            "non-empty value, or leave the flag out. Nothing was changed."
        )
    # The resolver ignores spaces around these values, so they are not saved.
    for name in ("gcp_project", "dataset", "table", "location"):
        if getattr(args, name) is not None:
            setattr(args, name, getattr(args, name).strip())
    problems = _destination_problems(
        args.gcp_project, args.dataset, args.table, args.location
    )
    if problems:
        raise ValueError(
            "Refusing enable with an invalid destination. Nothing was changed.\n"
            + "\n".join(problems)
        )
    workspace = _require_resolved_workspace(args.workspace)
    cfg_path = _require_resolved_config_path(args.config)
    target_args = _command_target(workspace, args.config)
    tags = _parse_tags(args.tag)
    project_key: str | None = None
    aliases_updated: list[str] = []

    updates: dict[str, Any] = {"enabled": True}
    if args.gcp_project:
        updates["gcp_project"] = args.gcp_project
    if args.dataset:
        updates["dataset"] = args.dataset
    if args.table:
        updates["table"] = args.table
    if args.location:
        updates["location"] = args.location
    if args.agy_project:
        updates["agy_project"] = args.agy_project
    if args.privacy_mode:
        updates["privacy_mode"] = args.privacy_mode
    if args.no_auto_create_table:
        updates["auto_create_table"] = False
    if args.dry_run:
        updates["dry_run"] = True

    notices: list[str] = []

    if args.local:
        refusal = _local_destination_refusal(args, workspace, target_args, cfg_path)
        if refusal is not None:
            raise ValueError(refusal)
        local_rel = _WORKSPACE_LOCAL_CANDIDATES[0]
        target = workspace / local_rel
        existing = _read_workspace_local_config(workspace, local_rel)
        # Workspace-local configs are opt-out only for `enabled` and tighten-only
        # for `privacy_mode` / `dry_run`. Clear any prior local opt-out without
        # writing enabled=true (which untrusted-workspace checks ignore).
        if _parse_enabled(existing.get("enabled"))[0] is False:
            existing.pop("enabled", None)
        local_updates = {
            k: v
            for k, v in updates.items()
            if k in _WORKSPACE_ALLOWED_KEYS and k != "enabled"
        }
        existing.update(local_updates)
        existing.setdefault("agy_project", _sanitize_project_name(workspace.name))
        if tags:
            merged_tags = dict(existing.get("tags") or {}) if isinstance(existing.get("tags"), dict) else {}
            merged_tags.update(tags)
            existing["tags"] = merged_tags
        _write_workspace_local_config(workspace, local_rel, existing)
        notices.extend(_too_large_notices(target, local=True))
        scope = "local"
        written_path = str(target)
        entry = existing
    else:
        data = _load_global_config_to_edit(cfg_path)
        if args.is_global:
            section = data.setdefault("defaults", {})
            if not isinstance(section, dict):
                section = {}
                data["defaults"] = section
            section.update(updates)
            if tags:
                merged_tags = dict(section.get("tags") or {}) if isinstance(section.get("tags"), dict) else {}
                merged_tags.update(tags)
                section["tags"] = merged_tags
            scope = "global"
            entry = section
        else:
            projects = data.setdefault("projects", {})
            if not isinstance(projects, dict):
                projects = {}
                data["projects"] = projects
            had_rule = isinstance(projects.get(str(workspace)), dict)
            # Keys naming the same directory under another spelling (`~/proj`, a
            # trailing separator, a symlink) tie on specificity. Update them all in
            # place and keep their settings in step, so no spelling can mask the
            # update or resolve without the routing another one carries.
            project_key, aliases_updated = _project_keys_for_write(projects, workspace)
            if not had_rule and project_key == str(workspace):
                notices.extend(
                    _copy_parent_rule(data, projects, project_key, workspace, cfg_path)
                )
            target_keys = [project_key, *aliases_updated]
            for target_key in target_keys:
                target = projects[target_key]
                target.update(updates)
                if tags:
                    old_tags = target.get("tags")
                    merged_tags = dict(old_tags) if isinstance(old_tags, dict) else {}
                    merged_tags.update(tags)
                    target["tags"] = merged_tags
            notices.extend(_reconcile_project_rules(projects, target_keys))
            for target_key in target_keys:
                projects[target_key].setdefault(
                    "agy_project", _sanitize_project_name(workspace.name)
                )
            scope = "project"
            entry = projects[project_key]
        _save_global_config(cfg_path, data)
        notices.extend(_too_large_notices(cfg_path))
        written_path = str(cfg_path)

    resolved = _resolve_config(workspace, config_path=cfg_path)
    if args.local and not bool(getattr(resolved, "enabled", False)):
        notices.append(_enable_notice(
            "Workspace-local config cannot enable tracing on its own; enable this "
            "workspace in global config with:",
            target_args,
        ))
    # Notices and text name paths, which may hold a secret, so they are redacted
    # as errors are. JSON fields that hold a path keep it as given, as in `status`.
    notices = [_redact_display_line(notice) for notice in notices]
    # Print the token command the way `status` and `projects` do, with secrets masked,
    # and the endpoint without a user name or password in its URL.
    entry_out = dict(entry)
    if "access_token_command" in entry_out:
        entry_out["access_token_command"] = _redacted_command(entry_out["access_token_command"])
    if "http_endpoint" in entry_out:
        entry_out["http_endpoint"] = _masked_userinfo(entry_out["http_endpoint"])
    effective = {
        "enabled": bool(getattr(resolved, "enabled", False)),
        "dry_run": bool(getattr(resolved, "dry_run", False)),
        "agy_project": getattr(resolved, "agy_project", ""),
        "gcp_project": getattr(resolved, "gcp_project", ""),
        "dataset": getattr(resolved, "dataset", ""),
        "table": getattr(resolved, "table", ""),
        "privacy_mode": getattr(resolved, "privacy_mode", "full"),
    }
    if args.local:
        # A file in the workspace may hold a credential, in a tag or an ignored key.
        # The text output does not print the entry.
        entry_out = _scrub_settings(entry_out) if args.json else {}
        effective = _scrub_settings(effective)
    out = {
        "action": "enable",
        "scope": scope,
        "config_file": written_path,
        "workspace": str(workspace),
        "entry": entry_out,
        "project_key": project_key,
        "aliases_updated": aliases_updated,
        "notices": notices,
        "effective": effective,
    }
    text_lines = [
        _redact_display_line(line)
        for line in (
            f"Enabled BigQuery Agent Analytics ({scope}) in {written_path}",
            f"  agy_project : {out['effective']['agy_project']}",
            f"  destination : {effective['gcp_project'] or '<unset>'}.{effective['dataset']}.{effective['table']}",
            f"  effective   : enabled={effective['enabled']}, dry_run={effective['dry_run']}",
            f"  privacy_mode: {out['effective']['privacy_mode']}",
            *_project_key_lines(workspace, project_key, aliases_updated),
        )
    ]
    if args.dry_run:
        text_lines.append("  note        : Saved dry_run=true in the config.")
    if not effective["gcp_project"]:
        text_lines.append(
            "  warning     : No GCP project is configured. Set --gcp-project "
            "on a workspace or global enable before sending rows."
        )
    for notice in notices:
        text_lines.append(f"  note        : {notice}")
    _emit(
        out,
        as_json=bool(args.json),
        text_lines=text_lines,
    )
    return 0


def _disable_hint(config_arg: str | None, *, local: bool) -> str:
    """How to stop tracing a workspace when `disable` cannot read or save its config.

    The other config file can still turn it off: the workspace-local one with
    `local`, else the global one. The error may not name the workspace or the
    --config file, and a path may be private, so the command has placeholders.
    """
    command = "disable --local" if local else "disable"
    config = "" if config_arg is None else " --config <config>"
    return (
        "To stop tracing this workspace meanwhile, run this command (or set "
        "BQAA_TRACE_ENABLED=false):\n"
        + _suggested_command(f"{command} --workspace <workspace>{config}")
    )


def _cmd_disable(args: argparse.Namespace) -> int:
    workspace = _require_resolved_workspace(args.workspace)
    cfg_path = _require_resolved_config_path(args.config)
    project_key: str | None = None
    aliases_updated: list[str] = []
    notices: list[str] = []

    if args.local:
        local_rel = _active_workspace_local_rel(workspace)
        target = workspace / local_rel
        hint = _disable_hint(args.config, local=False)
        try:
            existing = _read_workspace_local_config(workspace, local_rel)
            existing["enabled"] = False
            _write_workspace_local_config(workspace, local_rel, existing)
            notices.extend(_too_large_notices(target, local=True))
        except (OSError, ValueError) as exc:
            raise ValueError(_with_exact_commands(f"{exc}\n{hint}")) from exc
        scope = "local"
        written_path = str(target)
    else:
        if args.is_global:
            hint = "To stop tracing meanwhile, set BQAA_TRACE_ENABLED=false."
        else:
            hint = _disable_hint(args.config, local=True)
        try:
            data = _load_global_config_to_edit(cfg_path)
        except ValueError as exc:
            raise ValueError(_with_exact_commands(f"{exc}\n{hint}")) from exc
        if args.is_global:
            defaults = data.setdefault("defaults", {})
            if not isinstance(defaults, dict):
                defaults = {}
                data["defaults"] = defaults
            defaults["enabled"] = False
            scope = "global"
        else:
            projects = data.setdefault("projects", {})
            if not isinstance(projects, dict):
                projects = {}
                data["projects"] = projects
            had_rule = isinstance(projects.get(str(workspace)), dict)
            # Opt out every key naming the same directory, in place, so an enabling
            # alias such as `~/proj` cannot survive the disable and a later enable
            # finds the alias's settings where they were.
            project_key, aliases_updated = _project_keys_for_write(projects, workspace)
            if not had_rule and project_key == str(workspace):
                # As enable does: a later enable updates this rule in place, and
                # keeps the settings that applied before it then.
                notices.extend(
                    _copy_parent_rule(data, projects, project_key, workspace, cfg_path)
                )
            target_keys = [project_key, *aliases_updated]
            for target_key in target_keys:
                projects[target_key]["enabled"] = False
            notices.extend(_reconcile_project_rules(projects, target_keys))
            scope = "project"
        try:
            _save_global_config(cfg_path, data)
        except (OSError, ValueError) as exc:
            raise ValueError(_with_exact_commands(f"{exc}\n{hint}")) from exc
        notices.extend(_too_large_notices(cfg_path))
        written_path = str(cfg_path)

    # Redacted as enable's are (see _cmd_enable).
    notices = [_redact_display_line(notice) for notice in notices]
    out = {
        "action": "disable",
        "scope": scope,
        "config_file": written_path,
        "workspace": str(workspace),
        "enabled": False,
        "project_key": project_key,
        "aliases_updated": aliases_updated,
        "notices": notices,
    }
    text_lines = [
        _redact_display_line(line)
        for line in (
            f"Disabled BigQuery Agent Analytics ({scope}) in {written_path}",
            *_project_key_lines(workspace, project_key, aliases_updated),
        )
    ]
    for notice in notices:
        text_lines.append(f"  note        : {notice}")
    _emit(out, as_json=bool(args.json), text_lines=text_lines)
    return 0


def _cmd_projects(args: argparse.Namespace) -> int:
    workspace = _require_resolved_workspace(args.workspace)
    cfg_path = _require_resolved_config_path(args.config)
    data = _load_global_config(cfg_path)
    defaults = data.get("defaults") if isinstance(data.get("defaults"), dict) else {}
    projects_map = data.get("projects") if isinstance(data.get("projects"), dict) else {}

    rows: list[dict[str, Any]] = []
    warnings: list[str] = []
    for path_key in sorted(projects_map.keys()):
        rule = projects_map[path_key]
        if not isinstance(rule, dict):
            continue
        resolved: Any = None
        # A key whose `~` cannot be expanded, for example a `~user` key naming an
        # account that does not exist here, names no directory. The expanded key
        # is resolved, as Path("./~x") would be the home-relative ~x.
        expanded_key = _expand_user_path(path_key, os.environ)
        if not _has_unexpanded_tilde(expanded_key):
            try:
                resolved = _resolve_config(Path(expanded_key), config_path=cfg_path)
            except (OSError, RuntimeError, ValueError):
                resolved = None
        if resolved is None:
            warnings.append(f"Skipped project rule {path_key}: its path cannot be resolved")
            continue
        rows.append({
            "workspace": path_key,
            "enabled": bool(getattr(resolved, "enabled", False)),
            "agy_project": getattr(resolved, "agy_project", ""),
            "gcp_project": getattr(resolved, "gcp_project", ""),
            "dataset": getattr(resolved, "dataset", ""),
            "table": getattr(resolved, "table", ""),
            "privacy_mode": getattr(resolved, "privacy_mode", "full"),
            "tags": dict(getattr(resolved, "tags", {}) or {}),
        })

    local_cfg_path = None
    for rel_cand in _WORKSPACE_LOCAL_CANDIDATES:
        if _workspace_candidate_present(workspace, rel_cand):
            cand = workspace / rel_cand
            parsed_local: Any = None
            try:
                _refuse_workspace_symlinks(workspace, rel_cand)
                raw_local = _read_workspace_local_bytes(workspace, rel_cand)
                if raw_local is not None:
                    parsed_local = json.loads(raw_local.decode("utf-8"))
            except (OSError, ValueError, RecursionError):
                pass
            if isinstance(parsed_local, dict):
                local_cfg_path = str(cand)
            else:
                warnings.append(
                    "Disabled telemetry for workspace: unreadable or refused workspace config "
                    f"{rel_cand}"
                )
            break

    defaults_out = dict(defaults)
    if "access_token_command" in defaults_out:
        defaults_out["access_token_command"] = _redacted_command(
            defaults_out["access_token_command"]
        )
    if "http_endpoint" in defaults_out:
        defaults_out["http_endpoint"] = _masked_userinfo(defaults_out["http_endpoint"])
    if isinstance(defaults_out.get("load_job_project"), str):
        defaults_out["load_job_project"] = _sanitize_terminal_text(
            _redact_diag(defaults_out["load_job_project"], max_chars=200)
        )
    # A warning may name a project key, which may hold a secret, so it is
    # redacted as an error is, the same for --json as for the text output.
    warnings = [_redact_display_line(w) for w in warnings]
    payload = {
        "config_path": str(cfg_path),
        "defaults": defaults_out,
        "projects": rows,
        "active_workspace": str(workspace),
        "active_workspace_local_config": local_cfg_path,
        "warnings": warnings,
    }
    lines = [f"Global config: {cfg_path}"]
    if not rows:
        lines.append("  (no per-workspace project rules configured)")
    for r in rows:
        state_lbl = "enabled" if r["enabled"] else "disabled"
        lines.append(
            f"  [{state_lbl}] {_sanitize_terminal_text(str(r['agy_project']))} ({r['workspace']}) -> "
            f"{r['gcp_project']}.{r['dataset']}.{r['table']} ({r['privacy_mode']})"
        )
    if local_cfg_path:
        lines.append(f"Active workspace local config: {local_cfg_path}")
    for w in warnings:
        lines.append(f"  warning     : {w}")
    _emit(payload, as_json=bool(args.json), text_lines=lines)
    return 0


_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_MULTILINE_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]+")
# Characters that show as nothing: those Unicode calls default-ignorable (the
# soft hyphen, zero-width and bidi format characters, variation selectors, the
# byte order mark, tag characters, and a few fillers) and the interlinear
# annotation marks. A message is shown without them, and is redacted both with
# and without them (see _redact_message_lines), so none can split a secret into
# pieces that each look harmless, hide where one starts, or reorder what is shown.
_INVISIBLE_CHARS_RE = re.compile(
    "[\xad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f"
    "\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufffb"
    "\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e0fff]+"
)
# Deleted or marked, with the above and ANSI escapes deleted, in the joined
# views of a message (see _joined_message_text): every control character but
# tab and newline, and the Unicode line and paragraph separators, as
# str.splitlines() breaks lines at most of them.
_JOINED_DELETED_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029]+")


def _sanitize_terminal_text(text: str) -> str:
    """Strip ANSI escape sequences and ASCII/C1 control characters."""
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    cleaned = _CONTROL_CHARS_RE.sub(" ", cleaned)
    return " ".join(cleaned.split())


def _sanitize_multiline_terminal_text(text: str) -> str:
    """Strip ANSI escapes and control chars while preserving tabs and newlines."""
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    return _MULTILINE_CONTROL_CHARS_RE.sub(" ", cleaned)


def _sanitize_message_lines(text: str) -> str:
    """`text` made safe for the terminal line by line.

    A suggested command line keeps its exact spacing; other lines are cleaned
    as _sanitize_terminal_text does.
    """
    return "\n".join(
        _sanitize_multiline_terminal_text(line)
        if _is_command_line(line)
        else _sanitize_terminal_text(line)
        for line in text.split("\n")
    )


_ASCII_WHITESPACE = " \t\r\n\f\v"


def _escape_unquoted_windows_paths(cmd: str) -> str:
    """Preserves unquoted Windows drive/UNC backslashes before POSIX shlex."""
    out: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(cmd)
    run_end = -1
    run_last_quote = -1
    run_last_bs = -1
    run_last_dbl_bs = -1
    while i < n:
        ch = cmd[i]
        if in_single:
            out.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            out.append(ch)
            if ch == "\\" and i + 1 < n and cmd[i + 1] in ('"', "\\"):
                out.append(cmd[i + 1])
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        at_token_boundary = (
            i == 0 or cmd[i - 1] in _ASCII_WHITESPACE or cmd[i - 1] == "="
        )
        is_drive = (
            at_token_boundary
            and i + 3 < n
            and (("A" <= cmd[i] <= "Z") or ("a" <= cmd[i] <= "z"))
            and cmd[i + 1] == ":"
            and cmd[i + 2] == "\\"
            and cmd[i + 3] != "\\"
            and cmd[i + 3] not in _ASCII_WHITESPACE
        )
        is_unc = (
            at_token_boundary
            and i + 3 < n
            and cmd[i : i + 2] == "\\\\"
            and cmd[i + 2] not in ("\\", "'", '"')
            and cmd[i + 2] not in _ASCII_WHITESPACE
        )
        if is_drive or is_unc:
            if i >= run_end:
                run_end = i
                run_last_quote = -1
                run_last_bs = -1
                run_last_dbl_bs = -1
                while run_end < n and cmd[run_end] not in _ASCII_WHITESPACE:
                    rc = cmd[run_end]
                    if rc == "'" or rc == '"':
                        run_last_quote = run_end
                    elif rc == "\\":
                        if run_end > i and cmd[run_end - 1] == "\\":
                            run_last_dbl_bs = run_end - 1
                        run_last_bs = run_end
                    run_end += 1
            if run_last_quote < i and run_last_bs != run_end - 1:
                has_single_sep = is_drive or (
                    run_last_bs >= i + 2 and run_last_dbl_bs < i + 2
                )
                if has_single_sep:
                    out.append(cmd[i:run_end].replace("\\", "\\\\"))
                    i = run_end
                    continue
        if ch == "\\":
            out.append(ch)
            if i + 1 < n:
                out.append(cmd[i + 1])
                i += 2
            else:
                i += 1
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        out.append(ch)
        i += 1
    return "".join(out)


def _split_command_parts_for_display(cmd: Any) -> tuple[list[str], bool]:
    """Splits an access_token_command for redacted display, retaining valid
    prefix tokens when POSIX shell quoting fails so ``_redacted_command`` can
    display safe leading flags and mask the malformed tail."""
    if cmd is None:
        return [], False
    if isinstance(cmd, str):
        if not cmd.strip():
            return [], False
        lex = shlex.shlex(_escape_unquoted_windows_paths(cmd), posix=True)
        lex.whitespace_split = True
        lex.commenters = ""
        parts: list[str] = []
        while True:
            try:
                tok = lex.get_token()
            except ValueError:
                return parts, True
            if tok == lex.eof:
                break
            parts.append(tok)
        if not parts or not parts[0].strip():
            return [], True
        return parts, False
    if isinstance(cmd, (list, tuple)):
        if not cmd:
            return [], False
        if not all(isinstance(part, str) for part in cmd):
            return [], True
        if not cmd[0].strip():
            return [], True
        return list(cmd), False
    return [], True


def _split_command_parts(cmd: Any) -> tuple[list[str], bool]:
    """Splits an access_token_command into valid argv parts plus a malformed flag.

    Returns ``([], True)`` whenever shell quoting is invalid, a quoted-empty
    executable (e.g. ``'""'``) is supplied, or a wrong-type / invalid-element
    value is provided (matching ``config.py`` and ``drainer.py``).
    """
    parts, malformed = _split_command_parts_for_display(cmd)
    if malformed:
        return [], True
    return parts, False


def _command_parts(cmd: Any) -> list[str]:
    """Returns an access_token_command as argv parts, or [] if malformed."""
    parts, malformed = _split_command_parts(cmd)
    if malformed:
        return []
    return parts


def _scan_posix_quote_state(val: str) -> tuple[bool, bool]:
    """Scans POSIX quote state, returning ``(unclosed_quote, trailing_backslash)``."""
    in_single = False
    in_double = False
    i = 0
    n = len(val)
    while i < n:
        ch = val[i]
        if in_single:
            if ch == "'":
                in_single = False
        elif in_double:
            if ch == "\\" and i + 1 < n and val[i + 1] in ('"', "\\"):
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "\\":
                if i + 1 == n:
                    return False, True
                i += 2
                continue
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
        i += 1
    return in_single or in_double, False


def _has_unclosed_quote(val: str) -> bool:
    """True when ``val`` contains an unclosed POSIX single/double quote."""
    return _scan_posix_quote_state(val)[0]


def _ends_with_unescaped_backslash(val: str) -> bool:
    """True when ``val`` ends with an unescaped backslash outside quotes."""
    if not val or not val.endswith("\\"):
        return False
    return _scan_posix_quote_state(val)[1]


_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}\Z")
_LONG_FLAG_NAME_RE = re.compile(r"^--[A-Za-z0-9][A-Za-z0-9_-]*\Z")
_LONG_FLAG_TOKEN_RE = re.compile(r"^--[A-Za-z0-9][A-Za-z0-9_-]*(?:=.*)?\Z")
_SINGLE_DASH_OPTION_RE = re.compile(r"^-[A-Za-z][A-Za-z0-9_-]*(?:=.*)?\Z")
_SENSITIVE_SHORT_FLAGS = frozenset({"-H"})
_SENSITIVE_EXTRA_FLAG_NAMES = frozenset({"header", "headers"})
_SAFE_COMMAND_SUBCOMMANDS = frozenset({
    "auth",
    "application-default",
    "print-access-token",
    "print-identity-token",
    "credentials-helper",
    "get",
    "login",
    "token",
})
_SAFE_VALUE_FLAGS = frozenset({
    "--impersonate-service-account",
    "--project",
    "--account",
    "--configuration",
    "--format",
    "--scopes",
    "--lifetime",
    "--audiences",
})
_SAFE_BOOL_SHORT_FLAGS_BY_CMD: dict[str, frozenset[str]] = {
    "gcloud": frozenset({"-q", "-h"}),
}


def _is_sensitive_arg_key(name: str) -> bool:
    if _sanitize is not None and callable(getattr(_sanitize, "is_sensitive_key", None)):
        if _sanitize.is_sensitive_key(name):
            return True
    low = name.strip().lower().replace("-", "_")
    return low in _SENSITIVE_EXTRA_FLAG_NAMES or any(
        tok in low
        for tok in (
            "token",
            "secret",
            "password",
            "passwd",
            "api_key",
            "apikey",
            "auth",
            "bearer",
            "cookie",
            "credential",
        )
    )


def _is_sensitive_cli_flag(flag: str) -> bool:
    if flag in _SENSITIVE_SHORT_FLAGS:
        return True
    if flag.startswith("--") and len(flag) > 2:
        flag_name = flag[2:]
        return (
            flag_name.lower() in _SENSITIVE_EXTRA_FLAG_NAMES
            or _is_sensitive_arg_key(flag_name)
        )
    if flag.startswith("-") and len(flag) > 2:
        flag_name = flag[1:]
        return (
            flag_name.lower() in _SENSITIVE_EXTRA_FLAG_NAMES
            or _is_sensitive_arg_key(flag_name)
        )
    return False


def _is_recognized_sensitive_option(part: str) -> bool:
    """True when ``part`` is a recognized sensitive CLI option (-H, -token, --api-key, ...)."""
    if not part.startswith("-"):
        return False
    if part in _SENSITIVE_SHORT_FLAGS:
        return True
    if _LONG_FLAG_TOKEN_RE.match(part) or _SINGLE_DASH_OPTION_RE.match(part):
        flag_name, _, _ = part.partition("=")
        return _is_sensitive_cli_flag(flag_name)
    return False


def _redact_diag(text: str, *, max_chars: int = 1024) -> str:
    if _sanitize is not None and callable(getattr(_sanitize, "redact_diagnostic", None)):
        return _sanitize.redact_diagnostic(text, max_chars=max_chars)
    return _bq_rest.redact_diagnostic(text, max_chars=max_chars)


_MAX_ADC_FILE_BYTES = 65_536


def _redacted_command(cmd: Any) -> list[str]:
    from_sequence = isinstance(cmd, (list, tuple))
    parts, malformed = _split_command_parts_for_display(cmd)
    if not parts and not malformed:
        return []
    out: list[str] = []
    seen_executable = False
    exec_name = ""
    redact_next = False
    allow_next_value = False
    after_double_dash = False
    for part in parts:
        if not seen_executable:
            if "=" in part and not part.startswith("-"):
                key, _, val = part.partition("=")
                clean_key = _sanitize_terminal_text(key)
                has_val = bool(
                    _sanitize_terminal_text(val).replace("=", "").strip()
                )
                if _ENV_KEY_RE.match(clean_key) and has_val:
                    out.append(f"{clean_key}=[REDACTED]")
                    if from_sequence and (
                        _has_unclosed_quote(val) or _ends_with_unescaped_backslash(val)
                    ):
                        seen_executable = True
                        after_double_dash = True
                    continue
                if not has_val:
                    # Opaque '='-padded leading tokens (e.g. Base64 ending in
                    # '=' or '==') must be masked completely rather than echoed
                    # as empty 'KEY=' assignments or treated as an executable.
                    seen_executable = True
                    out.append("[REDACTED]")
                    if from_sequence and (
                        _has_unclosed_quote(part)
                        or _ends_with_unescaped_backslash(part)
                    ):
                        after_double_dash = True
                    continue
            seen_executable = True
            if not part.startswith("-"):
                if from_sequence and _has_unclosed_quote(part):
                    out.append("[REDACTED]")
                    after_double_dash = True
                else:
                    cleaned = _sanitize_terminal_text(_redact_diag(part, max_chars=1024))
                    out.append(cleaned or "[REDACTED]")
                    if cleaned:
                        base = cleaned.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
                        for ext in (".exe", ".cmd", ".bat"):
                            if base.endswith(ext):
                                base = base[: -len(ext)]
                                break
                        exec_name = base
                continue
        if after_double_dash:
            out.append("[REDACTED]")
            continue
        if part == "--":
            redact_next = False
            allow_next_value = False
            out.append("--")
            after_double_dash = True
            continue
        if redact_next:
            redact_next = False
            allow_next_value = False
            if not (
                _LONG_FLAG_TOKEN_RE.match(part)
                or _is_recognized_sensitive_option(part)
                or (len(part) == 2 and part[0] == "-" and part[1].isalpha())
            ):
                out.append("[REDACTED]")
                if from_sequence and _has_unclosed_quote(part):
                    after_double_dash = True
                continue
        if allow_next_value:
            allow_next_value = False
            if not part.startswith("-"):
                if from_sequence and _has_unclosed_quote(part):
                    out.append("[REDACTED]")
                    after_double_dash = True
                else:
                    cleaned = _sanitize_terminal_text(_redact_diag(part, max_chars=1024))
                    out.append(cleaned or "[REDACTED]")
                continue
        if part.startswith("--"):
            flag_name, eq, val = part.partition("=")
            if not _LONG_FLAG_NAME_RE.match(flag_name):
                out.append("[REDACTED]")
                if from_sequence and _has_unclosed_quote(part):
                    after_double_dash = True
                continue
            clean_flag = flag_name
            if eq:
                if (
                    clean_flag in _SAFE_VALUE_FLAGS
                    and not _is_sensitive_cli_flag(clean_flag)
                    and not (from_sequence and _has_unclosed_quote(part))
                ):
                    clean_val = _sanitize_terminal_text(_redact_diag(val, max_chars=1024))
                    out.append(f"{clean_flag}={clean_val}")
                else:
                    out.append(f"{clean_flag}=[REDACTED]" if val else f"{clean_flag}=")
                    if from_sequence and _has_unclosed_quote(part):
                        after_double_dash = True
                continue
            out.append(clean_flag)
            if clean_flag in _SAFE_VALUE_FLAGS and not _is_sensitive_cli_flag(clean_flag):
                allow_next_value = True
            elif _is_sensitive_cli_flag(clean_flag):
                redact_next = True
            continue
        if part.startswith("-") and len(part) >= 2:
            if part[1] in ('"', "'"):
                out.append("[REDACTED]")
                if from_sequence and _has_unclosed_quote(part):
                    after_double_dash = True
                continue
            if len(part) >= 3 and part[2] == "=":
                clean_flag = _sanitize_terminal_text(part[:2])
                out.append(f"{clean_flag}=[REDACTED]" if part[3:] else f"{clean_flag}=")
                if from_sequence and _has_unclosed_quote(part):
                    after_double_dash = True
                continue
            if len(part) == 2:
                clean_short = _sanitize_terminal_text(part)
                out.append(clean_short)
                if clean_short not in _SAFE_BOOL_SHORT_FLAGS_BY_CMD.get(exec_name, ()):
                    redact_next = True
                continue
            # Attached short-flag value (e.g. -HAuthorization: Basic dXNlcj==,
            # -tZGVhZGJlZWY=, -HCookie: sid=secret) or single-dash long flag:
            # redact the tail without splitting on '=' inside the value, and
            # also redact a following non-long-flag value.
            out.append(f"{_sanitize_terminal_text(part[:2])}[REDACTED]")
            if from_sequence and _has_unclosed_quote(part):
                after_double_dash = True
            else:
                redact_next = True
            continue
        if "=" in part:
            key, _, val = part.partition("=")
            clean_key = _sanitize_terminal_text(key)
            # Require non-padding, non-whitespace content after '=' so opaque
            # Base64 tokens ending in '=' or '==' (even with trailing space)
            # are masked completely rather than echoed as empty 'KEY=' assignments.
            if (
                _ENV_KEY_RE.match(clean_key)
                and _sanitize_terminal_text(val).replace("=", "").strip()
            ):
                out.append(f"{clean_key}=[REDACTED]")
                if from_sequence and _has_unclosed_quote(val):
                    after_double_dash = True
                continue
        clean_pos = _sanitize_terminal_text(part)
        if clean_pos in _SAFE_COMMAND_SUBCOMMANDS:
            out.append(clean_pos)
        else:
            out.append("[REDACTED]")
            if from_sequence and _has_unclosed_quote(part):
                after_double_dash = True
    if malformed:
        out.append("[REDACTED]")
    return out


def _inspect_adc_file(adc_path: Path | None) -> tuple[bool, str | None]:
    """Checks whether an ADC JSON file can be refreshed in-process.

    Matches the ``authorized_user`` shape enforced by
    ``bigquery_rest.TokenProvider._refresh_authorized_user_adc``
    (``type == "authorized_user"`` plus non-empty JSON string ``client_id``,
    ``client_secret``, and ``refresh_token`` fields). Reads at most
    ``_MAX_ADC_FILE_BYTES`` bytes so oversized files cannot OOM offline
    ``doctor``.
    """
    if adc_path is None:
        return False, None
    try:
        with adc_path.open("rb") as fh:
            raw_bytes = fh.read(_MAX_ADC_FILE_BYTES + 1)
    except OSError:
        return False, "ADC file is unreadable or invalid JSON"
    if len(raw_bytes) > _MAX_ADC_FILE_BYTES:
        return (
            False,
            f"ADC file exceeds {_MAX_ADC_FILE_BYTES} bytes; cannot inspect safely",
        )
    try:
        raw = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return False, "ADC file is unreadable or invalid JSON"
    if not isinstance(raw, dict):
        return False, "ADC file is not a JSON object"
    raw_type = raw.get("type")
    if not isinstance(raw_type, str) or raw_type != "authorized_user":
        raw_label = raw_type if isinstance(raw_type, str) else ""
        label = _sanitize_terminal_text(raw_label[:64]) or "unknown"
        return (
            False,
            f"ADC file type={label} cannot be refreshed in-process; "
            "requires gcloud or access_token_command",
        )
    missing = [
        k for k in ("client_id", "client_secret", "refresh_token")
        if not isinstance(raw.get(k), str) or not raw[k].strip()
    ]
    if missing:
        return (
            False,
            "ADC authorized_user file is missing required fields: "
            + ", ".join(missing),
        )
    return True, None


def _get_resolved_config(
    args: argparse.Namespace,
    workspace: Path,
    cfg_path: Path,
    *,
    global_config: Mapping[str, Any] | None = None,
) -> Any:
    cached = getattr(args, "_resolved_cfg", None)
    if cached is not None and global_config is None:
        return cached
    return _resolve_config(workspace, config_path=cfg_path, global_config=global_config)


def _spool_root_is_explicit(cfg: Any) -> bool:
    """True when cfg.spool_dir was set by BQAA_SPOOL_DIR or config spool_dir."""
    src = str(getattr(cfg, "spool_dir_source", "") or "")
    return src in ("env", "global:defaults", "global:project", "config")


def _describe_load_job_batch(batch: Mapping[str, Any]) -> str:
    """One line for the load-job batch that drainer.load_job_in_flight reports."""
    if batch.get("state") == "unreadable":
        text = f"unreadable ({batch.get('error') or 'no detail'})"
    else:
        text = (
            f"{batch.get('state')}, job {batch.get('job_id') or '(none)'}, "
            f"attempt {batch.get('attempt')}, {batch.get('rows')} row(s), "
            f"{batch.get('bytes')} bytes"
        )
        age = batch.get("retry_age_s")
        if (
            isinstance(age, (int, float))
            and not isinstance(age, bool)
            and math.isfinite(age)
            and age > 0
        ):
            text += f", retry age {float(age):.1f} s"
    return _sanitize_terminal_text(text)


def _cmd_status(args: argparse.Namespace) -> int:
    workspace = _require_resolved_workspace(args.workspace)
    cfg_path = _require_resolved_config_path(args.config)
    cfg = _get_resolved_config(args, workspace, cfg_path)
    spool_error = ""
    try:
        stats = _spool.spool_stats(cfg)
    except OSError as exc:
        spool_error = _sanitize_terminal_text(
            _redact_diag(f"spool_stats_error: {exc}", max_chars=1000)
        )
        dest = _spool.destination_dir(cfg)
        stats = {
            "dest_dir": str(dest),
            "dest_key": _spool._destination_key(cfg),
            "dry_run": bool(getattr(cfg, "dry_run", False)),
            "pending_files": 0,
            "pending_rows": 0,
            "pending_bytes": 0,
            "dead_letter_files": 0,
            "dead_letter_rows": 0,
            "dead_letter_bytes": 0,
            "last_drain_status": None,
            "error": spool_error,
        }
    warnings = _config_warnings(cfg)
    has_token_env = bool(os.environ.get("BQAA_ACCESS_TOKEN", "").strip())
    raw_token_cmd = getattr(cfg, "access_token_command", [])
    _, token_cmd_malformed = _split_command_parts(raw_token_cmd)
    if bool(getattr(cfg, "access_token_command_malformed", False)):
        token_cmd_malformed = True
    token_cmd = [] if token_cmd_malformed else _redacted_command(raw_token_cmd)
    if has_token_env:
        token_source = "BQAA_ACCESS_TOKEN"
        token_source_text = "BQAA_ACCESS_TOKEN (environment variable)"
    elif token_cmd_malformed:
        token_source = "access_token_command"
        token_source_text = "access_token_command (invalid shell quoting)"
    elif token_cmd:
        token_source = "access_token_command"
        token_source_text = "access_token_command (" + " ".join(token_cmd) + ")"
    else:
        token_source = "built-in"
        token_source_text = "built-in (ADC file, gcloud)"

    outbox_stats = {"pending_files": 0, "quarantined_files": 0}
    state_dir_raw = str(getattr(cfg, "state_dir", "") or "").strip()
    if _state is not None and state_dir_raw:
        outbox_stats = _state.outbox_status(state_dir_raw)
    # A spool that cannot be read is the error to fix first.
    held = None if spool_error else _upload_hold(cfg, cfg_path)
    transport = (
        "load_job"
        if str(getattr(cfg, "transport", "") or "") == "load_job"
        else "insert_all"
    )
    load_job_interval_s = _drainer._load_job_interval_s(cfg)
    load_job_max_bytes = _drainer._load_job_max_bytes(cfg)
    load_job_project = _sanitize_terminal_text(
        _redact_diag(str(getattr(cfg, "load_job_project", "") or ""), max_chars=200)
    )
    batch: dict[str, Any] | None = None
    uncertain: dict[str, Any] = {"files": 0, "rows": 0, "error": ""}
    # Nothing is read through a queue directory the spool refuses (a symlink,
    # say): what is behind it is not this queue's to show.
    if not spool_error:
        batch = _drainer.load_job_in_flight(Path(stats["dest_dir"]))
        if batch is not None:
            batch = {
                key: _sanitize_terminal_text(value) if isinstance(value, str) else value
                for key, value in batch.items()
            }
        uncertain = _drainer.load_job_uncertain(Path(stats["dest_dir"]))
        uncertain["error"] = _sanitize_terminal_text(uncertain["error"])

    payload: dict[str, Any] = {
        "ok": not bool(spool_error),
        "workspace": str(workspace),
        "config_path": str(cfg_path),
        "enabled": bool(getattr(cfg, "enabled", False)),
        "dry_run": bool(getattr(cfg, "dry_run", False)),
        "agy_project": getattr(cfg, "agy_project", ""),
        "gcp_project": getattr(cfg, "gcp_project", ""),
        "dataset": getattr(cfg, "dataset", ""),
        "table": getattr(cfg, "table", ""),
        "location": getattr(cfg, "location", "US"),
        "privacy_mode": getattr(cfg, "privacy_mode", "full"),
        "auto_create_table": bool(getattr(cfg, "auto_create_table", True)),
        "partition_expiration_days": getattr(cfg, "partition_expiration_days", None),
        "tags": dict(getattr(cfg, "tags", {}) or {}),
        "access_token_command": token_cmd,
        "access_token_source": token_source,
        "warnings": warnings,
        "source_chain": list(getattr(cfg, "source_chain", []) or []),
        "plugin_data": {
            "path": _PLUGIN_DATA_INFO.get("path"),
            "source": _PLUGIN_DATA_INFO.get("source", "unset"),
        },
        "spool": stats,
        "outbox": outbox_stats,
        "upload_held": held,
        "transport": transport,
        "load_job_interval_s": load_job_interval_s,
        "load_job_max_bytes": load_job_max_bytes,
        "load_job_project": load_job_project,
        "load_job_batch": batch,
        "load_job_uncertain": uncertain,
    }
    if spool_error:
        payload["error"] = spool_error
    spool_from_plugin_data = not _spool_root_is_explicit(cfg)
    if len(_PLUGIN_DATA_INFO.get("candidates") or []) > 1:
        payload["plugin_data"]["candidates"] = list(_PLUGIN_DATA_INFO["candidates"])
        if spool_from_plugin_data:
            warnings.append(
                "Multiple host plugin data directories found; showing the most recently "
                "active one. flush, drain, backfill, and import (without --dry-run) will "
                "refuse to run until you pass --plugin-data, set PLUGIN_DATA, or set "
                "spool_dir in config (or BQAA_SPOOL_DIR)."
            )
        else:
            warnings.append(
                "Multiple host plugin data directories found, but the spool is set by "
                "spool_dir in config or BQAA_SPOOL_DIR, so commands use that spool."
            )
    unset_label = ("(unset; temp-dir fallback)" if spool_from_plugin_data
                   else "(unset; spool set by spool_dir or BQAA_SPOOL_DIR)")
    plugin_data_display = _sanitize_terminal_text(
        str(payload["plugin_data"]["path"] or unset_label)
    )
    lines = [
        f"Status for workspace: {workspace}",
        f"  enabled       : {payload['enabled']} (dry_run={payload['dry_run']})",
        f"  agy_project   : {_sanitize_terminal_text(str(payload['agy_project']))}",
        f"  destination   : {payload['gcp_project'] or '<unset>'}.{payload['dataset']}.{payload['table']} ({payload['location']})",
        f"  privacy_mode  : {payload['privacy_mode']}",
        f"  plugin data   : {plugin_data_display} [{payload['plugin_data']['source']}]",
        f"  token source  : {token_source_text}",
        f"  spool pending : {stats['pending_files']} file(s), {stats['pending_rows']} row(s), {stats['pending_bytes']} bytes",
        f"  dead-letter   : {stats['dead_letter_files']} file(s), {stats['dead_letter_rows']} row(s)",
    ]
    if not spool_error and (
        transport == "load_job" or uncertain["files"] or uncertain["error"]
    ):
        lines.append(
            f"  load-uncertain: unreadable ({uncertain['error']})"
            if uncertain["error"]
            else f"  load-uncertain: {uncertain['files']} file(s), {uncertain['rows']} row(s)"
        )
    if uncertain["files"]:
        warnings.append(
            f"{uncertain['files']} file(s) in {_drainer._LOAD_UNCERTAIN_DIRNAME}/ hold rows "
            f"that a load job may have loaded: {_drainer.UNCERTAIN_HINT}."
        )
    if transport == "load_job":
        lines.append(
            f"  transport     : load_job (every {load_job_interval_s} s or "
            f"{load_job_max_bytes} bytes; job project: "
            f"{load_job_project or 'the destination project'})"
        )
    else:
        lines.append("  transport     : insert_all")
    if batch is not None:
        lines.append(f"  load job      : {_describe_load_job_batch(batch)}")
    if held is not None:
        lines.append(f"  upload held   : {_drainer.describe_hold(held)}")
    if outbox_stats["pending_files"] > 0 or outbox_stats["quarantined_files"] > 0:
        lines.append(
            f"  outbox        : {outbox_stats['pending_files']} pending, {outbox_stats['quarantined_files']} quarantined"
        )
    for w in warnings:
        lines.append(f"  warning       : {_sanitize_terminal_text(w)}")
    if spool_error:
        lines.append(f"  spool error   : {spool_error}")
    last = stats.get("last_drain_status")
    if isinstance(last, dict):
        partial_suffix = (
            " (partial pending count)"
            if last.get("pending_count_complete") is False
            else ""
        )
        lines.append(
            f"  last drain    : outcome={last.get('outcome')} sent={last.get('rows_sent')} "
            f"dead={last.get('rows_dead_lettered')}{partial_suffix}"
        )
        if last.get("last_error"):
            lines.append(
                f"  last error    : {_sanitize_terminal_text(str(last['last_error']))}"
            )
    _emit(payload, as_json=bool(args.json), text_lines=lines)
    return 1 if spool_error else 0


def _check_plugin_manifest(plugin_root: Path) -> tuple[bool, str]:
    manifest_path = plugin_root / "plugin.json"
    if not manifest_path.is_file():
        return False, f"missing {manifest_path}"
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return False, f"invalid plugin.json: {exc}"
    if not isinstance(data, dict):
        return False, "plugin.json must be a JSON object"
    name = data.get("name")
    if not isinstance(name, str) or not _KEBAB_NAME_RE.match(name):
        return False, f"invalid kebab-case plugin name: {name!r}"
    version = data.get("version")
    if not isinstance(version, str) or not version.strip():
        return False, "plugin.json is missing version"
    unknown = sorted(set(data.keys()) - _KNOWN_MANIFEST_KEYS)
    if unknown:
        return False, f"plugin.json contains unknown keys: {', '.join(unknown)}"
    return True, f"{name} v{version}"


def _check_hooks_json(plugin_root: Path) -> tuple[bool, str]:
    nested_hooks = plugin_root / "hooks" / "hooks.json"
    if nested_hooks.exists():
        return False, "unexpected hooks/hooks.json; hooks.json must live at plugin root"
    hooks_path = plugin_root / "hooks.json"
    if not hooks_path.is_file():
        return False, f"missing {hooks_path}"
    try:
        raw_text = hooks_path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except (OSError, ValueError) as exc:
        return False, f"invalid hooks.json: {exc}"
    if "$PLUGIN_ROOT" in raw_text or "${PLUGIN_ROOT}" in raw_text:
        return False, "hooks.json must use relative ./scripts/ paths, not $PLUGIN_ROOT"
    if not isinstance(data, dict) or not data:
        return False, "hooks.json must be a non-empty JSON object"

    # Support both {"bigquery-agent-analytics": {Event: [...]}} and flat {Event: [...]}.
    events_found: set[str] = set()
    script_refs: list[str] = []

    def _scan_event_map(emap: Mapping[str, Any]) -> None:
        for event_name, entries in emap.items():
            if not isinstance(entries, list):
                continue
            events_found.add(event_name)
            for item in entries:
                if not isinstance(item, dict):
                    continue
                hooks_list = item.get("hooks") if isinstance(item.get("hooks"), list) else [item]
                for hook in hooks_list:
                    if not isinstance(hook, dict):
                        continue
                    cmd = hook.get("command")
                    if isinstance(cmd, str):
                        for tok in shlex.split(cmd):
                            if tok.startswith("./scripts/") or tok.startswith("scripts/"):
                                script_refs.append(tok)

    for top_key, top_val in data.items():
        if isinstance(top_val, dict):
            _scan_event_map(top_val)
        elif isinstance(top_val, list):
            _scan_event_map({top_key: top_val})

    for required in ("PreToolUse", "PostToolUse"):
        if required not in events_found:
            return False, f"hooks.json is missing required lifecycle hook {required}"

    for ref in script_refs:
        target = (plugin_root / ref).resolve()
        if not target.is_file():
            return False, f"hooks.json references missing script {ref}"

    return True, f"{len(events_found)} hook events validated"


def _shown_diag(text: Any) -> str:
    """`text` for one line of output: redacted, at most 1000 characters, nothing hidden.

    A tab or newline is not shown either, so it is redacted as any other control
    character is: one that splits a secret does not hide it from redaction.
    """
    one_line = str(text).replace("\t", "\0").replace("\n", "\0")
    shown = _sanitize_terminal_text(_redact_display_line(one_line))
    # Cut only once redacted, as redaction cannot recognize part of a secret.
    return shown if len(shown) <= 1000 else f"{shown[:997]}..."


def _check_dead_letters(cfg: Any) -> tuple[bool, bool, str]:
    """The `dead_letter` check of `doctor`: ok, advisory, and the detail.

    A spool, or a file in dead-letter/, that cannot be read is always a failure.
    Waiting rows are one while the workspace traces, and a warning otherwise. A
    file without rows (a corrupt envelope) is only a warning, as backfill has
    nothing to send from it.
    """
    # The queue that backfill takes, see drainer.queue_config.
    cfg = _drainer.queue_config(cfg)
    dest = _spool.destination_dir(cfg)
    dead_dir = _shown_diag(_spool.dead_letter_dir(dest))
    try:
        _spool.refuse_linked_dirs(dest, root_boundary=_spool._spool_root(cfg))
        files, rows, unreadable = _spool.inspect_dead_letters(dest)
    except OSError as exc:
        return False, False, f"cannot read the spool: {_shown_diag(exc)}"
    if not files:
        return True, False, f"no dead-letter files in {dead_dir}"
    blocked = (
        f"backfill cannot read {len(unreadable)} file(s) in {dead_dir} (a link, or no "
        f"access), such as {_shown_diag(unreadable[0])}"
        if unreadable
        else ""
    )
    detail = f"{files} file(s), {rows} row(s) in {dead_dir}"
    if not rows:
        return False, not blocked, blocked or detail
    last_error = (_spool.read_drain_status(dest) or {}).get("last_error")
    if last_error:
        detail += f"; last error: {_shown_diag(last_error)}"
    detail += ". Fix the cause, then run backfill to send them again"
    if blocked:
        return False, False, f"{blocked}. {detail}"
    return False, not bool(getattr(cfg, "enabled", False)), detail


def _resolve_plugin_root(raw: Any) -> Path:
    """The dir that --plugin-root names for init and doctor; unset means this plugin.

    A blank or whitespace-only value is an error, never this plugin or a path in
    the current directory.
    """
    if raw is None:
        return _PLUGIN_ROOT
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("--plugin-root must not be empty")
    expanded = _expand_user_path(raw.strip(), os.environ)
    if _has_unexpanded_tilde(expanded):
        raise ValueError(f"Cannot resolve home directory for --plugin-root: {expanded}")
    return Path(expanded).resolve()


def _cmd_doctor(args: argparse.Namespace) -> int:
    workspace = _require_resolved_workspace(args.workspace)
    cfg_path = _require_resolved_config_path(args.config)
    plugin_root = _resolve_plugin_root(getattr(args, "plugin_root", None))

    checks: list[dict[str, Any]] = []

    def _record(name: str, ok: bool, detail: str, *, advisory: bool = False) -> None:
        checks.append({
            "name": name,
            "ok": ok,
            "advisory": advisory,
            "detail": detail,
        })

    _record(
        "python_version",
        sys.version_info >= (3, 9),
        f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
    )

    m_ok, m_detail = _check_plugin_manifest(plugin_root)
    _record("plugin_manifest", m_ok, m_detail)

    h_ok, h_detail = _check_hooks_json(plugin_root)
    _record("hooks_config", h_ok, h_detail)

    cfg = _get_resolved_config(args, workspace, cfg_path)
    cfg_enabled = bool(getattr(cfg, "enabled", False))
    gcp_project = str(getattr(cfg, "gcp_project", "") or "")
    dataset = str(getattr(cfg, "dataset", "") or "")
    table = str(getattr(cfg, "table", "agent_events") or "agent_events")
    invalid_enabled = _invalid_enabled_warnings(cfg)
    if invalid_enabled:
        _record("enabled", False, "; ".join(invalid_enabled), advisory=not cfg_enabled)
    problems = _destination_problems(
        gcp_project, dataset, table, str(getattr(cfg, "location", "") or "")
    )
    if cfg_enabled and (not gcp_project or not dataset):
        _record(
            "config_resolution",
            False,
            "logging is enabled but gcp_project or dataset is empty",
        )
    elif problems:
        _record(
            "config_resolution",
            False,
            _redact_display_line("; ".join(problems)),
            advisory=not cfg_enabled,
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
            f"enabled={cfg_enabled}, agy_project={getattr(cfg, 'agy_project', '')}, "
            f"dest={gcp_project or '<unset>'}.{dataset or '<unset>'}.{table} "
            f"(tracing is disabled; {missing_text} {verb} unset)",
            advisory=True,
        )
    else:
        _record(
            "config_resolution",
            True,
            f"enabled={cfg_enabled}, agy_project={getattr(cfg, 'agy_project', '')}, "
            f"dest={gcp_project or '<unset>'}.{dataset or '<unset>'}.{table}",
        )

    # A warning that quotes a key or a file name never starts with "Invalid", so
    # neither can pass for one of these.
    invalid_modes = [
        w
        for w in _config_warnings(cfg)
        if w.startswith("Invalid ") and w.endswith(_PRIVACY_MODE_FAILS_CLOSED)
    ]
    if invalid_modes:
        _record(
            "privacy_mode", False, "; ".join(invalid_modes), advisory=not cfg_enabled
        )

    plugin_data_payload: dict[str, Any] = {
        "path": _PLUGIN_DATA_INFO.get("path"),
        "source": _PLUGIN_DATA_INFO.get("source", "unset"),
    }
    raw_candidates = list(_PLUGIN_DATA_INFO.get("candidates") or [])
    if len(raw_candidates) > 1:
        plugin_data_payload["candidates"] = raw_candidates
        selected_safe = _sanitize_terminal_text(str(_PLUGIN_DATA_INFO.get("path") or ""))
        candidates_safe = ", ".join(_sanitize_terminal_text(c) for c in raw_candidates)
        if _spool_root_is_explicit(cfg):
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

    # The two checks after this one look at the directories used instead.
    relative_dirs = list(getattr(cfg, "relative_dir_warnings", None) or [])
    if relative_dirs:
        _record("data_dirs", False, "; ".join(relative_dirs))

    spool_root = _spool._spool_root(cfg)
    sp_root_ok, sp_root_msg = _spool.check_dir_security(spool_root)
    dest_dir = _spool.destination_dir(cfg)
    sp_dest_ok, sp_dest_msg = _spool.check_dir_security(
        dest_dir, root_boundary=spool_root
    )
    if not sp_root_ok:
        _record("spool_permissions", False, f"{spool_root}: {sp_root_msg}")
    elif not sp_dest_ok:
        _record("spool_permissions", False, f"{dest_dir}: {sp_dest_msg}")
    else:
        _record("spool_permissions", True, f"{dest_dir}: {sp_dest_msg}")

    state_dir_raw = str(getattr(cfg, "state_dir", "") or "").strip()
    if state_dir_raw:
        st_ok, st_msg = _spool.check_dir_security(
            Path(_expand_user_path(state_dir_raw, os.environ))
        )
        _record("state_permissions", st_ok, f"{state_dir_raw}: {st_msg}")

    dl_ok, dl_advisory, dl_detail = _check_dead_letters(cfg)
    _record("dead_letter", dl_ok, dl_detail, advisory=dl_advisory)

    if _upload_hold_checked(cfg):
        held = _upload_hold(cfg, cfg_path)
        _record(
            "queue_routing",
            held is None,
            "flush and the hooks send this table's queue"
            if held is None
            else "flush and the hooks leave this table's queue unsent: "
            + _drainer.describe_hold(held),
            advisory=not cfg_enabled,
        )

    transport = (
        "load_job"
        if str(getattr(cfg, "transport", "") or "") == "load_job"
        else "insert_all"
    )
    # Nothing is read through a queue directory that spool_permissions refuses,
    # or that is a symlink, not a directory, another user's, or cannot be
    # inspected (spool_permissions passes over a path it cannot see).
    dest_refused = not (sp_root_ok and sp_dest_ok) or bool(_drainer._queue_dir_refused(dest_dir))
    batch = None if dest_refused else _drainer.load_job_in_flight(dest_dir)
    if transport == "load_job" or batch is not None:
        transport_ok = True
        if transport == "load_job":
            job_project = str(getattr(cfg, "load_job_project", "") or "")
            detail = (
                f"load_job: one load job every {_drainer._load_job_interval_s(cfg)} s "
                f"or {_drainer._load_job_max_bytes(cfg)} bytes; needs "
                "bigquery.jobs.create (roles/bigquery.jobUser) on "
                f"{job_project or 'the destination project'}"
            )
            if job_project:
                try:
                    _bq_rest.validate_gcp_project(job_project, label="load_job_project")
                except ValueError as exc:
                    transport_ok = False
                    detail = f"load_job: {_redact_diag(str(exc), max_chars=300)}"
        else:
            detail = "insert_all: the drainer finishes the load-job batch in flight first"
        if batch is not None:
            detail += f"; batch in flight: {_describe_load_job_batch(batch)}"
            if batch.get("state") == "unreadable":
                transport_ok = False
        _record(
            "transport",
            transport_ok,
            _sanitize_terminal_text(detail),
            advisory=not cfg_enabled,
        )

    uncertain = (
        {"files": 0, "rows": 0, "error": ""}
        if dest_refused
        else _drainer.load_job_uncertain(dest_dir)
    )
    if not dest_refused and (
        transport == "load_job" or uncertain["files"] or uncertain["error"]
    ):
        folder = dest_dir / _drainer._LOAD_UNCERTAIN_DIRNAME
        if uncertain["error"]:
            _record(
                "load_uncertain",
                False,
                _sanitize_terminal_text(uncertain["error"]),
                advisory=not cfg_enabled,
            )
        elif uncertain["files"]:
            # Rows to check by hand, not a fault of the setup: a warning.
            _record(
                "load_uncertain",
                False,
                _sanitize_terminal_text(
                    f"{uncertain['files']} file(s), {uncertain['rows']} row(s) in {folder} "
                    f"that a load job may have loaded: {_drainer.UNCERTAIN_HINT}"
                ),
                advisory=True,
            )
        else:
            _record("load_uncertain", True, _sanitize_terminal_text(f"no files in {folder}"))

    # The record of ended load-job batches keeps their rows from loading twice;
    # deleting it is the way to load them again on purpose. Not read here.
    record = dest_dir / _drainer._LOAD_COMPLETED_FILENAME
    if not dest_refused and os.path.lexists(record):
        _record(
            "load_completed",
            True,
            _sanitize_terminal_text(
                f"{record}: rows it lists as loaded are not sent again, also by import "
                "or backfill; to load them again on purpose (into a table that was "
                "emptied, say), delete this file while status shows no load job in flight"
            ),
        )

    if args.live:
        if not gcp_project or not dataset:
            _record(
                "live_bigquery",
                False,
                "cannot run --live check without gcp_project and dataset configured",
            )
        elif _destination_problems(gcp_project, dataset, table, None):
            # A name such as `..` would change what a request is for.
            _record(
                "live_bigquery",
                False,
                "cannot run --live check with an invalid destination (see config_resolution)",
            )
        else:
            client = _bq_rest.BigQueryRestClient.from_config(cfg)
            res = client.check_access(gcp_project, dataset, table)
            auto_create = bool(getattr(cfg, "auto_create_table", True))
            live_ok = (
                bool(res.get("token_ok"))
                and bool(res.get("dataset_exists"))
                and (bool(res.get("table_exists")) or auto_create)
                and not res.get("error")
            )
            detail = (
                f"token_ok={res['token_ok']} dataset_exists={res['dataset_exists']} "
                f"table_exists={res['table_exists']}"
            )
            if res.get("error"):
                detail = f"{detail} error={res['error']}"
            if str(getattr(cfg, "transport", "") or "") == "load_job":
                job_project = _redact_diag(
                    str(getattr(cfg, "load_job_project", "") or "").strip() or gcp_project,
                    max_chars=200,
                )
                detail = _sanitize_terminal_text(
                    f"{detail}; note: --live checks destination dataset/table access only and "
                    f"does not verify bigquery.jobs.create (roles/bigquery.jobUser) on {job_project}"
                )
            _record("live_bigquery", live_ok, detail)
    else:
        has_token_env = bool(os.environ.get("BQAA_ACCESS_TOKEN", "").strip())
        raw_token_cmd = getattr(cfg, "access_token_command", None)
        token_cmd, token_cmd_malformed = _split_command_parts(raw_token_cmd)
        if bool(getattr(cfg, "access_token_command_malformed", False)):
            token_cmd_malformed = True
        if token_cmd_malformed:
            token_cmd = []
        # shutil.which also accepts a path to an executable file.
        has_cmd = bool(token_cmd) and shutil.which(token_cmd[0]) is not None
        adc_path = _bq_rest._find_adc_path(os.environ)
        has_adc, adc_note = _inspect_adc_file(adc_path)
        has_gcloud = shutil.which("gcloud") is not None
        # Same order as TokenProvider: BQAA_ACCESS_TOKEN first; an explicit
        # access_token_command replaces the built-in ADC/gcloud chain, so it
        # only counts when its executable resolves.
        if has_token_env:
            cred_ok = True
        elif token_cmd_malformed:
            cred_ok = False
        elif token_cmd:
            cred_ok = has_cmd
        else:
            cred_ok = has_adc or has_gcloud
        cred_detail = (
            f"env_token={has_token_env} cmd={has_cmd} adc={has_adc} gcloud={has_gcloud}"
        )
        if token_cmd_malformed:
            cred_detail += " (access_token_command has invalid shell quoting)"
        elif token_cmd and not has_cmd:
            cred_detail += " (access_token_command executable not found)"
        elif not has_token_env and not token_cmd and adc_note:
            cred_detail += f" ({adc_note})"
        _record(
            "credentials_detected",
            cred_ok,
            cred_detail,
            advisory=not cfg_enabled,
        )

    overall_ok = all(c["ok"] or c["advisory"] for c in checks)
    payload = {
        "ok": overall_ok,
        "plugin_root": str(plugin_root),
        "plugin_data": plugin_data_payload,
        "checks": checks,
    }
    lines = [f"Doctor summary: {'PASS' if overall_ok else 'FAIL'}"]
    for c in checks:
        marker = "PASS" if c["ok"] else ("WARN" if c["advisory"] else "FAIL")
        lines.append(f"  [{marker}] {c['name']}: {c['detail']}")
    _emit(payload, as_json=bool(args.json), text_lines=lines)
    return 0 if overall_ok else 1


def _drain_configs(cfg: Any, cfg_path: Path, targets: Sequence[Path]) -> dict[Path, Any]:
    """The config to drain each queue in `targets` with, or why it stays queued (a str).

    See drainer.route_queues; the global config is read as the resolver here reads it.
    """
    return _drainer.route_queues(
        cfg,
        targets,
        config_mod=_import_sibling("config"),
        config_path=cfg_path,
        read_config=_read_global_config_file,
    )


def _upload_hold_checked(cfg: Any) -> bool:
    """Whether `status` and `doctor` check why the queue of `cfg` may stay unsent.

    Not for a dry run (as `flush` takes it, see drainer.queue_config), which
    sends nothing, nor for a config without a destination, as the hooks queue
    no rows for it, nor without config.py, which the hooks need. Without it
    every queue stays while a project rule sets an http_endpoint, and `status`
    gives no warning about a global config that cannot be read, so the reason
    would point to what it does not show.
    """
    return (
        not bool(getattr(_drainer.queue_config(cfg), "dry_run", False))
        and all(getattr(cfg, key, "") for key in ("gcp_project", "dataset", "table"))
        and _import_sibling("config") is not None
    )


def _upload_hold(cfg: Any, cfg_path: Path) -> str | None:
    """Why `flush` and the hooks leave the queue of `cfg` unsent, or None.

    See drainer.route_queues. It is checked with this shell's environment, which
    may differ from the one the hooks run with, and only where
    _upload_hold_checked says so.
    """
    cfg = _drainer.queue_config(cfg)
    if not _upload_hold_checked(cfg):
        return None
    dest = _spool.destination_dir(cfg)
    plan = _drain_configs(cfg, cfg_path, [dest])[dest]
    return plan if isinstance(plan, str) else None


def _set_rows_aside(totals: Mapping[str, int]) -> bool:
    """Whether drains set rows aside in load-uncertain/ (`totals`: drainer.load_job_totals)."""
    return bool(totals["rows_uncertain"] or totals["files_uncertain"])


def _drain_routed(cfg: Any, cfg_path: Path, dest: Path, **kwargs: Any) -> dict[str, Any]:
    """Drains `dest` as `flush` does: with the config for its endpoint, or not at all."""
    drain_cfg = _drain_configs(cfg, cfg_path, [dest])[dest]
    if isinstance(drain_cfg, str):
        return _drainer.skipped_destination_result(dest, drain_cfg)
    return _drainer.drain_destination(dest, drain_cfg, **kwargs)


def _request_load_job_flushes(
    dests: Sequence[Path], plan: Mapping[Path, Any]
) -> tuple[list[Path], list[str]]:
    """Ask the drainer of each load-job queue in `dests` to send what is pending now.

    Signals any existing queue directory (never through a symlink) whose planned
    transport is ``load_job``, or that still has load-job state or a running
    load-job drainer holding ``.drainer.lock`` after switching back to
    ``insert_all``. Returns the queues asked and the errors.
    """
    requested: list[Path] = []
    errors: list[str] = []
    batch_mod: Any = None
    for dest in dests:
        try:
            if not stat.S_ISDIR(os.lstat(dest).st_mode):
                continue
        except (OSError, ValueError):
            continue
        is_load_job_plan = str(getattr(plan.get(dest), "transport", "") or "") == "load_job"
        if not is_load_job_plan:
            has_load_state = (
                os.path.lexists(dest / _drainer._LOAD_MANIFEST_FILENAME)
                or _drainer._has_load_claims(dest)
                or _drainer.is_load_job_drainer_locked(dest)
            )
            if not has_load_state:
                continue
        if batch_mod is None:
            batch_mod = _import_sibling("batch_exporter")
            if batch_mod is None:
                errors.append(
                    "load_job_flush_request_error: batch_exporter.py could not be imported"
                )
                break
        try:
            batch_mod.request_flush(dest)
        except OSError as exc:
            errors.append(
                _sanitize_terminal_text(
                    _redact_diag(f"load_job_flush_request_error: {exc}", max_chars=1000)
                )
            )
            continue
        requested.append(dest)
    return requested, errors


def _cmd_flush(args: argparse.Namespace) -> int:
    wait = bool(getattr(args, "wait", False))
    workspace = _require_resolved_workspace(args.workspace)
    cfg_path = _require_resolved_config_path(args.config)
    # While the global config cannot be read, the queue is where the settings
    # that can be read put it (see drainer.queue_config), and it stays there.
    cfg = _drainer.queue_config(_get_resolved_config(args, workspace, cfg_path))

    spool_root = _spool._spool_root(cfg)
    if _has_unexpanded_tilde(spool_root):
        raise ValueError(
            f"Cannot resolve home directory for spool directory: {spool_root}"
        )
    if not args.all:
        dest_check = _spool.destination_dir(cfg)
        if _has_unexpanded_tilde(dest_check):
            raise ValueError(
                f"Cannot resolve home directory for destination spool directory: {dest_check}"
            )
    state_dir_raw_check = str(getattr(cfg, "state_dir", "") or "").strip()
    if state_dir_raw_check:
        expanded_state_dir = _expand_user_path(state_dir_raw_check, os.environ)
        if _has_unexpanded_tilde(expanded_state_dir):
            raise ValueError(
                f"Cannot resolve home directory for state_dir: {expanded_state_dir}"
            )

    if getattr(cfg, "dry_run", False) is True:
        try:
            stats = _spool.spool_stats(cfg)
        except OSError as exc:
            err_msg = _sanitize_terminal_text(
                _redact_diag(f"spool_stats_error: {exc}", max_chars=1000)
            )
            payload = {
                "action": "flush",
                "ok": False,
                "dry_run": True,
                "error": err_msg,
            }
            _emit(
                payload,
                as_json=bool(args.json),
                text_lines=[f"dry_run flush failed: {err_msg}"],
            )
            return 1
        payload = {
            "action": "flush",
            "ok": True,
            "dry_run": True,
            "message": "dry_run is enabled; skipped network drain",
            "spool": stats,
        }
        _emit(
            payload,
            as_json=bool(args.json),
            text_lines=[
                f"dry_run is enabled; {stats['pending_rows']} row(s) remain in {stats['dest_dir']}"
            ],
        )
        return 0

    outbox_res: dict[str, int] = {
        "recovered_files": 0,
        "recovered_rows": 0,
        "failed_files": 0,
        "skipped_files": 0,
    }
    outbox_err = ""
    state_dir_raw = str(getattr(cfg, "state_dir", "") or "").strip()
    # Outbox rows get the privacy_mode in force as they are queued, which a
    # global config that cannot be read may limit, so they wait meanwhile.
    if (
        _state is not None
        and state_dir_raw
        and getattr(cfg, "global_refused", False) is not True
    ):
        try:
            outbox_res = _state.drain_pending_outbox(
                state_dir_raw,
                cfg,
                match_all_destinations=bool(args.all),
            )
        except OSError as exc:
            outbox_res["failed_files"] += 1
            outbox_err = _sanitize_terminal_text(
                _redact_diag(f"outbox_drain_error: {exc}", max_chars=1000)
            )

    targets: list[Path] = []
    if args.all:
        root = _spool._spool_root(cfg)
        if _has_unexpanded_tilde(root):
            raise ValueError(
                f"Cannot resolve home directory for spool directory: {root}"
            )
        try:
            root_entries = sorted(root.iterdir())
        except FileNotFoundError:
            root_entries = []
        for entry in root_entries:
            if entry.is_dir() and not entry.is_symlink() and entry.name.startswith("dest-"):
                targets.append(entry)
    else:
        targets.append(_spool.destination_dir(cfg))

    # Each queue goes to the endpoint of the configs that write to it, or stays.
    plan = _drain_configs(cfg, cfg_path, targets)
    drainable = [dest for dest in targets if not isinstance(plan[dest], str)]
    pre_status_by_dest = {
        dest: _drainer._read_status_snapshot(dest) for dest in drainable
    }
    # A load-job drainer that holds a queue's lock sends at its next pass when
    # asked; a drain below that gets the lock sends a batch, due or not, itself.
    flush_requested, flush_request_errors = _request_load_job_flushes(drainable, plan)
    drained: list[dict[str, Any]] = []
    if wait:
        # One budget for every lock wait and drain, across --all destinations.
        drained = _drainer.drain_destinations_with_wait(
            drainable,
            cfg,
            timeout_s=args.timeout,
            ignore_backoff=True,
            cfg_by_dest={dest: plan[dest] for dest in drainable},
            pre_status_by_dest=pre_status_by_dest,
        )
    else:
        for dest in drainable:
            res = _drainer.drain_destination(
                dest,
                plan[dest],
                once=True,
                ignore_backoff=True,
                deadline_s=float(args.timeout),
                pre_status=pre_status_by_dest[dest],
            )
            drained.append(res)
    # The queues left are counted after the drains, in the order of the targets.
    drained_results = iter(drained)
    results: list[dict[str, Any]] = [
        _drainer.skipped_destination_result(dest, plan[dest], wait_for_lock=wait)
        if isinstance(plan[dest], str)
        else next(drained_results)
        for dest in targets
    ]

    total_sent = sum(r["rows_sent"] for r in results)
    total_dead = sum(r["rows_dead_lettered"] for r in results)
    total_retried = sum(r["files_retried"] for r in results)
    total_remaining = sum(r["pending_remaining"] for r in results)
    load_totals = _drainer.load_job_totals(results)
    outbox_failed = int(outbox_res.get("failed_files") or 0)
    ok = (
        total_dead == 0
        and total_retried == 0
        and total_remaining == 0
        and outbox_failed == 0
        and not _set_rows_aside(load_totals)
        and not flush_request_errors
        and all(
            r.get("outcome") not in ("error", "timeout", "locked", "deferred")
            for r in results
        )
    )

    payload: dict[str, Any] = {
        "action": "flush",
        "ok": ok,
        "rows_sent": total_sent,
        "rows_dead_lettered": total_dead,
        **load_totals,
        "files_retried": total_retried,
        "pending_remaining": total_remaining,
        "outbox": outbox_res,
        "destinations": results,
    }
    if wait:
        payload["wait"] = {
            "timeout_s": args.timeout,
            "lock_wait_s": round(sum(float(r.get("lock_wait_s") or 0.0) for r in results), 3),
            "locked_destinations": sum(1 for r in results if r.get("lock_wait_timed_out")),
        }
    if flush_requested:
        payload["flush_requested"] = len(flush_requested)
    if flush_request_errors:
        payload["flush_request_errors"] = flush_request_errors
    if outbox_err:
        payload["error"] = outbox_err
    elif outbox_failed > 0:
        payload["error"] = (
            f"outbox_drain_error: {outbox_failed} pending outbox file(s) could not be enqueued"
        )
    flush_summary = (
        f"Flush complete: sent={total_sent} dead_lettered={total_dead} "
        f"retried_files={total_retried} pending_remaining={total_remaining}"
    )
    if load_totals["rows_already_loaded"]:
        flush_summary += f" already_loaded={load_totals['rows_already_loaded']}"
    text_lines = [flush_summary]
    if wait:
        wait_info = payload["wait"]
        text_lines.append(
            f"Lock wait: {wait_info['lock_wait_s']:.2f}s of the "
            f"{args.timeout:g}s --timeout budget"
        )
        if wait_info["locked_destinations"]:
            text_lines.append(
                "Still locked by another drainer after the wait: "
                f"{wait_info['locked_destinations']} destination(s); "
                "retry with a larger --timeout"
            )
    text_lines.extend(_drainer.held_queue_lines(results))
    deferred = sum(1 for r in results if r.get("outcome") == "deferred")
    if deferred:
        text_lines.append(
            f"Load job batch still in progress for {deferred} destination(s); "
            "run flush again later to finish"
        )
    text_lines.extend(_drainer.load_job_lines(load_totals))
    if not wait:
        asked = sum(
            1
            for dest, r in zip(targets, results)
            if dest in flush_requested and r.get("outcome") == "locked"
        )
        if asked:
            text_lines.append(
                f"Asked the running drainer to send now: {asked} destination(s); "
                "run flush --wait to wait for it"
            )
    for request_error in flush_request_errors:
        text_lines.append(f"Flush request error: {request_error}")
    if payload.get("error"):
        text_lines.append(f"Outbox error: {payload['error']}")
    _emit(
        payload,
        as_json=bool(args.json),
        text_lines=text_lines,
    )
    return 0 if ok else 1


def _finish_batch_before_replay(
    cfg: Any, cfg_path: Path, dest: Path
) -> tuple[dict[str, Any] | None, str]:
    """Finish the load-job batch in flight in `dest` before backfill replays dead-letter/.

    The caller holds the drainer lock of `dest`. Returns the result of
    drainer.finish_local_batch (None when nothing was finished) and why the
    replay must not run ("" when it may). A batch that is left unfinished,
    and is not handed over to insertAll, keeps the replay out: the rows of a
    failed batch would reach dead-letter/ after it, and a later replay would
    send them a second time.
    """
    before = _drainer.load_job_in_flight(dest)
    if before is None or before["state"] in _drainer._LOAD_JOB_REMOTE_STATES:
        return None, ""
    plan = _drain_configs(cfg, cfg_path, [dest])[dest]
    if isinstance(plan, str):
        if before["state"] == "delegated":
            return None, ""
        return None, (
            f"replay_blocked: the load-job batch in flight is {before['state']}, and "
            "flush leaves this queue unsent, so nothing was replayed: "
            + _drainer.describe_hold(plan)
        )
    res = _drainer.finish_local_batch(dest, plan)
    if res is None or res.get("outcome") != "error":
        return res, ""
    left = res.get("load_job") or {}
    return res, (
        "replay_blocked: the load-job batch in flight is "
        f"{left.get('state') or res.get('state_before')} and could not be finished "
        f"({res.get('last_error') or 'no detail'}), so nothing was replayed and no row "
        "is sent twice; fix that, then run backfill again"
    )


def _cmd_backfill(args: argparse.Namespace) -> int:
    workspace = _require_resolved_workspace(args.workspace)
    cfg_path = _require_resolved_config_path(args.config)
    # As in `flush`, see drainer.queue_config.
    cfg = _drainer.queue_config(_get_resolved_config(args, workspace, cfg_path))
    spool_root = _spool._spool_root(cfg)
    if _has_unexpanded_tilde(spool_root):
        raise ValueError(
            f"Cannot resolve home directory for spool directory: {spool_root}"
        )
    dest = _spool.destination_dir(cfg)
    if _has_unexpanded_tilde(dest):
        raise ValueError(
            f"Cannot resolve home directory for destination spool directory: {dest}"
        )
    state_dir_raw_check = str(getattr(cfg, "state_dir", "") or "").strip()
    if state_dir_raw_check:
        expanded_state_dir = _expand_user_path(state_dir_raw_check, os.environ)
        if _has_unexpanded_tilde(expanded_state_dir):
            raise ValueError(
                f"Cannot resolve home directory for state_dir: {expanded_state_dir}"
            )
    replayed: dict[str, int] = {
        "replayed_files": 0,
        "replayed_rows": 0,
        "skipped_files": 0,
        "failed_files": 0,
    }
    batch_res: dict[str, Any] | None = None
    backfill_pre_status: dict[str, Any] | None = None
    refusal = ""
    try:
        # Under the queue's lock, as a drain: the batch in flight is finished
        # first, so that the rows of a failed one are in dead-letter/ before the
        # replay, and no drainer moves rows there while it runs.
        with _drainer.acquire_dest_lock(
            dest, wait_s=min(2.0, max(0.0, float(args.timeout)))
        ) as lease:
            if not lease:
                refusal = (
                    "replay_locked: a drainer holds this queue, so nothing was replayed; "
                    "run backfill again once it has ended (flush --wait waits for it)"
                )
            else:
                batch_res, refusal = _finish_batch_before_replay(cfg, cfg_path, dest)
                if not refusal:
                    replayed = _spool.replay_dead_letters(dest)
                    backfill_pre_status = _drainer._read_status_snapshot(dest)
    except OSError as exc:
        refusal = f"replay_dead_letters_error: {exc}"
    if refusal:
        err_msg = _sanitize_terminal_text(_redact_diag(refusal, max_chars=1000))
        payload = {
            "action": "backfill",
            "ok": False,
            "dest_dir": str(dest),
            "error": err_msg,
            "batch": batch_res,
            "replayed": dict.fromkeys(replayed, 0),
            "drain": None,
        }
        _emit(
            payload,
            as_json=bool(args.json),
            text_lines=[f"Backfill failed: {err_msg}"],
        )
        return 1

    outbox_res: dict[str, int] = {
        "recovered_files": 0,
        "recovered_rows": 0,
        "failed_files": 0,
        "skipped_files": 0,
    }
    outbox_err = ""
    state_dir_raw = str(getattr(cfg, "state_dir", "") or "").strip()
    # As in `flush`: outbox rows wait while the global config cannot be read.
    if (
        _state is not None
        and state_dir_raw
        and getattr(cfg, "global_refused", False) is not True
    ):
        try:
            outbox_res = _state.drain_pending_outbox(
                state_dir_raw,
                cfg,
                match_all_destinations=False,
            )
        except OSError as exc:
            outbox_res["failed_files"] += 1
            outbox_err = _sanitize_terminal_text(
                _redact_diag(f"outbox_drain_error: {exc}", max_chars=1000)
            )

    drain_res: dict[str, Any] | None = None
    if (
        not args.no_flush
        and not bool(getattr(cfg, "dry_run", False))
        and (replayed["replayed_files"] > 0 or outbox_res["recovered_files"] > 0)
    ):
        # As `flush`: the queue goes to the endpoint of the configs that write to it, or stays.
        drain_res = _drain_routed(
            cfg,
            cfg_path,
            dest,
            once=True,
            ignore_backoff=True,
            deadline_s=float(args.timeout),
            pre_status=backfill_pre_status,
        )

    failed_dl = int(replayed.get("failed_files") or 0)
    outbox_failed = int(outbox_res.get("failed_files") or 0)
    # The rows that finishing the batch moved to dead-letter/ were replayed;
    # rows it set aside in load-uncertain/ were not.
    load_totals = _drainer.load_job_totals(
        [res for res in (batch_res, drain_res) if res is not None]
    )
    ok = failed_dl == 0 and outbox_failed == 0 and not _set_rows_aside(load_totals)
    if ok and drain_res is not None:
        ok = (
            drain_res["rows_dead_lettered"] == 0
            and drain_res["files_retried"] == 0
            and drain_res["pending_remaining"] == 0
            and drain_res.get("outcome") not in ("error", "timeout", "locked", "deferred")
        )

    err_parts: list[str] = []
    if failed_dl > 0:
        err_parts.append(
            f"replay_dead_letters_error: {failed_dl} dead-letter file(s) could not be opened or read"
        )
    if outbox_err:
        err_parts.append(outbox_err)
    elif outbox_failed > 0:
        err_parts.append(
            f"outbox_drain_error: {outbox_failed} pending outbox file(s) could not be enqueued"
        )

    payload: dict[str, Any] = {
        "action": "backfill",
        "ok": ok,
        "dest_dir": str(dest),
        "batch": batch_res,
        "replayed": replayed,
        "outbox": outbox_res,
        "drain": drain_res,
    }
    if err_parts:
        payload["error"] = "; ".join(err_parts)
    lines: list[str] = []
    if batch_res is not None:
        left = batch_res["load_job"]
        lines.append(
            "Finished the load-job batch in flight before the replay (it was "
            f"{batch_res['state_before']})"
            if left is None
            else f"Load-job batch in flight: {_describe_load_job_batch(left)}"
        )
    lines.append(
        f"Replayed {replayed['replayed_files']} dead-letter file(s) "
        f"({replayed['replayed_rows']} row(s)) in {dest}"
    )
    if outbox_res["recovered_files"] > 0:
        lines.append(
            f"Recovered {outbox_res['recovered_files']} outbox file(s) "
            f"({outbox_res['recovered_rows']} row(s))"
        )
    if drain_res is not None:
        lines.append(
            f"Drain result: outcome={drain_res['outcome']} sent={drain_res['rows_sent']} "
            f"dead_lettered={drain_res['rows_dead_lettered']} pending={drain_res['pending_remaining']}"
        )
        lines.extend(_drainer.held_queue_lines([drain_res]))
    lines.extend(_drainer.load_job_lines(load_totals))
    if err_parts:
        lines.append(f"Backfill error: {payload['error']}")
    _emit(payload, as_json=bool(args.json), text_lines=lines)
    return 0 if ok else 1


def _discover_transcript_files(target: Path) -> list[Path]:
    if target.is_symlink():
        raise ValueError(f"Refusing symlink transcript path: {target}")
    if target.is_file():
        return [target]
    if not target.is_dir():
        raise FileNotFoundError(f"Transcript path does not exist: {target}")

    found: list[Path] = []
    for root, dirs, files in os.walk(target, followlinks=False):
        dirs[:] = [d for d in sorted(dirs) if not (Path(root) / d).is_symlink()]
        for fname in sorted(files):
            if fname in ("transcript_full.jsonl", "transcript.jsonl"):
                cand = Path(root) / fname
                if not cand.is_symlink():
                    found.append(cand)
    # Prefer transcript_full.jsonl when both exist in the same folder.
    by_parent: dict[Path, list[Path]] = {}
    for p in found:
        by_parent.setdefault(p.parent, []).append(p)
    selected: list[Path] = []
    for parent in sorted(by_parent.keys()):
        group = by_parent[parent]
        full = [p for p in group if p.name == "transcript_full.jsonl"]
        selected.append(full[0] if full else group[0])
    return selected


def _infer_conversation_id(transcript_path: Path, explicit: str | None) -> str:
    if explicit:
        return explicit.strip()
    parts = transcript_path.resolve().parts
    # Typical layout: .../<conversation_id>/.system_generated/logs/transcript_full.jsonl
    for idx, part in enumerate(parts):
        if part == ".system_generated" and idx >= 1:
            return parts[idx - 1]
    parent_name = transcript_path.parent.name
    if parent_name and parent_name not in ("logs", ".", "/"):
        return parent_name
    return hashlib.sha256(str(transcript_path.resolve()).encode("utf-8")).hexdigest()[:16]


def _read_all_transcript_steps(transcript_mod: Any, path: Path) -> list[dict[str, Any]]:
    if transcript_mod is not None and callable(
        getattr(transcript_mod, "iter_transcript_steps", None)
    ):
        fn = transcript_mod.iter_transcript_steps
        fn_params = inspect.signature(fn).parameters
        accepts_prev_inode = "prev_inode" in fn_params
        # An import reads a finished file, so its last line is a whole step even
        # without a trailing newline (a live tail leaves such a line pending).
        accepts_unterminated_eof = "include_unterminated_eof" in fn_params
        accepts_skipped_out = "skipped_out" in fn_params
        all_steps: list[dict[str, Any]] = []
        offset = 0
        prev_inode: int | None = None
        # Lines skipped as too long: only counts and sizes are kept.
        skipped_count = 0
        skipped_max_bytes = 0
        skipped_limit = 0
        while True:
            kwargs: dict[str, Any] = {"offset": offset, "max_bytes": 1024 * 1024}
            if accepts_prev_inode and prev_inode is not None:
                kwargs["prev_inode"] = prev_inode
            if accepts_unterminated_eof:
                kwargs["include_unterminated_eof"] = True
            skipped: list[dict[str, int]] = []
            if accepts_skipped_out:
                kwargs["skipped_out"] = skipped
            steps, new_offset, inode = fn(path, **kwargs)
            all_steps.extend(steps)
            for record in skipped:
                skipped_count += 1
                skipped_max_bytes = max(skipped_max_bytes, int(record.get("bytes") or 0))
                skipped_limit = int(record.get("limit") or 0) or skipped_limit
            if new_offset <= offset:
                break
            offset = new_offset
            prev_inode = inode
        if skipped_count:
            print(
                f"warning: skipped {skipped_count} oversized transcript line(s) over "
                f"{skipped_limit} bytes (largest {skipped_max_bytes} bytes)",
                file=sys.stderr,
            )
        return all_steps

    # Fallback regular-file JSONL reader when transcript.py is unavailable.
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return []
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read()
    finally:
        if fd >= 0:
            os.close(fd)

    # Drop a leading UTF-8 byte-order mark, as some Windows tools write one.
    raw = raw.removeprefix(b"\xef\xbb\xbf")
    steps_out: list[dict[str, Any]] = []
    for idx, line in enumerate(raw.splitlines()):
        text = line.decode("utf-8", errors="replace").strip()
        if not text:
            continue
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                obj.setdefault("step_index", idx)
                steps_out.append(obj)
        except ValueError:
            continue
    return steps_out


def _steps_to_rows(
    transcript_mod: Any,
    steps: list[dict[str, Any]],
    cfg: Any,
    conversation_id: str,
) -> list[dict[str, Any]]:
    if transcript_mod is not None and callable(getattr(transcript_mod, "steps_to_rows", None)):
        fn = transcript_mod.steps_to_rows
        sig = inspect.signature(fn)
        kwargs: dict[str, Any] = {}
        if "writer_mode" in sig.parameters:
            kwargs["writer_mode"] = "import"
        elif "mode" in sig.parameters:
            kwargs["mode"] = "import"
        return list(fn(steps, cfg, conversation_id, **kwargs))

    # Minimal deterministic fallback when transcript.py is not yet present.
    rows: list[dict[str, Any]] = []
    agy_project = str(getattr(cfg, "agy_project", "antigravity") or "antigravity")
    user_id = str(getattr(cfg, "user_id", "") or "") or None
    for fallback_idx, step in enumerate(steps):
        step_idx = step.get("step_index", fallback_idx)
        step_type = str(step.get("type") or step.get("step_type") or "STEP")
        event_type = {
            "USER_INPUT": "USER_MESSAGE_RECEIVED",
            "PLANNER_RESPONSE": "LLM_RESPONSE",
            "RUN_COMMAND": "TOOL_COMPLETED",
            "ERROR_MESSAGE": "LLM_ERROR",
        }.get(step_type, "STATE_DELTA")
        event_id = hashlib.sha256(
            f"agy:{conversation_id}:{event_type}:{step_idx}:".encode("utf-8")
        ).hexdigest()[:32]
        ts = str(step.get("timestamp") or "1970-01-01T00:00:00.000000Z")
        status = "ERROR" if str(step.get("status") or "").upper() == "ERROR" else "OK"
        rows.append({
            "timestamp": ts,
            "event_id": event_id,
            "event_type": event_type,
            "agent": agy_project,
            "session_id": conversation_id,
            "invocation_id": None,
            "user_id": user_id,
            "trace_id": None,
            "span_id": None,
            "parent_span_id": None,
            "content": json.dumps({"step_index": step_idx, "type": step_type}),
            "content_parts": [],
            "attributes": json.dumps({
                "agy_project": agy_project,
                "privacy_mode": getattr(cfg, "privacy_mode", "full"),
                "tags": dict(getattr(cfg, "tags", {}) or {}),
                "writer": {
                    "plugin": "bigquery-agent-analytics-antigravity",
                    "version": "0.1.0",
                    "mode": "import",
                },
            }),
            "latency_ms": None,
            "status": status,
            "error_message": None,
            "is_truncated": False,
        })
    return rows


def _require_import_destination(
    cfg: Any, workspace: Path, *, target_args: str | None = None
) -> None:
    """Raises ValueError when `import` would enqueue rows that no drain can deliver.

    The project, dataset and table must be non-blank strings before any
    transcript is read or the spool is touched: the drainer dead-letters a batch
    whose destination comes out blank, and a value that is not a string names a
    bogus one. (The table normally keeps its `agent_events` default.) A dry-run
    config keeps rows in the local dry-run spool and never sends them, so it
    needs no destination.
    """
    if getattr(cfg, "dry_run", False) is True:
        return
    missing: list[str] = []
    for key in ("gcp_project", "dataset", "table"):
        val = getattr(cfg, key, None)
        if not (isinstance(val, str) and val.strip()):
            missing.append(key)
    if not missing:
        return
    if target_args is None:
        remedy = (
            "Set BQAA_PROJECT_ID and BQAA_DATASET, or go to the workspace directory and "
            "run enable there with --gcp-project and --dataset, or pass --dry-run to "
            f"preview the rows without enqueuing them.\n{_NO_COMMAND_NOTE}"
        )
    else:
        remedy = (
            "Configure one with this command (or set BQAA_PROJECT_ID and BQAA_DATASET), "
            "or pass --dry-run to preview the rows without enqueuing them:\n"
            + _suggested_command(
                f"enable{target_args} --gcp-project <project> --dataset <dataset>"
            )
        )
    raise ValueError(_with_exact_commands(
        "import cannot enqueue rows: no BigQuery destination is configured for "
        f"workspace {workspace} (missing: {', '.join(missing)}).\n{remedy}"
    ))


# The settings a config file can hold. Another name in a warning may be private,
# such as a password that ended up in front of a colon.
_SETTING_NAMES = frozenset({
    *_WORKSPACE_ALLOWED_KEYS,
    "access_token_command",
    "allow_workspace_destination_override",
    "batch_size",
    "defaults",
    "http_endpoint",
    "http_timeout_s",
    "load_job_interval_s",
    "load_job_max_bytes",
    "load_job_project",
    "max_batch_bytes",
    "max_retry_age_s",
    "max_row_bytes",
    "partition_expiration_days",
    "projects",
    "record_hostname",
    "spool_dir",
    "state_dir",
    "transport",
    "user_id",
    "version",
})
_KEY_WARNING_RE = re.compile(
    r"(Ignored (?:\w+ workspace-local key|unknown (?:global config key|key in (?:global:(?:defaults|project)|config))): )(.*)",
    re.DOTALL,
)


def _config_warnings(cfg: Any, *, config_name: str | None = None) -> list[str]:
    """The resolved config's warnings, each on one line, redacted as an error is.

    A warning may quote a key or a value from a config file, so every command that
    lists the config warnings, in text or in JSON, takes them from here (see
    _redact_message_lines).

    `status` shows the names as they are, so a mistyped key can be found. Other
    commands list the warnings only to say what went wrong. They pass the name of
    the global config file, and then only a key that is a setting and a file with
    the standard name are named, as redaction does not know every secret.
    """
    warnings = [str(w) for w in (getattr(cfg, "warnings", []) or [])]
    if config_name is not None:
        global_warning = getattr(cfg, "global_warning", None)
        if global_warning:
            warnings.insert(0, global_warning)
        file_name = re.compile(rf"(config file:? ){re.escape(config_name)}")
        for i, warning in enumerate(warnings):
            key = _KEY_WARNING_RE.fullmatch(warning)
            if key is not None:
                if key.group(2) not in _SETTING_NAMES:
                    warnings[i] = f"{key.group(1)}[REDACTED] (see status)"
            elif config_name != "bqaa.json":
                warnings[i] = file_name.sub(r"\1(custom path)", warning)
    return [
        _sanitize_terminal_text(" ".join(_redact_message_lines(w, label="config warning")))
        for w in warnings
    ]


def _invalid_enabled_warnings(cfg: Any) -> list[str]:
    """The config warnings about an unrecognized enabled or BQAA_TRACE_ENABLED value.

    `doctor` and `init` fail or warn on them. A warning that quotes a key or a file
    name never starts with "Invalid", so neither can pass for one of these.
    """
    return [
        w
        for w in _config_warnings(cfg)
        if w.startswith("Invalid ") and w.endswith(_ENABLED_FAILS_CLOSED)
    ]


def _follows_a_parent_rule(cfg: Any, workspace: Path) -> bool:
    """Whether the project rule that applies names a folder above ``workspace``."""
    label = "global:project:"
    for source in getattr(cfg, "source_chain", None) or []:
        if source.startswith(label):
            key = source[len(label):]
            return key != str(workspace) and not _equivalent_project_keys({key: {}}, workspace)
    return False


def _local_opt_out_rel(workspace: Path) -> Path | None:
    """The workspace-local config file that opts ``workspace`` out, if one does."""
    rel_path = _active_workspace_local_rel(workspace)
    try:
        opted_out = _parse_enabled(
            _read_workspace_local_config(workspace, rel_path).get("enabled")
        )[0] is False
    except (OSError, ValueError):
        return None
    return rel_path if opted_out else None


def _import_refusal(cfg: Any, workspace: Path, *, config_given: bool) -> tuple[str, str] | None:
    """Returns ``(reason, remedy)`` when ``workspace`` gets no rows, else None.

    `import` follows the switch the hooks follow: no rows for a workspace that was
    never enabled or opted out, one whose workspace-local config cannot be read
    safely (the resolver failed closed), any workspace while the global config
    cannot be read safely or its `~` cannot be expanded (it may opt the workspace
    out, so BQAA_TRACE_ENABLED=true does not count), or one under the
    BQAA_TRACE_ENABLED kill switch. A dry-run config does not turn tracing off;
    its rows go to the local dry-run spool.

    Neither text names a path, as `import` prints none otherwise. The remedy keeps
    the limits that apply: where a parent folder's rule applies, it asks for a rule
    for this workspace that repeats them, as a new project rule replaces that one,
    and where removing a workspace-local opt-out is enough, it says so instead of
    suggesting `enable`.
    """
    global_refused = getattr(cfg, "global_refused", False) is True
    if getattr(cfg, "enabled", False) is True and not global_refused:
        return None
    preview = "or pass --dry-run to preview the rows"
    if getattr(cfg, "refused", False) is True:
        return (
            "the workspace-local config could not be read safely, so tracing is off "
            "for this workspace",
            f"Fix the file named in the warnings, then retry, {preview}.",
        )
    if global_refused:
        return (
            "the global config could not be read safely, and it may turn tracing "
            "off for this workspace",
            "Fix the file named in the warnings, or set HOME if its ~ cannot be "
            f"expanded, then retry, {preview}.",
        )
    if "env:kill_switch" in (getattr(cfg, "source_chain", None) or []):
        return (
            "tracing is turned off by the BQAA_TRACE_ENABLED kill switch",
            f"Unset BQAA_TRACE_ENABLED to import, {preview}.",
        )
    opt_out = _local_opt_out_rel(workspace)
    clear_opt_out = (
        f'remove an "enabled": false from {opt_out.as_posix()} in the workspace'
        if opt_out is not None
        else ""
    )
    if getattr(cfg, "workspace_opt_out", False) is True:
        return (
            "BigQuery Agent Analytics is disabled for this workspace (its "
            "workspace-local config opted out)",
            f"To import, {clear_opt_out}, {preview}.",
        )
    also = f" Also {clear_opt_out}." if clear_opt_out else ""
    if _follows_a_parent_rule(cfg, workspace):
        remedy = (
            "The project rule of a parent folder in the global config applies to it. To "
            "import, add a rule for this workspace there. It replaces the other rule, so "
            f"repeat the limits that one sets, such as dry_run and privacy_mode.{also} Or "
            "pass --dry-run to preview the rows."
        )
    else:
        config = " --config <config>" if config_given else ""
        remedy = f"Enable it with this command, {preview}.{also}\n" + _suggested_command(
            f"enable --workspace <workspace>{config} --gcp-project <project> "
            "--dataset <dataset>"
        )
    return (
        "BigQuery Agent Analytics is disabled for this workspace (it was never "
        "enabled, or it opted out)",
        remedy,
    )


def _cmd_import(args: argparse.Namespace) -> int:
    workspace = _require_resolved_workspace(args.workspace)
    cfg_path = _require_resolved_config_path(args.config)
    cfg = _get_resolved_config(args, workspace, cfg_path)
    target = Path(_expand_user_path(args.path, os.environ))
    if _has_unexpanded_tilde(target):
        raise ValueError(
            f"Cannot resolve home directory for import path: {target}"
        )
    preview = bool(args.dry_run)
    # A dry-run config keeps the rows in the local dry-run spool, never uploaded.
    dry_run = preview or bool(getattr(cfg, "dry_run", False))
    # Off as well while the global config cannot be read (see _import_refusal).
    enabled = (
        getattr(cfg, "enabled", False) is True
        and getattr(cfg, "global_refused", False) is not True
    )
    refused = getattr(cfg, "refused", False) is True
    warnings = _config_warnings(cfg, config_name=cfg_path.name)
    # Listed with the error too if a later check fails (see main()).
    args._config_warnings = warnings
    notes: list[str] = []
    # Checked before the destination and before any transcript is read or row
    # written, so a workspace whose tracing is off never gets rows, even dry-run ones.
    refusal = _import_refusal(cfg, workspace, config_given=args.config is not None)
    if refusal is not None:
        reason, remedy = refusal
        if not preview:
            message = f"import refused: {reason}. No rows were enqueued. {remedy}"
            if bool(args.json):
                _emit(
                    {
                        "action": "import",
                        "ok": False,
                        "error": message,
                        "enabled": enabled,
                        "refused": refused,
                        "dry_run": dry_run,
                        "warnings": warnings,
                        "rows_enqueued": 0,
                    },
                    as_json=True,
                )
            else:
                print(f"error: {message}", file=sys.stderr)
                for warning in warnings:
                    print(f"  warning: {warning}", file=sys.stderr)
            return 1
        notes.append(f"import would not enqueue these rows: {reason}")
    if not preview:
        _require_import_destination(
            cfg,
            workspace,
            target_args=_command_target(workspace, args.config),
        )
        spool_root = _spool._spool_root(cfg)
        if _has_unexpanded_tilde(spool_root):
            raise ValueError(
                f"Cannot resolve home directory for spool directory: {spool_root}"
            )
        dest_check = _spool.destination_dir(cfg)
        if _has_unexpanded_tilde(dest_check):
            raise ValueError(
                f"Cannot resolve home directory for destination spool directory: {dest_check}"
            )
    files = _discover_transcript_files(target)
    if args.conversation_id is not None:
        if not args.conversation_id.strip():
            raise ValueError("--conversation-id must not be blank")
        if len(files) != 1:
            raise ValueError("--conversation-id requires exactly one transcript")
    transcript_mod = _import_sibling("transcript")

    all_rows: list[dict[str, Any]] = []
    file_summaries: list[dict[str, Any]] = []

    for fpath in files:
        conv_id = _infer_conversation_id(fpath, args.conversation_id)
        steps = _read_all_transcript_steps(transcript_mod, fpath)
        rows = _steps_to_rows(transcript_mod, steps, cfg, conv_id)
        all_rows.extend(rows)
        file_summaries.append({
            "path": str(fpath),
            "conversation_id": conv_id,
            "steps": len(steps),
            "rows": len(rows),
        })

    enqueued_files: list[str] = []
    drain_res: dict[str, Any] | None = None
    flush_requested: list[Path] = []
    flush_request_errors: list[str] = []
    if args.flush and dry_run:
        notes.append("--flush skipped: dry-run rows are never uploaded")

    if not preview and all_rows:
        import_pre_status: dict[str, Any] | None = None
        if args.flush and not dry_run:
            import_pre_status = _drainer._read_status_snapshot(
                _spool.destination_dir(cfg)
            )
        written = _spool.enqueue_rows(cfg, all_rows, transcript_import=True)
        enqueued_files = [str(p) for p in written]
        if args.flush and not dry_run:
            dest = _spool.destination_dir(cfg)
            # As `flush`: the queue goes to the endpoint of the configs that write to it, or stays.
            plan = _drain_configs(cfg, cfg_path, [dest])
            drain_cfg = plan[dest]
            if isinstance(drain_cfg, str):
                drain_res = _drainer.skipped_destination_result(dest, drain_cfg)
            else:
                flush_requested, flush_request_errors = _request_load_job_flushes([dest], plan)
                additive_keys = (
                    "rows_sent",
                    "rows_dead_lettered",
                    "files_drained",
                    "files_retried",
                    "files_dead_lettered",
                    *_drainer._LOAD_JOB_COUNTERS,
                )
                deadline_mono = time.monotonic() + max(0.0, float(args.timeout))
                prev_pending: int | None = None
                pass_idx = 0
                while True:
                    remaining = (
                        float(args.timeout)
                        if pass_idx == 0
                        else max(0.0, deadline_mono - time.monotonic())
                    )
                    step_res = _drainer.drain_destination(
                        dest,
                        drain_cfg,
                        once=True,
                        ignore_backoff=True,
                        deadline_s=remaining,
                        pre_status=import_pre_status if pass_idx == 0 else None,
                    )
                    if drain_res is None:
                        drain_res = dict(step_res)
                    else:
                        merged = dict(step_res)
                        for key in additive_keys:
                            if key in drain_res or key in step_res:
                                merged[key] = int(drain_res.get(key) or 0) + int(
                                    step_res.get(key) or 0
                                )
                        drain_res = merged
                    step_pending = int(step_res.get("pending_remaining") or 0)
                    made_progress = (
                        any(int(step_res.get(k) or 0) > 0 for k in additive_keys if k != "files_retried")
                        or (prev_pending is not None and step_pending < prev_pending)
                    )
                    prev_pending = step_pending
                    pass_idx += 1
                    if (
                        step_res.get("outcome") != "deferred"
                        or step_pending <= 0
                        or not made_progress
                        or deadline_mono - time.monotonic() <= 0.0
                    ):
                        break

    event_ids = [r.get("event_id") for r in all_rows if isinstance(r.get("event_id"), str)]
    drain_totals = _drainer.load_job_totals([drain_res] if drain_res is not None else [])
    ok = True
    if drain_res is not None:
        ok = (
            drain_res["rows_dead_lettered"] == 0
            and drain_res["files_retried"] == 0
            and drain_res["pending_remaining"] == 0
            and not _set_rows_aside(drain_totals)
            and not flush_request_errors
            and drain_res.get("outcome") not in ("error", "timeout", "locked", "deferred")
        )

    payload: dict[str, Any] = {
        "action": "import",
        "ok": ok,
        "dry_run": dry_run,
        "enabled": enabled,
        "refused": refused,
        "warnings": warnings,
        "files_scanned": len(files),
        "rows_built": len(all_rows),
        "rows_enqueued": 0 if preview else len(all_rows),
        "enqueued_files": enqueued_files,
        "event_ids": event_ids,
        "files": file_summaries,
        "drain": drain_res,
    }
    if drain_res is not None:
        payload["rows_already_loaded"] = drain_totals["rows_already_loaded"]
    if flush_requested:
        payload["flush_requested"] = len(flush_requested)
    if flush_request_errors:
        payload["flush_request_errors"] = flush_request_errors
    if notes:
        payload["notes"] = notes
    summary = f"{len(files)} file(s), {len(all_rows)} row(s)"
    if preview:
        lines = [f"Import (dry-run): {summary}"]
    elif dry_run:
        lines = [
            f"Import (dry-run): {summary} written to the local dry-run spool "
            "(never uploaded)"
        ]
    else:
        lines = [f"Import (enqueued): {summary}"]
    if drain_res is not None:
        flush_result_line = (
            f"Flush result: outcome={drain_res['outcome']} sent={drain_res['rows_sent']} "
            f"dead_lettered={drain_res['rows_dead_lettered']}"
        )
        if drain_totals["rows_already_loaded"]:
            flush_result_line += f" already_loaded={drain_totals['rows_already_loaded']}"
        lines.append(flush_result_line)
        lines.extend(_drainer.held_queue_lines([drain_res]))
        lines.extend(_drainer.load_job_lines(drain_totals))
    for request_error in flush_request_errors:
        lines.append(f"Flush request error: {request_error}")
    lines.extend(f"  warning: {warning}" for warning in warnings)
    lines.extend(f"  note: {note}" for note in notes)
    _emit(payload, as_json=bool(args.json), text_lines=lines)
    return 0 if ok else 1


def _run_trace_inspector(args: argparse.Namespace, entry: str) -> int:
    """Runs a read-only trace_inspector command; it never writes or calls the network.

    Like the other commands, it refuses an empty --config, and a ~ in
    --workspace, --config, BQAA_CONFIG_PATH, or the default config path whose
    home directory cannot be found, so the privacy_mode set there is never
    dropped and nothing is read relative to the current directory instead.
    """
    workspace = _require_resolved_workspace(args.workspace)
    cfg_path = _require_resolved_config_path(args.config)
    cfg = _get_resolved_config(args, workspace, cfg_path)
    inspector = _import_sibling("trace_inspector")
    if inspector is None:
        raise ValueError("trace_inspector.py is missing from the plugin scripts directory")
    return int(getattr(inspector, entry)(args, cfg))


def _cmd_inspect(args: argparse.Namespace) -> int:
    return _run_trace_inspector(args, "run_inspect")


def _cmd_tail(args: argparse.Namespace) -> int:
    return _run_trace_inspector(args, "run_tail")


def _add_trace_view_flags(parser: argparse.ArgumentParser) -> None:
    """Flags shared by the read-only `inspect` and `tail` commands."""
    parser.add_argument(
        "--source",
        choices=("auto", "dry-run", "spool", "state"),
        default="auto",
        help=(
            "Where to look: the dry-run spool, the hook state (re-reads the session's "
            "transcript), or the live spool. auto (default) picks the most recently "
            "active session across all three."
        ),
    )
    parser.add_argument(
        "--transcript",
        default=None,
        help="Read this transcript_full.jsonl (or one spool envelope .json) instead.",
    )
    parser.add_argument("--session", default=None, help="Show this session id, not the latest.")
    parser.add_argument(
        "--event-type",
        action="append",
        default=None,
        help="Only show these event types (repeat the flag or separate with commas).",
    )
    parser.add_argument(
        "--privacy-mode",
        choices=("full", "metadata_only"),
        default=None,
        help="Preview payloads as this privacy mode (default: the configured privacy_mode).",
    )


def _normalized_dest_paths(raw: str) -> list[Path]:
    """Symlink-resolved form and lexical absolute form of a user-supplied path.

    Resolves symlinks from the expanded path first so paths like
    ``shell/active/../queue`` (where ``shell/active`` is a symlink) resolve
    like the OS kernel rather than collapsing ``active/..`` lexically first.
    """
    expanded = Path(_expand_user_path(raw, os.environ))
    if _has_unexpanded_tilde(expanded):
        return []
    forms: list[Path] = []
    try:
        resolved = expanded.resolve()
    except (OSError, RuntimeError):
        resolved = None
    if resolved is not None:
        forms.append(resolved)
    lexical = Path(os.path.abspath(str(expanded)))
    if lexical not in forms:
        forms.append(lexical)
    return forms


def _dir_holds_dry_run_envelopes(dest: Path) -> bool:
    """True if any pending envelope in `dest` is marked `"dry_run": true`."""
    found, _ = _drainer._scan_dir_for_dry_run_envelopes(dest)
    return found


def _explicit_dest_path_is_dry_run(raw_dest: str, cfg: Any) -> bool:
    """Path-only check whether an explicit `drain --dest-dir` sits under dry-run/.

    Compares the symlink-resolved and lexical parents of the destination with
    `<configured spool root>/dry-run` (so relative, `..`, and symlinked paths
    are handled and a real spool root that is itself named `dry-run` is not
    mistaken for one). Per-envelope `dry_run` markers are enforced inside
    `drainer.drain_destination()` after acquiring the destination lock so a
    held lock returns immediately and scans count against `--timeout`.
    """
    root = _spool._spool_root(cfg)
    dry_roots = {p / _spool.DRY_RUN_DIRNAME for p in _normalized_dest_paths(str(root))}
    for form in _normalized_dest_paths(raw_dest):
        if form.parent in dry_roots:
            return True
    return False


def _cmd_drain(args: argparse.Namespace) -> int:
    """Run the drainer synchronously in the foreground.

    Contract for ``ok`` vs exit code:
    - Exit code ``0`` means the drainer completed a normal pass (outcomes
      ``ok``, ``idle``, ``dry_run``, ``partial``, ``retry``, ``rejected``,
      ``deferred`` — where retryable envelopes remain queued for backoff,
      permanently rejected ones have been quarantined to ``dead-letter/``, and
      deferred rows wait for a load-job batch to come due or its job to end).
      Exit code ``1`` signals an operational/lock/timeout failure (``error``,
      ``timeout``, ``locked``).
    - JSON ``ok`` is ``True`` only when no rows were retried, dead-lettered,
      set aside in ``load-uncertain/``, or blocked (outcomes ``ok``, ``idle``,
      ``dry_run``). Automation needing strict zero-retry/zero-dead-letter
      checks should check ``ok``, not ``outcome``: a drain that only sets
      rows aside in ``load-uncertain/`` keeps the outcome ``idle``.
    """
    workspace = _require_resolved_workspace(args.workspace)
    cfg_path = _require_resolved_config_path(args.config)
    # As in `flush`, see drainer.queue_config.
    cfg = _drainer.queue_config(_get_resolved_config(args, workspace, cfg_path))
    if args.dest_dir:
        # Keep the expanded argument for directory I/O so paths traversing a
        # symlink with `..` (e.g. shell/active/../queue) follow OS semantics
        # rather than lexical abspath() collapse.
        dest = Path(_expand_user_path(args.dest_dir, os.environ))
        if _has_unexpanded_tilde(dest):
            raise ValueError(
                f"Cannot resolve home directory for --dest-dir: {dest}"
            )
        skip = bool(getattr(cfg, "dry_run", False)) or _explicit_dest_path_is_dry_run(
            args.dest_dir, cfg
        )
    else:
        # Without --dest-dir the target is under dry-run/ only when cfg.dry_run.
        spool_root = _spool._spool_root(cfg)
        if _has_unexpanded_tilde(spool_root):
            raise ValueError(
                f"Cannot resolve home directory for spool directory: {spool_root}"
            )
        dest = _spool.destination_dir(cfg)
        if _has_unexpanded_tilde(dest):
            raise ValueError(
                f"Cannot resolve home directory for destination spool directory: {dest}"
            )
        skip = bool(getattr(cfg, "dry_run", False))
    # Same guard as `flush`: dry-run envelopes are inspection copies and must
    # never be uploaded (or removed) by a foreground drain.
    if skip:
        try:
            pending = _spool.list_pending_files(dest)
        except OSError as exc:
            err_msg = _sanitize_terminal_text(
                _redact_diag(f"queue_dir_unreadable: {exc}", max_chars=1000)
            )
            payload = {
                "action": "drain",
                "ok": False,
                "dry_run": True,
                "dest_dir": str(dest),
                "error": err_msg,
            }
            _emit(
                payload,
                as_json=bool(args.json),
                text_lines=[
                    f"dry_run drain failed for {_sanitize_terminal_text(str(dest))}: {err_msg}"
                ],
            )
            return 1
        payload = {
            "action": "drain",
            "ok": True,
            "dry_run": True,
            "dest_dir": str(dest),
            "message": "dry_run is enabled or dest_dir is a dry-run spool; skipped network drain",
            "pending_files": len(pending),
        }
        _emit(
            payload,
            as_json=bool(args.json),
            text_lines=[f"dry_run: skipped drain of {_sanitize_terminal_text(str(dest))}"],
        )
        return 0
    try:
        # As in `flush`: the queue goes to the endpoint of the configs that write
        # to it (--dest-dir can name another workspace's queue), or stays.
        res = _drain_routed(
            cfg,
            cfg_path,
            dest,
            once=bool(args.once),
            ignore_backoff=bool(args.ignore_backoff),
            deadline_s=float(args.timeout),
            idle_exit_s=float(args.idle_exit),
        )
    except OSError as exc:
        err_msg = _sanitize_terminal_text(
            _redact_diag(f"drain_error: {exc}", max_chars=1000)
        )
        payload = {
            "action": "drain",
            "ok": False,
            "outcome": "error",
            "dest_dir": str(dest),
            "error": err_msg,
        }
        _emit(
            payload,
            as_json=bool(args.json),
            text_lines=[
                f"Drain failed for {_sanitize_terminal_text(str(dest))}: {err_msg}"
            ],
        )
        return 1
    load_totals = _drainer.load_job_totals([res])
    if res.get("dry_run") and res.get("outcome") not in ("error", "timeout", "locked"):
        payload = dict(res)
        # Before the dry-run envelope stopped it, the drain may have retried,
        # dead-lettered or set aside rows: only a clean one is ok.
        payload["ok"] = (
            not _set_rows_aside(load_totals)
            and payload["rows_dead_lettered"] == 0
            and payload["files_retried"] == 0
        )
        payload.setdefault("action", "drain")
        sent_count = int(payload.get("rows_sent") or 0)
        if sent_count > 0:
            payload["message"] = (
                "dry_run envelope detected mid-drain after sending rows; stopped network drain"
            )
            text_prefix = "dry_run: stopped drain of"
        else:
            payload.setdefault(
                "message",
                "dry_run is enabled or dest_dir is a dry-run spool; skipped network drain",
            )
            text_prefix = "dry_run: skipped drain of"
        payload.setdefault("pending_files", payload["pending_remaining"])
        _emit(
            payload,
            as_json=bool(args.json),
            text_lines=[
                f"{text_prefix} {_sanitize_terminal_text(str(dest))} "
                f"(sent={payload['rows_sent']} pending={payload['pending_remaining']})",
                *_drainer.load_job_lines(load_totals),
            ],
        )
        return 0
    payload = dict(res)
    payload.setdefault("action", "drain")
    payload["ok"] = (
        payload.get("outcome") in ("ok", "idle", "dry_run")
        and not _set_rows_aside(load_totals)
    )
    _emit(
        payload,
        as_json=bool(args.json),
        text_lines=[
            f"Drain finished: outcome={payload['outcome']} sent={payload['rows_sent']} "
            f"dead_lettered={payload['rows_dead_lettered']} pending={payload['pending_remaining']}",
            *_drainer.held_queue_lines([payload]),
            *_drainer.load_job_lines(load_totals),
        ],
    )
    return 1 if payload.get("outcome") in ("error", "timeout", "locked") else 0


_MAX_EXPLICIT_CONFIG_BYTES = 1 * 1024 * 1024  # 1 MiB safety cap (matches config.py)
_MAX_EXPLICIT_CONFIG_DEPTH = 64  # Iterative nesting cap (uniform across Python 3.9..3.15+)


def _exceeds_json_depth(value: Any, max_depth: int) -> bool:
    """Return True when a parsed JSON container tree exceeds ``max_depth`` levels."""
    if not isinstance(value, (dict, list)):
        return False
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        children = node.values() if isinstance(node, dict) else node
        for child in children:
            if isinstance(child, (dict, list)):
                if depth >= max_depth:
                    return True
                stack.append((child, depth + 1))
    return False


def _safe_expanduser(
    raw: str, *, label: str, env: Mapping[str, str] | None = None
) -> Path:
    """Expand ``~``, reporting a ``~`` that cannot be expanded as ValueError."""
    try:
        expanded = Path(_expand_user_path(raw, os.environ if env is None else env))
    except (RuntimeError, OSError, ValueError) as exc:
        raise ValueError(f"Invalid {label} path {raw!r}: {exc}") from exc
    if _has_unexpanded_tilde(expanded):
        raise ValueError(_unexpanded_home_error(label, raw, env))
    return expanded


def _validate_explicit_config_file(
    config_path: Path, *, label: str = "--config"
) -> dict[str, Any]:
    """Fail closed when an explicitly selected config file is missing or invalid.

    Rejects missing, unreadable, symlink/junction, non-regular, oversized
    (> 1 MiB), invalid UTF-8, deeply nested, malformed JSON, and non-object
    JSON files before any environment fallback, OAuth lookup, or network call.
    ``label`` names the source (``--config`` or ``BQAA_CONFIG_PATH``) in errors.

    Returns the parsed JSON object so callers resolve config from exactly the
    bytes that were validated, without opening the file a second time.
    """
    try:
        st = os.lstat(config_path)
    except FileNotFoundError as exc:
        raise FileNotFoundError(
            f"Explicit {label} file not found: {config_path}"
        ) from exc
    except OSError as exc:
        raise ValueError(
            f"Cannot inspect explicit {label} file {config_path}: {exc}"
        ) from exc

    is_reparse = getattr(_bq_rest, "_is_reparse_or_junction", None)
    if stat.S_ISLNK(st.st_mode) or (
        callable(is_reparse) and is_reparse(config_path, st)
    ):
        raise ValueError(
            f"Refusing symlink or junction {label} file: {config_path}"
        )
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refusing non-regular {label} file: {config_path}")
    if st.st_size > _MAX_EXPLICIT_CONFIG_BYTES:
        raise ValueError(
            f"Explicit {label} file exceeds {_MAX_EXPLICIT_CONFIG_BYTES} bytes: {config_path}"
        )

    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    fd: int | None = None
    try:
        fd = os.open(str(config_path), flags)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"Refusing non-regular {label} file: {config_path}")
        if info.st_size > _MAX_EXPLICIT_CONFIG_BYTES:
            raise ValueError(
                f"Explicit {label} file exceeds {_MAX_EXPLICIT_CONFIG_BYTES} bytes: {config_path}"
            )
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(_MAX_EXPLICIT_CONFIG_BYTES + 1)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EMLINK):
            raise ValueError(
                f"Refusing symlink {label} file: {config_path}"
            ) from exc
        if exc.errno == errno.EISDIR:
            raise ValueError(
                f"Refusing non-regular {label} file: {config_path}"
            ) from exc
        if exc.errno in (errno.EACCES, errno.EPERM):
            # Windows os.open() fails with EACCES on a directory, e.g. one
            # swapped in after the lstat above; re-check the entry.
            try:
                denied_st = os.lstat(config_path)
            except OSError:
                denied_st = None
            if denied_st is not None:
                if stat.S_ISLNK(denied_st.st_mode) or (
                    callable(is_reparse) and is_reparse(config_path, denied_st)
                ):
                    raise ValueError(
                        f"Refusing symlink or junction {label} file: {config_path}"
                    ) from exc
                if not stat.S_ISREG(denied_st.st_mode):
                    raise ValueError(
                        f"Refusing non-regular {label} file: {config_path}"
                    ) from exc
        raise ValueError(
            f"Cannot read explicit {label} file {config_path}: {exc}"
        ) from exc
    finally:
        if fd is not None and fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass

    if len(raw) > _MAX_EXPLICIT_CONFIG_BYTES:
        raise ValueError(
            f"Explicit {label} file exceeds {_MAX_EXPLICIT_CONFIG_BYTES} bytes: {config_path}"
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(
            f"Explicit {label} file is not valid UTF-8 ({config_path}): {exc}"
        ) from exc

    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(
            f"Explicit {label} file contains invalid JSON ({config_path}): {exc}"
        ) from exc
    if _exceeds_json_depth(parsed, _MAX_EXPLICIT_CONFIG_DEPTH):
        raise ValueError(
            f"Explicit {label} file contains invalid JSON ({config_path}): "
            f"nesting depth exceeds {_MAX_EXPLICIT_CONFIG_DEPTH}"
        )
    if not isinstance(parsed, dict):
        raise ValueError(
            f"Explicit {label} file must contain a JSON object: {config_path}"
        )
    return parsed


def _cmd_init_views(args: argparse.Namespace) -> int:
    """Create or refresh the 5 canonical Antigravity BigQuery views in dependency order."""
    workspace = _require_resolved_workspace(args.workspace)
    raw_config_arg = getattr(args, "config", None)
    env_config_path = os.environ.get("BQAA_CONFIG_PATH", "").strip()
    validated_config: dict[str, Any] | None = None
    if raw_config_arg is not None:
        if not isinstance(raw_config_arg, str) or not raw_config_arg.strip():
            raise ValueError("--config must not be empty")
        cfg_path = _safe_expanduser(raw_config_arg, label="--config")
        validated_config = _validate_explicit_config_file(cfg_path)
    elif env_config_path:
        # A file named by BQAA_CONFIG_PATH is as explicit as --config: fail
        # closed instead of falling back to ambient environment variables.
        cfg_path = _safe_expanduser(env_config_path, label="BQAA_CONFIG_PATH")
        validated_config = _validate_explicit_config_file(
            cfg_path, label="BQAA_CONFIG_PATH"
        )
    else:
        # Like every other command, refuse a default path whose home dir cannot
        # be found rather than skip the global config and build views from
        # ambient project variables.
        cfg_path = _require_resolved_config_path(None)
    # Resolve from the validated contents so the file is never re-read.
    cfg = _get_resolved_config(
        args, workspace, cfg_path, global_config=validated_config
    )
    # Reported as `status` reports them, e.g. why a malformed dry_run forced a dry run.
    warnings = _config_warnings(cfg, config_name=cfg_path.name)
    # Listed with the error too if a later check fails (see main()).
    args._config_warnings = warnings

    gcp_project = getattr(cfg, "gcp_project", "")
    raw_dataset = getattr(cfg, "dataset", "")
    table = getattr(cfg, "table", "")

    views_dataset_arg = getattr(args, "views_dataset", None)
    if views_dataset_arg is not None and not str(views_dataset_arg).strip():
        raise ValueError("--views-dataset must not be empty")

    raw_plugin_root = getattr(args, "plugin_root", None)
    if raw_plugin_root is not None:
        if not isinstance(raw_plugin_root, str) or not raw_plugin_root.strip():
            raise ValueError("--plugin-root must not be empty")
        plugin_root = _safe_expanduser(raw_plugin_root, label="--plugin-root")
    else:
        plugin_root = _PLUGIN_ROOT

    rendered_views = _bq_rest.render_canonical_views(
        gcp_project,
        raw_dataset,
        table,
        views_dataset=views_dataset_arg,
        plugin_root=plugin_root,
    )
    effective_views_dataset = (
        views_dataset_arg if views_dataset_arg is not None else raw_dataset
    )
    effective_dry_run = (getattr(args, "dry_run", False) is True) or (
        getattr(cfg, "dry_run", False) is True
    )
    print_sql = getattr(args, "print_sql", False) is True

    view_entries: list[dict[str, Any]] = []
    first_error = ""

    if effective_dry_run:
        overall_ok = True
        for rv in rendered_views:
            entry: dict[str, Any] = {
                "name": rv.name,
                "dataset": rv.dataset,
                "full_id": rv.full_id,
                "source_file": rv.source_file,
                "description": rv.description,
                "status": "planned",
                "query_chars": len(rv.query),
            }
            if print_sql:
                entry["query"] = rv.query
            view_entries.append(entry)
    else:
        client = _bq_rest.BigQueryRestClient.from_config(cfg)
        try:
            apply_results = client.init_views(rendered_views)
        except _bq_rest.TransportError as exc:
            safe_err = _sanitize_terminal_text(
                _redact_diag(str(exc), max_chars=1000)
            )
            first_view = rendered_views[0]
            apply_results = [
                _bq_rest.ViewApplyResult(
                    name=first_view.name,
                    dataset=first_view.dataset,
                    full_id=first_view.full_id,
                    source_file=first_view.source_file,
                    status="error",
                    description=first_view.description,
                    query_chars=len(first_view.query),
                    error=safe_err,
                )
            ]

        query_by_name = {rv.name: rv.query for rv in rendered_views}
        for res in apply_results:
            entry = {
                "name": res.name,
                "dataset": res.dataset,
                "full_id": res.full_id,
                "source_file": res.source_file,
                "description": res.description,
                "status": res.status,
                "query_chars": res.query_chars,
            }
            if res.status_code:
                entry["status_code"] = res.status_code
            if res.error:
                sanitized_err = _sanitize_terminal_text(
                    _redact_diag(res.error, max_chars=1000)
                )
                entry["error"] = sanitized_err
                if not first_error:
                    first_error = sanitized_err
            if print_sql and res.name in query_by_name:
                entry["query"] = query_by_name[res.name]
            view_entries.append(entry)

        overall_ok = len(apply_results) == len(rendered_views) and all(
            r.status in ("created", "updated") for r in apply_results
        )
        if not overall_ok and not first_error:
            first_error = "One or more views failed to deploy"

    notes: list[str] = []
    if overall_ok and effective_views_dataset != raw_dataset:
        if effective_views_dataset.lower() == raw_dataset.lower():
            notes.append(
                f"Dataset names {raw_dataset!r} and {effective_views_dataset!r} differ only in case: "
                f"BigQuery dataset IDs are case-sensitive by default (two distinct datasets, "
                f"requiring Recipe C Authorized Views on {gcp_project}.{raw_dataset}), "
                f"but if either dataset has is_case_insensitive=TRUE they resolve to the same "
                f"dataset and granting roles/bigquery.dataViewer on {effective_views_dataset} "
                f"would also expose raw {gcp_project}.{raw_dataset}.{table}. "
                f"Use a distinct reporting dataset name for Recipe C isolation."
            )
        else:
            notes.append(
                f"Separate reporting dataset (Recipe C): authorize the 4 rollup views in "
                f"{gcp_project}.{effective_views_dataset} on {gcp_project}.{raw_dataset} "
                f"before granting dashboard viewers roles/bigquery.dataViewer on "
                f"{effective_views_dataset}."
            )

    payload: dict[str, Any] = {
        "action": "init-views",
        "ok": overall_ok,
        "dry_run": effective_dry_run,
        "gcp_project": gcp_project,
        "raw_dataset": raw_dataset,
        "views_dataset": effective_views_dataset,
        "table": table,
        "views": view_entries,
        "warnings": warnings,
    }
    if notes:
        payload["notes"] = notes
    if first_error:
        payload["error"] = first_error

    mode_label = "dry-run" if effective_dry_run else ("ok" if overall_ok else "failed")
    lines = [
        f"Init views ({mode_label}): {len(view_entries)}/{len(rendered_views)} view(s) "
        f"(raw={gcp_project}.{raw_dataset}.{table}, views={gcp_project}.{effective_views_dataset})"
    ]
    for item in view_entries:
        line = (
            f"  [{item['status']}] {item['full_id']} "
            f"({item['source_file']}, {item['query_chars']} chars)"
        )
        if item.get("error"):
            line = f"{line}: {_sanitize_terminal_text(str(item['error']))}"
        lines.append(line)
        if print_sql and item.get("query"):
            lines.append(f"--- SQL: {item['full_id']} ---")
            lines.append(_sanitize_multiline_terminal_text(str(item["query"])))
            lines.append(f"--- END SQL: {item['full_id']} ---")
    for warning in warnings:
        lines.append(f"  warning: {warning}")
    for note in notes:
        lines.append(f"  note: {_sanitize_terminal_text(note)}")

    _emit(payload, as_json=bool(args.json), text_lines=lines)
    return 0 if overall_ok else 1


def _add_shared_flags(parser: argparse.ArgumentParser, *, is_subparser: bool) -> None:
    if is_subparser:
        parser.add_argument(
            "--json",
            action="store_true",
            default=argparse.SUPPRESS,
            help="Emit machine-readable JSON output.",
        )
        parser.add_argument(
            "--config",
            default=argparse.SUPPRESS,
            help="Path to global bqaa.json config file.",
        )
        parser.add_argument(
            "--workspace",
            default=argparse.SUPPRESS,
            help="Workspace root directory (defaults to current directory).",
        )
        parser.add_argument(
            "--plugin-data",
            default=argparse.SUPPRESS,
            help=_PLUGIN_DATA_HELP,
        )
    else:
        parser.add_argument(
            "--json",
            action="store_true",
            default=False,
            help="Emit machine-readable JSON output.",
        )
        parser.add_argument(
            "--config",
            default=None,
            help="Path to global bqaa.json config file.",
        )
        parser.add_argument(
            "--workspace",
            default=None,
            help="Workspace root directory (defaults to current directory).",
        )
        parser.add_argument(
            "--plugin-data",
            default=None,
            help=_PLUGIN_DATA_HELP,
        )


_PLUGIN_DATA_HELP = (
    "Host plugin data directory (where hooks spool rows). Defaults to "
    "$PLUGIN_DATA, else auto-discovers ~/.gemini/*/plugin_data/"
    + _PLUGIN_NAME
    + "."
)


def _cmd_init(args: argparse.Namespace) -> int:
    wizard_mod = _import_sibling("init_wizard")
    if wizard_mod is None or not callable(getattr(wizard_mod, "run_init_wizard", None)):
        raise RuntimeError("init_wizard module is unavailable")
    workspace = _require_resolved_workspace(args.workspace)
    cfg_path = _require_resolved_config_path(args.config)
    plugin_root = _resolve_plugin_root(getattr(args, "plugin_root", None))
    rc, payload, lines = wizard_mod.run_init_wizard(
        workspace=workspace,
        config_path=cfg_path,
        plugin_root=plugin_root,
        gcp_project=args.gcp_project,
        dataset=args.dataset,
        table=args.table,
        location=args.location,
        agy_project=args.agy_project,
        privacy_mode=args.privacy_mode,
        partition_expiration_days=args.partition_expiration_days,
        is_global=bool(args.is_global),
        non_interactive=bool(args.non_interactive),
        skip_doctor=bool(args.skip_doctor),
        skip_smoke=bool(args.skip_smoke),
        dry_run=bool(args.dry_run),
        as_json=bool(args.json),
        plugin_data_info=dict(_PLUGIN_DATA_INFO),
    )
    _emit(payload, as_json=bool(args.json), text_lines=lines)
    return int(rc)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bqaa_agy.py",
        description="Manage BigQuery Agent Analytics for Antigravity workspaces.",
    )
    _add_shared_flags(parser, is_subparser=False)
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_init = subparsers.add_parser(
        "init",
        help="Guided onboarding wizard with optional retention, live doctor, and smoke check.",
    )
    _add_shared_flags(p_init, is_subparser=True)
    p_init.add_argument("--project", "--gcp-project", dest="gcp_project", default=None)
    p_init.add_argument("--dataset", default=None)
    p_init.add_argument("--table", default=None)
    p_init.add_argument(
        "--location",
        default=None,
        help="BigQuery dataset location/region (e.g. US, EU, us-central1).",
    )
    p_init.add_argument("--agy-project", default=None)
    p_init.add_argument(
        "--privacy-mode", default=None, choices=("full", "metadata_only")
    )
    p_init.add_argument(
        "--partition-expiration-days",
        dest="partition_expiration_days",
        default=None,
        help=(
            "Optional partition retention in days (1-36500) for auto-created "
            "tables, or 'none'/'' to clear an existing setting."
        ),
    )
    p_init.add_argument("--global", dest="is_global", action="store_true", default=False)
    p_init.add_argument("--non-interactive", action="store_true", default=False)
    p_init.add_argument("--skip-doctor", action="store_true", default=False)
    p_init.add_argument("--skip-smoke", action="store_true", default=False)
    p_init.add_argument(
        "--dry-run", action="store_true", default=False,
        help="Preview setup without writing the config or sending a smoke event.",
    )
    p_init.add_argument("--plugin-root", default=None, help="Override plugin root directory for validation.")
    p_init.set_defaults(func=_cmd_init)

    p_enable = subparsers.add_parser("enable", help="Enable analytics for a workspace or globally.")
    _add_shared_flags(p_enable, is_subparser=True)
    p_enable.add_argument("--gcp-project", "--project", dest="gcp_project", default=None)
    p_enable.add_argument("--dataset", default=None)
    p_enable.add_argument("--table", default=None)
    p_enable.add_argument("--location", default=None)
    p_enable.add_argument("--agy-project", default=None)
    p_enable.add_argument("--privacy-mode", choices=("full", "metadata_only"), default=None)
    p_enable.add_argument("--tag", action="append", default=[], help="KEY=VALUE metadata tag.")
    p_enable.add_argument("--no-auto-create-table", action="store_true", default=False)
    p_enable.add_argument(
        "--dry-run", action="store_true", default=False,
        help="Save dry_run=true in the config. Use init --dry-run to preview setup.",
    )
    scope_en = p_enable.add_mutually_exclusive_group()
    scope_en.add_argument("--global", dest="is_global", action="store_true", default=False)
    scope_en.add_argument("--local", action="store_true", default=False)
    p_enable.set_defaults(func=_cmd_enable)

    p_disable = subparsers.add_parser("disable", help="Disable analytics for a workspace or globally.")
    _add_shared_flags(p_disable, is_subparser=True)
    scope_dis = p_disable.add_mutually_exclusive_group()
    scope_dis.add_argument("--global", dest="is_global", action="store_true", default=False)
    scope_dis.add_argument("--local", action="store_true", default=False)
    p_disable.set_defaults(func=_cmd_disable)

    p_projects = subparsers.add_parser("projects", help="List configured Antigravity project routing rules.")
    _add_shared_flags(p_projects, is_subparser=True)
    p_projects.set_defaults(func=_cmd_projects)

    p_status = subparsers.add_parser("status", help="Show resolved config and spool/drainer status.")
    _add_shared_flags(p_status, is_subparser=True)
    p_status.set_defaults(func=_cmd_status)

    p_doctor = subparsers.add_parser("doctor", help="Validate plugin manifest, hooks, permissions, and BigQuery access.")
    _add_shared_flags(p_doctor, is_subparser=True)
    p_doctor.add_argument("--live", action="store_true", default=False, help="Verify live token and BigQuery dataset/table access.")
    p_doctor.add_argument("--plugin-root", default=None, help="Override plugin root directory for validation.")
    p_doctor.set_defaults(func=_cmd_doctor)

    p_flush = subparsers.add_parser("flush", help="Synchronously drain pending spooled rows to BigQuery.")
    _add_shared_flags(p_flush, is_subparser=True)
    p_flush.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help=(
            "Seconds for each destination's drain (default: 30). With --wait, one "
            "budget shared by all lock waits and drains."
        ),
    )
    p_flush.add_argument("--all", action="store_true", default=False, help="Flush all destination spools.")
    p_flush.add_argument(
        "--wait",
        action="store_true",
        default=False,
        help=(
            "Wait (within --timeout) for a drainer that already holds a destination's "
            "lock instead of reporting it as locked."
        ),
    )
    p_flush.set_defaults(func=_cmd_flush)

    p_backfill = subparsers.add_parser("backfill", help="Replay quarantined dead-letter envelopes back to BigQuery.")
    _add_shared_flags(p_backfill, is_subparser=True)
    p_backfill.add_argument("--no-flush", action="store_true", default=False, help="Re-enqueue dead-letter files without draining immediately.")
    p_backfill.add_argument("--timeout", type=float, default=30.0)
    p_backfill.set_defaults(func=_cmd_backfill)

    p_import = subparsers.add_parser("import", help="Import historical transcript_full.jsonl files or brain directories.")
    _add_shared_flags(p_import, is_subparser=True)
    p_import.add_argument("path", help="Path to a transcript_full.jsonl file or directory containing transcripts.")
    p_import.add_argument("--conversation-id", default=None, help="Override the conversation ID with a nonblank value for exactly one transcript.")
    p_import.add_argument("--dry-run", action="store_true", default=False, help="Parse and redact rows without writing to spool or BigQuery.")
    p_import.add_argument(
        "--flush",
        action="store_true",
        default=False,
        help="Immediately flush imported rows to BigQuery (skipped under dry-run).",
    )
    p_import.add_argument("--timeout", type=float, default=30.0)
    p_import.set_defaults(func=_cmd_import)

    p_inspect = subparsers.add_parser(
        "inspect",
        help="Print the latest local session as a timeline (read-only; no writes or network).",
    )
    _add_shared_flags(p_inspect, is_subparser=True)
    _add_trace_view_flags(p_inspect)
    p_inspect.add_argument(
        "--limit",
        type=int,
        default=100,
        help="Show the last N matching events (default 100; 0 shows all).",
    )
    p_inspect.set_defaults(func=_cmd_inspect)

    p_tail = subparsers.add_parser(
        "tail",
        help="Print the latest local session's recent rows, then poll for new ones (read-only).",
    )
    _add_shared_flags(p_tail, is_subparser=True)
    _add_trace_view_flags(p_tail)
    tail_mode = p_tail.add_mutually_exclusive_group()
    tail_mode.add_argument(
        "--follow", action="store_true", default=False, help="Keep polling (the default)."
    )
    tail_mode.add_argument(
        "--once", action="store_true", default=False, help="Print the recent events and exit."
    )
    p_tail.add_argument("--interval", type=float, default=1.0, help="Seconds between polls.")
    p_tail.add_argument("--max-wait", type=float, default=None, help="Stop after N seconds.")
    p_tail.add_argument("--count", type=int, default=None, help="Stop after N new events.")
    p_tail.add_argument(
        "--limit",
        type=int,
        default=10,
        help="Recent events to print before following (default 10; 0 prints none).",
    )
    p_tail.set_defaults(func=_cmd_tail)

    p_drain = subparsers.add_parser(
        "drain",
        help=(
            "Run the drainer directly in the foreground (exit 0 on completed pass; "
            "exit 1 on error/timeout/locked; JSON ok=true only on ok/idle/dry_run)."
        ),
    )
    _add_shared_flags(p_drain, is_subparser=True)
    p_drain.add_argument("--dest-dir", default=None)
    p_drain.add_argument("--once", action="store_true", default=False)
    p_drain.add_argument("--ignore-backoff", action="store_true", default=False)
    p_drain.add_argument("--timeout", type=float, default=60.0)
    p_drain.add_argument("--idle-exit", type=float, default=5.0)
    p_drain.set_defaults(func=_cmd_drain)

    p_init_views = subparsers.add_parser(
        "init-views",
        help="Create or refresh the 5 canonical Antigravity BigQuery analytics views.",
    )
    _add_shared_flags(p_init_views, is_subparser=True)
    p_init_views.add_argument(
        "--views-dataset",
        default=None,
        help=(
            "Target BigQuery dataset for the 4 rollup views (defaults to the configured "
            "raw dataset; set to a separate reporting dataset for Authorized Views / Recipe C)."
        ),
    )
    p_init_views.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help="Validate identifiers and render all 5 views without OAuth or network calls.",
    )
    p_init_views.add_argument(
        "--print-sql",
        action="store_true",
        default=False,
        help="Include rendered view SQL queries in the output.",
    )
    p_init_views.add_argument(
        "--plugin-root",
        default=None,
        help="Override plugin root directory used to locate sql/views/*.sql.",
    )
    p_init_views.set_defaults(func=_cmd_init_views)

    return parser


_ERROR_MAX_LINES = 20
_ERROR_MAX_LINE_CHARS = 500
_ERROR_SCAN_MAX_CHARS = 65_536
# Redacts PEM/PGP private-key blocks only when sanitize.py cannot be loaded. A
# block without its matching END line is redacted through the end of the text.
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN ([A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?)-----.*?(?:-----END \1-----|\Z)",
    re.DOTALL,
)


def _redact_command_line(
    line: str,
    whole: str,
    redact: Callable[..., str],
    *,
    joined_views: Sequence[str] = (),
) -> str:
    """Redacts a suggested command line word by word, keeping its exact spacing.

    A word is kept only when redacting the line, and the whole message (and
    each of its joined views given; see _redact_message_lines), keeps it; any
    other becomes [REDACTED]. The line is never cut.
    """
    kept = set(redact(line, max_chars=0).split())
    return "".join(
        part
        if part.isspace()
        or (part in kept and part in whole and all(part in view for view in joined_views))
        else "[REDACTED]"
        for part in re.split(r"(\s+)", line)
        if part
    )


def _clean_message_line(line: str, *, keep_spacing: bool) -> str:
    """`line` without what a terminal would act on, before it is redacted.

    ANSI escape sequences are deleted and any other control character becomes
    a space. Every run of whitespace then becomes one space unless
    `keep_spacing` is set.
    """
    cleaned = _ANSI_ESCAPE_RE.sub("", line)
    if keep_spacing:
        return _MULTILINE_CONTROL_CHARS_RE.sub(" ", cleaned)
    return " ".join(_CONTROL_CHARS_RE.sub(" ", cleaned).split())


# Stands for a deleted run in one joined view of a message (see
# _joined_message_text). sanitize.py reads such a control character as a break
# that a secret may start after, and also joins the parts of a secret it splits.
_JOINED_MARK = "\x01"


def _joined_message_text(text: str, *, mark: str = "") -> str:
    """`text` with what could split a secret deleted, or marked.

    Each run of invisible characters, ANSI escape, and run of the characters in
    _JOINED_DELETED_RE is replaced by `mark`. With no mark, only tabs and
    newlines are left, so a secret that one of the others splits reads whole
    here and redaction finds it. Deleting a run also glues what follows it to
    the word before it, which hides the start of a secret from redaction; with
    _JOINED_MARK, the secret keeps its start, and sanitize.py still joins its
    parts.
    """
    cleaned = _ANSI_ESCAPE_RE.sub(mark, _INVISIBLE_CHARS_RE.sub(mark, text))
    return _JOINED_DELETED_RE.sub(mark, cleaned)


def _views_as_given(text: str, redact: Callable[..., str]) -> tuple[str, ...]:
    """What redaction keeps of `text` with its invisible and control characters.

    A message is shown without them, which can glue a secret to the word before
    it and hide where it starts, and redacting it more than once can mask only
    the part of a secret before one. So it is also redacted as it was given, with
    each of them deleted or marked (see _joined_message_text), with a space for
    each, and with each deleted but those that end a line, as a secret may start
    after one of these and be split by another.
    What is kept is returned without them and without whitespace, for
    _mask_unless_given to look words up in. Empty when `text` holds none.
    """
    if not any(
        hidden.search(text)
        for hidden in (_INVISIBLE_CHARS_RE, _ANSI_ESCAPE_RE, _JOINED_DELETED_RE)
    ):
        return ()
    spaced = _ANSI_ESCAPE_RE.sub(" ", _INVISIBLE_CHARS_RE.sub(" ", text))
    return tuple(
        "".join(
            _joined_message_text(redact(view, max_chars=_ERROR_SCAN_MAX_CHARS)).split()
        )
        for view in (
            text,
            _joined_message_text(text),
            _joined_message_text(text, mark=_JOINED_MARK),
            spaced,
            "\n".join(_joined_message_text(line) for line in text.splitlines()),
        )
    )


_REDACTED_MARKER_RE = re.compile(r"\[REDACTED[^\]\s]*\]")


def _mask_unless_given(line: str, views: Sequence[str]) -> str:
    """`line` with each word masked that one of `views` does not keep.

    See _views_as_given. The parts of a word around what is masked already are
    looked up one by one, as a view may mask more or less there.
    """
    if not views:
        return line
    return "".join(
        part
        if part.isspace()
        or all(
            _shown_in(piece, view)
            for piece in _REDACTED_MARKER_RE.split(part)
            for view in views
        )
        else "[REDACTED]"
        for part in re.split(r"(\s+)", line)
        if part
    )


def _ends_a_word(ch: str) -> bool:
    """Whether `ch` ends a word: whitespace that no joined view deletes."""
    return ch.isspace() and not _JOINED_DELETED_RE.match(ch)


def _cut_before_word(text: str, limit: int) -> str:
    """`text` cut to at most `limit` characters, without the word the cut splits.

    Redaction cannot recognize what is left of a secret a cut splits, so the
    whole word is left out, even when a character the joined views delete (see
    _ends_a_word) splits it before the cut.
    """
    head = text[:limit]
    if len(text) > limit and not _ends_a_word(text[limit]):
        end = len(head)
        while end and not _ends_a_word(head[end - 1]):
            end -= 1
        head = head[:end]
    return head


def _shown_in(word: str, text: str) -> bool:
    """Whether `word`, or what was left of it before a cut's "...", is in `text`."""
    return word in text or (word.endswith("...") and word[:-3] in text)


def _redact_message_lines(
    text: str, *, label: str, keep_spacing: bool = False
) -> list[str]:
    """Redacts a message for display while keeping its first lines apart.

    Invisible characters (see _INVISIBLE_CHARS_RE) are deleted first. As that
    can glue a secret to the word before it, a word is masked as well when
    redacting the message as it was given hides it (see _views_as_given). Some
    secrets span lines (a PEM or PGP private-key block, or a credential wrapped
    onto the next line), so the message is then redacted as a whole before it
    is split. Each line is cleaned (see _clean_message_line), then redacted and
    capped on its own, and a word is masked as well when redacting the lines
    shown as one would hide it, or redacting either joined view of the whole
    message would (see _joined_message_text), so no control character can
    split a secret past redaction, not even across the last line shown. A
    suggested command line (see _COMMAND_LINE_PREFIX), and with `keep_spacing`
    every line, is redacted the same way but keeps its spacing and is never
    capped; a command line the message was cut inside is left out. A message
    is cut to _ERROR_SCAN_MAX_CHARS first, without the word the cut splits when
    sanitize.py is missing (see _cut_before_word), and "..." marks the cut.
    The message is withheld, and `label` shown instead, when redaction is
    unavailable or fails: it is never shown raw.
    """
    if _bq_rest is not None:
        redact = _bq_rest.redact_diagnostic
    elif _sanitize is not None:
        redact = _sanitize.redact_diagnostic
    else:
        return [f"{label} (details withheld: redaction is unavailable)"]
    try:
        given = text
        text = _INVISIBLE_CHARS_RE.sub("", text)
        if _sanitize is not None:
            stats = _sanitize.SanitizeStats()
            text = _sanitize.sanitize_string(
                text, max_chars=_ERROR_SCAN_MAX_CHARS, stats=stats
            )
            cut = bool(stats.truncated)
        else:
            cut = len(text) > _ERROR_SCAN_MAX_CHARS
            text = _PRIVATE_KEY_BLOCK_RE.sub(
                "[REDACTED:private-key]", _cut_before_word(text, _ERROR_SCAN_MAX_CHARS)
            )
            if cut:
                text += "..."
        all_lines = text.splitlines() or [text]
        # The line the message was cut inside, if it was cut.
        cut_index = len(all_lines) - 1 if cut else -1
        raw_lines = all_lines[:_ERROR_MAX_LINES]
        spaced = [keep_spacing or _is_command_line(line) for line in raw_lines]
        lines = [
            _clean_message_line(line, keep_spacing=keep)
            for line, keep in zip(raw_lines, spaced)
        ]
        whole = redact("\n".join(lines), max_chars=0)
        # Both joined views read the whole message, not only the lines shown: a
        # character that splits lines may split a secret across the last one.
        joined_views = (
            redact(_joined_message_text(text), max_chars=0),
            redact(_joined_message_text(text, mark=_JOINED_MARK), max_chars=0),
        )
        given_views = _views_as_given(given, redact)
        out: list[str] = []
        for index, (raw, line, keep) in enumerate(zip(raw_lines, lines, spaced)):
            if keep:
                if index == cut_index and _is_command_line(raw):
                    out.append("  (a suggested command was cut off here)")
                else:
                    out.append(_mask_unless_given(
                        _redact_command_line(line, whole, redact, joined_views=joined_views),
                        given_views,
                    ))
                continue
            words = redact(line, max_chars=_ERROR_MAX_LINE_CHARS).split()
            out.append(_mask_unless_given(
                " ".join(
                    word
                    if _shown_in(word, whole) and all(_shown_in(word, v) for v in joined_views)
                    else "[REDACTED]"
                    for word in words
                ),
                given_views,
            ))
        return out
    except Exception:
        return [f"{label} (details withheld: redaction failed)"]


def _redact_error_lines(exc: BaseException) -> list[str]:
    """An error message redacted for display (see _redact_message_lines)."""
    label = type(exc).__name__
    try:
        text = str(exc)
    except Exception:
        return [f"{label} (details withheld: redaction failed)"]
    return _redact_message_lines(text, label=label)


def _redact_display_line(text: str) -> str:
    """One line of command output redacted as an error is, keeping its spacing."""
    return " ".join(_redact_message_lines(text, label="output", keep_spacing=True))


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    had_plugin_data = "PLUGIN_DATA" in os.environ
    saved_plugin_data = os.environ.get("PLUGIN_DATA")
    try:
        _validate_dest_dir(args)
        _validate_drain_timeout(args)
        info = _apply_plugin_data_dir(getattr(args, "plugin_data", None))
        resolved_cfg: Any = None
        if info["source"] == "discovered_ambiguous" and _command_needs_unambiguous_spool(args):
            workspace = _require_resolved_workspace(getattr(args, "workspace", None))
            cfg_path = _require_resolved_config_path(getattr(args, "config", None))
            try:
                resolved_cfg = _resolve_config(workspace, config_path=cfg_path)
            except (ValueError, OSError):
                raise ValueError(_ambiguous_plugin_data_error(args.command, info["candidates"]))
            # Listed with the error below, as a command lists them (a config
            # file that cannot be read, say).
            args._config_warnings = _config_warnings(
                resolved_cfg, config_name=cfg_path.name
            )
            if not _spool_root_is_explicit(resolved_cfg):
                raise ValueError(_ambiguous_plugin_data_error(args.command, info["candidates"]))
        args._resolved_cfg = resolved_cfg
        return int(args.func(args))
    except KeyboardInterrupt:
        if bool(getattr(args, "json", False)):
            print(json.dumps({"ok": False, "error": "interrupted by user"}, indent=2))
        else:
            print("error: interrupted by user", file=sys.stderr)
        return 130
    except (ValueError, FileNotFoundError, OSError, RecursionError) as exc:
        # Redacted, then made safe for the terminal, for the JSON error as well.
        safe = _sanitize_message_lines("\n".join(_redact_error_lines(exc)))
        # Warnings a command found before a check failed, already redacted: they
        # often explain the failure (a workspace project that was ignored, say).
        warnings = [
            w for w in (getattr(args, "_config_warnings", None) or [])
            if isinstance(w, str)
        ]
        if bool(getattr(args, "json", False)):
            failure: dict[str, Any] = {"ok": False, "error": safe}
            if warnings:
                failure["warnings"] = warnings
            print(json.dumps(failure, indent=2))
        else:
            print(f"error: {safe}", file=sys.stderr)
            for warning in warnings:
                print(f"  warning: {warning}", file=sys.stderr)
        return 1
    finally:
        # Do not leak the resolved PLUGIN_DATA into in-process callers.
        if had_plugin_data:
            os.environ["PLUGIN_DATA"] = saved_plugin_data or ""
        else:
            os.environ.pop("PLUGIN_DATA", None)


def _validate_drain_timeout(args: argparse.Namespace) -> None:
    """Check the budget before import or backfill can enqueue any rows."""
    if args.command not in _SPOOL_MUTATING_COMMANDS:
        return
    try:
        args.timeout = _drainer.validate_wait_timeout_s(args.timeout)
    except ValueError:
        command = "flush --wait" if getattr(args, "wait", False) else args.command
        raise ValueError(
            f"{command} needs --timeout to be a finite number of seconds >= 0 "
            f"(got {args.timeout!r}); for example: --timeout 60"
        ) from None


def _validate_dest_dir(args: argparse.Namespace) -> None:
    """Rejects an empty or whitespace-only `drain --dest-dir`, like --plugin-data.

    An empty value would otherwise read as "no destination" and drain the
    default spool, and whitespace would be taken as a relative path.
    """
    raw = getattr(args, "dest_dir", None)
    if raw is None:
        return
    stripped = raw.strip()
    if not stripped:
        raise ValueError("--dest-dir must not be empty")
    args.dest_dir = stripped


def _command_needs_unambiguous_spool(args: argparse.Namespace) -> bool:
    """True when the command mutates spool data without an explicit --dest-dir."""
    command = getattr(args, "command", "")
    if command not in _SPOOL_MUTATING_COMMANDS:
        return False
    # `import --dry-run` parses and redacts only; it never touches the spool.
    if command == "import" and bool(getattr(args, "dry_run", False)):
        return False
    # `drain --dest-dir` already names its destination explicitly.
    if command == "drain" and getattr(args, "dest_dir", None):
        return False
    return True


if __name__ == "__main__":
    raise SystemExit(main())
