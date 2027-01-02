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

"""Owner-only (0700) atomic spool and dead-letter storage manager."""

from __future__ import annotations

import contextlib
import errno
import hashlib
import importlib
import json
import os
import secrets
import stat
import tempfile
import time
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Iterator, Mapping, Protocol, Sequence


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

SPOOL_VERSION = 1
DEFAULT_BATCH_SIZE = 200
DEFAULT_MAX_BATCH_BYTES = 3 * 1024 * 1024
DEAD_LETTER_DIRNAME = "dead-letter"
DRY_RUN_DIRNAME = "dry-run"
STATUS_FILENAME = ".drain_status.json"
STATUS_LOCK_FILENAME = ".drain_status.lock"
LOCK_FILENAME = ".drainer.lock"
# The folder a host gives this plugin's data (plugin.json "name"). It repeats
# PLUGIN_NAME in schema.py rather than import it, so that loading spool.py never
# loads schema.py and, through it, sanitize.py; tests/test_plugin_data_discovery.py
# holds them equal.
PLUGIN_DATA_NAME = "bigquery-agent-analytics-antigravity"


class SpoolSecurityError(OSError):
    """Raised when a spool path is a symlink, wrong type, or owned by another user."""


def _redact(text: str, max_chars: int = 1000) -> str:
    if _bq_rest is not None and callable(getattr(_bq_rest, "redact_diagnostic", None)):
        return str(_bq_rest.redact_diagnostic(text, max_chars=max_chars))
    cleaned = " ".join(str(text).split())
    if max_chars > 0 and len(cleaned) > max_chars:
        return cleaned[: max(0, max_chars - 3)] + "..."
    return cleaned


def _destination_key(cfg: Any) -> str:
    config_mod = _import_sibling("config")
    if config_mod is not None and callable(getattr(config_mod, "destination_key", None)):
        return str(config_mod.destination_key(cfg))
    gcp_project = str(getattr(cfg, "gcp_project", "") or "")
    dataset = str(getattr(cfg, "dataset", "") or "")
    table = str(getattr(cfg, "table", "") or "")
    digest = hashlib.sha256(
        f"{gcp_project}/{dataset}/{table}".encode("utf-8")
    ).hexdigest()[:16]
    return f"dest-{digest}"


def _euid() -> int | None:
    geteuid = getattr(os, "geteuid", None)
    if geteuid is not None:
        return int(geteuid())
    getuid = getattr(os, "getuid", None)
    if getuid is not None:
        return int(getuid())
    return None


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
    which callers refuse as a `~` that cannot be expanded.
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
    cleaned: str, env: Mapping[str, str] | None = None, home_path: Path | None = None
) -> Path:
    """Expands `~user`; `home_path` is what `~` expands to, or None."""
    active_env = os.environ if env is None else env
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
        names = {
            (active_env.get(var) or "").strip().casefold() for var in ("USERNAME", "USER")
        }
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
    return user_dir / f"./{suffix}" if suffix else user_dir


def _expand_user_path(raw: str, env: Mapping[str, str] | None = None) -> Path:
    """Expands `~` as config.expand_home_path() does, with or without config.py.

    A ./~name path is taken against the current directory (_dot_tilde_path()).
    """
    anchored = _dot_tilde_path(raw)
    if anchored is not None:
        return Path(anchored)
    active_env = os.environ if env is None else env
    config_mod = _import_sibling("config")
    expand_fn = (
        (
            getattr(config_mod, "expand_home_path", None)
            or getattr(config_mod, "_expand_path", None)
        )
        if config_mod is not None
        else None
    )
    if callable(expand_fn):
        return Path(expand_fn(raw, active_env))
    cleaned = raw.strip()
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
        cand_home = Path(home)
        if cand_home.is_absolute():
            home_path = cand_home
    if cleaned == "~":
        return home_path if home_path is not None else Path(cleaned)
    if cleaned.startswith("~/") or cleaned.startswith("~\\"):
        if home_path is None:
            return Path(cleaned)
        suffix = cleaned[2:].lstrip("/\\")
        return home_path / f"./{suffix}" if suffix else home_path
    if cleaned.startswith("~"):
        return _expand_tilde_user_fallback(cleaned, active_env, home_path)
    return Path(raw)


def _safe_temp_dir(env: Mapping[str, str] | None = None) -> Path:
    """Return an OS temp directory, skipping unexpanded ``~`` temp env vars."""
    active_env = os.environ if env is None else env
    config_mod = _import_sibling("config")
    helper = getattr(config_mod, "_safe_temp_dir", None) if config_mod is not None else None
    if callable(helper):
        return Path(helper(active_env))

    skipped_tilde: set[str] = set()

    def _record_skipped(raw_val: str) -> None:
        if not raw_val:
            return
        skipped_tilde.add(raw_val)
        skipped_tilde.add(os.path.normpath(os.path.abspath(raw_val)))

    for key in ("TMPDIR", "TEMP", "TMP"):
        raw_val = active_env.get(key) or ""
        val = raw_val.strip()
        if not val:
            continue
        if val.startswith("~"):
            _record_skipped(raw_val)
            _record_skipped(val)
        expanded = _expand_user_path(val, active_env)
        if not _has_unexpanded_tilde(expanded):
            return expanded
        _record_skipped(os.fspath(expanded))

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
        return Path(_windows_dir(active_env)) / "Temp"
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


def _spool_root(cfg: Any) -> Path:
    raw = str(getattr(cfg, "spool_dir", "") or "").strip()
    if raw:
        return _expand_user_path(raw)
    uid = _euid()
    uid_suffix = uid if uid is not None else 0
    return _safe_temp_dir(os.environ) / f"bqaa-antigravity-{uid_suffix}" / "spool"


def destination_dir(cfg: Any) -> Path:
    """Return the destination spool directory (isolated under dry-run/ when dry_run=True)."""
    root = _spool_root(cfg)
    key = _destination_key(cfg)
    if bool(getattr(cfg, "dry_run", False)):
        return root / DRY_RUN_DIRNAME / key
    return root / key


def dead_letter_dir(dest_dir: Path) -> Path:
    return dest_dir / DEAD_LETTER_DIRNAME


def status_file(dest_dir: Path) -> Path:
    return dest_dir / STATUS_FILENAME


def lock_file(dest_dir: Path) -> Path:
    return dest_dir / LOCK_FILENAME


def status_lock_file(dest_dir: Path) -> Path:
    return dest_dir / STATUS_LOCK_FILENAME


def _temp_roots() -> set[Path]:
    """Return raw and resolved OS temp roots (handling macOS /var -> /private/var)."""
    raw_roots: list[Path] = []
    ambient_has_tilde = False
    for env_key in ("TMPDIR", "TEMP", "TMP"):
        raw_val = os.environ.get(env_key) or ""
        val = raw_val.strip()
        if not val:
            continue
        if val.startswith("~"):
            ambient_has_tilde = True
        exp = _expand_user_path(val)
        if not _has_unexpanded_tilde(exp):
            raw_roots.append(exp)
    sys_tmp = ""
    if not ambient_has_tilde:
        try:
            sys_tmp = tempfile.gettempdir()
        except OSError:
            sys_tmp = ""
    if sys_tmp and not _has_unexpanded_tilde(sys_tmp):
        raw_roots.append(Path(sys_tmp))
    if not raw_roots:
        raw_roots.append(_safe_temp_dir(os.environ))
    roots: set[Path] = set()
    for root in raw_roots:
        roots.add(root)
        try:
            roots.add(root.resolve())
        except OSError:
            pass
    return roots


def _find_plugin_base_dir(path: Path) -> Path | None:
    """Return ``<temp_root>/bqaa-antigravity-<euid>`` when ``path`` sits inside it."""
    uid = _euid()
    uid_suffix = uid if uid is not None else 0
    expected_name = f"bqaa-antigravity-{uid_suffix}"
    matching = [
        candidate
        for candidate in (path, *path.parents)
        if candidate.name == expected_name
    ]
    if not matching:
        return None
    allowed_parents = _temp_roots()
    for candidate in matching:
        parent = candidate.parent
        if parent in allowed_parents:
            return candidate
        try:
            if parent.resolve() in allowed_parents:
                return candidate
        except OSError:
            pass
    return None


def _lstat_dir_owned(path: Path, euid: int | None) -> os.stat_result | None:
    """Returns lstat for a real (non-symlink) directory owned by euid, else None."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return None
    if euid is not None and getattr(st, "st_uid", euid) != euid:
        return None
    return st


def host_plugin_data_dirs(home: Path) -> list[Path]:
    """The plugin data directories that hosts made for this plugin, by name.

    Hosts place per-plugin data at `~/.gemini/<app-data-dir>/plugin_data/<plugin>`
    (`home` is `~`). Only one directory level under `~/.gemini` is scanned. Every
    traversed component must be a real directory (not a symlink) owned by the
    current user, matching the symlink rules used for spool and state directories.
    """
    gemini_dir = home / ".gemini"
    getuid = getattr(os, "geteuid", None)
    euid = int(getuid()) if getuid is not None else None
    # The search root itself must also be a real directory owned by the user.
    if _lstat_dir_owned(gemini_dir, euid) is None:
        return []
    found: list[Path] = []
    try:
        children = sorted(gemini_dir.iterdir(), key=lambda p: p.name)
    except OSError:
        return []
    for child in children:
        plugin_data = child / "plugin_data"
        candidate = plugin_data / PLUGIN_DATA_NAME
        if all(_lstat_dir_owned(p, euid) is not None for p in (child, plugin_data, candidate)):
            found.append(candidate)
    return found


def _validate_dir_no_symlink(path: Path) -> os.stat_result:
    """Verify ``path`` is a real directory owned by the current user, not a symlink."""
    if _has_unexpanded_tilde(path):
        raise SpoolSecurityError(
            f"Refusing spool directory {path}: unable to resolve home directory"
        )
    if os.path.islink(path):
        raise SpoolSecurityError(f"Refusing symlink directory: {path}")
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise SpoolSecurityError(f"Refusing symlink directory: {path}")
    if not stat.S_ISDIR(st.st_mode):
        raise SpoolSecurityError(f"Expected directory at {path}")
    euid = _euid()
    if euid is not None and st.st_uid != euid:
        raise SpoolSecurityError(
            f"Directory {path} is owned by uid {st.st_uid}, expected {euid}"
        )
    return st


def _mkdir_parents_0700(parent: Path) -> None:
    """Create missing ancestor directories with mode 0700 without mutating existing parents."""
    missing: list[Path] = []
    cur = parent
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
        _validate_dir_no_symlink(comp)


def ensure_secure_dir(path: Path, *, root_boundary: Path | None = None) -> Path:
    """Create ``path`` with mode 0700 while rejecting symlinks and world-writable base dirs.

    Legacy user-owned, non-symlink, non-world-writable directories created under
    default umasks (such as 0755 or 0775) are self-healed to 0700 and re-verified
    via ``lstat``.
    """
    if _has_unexpanded_tilde(path):
        raise SpoolSecurityError(
            f"Refusing spool directory {path}: unable to resolve home directory"
        )
    boundary = root_boundary if root_boundary is not None else path.parent
    plugin_base = _find_plugin_base_dir(path)
    if plugin_base is not None and (
        plugin_base == boundary or plugin_base in boundary.parents
    ):
        boundary = plugin_base

    parts_to_check: list[Path] = []
    cur = path
    while True:
        parts_to_check.append(cur)
        if cur == boundary or cur.parent == cur:
            break
        cur = cur.parent
    parts_to_check.reverse()

    first = parts_to_check[0]
    if first.parent != first and not os.path.lexists(first.parent):
        _mkdir_parents_0700(first.parent)

    for seg in parts_to_check:
        if os.path.islink(seg):
            raise SpoolSecurityError(f"Refusing symlink directory: {seg}")
        if not os.path.lexists(seg):
            try:
                os.mkdir(seg, 0o700)
            except FileExistsError:
                pass
        st = _validate_dir_no_symlink(seg)
        if os.name == "posix":
            mode = stat.S_IMODE(st.st_mode)
            in_plugin_base = plugin_base is not None and (
                seg == plugin_base or plugin_base in seg.parents
            )
            enforce_not_world_writable = (
                in_plugin_base
                or seg == path
                or (
                    root_boundary is not None
                    and (seg == root_boundary or root_boundary in seg.parents)
                )
            )
            if enforce_not_world_writable and (mode & stat.S_IWOTH):
                raise SpoolSecurityError(
                    f"Spool directory {seg} is world-writable ({oct(mode)}); refusing to use. "
                    f"Fix permissions with `chmod 700 {seg}` or remove and recreate the directory."
                )
            if mode & 0o077:
                os.chmod(seg, 0o700)
                st_after = _validate_dir_no_symlink(seg)
                mode_after = stat.S_IMODE(st_after.st_mode)
                if mode_after & 0o077:
                    raise SpoolSecurityError(
                        f"Directory {seg} remained overly permissive ({oct(mode_after)}) after chmod"
                    )
    return path


def _dirs_below_boundary(path: Path, root_boundary: Path | None) -> list[Path]:
    """The directories from the boundary down to ``path``, or just ``path`` without one.

    The boundary is ``root_boundary`` when it holds ``path``, or the plugin's own
    temp directory when that is further up.
    """
    boundary: Path | None = None
    if root_boundary is not None and (
        root_boundary == path or root_boundary in path.parents
    ):
        boundary = root_boundary
    plugin_base = _find_plugin_base_dir(path)
    if plugin_base is not None and (
        boundary is None
        or plugin_base == boundary
        or plugin_base in boundary.parents
    ):
        boundary = plugin_base
    if boundary is None:
        return [path]
    segments: list[Path] = []
    cur = path
    while True:
        segments.append(cur)
        if cur == boundary or cur.parent == cur:
            break
        cur = cur.parent
    segments.reverse()
    return segments


def refuse_linked_dirs(path: Path, *, root_boundary: Path) -> None:
    """Raise ``SpoolSecurityError`` if a directory on the way to ``path`` is not real.

    Each one from ``root_boundary`` down that exists must be a directory of the
    current user, not a symlink, dangling or not. Changes nothing.
    """
    for seg in _dirs_below_boundary(path, root_boundary):
        try:
            _validate_dir_no_symlink(seg)
        except FileNotFoundError:
            return


def check_dir_security(
    path: Path, *, root_boundary: Path | None = None
) -> tuple[bool, str]:
    """Non-mutating security audit of a spool/state directory (used by doctor)."""
    if _has_unexpanded_tilde(path):
        return False, "unresolved home directory (unexpanded '~' path)"
    for seg in _dirs_below_boundary(path, root_boundary):
        if not os.path.lexists(seg):
            continue
        try:
            st = _validate_dir_no_symlink(seg)
        except SpoolSecurityError as exc:
            return False, str(exc)
        if os.name == "posix":
            mode = stat.S_IMODE(st.st_mode)
            if mode & 0o077:
                return (
                    False,
                    f"{seg} mode {oct(mode)} is too permissive (expected 0o700)",
                )
    if not os.path.lexists(path):
        return True, "ok (not yet created)"
    return True, "ok (0700)"


def _open_regular_nofollow_read(path: Path, *, dir_fd: int | None = None) -> bytes:
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | nofollow
        | getattr(os, "O_CLOEXEC", 0)
    )
    if dir_fd is None and not nofollow:
        try:
            st_pre = os.lstat(path)
        except OSError as exc:
            raise SpoolSecurityError(f"Cannot safely open {path}: {exc}") from exc
        if stat.S_ISLNK(st_pre.st_mode):
            raise SpoolSecurityError(f"Refusing symlink file: {path}")
    try:
        if dir_fd is not None:
            fd = os.open(path.name, flags, dir_fd=dir_fd)
        else:
            fd = os.open(str(path), flags)
    except OSError as exc:
        raise SpoolSecurityError(f"Cannot safely open {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SpoolSecurityError(f"Refusing non-regular file: {path}")
        euid = _euid()
        if euid is not None and st.st_uid != euid:
            raise SpoolSecurityError(f"File {path} owned by another uid")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            return fh.read()
    finally:
        if fd >= 0:
            os.close(fd)


def _fsync_dir(target_dir: Path) -> None:
    """Best-effort POSIX directory metadata fsync after an atomic rename.

    The file itself has already been fsync'd and published atomically via
    ``os.replace``. Errors from opening or fsyncing the parent directory (such
    as unsupported filesystems, mode-0300 write-only dirs, or transient EIO)
    must not raise and abort callers after the rename has committed.
    """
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


def _stage_bytes_temp(target_dir: Path, filename: str, data: bytes) -> Path:
    """Write and fsync ``data`` into a private mode-0600 temp file without publishing."""
    tmp_name = f".{filename}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    tmp_path = target_dir / tmp_name
    flags = (
        os.O_WRONLY
        | getattr(os, "O_BINARY", 0)
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
    )
    fd = os.open(str(tmp_path), flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
    except BaseException:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(str(tmp_path))
        except OSError:
            pass
        raise
    return tmp_path


def _write_bytes_atomic(target_dir: Path, filename: str, data: bytes) -> Path:
    ensure_secure_dir(target_dir, root_boundary=target_dir)
    final_path = target_dir / filename
    tmp_path = _stage_bytes_temp(target_dir, filename, data)
    try:
        os.replace(str(tmp_path), str(final_path))
    except BaseException:
        try:
            os.unlink(str(tmp_path))
        except OSError:
            pass
        raise
    _fsync_dir(target_dir)
    return final_path


def _new_envelope_filename(prefix: str = "") -> str:
    return f"{prefix}{time.time_ns():020d}-{os.getpid()}-{secrets.token_hex(4)}.json"


def _row_json_bytes(row: Mapping[str, Any]) -> int:
    return len(json.dumps(row, separators=(",", ":"), ensure_ascii=False).encode("utf-8")) + 80


def split_rows_into_batches(
    rows: Sequence[Mapping[str, Any]],
    *,
    batch_size: int = DEFAULT_BATCH_SIZE,
    max_batch_bytes: int = DEFAULT_MAX_BATCH_BYTES,
) -> list[list[dict[str, Any]]]:
    """Partition rows into chunks respecting both count and UTF-8 byte limits."""
    max_rows = max(1, int(batch_size))
    max_bytes = max(1024, int(max_batch_bytes))
    batches: list[list[dict[str, Any]]] = []
    cur: list[dict[str, Any]] = []
    cur_bytes = 256

    for row in rows:
        row_dict = dict(row)
        rb = _row_json_bytes(row_dict)
        if cur and (len(cur) >= max_rows or cur_bytes + rb > max_bytes):
            batches.append(cur)
            cur = []
            cur_bytes = 256
        cur.append(row_dict)
        cur_bytes += rb

    if cur:
        batches.append(cur)
    return batches


def _superseded_event_ids(batches: Sequence[Sequence[Mapping[str, Any]]]) -> list[list[str]]:
    """For each batch, the ids of its events that a later batch holds again."""
    last_batch: dict[str, int] = {}
    ids_by_batch: list[set[str]] = []
    for idx, batch in enumerate(batches):
        ids = {
            event_id
            for event_id in (row.get("event_id") for row in batch)
            if isinstance(event_id, str) and event_id
        }
        ids_by_batch.append(ids)
        last_batch.update(dict.fromkeys(ids, idx))
    return [
        sorted(event_id for event_id in ids if last_batch[event_id] > idx)
        for idx, ids in enumerate(ids_by_batch)
    ]


def write_envelope_atomic(
    target_dir: Path,
    envelope: Mapping[str, Any],
    *,
    filename: str | None = None,
) -> Path:
    """Serialize ``envelope`` to JSON and write atomically with mode 0600."""
    fname = filename or _new_envelope_filename()
    payload = json.dumps(envelope, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return _write_bytes_atomic(target_dir, fname, payload)


def enqueue_rows(
    cfg: Any,
    rows: Sequence[Mapping[str, Any]],
    *,
    batch_id: str | None = None,
    transcript_import: bool = False,
) -> list[Path]:
    """Write redacted rows into owner-only 0700 spool envelopes.

    When ``cfg.dry_run`` is True, envelopes are written under
    ``<spool_root>/dry-run/<dest_key>/`` so callers can inspect the exact
    17-column rows offline without triggering any network drain.
    When ``batch_id`` is provided, deterministic batch filenames are derived so
    retrying an interrupted outbox publish overwrites in place without
    duplicating pending spool envelopes.
    With ``transcript_import``, ``superseded_event_ids`` of an envelope names
    its events that a later file of this import holds again. Each file is
    screened on its own, and could not tell such an older version from a
    transcript that went back to it (see ``batch_exporter._Run._screen``).
    """
    if not rows:
        return []
    root = _spool_root(cfg)
    dest = destination_dir(cfg)
    ensure_secure_dir(dest, root_boundary=root)

    batch_size = int(getattr(cfg, "batch_size", DEFAULT_BATCH_SIZE) or DEFAULT_BATCH_SIZE)
    max_batch_bytes = int(
        getattr(cfg, "max_batch_bytes", DEFAULT_MAX_BATCH_BYTES) or DEFAULT_MAX_BATCH_BYTES
    )
    batches = split_rows_into_batches(
        rows, batch_size=batch_size, max_batch_bytes=max_batch_bytes
    )

    destination_meta: dict[str, Any] = {
        "project": str(getattr(cfg, "gcp_project", "") or ""),
        "dataset": str(getattr(cfg, "dataset", "") or ""),
        "table": str(getattr(cfg, "table", "") or ""),
        "location": str(getattr(cfg, "location", "US") or "US"),
        "auto_create_table": bool(getattr(cfg, "auto_create_table", True)),
    }
    if hasattr(cfg, "partition_expiration_days"):
        raw_exp = getattr(cfg, "partition_expiration_days", None)
        exp_days = (
            raw_exp
            if isinstance(raw_exp, int) and not isinstance(raw_exp, bool) and 1 <= raw_exp <= 36_500
            else None
        )
        destination_meta["partition_expiration_days"] = exp_days
    dry_run = bool(getattr(cfg, "dry_run", False))
    superseded = _superseded_event_ids(batches) if transcript_import else []
    clean_bid = ""
    if batch_id:
        clean_bid = "".join(
            ch for ch in str(batch_id) if ch.isalnum() or ch in ("-", "_")
        )[:48] or "outbox"
    staged: list[tuple[Path | None, Path]] = []
    published: list[Path] = []
    now = time.time()
    try:
        # Phase 1: Stage and fsync all batch temp files before publishing any,
        # so an ENOSPC or I/O error on batch 2+ leaves zero partial batches in
        # the pending spool for a subsequent retry to duplicate.
        for batch_idx, batch in enumerate(batches):
            envelope: dict[str, Any] = {
                "version": SPOOL_VERSION,
                "destination": destination_meta,
                "enqueued_at": now,
                "attempts": 0,
                "next_attempt_at": 0.0,
                "rows": batch,
            }
            if dry_run:
                envelope["dry_run"] = True
            if transcript_import:
                envelope["transcript_import"] = True
                if superseded[batch_idx]:
                    envelope["superseded_event_ids"] = superseded[batch_idx]
            if batch_id:
                batch_digest = hashlib.sha256(
                    f"{batch_id}:{batch_idx}".encode("utf-8")
                ).hexdigest()[:16]
                fname = f"{clean_bid}-b{batch_idx:03d}-{batch_digest}.json"
            else:
                fname = _new_envelope_filename()
            payload = json.dumps(
                envelope, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
            tmp_path = _stage_bytes_temp(dest, fname, payload)
            staged.append((tmp_path, dest / fname))

        # Phase 2: Publish all staged temp files atomically, clean up any stale
        # higher-index deterministic files for the same batch_id, then
        # best-effort fsync the spool directory once.
        for idx, (tmp_path, final_path) in enumerate(staged):
            assert tmp_path is not None
            os.replace(str(tmp_path), str(final_path))
            published.append(final_path)
            staged[idx] = (None, final_path)
    except BaseException:
        for tmp_path, _ in staged:
            if tmp_path is not None:
                try:
                    os.unlink(str(tmp_path))
                except OSError:
                    pass
        for pub_path in published:
            try:
                os.unlink(str(pub_path))
            except OSError:
                pass
        raise
    if batch_id:
        # Clean up stale higher-index deterministic files AND legacy-format
        # upgrade-crossing files (old digest sha256(f"{batch_id}:{idx}:{total}")[:16])
        # AFTER publishing all new batch files. Running cleanup post-publish is
        # intentional for crash-safety: deleting old files before publish would
        # risk losing rows on a mid-publish crash, whereas any duplicate left by
        # a crash between publish and cleanup relies on BigQuery insertAll
        # best-effort, time-limited insertId deduplication and is cleaned up on
        # the next retry.
        #
        # Legacy old_total probing stays strictly O(1) bounded per batch
        # (at most 8192 SHA-256 candidate probes across all unmatched entries
        # per enqueue_rows call; 1-probe verification against an already-
        # discovered matched_legacy_total stays enabled):
        #   1. Default-range pass FIRST (reserved budget <= 4096 probes):
        #      scans low-index candidates (idx < default_max_legacy_total,
        #      descending idx order) across [idx + 1, default_max_legacy_total]
        #      so many non-matching high-index decoy files under the same
        #      prefix cannot starve default-range legacy cleanup.
        #   2. High-index sibling 64-wide window pass (descending idx order):
        #      probes [idx + 1, idx + 64] per unmatched candidate so high-index
        #      suffix survivors with old_total > 4096 discover
        #      matched_legacy_total quickly even alongside an unrelated
        #      larger-index colliding file.
        #   2b. Default-range resume pass (remaining global 8192-probe budget):
        #      resumes any low-index candidates paused at the 4096-probe Pass 1
        #      cap before Pass 3 starts, preserving full 8192-probe default-
        #      range reach when low-index decoys are present. Note: with a
        #      large default range and many low-index decoys, Pass 2b can
        #      exhaust the remaining budget before Pass 3 runs.
        #   3. Contiguous extended pass shared round-robin across the top 3
        #      unmatched candidates by index (descending idx): spends remaining
        #      probe budget contiguously upward above each candidate's
        #      already-probed prefix. When <= 3 unmatched candidates exist,
        #      slot > 0 interleaves its [max_seen_idx + 1, max_seen_idx + 64]
        #      window into its own Pass-3 turns before continuing contiguously,
        #      so a small survivor set paired with a near-top decoy (e.g.
        #      idx=0, old_total=10000 with decoy idx=9950) resolves quickly
        #      while preserving full Pass-3 reach for slot 0 (and thus all
        #      zero-decoy partial legacy batches) under the hard 8192-probe
        #      cap. Tradeoff under the fixed 8192 cap (pigeonhole): for a
        #      non-top slot paired with a colliding-prefix decoy at
        #      idx >= 4096 when len(rows)=1 (64 Pass-1 + 64 Pass-2 probes
        #      leave 8064 Pass-3 probes, i.e. 4032 turns/slot), spending 64
        #      of slot 1's own turns on [max_seen_idx + 1, max_seen_idx + 64]
        #      caps slot 1's contiguous reach at 4032 instead of 4096
        #      (4032 + 4032 + 64 = 8128 > 8064) so slot 0 never loses reach.
        #      Pass 1, Pass 2 sibling windows (64 probes per candidate),
        #      Pass 2b resume, and Pass 3 all share the single 8192-probe cap,
        #      so layouts with >= 3 unrelated higher-index decoys above all
        #      survivors remain strictly O(1)-bounded without unbounded
        #      scanning (at worst an orphaned legacy envelope re-drains and
        #      relies on BigQuery insertAll best-effort, time-limited insertId
        #      deduplication).
        prefix = f"{clean_bid}-b"
        stale_targets: list[tuple[Path, int, int]] = []
        legacy_candidates: list[tuple[int, str, Path, int, int]] = []
        default_max_legacy_total = min(4096, max(len(rows), len(batches), 64))
        legacy_sibling_window = 64
        legacy_max_total_probes = 8192
        default_pass_budget = min(legacy_max_total_probes // 2, 4096)
        try:
            with open_dir_entries(dest) as entries:
                for entry in entries:
                    name = entry.name
                    if not (name.startswith(prefix) and name.endswith(".json")):
                        continue
                    tail = name[len(prefix) : -5]
                    idx_part, sep, digest_part = tail.partition("-")
                    if (
                        not sep
                        or not (idx_part.isascii() and idx_part.isdigit())
                        or len(digest_part) != 16
                    ):
                        continue
                    idx_val = int(idx_part)
                    expected_digest = hashlib.sha256(
                        f"{batch_id}:{idx_val}".encode("utf-8")
                    ).hexdigest()[:16]
                    try:
                        st_entry = entry.stat(follow_symlinks=False)
                        if st_entry.st_ino == 0 and st_entry.st_dev == 0:
                            st_entry = os.lstat(entry.path)
                    except OSError:
                        continue
                    if not (stat.S_ISREG(st_entry.st_mode) and not entry.is_symlink()):
                        continue
                    if digest_part == expected_digest:
                        if idx_val >= len(batches):
                            stale_targets.append(
                                (Path(entry.path), st_entry.st_dev, st_entry.st_ino)
                            )
                    else:
                        legacy_candidates.append(
                            (
                                idx_val,
                                digest_part,
                                Path(entry.path),
                                st_entry.st_dev,
                                st_entry.st_ino,
                            )
                        )
        except OSError:
            stale_targets = []
            legacy_candidates = []
        if legacy_candidates:
            legacy_candidates.sort(key=lambda item: item[0], reverse=True)
            max_seen_idx = legacy_candidates[0][0]
            matched_legacy_total: int | None = None
            probes_used = 0
            probed_by_pos: list[set[int]] = [set() for _ in legacy_candidates]
            stale_flags: list[bool] = [False] * len(legacy_candidates)

            def _try_probe(pos: int, old_total: int, budget: int) -> bool:
                nonlocal matched_legacy_total, probes_used
                idx_v, dig_p = legacy_candidates[pos][0], legacy_candidates[pos][1]
                if (
                    matched_legacy_total is not None
                    or probes_used >= budget
                    or old_total <= idx_v
                    or old_total in probed_by_pos[pos]
                ):
                    return False
                probed_by_pos[pos].add(old_total)
                probes_used += 1
                legacy_digest = hashlib.sha256(
                    f"{batch_id}:{idx_v}:{old_total}".encode("utf-8")
                ).hexdigest()[:16]
                if dig_p == legacy_digest:
                    matched_legacy_total = old_total
                    stale_flags[pos] = True
                    return True
                return False

            # Pass 1: default-range scan on low-index candidates first
            # (descending idx) under its own reserved budget so high-index
            # decoys cannot starve low-index legacy files.
            low_positions = [
                pos
                for pos in range(len(legacy_candidates))
                if legacy_candidates[pos][0] < default_max_legacy_total
            ]
            for pos in low_positions:
                if matched_legacy_total is not None or probes_used >= default_pass_budget:
                    break
                idx_v = legacy_candidates[pos][0]
                for old_total in range(idx_v + 1, default_max_legacy_total + 1):
                    if _try_probe(pos, old_total, default_pass_budget):
                        break
                    if probes_used >= default_pass_budget:
                        break

            # Pass 2: bounded 64-wide window above each candidate (descending
            # idx) so high-index suffix survivors above 4096 hit quickly.
            if matched_legacy_total is None and probes_used < legacy_max_total_probes:
                for pos, (idx_v, _, _, _, _) in enumerate(legacy_candidates):
                    if matched_legacy_total is not None or probes_used >= legacy_max_total_probes:
                        break
                    for old_total in range(idx_v + 1, idx_v + 1 + legacy_sibling_window):
                        if _try_probe(pos, old_total, legacy_max_total_probes):
                            break
                        if probes_used >= legacy_max_total_probes:
                            break

            # Pass 2b: resume any unfinished low-index default-range scans using
            # the remaining global probe budget before Pass 3 starts.
            if (
                matched_legacy_total is None
                and probes_used < legacy_max_total_probes
                and low_positions
            ):
                for pos in low_positions:
                    if matched_legacy_total is not None or probes_used >= legacy_max_total_probes:
                        break
                    idx_v = legacy_candidates[pos][0]
                    for old_total in range(idx_v + 1, default_max_legacy_total + 1):
                        if _try_probe(pos, old_total, legacy_max_total_probes):
                            break
                        if probes_used >= legacy_max_total_probes:
                            break

            # Pass 3: share remaining probe budget round-robin across the top 3
            # unmatched candidates by index (descending idx), starting directly
            # above each candidate's contiguous probed prefix. When <= 3
            # candidates exist, slot > 0 interleaves its [max_seen_idx + 1,
            # max_seen_idx + 64] window into its own Pass-3 turns so slot 0
            # always receives full round-robin reach under the 8192-probe cap.
            if matched_legacy_total is None and probes_used < legacy_max_total_probes:
                pass3_positions = list(range(min(3, len(legacy_candidates))))
                pass3_next = [
                    (
                        max(
                            legacy_candidates[pos][0] + 1 + legacy_sibling_window,
                            default_max_legacy_total + 1,
                        )
                        if legacy_candidates[pos][0] < default_max_legacy_total
                        else legacy_candidates[pos][0] + 1 + legacy_sibling_window
                    )
                    for pos in pass3_positions
                ]
                max_seen_window_end = max_seen_idx + 1 + legacy_sibling_window
                interleave_max_seen = len(legacy_candidates) <= 3
                pass3_max_seen_next = [
                    (
                        max_seen_idx + 1
                        if interleave_max_seen
                        and max_seen_idx > legacy_candidates[pos][0]
                        else max_seen_window_end
                    )
                    for pos in pass3_positions
                ]
                while (
                    matched_legacy_total is None
                    and probes_used < legacy_max_total_probes
                ):
                    for slot, pos in enumerate(pass3_positions):
                        if (
                            matched_legacy_total is not None
                            or probes_used >= legacy_max_total_probes
                        ):
                            break
                        idx_v = legacy_candidates[pos][0]
                        ms_total = pass3_max_seen_next[slot]
                        while (
                            ms_total < max_seen_window_end
                            and (
                                ms_total <= idx_v
                                or ms_total in probed_by_pos[pos]
                            )
                        ):
                            ms_total += 1
                        if ms_total < max_seen_window_end:
                            _try_probe(pos, ms_total, legacy_max_total_probes)
                            pass3_max_seen_next[slot] = ms_total + 1
                            continue
                        pass3_max_seen_next[slot] = max_seen_window_end
                        cand_total = pass3_next[slot]
                        while cand_total in probed_by_pos[pos]:
                            cand_total += 1
                        _try_probe(pos, cand_total, legacy_max_total_probes)
                        pass3_next[slot] = cand_total + 1

            # Final O(1)-per-entry verification against discovered matched_legacy_total.
            if matched_legacy_total is not None:
                for pos, (idx_v, dig_p, _, _, _) in enumerate(legacy_candidates):
                    if stale_flags[pos] or idx_v >= matched_legacy_total:
                        continue
                    if (
                        hashlib.sha256(
                            f"{batch_id}:{idx_v}:{matched_legacy_total}".encode(
                                "utf-8"
                            )
                        ).hexdigest()[:16]
                        == dig_p
                    ):
                        stale_flags[pos] = True

            for pos, (_, _, cand_path, cand_dev, cand_ino) in enumerate(
                legacy_candidates
            ):
                if stale_flags[pos]:
                    stale_targets.append((cand_path, cand_dev, cand_ino))
        for stale_path, expected_dev, expected_ino in stale_targets:
            try:
                cur_st = os.lstat(stale_path)
                if (
                    stat.S_ISREG(cur_st.st_mode)
                    and cur_st.st_dev == expected_dev
                    and cur_st.st_ino == expected_ino
                ):
                    stale_path.unlink()
            except OSError:
                pass
    _fsync_dir(dest)
    return published


def _is_pending_filename(name: str) -> bool:
    """Return True if a directory entry name matches a pending envelope file."""
    return not name.startswith(".") and name.endswith(".json")


def _is_regular_non_symlink(entry: Any) -> bool:
    """Return True iff ``entry`` (DirEntry or Path) is a non-symlink regular file."""
    try:
        if isinstance(entry, Path):
            return not entry.is_symlink() and entry.is_file()
        return not entry.is_symlink() and entry.is_file(follow_symlinks=False)
    except OSError:
        return False


def _is_dead_letter_candidate(entry: Any) -> bool:
    """Return True for regular files and symlinks so symlinks fail closed on replay."""
    try:
        if isinstance(entry, Path):
            return entry.is_symlink() or entry.is_file()
        return entry.is_symlink() or entry.is_file(follow_symlinks=False)
    except OSError:
        return False


_SCANDIR_SUPPORTS_FD = os.scandir in getattr(os, "supports_fd", ())
_OPEN_SUPPORTS_DIR_FD = os.open in getattr(os, "supports_dir_fd", ())
_UNLINK_SUPPORTS_DIR_FD = os.unlink in getattr(os, "supports_dir_fd", ())


class _PendingDirEntry(Protocol):
    """Minimal DirEntry interface shared by os.DirEntry and _ScopedDirEntry."""

    name: str
    path: str

    def is_symlink(self) -> bool: ...
    def is_file(self, *, follow_symlinks: bool = True) -> bool: ...
    def is_dir(self, *, follow_symlinks: bool = True) -> bool: ...
    def stat(self, *, follow_symlinks: bool = True) -> os.stat_result: ...
    def inode(self) -> int: ...
    def __fspath__(self) -> str: ...


class _ScopedDirEntry:
    """Wraps an ``os.scandir(dir_fd)`` DirEntry with a full ``dest_dir/name`` path.

    Falls back to path-based ``os.stat``/``os.lstat`` once ``closed_ref[0]`` is
    set so entries returned out of ``open_dir_entries`` never invoke ``fstatat``
    on a closed or reused directory file descriptor.
    """

    __slots__ = ("_entry", "_closed_ref", "dir_fd", "name", "path")

    def __init__(
        self,
        entry: os.DirEntry[str],
        base_dir: Path,
        *,
        closed_ref: list[bool],
        dir_fd: int,
    ) -> None:
        self._entry = entry
        self._closed_ref = closed_ref
        # Open only inside ``open_dir_entries``.
        self.dir_fd = dir_fd
        self.name = entry.name
        self.path = os.path.join(str(base_dir), entry.name)

    def is_symlink(self) -> bool:
        if self._closed_ref[0]:
            try:
                return stat.S_ISLNK(os.lstat(self.path).st_mode)
            except FileNotFoundError:
                return False
        return self._entry.is_symlink()

    def is_file(self, *, follow_symlinks: bool = True) -> bool:
        if self._closed_ref[0]:
            try:
                st = os.stat(self.path) if follow_symlinks else os.lstat(self.path)
            except FileNotFoundError:
                return False
            return stat.S_ISREG(st.st_mode)
        return self._entry.is_file(follow_symlinks=follow_symlinks)

    def is_dir(self, *, follow_symlinks: bool = True) -> bool:
        if self._closed_ref[0]:
            try:
                st = os.stat(self.path) if follow_symlinks else os.lstat(self.path)
            except FileNotFoundError:
                return False
            return stat.S_ISDIR(st.st_mode)
        return self._entry.is_dir(follow_symlinks=follow_symlinks)

    def stat(self, *, follow_symlinks: bool = True) -> os.stat_result:
        if self._closed_ref[0]:
            return os.stat(self.path) if follow_symlinks else os.lstat(self.path)
        return self._entry.stat(follow_symlinks=follow_symlinks)

    def inode(self) -> int:
        if self._closed_ref[0]:
            return os.lstat(self.path).st_ino
        return self._entry.inode()

    def __fspath__(self) -> str:
        return self.path


@contextlib.contextmanager
def open_dir_entries(dest_dir: Path) -> Iterator[Iterator[_PendingDirEntry]]:
    """Open ``dest_dir`` safely without following symlinks for incremental iteration.

    Yields an empty iterator only when ``dest_dir`` does not exist
    (``FileNotFoundError``). Raises ``SpoolSecurityError`` if ``dest_dir`` is a
    symlink, non-directory, or owned by another user. Propagates
    ``PermissionError`` and other ``OSError`` failures so callers never mistake
    an unreadable queue directory for an empty queue.
    """
    try:
        _validate_dir_no_symlink(dest_dir)
    except FileNotFoundError:
        yield iter(())
        return

    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_directory = getattr(os, "O_DIRECTORY", 0)
    if os.name == "posix" and o_nofollow and o_directory and _SCANDIR_SUPPORTS_FD:
        flags = os.O_RDONLY | o_directory | o_nofollow | getattr(os, "O_CLOEXEC", 0)
        try:
            dir_fd = os.open(dest_dir, flags)
        except FileNotFoundError:
            yield iter(())
            return
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise SpoolSecurityError(f"Refusing unsafe directory: {dest_dir}") from exc
            raise
        closed_ref = [False]
        try:
            fst = os.fstat(dir_fd)
            if not stat.S_ISDIR(fst.st_mode):
                raise SpoolSecurityError(f"Expected directory at {dest_dir}")
            euid = _euid()
            if euid is not None and fst.st_uid != euid:
                raise SpoolSecurityError(
                    f"Directory {dest_dir} is owned by uid {fst.st_uid}, expected {euid}"
                )
            with os.scandir(dir_fd) as it:
                yield (
                    _ScopedDirEntry(entry, dest_dir, closed_ref=closed_ref, dir_fd=dir_fd)
                    for entry in it
                )
        finally:
            closed_ref[0] = True
            os.close(dir_fd)
        return

    try:
        scandir_it = os.scandir(dest_dir)
    except FileNotFoundError:
        yield iter(())
        return
    with scandir_it as it:
        yield it


def list_pending_entries(dest_dir: Path) -> list[_PendingDirEntry]:
    """Return sorted candidate ``.json`` DirEntries without per-file metadata calls."""
    with open_dir_entries(dest_dir) as it:
        entries = [entry for entry in it if _is_pending_filename(entry.name)]
    entries.sort(key=lambda entry: entry.name)
    return entries


def list_pending_files(dest_dir: Path) -> list[Path]:
    """Return sorted pending envelope JSON files directly inside ``dest_dir``."""
    with open_dir_entries(dest_dir) as it:
        files = [
            Path(entry.path)
            for entry in it
            if _is_pending_filename(entry.name) and _is_regular_non_symlink(entry)
        ]
    files.sort(key=lambda p: p.name)
    return files


def list_dead_letter_files(dest_dir: Path) -> list[Path]:
    """Return sorted dead-letter JSON files inside ``dest_dir/dead-letter``."""
    dl_dir = dead_letter_dir(dest_dir)
    with open_dir_entries(dl_dir) as it:
        files = [
            Path(entry.path)
            for entry in it
            if _is_pending_filename(entry.name) and _is_regular_non_symlink(entry)
        ]
    files.sort(key=lambda p: p.name)
    return files


def inspect_dead_letters(dest_dir: Path) -> tuple[int, int, list[str]]:
    """Look at ``dest_dir/dead-letter`` as ``replay_dead_letters`` does, changing nothing.

    Returns the number of files, the number of rows in them, and the names of
    the files that replay counts as failed: symlinks, and files that cannot be
    opened or read. The files are opened in the directory that was listed, also
    when another one takes its place meanwhile. Raises ``OSError`` when
    ``dest_dir`` or its dead-letter directory is unsafe or cannot be listed.
    """
    with open_dir_entries(dest_dir):
        pass
    files = 0
    rows = 0
    unreadable: list[str] = []
    with open_dir_entries(dead_letter_dir(dest_dir)) as it:
        for entry in it:
            if not (_is_pending_filename(entry.name) and _is_dead_letter_candidate(entry)):
                continue
            dir_fd = getattr(entry, "dir_fd", None) if _OPEN_SUPPORTS_DIR_FD else None
            try:
                raw = _open_regular_nofollow_read(Path(entry.path), dir_fd=dir_fd)
            except OSError as exc:
                # A file that is gone was replayed or removed since it was listed.
                if not isinstance(exc.__cause__, FileNotFoundError):
                    files += 1
                    unreadable.append(entry.name)
                continue
            files += 1
            try:
                envelope = json.loads(raw.decode("utf-8"))
            except (ValueError, RecursionError):
                continue
            found = envelope.get("rows") if isinstance(envelope, dict) else None
            if isinstance(found, list):
                rows += len(found)
    return files, rows, sorted(unreadable)


def read_envelope(path: Path) -> dict[str, Any]:
    """Safely read and parse a spool or dead-letter envelope JSON file."""
    raw = _open_regular_nofollow_read(path)
    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError(f"Envelope {path.name} is not a JSON object")
    return parsed


_MAX_REPLAY_PROVENANCE = 16


def _replay_origins(envelope: Mapping[str, Any]) -> list[str]:
    """Return deduplicated prior dead-letter/uncertain copy names carried by ``envelope``."""
    out: list[str] = []
    seen: set[str] = set()
    candidates: list[Any] = []
    if "replayed_from" in envelope:
        candidates.append(envelope.get("replayed_from"))
    raw_origins = envelope.get("replayed_origins")
    if isinstance(raw_origins, list):
        candidates.extend(reversed(raw_origins))
    for item in candidates:
        if isinstance(item, str) and item and item not in seen:
            seen.add(item)
            out.append(item)
            if len(out) >= _MAX_REPLAY_PROVENANCE:
                break
    out.reverse()
    return out


def _replayed_job_ids(envelope: Mapping[str, Any]) -> list[str]:
    """Return deduplicated authorized uncertain job IDs carried by ``envelope``."""
    out: list[str] = []
    seen: set[str] = set()
    candidates: list[Any] = []
    if "quarantined_at" in envelope:
        candidates.append(envelope.get("job_id"))
    raw_jobs = envelope.get("replayed_job_ids")
    if isinstance(raw_jobs, list):
        candidates.extend(reversed(raw_jobs))
    for item in candidates:
        if isinstance(item, str) and item and item not in seen:
            seen.add(item)
            out.append(item)
            if len(out) >= _MAX_REPLAY_PROVENANCE:
                break
    out.reverse()
    return out


def _copy_projected_co_pending(src: Mapping[str, Any], dst: dict[str, Any]) -> None:
    """Propagate co-pending projection markers across quarantine and replay envelopes."""
    proj_ids = src.get("projected_co_pending_ids")
    if isinstance(proj_ids, list):
        clean_ids = sorted({rid for rid in proj_ids if isinstance(rid, str) and rid})
        if clean_ids:
            dst["projected_co_pending_ids"] = clean_ids
            after_job = src.get("projected_after_job_id")
            if isinstance(after_job, str):
                dst["projected_after_job_id"] = after_job


def quarantine_rows(
    dest_dir: Path,
    envelope: Mapping[str, Any],
    rows: Sequence[Mapping[str, Any]],
    reason: str,
    *,
    row_errors: Mapping[int, str] | None = None,
) -> Path:
    """Write permanently rejected rows into ``dest_dir/dead-letter/`` with redacted diagnostics."""
    dl_dir = dead_letter_dir(dest_dir)
    ensure_secure_dir(dl_dir, root_boundary=dest_dir)
    redacted_reason = _redact(reason, max_chars=1000) or "rejected"
    redacted_row_errors = (
        {str(k): _redact(v, max_chars=1000) for k, v in row_errors.items()}
        if row_errors
        else {}
    )
    dl_envelope: dict[str, Any] = {
        "version": SPOOL_VERSION,
        "destination": dict(envelope.get("destination") or {}),
        "enqueued_at": float(envelope.get("enqueued_at") or time.time()),
        "quarantined_at": time.time(),
        "attempts": int(envelope.get("attempts") or 0),
        "reason": redacted_reason,
        "row_errors": redacted_row_errors,
        "rows": [dict(r) for r in rows],
    }
    if bool(envelope.get("dry_run")):
        dl_envelope["dry_run"] = True
    origins = _replay_origins(envelope)
    if origins:
        dl_envelope["replayed_origins"] = origins
    job_ids = _replayed_job_ids(envelope)
    if job_ids:
        dl_envelope["replayed_job_ids"] = job_ids
    _copy_projected_co_pending(envelope, dl_envelope)
    return write_envelope_atomic(dl_dir, dl_envelope, filename=_new_envelope_filename("dl-"))


def _deterministic_handoff_filename(
    prefix: str, source_name: str, raw_bytes: bytes
) -> str:
    """Derive a collision-free, retry-idempotent envelope filename for a handoff."""
    digest = hashlib.sha256(
        source_name.encode("utf-8", errors="surrogatepass") + b"\x00" + raw_bytes
    ).hexdigest()[:32]
    return f"{prefix}-{digest}.json"


def _has_valid_handoff_copy(
    target_path: Path,
    *,
    expected_key: str,
    expected_val: str,
    expected_dry_run: bool | None = None,
    expected_row_count: int | None = None,
) -> bool:
    """Return True if ``target_path`` already holds a valid regular handoff copy."""
    try:
        st = os.lstat(target_path)
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise PermissionError(f"Refusing non-regular handoff target: {target_path}")
    try:
        existing = read_envelope(target_path)
    except Exception:
        return False
    if existing.get(expected_key) != expected_val:
        return False
    if expected_dry_run is not None and bool(existing.get("dry_run")) != expected_dry_run:
        return False
    if expected_row_count is not None:
        existing_rows = existing.get("rows")
        if not isinstance(existing_rows, list) or len(existing_rows) != expected_row_count:
            return False
    return True


def quarantine_corrupt_file(
    dest_dir: Path,
    corrupt_path: Path,
    error: str,
    *,
    original_name: str | None = None,
) -> Path | None:
    """Move a corrupt spool file into dead-letter storage so it cannot block later batches.

    If the original file cannot be safely opened or read (for example due to a
    permission or I/O error), leaves the original untouched in place and raises
    OSError rather than writing an empty stub and unlinking unread data.
    Uses a deterministic target name so retries after a post-rename directory
    sync failure complete durability without writing duplicate stubs.
    """
    dl_dir = dead_letter_dir(dest_dir)
    ensure_secure_dir(dl_dir, root_boundary=dest_dir)
    raw = _open_regular_nofollow_read(corrupt_path)
    display_name = original_name or corrupt_path.name
    target_name = _deterministic_handoff_filename("corrupt", display_name, raw)
    target_path = dl_dir / target_name
    if _has_valid_handoff_copy(
        target_path,
        expected_key="original_file",
        expected_val=display_name,
    ):
        _fsync_dir(dl_dir)
        written = target_path
    else:
        preview = _redact(raw[:2048].decode("utf-8", errors="replace"), max_chars=500)
        dl_envelope = {
            "version": SPOOL_VERSION,
            "destination": {},
            "quarantined_at": time.time(),
            "reason": _redact(f"corrupt_envelope: {error}", 1000),
            "original_file": display_name,
            "preview": preview,
            "rows": [],
        }
        written = write_envelope_atomic(dl_dir, dl_envelope, filename=target_name)
    try:
        corrupt_path.unlink()
    except FileNotFoundError:
        pass
    return written


def replay_dead_letters(dest_dir: Path) -> dict[str, int]:
    """Move replayable dead-letter envelopes back into pending spool for retry.

    Uses a deterministic pending filename per dead-letter file so retrying after
    a post-rename directory sync failure finishes syncing the existing pending
    copy and unlinks the dead-letter source without queueing duplicate rows.
    """
    ensure_secure_dir(dest_dir, root_boundary=dest_dir)
    dl_dir = dead_letter_dir(dest_dir)
    try:
        _validate_dir_no_symlink(dl_dir)
    except FileNotFoundError:
        return {
            "replayed_files": 0,
            "replayed_rows": 0,
            "skipped_files": 0,
            "failed_files": 0,
        }

    replayed_files = 0
    replayed_rows = 0
    skipped_files = 0
    failed_files = 0

    def _replay_one(dl_path: Path, *, dl_fd: int | None) -> None:
        nonlocal replayed_files, replayed_rows, skipped_files, failed_files
        if dl_fd is None and os.path.islink(dl_path):
            failed_files += 1
            return
        try:
            raw = _open_regular_nofollow_read(dl_path, dir_fd=dl_fd)
        except SpoolSecurityError as exc:
            if isinstance(exc.__cause__, FileNotFoundError):
                return
            failed_files += 1
            return
        except FileNotFoundError:
            return
        except OSError:
            failed_files += 1
            return
        try:
            env = json.loads(raw.decode("utf-8"))
            if not isinstance(env, dict):
                raise ValueError(f"Envelope {dl_path.name} is not a JSON object")
        except (ValueError, UnicodeDecodeError):
            skipped_files += 1
            return
        rows = env.get("rows")
        if not isinstance(rows, list) or not rows:
            skipped_files += 1
            return
        is_dry_run = bool(env.get("dry_run"))
        target_name = _deterministic_handoff_filename("replay", dl_path.name, raw)
        target_path = dest_dir / target_name
        created_handoff = False
        if _has_valid_handoff_copy(
            target_path,
            expected_key="replayed_from",
            expected_val=dl_path.name,
            expected_dry_run=is_dry_run,
            expected_row_count=len(rows),
        ):
            _fsync_dir(dest_dir)
        else:
            new_env: dict[str, Any] = {
                "version": SPOOL_VERSION,
                "destination": dict(env.get("destination") or {}),
                "enqueued_at": time.time(),
                "attempts": 0,
                "next_attempt_at": 0.0,
                "replayed_from": dl_path.name,
                "rows": rows,
            }
            if is_dry_run:
                new_env["dry_run"] = True
            origins = _replay_origins(env)
            if origins:
                new_env["replayed_origins"] = origins
            job_ids = _replayed_job_ids(env)
            if job_ids:
                new_env["replayed_job_ids"] = job_ids
            _copy_projected_co_pending(env, new_env)
            write_envelope_atomic(dest_dir, new_env, filename=target_name)
            created_handoff = True
        try:
            if dl_fd is not None:
                os.unlink(dl_path.name, dir_fd=dl_fd)
            elif not os.path.islink(dl_dir):
                dl_st = os.lstat(dl_path)
                if not stat.S_ISLNK(dl_st.st_mode) and stat.S_ISREG(dl_st.st_mode):
                    dl_path.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            if created_handoff:
                try:
                    target_path.unlink()
                except OSError:
                    pass
            raise
        replayed_files += 1
        replayed_rows += len(rows)

    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_directory = getattr(os, "O_DIRECTORY", 0)
    if (
        os.name == "posix"
        and o_nofollow
        and o_directory
        and _SCANDIR_SUPPORTS_FD
        and _OPEN_SUPPORTS_DIR_FD
        and _UNLINK_SUPPORTS_DIR_FD
    ):
        flags = os.O_RDONLY | o_directory | o_nofollow | getattr(os, "O_CLOEXEC", 0)
        try:
            dl_fd = os.open(dl_dir, flags)
        except FileNotFoundError:
            return {
                "replayed_files": 0,
                "replayed_rows": 0,
                "skipped_files": 0,
                "failed_files": 0,
            }
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise SpoolSecurityError(f"Refusing unsafe directory: {dl_dir}") from exc
            raise
        try:
            fst = os.fstat(dl_fd)
            if not stat.S_ISDIR(fst.st_mode):
                raise SpoolSecurityError(f"Expected directory at {dl_dir}")
            euid = _euid()
            if euid is not None and fst.st_uid != euid:
                raise SpoolSecurityError(
                    f"Directory {dl_dir} is owned by uid {fst.st_uid}, expected {euid}"
                )
            with os.scandir(dl_fd) as it:
                dl_names = sorted(
                    entry.name
                    for entry in it
                    if _is_pending_filename(entry.name)
                    and _is_dead_letter_candidate(entry)
                )
            for name in dl_names:
                _replay_one(dl_dir / name, dl_fd=dl_fd)
        finally:
            os.close(dl_fd)
    else:
        with open_dir_entries(dl_dir) as it:
            dl_paths = sorted(
                (
                    Path(entry.path)
                    for entry in it
                    if _is_pending_filename(entry.name)
                    and _is_dead_letter_candidate(entry)
                ),
                key=lambda p: p.name,
            )
        for dl_path in dl_paths:
            _replay_one(dl_path, dl_fd=None)

    return {
        "replayed_files": replayed_files,
        "replayed_rows": replayed_rows,
        "skipped_files": skipped_files,
        "failed_files": failed_files,
    }


def write_drain_status(dest_dir: Path, status: Mapping[str, Any]) -> None:
    """Atomically persist the latest drainer status summary (never contains tokens)."""
    sanitized = dict(status)
    if sanitized.get("last_error"):
        sanitized["last_error"] = _redact(str(sanitized["last_error"]), max_chars=1000)
    data = json.dumps(sanitized, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    _write_bytes_atomic(dest_dir, STATUS_FILENAME, data)


def read_drain_status(
    dest_dir: Path, *, raise_on_read_error: bool = False
) -> dict[str, Any] | None:
    if _has_unexpanded_tilde(dest_dir):
        if raise_on_read_error:
            raise SpoolSecurityError(
                f"Refusing spool directory {dest_dir}: unable to resolve home directory"
            )
        return None
    path = status_file(dest_dir)
    try:
        st_info = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError:
        if raise_on_read_error:
            raise
        return None
    if stat.S_ISLNK(st_info.st_mode) or not stat.S_ISREG(st_info.st_mode):
        return None
    try:
        raw = _open_regular_nofollow_read(path)
    except SpoolSecurityError as exc:
        cause = exc.__cause__
        if isinstance(cause, FileNotFoundError):
            return None
        if raise_on_read_error and isinstance(cause, OSError):
            if cause.errno in (errno.ELOOP, errno.ENOTDIR, errno.EISDIR):
                return None
            raise cause from exc
        return None
    except FileNotFoundError:
        return None
    except OSError:
        if raise_on_read_error:
            raise
        return None
    try:
        parsed = json.loads(raw.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else None
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None


def _count_files_rows_bytes(files: Sequence[Path]) -> tuple[int, int, int]:
    total_rows = 0
    total_bytes = 0
    for p in files:
        try:
            total_bytes += p.stat().st_size
            env = read_envelope(p)
            rows = env.get("rows")
            if isinstance(rows, list):
                total_rows += len(rows)
            pending_dl = env.get("pending_dead_letters")
            if isinstance(pending_dl, list):
                for dl_entry in pending_dl:
                    if isinstance(dl_entry, dict) and isinstance(dl_entry.get("rows"), list):
                        total_rows += len(dl_entry["rows"])
        except Exception:
            pass
    return len(files), total_rows, total_bytes


def spool_stats(cfg: Any) -> dict[str, Any]:
    """Return spool backlog, dead-letter totals, and last drain status for ``cfg``."""
    dest = destination_dir(cfg)
    if _has_unexpanded_tilde(dest):
        raise SpoolSecurityError(
            f"Refusing spool directory {dest}: unable to resolve home directory"
        )
    pending = list_pending_files(dest)
    dead = list_dead_letter_files(dest)
    p_files, p_rows, p_bytes = _count_files_rows_bytes(pending)
    d_files, d_rows, d_bytes = _count_files_rows_bytes(dead)
    return {
        "dest_dir": str(dest),
        "dest_key": _destination_key(cfg),
        "dry_run": bool(getattr(cfg, "dry_run", False)),
        "pending_files": p_files,
        "pending_rows": p_rows,
        "pending_bytes": p_bytes,
        "dead_letter_files": d_files,
        "dead_letter_rows": d_rows,
        "dead_letter_bytes": d_bytes,
        "last_drain_status": read_drain_status(dest),
    }
