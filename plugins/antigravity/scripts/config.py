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

"""Per-project configuration resolution and security boundaries."""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
import errno
import getpass
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import shlex
import stat
import tempfile
from typing import Any, Iterable, Literal, Mapping
import uuid

try:
  import fcntl as _fcntl
except ImportError:  # pragma: no cover - non-POSIX
  _fcntl = None

DEFAULT_DATASET = "agent_analytics"
DEFAULT_TABLE = "agent_events"
DEFAULT_LOCATION = "US"
DEFAULT_HTTP_ENDPOINT = "https://bigquery.googleapis.com"
MIN_PARTITION_EXPIRATION_DAYS = 1
MAX_PARTITION_EXPIRATION_DAYS = 36_500
# How the drainer sends rows: one insertAll request per batch, or one load job
# per destination every load_job_interval_s seconds or load_job_max_bytes bytes,
# whichever comes first (see batch_exporter.py).
TRANSPORTS: tuple[str, ...] = ("insert_all", "load_job")
DEFAULT_TRANSPORT = "insert_all"
DEFAULT_LOAD_JOB_INTERVAL_S = 3600
MIN_LOAD_JOB_INTERVAL_S = 300
MAX_LOAD_JOB_INTERVAL_S = 21_600
DEFAULT_LOAD_JOB_MAX_BYTES = 4 * 1024 * 1024
MIN_LOAD_JOB_MAX_BYTES = 64 * 1024
# Under the 5 MiB limit of a multipart upload, with room for its other parts.
HARD_LOAD_JOB_MAX_BYTES = 5 * 1024 * 1024 - 64 * 1024
# Empty means "no explicit command": bigquery_rest.TokenProvider then uses its
# built-in chain (BQAA_ACCESS_TOKEN, the ADC file refreshed in-process,
# `gcloud auth application-default print-access-token`, then
# `gcloud auth print-access-token`). A command set in user-global config or
# BQAA_ACCESS_TOKEN_COMMAND replaces that chain.
DEFAULT_ACCESS_TOKEN_COMMAND: list[str] = []

WORKSPACE_CONFIG_CANDIDATES: tuple[str, ...] = (
    ".agents/bqaa.json",
    "_agents/bqaa.json",
    ".bqaa.json",
)

WORKSPACE_ALLOWED_KEYS: frozenset[str] = frozenset({
    "enabled",
    "dry_run",
    "agy_project",
    "gcp_project",
    "dataset",
    "table",
    "location",
    "privacy_mode",
    "tags",
    "auto_create_table",
})

WORKSPACE_FORBIDDEN_KEYS: frozenset[str] = frozenset({
    "access_token_command",
    "spool_dir",
    "state_dir",
    "user_id",
    "record_hostname",
    "http_endpoint",
    "allow_workspace_destination_override",
    "transport",
    "load_job_interval_s",
    "load_job_max_bytes",
    "load_job_project",
})

WORKSPACE_DESTINATION_KEYS: frozenset[str] = frozenset({
    "gcp_project",
    "dataset",
    "table",
    "location",
})

GLOBAL_TOP_LEVEL_KEYS: frozenset[str] = frozenset({
    "version",
    "defaults",
    "projects",
    "allow_workspace_destination_override",
})

GLOBAL_LAYER_KEYS: frozenset[str] = frozenset({
    *WORKSPACE_ALLOWED_KEYS,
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

KNOWN_SETTING_NAMES: frozenset[str] = GLOBAL_TOP_LEVEL_KEYS | GLOBAL_LAYER_KEYS
_KEY_WARNING_RE = re.compile(
    r"(Ignored (?:\w+ workspace-local key|unknown (?:global config key|key in"
    r" (?:global:(?:defaults|project)|config))): )(.*)",
    re.DOTALL,
)


def redact_config_warning(
    warning: str, *, config_name: str | None = None
) -> str:
  """Redacts unknown config key names and custom config file names in a warning.

  Known setting names (such as ``gcp_project`` placed at top level, or
  ``spool_dir`` placed in a workspace-local config) stay visible so misplaced
  settings can be fixed; any other key name may contain a pasted credential or
  private path and becomes ``[REDACTED] (see status)``. When ``config_name`` is
  given and differs from ``bqaa.json``, mentions of that file name in
  config-file read warnings become ``(custom path)``.
  """
  key = _KEY_WARNING_RE.fullmatch(warning)
  if key is not None:
    if key.group(2) not in KNOWN_SETTING_NAMES:
      return f"{key.group(1)}[REDACTED] (see status)"
    return warning
  if config_name and config_name != "bqaa.json":
    return re.sub(
        rf"(config file:? ){re.escape(config_name)}",
        r"\1(custom path)",
        warning,
    )
  return warning

_TRUTHY = frozenset({"true", "1", "yes", "on"})
_FALSY = frozenset({"false", "0", "no", "off"})
_AGY_PROJECT_BAD_RE = re.compile(r"[^A-Za-z0-9._-]+")
# Module flag (not os.name directly) so tests can exercise the Windows rules.
_IS_WINDOWS = os.name == "nt"
# The load-job transport needs a drainer lock that keeps other drainers out
# (fcntl, POSIX only); without one, transport load_job falls back to
# insert_all. A module flag so tests can exercise both.
_HAS_EXCLUSIVE_LOCK = _fcntl is not None


@dataclass
class ResolvedConfig:
  """Resolved runtime configuration for a single hook or CLI invocation."""

  enabled: bool = False
  dry_run: bool = False
  agy_project: str = "antigravity"
  gcp_project: str = ""
  dataset: str = DEFAULT_DATASET
  table: str = DEFAULT_TABLE
  location: str = DEFAULT_LOCATION
  privacy_mode: Literal["full", "metadata_only"] = "full"
  tags: dict[str, str] = field(default_factory=dict)
  auto_create_table: bool = True
  partition_expiration_days: int | None = None
  user_id: str = ""
  record_hostname: bool = False
  access_token_command: list[str] = field(
      default_factory=lambda: list(DEFAULT_ACCESS_TOKEN_COMMAND)
  )
  access_token_command_malformed: bool = False
  spool_dir: str = ""
  state_dir: str = ""
  batch_size: int = 200
  max_batch_bytes: int = 3 * 1024 * 1024
  max_row_bytes: int = 512 * 1024
  max_retry_age_s: int = 86_400
  http_timeout_s: float = 15.0
  source_chain: list[str] = field(default_factory=list)
  allow_workspace_destination_override: bool = False
  http_endpoint: str = DEFAULT_HTTP_ENDPOINT
  config_path: str = ""
  warnings: list[str] = field(default_factory=list)
  # Those of `warnings` that are about a relative spool_dir or state_dir, which
  # `doctor` fails on.
  relative_dir_warnings: list[str] = field(default_factory=list)
  spool_dir_source: str = "default"
  # True only when a workspace-local config exists but cannot be read safely, so
  # this resolution failed closed. The values it forced are not a saved policy.
  refused: bool = False
  # True when the user-global config exists but cannot be read, or its home
  # relative path cannot be resolved, so none of its settings or project rules
  # applied and tracing is off, metadata_only and dry-run.
  global_refused: bool = False
  # True when tracing is off only because the workspace-local config opts out, so
  # that removing its `enabled` is enough to turn it on again.
  workspace_opt_out: bool = False
  # True when a readable workspace-local config turns tracing off (enabled:
  # false, or a value that counts as it), whatever the layers before it set. The
  # hooks keep it as an opt-out.
  workspace_enabled_false: bool = False
  # privacy_mode and dry_run as the layers that could be read set them, before
  # a config that cannot be read forced metadata_only and dry-run; otherwise
  # the same as privacy_mode and dry_run. When a workspace-local config cannot
  # be read and the layers before it left tracing off, privacy_mode here is
  # metadata_only, as an opt-out is kept.
  readable_privacy_mode: Literal["full", "metadata_only"] = "full"
  readable_dry_run: bool = False
  # How the drainer sends rows: "insert_all" or "load_job" (see TRANSPORTS).
  transport: str = DEFAULT_TRANSPORT
  # With transport load_job: how long rows may wait, and how many bytes of
  # rows make a batch due sooner.
  load_job_interval_s: int = DEFAULT_LOAD_JOB_INTERVAL_S
  load_job_max_bytes: int = DEFAULT_LOAD_JOB_MAX_BYTES
  # The project load jobs run (and are billed) in; empty means the
  # destination's project.
  load_job_project: str = ""


def _get_env_map(env: Mapping[str, str] | None) -> Mapping[str, str]:
  return os.environ if env is None else env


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


def _passwd_home() -> str:
  """Returns the passwd-database home of the current uid, or "" if unknown."""
  try:
    import pwd  # noqa: PLC0415  (POSIX only)

    return pwd.getpwuid(os.getuid()).pw_dir or ""
  except (ImportError, KeyError, OSError, AttributeError, TypeError):
    return ""


def _home_dir(env: Mapping[str, str]) -> Path | None:
  # Strip each candidate before coalescing so a blank HOME never shadows a
  # valid USERPROFILE.
  windows = _windows_rules()
  home = (env.get("HOME") or "").strip() or (env.get("USERPROFILE") or "").strip()
  if not home and windows:
    homedrive = (env.get("HOMEDRIVE") or "").strip()
    homepath = (env.get("HOMEPATH") or "").strip()
    if homedrive and homepath and homepath[:1] in ("/", "\\"):
      home = homedrive + homepath
  if not home and not windows and env is os.environ and "HOME" not in env:
    # Only the live process environment with HOME genuinely unset may use the
    # passwd database. An explicit env mapping, or a HOME that is set but
    # blank, never borrows a home from elsewhere: Path.home() would read
    # os.environ instead of `env` and expands an empty HOME to "/".
    home = _passwd_home()
  if not home or "\x00" in home:
    return None
  home_path = Path(home)
  # Under Windows rules a path such as \Users\me, with no drive, is relative.
  absolute = PureWindowsPath(home).is_absolute() if windows else home_path.is_absolute()
  return home_path if absolute else None


def has_unexpanded_tilde(path: str | os.PathLike[str]) -> bool:
  """Returns True when ``path`` still begins with an unexpanded ``~`` prefix."""
  return os.fspath(path).lstrip().startswith("~")


def _dot_tilde_path(raw: str | os.PathLike[str]) -> str | None:
  """``raw`` taken against the current directory if it is ``./~name``, else None.

  pathlib drops a leading ``./`` (``.\\`` under Windows rules), which would turn
  ``./~name`` into ``~name``, a path in a home directory. The rest is joined to
  ``os.getcwd()`` as given, never normalized, so the system resolves a ``..``
  after a link or a missing directory, as it does in ``./name/../x``. A path
  that cannot be taken against the current directory (it holds a NUL byte, or
  ``os.getcwd()`` gives no full path, as when the current directory is gone) is
  returned in its ``~`` form, which callers refuse as a ``~`` that cannot be
  expanded.
  """
  if has_unexpanded_tilde(raw):
    return None
  pure = PureWindowsPath if _windows_rules() else PurePosixPath
  shortened = os.fspath(pure(raw))
  if not has_unexpanded_tilde(shortened):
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


def _stored_path_text(
    raw: str, expanded: str | os.PathLike[str], *tail: str
) -> str:
  """The text kept for configured dir ``raw`` (plus ``tail``) once expanded.

  A ``./~`` dir that could not be taken against the current directory expands
  to a ``~`` path; it is kept as given instead, so that whoever reads it later
  never expands that ``~`` into a home directory.
  """
  if raw and has_unexpanded_tilde(expanded) and not has_unexpanded_tilde(raw):
    return os.path.join(raw, *tail)
  return str(Path(expanded).joinpath(*tail))


def _is_relative_dir(raw: str) -> bool:
  """Whether configured dir ``raw`` depends on the current directory.

  Hooks run in the plugin's install directory and commands anywhere, so each
  would take such a dir as another one. ``./~name`` is relative too. A ``~``
  path is not: it is in a home directory, or refused where it is used when
  its ``~`` cannot be expanded.
  """
  return not has_unexpanded_tilde(raw) and not Path(raw).is_absolute()


def _expand_tilde_user(cleaned: str, env_map: Mapping[str, str]) -> Path:
  """Expands ``~user``, or returns it unexpanded when it cannot be resolved.

  On Windows only the current user's name expands (see
  _windows_user_names()); another account's profile is never guessed.
  """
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
  if _windows_rules():
    # Only the current user's name expands, to the same home as ~ itself.
    if target_user.casefold() in _windows_user_names(env_map):
      user_dir = _home_dir(env_map)
  else:
    try:
      expanded_user = Path(user_prefix).expanduser()
    except (RuntimeError, KeyError, OSError):
      return Path(cleaned)
    if not has_unexpanded_tilde(expanded_user) and expanded_user.is_absolute():
      user_dir = expanded_user

  if user_dir is None:
    return Path(cleaned)
  suffix = rest.lstrip("/\\")
  if not suffix:
    return user_dir
  # Neutralize Windows drive prefixes (e.g. ~user//D:cfg.json) so Path / suffix
  # stays under user_dir instead of jumping to another drive.
  return user_dir / f"./{suffix}"


def expand_home_path(
    raw: str, env: Mapping[str, str] | None = None
) -> Path:
  """Expands ``~`` / ``~/`` / ``~\\`` using ``env``.

  Tilde-prefixed inputs are stripped and collapsed so ``~//`` and ``~\\\\``
  match ``~/``; non-tilde inputs are preserved unstripped, except that
  ``./~name`` is taken against the current directory (see _dot_tilde_path()).
  Never raises ``RuntimeError`` for unresolvable ``~user`` prefixes or missing
  ``HOME``.
  """
  anchored = _dot_tilde_path(raw)
  if anchored is not None:
    return Path(anchored)
  env_map = _get_env_map(env)
  cleaned = raw.strip()
  if cleaned == "~":
    home_dir = _home_dir(env_map)
    return home_dir if home_dir is not None else Path(cleaned)
  if cleaned.startswith("~/") or cleaned.startswith("~\\"):
    home_dir = _home_dir(env_map)
    if home_dir is None:
      return Path(cleaned)
    suffix = cleaned[2:].lstrip("/\\")
    if not suffix:
      return home_dir
    # Neutralize Windows drive prefixes (e.g. ~//D:cfg.json) so Path / suffix
    # stays under home instead of jumping to another drive.
    return home_dir / f"./{suffix}"
  if cleaned.startswith("~"):
    return _expand_tilde_user(cleaned, env_map)
  return Path(raw)


def _expand_path(raw: str, env: Mapping[str, str]) -> Path:
  return expand_home_path(raw, env)


def _default_uid_suffix(env: Mapping[str, str]) -> str:
  geteuid = getattr(os, "geteuid", None)
  if geteuid is not None:
    return str(geteuid())
  user = (
      (env.get("USER") or "").strip()
      or (env.get("USERNAME") or "").strip()
  )
  if not user:
    try:
      user = getpass.getuser()
    except Exception:
      user = "user"
  cleaned = _AGY_PROJECT_BAD_RE.sub("-", user).strip("-")
  return cleaned or "user"


_WINDOWS_TEMP_FALLBACK = r"C:\Windows\Temp"


def _env_text(env: Mapping[str, str], name: str) -> str:
  """env[name] without surrounding whitespace, or "" when unset or blank.

  Windows environment names are case-insensitive, and a copy of os.environ
  there holds them in upper case, so on Windows a name missing as given is
  looked up in any case.
  """
  value = env.get(name)
  if value is None and os.name == "nt":
    folded = name.upper()
    value = next(
        (v for k, v in env.items() if str(k).upper() == folded), None
    )
  return value.strip() if isinstance(value, str) else ""


def _is_full_path(path: str) -> bool:
  """Whether a Windows path is absolute and names its drive or UNC share.

  A rooted path without a drive, such as \\Temp, is relative to the current
  drive, and os.path.isabs() calls it absolute before Python 3.13. A path
  with a NUL character in it is never usable.
  """
  if not path or "\x00" in path or not os.path.isabs(path):
    return False
  return bool(os.path.splitdrive(path)[0])


def _windows_profile_dir(env: Mapping[str, str]) -> str:
  """The user profile dir that env names, or "" if none is a full path.

  USERPROFILE, else HOMEDRIVE plus HOMEPATH, else HOME. Never reads
  os.environ, as os.path.expanduser() does.
  """
  drive, path = _env_text(env, "HOMEDRIVE"), _env_text(env, "HOMEPATH")
  for value in (
      _env_text(env, "USERPROFILE"),
      drive + path if drive and path else "",
      _env_text(env, "HOME"),
  ):
    if _is_full_path(value):
      return value
  return ""


def _windows_local_app_data(env: Mapping[str, str]) -> str:
  """The local app data dir that env names, or "" if it is not a full path.

  A value of ~, or one starting with ~\\ or ~/, is taken to be in the profile
  that _windows_profile_dir() finds; ~user is not expanded.
  """
  local = _env_text(env, "LOCALAPPDATA")
  if local.startswith("~"):
    rest, profile = local[1:], _windows_profile_dir(env)
    if not profile or rest[:1] not in ("", "\\", "/"):
      return ""
    tail = rest.lstrip("\\/")
    local = os.path.join(profile, tail) if tail else profile
  return local if _is_full_path(local) else ""


def _windows_temp_dirs(env: Mapping[str, str]) -> list[str]:
  """Where Windows keeps temp files, best first, found from env alone.

  The Temp folder of the local app data dir, of the user profile, and of the
  Windows dir (SystemRoot, then WINDIR), then C:\\Windows\\Temp. A blank or
  relative value is skipped, so every entry is a full path.
  """
  found: list[str] = []
  local = _windows_local_app_data(env)
  if local:
    found.append(os.path.join(local, "Temp"))
  profile = _windows_profile_dir(env)
  if profile:
    found.append(os.path.join(profile, "AppData", "Local", "Temp"))
  for name in ("SystemRoot", "WINDIR"):
    root = _env_text(env, name)
    if _is_full_path(root):
      found.append(os.path.join(root, "Temp"))
  found.append(_WINDOWS_TEMP_FALLBACK)
  return found


def _system_temp_dir(env: Mapping[str, str]) -> str:
  """The system temp dir, found without calling tempfile.gettempdir().

  The first gettempdir() call in a process creates and deletes a file to test
  each candidate dir, and read-only commands such as inspect and tail resolve
  the config too. Use the dir tempfile already picked, if any, else the usual
  default: the first of _windows_temp_dirs() on Windows, /tmp elsewhere.
  """
  cached = tempfile.tempdir
  if isinstance(cached, str) and cached:
    return cached
  if os.name == "nt":
    return _windows_temp_dirs(env)[0]
  return "/tmp"


def _safe_temp_dir(env: Mapping[str, str], *, probe: bool = True) -> Path:
  """Returns an OS temp directory, skipping unexpanded ``~`` temp env vars.

  A blank temp variable counts as unset. With ``probe=False`` the system temp
  dir comes from _system_temp_dir(), so tempfile.gettempdir() is never called.
  """
  skipped_tilde: set[str] = set()

  def _record_skipped(raw_val: str) -> None:
    if not raw_val:
      return
    skipped_tilde.add(raw_val)
    skipped_tilde.add(os.path.normpath(os.path.abspath(raw_val)))

  for key in ("TMPDIR", "TEMP", "TMP"):
    val = _env_text(env, key)
    if not val:
      continue
    if val.startswith("~"):
      _record_skipped(env.get(key) or "")
      _record_skipped(val)
    expanded = _expand_path(val, env)
    if not has_unexpanded_tilde(expanded):
      return expanded
    _record_skipped(os.fspath(expanded))

  # tempfile.gettempdir() reads these from os.environ, whatever env holds, and
  # takes a value starting with ~ as relative to the current directory, so such
  # a value rules out the probe. Without a probe, env alone picks the dir, and
  # a dir tempfile already took from such a value is still skipped.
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
  if not probe:
    sys_tmp = _system_temp_dir(env)
  elif not ambient_has_tilde:
    try:
      sys_tmp = tempfile.gettempdir()
    except OSError:
      sys_tmp = ""

  if sys_tmp and not has_unexpanded_tilde(sys_tmp):
    sys_candidates = {sys_tmp, os.path.normpath(os.path.abspath(sys_tmp))}
    try:
      sys_candidates.add(os.path.normpath(os.path.realpath(sys_tmp)))
    except OSError:
      pass
    if not (sys_candidates & skipped_tilde):
      return Path(sys_tmp)

  if os.name == "nt":
    # The Windows dir's Temp folder, as in _windows_temp_dirs(): SystemRoot,
    # then WINDIR, each taken only if it is a full path, so a blank or
    # relative SystemRoot never hides a full WINDIR.
    for name in ("SystemRoot", "WINDIR"):
      root = _env_text(env, name)
      if _is_full_path(root):
        return Path(root) / "Temp"
    return Path(_WINDOWS_TEMP_FALLBACK)
  return Path("/tmp")


def _default_base_data_dir(env: Mapping[str, str]) -> Path:
  plugin_data = (env.get("PLUGIN_DATA") or "").strip()
  if plugin_data:
    return _expand_path(plugin_data, env)
  # Never probe the temp dir here: see _system_temp_dir().
  temp_dir = _safe_temp_dir(env, probe=False)
  return temp_dir / f"bqaa-antigravity-{_default_uid_suffix(env)}"


def base_state_dir(env: Mapping[str, str] | None = None) -> str:
  """The state directory of an environment, whatever any config file says.

  ``state_dir`` in a config file or project rule can put state elsewhere, but
  not once that file cannot be read. What a later event must find even then,
  or in a workspace another rule is for, is kept here.
  """
  env_map = os.environ if env is None else env
  env_state = (env_map.get("BQAA_STATE_DIR") or "").strip()
  if env_state and not _is_relative_dir(env_state):
    return _stored_path_text(env_state, _expand_path(env_state, env_map))
  plugin_data = (env_map.get("PLUGIN_DATA") or "").strip()
  return _stored_path_text(
      plugin_data, _default_base_data_dir(env_map), "state"
  )


def _sanitize_agy_project(raw: str) -> str:
  cleaned = _AGY_PROJECT_BAD_RE.sub("-", raw.strip()).strip("-")
  if not cleaned:
    return "antigravity"
  return cleaned[:128]


def _parse_bool(value: Any) -> bool | None:
  if isinstance(value, bool):
    return value
  if isinstance(value, str):
    low = value.strip().lower()
    if low in _TRUTHY:
      return True
    if low in _FALSY:
      return False
  return None


def _parse_dry_run(value: Any) -> tuple[bool | None, bool]:
  """Parses dry_run, returning (parsed, malformed); non-empty unknown values fail closed."""
  if value is None:
    return None, False
  if isinstance(value, str) and not value.strip():
    return None, False
  parsed = _parse_bool(value)
  if parsed is not None:
    return parsed, False
  return True, True


# Ends each warning about an unrecognized enabled or BQAA_TRACE_ENABLED value;
# `doctor` looks for it.
_ENABLED_FAILS_CLOSED = "failing closed with enabled=false (expected true or false)"


def _parse_enabled(value: Any) -> tuple[bool | None, bool]:
  """Parses enabled, returning (parsed, malformed); non-empty unknown values count as false."""
  if value is None or (isinstance(value, str) and not value.strip()):
    return None, False
  parsed = _parse_bool(value)
  return parsed is True, parsed is None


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


_UNSIGNED_INT_RE = re.compile(r"^[0-9]+$")


def parse_partition_expiration_days(
    value: Any, *, allow_none: bool = True
) -> tuple[int | None, bool]:
  """Strictly validates partition_expiration_days.

  Returns ``(days, invalid)``. Valid values are integers (or digit strings)
  from ``MIN_PARTITION_EXPIRATION_DAYS`` to ``MAX_PARTITION_EXPIRATION_DAYS``;
  booleans, floats, out-of-range values, and malformed strings are rejected.
  """
  if value is None:
    return (None, False) if allow_none else (None, True)
  if isinstance(value, bool):
    return None, True
  if isinstance(value, int):
    if MIN_PARTITION_EXPIRATION_DAYS <= value <= MAX_PARTITION_EXPIRATION_DAYS:
      return value, False
    return None, True
  if isinstance(value, str):
    stripped = value.strip()
    if not stripped:
      return (None, False) if allow_none else (None, True)
    if len(stripped) > 10 or not _UNSIGNED_INT_RE.match(stripped):
      return None, True
    parsed = int(stripped)
    if MIN_PARTITION_EXPIRATION_DAYS <= parsed <= MAX_PARTITION_EXPIRATION_DAYS:
      return parsed, False
    return None, True
  return None, True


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


def _parse_tags(value: Any) -> dict[str, str] | None:
  if not isinstance(value, Mapping):
    return None
  out: dict[str, str] = {}
  for k, v in value.items():
    ks = str(k).strip()
    if not ks:
      continue
    out[ks[:64]] = str(v)[:256]
  return out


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


def _parse_command_with_status(value: Any) -> tuple[list[str] | None, bool]:
  if value is None:
    return None, False
  if isinstance(value, (list, tuple)):
    if not value:
      return None, False
    if not all(isinstance(item, str) for item in value):
      return None, True
    if not value[0].strip():
      return None, True
    return list(value), False
  if isinstance(value, str):
    if not value.strip():
      return None, False
    try:
      parts = shlex.split(_escape_unquoted_windows_paths(value))
    except ValueError:
      return None, True
    if not parts or not parts[0].strip():
      return None, True
    return parts, False
  return None, True


def _parse_command(value: Any) -> list[str] | None:
  parts, _ = _parse_command_with_status(value)
  return parts


# Ends each warning about an unrecognized privacy_mode; `doctor` looks for it.
_PRIVACY_MODE_FAILS_CLOSED = (
    "failing closed with privacy_mode=metadata_only (expected full or metadata_only)"
)


def _parse_privacy_mode(
    value: Any,
) -> tuple[Literal["full", "metadata_only"] | None, bool]:
  """Parses privacy_mode, returning (parsed, malformed); non-empty unknown values fail closed."""
  if value is None:
    return None, False
  if isinstance(value, str):
    low = value.strip().lower()
    if not low:
      return None, False
    if low == "full":
      return "full", False
    if low == "metadata_only":
      return "metadata_only", False
  return "metadata_only", True


def _parse_transport(value: Any) -> str | None:
  if not isinstance(value, str):
    return None
  low = value.strip().lower()
  return low if low in TRANSPORTS else None


def default_global_config_path(env: Mapping[str, str] | None = None) -> Path:
  """Returns the user-global BQAA config file path."""
  env_map = _get_env_map(env)
  override = (env_map.get("BQAA_CONFIG_PATH") or "").strip()
  if override:
    return _expand_path(override, env_map)
  home_dir = _home_dir(env_map)
  if home_dir is None:
    return Path("~") / ".gemini" / "config" / "bqaa.json"
  return home_dir / ".gemini" / "config" / "bqaa.json"


def _is_symlink_or_junction(path: Path) -> tuple[bool, str]:
  """Detects POSIX/Windows symlinks and Windows NTFS directory junctions."""
  if os.path.islink(path):
    return True, "symlink"
  isjunction = getattr(os.path, "isjunction", None)
  if callable(isjunction):
    try:
      if isjunction(path):
        return True, "Windows junction"
    except OSError:
      pass
  try:
    st = os.lstat(path)
  except OSError:
    st = None
  if st is not None:
    mount_tag = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)
    if getattr(st, "st_reparse_tag", 0) == mount_tag:
      return True, "Windows junction"
  return False, ""


def _open_nofollow_within(
    path: Path,
    *,
    workspace_root: Path | None = None,
    disable_on_error: bool = False,
) -> tuple[int | None, str | None]:
  """Opens `path` read-only, refusing symlink/junction leaf and interior directories."""
  action_prefix = (
      "Disabling telemetry due to" if disable_on_error else "Refusing"
  )
  symlink_prefix = (
      "Disabling telemetry due to symlink"
      if disable_on_error
      else "Refusing symlink"
  )
  non_reg_prefix = (
      "Disabling telemetry due to non-regular"
      if disable_on_error
      else "Refusing non-regular"
  )
  unreadable_prefix = (
      "Disabling telemetry due to unreadable config file"
      if disable_on_error
      else "Unable to read config file"
  )
  base_flags = (
      os.O_RDONLY
      | getattr(os, "O_BINARY", 0)
      | getattr(os, "O_CLOEXEC", 0)
  )
  leaf_flags = base_flags | getattr(os, "O_NONBLOCK", 0)
  nofollow = getattr(os, "O_NOFOLLOW", 0)
  odir = getattr(os, "O_DIRECTORY", 0)

  interior_dirs: list[Path] = []
  if workspace_root is not None:
    try:
      rel = path.relative_to(workspace_root)
    except ValueError:
      rel = None
    if rel is not None:
      cur = workspace_root
      for part in rel.parts[:-1]:
        cur = cur / part
        interior_dirs.append(cur)
  elif path.parent != path:
    interior_dirs.append(path.parent)

  for dpath in interior_dirs:
    is_link, kind = _is_symlink_or_junction(dpath)
    if is_link:
      return None, f"{action_prefix} {kind} config directory: {dpath.name}"

  is_leaf_link, leaf_kind = _is_symlink_or_junction(path)
  if is_leaf_link:
    return None, f"{action_prefix} {leaf_kind} config file: {path.name}"

  supports_dir_fd = (
      os.open in getattr(os, "supports_dir_fd", set())
      and bool(odir)
      and bool(nofollow)
      and bool(interior_dirs)
  )
  if supports_dir_fd:
    dir_fd: int | None = None
    try:
      if workspace_root is not None:
        dir_fd = os.open(workspace_root, base_flags | odir)
        for dpath in interior_dirs:
          try:
            next_fd = os.open(
                dpath.name, base_flags | odir | nofollow, dir_fd=dir_fd
            )
          except FileNotFoundError:
            return None, None
          except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EMLINK, errno.ENOTDIR):
              return None, f"{symlink_prefix} config directory: {dpath.name}"
            return (
                None,
                f"{unreadable_prefix} {path.name}: {exc.strerror or exc}",
            )
          os.close(dir_fd)
          dir_fd = next_fd
      else:
        parent = interior_dirs[0]
        try:
          dir_fd = os.open(parent, base_flags | odir | nofollow)
        except FileNotFoundError:
          return None, None
        except OSError as exc:
          if exc.errno in (errno.ELOOP, errno.EMLINK, errno.ENOTDIR):
            return None, f"{symlink_prefix} config directory: {parent.name}"
          return (
              None,
              f"{unreadable_prefix} {path.name}: {exc.strerror or exc}",
          )
      try:
        fd = os.open(path.name, leaf_flags | nofollow, dir_fd=dir_fd)
        return fd, None
      except FileNotFoundError:
        return None, None
      except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EMLINK):
          return None, f"{symlink_prefix} config file: {path.name}"
        return (
            None,
            f"{unreadable_prefix} {path.name}: {exc.strerror or exc}",
        )
    except FileNotFoundError:
      return None, None
    except OSError as exc:
      return (
          None,
          f"{unreadable_prefix} {path.name}: {exc.strerror or exc}",
      )
    finally:
      if dir_fd is not None:
        try:
          os.close(dir_fd)
        except OSError:
          pass

  if not supports_dir_fd and workspace_root is not None:
    ws_real = os.path.realpath(str(workspace_root))
    for check_path in (*interior_dirs, path):
      if os.path.lexists(check_path):
        cand_real = os.path.realpath(str(check_path))
        if not _is_path_within(cand_real, ws_real):
          return (
              None,
              f"{action_prefix} out-of-workspace config path: {check_path.name}",
          )

  try:
    fd = os.open(path, leaf_flags | nofollow)
    return fd, None
  except FileNotFoundError:
    return None, None
  except OSError as exc:
    if exc.errno in (errno.ELOOP, errno.EMLINK):
      return None, f"{symlink_prefix} config file: {path.name}"
    if isinstance(exc, PermissionError) or exc.errno in (
        errno.EACCES,
        errno.EISDIR,
    ):
      try:
        st = os.lstat(path)
      except OSError:
        st = None
      if st is not None:
        if stat.S_ISLNK(st.st_mode):
          return None, f"{symlink_prefix} config file: {path.name}"
        if not stat.S_ISREG(st.st_mode):
          return None, f"{non_reg_prefix} config file: {path.name}"
    return None, f"{unreadable_prefix} {path.name}: {exc.strerror or exc}"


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


def _read_json_dict(
    path: Path,
    *,
    reject_symlink: bool = False,
    workspace_root: Path | None = None,
    disable_on_error: bool = False,
) -> tuple[dict[str, Any] | None, str | None]:
  """Reads a JSON object from disk, optionally refusing symlinks.

  Returns (None, None) when the file does not exist. When symlinks are
  allowed, a path that is missing because it, or a folder above it, is a
  link to nothing is unreadable instead (see _crosses_broken_link).
  """
  action_prefix = (
      "Disabling telemetry due to" if disable_on_error else "Ignoring"
  )
  non_reg_prefix = (
      "Disabling telemetry due to non-regular"
      if disable_on_error
      else "Refusing non-regular"
  )
  unreadable_prefix = (
      "Disabling telemetry due to unreadable config file"
      if disable_on_error
      else "Unable to read config file"
  )
  fd: int | None = None
  if reject_symlink:
    fd, open_warn = _open_nofollow_within(
        path,
        workspace_root=workspace_root,
        disable_on_error=disable_on_error,
    )
    if fd is None:
      return None, open_warn
  else:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
      fd = os.open(path, flags)
    except FileNotFoundError:
      if _crosses_broken_link(path):
        # The hooks log this warning, and a file name set by the user may be
        # private, so only the standard one is named.
        name = path.name if path.name == "bqaa.json" else "(custom path)"
        return None, f"{unreadable_prefix} {name}: broken symlink"
      return None, None
    except OSError as exc:
      if isinstance(exc, PermissionError) or exc.errno in (
          errno.EACCES,
          errno.EISDIR,
      ):
        try:
          st = os.stat(path)
        except OSError:
          st = None
        if st is not None and not stat.S_ISREG(st.st_mode):
          return None, f"{non_reg_prefix} config file: {path.name}"
      return (
          None,
          f"{unreadable_prefix} {path.name}: {exc.strerror or exc}",
      )
  try:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
      return None, f"{non_reg_prefix} config file: {path.name}"
    if info.st_size > 1_048_576:
      return None, f"{action_prefix} oversized config file: {path.name}"
    handle = os.fdopen(fd, "r", encoding="utf-8")
    fd = None
    with handle:
      raw = handle.read()
  except Exception as exc:
    return None, f"{unreadable_prefix} {path.name}: {type(exc).__name__}"
  finally:
    if fd is not None:
      try:
        os.close(fd)
      except OSError:
        pass

  try:
    parsed = json.loads(raw)
  except (ValueError, RecursionError):
    return None, f"{action_prefix} invalid JSON in config file: {path.name}"
  if not isinstance(parsed, dict):
    return None, f"{action_prefix} non-object JSON in config file: {path.name}"
  return parsed, None


def load_global_config(
    config_path: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
  """Loads the user-global config dict, returning {} if missing or invalid."""
  env_map = _get_env_map(env)
  path = (
      _expand_path(str(config_path), env_map)
      if config_path is not None
      else default_global_config_path(env_map)
  )
  if has_unexpanded_tilde(path):
    return {}
  data, _ = _read_json_dict(path, reject_symlink=False)
  return data if data is not None else {}


def _named_state_dirs(
    layers: Iterable[Any], env_map: Mapping[str, str]
) -> list[str]:
  """The state directories ``layers`` of a global config name, each once.

  A relative one is left out, as resolve_config ignores it.
  """
  raw_dirs = [
      layer["state_dir"].strip()
      for layer in layers
      if isinstance(layer, Mapping)
      and isinstance(layer.get("state_dir"), str)
  ]
  return list(
      dict.fromkeys(
          _stored_path_text(raw, _expand_path(raw, env_map))
          for raw in raw_dirs
          if raw and not _is_relative_dir(raw)
      )
  )


def project_state_dirs(
    config_path: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> list[str]:
  """The state directories the project rules of the global config name."""
  env_map = _get_env_map(env)
  projects = load_global_config(config_path, env_map).get("projects")
  rules = projects.values() if isinstance(projects, Mapping) else ()
  return _named_state_dirs(rules, env_map)


def configured_state_dirs(
    config_path: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> list[str]:
  """Every state directory the global config names: defaults, then rules.

  An event finds what a turn left in one of them while it reads another
  one, as when the usual directory could not be used. Empty while the file
  cannot be read.
  """
  env_map = _get_env_map(env)
  data = load_global_config(config_path, env_map)
  projects = data.get("projects")
  rules = projects.values() if isinstance(projects, Mapping) else ()
  return _named_state_dirs([data.get("defaults"), *rules], env_map)


def save_global_config(
    data: Mapping[str, Any],
    config_path: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
  """Atomically saves the user-global config file with 0600 permissions."""
  env_map = _get_env_map(env)
  path = (
      _expand_path(str(config_path), env_map)
      if config_path is not None
      else default_global_config_path(env_map)
  )
  if has_unexpanded_tilde(path):
    raise RuntimeError(
        f"Cannot resolve home directory for global config path: {path}"
    )
  path.parent.mkdir(parents=True, exist_ok=True)
  payload = json.dumps(dict(data), indent=2, sort_keys=False) + "\n"

  tmp_name = f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
  tmp_path = path.parent / tmp_name
  flags = (
      os.O_WRONLY
      | getattr(os, "O_BINARY", 0)
      | os.O_CREAT
      | os.O_EXCL
      | getattr(os, "O_CLOEXEC", 0)
      | getattr(os, "O_NOFOLLOW", 0)
  )
  fd: int | None = os.open(tmp_path, flags, 0o600)
  try:
    handle = os.fdopen(fd, "w", encoding="utf-8")
    fd = None
    with handle:
      handle.write(payload)
      handle.flush()
      os.fsync(handle.fileno())
      if hasattr(os, "fchmod"):
        os.fchmod(handle.fileno(), 0o600)
    os.replace(tmp_path, path)
    if os.name == "posix":
      try:
        os.chmod(path, 0o600)
      except OSError:
        pass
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
  return path


def destination_key(cfg: ResolvedConfig) -> str:
  """Returns the deterministic per-destination spool directory name."""
  raw = f"{cfg.gcp_project}/{cfg.dataset}/{cfg.table}".encode("utf-8")
  return f"dest-{hashlib.sha256(raw).hexdigest()[:16]}"


def _normalize_path(raw: str, env: Mapping[str, str]) -> str:
  return os.path.normpath(os.path.abspath(str(_expand_path(raw, env))))


def _is_path_within(candidate: str, prefix: str) -> bool:
  try:
    return os.path.normcase(
        os.path.commonpath([candidate, prefix])
    ) == os.path.normcase(prefix)
  except ValueError:
    return False


def _path_parts_count(path_str: str) -> int:
  if os.path.sep == "\\":
    return len(PureWindowsPath(path_str).parts)
  return len(Path(path_str).parts)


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
  # If both rules matched in canonical space, canonical specificity decides.
  if best_lex[4]:
    return best_real[0], best_real[1], best_real[2]
  # If both rules matched in lexical space, lexical specificity decides.
  if best_real[3]:
    return best_lex[0], best_lex[1], best_lex[2]
  # Truly disjoint spaces (best_real matched only canonically, best_lex only lexically):
  # prefer the more restrictive / fail-closed policy, breaking equal ties to canonical target.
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


def _match_project_rule(
    projects: Mapping[str, Any],
    primary_workspace: str,
    env: Mapping[str, str],
    *,
    base_enabled: bool = False,
    base_dry_run: bool = False,
    base_privacy_mode: str = "full",
    base_gcp_project: str = "",
    base_workspace_override: bool = False,
    workspace_gcp_project: str = "",
) -> tuple[str, dict[str, Any]] | None:
  """Returns the (key, rule) of the most specific matching project rule.

  Rules are ranked by specificity in canonical (realpath) and lexical space. Rules
  that are equally specific name the same directory (for example `~/proj` and
  `/home/me/proj`, or a symlink and its target), so the more restrictive rule
  wins and an alias can never override an opt-out. A rule that leaves enabled,
  dry_run, or privacy_mode out is ranked by the value it inherits: the
  ``base_*`` arguments are the values resolved from the built-in values,
  defaults, and environment variables before any project rule applies
  (``base_enabled`` ignores BQAA_TRACE_ENABLED, and ``base_workspace_override``
  is the resolved allow_workspace_destination_override). BQAA_TRACE_ENABLED=true
  in ``env`` enables a rule that leaves enabled out once the rule, its base, or
  the workspace-local config names a project; ``workspace_gcp_project`` is the
  project a readable workspace-local config would supply (see
  ``_rule_restrictiveness``).
  Remaining ties prefer a rule that matched in both spaces (then, in canonical
  space, the deeper lexical spelling), then the normalized spelling, then the
  first key in sorted order, so the result never depends on dict insertion order.
  A key whose `~user` cannot be expanded names no directory and is skipped.
  """
  if not primary_workspace or not isinstance(projects, Mapping):
    return None
  ws_expanded = _expand_path(primary_workspace, env)
  if has_unexpanded_tilde(ws_expanded):
    return None
  ws_norm = os.path.normpath(os.path.abspath(str(ws_expanded)))
  ws_real = os.path.normpath(os.path.realpath(ws_norm))
  trace_enabled = (env.get("BQAA_TRACE_ENABLED") or "").strip().lower() in _TRUTHY

  best_real: tuple[str, str, dict[str, Any], bool, bool] | None = None
  best_real_rank: tuple[int, ...] = ()
  best_lex: tuple[str, str, dict[str, Any], bool, bool] | None = None
  best_lex_rank: tuple[int, ...] = ()

  for raw_prefix in sorted(k for k in projects if isinstance(k, str)):
    entry = projects[raw_prefix]
    if not raw_prefix.strip() or not isinstance(entry, dict):
      continue
    try:
      prefix_expanded = _expand_path(raw_prefix, env)
      if has_unexpanded_tilde(prefix_expanded):
        continue
      prefix_norm = os.path.normpath(os.path.abspath(str(prefix_expanded)))
      prefix_real = os.path.normpath(os.path.realpath(prefix_norm))
    except (OSError, RuntimeError, ValueError):
      continue
    matched_direct = _is_path_within(ws_norm, prefix_norm)
    matched_real = _is_path_within(ws_real, prefix_real)
    if not (matched_direct or matched_real):
      continue
    norm_case = os.path.normcase(prefix_norm)
    restrictiveness = _rule_restrictiveness(
        entry,
        base_enabled=base_enabled,
        base_dry_run=base_dry_run,
        base_privacy_mode=base_privacy_mode,
        base_gcp_project=base_gcp_project,
        trace_enabled=trace_enabled,
        base_workspace_override=base_workspace_override,
        workspace_gcp_project=workspace_gcp_project,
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
        best_real = (raw_prefix, prefix_norm, entry, matched_direct, matched_real)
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
        best_lex = (raw_prefix, prefix_norm, entry, matched_direct, matched_real)

  winner = _select_project_rule(
      best_real,
      best_lex,
      base_enabled=base_enabled,
      base_dry_run=base_dry_run,
      base_privacy_mode=base_privacy_mode,
      base_gcp_project=base_gcp_project,
      trace_enabled=trace_enabled,
      base_workspace_override=base_workspace_override,
      workspace_gcp_project=workspace_gcp_project,
  )
  if winner is not None:
    return winner[0], winner[2]
  return None


def _apply_data_dir(
    cfg: ResolvedConfig,
    key: Literal["spool_dir", "state_dir"],
    raw: str,
    env: Mapping[str, str],
    *,
    setting: str,
) -> bool:
  """Sets ``key`` to ``raw``, or ignores a relative ``raw`` with a warning.

  ``setting`` says where the value is. Returns whether it was set.
  """
  if _is_relative_dir(raw):
    warning = f"Ignored {setting}: expected an absolute path"
    cfg.warnings.append(warning)
    cfg.relative_dir_warnings.append(warning)
    return False
  setattr(cfg, key, _stored_path_text(raw, _expand_path(raw, env)))
  return True


def _apply_trusted_layer(
    cfg: ResolvedConfig,
    layer: Mapping[str, Any],
    env: Mapping[str, str],
    *,
    layer_label: str = "config",
) -> bool:
  """Applies a trusted global config layer. Returns True if enabled was set."""
  enabled_set = False
  for key in layer:
    if key not in GLOBAL_LAYER_KEYS:
      cfg.warnings.append(f"Ignored unknown key in {layer_label}: {key}")

  if "allow_workspace_destination_override" in layer:
    b = _parse_bool(layer["allow_workspace_destination_override"])
    if b is not None:
      cfg.allow_workspace_destination_override = b

  if "enabled" in layer:
    b, malformed = _parse_enabled(layer["enabled"])
    if malformed:
      cfg.warnings.append(
          f"Invalid enabled value in {layer_label}: {_ENABLED_FAILS_CLOSED}"
      )
    if b is not None:
      cfg.enabled = b
      enabled_set = True

  if "dry_run" in layer:
    b, malformed = _parse_dry_run(layer["dry_run"])
    if malformed:
      cfg.dry_run = True
      cfg.warnings.append(
          f"Invalid dry_run value in {layer_label}: failing closed with dry_run=true"
      )
    elif b is not None:
      cfg.dry_run = b

  if isinstance(layer.get("agy_project"), str) and layer["agy_project"].strip():
    cfg.agy_project = _sanitize_agy_project(layer["agy_project"])

  if isinstance(layer.get("gcp_project"), str):
    cfg.gcp_project = layer["gcp_project"].strip()

  if isinstance(layer.get("dataset"), str) and layer["dataset"].strip():
    cfg.dataset = layer["dataset"].strip()

  if isinstance(layer.get("table"), str) and layer["table"].strip():
    cfg.table = layer["table"].strip()

  if isinstance(layer.get("location"), str) and layer["location"].strip():
    cfg.location = layer["location"].strip()

  pm, pm_malformed = _parse_privacy_mode(layer.get("privacy_mode"))
  if pm_malformed:
    cfg.warnings.append(
        f"Invalid privacy_mode value in {layer_label}: {_PRIVACY_MODE_FAILS_CLOSED}"
    )
  if pm is not None:
    cfg.privacy_mode = pm

  if "tags" in layer:
    raw_tags = layer.get("tags")
    if raw_tags is not None:
      tags = _parse_tags(raw_tags)
      if tags is None:
        cfg.warnings.append(
            f"Ignored tags in {layer_label}: expected a JSON object"
        )
      elif tags:
        cfg.tags.update(tags)

  if "auto_create_table" in layer:
    b = _parse_bool(layer["auto_create_table"])
    if b is not None:
      cfg.auto_create_table = b

  if "partition_expiration_days" in layer:
    exp_days, exp_invalid = parse_partition_expiration_days(
        layer.get("partition_expiration_days"), allow_none=True
    )
    if exp_invalid:
      cfg.warnings.append(
          f"Ignored partition_expiration_days in {layer_label}: expected"
          f" integer in {MIN_PARTITION_EXPIRATION_DAYS}.."
          f"{MAX_PARTITION_EXPIRATION_DAYS} or null"
      )
    else:
      cfg.partition_expiration_days = exp_days

  if isinstance(layer.get("user_id"), str) and layer["user_id"].strip():
    cfg.user_id = layer["user_id"].strip()

  if "record_hostname" in layer:
    b = _parse_bool(layer["record_hostname"])
    if b is not None:
      cfg.record_hostname = b

  if "access_token_command" in layer:
    cmd, cmd_malformed = _parse_command_with_status(
        layer.get("access_token_command")
    )
    if cmd_malformed:
      cfg.access_token_command = []
      cfg.access_token_command_malformed = True
      cfg.warnings.append(
          f"Ignored access_token_command in {layer_label}: invalid shell quoting or type"
      )
    elif cmd is not None:
      cfg.access_token_command = cmd
      cfg.access_token_command_malformed = False

  if isinstance(layer.get("spool_dir"), str) and layer["spool_dir"].strip():
    if _apply_data_dir(
        cfg,
        "spool_dir",
        layer["spool_dir"].strip(),
        env,
        setting=f"spool_dir in {layer_label}",
    ):
      cfg.spool_dir_source = layer_label

  if isinstance(layer.get("state_dir"), str) and layer["state_dir"].strip():
    _apply_data_dir(
        cfg,
        "state_dir",
        layer["state_dir"].strip(),
        env,
        setting=f"state_dir in {layer_label}",
    )

  if isinstance(layer.get("http_endpoint"), str):
    cleaned_ep = layer["http_endpoint"].strip().rstrip("/")
    if cleaned_ep:
      cfg.http_endpoint = cleaned_ep

  val = _parse_int(layer.get("batch_size"), minimum=1, maximum=5000)
  if val is not None:
    cfg.batch_size = val

  val = _parse_int(
      layer.get("max_batch_bytes"), minimum=4096, maximum=10 * 1024 * 1024
  )
  if val is not None:
    cfg.max_batch_bytes = val

  val = _parse_int(
      layer.get("max_row_bytes"), minimum=1024, maximum=10 * 1024 * 1024
  )
  if val is not None:
    cfg.max_row_bytes = val

  val = _parse_int(layer.get("max_retry_age_s"), minimum=60, maximum=7 * 86_400)
  if val is not None:
    cfg.max_retry_age_s = val

  fval = _parse_float(layer.get("http_timeout_s"), minimum=0.1, maximum=300.0)
  if fval is not None:
    cfg.http_timeout_s = fval

  if "transport" in layer:
    transport = _parse_transport(layer["transport"])
    if transport is None:
      cfg.warnings.append(
          f"Ignored transport in {layer_label}: expected insert_all or load_job"
      )
    elif transport == "load_job" and not _HAS_EXCLUSIVE_LOCK:
      cfg.transport = "insert_all"
      cfg.warnings.append(
          f"Ignored transport load_job in {layer_label}: it needs fcntl"
          " (POSIX); using insert_all"
      )
    else:
      cfg.transport = transport

  val = _parse_int(
      layer.get("load_job_interval_s"),
      minimum=MIN_LOAD_JOB_INTERVAL_S,
      maximum=MAX_LOAD_JOB_INTERVAL_S,
  )
  if val is not None:
    cfg.load_job_interval_s = val

  val = _parse_int(
      layer.get("load_job_max_bytes"),
      minimum=MIN_LOAD_JOB_MAX_BYTES,
      maximum=HARD_LOAD_JOB_MAX_BYTES,
  )
  if val is not None:
    cfg.load_job_max_bytes = val

  if isinstance(layer.get("load_job_project"), str):
    cfg.load_job_project = layer["load_job_project"].strip()

  return enabled_set


def _apply_workspace_layer(
    cfg: ResolvedConfig,
    layer: Mapping[str, Any],
    *,
    env_trace_true: bool = False,
    enabled_overridden_by_project: bool = False,
) -> bool:
  """Applies a workspace-local config layer under safe-by-default tighten-only guards."""
  enabled_opted_out = False

  # First pass: apply safe non-enabled keys (including destination keys only if opted in).
  for key, value in layer.items():
    if key in WORKSPACE_FORBIDDEN_KEYS or key not in WORKSPACE_ALLOWED_KEYS:
      cfg.warnings.append(f"Ignored disallowed workspace-local key: {key}")
      continue
    if (
        key in WORKSPACE_DESTINATION_KEYS
        and not cfg.allow_workspace_destination_override
    ):
      cfg.warnings.append(
          f"Ignored workspace-local destination override key: {key}"
      )
      continue
    if key == "enabled":
      continue
    if key == "dry_run":
      b, malformed = _parse_dry_run(value)
      if malformed:
        cfg.dry_run = True
        cfg.warnings.append(
            "Invalid workspace-local dry_run value: failing closed with dry_run=true"
        )
      elif b is True:
        cfg.dry_run = True
      elif b is False and cfg.dry_run:
        cfg.warnings.append(
            "Ignored workspace-local dry_run=false: workspace config is tighten-only"
        )
    elif key == "agy_project" and isinstance(value, str) and value.strip():
      cfg.agy_project = _sanitize_agy_project(value)
    elif key == "gcp_project" and isinstance(value, str):
      cfg.gcp_project = value.strip()
    elif key == "dataset" and isinstance(value, str) and value.strip():
      cfg.dataset = value.strip()
    elif key == "table" and isinstance(value, str) and value.strip():
      cfg.table = value.strip()
    elif key == "location" and isinstance(value, str) and value.strip():
      cfg.location = value.strip()
    elif key == "privacy_mode":
      pm, malformed = _parse_privacy_mode(value)
      if malformed:
        cfg.warnings.append(
            f"Invalid workspace-local privacy_mode value: {_PRIVACY_MODE_FAILS_CLOSED}"
        )
      if pm == "metadata_only":
        cfg.privacy_mode = "metadata_only"
      elif pm == "full" and cfg.privacy_mode == "metadata_only":
        cfg.warnings.append(
            "Ignored workspace-local privacy_mode=full: cannot weaken metadata_only"
        )
    elif key == "tags":
      if value is not None:
        parsed_tags = _parse_tags(value)
        if parsed_tags is None:
          cfg.warnings.append(
              "Ignored tags in workspace-local config: expected a JSON object"
          )
        elif parsed_tags:
          cfg.tags.update(parsed_tags)
    elif key == "auto_create_table":
      b = _parse_bool(value)
      if b is not None:
        cfg.auto_create_table = b

  # If trusted env requested BQAA_TRACE_ENABLED=true and explicit opt-in
  # workspace destination keys completed gcp_project/dataset, enable before
  # checking workspace opt-out.
  if (
      env_trace_true
      and not enabled_overridden_by_project
      and not cfg.enabled
      and cfg.gcp_project
      and cfg.dataset
  ):
    cfg.enabled = True

  # Second pass: enforce opt-out-only semantics for workspace `enabled`.
  if "enabled" in layer:
    b, malformed = _parse_enabled(layer["enabled"])
    if malformed:
      cfg.warnings.append(
          f"Invalid workspace-local enabled value: {_ENABLED_FAILS_CLOSED}"
      )
    if b is False:
      cfg.workspace_opt_out = cfg.enabled
      cfg.enabled = False
      enabled_opted_out = True
    elif b is True and not cfg.enabled:
      cfg.warnings.append(
          "Ignored workspace-local enabled=true: workspace config may only opt out"
      )

  return enabled_opted_out


def _apply_trace_kill_switch(cfg: ResolvedConfig, *, malformed: bool) -> None:
  """Turns tracing off for BQAA_TRACE_ENABLED set to false or to an unknown value."""
  if malformed:
    cfg.warnings.append(f"Invalid BQAA_TRACE_ENABLED value: {_ENABLED_FAILS_CLOSED}")
  cfg.enabled = False
  cfg.source_chain.append("env:kill_switch")


def _workspace_candidate_present(candidate_path: Path, ws_root: Path) -> bool:
  """Returns True when a workspace policy exists or cannot be probed safely."""
  try:
    rel = candidate_path.relative_to(ws_root)
  except ValueError:
    rel = None
  if rel is not None and len(rel.parts) > 1:
    cur = ws_root
    for part in rel.parts[:-1]:
      cur = cur / part
      is_link, _ = _is_symlink_or_junction(cur)
      if is_link and not os.path.exists(cur):
        return True
  try:
    os.lstat(candidate_path)
    return True
  except (FileNotFoundError, NotADirectoryError):
    return False
  except OSError:
    return True


def _read_workspace_config(
    primary_workspace: str, env: Mapping[str, str]
) -> tuple[str, dict[str, Any] | None, str | None] | None:
  """Reads the first present workspace-local config file in candidate order.

  Returns None when no candidate is present, else ``(relative candidate, JSON
  object, warning)``, where the object is None when the file is refused or
  cannot be read safely as a JSON object (the workspace layer then fails
  closed). A workspace whose `~` cannot be expanded, or a ./~ workspace that
  cannot be taken against the current directory, names no directory, so it
  has no config file here (its `~` is never read as a relative path).
  """
  ws_root = _expand_path(primary_workspace, env)
  if has_unexpanded_tilde(ws_root):
    return None
  for rel_candidate in WORKSPACE_CONFIG_CANDIDATES:
    candidate_path = ws_root / rel_candidate
    if _workspace_candidate_present(candidate_path, ws_root):
      ws_cfg, ws_warn = _read_json_dict(
          candidate_path,
          reject_symlink=True,
          workspace_root=ws_root,
          disable_on_error=True,
      )
      return rel_candidate, ws_cfg, ws_warn
  return None


def _workspace_gcp_project(ws_cfg: Mapping[str, Any] | None) -> str:
  """Returns the non-blank gcp_project a workspace-local config sets, else ""."""
  if not isinstance(ws_cfg, Mapping):
    return ""
  value = ws_cfg.get("gcp_project")
  return value.strip() if isinstance(value, str) else ""


def resolve_config(
    workspace_paths: list[str] | None = None,
    cwd: str | None = None,
    env: Mapping[str, str] | None = None,
    config_path: str | None = None,
    *,
    global_config: Mapping[str, Any] | None = None,
) -> ResolvedConfig:
  """Resolves effective BQAA configuration using strict layered precedence.

  ``global_config``, when given, is the already-validated content of the
  user-global config file at ``config_path``; that file is then not read again.
  """
  env_map = _get_env_map(env)

  primary_workspace = ""
  if workspace_paths:
    for item in workspace_paths:
      if isinstance(item, str) and item.strip():
        primary_workspace = item.strip()
        break
  if not primary_workspace and isinstance(cwd, str) and cwd.strip():
    primary_workspace = cwd.strip()

  default_user = (
      (env_map.get("USER") or "").strip()
      or (env_map.get("USERNAME") or "").strip()
  )
  if not default_user:
    if env is None:
      try:
        default_user = getpass.getuser()
      except Exception:
        default_user = "local-user"
    else:
      default_user = "local-user"

  default_agy_project = "antigravity"
  if primary_workspace:
    expanded_ws = _expand_path(primary_workspace, env_map)
    base_name = expanded_ws.name or os.path.basename(
        str(expanded_ws).rstrip("/\\")
    )
    if base_name:
      default_agy_project = _sanitize_agy_project(base_name)

  # Layer 6: Built-in defaults (off by default). Defer resolving default data
  # root until after explicit config/env overrides so explicit spool_dir and
  # state_dir do not fail when the default temp root is unusable.
  cfg = ResolvedConfig(
      enabled=False,
      dry_run=False,
      agy_project=default_agy_project,
      gcp_project="",
      dataset=DEFAULT_DATASET,
      table=DEFAULT_TABLE,
      location=DEFAULT_LOCATION,
      privacy_mode="full",
      tags={},
      auto_create_table=True,
      user_id=default_user,
      record_hostname=False,
      access_token_command=list(DEFAULT_ACCESS_TOKEN_COMMAND),
      spool_dir="",
      state_dir="",
      source_chain=["defaults"],
      spool_dir_source="",
  )

  # Load user-global config file.
  gpath = (
      _expand_path(config_path, env_map)
      if config_path is not None
      else default_global_config_path(env_map)
  )
  raw_gpath = (
      config_path
      if config_path is not None
      else (env_map.get("BQAA_CONFIG_PATH") or "").strip()
  )
  cfg.config_path = _stored_path_text(raw_gpath, gpath)
  if global_config is not None:
    global_cfg = dict(global_config)
  elif has_unexpanded_tilde(gpath):
    global_cfg = {}
    cfg.global_refused = True
    cfg.warnings.append(
        f"Ignored unresolved home-relative global config path: {gpath}"
    )
  else:
    global_cfg, global_warn = _read_json_dict(gpath, reject_symlink=False)
    if global_warn:
      cfg.warnings.append(global_warn)
    if global_cfg is None:
      cfg.global_refused = bool(global_warn)
      global_cfg = {}

  enabled_overridden_by_project = False

  # Layer 5: Global config defaults & top-level lockdown flag.
  for key in global_cfg:
    if key not in GLOBAL_TOP_LEVEL_KEYS:
      cfg.warnings.append(f"Ignored unknown global config key: {key}")

  if "allow_workspace_destination_override" in global_cfg:
    b = _parse_bool(global_cfg["allow_workspace_destination_override"])
    if b is not None:
      cfg.allow_workspace_destination_override = b

  defaults_section = global_cfg.get("defaults")
  if isinstance(defaults_section, dict):
    _apply_trusted_layer(
        cfg, defaults_section, env_map, layer_label="global:defaults"
    )
    cfg.source_chain.append(f"global:defaults:{gpath}")

  # Layer 4: Environment variables (except emergency kill switch applied at Layer 1).
  env_applied = False
  env_trace, env_trace_malformed = _parse_enabled(env_map.get("BQAA_TRACE_ENABLED"))
  env_kill_switch = env_trace is False
  env_trace_true = env_trace is True

  for key in ("BQAA_PROJECT_ID", "GCP_PROJECT_ID", "GOOGLE_CLOUD_PROJECT"):
    val = (env_map.get(key) or "").strip()
    if val:
      cfg.gcp_project = val
      env_applied = True
      break

  for key in ("BQAA_DATASET", "BQ_DATASET"):
    val = (env_map.get(key) or "").strip()
    if val:
      cfg.dataset = val
      env_applied = True
      break

  for key in ("BQAA_TABLE", "BQ_TABLE"):
    val = (env_map.get(key) or "").strip()
    if val:
      cfg.table = val
      env_applied = True
      break

  for key in ("BQAA_LOCATION", "BQ_LOCATION"):
    val = (env_map.get(key) or "").strip()
    if val:
      cfg.location = val
      env_applied = True
      break

  if (env_map.get("BQAA_AGY_PROJECT") or "").strip():
    cfg.agy_project = _sanitize_agy_project(env_map["BQAA_AGY_PROJECT"])
    env_applied = True

  pm, pm_malformed = _parse_privacy_mode(env_map.get("BQAA_PRIVACY_MODE"))
  if pm_malformed:
    cfg.warnings.append(
        f"Invalid BQAA_PRIVACY_MODE value: {_PRIVACY_MODE_FAILS_CLOSED}"
    )
  if pm is not None:
    cfg.privacy_mode = pm
    env_applied = True

  if "BQAA_DRY_RUN" in env_map:
    b, malformed = _parse_dry_run(env_map["BQAA_DRY_RUN"])
    if malformed:
      cfg.dry_run = True
      cfg.warnings.append(
          "Invalid BQAA_DRY_RUN value: failing closed with dry_run=true"
      )
      env_applied = True
    elif b is not None:
      cfg.dry_run = b
      env_applied = True

  if "BQAA_AUTO_CREATE_TABLE" in env_map:
    b = _parse_bool(env_map["BQAA_AUTO_CREATE_TABLE"])
    if b is not None:
      cfg.auto_create_table = b
      env_applied = True

  if "BQAA_PARTITION_EXPIRATION_DAYS" in env_map:
    exp_days, exp_invalid = parse_partition_expiration_days(
        env_map["BQAA_PARTITION_EXPIRATION_DAYS"], allow_none=True
    )
    if exp_invalid:
      cfg.warnings.append(
          "Ignored BQAA_PARTITION_EXPIRATION_DAYS: expected integer in"
          f" {MIN_PARTITION_EXPIRATION_DAYS}..{MAX_PARTITION_EXPIRATION_DAYS}"
      )
    elif exp_days is not None:
      cfg.partition_expiration_days = exp_days
      env_applied = True

  if (env_map.get("BQAA_USER_ID") or "").strip():
    cfg.user_id = env_map["BQAA_USER_ID"].strip()
    env_applied = True

  if "BQAA_RECORD_HOSTNAME" in env_map:
    b = _parse_bool(env_map["BQAA_RECORD_HOSTNAME"])
    if b is not None:
      cfg.record_hostname = b
      env_applied = True

  if (env_map.get("BQAA_ACCESS_TOKEN_COMMAND") or "").strip():
    cmd, cmd_malformed = _parse_command_with_status(
        env_map["BQAA_ACCESS_TOKEN_COMMAND"]
    )
    if cmd_malformed:
      cfg.access_token_command = []
      cfg.access_token_command_malformed = True
      cfg.warnings.append(
          "Ignored BQAA_ACCESS_TOKEN_COMMAND: invalid shell quoting or type"
      )
      env_applied = True
    elif cmd is not None:
      cfg.access_token_command = cmd
      cfg.access_token_command_malformed = False
      env_applied = True

  env_spool = (env_map.get("BQAA_SPOOL_DIR") or "").strip()
  if env_spool and _apply_data_dir(
      cfg, "spool_dir", env_spool, env_map, setting="BQAA_SPOOL_DIR"
  ):
    cfg.spool_dir_source = "env"
    env_applied = True

  env_state = (env_map.get("BQAA_STATE_DIR") or "").strip()
  if env_state and _apply_data_dir(
      cfg, "state_dir", env_state, env_map, setting="BQAA_STATE_DIR"
  ):
    env_applied = True

  cleaned_ep = (env_map.get("BQAA_HTTP_ENDPOINT") or "").strip().rstrip("/")
  if cleaned_ep:
    cfg.http_endpoint = cleaned_ep
    env_applied = True

  for env_key, attr, lo, hi in (
      ("BQAA_BATCH_SIZE", "batch_size", 1, 5000),
      ("BQAA_MAX_BATCH_BYTES", "max_batch_bytes", 4096, 10 * 1024 * 1024),
      ("BQAA_MAX_ROW_BYTES", "max_row_bytes", 1024, 10 * 1024 * 1024),
      ("BQAA_MAX_RETRY_AGE_S", "max_retry_age_s", 60, 7 * 86_400),
      (
          "BQAA_LOAD_JOB_INTERVAL_S",
          "load_job_interval_s",
          MIN_LOAD_JOB_INTERVAL_S,
          MAX_LOAD_JOB_INTERVAL_S,
      ),
      (
          "BQAA_LOAD_JOB_MAX_BYTES",
          "load_job_max_bytes",
          MIN_LOAD_JOB_MAX_BYTES,
          HARD_LOAD_JOB_MAX_BYTES,
      ),
  ):
    if env_key in env_map:
      iv = _parse_int(env_map[env_key], minimum=lo, maximum=hi)
      if iv is not None:
        setattr(cfg, attr, iv)
        env_applied = True

  if "BQAA_HTTP_TIMEOUT_S" in env_map:
    fv = _parse_float(env_map["BQAA_HTTP_TIMEOUT_S"], minimum=0.1, maximum=300.0)
    if fv is not None:
      cfg.http_timeout_s = fv
      env_applied = True

  if (env_map.get("BQAA_TRANSPORT") or "").strip():
    transport = _parse_transport(env_map["BQAA_TRANSPORT"])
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
      env_applied = True
    else:
      cfg.transport = transport
      env_applied = True

  if "BQAA_LOAD_JOB_PROJECT" in env_map:
    cfg.load_job_project = (env_map["BQAA_LOAD_JOB_PROJECT"] or "").strip()
    env_applied = True

  if env_trace_true:
    env_applied = True

  if env_applied:
    cfg.source_chain.append("env")

  # Layer 2 is read once, here, because the project a readable workspace config
  # supplies can enable a project rule that leaves enabled out, and so decides how
  # tied rules rank. It is applied below, after the project rule. A workspace
  # whose `~` cannot be expanded names no directory, so nothing is read for it.
  ws_root = _expand_path(primary_workspace, env_map) if primary_workspace else None
  ws_unresolved = ws_root is not None and has_unexpanded_tilde(ws_root)
  workspace_found = (
      _read_workspace_config(primary_workspace, env_map)
      if primary_workspace and not ws_unresolved
      else None
  )

  # Layer 3: Global config "projects" longest matching prefix. Rules that tie are
  # ranked by what they resolve to on top of the layers applied so far.
  projects_section = global_cfg.get("projects")
  if isinstance(projects_section, Mapping) and primary_workspace:
    matched = _match_project_rule(
        projects_section,
        primary_workspace,
        env_map,
        base_enabled=cfg.enabled,
        base_dry_run=cfg.dry_run,
        base_privacy_mode=cfg.privacy_mode,
        base_gcp_project=cfg.gcp_project,
        base_workspace_override=cfg.allow_workspace_destination_override,
        workspace_gcp_project=_workspace_gcp_project(
            workspace_found[1] if workspace_found is not None else None
        ),
    )
    if matched is not None:
      matched_prefix, proj_cfg = matched
      if _apply_trusted_layer(
          cfg, proj_cfg, env_map, layer_label="global:project"
      ):
        enabled_overridden_by_project = True
      cfg.source_chain.append(f"global:project:{matched_prefix}")

  # Apply trusted env BQAA_TRACE_ENABLED=true before workspace-local narrowing,
  # but never past a global config that cannot be read: it may opt out.
  env_may_enable = env_trace_true and not cfg.global_refused
  if env_may_enable and not enabled_overridden_by_project:
    if cfg.gcp_project and cfg.dataset:
      cfg.enabled = True

  # Layer 2: Workspace-local config (first existing file in strict order).
  readable: tuple[str, bool] | None = None
  if ws_unresolved:
    # Fail closed: the workspace policy cannot be found, so it may be an opt-out.
    cfg.enabled = False
    cfg.privacy_mode = "metadata_only"
    cfg.dry_run = True
    cfg.warnings.append(
        f"Disabled telemetry for workspace: unresolved home path {ws_root}"
    )
    cfg.source_chain.append("workspace:unresolved:disabled")
  elif workspace_found is not None:
    rel_candidate, ws_cfg, ws_warn = workspace_found
    if ws_warn:
      cfg.warnings.append(ws_warn)
    if ws_cfg is not None:
      cfg.workspace_enabled_false = _apply_workspace_layer(
          cfg,
          ws_cfg,
          env_trace_true=env_may_enable,
          enabled_overridden_by_project=enabled_overridden_by_project,
      )
      cfg.source_chain.append(f"workspace:{rel_candidate}")
    else:
      # Fail closed when an existing workspace policy cannot be read safely
      # so an opted-out or restricted workspace never reverts to full capture.
      # What the layers before it set is kept for the hooks (see
      # readable_dry_run), with tracing they left off kept as metadata_only.
      readable = (
          "metadata_only"
          if not cfg.enabled and not cfg.global_refused
          else cfg.privacy_mode,
          cfg.dry_run,
      )
      cfg.enabled = False
      cfg.privacy_mode = "metadata_only"
      cfg.dry_run = True
      cfg.refused = True
      cfg.warnings.append(
          "Disabled telemetry for workspace: unreadable or refused workspace"
          f" config {rel_candidate}"
      )
      cfg.source_chain.append(f"workspace:{rel_candidate}:disabled")

  # A global config that cannot be read may opt this workspace out or limit
  # it, so tracing stays off, metadata_only and dry-run, until it can be read.
  # What the readable layers set is kept for the hooks (see readable_dry_run).
  if readable is None:
    readable = (cfg.privacy_mode, cfg.dry_run)
  cfg.readable_privacy_mode, cfg.readable_dry_run = readable
  if cfg.global_refused:
    cfg.enabled = False
    cfg.privacy_mode = "metadata_only"
    cfg.dry_run = True
    cfg.warnings.append(
        "Disabled telemetry: the global config cannot be read safely"
    )

  # Layer 1: Emergency kill switch unconditionally disables telemetry.
  if env_kill_switch:
    _apply_trace_kill_switch(cfg, malformed=env_trace_malformed)

  if not cfg.spool_dir or not cfg.state_dir:
    base_data = _default_base_data_dir(env_map)
    plugin_data = (env_map.get("PLUGIN_DATA") or "").strip()
    if not cfg.spool_dir:
      cfg.spool_dir = _stored_path_text(plugin_data, base_data, "spool")
      cfg.spool_dir_source = "plugin_data" if plugin_data else "tmpdir"
    if not cfg.state_dir:
      cfg.state_dir = base_state_dir(env_map)

  return cfg


def routing_configs(
    global_config: Mapping[str, Any],
    *,
    env: Mapping[str, str] | None = None,
    config_path: str | None = None,
) -> list[ResolvedConfig]:
  """Returns the configs a workspace can resolve to under ``global_config``.

  The first is for a workspace that no project rule applies to. Then comes one
  per project rule, in sorted key order, as resolve_config gives it for a
  workspace that the rule applies to and that has no workspace-local config; keys
  that name no directory are skipped, as there. No workspace is read. A
  workspace-local config can change the destination (with
  allow_workspace_destination_override) but never http_endpoint or
  access_token_command, so these name every endpoint that rows queued under
  ``env`` can be meant for. ``global_config`` is the already-validated content of
  the global config file at ``config_path``. Costs two resolve_config passes
  without a workspace, plus one layer per rule.
  """
  env_map = _get_env_map(env)
  configs = [
      resolve_config(env=env_map, config_path=config_path, global_config=global_config)
  ]
  projects = global_config.get("projects")
  if not isinstance(projects, Mapping):
    return configs
  trace, trace_malformed = _parse_enabled(env_map.get("BQAA_TRACE_ENABLED"))
  # The layers under a project rule: resolve_config applies BQAA_TRACE_ENABLED
  # (to turn tracing on, or off as the kill switch) after the rule.
  under = configs[0]
  if "BQAA_TRACE_ENABLED" in env_map:
    under = resolve_config(
        env={k: v for k, v in env_map.items() if k != "BQAA_TRACE_ENABLED"},
        config_path=config_path,
        global_config=global_config,
    )
    if trace is True and "env" not in under.source_chain:
      under.source_chain.append("env")
  for raw_prefix in sorted(k for k in projects if isinstance(k, str)):
    entry = projects[raw_prefix]
    if not raw_prefix.strip() or not isinstance(entry, dict):
      continue
    try:
      prefix_expanded = _expand_path(raw_prefix, env_map)
      if has_unexpanded_tilde(prefix_expanded):
        continue
      os.path.realpath(os.path.abspath(str(prefix_expanded)))
    except (OSError, RuntimeError, ValueError):
      continue
    scoped = copy.deepcopy(under)
    enabled_set = _apply_trusted_layer(
        scoped, entry, env_map, layer_label="global:project"
    )
    scoped.source_chain.append(f"global:project:{raw_prefix}")
    if trace is True and not enabled_set and scoped.gcp_project and scoped.dataset:
      scoped.enabled = True
    if trace is False:
      _apply_trace_kill_switch(scoped, malformed=trace_malformed)
    configs.append(scoped)
  return configs
