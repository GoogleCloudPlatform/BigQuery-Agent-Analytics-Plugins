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
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import stat
import string
import time
import types
from typing import Any, Callable, Collection, Iterator, Mapping, Sequence
import uuid
import zlib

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
_MAX_LEFT_CALL_ATTEMPTS = 4
_MAX_EARLIER_CALL_ATTEMPTS = 4
_MAX_LLM_FALLBACK_LATENCIES = 32
_MAX_INT64 = (1 << 63) - 1
_MAX_PLANNER_STEPS = 64
_MAX_STEP_TOOL_META = 64
_MAX_PLANNER_TOOL_NAMES = 64
_MAX_RECENT_FALLBACKS = 16
_MAX_COMPLETED_EXEC_CALLS = 32
_MAX_STOP_RETRY_REPLIES = 8
_MAX_COMPLETED_TURN_CALLS = 16
_MAX_PRIOR_TRANSCRIPT_PATH_HASHES = 8
_MAX_PRIOR_TRANSCRIPT_OFFSETS = 16
_MAX_PRIOR_TX_META = 32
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


def _conv_digest(conversation_id: str) -> str:
  return hashlib.sha256(conversation_id.encode("utf-8")).hexdigest()[:24]


def _state_prefix(conversation_id: str) -> str:
  return f"conv-{_conv_digest(conversation_id)}"


def path_hash(path_str: str) -> str:
  """Returns a content-free short SHA-256 digest for a file path."""
  return hashlib.sha256(path_str.encode("utf-8")).hexdigest()[:24] if path_str else ""


_LOWER_HEX_CHARS = frozenset("0123456789abcdef")


def _is_hex_hash(value: Any) -> bool:
  return (
      isinstance(value, str)
      and 1 <= len(value) <= 64
      and all(ch in _HEX_CHARS for ch in value)
  )


def _is_valid_event_id(value: Any) -> bool:
  return (
      isinstance(value, str)
      and len(value) == 32
      and all(ch in _LOWER_HEX_CHARS for ch in value)
  )


_ALLOWED_PRIVACY_MODES = frozenset({"full", "metadata_only"})


def _sanitize_privacy_mode(raw: Any) -> str | None:
  if not isinstance(raw, str):
    return None
  cleaned = raw.strip().lower()
  return cleaned if cleaned in _ALLOWED_PRIVACY_MODES else None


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
      "turn_active": False,
      "turn_awaiting_user_input": False,
      "turn_seen_user_input": False,
      "turn_post_undrained": False,
      "prior_turn_clean_drain": False,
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
      "turn_execution_num": None,
      "pre_inv_step_baseline": 0,
      "fallback_seq": 0,
      "current_call_index": None,
      "pending_llm_call_indices": [],
      "prior_turn_pending_call_indices": [],
      "prior_turn_cut_call_indices": [],
      "llm_call_bounds": {},
      "llm_call_start_ms": {},
      "llm_call_identity": {},
      "llm_call_attempts": [],
      "llm_call_latencies": {},
      "llm_fallback_latencies": [],
      "llm_call_errors": [],
      "llm_error_replies": [],
      "held_report": None,
      "pending_unindexed_empty_calls": 0,
      "textless_report_bounds": None,
      "textless_report": None,
      "unindexed_post_latched": False,
      "tool_since_last_post": False,
      "tool_planner_floor": 0,
      "unplaced_tool_runs": 0,
      "emitted_planner_call_indices": [],
      "emitted_planner_step_calls": {},
      "emitted_planner_step_records": {},
      "recent_fallbacks": [],
      "completed_exec_calls": [],
      "last_turn_completed_calls": [],
      "last_stopped_turn": {},
      "stop_retry_replies": {},
      "stop_retry_destinations": {},
      "last_assistant_text": "",
      "last_assistant_text_bytes": 0,
      "last_assistant_text_truncated": False,
      "last_model": "",
      "open_tool_spans": {},
      "completed_tool_spans": {},
      "step_tool_meta": {},
      "pending_planner_tool_names": [],
      "transcript_offset": 0,
      "transcript_inode": 0,
      "transcript_prefix_digest": "",
      "transcript_path": "",
      "transcript_path_hash": "",
      "prior_transcript_path_hashes": [],
      "prior_transcript_offsets": {},
      "prior_tx_user_hashes": [],
      "prior_tx_exec_fps": [],
      "emitted_steps": [],
      "emitted_planner_steps": [],
      "awaiting_emitted_steps": [],
      "pending_hook_user_hashes": [],
      "pending_hook_turns": [],
      "transcript_emitted_user_hashes": [],
  }


_MAX_DECIMAL_DIGITS = 20
_EXEC_INV_SEP_RE = re.compile(r":inv-([0-9]{1,20})\|(.*)$")
_MAX_INV_ID_LEN = 512
_MAX_MODEL_TAG_LEN = 256


def _parse_pos_int64_str(token: Any) -> int | None:
  if (
      not isinstance(token, str)
      or not token
      or len(token) > _MAX_DECIMAL_DIGITS
      or not (token.isascii() and token.isdigit())
  ):
    return None
  val = int(token)
  if 0 < val <= _MAX_INT64:
    return val
  return None


def _parse_nonneg_int64_str(token: Any) -> int | None:
  if (
      not isinstance(token, str)
      or not token
      or len(token) > _MAX_DECIMAL_DIGITS
      or not (token.isascii() and token.isdigit())
  ):
    return None
  val = int(token)
  if 0 <= val <= _MAX_INT64:
    return val
  return None


def _split_inv_num(inv_id: Any) -> int | None:
  if not isinstance(inv_id, str) or ":inv-" not in inv_id:
    return None
  tail = inv_id.rsplit(":inv-", 1)[1]
  return _parse_pos_int64_str(tail)


def normalize_inv_id(value: Any, *, max_len: int = _MAX_INV_ID_LEN) -> str:
  """Returns a bounded invocation_id preserving its `:inv-<N>` suffix."""
  if not isinstance(value, str):
    return ""
  s = value.strip()
  if not s or len(s) <= max_len:
    return s
  inv_n = _split_inv_num(s)
  if inv_n is not None:
    suffix = f":inv-{inv_n}"
    head = s[: -len(suffix)]
    digest = hashlib.sha256(
        head.encode("utf-8", errors="replace")
    ).hexdigest()[:16]
    budget = max(0, max_len - len(suffix) - 17)
    if budget > 0:
      return f"{head[:budget]}~{digest}{suffix}"
    if len(digest) + len(suffix) <= max_len:
      return f"{digest}{suffix}"
    return hashlib.sha256(
        s.encode("utf-8", errors="replace")
    ).hexdigest()[:max_len]
  digest = hashlib.sha256(s.encode("utf-8", errors="replace")).hexdigest()[:16]
  budget = max(0, max_len - 17)
  return f"{s[:budget]}~{digest}" if budget > 0 else digest[:max_len]


def normalize_model_tag(
    value: Any, *, max_len: int = _MAX_MODEL_TAG_LEN
) -> str:
  """Returns a bounded model identifier preserving both prefix and suffix."""
  if not isinstance(value, str):
    return ""
  s = value.strip()
  if not s or len(s) <= max_len:
    return s
  digest = hashlib.sha256(s.encode("utf-8", errors="replace")).hexdigest()[:16]
  head_len = min(96, max(0, (max_len - 18) // 2))
  tail_len = max(0, max_len - head_len - 18)
  if tail_len > 0:
    return f"{s[:head_len]}~{digest}~{s[-tail_len:]}"
  budget = max(0, max_len - 17)
  return f"{s[:budget]}~{digest}" if budget > 0 else digest[:max_len]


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
      inv_n = _parse_pos_int64_str(inv_part)
      if inv_n is not None:
        return tail
  if "|" in entry:
    m = _EXEC_INV_SEP_RE.search(entry)
    if m:
      inv_n = _parse_pos_int64_str(m.group(1))
      if inv_n is not None:
        return f"inv-{inv_n}|{m.group(2)}"
  return entry


_STOP_RETRY_KEY_SUFFIX_RE = re.compile(
    r"inv-([0-9]{1,20}):exec-([0-9]{1,20})\Z"
)


def _scrub_stop_retry_key(key: str, conv_id: Any = None) -> str:
  if isinstance(conv_id, str) and conv_id:
    prefix = f"{conv_id}:inv-"
    if key.startswith(prefix):
      tail = key[len(conv_id) + 1 :]
      m_tail = _STOP_RETRY_KEY_SUFFIX_RE.fullmatch(tail)
      if m_tail:
        inv_n = _parse_pos_int64_str(m_tail.group(1))
        exec_n = _parse_nonneg_int64_str(m_tail.group(2))
        if inv_n is not None and exec_n is not None:
          return f"inv-{inv_n}:exec-{exec_n}"
  m = _STOP_RETRY_KEY_SUFFIX_RE.search(key)
  if m:
    prefix_end = m.start()
    if prefix_end == 0 or key[prefix_end - 1] == ":":
      inv_n = _parse_pos_int64_str(m.group(1))
      exec_n = _parse_nonneg_int64_str(m.group(2))
      if inv_n is not None and exec_n is not None:
        return f"inv-{inv_n}:exec-{exec_n}"
  return key


def _restore_stop_retry_key(key: str, conversation_id: str) -> str:
  if conversation_id and key.startswith("inv-"):
    m = _STOP_RETRY_KEY_SUFFIX_RE.fullmatch(key)
    if m:
      inv_n = _parse_pos_int64_str(m.group(1))
      exec_n = _parse_nonneg_int64_str(m.group(2))
      if inv_n is not None and exec_n is not None:
        norm_inv = normalize_inv_id(f"{conversation_id}:inv-{inv_n}")
        return f"{norm_inv}:exec-{exec_n}"
  return key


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
      u_m = entry.get("m")
      if isinstance(u_m, str) and u_m.strip():
        clean_unidx_entry["m"] = normalize_model_tag(u_m)
      for tk in ("in", "out", "th", "ca", "tc"):
        tv = entry.get(tk)
        if isinstance(tv, int) and not isinstance(tv, bool) and tv >= 0:
          clean_unidx_entry[tk] = tv
      clean_unidx.append(clean_unidx_entry)
  clean_lst: dict[str, Any] = {
      "i": normalize_inv_id(inv_id),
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
  if raw.get("ca") is True:
    clean_lst["ca"] = True
  if "up" in raw and isinstance(raw.get("up"), bool):
    clean_lst["up"] = bool(raw.get("up"))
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
  clean_cx = _sanitize_call_index_list(raw.get("cx"))
  if clean_cx:
    clean_lst["cx"] = clean_cx
  raw_et = raw.get("et")
  if isinstance(raw_et, int) and not isinstance(raw_et, bool) and raw_et > 0:
    clean_lst["et"] = raw_et
  return clean_lst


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
        if isinstance(step_idx, int) and not isinstance(step_idx, bool)
        else None
    )
    out[k[:128]] = {
        "span_id": str(span_id)[:64] if isinstance(span_id, str) else "",
        "started_ms": (
            started_ms
            if isinstance(started_ms, int)
            and not isinstance(started_ms, bool)
            and started_ms >= 0
            else 0
        ),
        "name": str(name)[:128] if isinstance(name, str) else "unknown",
        "step_idx": clean_step,
    }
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
        if isinstance(step_idx, int) and not isinstance(step_idx, bool)
        else None
    )
    entry: dict[str, Any] = {
        "span_id": str(span_id)[:64] if isinstance(span_id, str) else "",
        "completed_ms": (
            completed_ms
            if isinstance(completed_ms, int)
            and not isinstance(completed_ms, bool)
            and completed_ms >= 0
            else 0
        ),
        "name": str(name)[:128] if isinstance(name, str) else "unknown",
        "step_idx": clean_step,
    }
    for id_key, max_len in (
        ("trace_id", 64),
        ("invocation_id", _MAX_INV_ID_LEN),
        ("parent_span_id", 64),
    ):
      val = v.get(id_key)
      if isinstance(val, str) and val:
        entry[id_key] = (
            normalize_inv_id(val) if id_key == "invocation_id" else val[:max_len]
        )
    out[k[:128]] = entry
  return out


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
      clean["m"] = normalize_model_tag(raw_m)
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


def _sanitize_llm_call_int_map(
    raw: Any, *, min_value: int = 0
) -> dict[str, int]:
  if not isinstance(raw, dict):
    return {}
  out: dict[str, int] = {}
  for k, v in list(raw.items())[-_MAX_PENDING_LLM_CALLS:]:
    if (
        not isinstance(v, int)
        or isinstance(v, bool)
        or v < min_value
        or v > _MAX_INT64
    ):
      continue
    if k == "_":
      out["_"] = v
      continue
    if isinstance(k, bool):
      continue
    try:
      call_i = int(k)
    except (TypeError, ValueError):
      continue
    if call_i < 0:
      continue
    out[str(call_i)] = v
  return out


def _sanitize_llm_call_start_ms(raw: Any) -> dict[str, int]:
  return _sanitize_llm_call_int_map(raw, min_value=1)


def _sanitize_attempt_identity(item: dict[str, Any]) -> dict[str, Any]:
  """Keeps what is known of an attempt's model and execution ID and number."""
  entry: dict[str, Any] = {}
  model = normalize_model_tag(item.get("m"))
  if model:
    entry["m"] = model
  exec_id = item.get("x")
  if isinstance(exec_id, str) and exec_id:
    entry["x"] = exec_id[:128]
  exec_num = item.get("n")
  if (
      isinstance(exec_num, int)
      and not isinstance(exec_num, bool)
      and 0 <= exec_num <= _MAX_INT64
  ):
    entry["n"] = exec_num
  return entry


def _sanitize_left_call_attempts(raw: Any) -> list[dict[str, str]]:
  """Keeps the earlier attempts that a call's retry left, as {"m", "x"}.

  Each is the model and execution ID of an attempt, with absent fields
  unknown; an attempt with neither is dropped. The list keeps the last
  `_MAX_LEFT_CALL_ATTEMPTS` distinct ones.
  """
  if not isinstance(raw, list):
    return []
  out: list[dict[str, str]] = []
  for item in raw:
    if not isinstance(item, dict):
      continue
    entry = _sanitize_attempt_identity(item)
    entry.pop("n", None)
    if entry:
      if entry in out:
        out.remove(entry)
      out.append(entry)
  return out[-_MAX_LEFT_CALL_ATTEMPTS:]


def _sanitize_llm_error_replies(
    raw: Any, *, privacy_mode: str | None = None
) -> list[dict[str, Any]]:
  """Keeps the hook rows whose reply is a failed call's error alone.

  Each is {"i": invocation_id, "c": call number or -1 without one,
  "f": the signature of the error, "o": that of the reply, "eid": the row's
  event ID, "lat": the call's latency, absent if untimed}, in the order of the
  reports. The call's ERROR_MESSAGE takes it and links to that row, which is
  no reply of its own then. With "s" it marks a call whose planner step came
  and has its time, so that its message takes no row or time of another call.
  """
  if not isinstance(raw, list):
    return []
  meta_only = privacy_mode == "metadata_only"

  def _is_sig(value: Any) -> bool:
    return (
        isinstance(value, str)
        and 0 < len(value) <= 48
        and (not meta_only or value.startswith("bytes:"))
    )

  out: list[dict[str, Any]] = []
  for item in raw:
    if not isinstance(item, dict):
      continue
    norm_inv = normalize_inv_id(item.get("i"))
    call_num = item.get("c")
    if (
        not norm_inv
        or not isinstance(call_num, int)
        or isinstance(call_num, bool)
        or not -1 <= call_num <= _MAX_INT64
        or not _is_sig(item.get("f"))
        or not _is_sig(item.get("o"))
        or not _is_valid_event_id(item.get("eid"))
    ):
      continue
    entry: dict[str, Any] = {
        "i": norm_inv,
        "c": call_num,
        "f": item["f"],
        "o": item["o"],
        "eid": item["eid"],
    }
    lat = item.get("lat")
    if (
        isinstance(lat, int)
        and not isinstance(lat, bool)
        and 0 <= lat <= _MAX_INT64
    ):
      entry["lat"] = lat
    # Marks a row that a message took by its text alone: a Stop drops the
    # call then.
    if item.get("d") is True:
      entry["d"] = True
    # Marks the row of an earlier attempt whose call another attempt runs.
    if item.get("a") is True:
      entry["a"] = True
    if item.get("s") is True:
      entry["s"] = True
    out.append(entry)
  return out[-_MAX_LLM_FALLBACK_LATENCIES:]


def _sanitize_llm_call_attempts(
    raw: Any, *, privacy_mode: str | None = None
) -> list[dict[str, Any]]:
  """Keeps the earlier attempts that a report can still be of.

  Each is {"c": call number or -1 without one, "m": model,
  "x": execution_id, "n": execution_num}, with absent fields unknown, beside
  those that the call's identity holds under "l":

  - with "f", the signature of its report's reply ("" without one), and "e",
    that of its error: an attempt that reported. Only a report that repeats
    that one is of it. "p" marks one of an earlier turn, and "o" one without
    an execution whose reply came from the model that its call started with.
  - with "w": the attempt of an earlier turn, whose start another call took
    over. A report is of it only while that call's start is pending.
  - with neither: an attempt that a retry under another execution number
    left.
  """
  if not isinstance(raw, list):
    return []
  meta_only = privacy_mode == "metadata_only"
  out: list[dict[str, Any]] = []
  for item in raw:
    if not isinstance(item, dict):
      continue
    call_num = item.get("c")
    if (
        not isinstance(call_num, int)
        or isinstance(call_num, bool)
        or not -1 <= call_num <= _MAX_INT64
    ):
      continue
    entry: dict[str, Any] = {"c": call_num, **_sanitize_attempt_identity(item)}
    if len(entry) == 1:
      continue
    if "f" in item or "e" in item:
      sigs = {k: item.get(k, "") for k in ("f", "e")}
      if any(
          not isinstance(v, str)
          or len(v) > 48
          or (meta_only and v and not v.startswith("bytes:"))
          for v in sigs.values()
      ):
        continue
      entry.update(sigs)
      if item.get("p") is True:
        entry["p"] = True
      if item.get("o") is True and "m" in entry:
        entry["o"] = True
    elif item.get("w") is True:
      entry["w"] = True
    if entry in out:
      out.remove(entry)
    out.append(entry)
  return out[-_MAX_EARLIER_CALL_ATTEMPTS:]


def _is_call_number_key(key: Any) -> bool:
  """True for the key of a call with a call number, such as "3"."""
  return (
      isinstance(key, str)
      and 0 < len(key) <= 9
      and key.isascii()
      and key.isdigit()
      and str(int(key)) == key
  )


def _sanitize_llm_call_identity(
    raw: Any, starts: dict[str, int]
) -> dict[str, dict[str, Any]]:
  """Keeps the identity of each pending LLM call start in `starts`.

  An entry is {"t": start_ms, "m": model, "x": execution_id,
  "n": execution_num, "s": True once a tool ran since, "z": True for the
  start under "_" of the turn's first call, "b": the number of steps that
  the call under "_" started with}, with absent fields unknown. It
  is kept only while "t" equals the start it describes, so an older state
  file without identities, or an entry left behind by a changed start, reads
  as unknown.

  The entry of a call, with a call number or under "_" without one, can
  also hold "l", the earlier attempts of the call that a retry left (see
  `_sanitize_left_call_attempts`). Those outlast the start, so that a late
  report of such an attempt is still known after the retry's report ended
  the start: a call without a pending start keeps an entry of "l" only.
  """
  if not isinstance(raw, dict):
    return {}
  out: dict[str, dict[str, Any]] = {}
  for key, start in starts.items():
    item = raw.get(key)
    if not isinstance(item, dict):
      continue
    entry: dict[str, Any] = {}
    t = item.get("t")
    if isinstance(t, int) and not isinstance(t, bool) and t == start:
      entry = {"t": start, **_sanitize_attempt_identity(item)}
      # Marks a start that a tool ran after (see `_start_before_tool`).
      if item.get("s") is True:
        entry["s"] = True
      # Marks a start that a report came for which may be another attempt's.
      if item.get("k") is True:
        entry["k"] = True
      # Marks a start without a call number that no reply of its turn came
      # before: that of the turn's call 0.
      if key == "_" and item.get("z") is True:
        entry["z"] = True
      n_steps = item.get("b")
      if (
          key == "_"
          and isinstance(n_steps, int)
          and not isinstance(n_steps, bool)
          and 0 <= n_steps <= _MAX_INT64
      ):
        entry["b"] = n_steps
      if len(entry) == 1:
        entry = {}
    left = (
        _sanitize_left_call_attempts(item.get("l"))
        if key == "_" or _is_call_number_key(key)
        else []
    )
    if left:
      entry["l"] = left
    if entry:
      out[key] = entry
  for key, item in list(raw.items())[-_MAX_PENDING_LLM_CALLS:]:
    if len(out) >= _MAX_PENDING_LLM_CALLS:
      break
    if (
        key in starts
        or not (key == "_" or _is_call_number_key(key))
        or not isinstance(item, dict)
    ):
      continue
    left = _sanitize_left_call_attempts(item.get("l"))
    if left:
      out[key] = {"l": left}
  return out


def _sanitize_llm_call_latencies(raw: Any) -> dict[str, int]:
  return _sanitize_llm_call_int_map(raw, min_value=0)


MIN_TEXT_PREFIX = 16
TEXT_PREFIX_HASH_LEN = 12
_MAX_TEXT_PREFIXES = 64
_MAX_TEXT_MARKS = 32_768
# The marks of all pending records together: the newest ones keep theirs.
_MAX_ALL_TEXT_MARKS = 131_072
_TEXT_MARK_CHARS = string.ascii_letters + string.digits + "-_"


def text_prefix_lengths(length: int) -> list[int]:
  """Returns the lengths of the prefixes hashed of a text of `length`."""
  out: list[int] = []
  end = MIN_TEXT_PREFIX
  while end <= length and len(out) < _MAX_TEXT_PREFIXES - 1:
    out.append(end)
    end += end // 2
  return out


def _hash_text_prefix(text: str) -> str:
  digest = hashlib.sha256(text.encode("utf-8", errors="replace"))
  return digest.hexdigest()[:TEXT_PREFIX_HASH_LEN]


def _text_prefix_marks(text: str) -> str:
  """Returns two characters for each prefix of `text`, a check of its bytes.

  A text can be cut at any length, one between the hashed prefixes too.
  Without the text, these tell two texts apart that differ past the last of
  those, as every mark from there on depends on the difference. The text can
  be worked out from them, so they are kept only where it may be kept, and
  only while its turn runs (see `strip_text_extents`).
  """
  marks: list[str] = []
  check = 0
  for char in text[:_MAX_TEXT_MARKS]:
    check = zlib.crc32(char.encode("utf-8", errors="replace"), check)
    marks.append(_TEXT_MARK_CHARS[check >> 6 & 63])
    marks.append(_TEXT_MARK_CHARS[check & 63])
  return "".join(marks)


def text_extent(text: str, *, is_cut: bool, hashed: bool) -> list[Any] | None:
  """Returns what tells whether a cut copy is one of `text`, without its text.

  That is [length, is_cut, hashes, marks] of the redacted text, without a
  truncation marker: whether the text is a cut copy itself, the hashes of its
  prefixes at growing lengths, the last at its whole length, and the marks
  of each prefix (see `_text_prefix_marks`). Without `hashed`, as under
  metadata_only or once the turn ended, there are no hashes or marks. None for
  a short text, which no cut copy is told by.
  """
  if len(text) < MIN_TEXT_PREFIX:
    return None
  if not hashed:
    return [len(text), is_cut, []]
  return [
      len(text),
      is_cut,
      [
          _hash_text_prefix(text[:end])
          for end in (*text_prefix_lengths(len(text)), len(text))
      ],
      _text_prefix_marks(text),
  ]


def text_has_extent(
    text: str, ext: list[Any], *, is_cut: bool, hashed: bool
) -> bool:
  """True when `text` and the one that `ext` tells of differ by a cut alone.

  One of them is the other, or a cut copy of it: the whole of the shorter one
  is a prefix of the longer one. Without `hashed`, only the lengths tell.
  """
  length, ext_cut, hashes = ext[:3]
  if len(text) < MIN_TEXT_PREFIX or (
      len(text) != length and not (is_cut if len(text) < length else ext_cut)
  ):
    return False
  if not hashed:
    return True
  if not hashes:
    return False
  if len(text) >= length:
    return _hash_text_prefix(text[:length]) == hashes[-1]
  kept = text_prefix_lengths(len(text))
  if _hash_text_prefix(text[: kept[-1]]) != hashes[len(kept) - 1]:
    return False
  if kept[-1] == len(text):
    return True
  marks = ext[3] if len(ext) > 3 else ""
  # A text cut past the last mark that is kept cannot be told.
  return len(text) * 2 <= len(marks) and marks.startswith(
      _text_prefix_marks(text)
  )


def strip_text_extents(records: Any) -> None:
  """Leaves only the lengths in the extents of `records`, in place.

  A text can be worked out from its marks, and guessed piece by piece from the
  hashes of its prefixes. So both go once the turn ended, and none of them is
  in a replay checkpoint.
  """
  if not isinstance(records, list):
    return
  for rec in records:
    exts = rec.get("x") if isinstance(rec, dict) else None
    if not isinstance(exts, dict):
      continue
    for key, ext in list(exts.items()):
      if isinstance(ext, (list, tuple)) and len(ext) >= 2:
        exts[key] = [ext[0], ext[1], []]
      else:
        del exts[key]


def _sanitize_held_report(
    raw: Any, *, privacy_mode: str | None = None
) -> dict[str, Any] | None:
  """Keeps the row of a reply that waits for the running attempt's report.

  It is {"k": the key of that attempt's start, "row": the row, "rec": its
  entry for `llm_fallback_latencies`}. The row holds the reply as redacted
  for the table, so it is kept only while the turn runs, never in a replay
  checkpoint, and not under another privacy mode than its own.
  """
  if not isinstance(raw, dict):
    return None
  key, row = raw.get("k"), raw.get("row")
  recs = _sanitize_llm_fallback_latencies(
      [raw.get("rec")], privacy_mode=privacy_mode
  )
  if (
      not (key == "_" or _is_call_number_key(key))
      or len(recs) != 1
      or not isinstance(row, dict)
      or set(row) != set(schema_mod.AGENT_EVENTS_COLUMNS)
      or row["event_type"] != "LLM_RESPONSE"
      or not _is_valid_event_id(row["event_id"])
      or recs[0].get("eid") != row["event_id"]
  ):
    return None
  try:
    attrs = json.loads(str(row["attributes"]))
  except ValueError:
    return None
  if not isinstance(attrs, dict) or (
      privacy_mode == "metadata_only"
      and attrs.get("privacy_mode") != "metadata_only"
  ):
    return None
  return {"k": key, "row": row, "rec": recs[0]}


def _turn_runs(state: Mapping[str, Any]) -> bool:
  """True from a turn's first hook to its Stop.

  A report that no PreInvocation came before counts as such a hook too, but
  a late one after the Stop does not.
  """
  return bool(
      state.get("turn_active") is True
      or state.get("turn_preseeded") is True
      or (state.get("turn_had_post_inv") is True and not state.get("last_stopped_turn"))
  )


def _sanitize_text_extents(raw: Any, *, meta_only: bool) -> dict[str, list[Any]]:
  """Keeps a reply's valid extents (see `text_extent`), by field."""
  out: dict[str, list[Any]] = {}
  if not isinstance(raw, Mapping):
    return out
  for key in ("o", "k"):
    ext = raw.get(key)
    if (
        not isinstance(ext, (list, tuple))
        or len(ext) not in (3, 4)
        or not isinstance(ext[0], int)
        or isinstance(ext[0], bool)
        or not MIN_TEXT_PREFIX <= ext[0] <= _MAX_INT64
        or not isinstance(ext[1], bool)
        or not isinstance(ext[2], (list, tuple))
    ):
      continue
    hashes = [] if meta_only else list(ext[2])
    if hashes and (
        len(hashes) != len(text_prefix_lengths(ext[0])) + 1
        or not all(
            isinstance(h, str) and len(h) == TEXT_PREFIX_HASH_LEN
            for h in hashes
        )
    ):
      continue
    marks = ext[3] if len(ext) > 3 and hashes else ""
    if marks and (
        not isinstance(marks, str)
        or len(marks) != 2 * min(ext[0], _MAX_TEXT_MARKS)
        or not set(marks) <= set(_TEXT_MARK_CHARS)
    ):
      continue
    out[key] = [ext[0], ext[1], hashes, *([marks] if marks else [])]
  return out


def _sanitize_llm_fallback_latencies(
    raw: Any, *, privacy_mode: str | None = None
) -> list[dict[str, Any]]:
  if not isinstance(raw, list):
    return []
  meta_only = privacy_mode == "metadata_only"
  out: list[dict[str, Any]] = []
  for item in raw[-_MAX_LLM_FALLBACK_LATENCIES:]:
    if not isinstance(item, dict):
      continue
    inv_id = item.get("i")
    call_num = item.get("c")
    full_sig = item.get("f")
    lat = item.get("lat")
    if (
        not isinstance(inv_id, str)
        or not inv_id
        or not isinstance(call_num, int)
        or isinstance(call_num, bool)
        or call_num < -1
        or not isinstance(full_sig, str)
        or not (0 < len(full_sig) <= 48)
        or (meta_only and not full_sig.startswith("bytes:"))
        or (
            lat is not None
            and (
                not isinstance(lat, int)
                or isinstance(lat, bool)
                or lat < 0
                or lat > _MAX_INT64
            )
        )
    ):
      continue
    clean: dict[str, Any] = {
        "i": normalize_inv_id(inv_id),
        "c": call_num,
        "f": full_sig,
        "lat": lat,
    }
    raw_o = item.get("o")
    if (
        isinstance(raw_o, str)
        and 0 < len(raw_o) <= 48
        and (not meta_only or raw_o.startswith("bytes:"))
    ):
      clean["o"] = raw_o
    extents = _sanitize_text_extents(
        item.get("x"), meta_only=meta_only or full_sig.startswith("bytes:")
    )
    if extents:
      clean["x"] = extents
    raw_m = item.get("m")
    if isinstance(raw_m, str) and raw_m.strip():
      clean["m"] = normalize_model_tag(raw_m)
    if item.get("e") is True:
      clean["e"] = True
      # Marks the record of a failed call's partial reply: that reply's step
      # is no error step, and still takes it.
      if item.get("p") is True:
        clean["p"] = True
      # The signature of the failed call's error, which tells its report
      # from that of a call that failed with another error.
      raw_es = item.get("es")
      if (
          isinstance(raw_es, str)
          and 0 < len(raw_es) <= 48
          and (not meta_only or raw_es.startswith("bytes:"))
      ):
        clean["es"] = raw_es
    # Marks the record of a report whose row is an LLM_ERROR: the call failed
    # without a reply, and so did a step that repeats that report.
    if item.get("er") is True:
      clean["er"] = True
    if item.get("z") is True:
      # The reply of the last report of its turn, so far.
      clean["z"] = True
    # Marks the record of a call whose ERROR_MESSAGE came: only the step of
    # its partial reply can still take it.
    if item.get("r") is True:
      clean["r"] = True
    raw_eid = item.get("eid")
    if _is_valid_event_id(raw_eid):
      clean["eid"] = raw_eid
    out.append(clean)
  marks_left = _MAX_ALL_TEXT_MARKS
  for clean in reversed(out):
    for ext in clean.get("x", {}).values():
      if len(ext) > 3:
        marks_left -= len(ext[3]) // 2
        if marks_left < 0:
          del ext[3]
  return out


def _sanitize_llm_call_errors(
    raw: Any, *, privacy_mode: str | None = None
) -> list[dict[str, Any]]:
  """Keeps the valid notes of calls that failed without a reply."""
  if not isinstance(raw, list):
    return []
  meta_only = privacy_mode == "metadata_only"
  out: list[dict[str, Any]] = []
  for item in raw[-_MAX_PENDING_LLM_CALLS:]:
    if not isinstance(item, dict):
      continue
    norm_inv = normalize_inv_id(item.get("i"))
    call_num = item.get("c")
    err_sig = item.get("f")
    if (
        not norm_inv
        or not isinstance(call_num, int)
        or isinstance(call_num, bool)
        or call_num < 0
        or not isinstance(err_sig, str)
        or not (0 < len(err_sig) <= 48)
        or (meta_only and not err_sig.startswith("bytes:"))
    ):
      continue
    note: dict[str, Any] = {"i": norm_inv, "c": call_num, "f": err_sig}
    # Marks the note of a call that failed alike after an earlier call whose
    # message without a call index came.
    if item.get("s") is True:
      note["s"] = True
    # Marks the note of an earlier attempt whose call another attempt runs.
    if item.get("a") is True:
      note["a"] = True
    out.append(note)
  return out


def _sanitize_pending_unindexed_empty_calls(raw: Any) -> int:
  if isinstance(raw, int) and not isinstance(raw, bool) and raw > 0:
    return min(raw, _MAX_LLM_FALLBACK_LATENCIES)
  return 0


def _sanitize_textless_report_bounds(
    raw: Any, n_waiting: int
) -> list[int] | None:
  """Keeps the tool steps around the reply of a report without text fields.

  They are the last one before the report and the first one since, each -1
  when there is none. None unless a report waits for its step.
  """
  if (
      n_waiting <= 0
      or not isinstance(raw, (list, tuple))
      or len(raw) != 2
      or not all(
          isinstance(x, int) and not isinstance(x, bool) and -1 <= x <= _MAX_INT64
          for x in raw
      )
  ):
    return None
  return list(raw)


def _sanitize_textless_report(
    raw: Any, bounds: list[int] | None
) -> dict[str, Any] | None:
  """Keeps what is known of the last report that waits for its reply's step.

  It is {"t": the time of the report, "m": its model, "e": True when it gave
  an empty reply rather than left its text fields out, "u": the number of
  tools that began before it and whose steps are still unknown}. None without
  the bounds of that reply (see `_sanitize_textless_report_bounds`).
  """
  if bounds is None or not isinstance(raw, dict):
    return None
  out: dict[str, Any] = {}
  t = raw.get("t")
  if isinstance(t, int) and not isinstance(t, bool) and 0 < t <= _MAX_INT64:
    out["t"] = t
  model = normalize_model_tag(raw.get("m"))
  if model:
    out["m"] = model
  if raw.get("e") is True:
    out["e"] = True
  unplaced = _sanitize_unplaced_tool_runs(raw.get("u"))
  if unplaced:
    out["u"] = unplaced
  return out or None


def _sanitize_tool_planner_floor(raw: Any) -> int:
  if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0:
    return raw
  return 0


def _sanitize_unplaced_tool_runs(raw: Any) -> int:
  """Keeps the number of the turn's tools whose step no hook or batch told."""
  if isinstance(raw, int) and not isinstance(raw, bool) and raw > 0:
    return min(raw, _MAX_OPEN_TOOL_SPANS)
  return 0


def _sanitize_step_tool_meta(raw: Any) -> dict[str, dict[str, Any]]:
  if not isinstance(raw, dict):
    return {}
  out: dict[str, dict[str, Any]] = {}
  items = list(raw.items())[-_MAX_STEP_TOOL_META:]
  for k, v in items:
    if not isinstance(k, str) or not k or not isinstance(v, dict):
      continue
    entry: dict[str, Any] = {}
    if isinstance(v.get("tool_name"), str) and v["tool_name"]:
      entry["tool_name"] = v["tool_name"][:128]
    if isinstance(v.get("tool_call_id"), str) and v["tool_call_id"]:
      entry["tool_call_id"] = v["tool_call_id"][:128]
    if isinstance(v.get("span_id"), str) and v["span_id"]:
      entry["span_id"] = v["span_id"][:64]
    lat = v.get("latency_ms")
    if isinstance(lat, dict):
      clean_lat = {
          str(lk)[:32]: int(lv)
          for lk, lv in lat.items()
          if isinstance(lv, int) and not isinstance(lv, bool) and lv >= 0
      }
      if clean_lat:
        entry["latency_ms"] = clean_lat
    if entry:
      out[k[:32]] = entry
  return out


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
          "i": normalize_inv_id(inv_id),
          "t": trace_id,
          "s": span_id,
          "f": fp,
          "e": ev_id,
      }
      raw_x = item.get("x")
      if _is_hex_hash(raw_x):
        clean_fb["x"] = str(raw_x)
      # The hash of the error that a failed report gave.
      raw_es = item.get("es")
      if _is_hex_hash(raw_es):
        clean_fb["es"] = str(raw_es)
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
      raw_m = item.get("m")
      if isinstance(raw_m, str) and raw_m.strip():
        clean_fb["m"] = normalize_model_tag(raw_m)
      for tk in ("in", "out", "th", "ca", "tc", "lat"):
        tv = item.get(tk)
        if (
            isinstance(tv, int)
            and not isinstance(tv, bool)
            and 0 <= tv <= _MAX_INT64
        ):
          clean_fb[tk] = tv
      out.append(clean_fb)
  return out


def _sanitize_completed_exec_calls(raw: Any) -> list[str]:
  if not isinstance(raw, list):
    return []
  out: list[str] = []
  for item in raw[-_MAX_COMPLETED_EXEC_CALLS:]:
    if isinstance(item, str) and 0 < len(item) <= 768 and item not in out:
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
        clean["m"] = normalize_model_tag(raw_m)
      raw_x = item.get("x")
      if _is_hex_hash(raw_x):
        clean["x"] = str(raw_x)
      raw_i = item.get("i")
      if isinstance(raw_i, str) and raw_i.strip():
        clean["i"] = normalize_inv_id(raw_i)
      raw_uh = item.get("uh")
      if _is_hex_hash(raw_uh):
        clean["uh"] = str(raw_uh)
      for tk in ("in", "out", "th", "ca", "tc", "p"):
        tv = item.get(tk)
        if isinstance(tv, int) and not isinstance(tv, bool) and tv >= 0:
          clean[tk] = tv
      if item.get("dr") is True:
        clean["dr"] = True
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
    if not isinstance(key, str) or not (0 < len(key) <= 560):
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
    if not isinstance(key, str) or not (0 < len(key) <= 560):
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
  baseline = parsed.get("pre_inv_step_baseline")
  if isinstance(baseline, int) and not isinstance(baseline, bool) and baseline >= 0:
    merged["pre_inv_step_baseline"] = baseline
  trace_id = parsed.get("trace_id")
  inv_span = parsed.get("invocation_span_id")
  if _is_hex_hash(trace_id) and _is_hex_hash(inv_span) and merged["invocation_num"] > 0:
    merged["trace_id"] = trace_id
    merged["invocation_span_id"] = inv_span
    merged["invocation_id"] = normalize_inv_id(
        f"{conversation_id}:inv-{merged['invocation_num']}"
    )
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
  raw_turn_exec_num = parsed.get("turn_execution_num")
  if (
      isinstance(raw_turn_exec_num, int)
      and not isinstance(raw_turn_exec_num, bool)
      and 0 <= raw_turn_exec_num <= _MAX_INT64
  ):
    merged["turn_execution_num"] = raw_turn_exec_num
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
    merged["last_model"] = normalize_model_tag(last_model)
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
  merged["prior_turn_pending_call_indices"] = _sanitize_call_index_list(
      parsed.get("prior_turn_pending_call_indices")
  )
  merged["prior_turn_cut_call_indices"] = _sanitize_call_index_list(
      parsed.get("prior_turn_cut_call_indices")
  )
  merged["llm_call_bounds"] = _sanitize_llm_call_bounds(
      parsed.get("llm_call_bounds")
  )
  merged["llm_call_start_ms"] = _sanitize_llm_call_start_ms(
      parsed.get("llm_call_start_ms")
  )
  merged["llm_call_identity"] = _sanitize_llm_call_identity(
      parsed.get("llm_call_identity"), merged["llm_call_start_ms"]
  )
  merged["llm_call_latencies"] = _sanitize_llm_call_latencies(
      parsed.get("llm_call_latencies")
  )
  merged["pending_unindexed_empty_calls"] = (
      _sanitize_pending_unindexed_empty_calls(
          parsed.get("pending_unindexed_empty_calls")
      )
  )
  merged["textless_report_bounds"] = _sanitize_textless_report_bounds(
      parsed.get("textless_report_bounds"),
      merged["pending_unindexed_empty_calls"],
  )
  merged["textless_report"] = _sanitize_textless_report(
      parsed.get("textless_report"), merged["textless_report_bounds"]
  )
  merged["unindexed_post_latched"] = bool(
      parsed.get("unindexed_post_latched") is True
  )
  merged["tool_since_last_post"] = bool(
      parsed.get("tool_since_last_post") is True
  )
  tool_floor = parsed.get("tool_planner_floor")
  if (
      isinstance(tool_floor, int)
      and not isinstance(tool_floor, bool)
      and tool_floor >= 0
  ):
    merged["tool_planner_floor"] = tool_floor
  merged["unplaced_tool_runs"] = _sanitize_unplaced_tool_runs(
      parsed.get("unplaced_tool_runs")
  )
  merged["turn_seen_user_input"] = bool(
      parsed.get("turn_seen_user_input") is True
  )
  merged["turn_post_undrained"] = bool(
      parsed.get("turn_post_undrained") is True
  )
  merged["prior_turn_clean_drain"] = bool(
      parsed.get("prior_turn_clean_drain") is True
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
  raw_fb_lats = parsed.get("llm_fallback_latencies")
  if isinstance(raw_fb_lats, list):
    expanded_fb_lats: list[Any] = []
    for item in raw_fb_lats:
      if isinstance(item, Mapping) and not item.get("i"):
        raw_inv_n = item.get("inv_n")
        if (
            isinstance(raw_inv_n, int)
            and not isinstance(raw_inv_n, bool)
            and 0 < raw_inv_n <= _MAX_INT64
        ):
          item_copy = dict(item)
          item_copy["i"] = normalize_inv_id(f"{conversation_id}:inv-{raw_inv_n}")
          expanded_fb_lats.append(item_copy)
          continue
      expanded_fb_lats.append(item)
    merged["llm_fallback_latencies"] = _sanitize_llm_fallback_latencies(
        expanded_fb_lats, privacy_mode=eff_pm_early
    )
  else:
    merged["llm_fallback_latencies"] = []
  raw_call_errors = parsed.get("llm_call_errors")
  if isinstance(raw_call_errors, list):
    expanded_call_errors: list[Any] = []
    for item in raw_call_errors:
      if isinstance(item, Mapping) and not item.get("i"):
        raw_inv_n = item.get("inv_n")
        if (
            isinstance(raw_inv_n, int)
            and not isinstance(raw_inv_n, bool)
            and 0 < raw_inv_n <= _MAX_INT64
        ):
          item_copy = dict(item)
          item_copy["i"] = normalize_inv_id(
              f"{conversation_id}:inv-{raw_inv_n}"
          )
          expanded_call_errors.append(item_copy)
          continue
      expanded_call_errors.append(item)
    merged["llm_call_errors"] = _sanitize_llm_call_errors(
        expanded_call_errors, privacy_mode=eff_pm_early
    )
  else:
    merged["llm_call_errors"] = []
  merged["llm_call_attempts"] = _sanitize_llm_call_attempts(
      parsed.get("llm_call_attempts"), privacy_mode=eff_pm_early
  )
  raw_error_replies = parsed.get("llm_error_replies")
  merged["llm_error_replies"] = _sanitize_llm_error_replies(
      [
          {**item, "i": normalize_inv_id(f"{conversation_id}:inv-{item['inv_n']}")}
          if isinstance(item, Mapping)
          and not item.get("i")
          and isinstance(item.get("inv_n"), int)
          and not isinstance(item.get("inv_n"), bool)
          and 0 < item["inv_n"] <= _MAX_INT64
          else item
          for item in raw_error_replies
      ]
      if isinstance(raw_error_replies, list)
      else [],
      privacy_mode=eff_pm_early,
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
            and 0 < raw_inv_n <= _MAX_INT64
        ):
          item_copy = dict(item)
          item_copy["i"] = normalize_inv_id(f"{conversation_id}:inv-{raw_inv_n}")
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
      inv_n = _parse_pos_int64_str(inv_part)
      if (
          isinstance(item, str)
          and item.startswith("inv-")
          and "|" in item
          and inv_n is not None
      ):
        _, exec_tail = item[4:].split("|", 1)
        expanded_exec.append(
            f"{normalize_inv_id(f'{conversation_id}:inv-{inv_n}')}|{exec_tail}"
        )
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
            and 0 < raw_inv_n <= _MAX_INT64
        ):
          item_copy = dict(item)
          item_copy["i"] = normalize_inv_id(f"{conversation_id}:inv-{raw_inv_n}")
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
        and 0 < raw_inv_n <= _MAX_INT64
    ):
      raw_lst = dict(raw_lst)
      raw_lst["i"] = normalize_inv_id(f"{conversation_id}:inv-{raw_inv_n}")
  merged["last_stopped_turn"] = _sanitize_last_stopped_turn(
      raw_lst,
      privacy_mode=effective_replay_pm,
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
  merged["open_tool_spans"] = _sanitize_open_tool_spans(
      parsed.get("open_tool_spans")
  )
  raw_cts = parsed.get("completed_tool_spans")
  if isinstance(raw_cts, Mapping):
    expanded_cts: dict[str, Any] = {}
    for k, v in raw_cts.items():
      if isinstance(v, Mapping) and not v.get("invocation_id"):
        raw_inv_n = v.get("inv_n")
        if (
            isinstance(raw_inv_n, int)
            and not isinstance(raw_inv_n, bool)
            and 0 < raw_inv_n <= _MAX_INT64
        ):
          v_copy = dict(v)
          v_copy["invocation_id"] = normalize_inv_id(
              f"{conversation_id}:inv-{raw_inv_n}"
          )
          expanded_cts[k] = v_copy
          continue
      expanded_cts[k] = v
    merged["completed_tool_spans"] = _sanitize_completed_tool_spans(
        expanded_cts
    )
  else:
    merged["completed_tool_spans"] = {}
  merged["step_tool_meta"] = _sanitize_step_tool_meta(
      parsed.get("step_tool_meta")
  )
  merged["pending_planner_tool_names"] = _sanitize_planner_tool_names(
      parsed.get("pending_planner_tool_names")
  )
  return merged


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
  raw_inv_loaded = merged.get("invocation_id")
  if isinstance(raw_inv_loaded, str) and raw_inv_loaded.strip():
    merged["invocation_id"] = normalize_inv_id(raw_inv_loaded)
  raw_lm_loaded = merged.get("last_model")
  if isinstance(raw_lm_loaded, str) and raw_lm_loaded.strip():
    merged["last_model"] = normalize_model_tag(raw_lm_loaded)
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
  if not isinstance(merged.get("open_tool_spans"), dict):
    merged["open_tool_spans"] = {}
  if not isinstance(merged.get("completed_tool_spans"), dict):
    merged["completed_tool_spans"] = {}
  if not isinstance(merged.get("step_tool_meta"), dict):
    merged["step_tool_meta"] = {}
  if not isinstance(merged.get("pending_planner_tool_names"), list):
    merged["pending_planner_tool_names"] = []
  if not isinstance(merged.get("emitted_steps"), list):
    merged["emitted_steps"] = []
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
  merged["prior_turn_pending_call_indices"] = _sanitize_call_index_list(
      merged.get("prior_turn_pending_call_indices")
  )
  merged["prior_turn_cut_call_indices"] = _sanitize_call_index_list(
      merged.get("prior_turn_cut_call_indices")
  )
  merged["llm_call_bounds"] = _sanitize_llm_call_bounds(
      merged.get("llm_call_bounds")
  )
  merged["llm_call_start_ms"] = _sanitize_llm_call_start_ms(
      merged.get("llm_call_start_ms")
  )
  merged["llm_call_identity"] = _sanitize_llm_call_identity(
      merged.get("llm_call_identity"), merged["llm_call_start_ms"]
  )
  merged["llm_call_latencies"] = _sanitize_llm_call_latencies(
      merged.get("llm_call_latencies")
  )
  merged["pending_unindexed_empty_calls"] = (
      _sanitize_pending_unindexed_empty_calls(
          merged.get("pending_unindexed_empty_calls")
      )
  )
  merged["textless_report_bounds"] = _sanitize_textless_report_bounds(
      merged.get("textless_report_bounds"),
      merged["pending_unindexed_empty_calls"],
  )
  merged["textless_report"] = _sanitize_textless_report(
      merged.get("textless_report"), merged["textless_report_bounds"]
  )
  merged["unindexed_post_latched"] = bool(
      merged.get("unindexed_post_latched") is True
  )
  merged["tool_since_last_post"] = bool(
      merged.get("tool_since_last_post") is True
  )
  merged["tool_planner_floor"] = _sanitize_tool_planner_floor(
      merged.get("tool_planner_floor")
  )
  merged["unplaced_tool_runs"] = _sanitize_unplaced_tool_runs(
      merged.get("unplaced_tool_runs")
  )
  merged["turn_seen_user_input"] = bool(
      merged.get("turn_seen_user_input") is True
  )
  merged["turn_post_undrained"] = bool(
      merged.get("turn_post_undrained") is True
  )
  merged["prior_turn_clean_drain"] = bool(
      merged.get("prior_turn_clean_drain") is True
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
  merged["llm_fallback_latencies"] = _sanitize_llm_fallback_latencies(
      merged.get("llm_fallback_latencies"), privacy_mode=eff_pm_load
  )
  merged["llm_call_errors"] = _sanitize_llm_call_errors(
      merged.get("llm_call_errors"), privacy_mode=eff_pm_load
  )
  merged["llm_call_attempts"] = _sanitize_llm_call_attempts(
      merged.get("llm_call_attempts"), privacy_mode=eff_pm_load
  )
  merged["llm_error_replies"] = _sanitize_llm_error_replies(
      merged.get("llm_error_replies"), privacy_mode=eff_pm_load
  )
  merged["held_report"] = _sanitize_held_report(
      merged.get("held_report"), privacy_mode=eff_pm_load
  )
  merged["emitted_planner_step_records"] = _sanitize_planner_step_records(
      merged.get("emitted_planner_step_records"),
      privacy_mode=eff_pm_load,
  )
  merged["current_call_index"] = _sanitize_call_index(
      merged.get("current_call_index")
  )
  raw_turn_exec = merged.get("turn_execution_id")
  merged["turn_execution_id"] = (
      raw_turn_exec[:128]
      if isinstance(raw_turn_exec, str) and raw_turn_exec
      else ""
  )
  raw_turn_exec_num = merged.get("turn_execution_num")
  merged["turn_execution_num"] = (
      raw_turn_exec_num
      if isinstance(raw_turn_exec_num, int)
      and not isinstance(raw_turn_exec_num, bool)
      and 0 <= raw_turn_exec_num <= _MAX_INT64
      else None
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


def row_reply(row: Mapping[str, Any]) -> tuple[Any, Any] | None:
  """Returns the text, None without one, and size of a reply row's output."""
  try:
    content = json.loads(str(row.get("content") or ""))
  except ValueError:
    return None
  if not isinstance(content, dict):
    return None
  return content.get("content"), content.get("content_bytes")


def remember_row_reply(
    state: dict[str, Any], row: Mapping[str, Any], privacy_mode: str | None
) -> None:
  """Keeps the reply of a held row as `remember_reply_text` does."""
  text, size = row_reply(row) or (None, None)
  if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
    return
  if isinstance(text, str):
    remember_reply_text(state, text, privacy_mode)
    if row.get("is_truncated") is True and privacy_mode != "metadata_only":
      state["last_assistant_text_truncated"] = True
  else:
    state["last_assistant_text"] = ""
    state["last_assistant_text_truncated"] = False
  state["last_assistant_text_bytes"] = size


def _drop_text_for_privacy_mode(
    state: dict[str, Any],
    privacy_mode: str | None,
    *,
    env: Mapping[str, str] | None = None,
) -> None:
  # metadata_only keeps only byte counts and opaque hashes — never plaintext
  # reply text or filesystem paths on disk.
  if privacy_mode == "metadata_only":
    state["last_assistant_text"] = ""
    state["last_assistant_text_truncated"] = False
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
          if not _is_hex_hash(state.get(hash_key)):
            canon_h = _canonical_root_hash(cleaned_val, env=env)
            if canon_h:
              state[hash_key] = canon_h
        elif not _is_hex_hash(state.get(hash_key)):
          state[hash_key] = path_hash(cleaned_val)
      state[path_key] = ""
    state["config_path"] = ""
    state["transcript_prefix_digest"] = ""
    prior_offsets = state.get("prior_transcript_offsets")
    if isinstance(prior_offsets, dict):
      state["prior_transcript_offsets"] = _sanitize_prior_transcript_offsets(
          prior_offsets, privacy_mode="metadata_only"
      )
    if state.get("last_stopped_turn"):
      state["last_stopped_turn"] = _sanitize_last_stopped_turn(
          state.get("last_stopped_turn"), privacy_mode="metadata_only"
      )
    step_recs_drop = state.get("emitted_planner_step_records")
    if isinstance(step_recs_drop, dict):
      state["emitted_planner_step_records"] = _sanitize_planner_step_records(
          step_recs_drop, privacy_mode="metadata_only"
      )
    fb_lats_drop = state.get("llm_fallback_latencies")
    if isinstance(fb_lats_drop, list):
      state["llm_fallback_latencies"] = _sanitize_llm_fallback_latencies(
          fb_lats_drop, privacy_mode="metadata_only"
      )
    error_replies_drop = state.get("llm_error_replies")
    if isinstance(error_replies_drop, list):
      state["llm_error_replies"] = _sanitize_llm_error_replies(
          error_replies_drop, privacy_mode="metadata_only"
      )
    state["held_report"] = _sanitize_held_report(
        state.get("held_report"), privacy_mode="metadata_only"
    )
    attempts_drop = state.get("llm_call_attempts")
    if isinstance(attempts_drop, list):
      state["llm_call_attempts"] = _sanitize_llm_call_attempts(
          attempts_drop, privacy_mode="metadata_only"
      )
    call_errs_drop = state.get("llm_call_errors")
    if isinstance(call_errs_drop, list):
      state["llm_call_errors"] = _sanitize_llm_call_errors(
          call_errs_drop, privacy_mode="metadata_only"
      )
    retries = state.get("stop_retry_replies")
    if isinstance(retries, dict):
      for entry in retries.values():
        if isinstance(entry, dict):
          entry["text"] = ""
          entry["truncated"] = False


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
  state["prior_turn_pending_call_indices"] = _sanitize_call_index_list(
      state.get("prior_turn_pending_call_indices")
  )
  state["prior_turn_cut_call_indices"] = _sanitize_call_index_list(
      state.get("prior_turn_cut_call_indices")
  )

  call_bounds = state.get("llm_call_bounds")
  if isinstance(call_bounds, dict) and len(call_bounds) > _MAX_PENDING_LLM_CALLS:
    keys = list(call_bounds.keys())[-_MAX_PENDING_LLM_CALLS:]
    state["llm_call_bounds"] = {k: call_bounds[k] for k in keys}

  save_pm_records = _sanitize_privacy_mode(state.get("privacy_mode"))
  state["llm_call_start_ms"] = _sanitize_llm_call_start_ms(
      state.get("llm_call_start_ms")
  )
  state["llm_call_identity"] = _sanitize_llm_call_identity(
      state.get("llm_call_identity"), state["llm_call_start_ms"]
  )
  state["llm_call_latencies"] = _sanitize_llm_call_latencies(
      state.get("llm_call_latencies")
  )
  state["llm_fallback_latencies"] = _sanitize_llm_fallback_latencies(
      state.get("llm_fallback_latencies"), privacy_mode=save_pm_records
  )
  if not _turn_runs(state):
    strip_text_extents(state["llm_fallback_latencies"])
  state["llm_call_errors"] = _sanitize_llm_call_errors(
      state.get("llm_call_errors"), privacy_mode=save_pm_records
  )
  state["llm_call_attempts"] = _sanitize_llm_call_attempts(
      state.get("llm_call_attempts"), privacy_mode=save_pm_records
  )
  state["llm_error_replies"] = _sanitize_llm_error_replies(
      state.get("llm_error_replies"), privacy_mode=save_pm_records
  )
  state["held_report"] = (
      _sanitize_held_report(
          state.get("held_report"), privacy_mode=save_pm_records
      )
      if _turn_runs(state)
      else None
  )
  state["pending_unindexed_empty_calls"] = (
      _sanitize_pending_unindexed_empty_calls(
          state.get("pending_unindexed_empty_calls")
      )
  )
  state["textless_report_bounds"] = _sanitize_textless_report_bounds(
      state.get("textless_report_bounds"),
      state["pending_unindexed_empty_calls"],
  )
  state["textless_report"] = _sanitize_textless_report(
      state.get("textless_report"), state["textless_report_bounds"]
  )
  state["unindexed_post_latched"] = bool(
      state.get("unindexed_post_latched") is True
  )
  state["tool_since_last_post"] = bool(
      state.get("tool_since_last_post") is True
  )
  state["tool_planner_floor"] = _sanitize_tool_planner_floor(
      state.get("tool_planner_floor")
  )
  state["unplaced_tool_runs"] = _sanitize_unplaced_tool_runs(
      state.get("unplaced_tool_runs")
  )
  state["turn_seen_user_input"] = bool(
      state.get("turn_seen_user_input") is True
  )
  state["turn_post_undrained"] = bool(
      state.get("turn_post_undrained") is True
  )
  state["prior_turn_clean_drain"] = bool(
      state.get("prior_turn_clean_drain") is True
  )

  emitted_calls = state.get("emitted_planner_call_indices")
  if isinstance(emitted_calls, list) and len(emitted_calls) > _MAX_PENDING_LLM_CALLS:
    state["emitted_planner_call_indices"] = emitted_calls[-_MAX_PENDING_LLM_CALLS:]

  step_calls = state.get("emitted_planner_step_calls")
  if isinstance(step_calls, dict):
    state["emitted_planner_step_calls"] = _sanitize_step_call_map(step_calls)
  else:
    state["emitted_planner_step_calls"] = {}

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

  state.pop("_active_cursor_reset", None)
  state.pop("_unexpanded_tilde_root_scrubbed", None)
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

  tool_meta = state.get("step_tool_meta")
  if isinstance(tool_meta, dict) and len(tool_meta) > _MAX_STEP_TOOL_META:
    keys = list(tool_meta.keys())[-_MAX_STEP_TOOL_META:]
    state["step_tool_meta"] = {k: tool_meta[k] for k in keys}

  planner_tools = state.get("pending_planner_tool_names")
  if (
      isinstance(planner_tools, list)
      and len(planner_tools) > _MAX_PLANNER_TOOL_NAMES
  ):
    state["pending_planner_tool_names"] = planner_tools[
        -_MAX_PLANNER_TOOL_NAMES:
    ]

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
    out.append(sanitize_mod.fit_row_bytes(row, max_row_bytes))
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


def append_error_log(
    state_dir: str | os.PathLike[str],
    message: str,
    *,
    max_bytes: int = 262_144,
    env: Mapping[str, str] | None = None,
) -> None:
  """Appends a single redacted diagnostic line to <state_dir>/errors.log."""
  try:
    directory = ensure_private_dir(state_dir, env=env)
    log_path = directory / "errors.log"
    if os.path.islink(log_path):
      return
    try:
      st = os.lstat(log_path)
      if stat.S_ISREG(st.st_mode) and st.st_size >= max_bytes:
        backup = directory / "errors.log.1"
        if not os.path.islink(backup):
          os.replace(log_path, backup)
    except FileNotFoundError:
      pass

    clean_msg = sanitize_mod.redact_diagnostic(str(message), max_chars=2048)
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
) -> tuple[str | None, bool]:
  """Re-resolves current disk privacy_mode & dry_run for a paused conversation."""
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
  covered_hashes: set[str] = set()
  for raw_r, saved_h in ((owner_root, raw_owner_hash), (child_root, raw_eff_hash)):
    if isinstance(raw_r, str) and raw_r.strip():
      cleaned = raw_r.strip()
      exp_cleaned = (
          str(_expand_home_path(cleaned, env=clean_env))
          if cleaned.startswith("~")
          else cleaned
      )
      if _has_unexpanded_tilde(exp_cleaned):
        has_symlink_root = True
        continue
      abs_cleaned = os.path.normpath(os.path.abspath(exp_cleaned))
      real_cleaned = os.path.normpath(os.path.realpath(abs_cleaned))
      if os.path.islink(abs_cleaned) or os.path.islink(real_cleaned):
        has_symlink_root = True
      elif real_cleaned != abs_cleaned:
        saved_h_str = saved_h.strip() if isinstance(saved_h, str) else ""
        if saved_h_str and path_hash(real_cleaned) != saved_h_str:
          has_symlink_root = True
        else:
          covered_hashes.add(path_hash(abs_cleaned))
          if real_cleaned not in roots:
            roots.append(real_cleaned)
      else:
        covered_hashes.add(path_hash(abs_cleaned))
        if abs_cleaned not in roots:
          roots.append(abs_cleaned)
  try:
    config_mod = importlib.import_module(f"{_pkg}.config" if _pkg else "config")
  except Exception:
    return "metadata_only", bool(raw_state.get("dry_run") is True)
  live_pm: str | None = "metadata_only" if has_symlink_root else None
  live_dry_run = False
  gpath = (
      config_mod._expand_path(eff_cfg_path, clean_env)
      if eff_cfg_path is not None
      else config_mod.default_global_config_path(clean_env)
  )
  if _has_unexpanded_tilde(gpath):
    return "metadata_only", bool(raw_state.get("dry_run") is True)
  has_global_cfg = os.path.lexists(gpath)
  global_cfg: dict[str, Any] | None = None
  global_explicitly_disabled = False
  if has_global_cfg:
    global_cfg, _global_warn = config_mod._read_json_dict(
        gpath, reject_symlink=False
    )
    if global_cfg is None:
      # Fail closed on malformed/unreadable global config file.
      return "metadata_only", bool(raw_state.get("dry_run") is True)
    defaults_sec = global_cfg.get("defaults")
    defaults_enabled = (
        config_mod._parse_bool(defaults_sec.get("enabled"))
        if isinstance(defaults_sec, Mapping) and "enabled" in defaults_sec
        else None
    )
    top_enabled = (
        config_mod._parse_bool(global_cfg.get("enabled"))
        if "enabled" in global_cfg
        else None
    )
    global_explicitly_disabled = (defaults_enabled is False) or (
        top_enabled is False
    )
  covered_hashes.update(path_hash(r) for r in roots)
  uncovered_hashes = {
      str(h)
      for h in (raw_owner_hash, raw_eff_hash)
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
  probe_env = dict(clean_env)
  if not global_explicitly_disabled:
    probe_env["BQAA_TRACE_ENABLED"] = "true"
  probe_env.setdefault("BQAA_PROJECT_ID", "probe-project")
  resolve_targets: list[list[str] | None] = [[r] for r in roots] if roots else [None]
  for ws_arg in resolve_targets:
    try:
      rcfg = config_mod.resolve_config(
          workspace_paths=ws_arg, env=probe_env, config_path=eff_cfg_path
      )
    except Exception:
      live_pm = "metadata_only"
      continue
    if rcfg.privacy_mode == "metadata_only" or not rcfg.enabled:
      live_pm = "metadata_only"
    elif live_pm is None and ws_arg is not None:
      live_pm = _sanitize_privacy_mode(rcfg.privacy_mode)
    if rcfg.dry_run:
      live_dry_run = True
  if not roots:
    # Legacy owner-less state has no verifiable owner workspace on disk; fail
    # closed to metadata_only so an upgraded tightened workspace never leaks.
    live_pm = "metadata_only"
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
  raw_turn_exec_num = raw_state.get("turn_execution_num")
  turn_execution_num = (
      raw_turn_exec_num
      if isinstance(raw_turn_exec_num, int)
      and not isinstance(raw_turn_exec_num, bool)
      and 0 <= raw_turn_exec_num <= _MAX_INT64
      else None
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
  live_pm, live_dry_run = _resolve_state_current_policy(
      raw_state, env=env, config_path=config_path
  )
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
      normalize_model_tag(last_model_raw)
      if isinstance(last_model_raw, str) and last_model_raw.strip()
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
  prior_turn_pending_calls = _sanitize_call_index_list(
      raw_state.get("prior_turn_pending_call_indices")
  )
  prior_turn_cut_calls = _sanitize_call_index_list(
      raw_state.get("prior_turn_cut_call_indices")
  )
  llm_call_bounds = _sanitize_llm_call_bounds(
      raw_state.get("llm_call_bounds")
  )
  llm_call_start_ms = _sanitize_llm_call_start_ms(
      raw_state.get("llm_call_start_ms")
  )
  llm_call_identity = _sanitize_llm_call_identity(
      raw_state.get("llm_call_identity"), llm_call_start_ms
  )
  llm_call_attempts = _sanitize_llm_call_attempts(
      raw_state.get("llm_call_attempts"), privacy_mode=effective_privacy_mode
  )
  llm_call_latencies = _sanitize_llm_call_latencies(
      raw_state.get("llm_call_latencies")
  )
  llm_fallback_latencies = [
      _scrub_inv_field_for_checkpoint(fb, key="i")
      for fb in _sanitize_llm_fallback_latencies(
          raw_state.get("llm_fallback_latencies"),
          privacy_mode=effective_privacy_mode,
      )
  ]
  strip_text_extents(llm_fallback_latencies)
  llm_call_errors = [
      _scrub_inv_field_for_checkpoint(ce, key="i")
      for ce in _sanitize_llm_call_errors(
          raw_state.get("llm_call_errors"),
          privacy_mode=effective_privacy_mode,
      )
  ]
  llm_error_replies = [
      _scrub_inv_field_for_checkpoint(er, key="i")
      for er in _sanitize_llm_error_replies(
          raw_state.get("llm_error_replies"),
          privacy_mode=effective_privacy_mode,
      )
  ]
  pending_unindexed_empty_calls = _sanitize_pending_unindexed_empty_calls(
      raw_state.get("pending_unindexed_empty_calls")
  )
  textless_report_bounds = _sanitize_textless_report_bounds(
      raw_state.get("textless_report_bounds"), pending_unindexed_empty_calls
  )
  textless_report = _sanitize_textless_report(
      raw_state.get("textless_report"), textless_report_bounds
  )
  unindexed_post_latched = bool(raw_state.get("unindexed_post_latched") is True)
  tool_since_last_post = bool(raw_state.get("tool_since_last_post") is True)
  raw_tool_floor = raw_state.get("tool_planner_floor")
  tool_planner_floor = (
      int(raw_tool_floor)
      if isinstance(raw_tool_floor, int)
      and not isinstance(raw_tool_floor, bool)
      and raw_tool_floor >= 0
      else 0
  )
  turn_seen_user_input = bool(raw_state.get("turn_seen_user_input") is True)
  turn_post_undrained = bool(raw_state.get("turn_post_undrained") is True)
  prior_turn_clean_drain = bool(raw_state.get("prior_turn_clean_drain") is True)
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
  recent_fallbacks = [
      _scrub_inv_field_for_checkpoint(fb, key="i")
      for fb in _sanitize_recent_fallbacks(raw_state.get("recent_fallbacks"))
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
      for c_item in _sanitize_completed_turn_calls(
          raw_state.get("last_turn_completed_calls")
      )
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
  open_spans = _sanitize_open_tool_spans(raw_state.get("open_tool_spans"))
  completed_spans = {
      k: _scrub_inv_field_for_checkpoint(v, key="invocation_id")
      for k, v in _sanitize_completed_tool_spans(
          raw_state.get("completed_tool_spans")
      ).items()
  }
  tool_meta = _sanitize_step_tool_meta(raw_state.get("step_tool_meta"))
  planner_tool_names = _sanitize_planner_tool_names(
      raw_state.get("pending_planner_tool_names")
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
      and turn_execution_num is None
      and not last_stopped_turn
      and reply_bytes == 0
      and not replay_reply_text
      and not last_model
      and fallback_seq == 0
      and current_call_idx is None
      and not pending_llm_calls
      and not prior_turn_pending_calls
      and not llm_call_bounds
      and not llm_call_start_ms
      and not llm_call_latencies
      and not llm_fallback_latencies
      and not llm_call_errors
      and not llm_call_attempts
      and not llm_error_replies
      and pending_unindexed_empty_calls == 0
      and not unindexed_post_latched
      and not tool_since_last_post
      and not turn_seen_user_input
      and not turn_post_undrained
      and not prior_turn_clean_drain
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
      "turn_seen_user_input": turn_seen_user_input,
      "turn_post_undrained": turn_post_undrained,
      "prior_turn_clean_drain": prior_turn_clean_drain,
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
      "turn_execution_num": turn_execution_num,
      "last_assistant_text_bytes": reply_bytes,
      "last_assistant_text_truncated": reply_truncated,
      "last_model": last_model,
      "fallback_seq": fallback_seq,
      "current_call_index": current_call_idx,
      "pending_llm_call_indices": pending_llm_calls,
      "prior_turn_pending_call_indices": prior_turn_pending_calls,
      "prior_turn_cut_call_indices": prior_turn_cut_calls,
      "llm_call_bounds": llm_call_bounds,
      "llm_call_start_ms": llm_call_start_ms,
      "llm_call_identity": llm_call_identity,
      "llm_call_attempts": llm_call_attempts,
      "llm_call_latencies": llm_call_latencies,
      "llm_fallback_latencies": llm_fallback_latencies,
      "llm_call_errors": llm_call_errors,
      "llm_error_replies": llm_error_replies,
      "pending_unindexed_empty_calls": pending_unindexed_empty_calls,
      "textless_report_bounds": textless_report_bounds,
      "textless_report": textless_report,
      "unindexed_post_latched": unindexed_post_latched,
      "tool_since_last_post": tool_since_last_post,
      "tool_planner_floor": tool_planner_floor,
      "unplaced_tool_runs": _sanitize_unplaced_tool_runs(
          raw_state.get("unplaced_tool_runs")
      ),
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
  if saved_owner_hash:
    ckpt["workspace_root_hash"] = saved_owner_hash
  if saved_eff_hash:
    ckpt["effective_workspace_root_hash"] = saved_eff_hash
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
    for entry in os.listdir(directory):
      rm = _REPLAY_STATE_FILE_RE.match(entry)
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
