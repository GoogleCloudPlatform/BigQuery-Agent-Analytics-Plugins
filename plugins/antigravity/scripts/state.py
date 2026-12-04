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
import errno
import hashlib
import importlib
import json
import os
from pathlib import Path
import stat
import time
from typing import Any, Iterator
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
_MAX_PLANNER_STEPS = 64
_MAX_STEP_TOOL_META = 64
_MAX_PLANNER_TOOL_NAMES = 64
PRE_TOOL_LOCK_TIMEOUT_S = 0.1
DEFAULT_LOCK_TIMEOUT_S = 0.5
# Version 2: last_assistant_text holds only redacted, capped text (or nothing
# under metadata_only). Version 1 files may hold the raw reply.
_STATE_VERSION = 2
_REPLAY_VERSION = 1
_DEFAULT_REPLAY_TTL_S = 90 * 86_400
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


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


def ensure_private_dir(path: str | os.PathLike[str]) -> Path:
  """Creates or validates an owner-only (0o700) non-symlink directory."""
  directory = Path(path).expanduser()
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


def _replay_prefix(conversation_id: str) -> str:
  return f"replay-{_conv_digest(conversation_id)}"


def path_hash(path_str: str) -> str:
  """Returns a content-free short SHA-256 digest for a file path."""
  return hashlib.sha256(path_str.encode("utf-8")).hexdigest()[:24] if path_str else ""


def _is_hex_hash(value: Any) -> bool:
  return (
      isinstance(value, str)
      and 1 <= len(value) <= 64
      and all(ch in _HEX_CHARS for ch in value)
  )


def _default_state(conversation_id: str) -> dict[str, Any]:
  return {
      "version": _STATE_VERSION,
      "conversation_id": conversation_id,
      "updated_at": time.time(),
      "session_started": False,
      "invocation_num": 0,
      "invocation_id": "",
      "trace_id": "",
      "invocation_span_id": "",
      "invocation_start_ms": 0,
      "turn_active": False,
      "turn_preseeded": False,
      "turn_user_hash": "",
      "pre_inv_step_baseline": 0,
      "last_assistant_text": "",
      "last_assistant_text_bytes": 0,
      "last_assistant_text_truncated": False,
      "last_model": "",
      "open_tool_spans": {},
      "step_tool_meta": {},
      "pending_planner_tool_names": [],
      "transcript_offset": 0,
      "transcript_inode": 0,
      "transcript_path": "",
      "transcript_path_hash": "",
      "emitted_steps": [],
      "emitted_planner_steps": [],
      "pending_hook_user_hashes": [],
      "transcript_emitted_user_hashes": [],
  }


def _read_json_nofollow(path: Path, *, max_bytes: int = 16 * 1024 * 1024) -> dict[str, Any] | None:
  flags = (
      os.O_RDONLY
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
    return None
  try:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
      raise PermissionError(f"Refusing non-regular state file: {path}")
    if info.st_size > max_bytes:
      return None
    handle = os.fdopen(fd, "r", encoding="utf-8")
    fd = None
    with handle:
      parsed = json.loads(handle.read())
  except PermissionError:
    raise
  except Exception:
    return None
  finally:
    if fd is not None:
      try:
        os.close(fd)
      except OSError:
        pass
  return parsed if isinstance(parsed, dict) else None


def _read_replay_file(
    replay_path: Path, conversation_id: str
) -> dict[str, Any]:
  merged = _default_state(conversation_id)
  try:
    parsed = _read_json_nofollow(replay_path)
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
  tpath_hash = parsed.get("transcript_path_hash")
  if _is_hex_hash(tpath_hash):
    merged["transcript_path_hash"] = tpath_hash
  inv_num = parsed.get("invocation_num")
  if isinstance(inv_num, int) and not isinstance(inv_num, bool) and inv_num >= 0:
    merged["invocation_num"] = inv_num
  trace_id = parsed.get("trace_id")
  inv_span = parsed.get("invocation_span_id")
  if _is_hex_hash(trace_id) and _is_hex_hash(inv_span) and merged["invocation_num"] > 0:
    merged["trace_id"] = trace_id
    merged["invocation_span_id"] = inv_span
    merged["invocation_id"] = f"{conversation_id}:inv-{merged['invocation_num']}"
  emitted = parsed.get("emitted_steps")
  if isinstance(emitted, list):
    merged["emitted_steps"] = [
        x for x in emitted if isinstance(x, int) and not isinstance(x, bool)
    ][-_MAX_EMITTED_STEPS:]
  p_steps = parsed.get("emitted_planner_steps")
  if isinstance(p_steps, list):
    merged["emitted_planner_steps"] = [
        x for x in p_steps if isinstance(x, int) and not isinstance(x, bool)
    ][-_MAX_PLANNER_STEPS:]
  pending_hashes = parsed.get("pending_hook_user_hashes")
  if isinstance(pending_hashes, list):
    merged["pending_hook_user_hashes"] = [
        x for x in pending_hashes if _is_hex_hash(x)
    ][-_MAX_USER_INPUT_HASHES:]
  return merged


def _read_state_file(
    path: Path,
    conversation_id: str,
    *,
    privacy_mode: str | None = None,
    replay_path: Path | None = None,
) -> dict[str, Any]:
  try:
    parsed = _read_json_nofollow(path)
  except FileNotFoundError:
    if replay_path is not None:
      return _read_replay_file(replay_path, conversation_id)
    return _default_state(conversation_id)
  if parsed is None:
    return _default_state(conversation_id)
  merged = _default_state(conversation_id)
  merged.update(parsed)
  if not isinstance(merged.get("open_tool_spans"), dict):
    merged["open_tool_spans"] = {}
  if not isinstance(merged.get("step_tool_meta"), dict):
    merged["step_tool_meta"] = {}
  if not isinstance(merged.get("pending_planner_tool_names"), list):
    merged["pending_planner_tool_names"] = []
  if not isinstance(merged.get("emitted_steps"), list):
    merged["emitted_steps"] = []
  if not isinstance(merged.get("emitted_planner_steps"), list):
    merged["emitted_planner_steps"] = []
  if not isinstance(merged.get("pending_hook_user_hashes"), list):
    merged["pending_hook_user_hashes"] = []
  if not isinstance(merged.get("transcript_emitted_user_hashes"), list):
    merged["transcript_emitted_user_hashes"] = []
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
  if privacy_mode == "metadata_only":
    _drop_text_for_privacy_mode(merged, privacy_mode)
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
    state: dict[str, Any], privacy_mode: str | None
) -> None:
  # metadata_only keeps only the byte count of the last reply.
  if privacy_mode == "metadata_only":
    state["last_assistant_text"] = ""
    state["last_assistant_text_truncated"] = False


def _write_json_atomic(path: Path, doc: dict[str, Any]) -> None:
  payload = json.dumps(doc, ensure_ascii=False, separators=(",", ":")) + "\n"

  tmp_path = path.parent / f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
  flags = (
      os.O_WRONLY
      | os.O_CREAT
      | os.O_EXCL
      | getattr(os, "O_NOFOLLOW", 0)
      | getattr(os, "O_CLOEXEC", 0)
  )
  fd: int | None = os.open(tmp_path, flags, 0o600)
  try:
    handle = os.fdopen(fd, "w", encoding="utf-8")
    fd = None
    with handle:
      handle.write(payload)
      handle.flush()
      if hasattr(os, "fchmod"):
        os.fchmod(handle.fileno(), 0o600)
    os.replace(tmp_path, path)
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


def _write_state_atomic(path: Path, state: dict[str, Any]) -> None:
  # Enforce bounded growth before persisting.
  emitted = state.get("emitted_steps")
  if isinstance(emitted, list) and len(emitted) > _MAX_EMITTED_STEPS:
    state["emitted_steps"] = emitted[-_MAX_EMITTED_STEPS:]

  p_steps = state.get("emitted_planner_steps")
  if isinstance(p_steps, list) and len(p_steps) > _MAX_PLANNER_STEPS:
    state["emitted_planner_steps"] = p_steps[-_MAX_PLANNER_STEPS:]

  u_hashes = state.get("pending_hook_user_hashes")
  if isinstance(u_hashes, list) and len(u_hashes) > _MAX_USER_INPUT_HASHES:
    state["pending_hook_user_hashes"] = u_hashes[-_MAX_USER_INPUT_HASHES:]

  t_hashes = state.get("transcript_emitted_user_hashes")
  if isinstance(t_hashes, list) and len(t_hashes) > _MAX_USER_INPUT_HASHES:
    state["transcript_emitted_user_hashes"] = t_hashes[-_MAX_USER_INPUT_HASHES:]

  spans = state.get("open_tool_spans")
  if isinstance(spans, dict) and len(spans) > _MAX_OPEN_TOOL_SPANS:
    keys = list(spans.keys())[-_MAX_OPEN_TOOL_SPANS:]
    state["open_tool_spans"] = {k: spans[k] for k in keys}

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
  _write_json_atomic(path, state)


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


@contextlib.contextmanager
def locked_conversation_state(
    state_dir: str | os.PathLike[str],
    conversation_id: str,
    *,
    lock_timeout_s: float = DEFAULT_LOCK_TIMEOUT_S,
    privacy_mode: str | None = None,
) -> Iterator[dict[str, Any]]:
  """Acquires a bounded per-conversation lock, loads state, and saves on exit."""
  directory = ensure_private_dir(state_dir)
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
  lock_fd = os.open(lock_path, lock_flags, 0o600)
  acquired = False
  try:
    if not _acquire_flock_bounded(lock_fd, timeout_s=lock_timeout_s):
      raise TimeoutError(
          f"Timed out acquiring conversation state lock after {lock_timeout_s:.3f}s"
      )
    acquired = True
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
    )
    # Applied on load and again before saving, so neither an older file nor
    # a caller can put reply text on disk under metadata_only.
    _drop_text_for_privacy_mode(state, privacy_mode)
    yield state
    _drop_text_for_privacy_mode(state, privacy_mode)
    _write_state_atomic(state_path, state)
    if os.path.lexists(replay_path) and not os.path.islink(replay_path):
      try:
        os.unlink(replay_path)
      except OSError:
        pass
  finally:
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
) -> None:
  """Appends a single redacted diagnostic line to <state_dir>/errors.log."""
  try:
    directory = ensure_private_dir(state_dir)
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


def _build_replay_checkpoint(raw_state: dict[str, Any]) -> dict[str, Any] | None:
  """Extracts a strictly content-free replay checkpoint before expiring state."""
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
  emitted_raw = raw_state.get("emitted_steps")
  emitted_steps = (
      [x for x in emitted_raw if isinstance(x, int) and not isinstance(x, bool)][-_MAX_EMITTED_STEPS:]
      if isinstance(emitted_raw, list)
      else []
  )
  planner_raw = raw_state.get("emitted_planner_steps")
  emitted_planner_steps = (
      [x for x in planner_raw if isinstance(x, int) and not isinstance(x, bool)][-_MAX_PLANNER_STEPS:]
      if isinstance(planner_raw, list)
      else []
  )
  pending_raw = raw_state.get("pending_hook_user_hashes")
  pending_hashes = (
      [x for x in pending_raw if _is_hex_hash(x)][-_MAX_USER_INPUT_HASHES:]
      if isinstance(pending_raw, list)
      else []
  )
  if (
      offset == 0
      and inv_num == 0
      and not emitted_steps
      and not emitted_planner_steps
      and not pending_hashes
  ):
    return None
  return {
      "version": _REPLAY_VERSION,
      "transcript_offset": offset,
      "transcript_inode": inode,
      "transcript_path_hash": tpath_hash,
      "invocation_num": inv_num,
      "trace_id": trace_id,
      "invocation_span_id": inv_span,
      "emitted_steps": emitted_steps,
      "emitted_planner_steps": emitted_planner_steps,
      "pending_hook_user_hashes": pending_hashes,
  }


def _preserve_replay_checkpoint(
    directory: Path, digest: str, json_path: Path
) -> None:
  if not digest:
    return
  try:
    parsed = _read_json_nofollow(json_path)
  except Exception:
    return
  if parsed is None:
    return
  ckpt = _build_replay_checkpoint(parsed)
  if ckpt is None:
    return
  try:
    _write_json_atomic(directory / f"replay-{digest}.json", ckpt)
  except Exception:
    pass


def cleanup_stale_states(
    state_dir: str | os.PathLike[str],
    ttl_s: int = 7 * 86_400,
    replay_ttl_s: int = _DEFAULT_REPLAY_TTL_S,
) -> int:
  """Expires stale conversation state/lock pairs into content-free replay checkpoints."""
  removed = 0
  target = Path(state_dir).expanduser()
  if not os.path.lexists(target):
    return 0
  try:
    directory = ensure_private_dir(target)
    now = time.time()
    cutoff = now - ttl_s
    replay_cutoff = now - max(ttl_s, replay_ttl_s)
    groups: dict[str, dict[str, tuple[Path, os.stat_result]]] = {}
    replay_files: list[tuple[str, Path, os.stat_result]] = []
    for entry in os.listdir(directory):
      if entry.startswith("replay-") and entry.endswith(".json"):
        full = directory / entry
        try:
          st = os.lstat(full)
        except OSError:
          continue
        if stat.S_ISREG(st.st_mode):
          replay_files.append((entry[7:-5], full, st))
        continue
      if not entry.startswith("conv-"):
        continue
      if entry.endswith(".json"):
        prefix, kind = entry[:-5], "json"
      elif entry.endswith(".lock"):
        prefix, kind = entry[:-5], "lock"
      else:
        continue
      full = directory / entry
      try:
        st = os.lstat(full)
      except OSError:
        continue
      if not stat.S_ISREG(st.st_mode):
        continue
      groups.setdefault(prefix, {})[kind] = (full, st)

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
      if lock_entry is not None and fcntl is not None:
        lock_path, lock_st = lock_entry
        probe_fd: int | None = None
        locked = False
        try:
          probe_fd = os.open(lock_path, lock_open_flags)
          info = os.fstat(probe_fd)
          if not stat.S_ISREG(info.st_mode) or info.st_ino != lock_st.st_ino:
            continue
          try:
            fcntl.flock(probe_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked = True
          except BlockingIOError:
            continue
          # Re-check freshness under the lock so a concurrent hook that just
          # updated .json or refreshed .lock is never unlinked.
          if os.fstat(probe_fd).st_mtime >= cutoff:
            continue
          has_json = False
          try:
            jst = os.lstat(json_path)
            if not stat.S_ISREG(jst.st_mode) or jst.st_mtime >= cutoff:
              continue
            has_json = True
          except FileNotFoundError:
            has_json = False
          if has_json:
            _preserve_replay_checkpoint(directory, digest, json_path)
            try:
              os.unlink(json_path)
              removed += 1
            except FileNotFoundError:
              pass
          try:
            os.unlink(lock_path)
            removed += 1
          except FileNotFoundError:
            pass
        except OSError:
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
                _preserve_replay_checkpoint(directory, digest, json_path)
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
  except OSError:
    pass
  return removed
