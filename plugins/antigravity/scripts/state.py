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
from pathlib import Path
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
_MAX_STEP_TOOL_META = 64
_MAX_PLANNER_TOOL_NAMES = 64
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
      "turn_preseeded": False,
      "turn_preseed_textless": False,
      "turn_preseed_user_step_index": None,
      "backlog_post_inv_seen": False,
      "turn_user_hash": "",
      "pre_inv_step_baseline": 0,
      "fallback_seq": 0,
      "current_call_index": None,
      "pending_llm_call_indices": [],
      "llm_call_bounds": {},
      "emitted_planner_call_indices": [],
      "emitted_planner_step_calls": {},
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
      "transcript_path": "",
      "transcript_path_hash": "",
      "emitted_steps": [],
      "emitted_planner_steps": [],
      "awaiting_emitted_steps": [],
      "pending_hook_user_hashes": [],
      "pending_hook_turns": [],
      "transcript_emitted_user_hashes": [],
  }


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
        ("invocation_id", 128),
        ("parent_span_id", 64),
    ):
      val = v.get(id_key)
      if isinstance(val, str) and val:
        entry[id_key] = val[:max_len]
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
  out: dict[str, int] = {}
  for k, v in list(raw.items())[-_MAX_PLANNER_STEPS:]:
    try:
      step_i = int(k)
    except (TypeError, ValueError):
      continue
    if step_i >= 0 and isinstance(v, int) and not isinstance(v, bool) and v >= 0:
      out[str(step_i)] = v
  return out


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


def _read_json_nofollow(
    path: Path,
    *,
    max_bytes: int = 16 * 1024 * 1024,
    raise_on_io_error: bool = False,
) -> dict[str, Any] | None:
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
  tpath_hash = parsed.get("transcript_path_hash")
  if _is_hex_hash(tpath_hash):
    merged["transcript_path_hash"] = tpath_hash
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
  turn_user_hash = parsed.get("turn_user_hash")
  if _is_hex_hash(turn_user_hash):
    merged["turn_user_hash"] = turn_user_hash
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
    _drop_text_for_privacy_mode(merged, privacy_mode)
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
  merged["completed_tool_spans"] = _sanitize_completed_tool_spans(
      parsed.get("completed_tool_spans")
  )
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
) -> dict[str, Any]:
  try:
    parsed = _read_json_nofollow(path, raise_on_io_error=True)
  except FileNotFoundError:
    if replay_path is not None:
      return _read_replay_file(
          replay_path, conversation_id, privacy_mode=privacy_mode
      )
    return _default_state(conversation_id)
  if parsed is None:
    if replay_path is not None:
      return _read_replay_file(
          replay_path, conversation_id, privacy_mode=privacy_mode
      )
    return _default_state(conversation_id)
  merged = _default_state(conversation_id)
  merged.update(parsed)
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
  if not isinstance(merged.get("emitted_planner_steps"), list):
    merged["emitted_planner_steps"] = []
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
  merged["current_call_index"] = _sanitize_call_index(
      merged.get("current_call_index")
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
  if isinstance(p_steps, list) and len(p_steps) > _MAX_PLANNER_STEPS:
    state["emitted_planner_steps"] = p_steps[-_MAX_PLANNER_STEPS:]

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
  if isinstance(step_calls, dict) and len(step_calls) > _MAX_PLANNER_STEPS:
    keys = list(step_calls.keys())[-_MAX_PLANNER_STEPS:]
    state["emitted_planner_step_calls"] = {k: step_calls[k] for k in keys}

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
) -> bytes | None:
  """Returns the exact raw bytes of ``conv-<digest>.json`` or ``None`` if absent."""
  directory = ensure_private_dir(state_dir)
  digest = _conv_digest(conversation_id or "default")
  state_path = directory / f"conv-{digest}.json"
  flags = (
      os.O_RDONLY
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
) -> None:
  """Removes ``replay-<digest>.json`` after durable enqueue completes."""
  directory = ensure_private_dir(state_dir)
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
) -> bytes | None:
  """Persists ``state`` atomically while the caller holds the conversation lock."""
  directory = ensure_private_dir(state_dir)
  digest = _conv_digest(conversation_id or "default")
  state_path = directory / f"conv-{digest}.json"
  _drop_text_for_privacy_mode(state, privacy_mode)
  written = _write_state_atomic(state_path, state)
  if unlink_replay:
    unlink_replay_if_present(state_dir, conversation_id)
  return written


def _sanitize_rollback_bytes(
    raw_bytes: bytes | None,
    *,
    privacy_mode: str | None = None,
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
    _drop_text_for_privacy_mode(parsed, privacy_mode)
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
) -> bool:
  """Restores ``previous_raw_bytes`` iff ``conv-<digest>.json`` still matches ``expected_bytes``."""
  directory = ensure_private_dir(state_dir)
  digest = _conv_digest(conversation_id or "default")
  state_path = directory / f"conv-{digest}.json"
  current_bytes = snapshot_raw_state_file(state_dir, conversation_id)
  if current_bytes != expected_bytes:
    return False
  restored_bytes = _sanitize_rollback_bytes(
      previous_raw_bytes, privacy_mode=privacy_mode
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


def _normalized_spool_dir_for_outbox(cfg: Any) -> str:
  raw = str(getattr(cfg, "spool_dir", "") or "").strip()
  if not raw or "\x00" in raw:
    return ""
  return os.path.abspath(os.path.expanduser(raw))


def _serialize_outbox_envelope(
    *,
    batch_id: str,
    conversation_id: str,
    created_at: float,
    cfg: Any,
    rows: Sequence[Mapping[str, Any]],
) -> bytes:
  envelope: dict[str, Any] = {
      "version": _OUTBOX_VERSION,
      "batch_id": batch_id,
      "conversation_id": conversation_id,
      "created_at": created_at,
      "privacy_mode": str(getattr(cfg, "privacy_mode", "full") or "full"),
      "dry_run": bool(getattr(cfg, "dry_run", False)),
      "spool_dir": _normalized_spool_dir_for_outbox(cfg),
      "destination": {
          "project": str(getattr(cfg, "gcp_project", "") or ""),
          "dataset": str(getattr(cfg, "dataset", "") or ""),
          "table": str(getattr(cfg, "table", "") or ""),
          "location": str(getattr(cfg, "location", "US") or "US"),
          "auto_create_table": bool(getattr(cfg, "auto_create_table", True)),
      },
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
    os.replace(tmp_path, inflight_path)
    published = True
    _fsync_dir(directory)
    if fcntl is None:
      os.close(fd)
      fd = None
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
) -> OutboxHandle:
  """Persists a durable 0o600 in-flight outbox batch before releasing conv_lock.

  On POSIX, acquires a non-blocking exclusive flock on the underlying inode
  before publishing ``outbox-<digest>-<batch_id>.inflight.json`` so parallel
  hooks never race to recover a batch that is still actively being published.
  Splits multi-row batches that exceed ``max_bytes`` across multiple outbox
  files so every staged file stays within the drain read cap; raises
  ``_OversizedStateFileError`` if a single row exceeds ``max_bytes``.
  """
  directory = ensure_private_dir(state_dir)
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
    cfg: Any, env: Mapping[str, Any], spool_mod: Any | None = None
) -> str:
  raw_stored = env.get("spool_dir")
  stored = str(raw_stored or "").strip() if raw_stored is not None else ""
  if not stored:
    return str(getattr(cfg, "spool_dir", "") or "")
  if "\x00" in stored:
    raise _PermanentOutboxSpoolError(
        "Refusing outbox spool_dir containing NUL byte"
    )
  expanded = os.path.expanduser(stored)
  mod = spool_mod
  if mod is None:
    mod = importlib.import_module(f"{_pkg}.spool" if _pkg else "spool")
  cfg_spool = _normalized_spool_dir_for_outbox(cfg)
  if not os.path.isabs(expanded):
    # Legacy outbox files written before config.py absolutized spool_dir can
    # carry a relative spool_dir (e.g. "spool" or "./spool"). Recover them
    # into the caller's validated configured spool_dir rather than failing.
    # Validation failures on the caller's own cfg.spool_dir raise PermissionError
    # (not _PermanentOutboxSpoolError) so fixing permissions recovers the rows.
    if not cfg_spool:
      return str(getattr(cfg, "spool_dir", "") or "")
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
    cfg: Any, env: Mapping[str, Any], *, spool_mod: Any | None = None
) -> Any:
  dest = env.get("destination")
  dest_map = dest if isinstance(dest, Mapping) else {}
  validated_spool_dir = _resolve_validated_outbox_spool_dir(
      cfg, env, spool_mod=spool_mod
  )
  return types.SimpleNamespace(
      gcp_project=str(
          dest_map.get("project")
          if dest_map.get("project") is not None
          else getattr(cfg, "gcp_project", "") or ""
      ),
      dataset=str(
          dest_map.get("dataset")
          if dest_map.get("dataset") is not None
          else getattr(cfg, "dataset", "") or ""
      ),
      table=str(
          dest_map.get("table")
          if dest_map.get("table") is not None
          else getattr(cfg, "table", "agent_events") or "agent_events"
      ),
      location=str(
          dest_map.get("location")
          if dest_map.get("location") is not None
          else getattr(cfg, "location", "US") or "US"
      ),
      auto_create_table=bool(
          dest_map.get(
              "auto_create_table", getattr(cfg, "auto_create_table", True)
          )
      ),
      dry_run=bool(env.get("dry_run", getattr(cfg, "dry_run", False))),
      spool_dir=validated_spool_dir,
      batch_size=int(getattr(cfg, "batch_size", 200) or 200),
      max_batch_bytes=int(
          getattr(cfg, "max_batch_bytes", 3 * 1024 * 1024) or 3 * 1024 * 1024
      ),
      max_row_bytes=int(
          getattr(cfg, "max_row_bytes", 512 * 1024) or 512 * 1024
      ),
      privacy_mode=str(getattr(cfg, "privacy_mode", "full") or "full"),
  )


def _outbox_matches_cfg_destination(cfg: Any, env: Mapping[str, Any]) -> bool:
  if bool(env.get("dry_run", False)) != bool(getattr(cfg, "dry_run", False)):
    return False
  stored_spool = str(env.get("spool_dir") or "").strip()
  cfg_spool = _normalized_spool_dir_for_outbox(cfg)
  if stored_spool and cfg_spool and "\x00" not in stored_spool:
    exp_stored = os.path.expanduser(stored_spool)
    if os.path.isabs(exp_stored):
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


def outbox_status(state_dir: str | os.PathLike[str]) -> dict[str, int]:
  """Returns counts of pending and quarantined outbox files in ``state_dir``."""
  counts = {"pending_files": 0, "quarantined_files": 0}
  target = Path(state_dir).expanduser()
  if not os.path.lexists(target):
    return counts
  try:
    directory = ensure_private_dir(target)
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
) -> dict[str, int]:
  """Publishes surviving durable outbox batches into spool idempotently."""
  summary = {
      "recovered_files": 0,
      "recovered_rows": 0,
      "failed_files": 0,
      "skipped_files": 0,
      "quarantined_files": 0,
  }
  target = Path(state_dir).expanduser()
  if not os.path.lexists(target):
    return summary
  directory = ensure_private_dir(target)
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
          env = json.loads(raw_bytes.decode("utf-8"))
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
        if not isinstance(env, dict):
          summary["failed_files"] += 1
          append_error_log(
              directory,
              f"Outbox envelope not a JSON object ({path.name}); removed",
          )
          _unlink_regular_matching_inode(
              path, ino=finfo.st_ino, dev=finfo.st_dev
          )
          continue
        raw_rows = env.get("rows")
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
        env_dry_run = bool(env.get("dry_run", False))
        if env_dry_run != active_dry_run:
          continue
        if conversation_id is None and not match_all_destinations:
          if not _outbox_matches_cfg_destination(cfg, env):
            continue
        try:
          target_cfg = _build_outbox_target_cfg(
              cfg, env, spool_mod=spool_mod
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
            source_privacy_mode=str(env.get("privacy_mode") or "full"),
            active_privacy_mode=active_privacy,
            max_row_bytes=max_row_bytes,
        )
        eff_batch_id = str(env.get("batch_id") or batch_id)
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
          if not _outbox_matches_cfg_destination(cfg, parsed_env):
            continue
        try:
          target_cfg = _build_outbox_target_cfg(
              cfg, parsed_env, spool_mod=spool_mod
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
) -> Iterator[dict[str, Any]]:
  """Acquires a bounded per-conversation lock and loads state, saving when write_back is True."""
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
    )
    # Applied on load and again before saving, so neither an older file nor
    # a caller can put reply text on disk under metadata_only.
    _drop_text_for_privacy_mode(state, privacy_mode)
    yield state
    if write_back:
      commit_locked_state(
          state_dir,
          conversation_id,
          state,
          privacy_mode=privacy_mode,
          unlink_replay=True,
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


def _build_replay_checkpoint(
    raw_state: dict[str, Any],
    *,
    privacy_mode: str | None = None,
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
  # Only a paused/active turn in full mode keeps redacted reply text for a
  # deferred Stop fallback; metadata_only drops reply text and keeps only bytes.
  if privacy_mode == "metadata_only":
    reply_truncated = False
  elif (turn_active or turn_preseeded) and isinstance(raw_reply, str) and raw_reply:
    raw_ver = raw_state.get("version")
    is_legacy_src = (
        not isinstance(raw_ver, int)
        or isinstance(raw_ver, bool)
        or raw_ver < _STATE_VERSION
    )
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
  completed_spans = _sanitize_completed_tool_spans(
      raw_state.get("completed_tool_spans")
  )
  tool_meta = _sanitize_step_tool_meta(raw_state.get("step_tool_meta"))
  planner_tool_names = _sanitize_planner_tool_names(
      raw_state.get("pending_planner_tool_names")
  )
  if (
      offset == 0
      and inv_num == 0
      and max_inv_num == 0
      and not turn_active
      and not turn_preseeded
      and not backlog_post
      and reply_bytes == 0
      and not replay_reply_text
      and not last_model
      and fallback_seq == 0
      and current_call_idx is None
      and not pending_llm_calls
      and not llm_call_bounds
      and not emitted_planner_calls
      and not emitted_planner_step_calls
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
      "transcript_path_hash": tpath_hash,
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
      "turn_user_hash": turn_user_hash,
      "last_assistant_text_bytes": reply_bytes,
      "last_assistant_text_truncated": reply_truncated,
      "last_model": last_model,
      "fallback_seq": fallback_seq,
      "current_call_index": current_call_idx,
      "pending_llm_call_indices": pending_llm_calls,
      "llm_call_bounds": llm_call_bounds,
      "emitted_planner_call_indices": emitted_planner_calls,
      "emitted_planner_step_calls": emitted_planner_step_calls,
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
  return ckpt


def _preserve_replay_checkpoint(
    directory: Path,
    digest: str,
    json_path: Path,
    *,
    privacy_mode: str | None = None,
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
  ckpt = _build_replay_checkpoint(parsed, privacy_mode=privacy_mode)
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
) -> int:
  """Expires stale conversation state/lock pairs into replay checkpoints."""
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
            preserved = (
                _preserve_replay_checkpoint(
                    directory, digest, json_path, privacy_mode=privacy_mode
                )
                if privacy_mode is not None
                else _preserve_replay_checkpoint(directory, digest, json_path)
            )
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
                preserved = (
                    _preserve_replay_checkpoint(
                        directory, digest, json_path, privacy_mode=privacy_mode
                    )
                    if privacy_mode is not None
                    else _preserve_replay_checkpoint(directory, digest, json_path)
                )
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
