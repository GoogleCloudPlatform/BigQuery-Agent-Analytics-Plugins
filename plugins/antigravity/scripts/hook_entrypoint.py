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

"""Fail-open hook entrypoint for all six native Antigravity hooks."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import dataclasses
import hashlib
import importlib
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import socket
import stat
import time
from typing import Any, Callable, Iterable, Mapping
import uuid


def _configure_sys_path() -> None:
  """Adds this plugin's scripts directory and drops untrusted CWD entries."""
  scripts_dir = str(Path(__file__).resolve().parent)
  cleaned = [p for p in sys.path if p not in ("", ".", scripts_dir)]
  sys.path[:] = [scripts_dir] + cleaned


def _load_siblings() -> tuple[Any, Any, Any, Any]:
  """Loads sibling plugin modules lazily so import faults stay inside fail-open."""
  pkg = __package__ or ""
  config_mod = importlib.import_module(f"{pkg}.config" if pkg else "config")
  schema_mod = importlib.import_module(f"{pkg}.schema" if pkg else "schema")
  state_mod = importlib.import_module(f"{pkg}.state" if pkg else "state")
  transcript_mod = importlib.import_module(
      f"{pkg}.transcript" if pkg else "transcript"
  )
  return config_mod, schema_mod, state_mod, transcript_mod


def _normalize_inv_id(value: str) -> str:
  pkg = __package__ or ""
  smod = importlib.import_module(f"{pkg}.state" if pkg else "state")
  return smod.normalize_inv_id(value)


def _normalize_model_tag(value: str) -> str:
  pkg = __package__ or ""
  smod = importlib.import_module(f"{pkg}.state" if pkg else "state")
  return smod.normalize_model_tag(value)


def _drop_fallbacks_for_inv(
    fallbacks: list[dict[str, Any]], inv_id: str
) -> None:
  """Drops, in place, the hook fallback latencies recorded for `inv_id`.

  The id is normalized before the emptiness check, so a blank id is a no-op
  instead of matching records keyed by the empty string.
  """
  norm_id = _normalize_inv_id(inv_id)
  if norm_id:
    fallbacks[:] = [fb for fb in fallbacks if fb.get("i") != norm_id]


def _drop_drained_fallbacks_for_inv(
    fallbacks: list[dict[str, Any]], inv_id: str, pending_calls: list[int]
) -> None:
  """Drops, in place, `inv_id`'s fallback latencies except pending calls'.

  A record of a call still in `pending_calls` is kept, so the late transcript
  step of that call can still claim its latency. Unindexed records (`c` of
  -1) are never pending, so they are dropped.
  """
  norm_id = _normalize_inv_id(inv_id)
  if norm_id:
    fallbacks[:] = [
        fb
        for fb in fallbacks
        if fb.get("i") != norm_id or fb.get("c") in pending_calls
    ]


def _keep_fallbacks_for_inv(
    fallbacks: list[dict[str, Any]], inv_id: str
) -> None:
  """Keeps, in place, only the hook fallback latencies recorded for `inv_id`.

  The id is normalized before the emptiness check, so a blank id clears every
  record instead of keeping the ones keyed by the empty string.
  """
  norm_id = _normalize_inv_id(inv_id)
  if norm_id:
    fallbacks[:] = [fb for fb in fallbacks if fb.get("i") == norm_id]
  else:
    fallbacks.clear()


_ERROR_TERMINATION_REASONS = frozenset({
    "ERROR",
    "FAILED",
    "INTERNAL_ERROR",
    "ABORTED",
    "CANCELLED_ERROR",
})

_STOP_DRAIN_MAX_CHUNKS = 64
_STOP_DRAIN_MAX_SECONDS = 1.5
_MAX_STDIN_BYTES = 4 * 1024 * 1024
_POST_TOOL_WAIT_OPEN_SPAN_S = 0.05
_POST_TOOL_WAIT_POLL_S = 0.015


def _extract_oversized_hints(prefix: str) -> tuple[list[str] | None, str | None]:
  """Extracts workspacePaths/cwd hints from a bounded JSON stdin prefix."""
  ws_paths: list[str] | None = None
  cwd: str | None = None
  decoder = json.JSONDecoder()
  for key in ("workspacePaths", "cwd"):
    token = f'"{key}"'
    search_from = 0
    while True:
      idx = prefix.find(token, search_from)
      if idx < 0:
        break
      search_from = idx + len(token)
      bs = 0
      back = idx - 1
      while back >= 0 and prefix[back] == "\\":
        bs += 1
        back -= 1
      if bs % 2 == 1:
        continue
      pos = search_from
      n = len(prefix)
      while pos < n and prefix[pos] in " \t\r\n":
        pos += 1
      if pos >= n or prefix[pos] != ":":
        continue
      pos += 1
      while pos < n and prefix[pos] in " \t\r\n":
        pos += 1
      if pos >= n:
        continue
      try:
        val, _ = decoder.raw_decode(prefix, pos)
      except (ValueError, RecursionError):
        continue
      if key == "workspacePaths" and isinstance(val, list):
        ws_paths = [str(p) for p in val if isinstance(p, str)]
        break
      if key == "cwd" and isinstance(val, str):
        cwd = val
        break
  return ws_paths, cwd


def _read_stdin_bounded(
    max_bytes: int = _MAX_STDIN_BYTES,
    *,
    hints_out: dict[str, Any] | None = None,
) -> tuple[str | None, bool]:
  """Reads up to max_bytes from stdin. Returns (text, oversized)."""
  buf = getattr(sys.stdin, "buffer", None)
  if buf is not None:
    limit = max_bytes + 1
    chunks: list[bytes] = []
    total = 0
    while total < limit:
      chunk = buf.read(min(65_536, limit - total))
      if not chunk:
        break
      chunks.append(chunk)
      total += len(chunk)
    if total > max_bytes:
      if hints_out is not None and chunks:
        prefix_parts: list[bytes] = []
        prefix_len = 0
        for c in chunks:
          take = c[: max(0, 65_536 - prefix_len)]
          prefix_parts.append(take)
          prefix_len += len(take)
          if prefix_len >= 65_536:
            break
        ws, cwd = _extract_oversized_hints(
            b"".join(prefix_parts).decode("utf-8", errors="ignore")
        )
        if ws is None or cwd is None:
          full_bytes = b"".join(chunks)
          if (ws is None and b'"workspacePaths"' in full_bytes) or (
              cwd is None and b'"cwd"' in full_bytes
          ):
            rest_ws, rest_cwd = _extract_oversized_hints(
                full_bytes.decode("utf-8", errors="ignore")
            )
            if ws is None:
              ws = rest_ws
            if cwd is None:
              cwd = rest_cwd
        hints_out["workspacePaths"] = ws
        hints_out["cwd"] = cwd
      return None, True
    return b"".join(chunks).decode("utf-8", errors="replace"), False
  raw = sys.stdin.read(max_bytes + 1)
  if len(raw.encode("utf-8", errors="replace")) > max_bytes:
    if hints_out is not None and raw:
      ws, cwd = _extract_oversized_hints(raw[:65_536])
      if (ws is None or cwd is None) and len(raw) > 65_536:
        if (ws is None and '"workspacePaths"' in raw) or (
            cwd is None and '"cwd"' in raw
        ):
          rest_ws, rest_cwd = _extract_oversized_hints(raw)
          if ws is None:
            ws = rest_ws
          if cwd is None:
            cwd = rest_cwd
      hints_out["workspacePaths"] = ws
      hints_out["cwd"] = cwd
    return None, True
  return raw, False


def _is_unemitted_user_input(step: Any, emitted_steps: set[int]) -> bool:
  if not isinstance(step, Mapping):
    return False
  if str(step.get("type") or "").upper() != "USER_INPUT":
    return False
  step_idx = step.get("step_index")
  if (
      isinstance(step_idx, int)
      and not isinstance(step_idx, bool)
      and step_idx in emitted_steps
  ):
    return False
  return True


def _tracked_tool_step_indices(
    step_tool_meta: Mapping[str, Any],
    open_tool_spans: Mapping[str, Any],
) -> set[int]:
  tracked_indices: set[int] = set()
  for raw_key in step_tool_meta:
    try:
      tracked_indices.add(int(raw_key))
    except (TypeError, ValueError):
      pass
  for entry in open_tool_spans.values():
    if isinstance(entry, Mapping):
      s_idx = entry.get("step_idx")
      if isinstance(s_idx, int) and not isinstance(s_idx, bool):
        tracked_indices.add(s_idx)
  return tracked_indices


def _has_tracked_live_tool_step(
    steps: list[dict[str, Any]],
    step_tool_meta: Mapping[str, Any],
    open_tool_spans: Mapping[str, Any],
    emitted_steps: set[int],
) -> bool:
  tracked_indices = _tracked_tool_step_indices(step_tool_meta, open_tool_spans)
  if not tracked_indices:
    return False
  for step in steps:
    s_idx = step.get("step_index")
    if (
        isinstance(s_idx, int)
        and not isinstance(s_idx, bool)
        and s_idx not in emitted_steps
        and s_idx in tracked_indices
    ):
      return True
  return False


def _is_live_turn_candidate(
    live_steps: list[dict[str, Any]],
    session_last_user_hash: str,
    pending_hook_user_hashes: list[str],
    transcript_mod: Any,
    *,
    step_tool_meta: Mapping[str, Any] | None = None,
    open_tool_spans: Mapping[str, Any] | None = None,
    emitted_steps: set[int] | None = None,
) -> bool:
  if not live_steps:
    return False
  first = live_steps[0]
  if str(first.get("type") or "").upper() != "USER_INPUT":
    return False
  first_text = transcript_mod.extract_user_request_text(
      str(first.get("content") or "")
  )
  first_hash = transcript_mod.user_input_hash(first_text) if first_text else ""
  if first_hash and first_hash in pending_hook_user_hashes:
    return False
  if session_last_user_hash and first_hash != session_last_user_hash:
    return False
  turn_completed = False
  for step in live_steps[1:]:
    stype = str(step.get("type") or "").upper()
    if stype == "PLANNER_RESPONSE":
      turn_completed = not bool(step.get("tool_calls"))
    elif transcript_mod.step_is_tool_step(step):
      turn_completed = False
  if turn_completed:
    if (step_tool_meta or open_tool_spans) and _has_tracked_live_tool_step(
        live_steps[1:],
        step_tool_meta or {},
        open_tool_spans or {},
        emitted_steps if emitted_steps is not None else set(),
    ):
      return True
    return False
  return True


def _fail_open_response(event_name: str) -> dict[str, Any]:
  """PreToolUse MUST ALWAYS allow; empty {} migrates to deny in the runtime."""
  if event_name == "PreToolUse":
    return {"decision": "allow"}
  return {}


def _now_ms() -> int:
  return int(time.time() * 1000)


def _extract_correlation_attrs(payload: Mapping[str, Any]) -> dict[str, Any]:
  out: dict[str, Any] = {}
  for src_key, dst_key in (
      ("agentName", "agent_name"),
      ("parentConversationId", "parent_conversation_id"),
      ("rootConversationId", "root_conversation_id"),
      ("executionId", "execution_id"),
  ):
    val = payload.get(src_key)
    if val is not None and val != "":
      out[dst_key] = val
  return out


def _record_transcript_identity(
    state: dict[str, Any],
    transcript_path: str,
    *,
    state_mod: Any,
) -> None:
  """Records transcript path hash and regular-file inode without advancing offset."""
  if not transcript_path:
    return
  cur_path_hash = state_mod.path_hash(transcript_path)
  prev_path_hash = str(state.get("transcript_path_hash") or "")
  if not prev_path_hash:
    state["transcript_path"] = transcript_path
    state["transcript_path_hash"] = cur_path_hash
  elif prev_path_hash != cur_path_hash:
    return
  if not int(state.get("transcript_inode") or 0):
    try:
      info = os.lstat(transcript_path)
    except OSError:
      return
    if stat.S_ISREG(info.st_mode):
      state["transcript_inode"] = int(info.st_ino)


_PRIOR_OFFSET_DIGEST_WINDOW = 256


def _read_exact_fd(fd: int, size: int) -> bytes | None:
  if size <= 0:
    return b""
  chunks: list[bytes] = []
  remaining = size
  while remaining > 0:
    chunk = os.read(fd, remaining)
    if not chunk:
      return None
    chunks.append(chunk)
    remaining -= len(chunk)
  return b"".join(chunks)


_MAX_FULL_PREFIX_DIGEST_BYTES = 8 * 1024 * 1024
_PREFIX_DIGEST_CHUNK_SIZE = 65536


def _transcript_prefix_digest_fd(fd: int, offset: int) -> str:
  """Computes a 16-hex SHA-256 digest of the transcript prefix [0, offset).

  Streams the full prefix in 64 KiB chunks whenever ``offset <= 8 MiB`` so
  any mid-prefix rewrite (even preserving exact byte length and head/tail
  windows) invalidates the saved cursor. Above 8 MiB, hashes bounded head,
  midpoint, and tail windows plus the byte offset to stay O(1).
  """
  if offset <= 0:
    return ""
  h = hashlib.sha256()
  if offset <= _MAX_FULL_PREFIX_DIGEST_BYTES:
    os.lseek(fd, 0, os.SEEK_SET)
    remaining = offset
    while remaining > 0:
      chunk = os.read(fd, min(_PREFIX_DIGEST_CHUNK_SIZE, remaining))
      if not chunk:
        return ""
      h.update(chunk)
      remaining -= len(chunk)
    return f"v2:{h.hexdigest()[:16]}"
  h.update(f"s:{offset}:".encode("ascii"))
  mid_start = max(0, (offset // 2) - (_PRIOR_OFFSET_DIGEST_WINDOW // 2))
  tail_start = max(0, offset - _PRIOR_OFFSET_DIGEST_WINDOW)
  for pos in (0, mid_start, tail_start):
    os.lseek(fd, pos, os.SEEK_SET)
    win = _read_exact_fd(fd, _PRIOR_OFFSET_DIGEST_WINDOW)
    if win is None:
      return ""
    h.update(win)
    h.update(b"\x00")
  return f"v2s:{h.hexdigest()[:16]}"


def _compute_transcript_prefix_digest(
    tpath: Path, offset: int, *, expected_inode: int = 0
) -> str:
  """Computes a versioned prefix digest for a regular transcript file.

  Streams the full prefix through 8 MiB (`v2:`) and falls back to O(1) sampled
  head/middle/tail windows (`v2s:`) above 8 MiB.
  """
  if offset <= 0:
    return ""
  flags = (
      os.O_RDONLY
      | getattr(os, "O_BINARY", 0)
      | getattr(os, "O_NOFOLLOW", 0)
      | getattr(os, "O_CLOEXEC", 0)
      | getattr(os, "O_NONBLOCK", 0)
  )
  try:
    fd = os.open(tpath, flags)
  except OSError:
    return ""
  try:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
      return ""
    cur_ino = int(info.st_ino)
    if expected_inode > 0 and cur_ino > 0 and cur_ino != expected_inode:
      return ""
    if int(info.st_size) < offset:
      return ""
    return _transcript_prefix_digest_fd(fd, offset)
  except OSError:
    return ""
  finally:
    try:
      os.close(fd)
    except OSError:
      pass


def _validate_saved_transcript_offset(
    tpath: Path,
    saved_offset: int,
    saved_inode: int = 0,
    saved_digest: str = "",
) -> int | None:
  """Verifies a saved prior transcript offset still aligns to the same file and a valid line boundary."""
  if saved_offset <= 0:
    return None
  flags = (
      os.O_RDONLY
      | getattr(os, "O_BINARY", 0)
      | getattr(os, "O_NOFOLLOW", 0)
      | getattr(os, "O_CLOEXEC", 0)
      | getattr(os, "O_NONBLOCK", 0)
  )
  try:
    fd = os.open(tpath, flags)
  except OSError:
    return None
  try:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
      return None
    cur_ino = int(info.st_ino)
    if saved_inode > 0 and cur_ino > 0 and cur_ino != saved_inode:
      return None
    file_size = int(info.st_size)
    if file_size < saved_offset:
      return None
    os.lseek(fd, saved_offset - 1, os.SEEK_SET)
    if os.read(fd, 1) != b"\n":
      return None
    if file_size > saved_offset:
      remaining = min(4096, file_size - saved_offset)
      first_non_ws = b""
      while remaining > 0:
        chunk = os.read(fd, min(1024, remaining))
        if not chunk:
          break
        remaining -= len(chunk)
        stripped = chunk.lstrip(b" \t\r\n")
        if stripped:
          first_non_ws = stripped[:1]
          break
      if first_non_ws and first_non_ws != b"{":
        return None
    if saved_digest and saved_digest.startswith(("v2:", "v2s:")):
      cur_digest = _transcript_prefix_digest_fd(fd, saved_offset)
      if not cur_digest or cur_digest != saved_digest:
        return None
    return cur_ino
  except OSError:
    return None
  finally:
    try:
      os.close(fd)
    except OSError:
      pass


def _save_prior_transcript_offset(
    state: dict[str, Any],
    path_hash_val: str,
    offset: int,
    *,
    inode: int = 0,
    digest: str = "",
    state_mod: Any,
) -> None:
  if not path_hash_val or not state_mod._is_hex_hash(path_hash_val) or offset <= 0:
    return
  prior = state.get("prior_transcript_offsets")
  out = dict(prior) if isinstance(prior, dict) else {}
  out.pop(path_hash_val, None)
  valid_digest = (
      digest
      if isinstance(digest, str) and state_mod._is_valid_prefix_digest(digest)
      else ""
  )
  if inode > 0 or valid_digest:
    entry: dict[str, int | str] = {"o": int(offset)}
    if inode > 0:
      entry["i"] = int(inode)
    if valid_digest:
      entry["d"] = valid_digest
    out[path_hash_val] = entry
  else:
    out[path_hash_val] = int(offset)
  max_entries = int(getattr(state_mod, "_MAX_PRIOR_TRANSCRIPT_OFFSETS", 16))
  if len(out) > max_entries:
    keys = list(out.keys())[-max_entries:]
    out = {k: out[k] for k in keys}
  state["prior_transcript_offsets"] = out


def _has_unemitted_planner_step(
    steps: list[dict[str, Any]] | None,
    emitted_planner_steps_set: set[int],
    *,
    state_mod: Any,
) -> bool:
  if not steps:
    return False
  for s in steps:
    if str(s.get("type") or "").upper() != "PLANNER_RESPONSE":
      continue
    s_idx = state_mod._sanitize_step_index(s.get("step_index"))
    if s_idx is None or s_idx not in emitted_planner_steps_set:
      return True
  return False


def _matches_consumed_transcript_step_in_memory(
    transcript_path: str,
    consumed_offset: int,
    target_step_indices: set[int],
    *,
    model_output: str,
    model_thinking: str,
    cur_telemetry: Mapping[str, Any],
    fallback_model: str,
    sanitize_mod: Any,
    transcript_mod: Any,
) -> set[int]:
  """Returns step indices in [0, consumed_offset) matching `(model_output, model_thinking)` in memory.

  Reads only the already-consumed prefix of `transcript_path` (bounded to
  <= 8 MiB) via `iter_transcript_steps` (`O_NOFOLLOW`) and compares full
  content signatures ephemerally in memory without persisting raw text or
  content hashes to disk.
  """
  if (
      not transcript_path
      or consumed_offset <= 0
      or consumed_offset > _MAX_FULL_PREFIX_DIGEST_BYTES
      or not target_step_indices
  ):
    return set()
  tpath = Path(transcript_path)
  if not os.path.lexists(tpath):
    return set()
  prefix_steps: list[dict[str, Any]] = []
  cur_off = 0
  while cur_off < consumed_offset:
    try:
      chunk_steps, new_off, _ = transcript_mod.iter_transcript_steps(
          tpath,
          offset=cur_off,
          max_bytes=min(262_144, consumed_offset - cur_off),
          prev_inode=None,
      )
    except Exception:
      return set()
    if chunk_steps:
      prefix_steps.extend(chunk_steps)
    if new_off <= cur_off:
      break
    cur_off = new_off
  if not prefix_steps:
    return set()
  mem_full, mem_out = _content_sigs(
      model_output,
      model_thinking,
      privacy_mode="full",
      sanitize_mod=sanitize_mod,
  )
  matched: set[int] = set()
  for step in prefix_steps:
    if str(step.get("type") or "").upper() != "PLANNER_RESPONSE":
      continue
    s_idx = step.get("step_index")
    if (
        not isinstance(s_idx, int)
        or isinstance(s_idx, bool)
        or s_idx not in target_step_indices
    ):
      continue
    p_tel = _extract_call_telemetry(step, fallback_model=fallback_model)
    if not _telemetry_compatible(p_tel, cur_telemetry):
      continue
    step_content = str(step.get("content") or "")
    step_thinking = str(step.get("thinking") or "")
    if not model_output and not model_thinking:
      if not step_content and not step_thinking:
        matched.add(s_idx)
      continue
    p_full, p_out = _content_sigs(
        step_content,
        step_thinking,
        privacy_mode="full",
        sanitize_mod=sanitize_mod,
    )
    if p_full == mem_full or (not model_thinking and p_out == mem_out):
      matched.add(s_idx)
  return matched


def _tail_transcript_into_state(
    state: dict[str, Any],
    transcript_path: str,
    state_dir: str,
    *,
    state_mod: Any,
    transcript_mod: Any,
    drain_all: bool = False,
    privacy_mode: str = "",
    env: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
  state.pop("_active_cursor_reset", None)
  if not transcript_path:
    return []
  tpath = Path(transcript_path)
  if not os.path.lexists(tpath):
    return []
  eff_pm = privacy_mode or str(state.get("privacy_mode") or "")
  skip_digest = eff_pm == "metadata_only"
  prev_path = str(state.get("transcript_path") or "")
  prev_path_hash = str(state.get("transcript_path_hash") or "")
  cur_path_hash = state_mod.path_hash(transcript_path)
  cur_offset = int(state.get("transcript_offset") or 0)
  cur_inode = int(state.get("transcript_inode") or 0)
  cur_digest = "" if skip_digest else str(state.get("transcript_prefix_digest") or "")
  start_offset = cur_offset
  start_inode = cur_inode
  switched_path = (prev_path and prev_path != transcript_path) or (
      not prev_path and prev_path_hash and prev_path_hash != cur_path_hash
  )
  active_reset = False
  if switched_path:
    leave_hash = prev_path_hash or (
        state_mod.path_hash(prev_path) if prev_path else ""
    )
    if leave_hash and leave_hash != cur_path_hash and cur_offset > 0:
      save_digest = ""
      if not skip_digest:
        save_digest = cur_digest
        if not save_digest and prev_path:
          save_digest = _compute_transcript_prefix_digest(
              Path(prev_path), cur_offset, expected_inode=cur_inode
          )
      _save_prior_transcript_offset(
          state,
          leave_hash,
          cur_offset,
          inode=cur_inode,
          digest=save_digest,
          state_mod=state_mod,
      )
    cur_offset = 0
    cur_inode = 0
    cur_digest = ""
    prior_offsets = state.get("prior_transcript_offsets")
    if isinstance(prior_offsets, dict) and cur_path_hash in prior_offsets:
      saved_entry = prior_offsets.pop(cur_path_hash, None)
      saved_off = 0
      saved_ino = 0
      saved_dig = ""
      if isinstance(saved_entry, int) and not isinstance(saved_entry, bool):
        saved_off = saved_entry
      elif isinstance(saved_entry, dict):
        raw_off = saved_entry.get("o")
        raw_ino = saved_entry.get("i", 0)
        raw_dig = saved_entry.get("d", "")
        if isinstance(raw_off, int) and not isinstance(raw_off, bool):
          saved_off = raw_off
        if isinstance(raw_ino, int) and not isinstance(raw_ino, bool):
          saved_ino = raw_ino
        if (
            not skip_digest
            and isinstance(raw_dig, str)
            and state_mod._is_valid_prefix_digest(raw_dig)
        ):
          saved_dig = raw_dig
      if saved_off > 0:
        restored_ino = _validate_saved_transcript_offset(
            tpath,
            saved_off,
            saved_inode=saved_ino,
            saved_digest=saved_dig,
        )
        if restored_ino is not None:
          cur_offset = saved_off
          cur_inode = restored_ino
          cur_digest = saved_dig
  else:
    if (
        cur_path_hash
        and isinstance(state.get("prior_transcript_offsets"), dict)
        and cur_path_hash in state["prior_transcript_offsets"]
    ):
      state["prior_transcript_offsets"].pop(cur_path_hash, None)
    if cur_offset > 0:
      validated_ino = _validate_saved_transcript_offset(
          tpath,
          cur_offset,
          saved_inode=cur_inode,
          saved_digest=cur_digest,
      )
      if validated_ino is None:
        cur_offset = 0
        cur_inode = 0
        cur_digest = ""
        active_reset = True
      elif cur_inode <= 0 and validated_ino > 0:
        cur_inode = validated_ino

  collected: list[dict[str, Any]] = []
  max_iters = _STOP_DRAIN_MAX_CHUNKS if drain_all else 1
  deadline = time.monotonic() + _STOP_DRAIN_MAX_SECONDS
  for _ in range(max_iters):
    try:
      steps, new_offset, new_inode = transcript_mod.iter_transcript_steps(
          tpath, offset=cur_offset, prev_inode=cur_inode or None
      )
    except Exception as exc:
      state_mod.append_error_log(
          state_dir,
          f"Transcript tail skipped ({type(exc).__name__}): {exc}",
          env=env,
      )
      break
    collected.extend(steps)
    progressed = (new_offset != cur_offset) or (new_inode != cur_inode)
    cur_offset = new_offset
    cur_inode = new_inode
    if not drain_all or not progressed or time.monotonic() >= deadline:
      break

  if skip_digest or cur_offset <= 0:
    cur_digest = ""
  elif (
      switched_path
      or active_reset
      or cur_offset != start_offset
      or cur_inode != start_inode
      or not cur_digest.startswith(("v2:", "v2s:"))
  ):
    cur_digest = _compute_transcript_prefix_digest(
        tpath, cur_offset, expected_inode=cur_inode
    )

  state["transcript_path"] = transcript_path
  state["transcript_path_hash"] = cur_path_hash
  state["transcript_offset"] = cur_offset
  state["transcript_inode"] = cur_inode
  state["transcript_prefix_digest"] = cur_digest
  if active_reset:
    state["_active_cursor_reset"] = True
  return collected


def _transcript_cursor_rotated(
    prev_path: str,
    prev_path_hash: str,
    prev_offset: int,
    prev_inode: int,
    st: Mapping[str, Any],
) -> bool:
  if bool(st.get("_active_cursor_reset")):
    return True
  cur_path = str(st.get("transcript_path") or "")
  cur_hash = str(st.get("transcript_path_hash") or "")
  cur_offset = int(st.get("transcript_offset") or 0)
  cur_inode = int(st.get("transcript_inode") or 0)
  if prev_path and cur_path and prev_path != cur_path:
    return True
  if (not prev_path or not cur_path) and prev_path_hash and cur_hash and prev_path_hash != cur_hash:
    return True
  if prev_inode > 0 and cur_inode > 0 and cur_inode != prev_inode:
    return True
  if prev_offset > 0 and cur_offset < prev_offset:
    return True
  return False


def _incoming_transcript_rotated(
    st: Mapping[str, Any],
    transcript_path: str,
    *,
    state_mod: Any,
    privacy_mode: str = "",
) -> bool:
  if not transcript_path:
    return False
  prev_path = str(st.get("transcript_path") or "")
  prev_hash = str(st.get("transcript_path_hash") or "")
  cur_hash = state_mod.path_hash(transcript_path)
  if prev_path and prev_path != transcript_path:
    return True
  if not prev_path and prev_hash and cur_hash and prev_hash != cur_hash:
    return True
  prev_ino = int(st.get("transcript_inode") or 0)
  prev_off = int(st.get("transcript_offset") or 0)
  if prev_ino <= 0 and prev_off <= 0:
    return False
  try:
    info = os.lstat(transcript_path)
  except OSError:
    return False
  if not stat.S_ISREG(info.st_mode):
    return False
  if prev_ino > 0 and int(info.st_ino) > 0 and int(info.st_ino) != prev_ino:
    return True
  if prev_off > 0:
    if int(info.st_size) < prev_off:
      return True
    eff_pm = privacy_mode or str(st.get("privacy_mode") or "")
    saved_dig = (
        ""
        if eff_pm == "metadata_only"
        else str(st.get("transcript_prefix_digest") or "")
    )
    if (
        _validate_saved_transcript_offset(
            Path(transcript_path),
            prev_off,
            saved_inode=prev_ino,
            saved_digest=saved_dig,
        )
        is None
    ):
      return True
  return False


def _record_prior_transcript_path_hash(
    st: dict[str, Any],
    prev_path_hash: str,
    cur_path_hash: str,
) -> None:
  prior = list(st.get("prior_transcript_path_hashes") or [])
  changed = False
  if cur_path_hash and cur_path_hash in prior:
    prior.remove(cur_path_hash)
    changed = True
  if prev_path_hash and cur_path_hash and prev_path_hash != cur_path_hash:
    if prev_path_hash in prior:
      prior.remove(prev_path_hash)
    prior.append(prev_path_hash)
    changed = True
  if changed:
    st["prior_transcript_path_hashes"] = prior[-8:]


def _is_stale_rotated_steps(
    steps: list[dict[str, Any]] | None,
    *,
    emitted_steps: set[int],
    turn_user_hash: str,
    transcript_mod: Any,
) -> bool:
  if not turn_user_hash or not steps:
    return False
  hashes = [
      transcript_mod.user_input_hash(str(s.get("content") or ""))
      for s in steps
      if _is_unemitted_user_input(s, emitted_steps)
      and isinstance(s.get("content"), str)
      and str(s.get("content") or "").strip()
  ]
  return bool(hashes and turn_user_hash not in hashes)


def _pop_pending_hook_turn_ids(
    pending_hook_turns: list[dict[str, Any]],
    uhash: str,
    conversation_id: str,
    fallback_st: Mapping[str, Any],
) -> tuple[str, str, str]:
  for idx, entry in enumerate(pending_hook_turns):
    if entry.get("h") == uhash:
      pending_hook_turns.pop(idx)
      inv_num = entry.get("n")
      t_id = entry.get("t")
      p_span = entry.get("s")
      if (
          isinstance(inv_num, int)
          and not isinstance(inv_num, bool)
          and inv_num > 0
          and isinstance(t_id, str)
          and t_id
          and isinstance(p_span, str)
          and p_span
      ):
        return t_id, _normalize_inv_id(f"{conversation_id}:inv-{inv_num}"), p_span
      break
  return (
      str(fallback_st["trace_id"]),
      str(fallback_st["invocation_id"]),
      str(fallback_st["invocation_span_id"]),
  )


def _sync_pending_hook_turns(
    pending_hook_turns: list[dict[str, Any]],
    pending_hook_user_hashes: list[str],
) -> None:
  if not pending_hook_turns:
    return
  remaining: dict[str, int] = {}
  for uhash in pending_hook_user_hashes:
    remaining[uhash] = remaining.get(uhash, 0) + 1
  kept_reversed: list[dict[str, Any]] = []
  for entry in reversed(pending_hook_turns):
    ehash = entry.get("h")
    if isinstance(ehash, str) and remaining.get(ehash, 0) > 0:
      remaining[ehash] -= 1
      kept_reversed.append(entry)
  pending_hook_turns[:] = list(reversed(kept_reversed))


def _alloc_invocation_num(state: dict[str, Any]) -> int:
  next_num = max(
      int(state.get("max_invocation_num") or 0),
      int(state.get("invocation_num") or 0),
  ) + 1
  state["max_invocation_num"] = next_num
  return next_num


def _ensure_active_turn(
    state: dict[str, Any],
    conversation_id: str,
    now_ms: int,
    *,
    awaiting_user_input: bool = False,
    awaiting_emitted_steps: set[int] | None = None,
) -> tuple[str, str, str]:
  trace_id = str(state.get("trace_id") or "")
  inv_id = str(state.get("invocation_id") or "")
  inv_span = str(state.get("invocation_span_id") or "")
  if not trace_id or not inv_id or not inv_span:
    inv_num = _alloc_invocation_num(state)
    state["invocation_num"] = inv_num
    trace_id = uuid.uuid4().hex
    inv_id = _normalize_inv_id(f"{conversation_id}:inv-{inv_num}")
    inv_span = uuid.uuid4().hex[:16]
    state["trace_id"] = trace_id
    state["invocation_id"] = inv_id
    state["invocation_span_id"] = inv_span
    state["invocation_start_ms"] = now_ms
    state["turn_active"] = True
    state["turn_awaiting_user_input"] = awaiting_user_input
    state["awaiting_emitted_steps"] = []
    if awaiting_emitted_steps is not None:
      awaiting_emitted_steps.clear()
    state["fallback_seq"] = 0
    state["last_stopped_turn"] = {}
    state["turn_had_post_inv"] = False
    state["turn_had_tx_planner"] = False
    state["turn_emitted_tx_count"] = 0
    state["turn_transcript_rotated"] = False
  return trace_id, inv_id, inv_span


def _deterministic_tool_span(
    schema_mod: Any,
    conversation_id: str,
    tool_call_id: str,
    has_step_idx: bool,
    step_idx: Any,
) -> str:
  if tool_call_id:
    seed = f"agy:{conversation_id}:tool:{tool_call_id}"
  elif has_step_idx:
    seed = f"agy:{conversation_id}:tool:step:{step_idx}"
  else:
    seed = ""
  return (
      schema_mod.deterministic_span(seed, chars=16)
      if seed
      else uuid.uuid4().hex[:16]
  )


def _has_tool_span_entry(
    spans: Mapping[str, Any],
    tool_call_id: str,
    has_step_idx: bool,
    step_idx: Any,
) -> bool:
  if tool_call_id and tool_call_id in spans:
    return True
  if has_step_idx and f"step:{step_idx}" in spans:
    return True
  if not tool_call_id and has_step_idx:
    for entry in spans.values():
      if isinstance(entry, Mapping) and entry.get("step_idx") == step_idx:
        return True
  return False


def _pop_tool_span_entry(
    spans: dict[str, Any],
    tool_call_id: str,
    has_step_idx: bool,
    step_idx: Any,
) -> dict[str, Any] | None:
  if tool_call_id and tool_call_id in spans:
    entry = spans.pop(tool_call_id)
    return dict(entry) if isinstance(entry, Mapping) else None
  if has_step_idx and f"step:{step_idx}" in spans:
    entry = spans.pop(f"step:{step_idx}")
    return dict(entry) if isinstance(entry, Mapping) else None
  if not tool_call_id and has_step_idx:
    for key, entry in list(spans.items()):
      if isinstance(entry, Mapping) and entry.get("step_idx") == step_idx:
        spans.pop(key)
        return dict(entry)
  return None


def _extract_bounds_map(
    state: Mapping[str, Any],
) -> dict[int, dict[str, int]]:
  raw = state.get("llm_call_bounds")
  if not isinstance(raw, Mapping):
    return {}
  out: dict[int, dict[str, int]] = {}
  for k, v in raw.items():
    if not isinstance(v, Mapping):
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
    if entry:
      out[call_i] = entry
  return out


def _safe_nonneg_int(raw: Any, default: int = 0) -> int:
  if raw is None or isinstance(raw, (bool, float)):
    return default
  try:
    val = int(raw)
  except (TypeError, ValueError, OverflowError):
    return default
  return val if val >= 0 else default


def _record_llm_call_bound(
    llm_call_bounds: dict[str, dict[str, int]],
    call_idx: int | None,
    *,
    min_step: int | None = None,
    exact_step: int | None = None,
    text_fallback: bool = False,
) -> None:
  if call_idx is None or isinstance(call_idx, bool) or call_idx < 0:
    return
  key = str(call_idx)
  entry = llm_call_bounds.get(key)
  if not isinstance(entry, dict):
    entry = {}
  if (
      isinstance(min_step, int)
      and not isinstance(min_step, bool)
      and min_step >= 0
  ):
    existing_min = entry.get("min")
    if (
        isinstance(existing_min, int)
        and not isinstance(existing_min, bool)
        and existing_min >= 0
    ):
      entry["min"] = max(existing_min, min_step)
    else:
      entry["min"] = min_step
    existing_exact = entry.get("exact")
    if (
        isinstance(existing_exact, int)
        and not isinstance(existing_exact, bool)
        and entry["min"] > existing_exact
    ):
      entry.pop("exact", None)
  if (
      isinstance(exact_step, int)
      and not isinstance(exact_step, bool)
      and exact_step >= 0
  ):
    existing_min = entry.get("min")
    has_existing_min = (
        isinstance(existing_min, int)
        and not isinstance(existing_min, bool)
        and existing_min >= 0
    )
    if not has_existing_min or exact_step >= existing_min:
      entry["exact"] = exact_step
      entry["min"] = exact_step
  if text_fallback:
    entry["text_fallback"] = 1
  if entry:
    llm_call_bounds[key] = entry


def _call_step_interval(
    call_idx: int,
    bounds_map: Mapping[int, Mapping[str, int]],
) -> tuple[int | None, int | None]:
  """Returns [lo, hi) step_index bounds implied for call_idx."""
  lo: int | None = None
  hi: int | None = None
  own = bounds_map.get(call_idx)
  if isinstance(own, Mapping):
    exact = own.get("exact")
    if isinstance(exact, int) and not isinstance(exact, bool) and exact >= 0:
      return exact, exact + 1
    bmin = own.get("min")
    if isinstance(bmin, int) and not isinstance(bmin, bool) and bmin >= 0:
      lo = bmin
  for other_call, other_bounds in bounds_map.items():
    if other_call >= call_idx or not isinstance(other_bounds, Mapping):
      continue
    o_exact = other_bounds.get("exact")
    if isinstance(o_exact, int) and not isinstance(o_exact, bool) and o_exact >= 0:
      lo = (o_exact + 1) if lo is None else max(lo, o_exact + 1)
    o_min = other_bounds.get("min")
    if isinstance(o_min, int) and not isinstance(o_min, bool) and o_min >= 0:
      lo = o_min if lo is None else max(lo, o_min)
  min_upper = lo if lo is not None else 0
  for other_call, other_bounds in bounds_map.items():
    if other_call <= call_idx or not isinstance(other_bounds, Mapping):
      continue
    for bkey in ("min", "exact"):
      bval = other_bounds.get(bkey)
      if (
          isinstance(bval, int)
          and not isinstance(bval, bool)
          and bval > min_upper
      ):
        hi = bval if hi is None else min(hi, bval)
  return lo, hi


def _step_in_interval(
    step_idx: int, interval: tuple[int | None, int | None]
) -> bool:
  lo, hi = interval
  if lo is not None and step_idx < lo:
    return False
  if hi is not None and step_idx >= hi:
    return False
  return True


def _merge_planner_meta_in_transcript_order(
    matched_meta: list[dict[str, int | None]],
    emitted_meta: list[dict[str, int | None]],
) -> list[dict[str, int | None]]:
  if not matched_meta:
    return emitted_meta
  if not emitted_meta:
    return matched_meta
  tagged: list[tuple[int, int, int, dict[str, int | None]]] = []
  for seq, item in enumerate(matched_meta):
    s_idx = item.get("step_index")
    has_idx = isinstance(s_idx, int) and not isinstance(s_idx, bool)
    tagged.append((0 if has_idx else 1, s_idx if has_idx else 0, seq, item))
  base_seq = len(matched_meta)
  for seq, item in enumerate(emitted_meta):
    s_idx = item.get("step_index")
    has_idx = isinstance(s_idx, int) and not isinstance(s_idx, bool)
    tagged.append(
        (0 if has_idx else 1, s_idx if has_idx else 0, base_seq + seq, item)
    )
  tagged.sort(key=lambda t: (t[0], t[1], t[2]))
  return [t[3] for t in tagged]


def _advance_turn_tx_floor(
    cur_floor: int,
    planner_meta: list[dict[str, int | None]],
    *,
    max_call_floor: int | None = None,
    err_call_floor: int | None = None,
) -> int:
  if not planner_meta:
    return max(0, int(cur_floor or 0))
  out = max(0, int(cur_floor or 0))
  has_non_err_or_explicit = False
  unindexed_err = 0
  for meta in planner_meta:
    c_idx = meta.get("call_index")
    if isinstance(c_idx, int) and not isinstance(c_idx, bool) and c_idx >= 0:
      has_non_err_or_explicit = True
      out = max(out, c_idx + 1)
    elif meta.get("is_error"):
      unindexed_err += 1
    else:
      has_non_err_or_explicit = True
      prev_out = out
      out += 1
      if max_call_floor is not None and out > max_call_floor:
        out = max(prev_out, max_call_floor)
  if unindexed_err > 0 and not has_non_err_or_explicit:
    eff_err_cap = err_call_floor if err_call_floor is not None else max_call_floor
    if eff_err_cap is not None:
      out = min(out + unindexed_err, max(out, eff_err_cap))
    else:
      out += unindexed_err
  return out


def _current_call_floor_cap(
    st: Mapping[str, Any], incoming_call_num: int | None = None
) -> int | None:
  if (
      isinstance(incoming_call_num, int)
      and not isinstance(incoming_call_num, bool)
      and incoming_call_num > 0
  ):
    return incoming_call_num
  cur_c = st.get("current_call_index")
  if isinstance(cur_c, int) and not isinstance(cur_c, bool) and cur_c >= 0:
    return cur_c + 1
  return None


def _update_last_stopped_et_ec(
    lst_dict: dict[str, Any],
    planner_meta: list[dict[str, int | None]],
    *,
    rewound: bool = False,
) -> bool:
  eff_meta = (
      [
          m
          for m in planner_meta
          if isinstance(m.get("step_index"), int)
          and not isinstance(m.get("step_index"), bool)
      ]
      if rewound
      else planner_meta
  )
  if not eff_meta:
    return False
  changed = False
  prev_et = int(lst_dict.get("et") or 0)
  new_et = _advance_turn_tx_floor(prev_et, eff_meta)
  if new_et > prev_et:
    lst_dict["et"] = new_et
    changed = True
  ec_set = {
      int(c)
      for c in (lst_dict.get("ec") or ())
      if isinstance(c, int) and not isinstance(c, bool) and c >= 0
  }
  prev_ec_len = len(ec_set)
  for m in eff_meta:
    c_idx = m.get("call_index")
    if isinstance(c_idx, int) and not isinstance(c_idx, bool) and c_idx >= 0:
      ec_set.add(c_idx)
  if len(ec_set) > prev_ec_len:
    lst_dict["ec"] = sorted(ec_set)[-32:]
    changed = True
  return changed


def _record_emitted_planner_calls(
    emitted_rows: list[dict[str, Any]],
    emitted_planner_call_indices: set[int],
    emitted_planner_step_calls: dict[str, int] | None = None,
    *,
    emitted_planner_meta: list[dict[str, int | None]] | None = None,
) -> None:
  if emitted_planner_meta is not None:
    for meta in emitted_planner_meta:
      c_idx = meta.get("call_index")
      if isinstance(c_idx, int) and not isinstance(c_idx, bool) and c_idx >= 0:
        emitted_planner_call_indices.add(c_idx)
        if emitted_planner_step_calls is not None:
          s_idx = meta.get("step_index")
          if isinstance(s_idx, int) and not isinstance(s_idx, bool) and s_idx >= 0:
            emitted_planner_step_calls[str(s_idx)] = c_idx
    return
  for row in emitted_rows:
    if row.get("event_type") not in ("LLM_RESPONSE", "LLM_ERROR"):
      continue
    raw_attrs = row.get("attributes")
    if isinstance(raw_attrs, str):
      try:
        row_attrs = json.loads(raw_attrs)
      except ValueError:
        continue
    elif isinstance(raw_attrs, Mapping):
      row_attrs = raw_attrs
    else:
      continue
    if not isinstance(row_attrs, Mapping):
      continue
    c_idx = row_attrs.get("call_index")
    if isinstance(c_idx, int) and not isinstance(c_idx, bool) and c_idx >= 0:
      emitted_planner_call_indices.add(c_idx)
      if emitted_planner_step_calls is not None:
        s_idx = row_attrs.get("step_index")
        if isinstance(s_idx, int) and not isinstance(s_idx, bool) and s_idx >= 0:
          emitted_planner_step_calls[str(s_idx)] = c_idx


_MAX_INT64 = (1 << 63) - 1


def _planner_field_is_truncated(raw_trunc: Any, names: tuple[str, ...]) -> bool:
  if not raw_trunc:
    return False
  if isinstance(raw_trunc, (list, tuple, set, frozenset)):
    return any(
        isinstance(item, str) and item.strip().lower() in names
        for item in raw_trunc
    )
  if isinstance(raw_trunc, Mapping):
    return any(
        isinstance(k, str) and k.strip().lower() in names and bool(v)
        for k, v in raw_trunc.items()
    )
  if isinstance(raw_trunc, str):
    return raw_trunc.strip().lower() in names
  return bool(raw_trunc)


def _planner_step_text_field(step_obj: Mapping[str, Any]) -> str:
  for key in ("content", "response", "text"):
    val = str(step_obj.get(key) or "")
    if val:
      return val
  return ""


def _planner_strip_trunc_marker(
    text: str, *, field_truncated: bool
) -> tuple[str, bool]:
  if text.endswith("...[TRUNCATED]"):
    return text[: -len("...[TRUNCATED]")].rstrip(), True
  if field_truncated:
    if text.endswith("..."):
      return text[:-3].rstrip(), True
    return text, True
  return text, False


_REDACTED_MARKER_RE = re.compile(r"\[REDACTED(?::[^\]]+)?\]")


def _normalize_redacted_text(text: str, sanitize_mod: Any) -> str:
  red = str(sanitize_mod.redact_text(text))
  return _REDACTED_MARKER_RE.sub("[REDACTED]", red)


def _error_text_matches_output(
    err_text: str,
    exp_out: str,
    *,
    exp_truncated: bool = False,
    sanitize_mod: Any = None,
) -> bool:
  if not err_text or not exp_out:
    return False
  if _planner_text_matches(
      err_text,
      exp_out,
      step_truncated=False,
      exp_truncated=exp_truncated,
      sanitize_mod=sanitize_mod,
  ):
    return True
  candidates: list[tuple[str, str]] = [(err_text, exp_out)]
  if sanitize_mod is not None:
    red_err = _normalize_redacted_text(err_text, sanitize_mod)
    red_exp = _normalize_redacted_text(exp_out, sanitize_mod)
    if red_err and red_exp:
      candidates.append((red_err, red_exp))
  for cand_err, cand_exp in candidates:
    if len(_REDACTED_MARKER_RE.sub("", cand_err).strip()) < 8:
      continue
    if len(cand_exp) > len(cand_err) + 64:
      continue
    if cand_exp.startswith(cand_err):
      return True
    if cand_err in cand_exp and cand_exp.lstrip().lower().startswith(
        ("error", "failed", "exception", "llm error", "api error", "[error]")
    ):
      return True
  return False


def _planner_text_matches(
    step_text: str,
    exp_text: str,
    *,
    step_truncated: bool,
    exp_truncated: bool = False,
    sanitize_mod: Any = None,
) -> bool:
  if step_text == exp_text:
    return True
  if not step_text or not exp_text:
    return False
  candidates: list[tuple[str, str]] = [(step_text, exp_text)]
  if sanitize_mod is not None:
    red_step = _normalize_redacted_text(step_text, sanitize_mod)
    red_exp = _normalize_redacted_text(exp_text, sanitize_mod)
    if red_step == red_exp:
      return True
    candidates.append((red_step, red_exp))
  for s_cand, e_cand in candidates:
    step_stem, step_is_trunc = _planner_strip_trunc_marker(
        s_cand, field_truncated=step_truncated
    )
    exp_stem, exp_is_trunc = _planner_strip_trunc_marker(
        e_cand, field_truncated=exp_truncated
    )
    if (
        step_is_trunc
        and len(step_stem) >= 16
        and exp_stem.startswith(step_stem)
    ):
      return True
    if (
        exp_is_trunc
        and len(exp_stem) >= 16
        and step_stem.startswith(exp_stem)
    ):
      return True
  return False


def _planner_step_contradicts_post(
    step_obj: Mapping[str, Any],
    *,
    model_output: str = "",
    model_thinking: str = "",
    model_name: str = "",
    output_truncated: bool = False,
    thinking_truncated: bool = False,
    sanitize_mod: Any = None,
) -> bool:
  """Returns True when a PLANNER_RESPONSE step contradicts a PostInvocation payload."""
  s_model = str(step_obj.get("model") or "").strip()
  exp_model = model_name.strip()
  if s_model and exp_model and s_model != exp_model:
    return True
  raw_trunc = step_obj.get("truncated_fields")
  content_trunc = _planner_field_is_truncated(
      raw_trunc, ("content", "response", "text")
  )
  thinking_trunc = _planner_field_is_truncated(raw_trunc, ("thinking",))
  s_content = _planner_step_text_field(step_obj)
  s_thinking = str(step_obj.get("thinking") or "")
  is_error_step = (
      str(step_obj.get("status") or "").strip().upper() in ("ERROR", "INVALID")
      or bool(step_obj.get("error"))
  )
  exp_out = model_output.strip()
  exp_think = model_thinking.strip()
  if exp_out:
    err_exempt = False
    if is_error_step and not s_content.strip():
      s_err = str(step_obj.get("error") or "").strip()
      err_exempt = bool(
          s_err
          and _error_text_matches_output(
              s_err,
              exp_out,
              exp_truncated=output_truncated,
              sanitize_mod=sanitize_mod,
          )
      )
    if (
        not err_exempt
        and not _planner_text_matches(
            s_content.strip(),
            exp_out,
            step_truncated=content_trunc,
            exp_truncated=output_truncated,
            sanitize_mod=sanitize_mod,
        )
    ):
      return True
    if (
        exp_think
        and s_thinking.strip()
        and not _planner_text_matches(
            s_thinking.strip(),
            exp_think,
            step_truncated=thinking_trunc,
            exp_truncated=thinking_truncated,
            sanitize_mod=sanitize_mod,
        )
    ):
      return True
    return False
  if exp_think:
    if s_content.strip():
      return True
    if not _planner_text_matches(
        s_thinking.strip(),
        exp_think,
        step_truncated=thinking_trunc,
        exp_truncated=thinking_truncated,
        sanitize_mod=sanitize_mod,
    ):
      return True
    return False
  return False


@dataclasses.dataclass
class _TurnSteps:
  """How a batch of transcript steps splits between the prior turn and this one.

  Attributes:
    cur_turn_user_pos: Position of this turn's own USER_INPUT, if any.
    has_cur_turn_user: Whether the batch holds this turn's USER_INPUT.
    unhooked_new_user_pos: Position of the first USER_INPUT of a later,
      unhooked turn, if any.
    error_message_positions: Positions of all ERROR_MESSAGE steps.
    unemitted_planners: Unemitted PLANNER_RESPONSE steps with their
      positions, one per step index.
    awaiting_cur_turn_user: Whether this turn's USER_INPUT is still to come,
      so the steps so far are late steps of the prior turn.
    awaiting_all_prior: Whether every planner step is a late prior step.
    quota_left: Pending prior-turn calls that no late step claimed.
    quota_prior_pos: Positions of planner steps that claimed a pending
      prior-turn call.
    prior_em_pos: Positions of ERROR_MESSAGE steps that claimed a pending
      prior-turn call.
    prior_phantom: Whether a step of this turn showed up while prior calls
      were still pending, so those calls show no step.
    prior_positions: Positions of all steps that belong to the prior turn.
    call_free_pos: Positions of the prior steps that take no call of this
      turn.
  """

  cur_turn_user_pos: int | None = None
  has_cur_turn_user: bool = False
  unhooked_new_user_pos: int | None = None
  error_message_positions: list[int] = dataclasses.field(default_factory=list)
  unemitted_planners: list[tuple[int, dict[str, Any]]] = dataclasses.field(
      default_factory=list
  )
  awaiting_cur_turn_user: bool = False
  awaiting_all_prior: bool = False
  quota_left: list[int] = dataclasses.field(default_factory=list)
  quota_prior_pos: set[int] = dataclasses.field(default_factory=set)
  prior_em_pos: set[int] = dataclasses.field(default_factory=set)
  prior_phantom: bool = False
  prior_positions: set[int] = dataclasses.field(default_factory=set)
  call_free_pos: set[int] = dataclasses.field(default_factory=set)


def _drop_prior_step_meta(
    planner_meta: list[dict[str, int | None]], prior_steps: set[int]
) -> None:
  """Drops, in place, the meta of late prior-turn steps from `planner_meta`.

  A late prior-turn step is no step of this turn: it must not mark this
  turn's call of its own call index emitted, nor count toward this turn's
  transcript steps.
  """
  if prior_steps:
    planner_meta[:] = [
        m for m in planner_meta if m.get("step_index") not in prior_steps
    ]


def _planner_call_indices_for_steps(
    state: dict[str, Any],
    steps: list[dict[str, Any]],
    pending_llm_call_indices: list[int],
    explicit_call_num: int | None = None,
    *,
    emitted_steps: set[int] | None = None,
    emitted_planner_call_indices: set[int] | None = None,
    strict_ambiguous: bool = False,
    transcript_mod: Any = None,
    inferred_out: list[bool] | None = None,
    firm_out: list[bool] | None = None,
    explicit_call_output: str = "",
    explicit_call_thinking: str = "",
    explicit_call_model: str = "",
    min_explicit_step: int | None = None,
    explicit_call_output_truncated: bool = False,
    explicit_call_thinking_truncated: bool = False,
    prior_step_positions: Iterable[int] | None = None,
    content_call: (
        Callable[[Mapping[str, Any], list[int]], int | None] | None
    ) = None,
    keep_inferred: bool = False,
) -> list[int | None]:
  """Assigns call indices to the unemitted planner steps without their own.

  A late prior-turn step, at a position in `prior_step_positions`, keeps its
  slot without taking a call of this turn, and its own call index stays
  pending. `content_call`, given a step and the candidate calls, returns the
  call whose recorded reply matches the step, or None; it confirms a step left
  unassigned or only inferred. With `keep_inferred`, a step keeps an inferred
  call that its reply does not match. `firm_out` gets, per slot, whether the
  recorded step bounds or reply of a call, the count of the calls left, or
  the confirmed calls around the step settled its call. Phase 3 moves only
  the calls of steps that are not firm.
  """
  seen_step_indices: set[int] = set()
  explicit_call_indices: list[int] = []
  # The calls that a planner step of the batch names: no other step takes
  # one of them.
  step_named_calls: set[int] = set()
  target_steps: list[int | None] = []
  tx_mod = transcript_mod
  target_step_objs: list[dict[str, Any]] = []
  target_is_tool_only: list[bool] = []
  target_has_text: list[bool] = []
  prior_pos = (
      frozenset(prior_step_positions)
      if prior_step_positions is not None
      else frozenset()
  )
  # Output slots of prior planner steps, each as its index in the result.
  prior_slots: list[int] = []
  for s_pos, s in enumerate(steps):
    s_idx = s.get("step_index")
    has_int_idx = isinstance(s_idx, int) and not isinstance(s_idx, bool)
    if has_int_idx and emitted_steps is not None and s_idx in emitted_steps:
      continue
    stype_u = str(s.get("type") or "").upper()
    if stype_u == "ERROR_MESSAGE":
      if s_pos in prior_pos:
        continue
      if tx_mod is None:
        pkg = __package__ or ""
        tx_mod = importlib.import_module(
            f"{pkg}.transcript" if pkg else "transcript"
        )
      if tx_mod._is_denied_tool_error(s):
        continue
      raw_err_call = s.get("call_index")
      if (
          isinstance(raw_err_call, int)
          and not isinstance(raw_err_call, bool)
          and raw_err_call >= 0
      ):
        explicit_call_indices.append(raw_err_call)
      continue
    if stype_u != "PLANNER_RESPONSE":
      continue
    if has_int_idx:
      if s_idx in seen_step_indices:
        continue
      seen_step_indices.add(s_idx)
    raw_step_call = s.get("call_index")
    if (
        isinstance(raw_step_call, int)
        and not isinstance(raw_step_call, bool)
        and raw_step_call >= 0
    ):
      if s_pos not in prior_pos:
        explicit_call_indices.append(raw_step_call)
        step_named_calls.add(raw_step_call)
      continue
    if s_pos in prior_pos:
      prior_slots.append(len(target_steps) + len(prior_slots))
      continue
    target_steps.append(s_idx if has_int_idx else None)
    target_step_objs.append(s)
    has_text = any(
        str(s.get(k) or "").strip()
        for k in ("content", "response", "text", "thinking")
    )
    target_is_tool_only.append(
        bool(s.get("tool_calls"))
        and not has_text
        and not bool(s.get("truncated_fields"))
    )
    target_has_text.append(has_text or bool(s.get("truncated_fields")))
  # A call that failed after a partial reply leaves both that reply's step
  # and its ERROR_MESSAGE. A call that only a message names stays a call for
  # a step whose reply matches that call's record.
  partial_calls: set[int] = set()
  if content_call is not None:
    partial_calls = {
        c
        for c in explicit_call_indices
        if c not in step_named_calls
        and c in pending_llm_call_indices
        and any(content_call(s, [c]) == c for s in target_step_objs)
    }
  for exp_call in explicit_call_indices:
    if exp_call in pending_llm_call_indices and exp_call not in partial_calls:
      pending_llm_call_indices.remove(exp_call)
  if not target_steps:
    if inferred_out is not None:
      inferred_out[:] = [False] * len(prior_slots)
    if firm_out is not None:
      firm_out[:] = [False] * len(prior_slots)
    return [None] * len(prior_slots)

  already_emitted_calls: set[int] = (
      set(emitted_planner_call_indices)
      if emitted_planner_call_indices is not None
      else {
          int(x)
          for x in state.get("emitted_planner_call_indices", [])
          if isinstance(x, int) and not isinstance(x, bool) and x >= 0
      }
  )
  candidates: list[int] = []
  for c in pending_llm_call_indices:
    if isinstance(c, int) and not isinstance(c, bool) and c >= 0 and c not in candidates:
      candidates.append(c)
  fill = (
      explicit_call_num
      if explicit_call_num is not None
      else state.get("current_call_index")
  )
  valid_fill = (
      isinstance(fill, int) and not isinstance(fill, bool) and fill >= 0
  )
  if (
      valid_fill
      and fill not in candidates
      and fill not in already_emitted_calls
      and fill not in step_named_calls
  ):
    candidates.append(fill)
  if not candidates:
    n_slots = len(target_steps) + len(prior_slots)
    if inferred_out is not None:
      inferred_out[:] = [False] * n_slots
    if firm_out is not None:
      firm_out[:] = [False] * n_slots
    return [None] * n_slots

  bounds_map = _extract_bounds_map(state)
  raw_bounds = state.get("llm_call_bounds")
  text_fallback_calls: set[int] = set()
  if isinstance(raw_bounds, Mapping):
    for bk, bv in raw_bounds.items():
      if isinstance(bv, Mapping) and bv.get("text_fallback") == 1:
        try:
          bi = int(bk)
        except (TypeError, ValueError):
          continue
        if bi >= 0:
          text_fallback_calls.add(bi)

  def _cand_compatible(pos: int, cand: int) -> bool:
    if target_is_tool_only[pos] and cand in text_fallback_calls:
      return False
    s_idx = target_steps[pos]
    return s_idx is None or _step_in_interval(
        s_idx, _call_step_interval(cand, bounds_map)
    )

  assigned: list[int | None] = [None] * len(target_steps)
  inferred: list[bool] = [False] * len(target_steps)
  firm: list[bool] = [False] * len(target_steps)
  used_calls: set[int] = set()

  # Phase 1: resolve planner steps uniquely constrained by recorded call step
  # boundaries (initialNumSteps / stepIdx) without shifting earlier calls onto
  # later call indices. text_fallback_calls acts strictly as a veto against
  # binding a text-fallback call onto a tool-only step, never as a positive
  # heuristic to narrow ambiguous candidates without step bounds.
  if bounds_map:
    while True:
      progress = False
      unassigned = [i for i, a in enumerate(assigned) if a is None]
      avail = [c for c in candidates if c not in used_calls]
      if not unassigned or not avail:
        break
      feasible: dict[int, list[int]] = {}
      for pos in unassigned:
        s_idx = target_steps[pos]
        if s_idx is None:
          feasible[pos] = list(avail)
        else:
          feasible[pos] = [
              c
              for c in avail
              if _step_in_interval(s_idx, _call_step_interval(c, bounds_map))
          ]
      for pos in unassigned:
        s_idx = target_steps[pos]
        if s_idx is None:
          continue
        cands = feasible[pos]
        if len(cands) != 1:
          continue
        cand = cands[0]
        if cand in used_calls:
          continue
        if not _cand_compatible(pos, cand):
          continue
        is_exact = bounds_map.get(cand, {}).get("exact") == s_idx
        shared_with_other = any(
            other_pos != pos and cand in feasible[other_pos]
            for other_pos in unassigned
        )
        if is_exact or not shared_with_other:
          assigned[pos] = cand
          firm[pos] = True
          used_calls.add(cand)
          progress = True
      if not progress:
        break

  # Phase 2: resolve remaining unassigned steps against remaining candidates.
  rem_pos = [i for i, a in enumerate(assigned) if a is None]
  rem_cands = [c for c in candidates if c not in used_calls]
  if rem_pos and rem_cands:
    rem_pending = [c for c in rem_cands if c in pending_llm_call_indices]
    if len(rem_pos) == len(rem_cands):
      match_cands = rem_cands
    elif (
        explicit_call_num is None
        and rem_pending
        and len(rem_pos) == len(rem_pending)
    ):
      match_cands = rem_pending
    else:
      match_cands = []
    if match_cands:
      all_compat = all(
          _cand_compatible(pos, cand)
          for pos, cand in zip(rem_pos, match_cands)
      )
      if all_compat:
        # Two branches reach here:
        # 1. Exact cardinality (`match_cands = rem_cands`,
        #    `len(rem_pos) == len(rem_cands)`): pairs all remaining transcript
        #    steps 1-to-1 in chronological order with all remaining calls (e.g.
        #    a 1-call turn or complete multi-call Stop flush) and stays
        #    confirmed (`is_ambig=False`, `inferred=False`, `firm=True`).
        # 2. Pending-call subset (`match_cands = rem_pending`, where
        #    `explicit_call_num is None` and `len(rem_pos) == len(rem_pending)`
        #    with extra candidate calls left in `rem_cands`, so
        #    `len(rem_cands) > len(rem_pos)`): pairs against the pending
        #    fallback subset, but marks each match ambiguous (`is_ambig=True`,
        #    `inferred=True`, `firm=False`).
        is_ambig = len(rem_cands) > len(rem_pos)
        for pos, cand in zip(rem_pos, match_cands):
          assigned[pos] = cand
          used_calls.add(cand)
          inferred[pos] = is_ambig
          firm[pos] = not is_ambig
    elif not strict_ambiguous:
      # Pairs made by step order alone are guesses: none is firm, even
      # when, with fewer calls than steps, it is not inferred.
      is_ambig = len(rem_cands) > len(rem_pos)
      for pos, cand in zip(rem_pos, rem_cands):
        if _cand_compatible(pos, cand):
          assigned[pos] = cand
          used_calls.add(cand)
          if is_ambig:
            inferred[pos] = True
    elif explicit_call_num is not None and explicit_call_num in rem_cands:
      exp_out = explicit_call_output.strip()
      exp_think = explicit_call_thinking.strip()
      exp_model = explicit_call_model.strip()

      def _field_is_truncated(raw_trunc: Any, names: tuple[str, ...]) -> bool:
        if not raw_trunc:
          return False
        if isinstance(raw_trunc, (list, tuple, set, frozenset)):
          return any(
              isinstance(item, str) and item.strip().lower() in names
              for item in raw_trunc
          )
        if isinstance(raw_trunc, Mapping):
          return any(
              isinstance(k, str) and k.strip().lower() in names and bool(v)
              for k, v in raw_trunc.items()
          )
        if isinstance(raw_trunc, str):
          return raw_trunc.strip().lower() in names
        return bool(raw_trunc)

      def _step_text_field(step_obj: Mapping[str, Any]) -> str:
        for key in ("content", "response", "text"):
          val = str(step_obj.get(key) or "")
          if val:
            return val
        return ""

      def _strip_trunc_marker(
          text: str, *, field_truncated: bool
      ) -> tuple[str, bool]:
        if text.endswith("...[TRUNCATED]"):
          return text[: -len("...[TRUNCATED]")].rstrip(), True
        if field_truncated:
          if text.endswith("..."):
            return text[:-3].rstrip(), True
          return text, True
        return text, False

      def _text_matches(
          step_text: str,
          exp_text: str,
          *,
          step_truncated: bool,
          exp_truncated: bool = False,
      ) -> bool:
        if step_text == exp_text:
          return True
        if not step_text or not exp_text:
          return False
        step_stem, step_is_trunc = _strip_trunc_marker(
            step_text, field_truncated=step_truncated
        )
        exp_stem, exp_is_trunc = _strip_trunc_marker(
            exp_text, field_truncated=exp_truncated
        )
        if (
            step_is_trunc
            and len(step_stem) >= 16
            and exp_stem.startswith(step_stem)
        ):
          return True
        if (
            exp_is_trunc
            and len(exp_stem) >= 16
            and step_stem.startswith(exp_stem)
        ):
          return True
        return False

      def _matches_explicit(pos: int) -> bool:
        if not _cand_compatible(pos, explicit_call_num):
          return False
        s_idx = target_steps[pos]
        if (
            min_explicit_step is not None
            and s_idx is not None
            and s_idx < min_explicit_step
        ):
          return False
        step_obj = target_step_objs[pos]
        s_model = str(step_obj.get("model") or "").strip()
        if s_model and exp_model and s_model != exp_model:
          return False
        raw_trunc = step_obj.get("truncated_fields")
        content_trunc = _field_is_truncated(
            raw_trunc, ("content", "response", "text")
        )
        thinking_trunc = _field_is_truncated(raw_trunc, ("thinking",))
        s_content = _step_text_field(step_obj)
        s_thinking = str(step_obj.get("thinking") or "")
        if exp_out:
          if not _text_matches(
              s_content.strip(),
              exp_out,
              step_truncated=content_trunc,
              exp_truncated=explicit_call_output_truncated,
          ):
            return False
          if (
              exp_think
              and s_thinking.strip()
              and not _text_matches(
                  s_thinking.strip(),
                  exp_think,
                  step_truncated=thinking_trunc,
                  exp_truncated=explicit_call_thinking_truncated,
              )
          ):
            return False
          return True
        if exp_think:
          return not s_content.strip() and _text_matches(
              s_thinking.strip(),
              exp_think,
              step_truncated=thinking_trunc,
              exp_truncated=explicit_call_thinking_truncated,
          )
        if explicit_call_output:
          return s_content == explicit_call_output
        if explicit_call_thinking:
          return not s_content and s_thinking == explicit_call_thinking
        return False

      def _contradicts_explicit(pos: int) -> bool:
        if not _cand_compatible(pos, explicit_call_num):
          return True
        s_idx = target_steps[pos]
        if (
            min_explicit_step is not None
            and s_idx is not None
            and s_idx < min_explicit_step
        ):
          return True
        step_obj = target_step_objs[pos]
        s_model = str(step_obj.get("model") or "").strip()
        if s_model and exp_model and s_model != exp_model:
          return True
        raw_trunc = step_obj.get("truncated_fields")
        content_trunc = _field_is_truncated(
            raw_trunc, ("content", "response", "text")
        )
        thinking_trunc = _field_is_truncated(raw_trunc, ("thinking",))
        s_content = _step_text_field(step_obj)
        s_thinking = str(step_obj.get("thinking") or "")
        if exp_out:
          if not content_trunc:
            sc = s_content.strip()
            if not _text_matches(
                sc,
                exp_out,
                step_truncated=False,
                exp_truncated=explicit_call_output_truncated,
            ):
              return True
          if (
              not thinking_trunc
              and exp_think
              and s_thinking.strip()
              and not _text_matches(
                  s_thinking.strip(),
                  exp_think,
                  step_truncated=False,
                  exp_truncated=explicit_call_thinking_truncated,
              )
          ):
            return True
          return False
        if exp_think:
          if s_content.strip():
            return True
          if not thinking_trunc:
            st_s = s_thinking.strip()
            if not _text_matches(
                st_s,
                exp_think,
                step_truncated=False,
                exp_truncated=explicit_call_thinking_truncated,
            ):
              return True
          return False
        if explicit_call_output:
          return bool(s_content.strip())
        if explicit_call_thinking:
          return bool(s_content.strip() or s_thinking.strip())
        return False

      matching_pos = [pos for pos in rem_pos if _matches_explicit(pos)]
      if matching_pos:
        match_pos = matching_pos[-1]
        assigned[match_pos] = explicit_call_num
        firm[match_pos] = True
        used_calls.add(explicit_call_num)
        rem_pos_after = [i for i, a in enumerate(assigned) if a is None]
        rem_cands_after = [c for c in candidates if c not in used_calls]
        if (
            rem_pos_after
            and len(rem_pos_after) == len(rem_cands_after)
            and all(
                _cand_compatible(pos, cand)
                for pos, cand in zip(rem_pos_after, rem_cands_after)
            )
        ):
          for pos, cand in zip(rem_pos_after, rem_cands_after):
            assigned[pos] = cand
            firm[pos] = True
            used_calls.add(cand)
      elif all(_contradicts_explicit(pos) for pos in rem_pos):
        other_pending = [
            c
            for c in rem_cands
            if c in pending_llm_call_indices and c != explicit_call_num
        ]
        if (
            other_pending
            and len(rem_pos) == len(other_pending)
            and all(
                _cand_compatible(pos, cand)
                for pos, cand in zip(rem_pos, other_pending)
            )
        ):
          for pos, cand in zip(rem_pos, other_pending):
            assigned[pos] = cand
            inferred[pos] = True
            used_calls.add(cand)

  def _set_call(pos: int, call: int | None) -> None:
    if assigned[pos] is not None:
      used_calls.discard(assigned[pos])
    assigned[pos] = call
    inferred[pos] = False
    firm[pos] = call is not None
    if call is not None:
      used_calls.add(call)

  # Phase 3: confirm a step left unassigned or only inferred by the recorded
  # reply of a call no confirmed step holds, keeping the calls in step order.
  # The inferred calls out of that order with it are dropped. A confirmed
  # call narrows the calls left to the steps on either side of it, so the
  # passes repeat until one confirms no more.
  if content_call is not None:

    def _fits(pos: int, call: int) -> bool:
      # A step with text takes a call by elimination only by its reply.
      return _cand_compatible(pos, call) and (
          not target_has_text[pos]
          or content_call(target_step_objs[pos], [call]) == call
      )

    progressed = True
    while progressed:
      progressed = False
      for pos in range(len(assigned)):
        if firm[pos]:
          continue
        firm_calls = {assigned[o] for o in range(len(assigned)) if firm[o]}
        # Only the calls between those of the confirmed steps around it,
        # and only those the step can take.
        lo = max(
            (a for o, a in enumerate(assigned) if o < pos and firm[o]),
            default=-1,
        )
        hi = min(
            (a for o, a in enumerate(assigned) if o > pos and firm[o]),
            default=None,
        )
        cands = [
            c
            for c in candidates
            if c not in firm_calls
            and lo < c
            and (hi is None or c < hi)
            and _cand_compatible(pos, c)
        ]
        c = content_call(target_step_objs[pos], cands) if cands else None
        if c is None or c not in cands:
          continue
        out_of_order = [
            o_pos
            for o_pos, a in enumerate(assigned)
            if o_pos != pos
            and a is not None
            and (a >= c if o_pos < pos else a <= c)
        ]
        if any(firm[o_pos] for o_pos in out_of_order):
          continue
        for o_pos in out_of_order:
          _set_call(o_pos, None)
        _set_call(pos, c)
        progressed = True
      # A run of steps left unconfirmed takes the free calls between those
      # of the confirmed steps around it, when they are exactly as many.
      run_start = 0
      while run_start < len(assigned):
        if firm[run_start]:
          run_start += 1
          continue
        run_end = run_start
        while run_end < len(assigned) and not firm[run_end]:
          run_end += 1
        run = range(run_start, run_end)
        lo = assigned[run_start - 1] if run_start else -1
        hi = assigned[run_end] if run_end < len(assigned) else None
        held = {a for o, a in enumerate(assigned) if o not in run}
        free = sorted(
            c
            for c in candidates
            if lo < c and (hi is None or c < hi) and c not in held
        )
        if len(free) == len(run) and all(
            _fits(pos, c) for pos, c in zip(run, free)
        ):
          # Clear the whole run first, so that no step drops the call that
          # an earlier step of the run has just taken.
          for pos in run:
            _set_call(pos, None)
          for pos, c in zip(run, free):
            _set_call(pos, c)
          progressed = True
        run_start = run_end
    # A step with text keeps an inferred call only when its reply matches.
    for pos, call in enumerate(assigned):
      if (
          not keep_inferred
          and inferred[pos]
          and call is not None
          and target_has_text[pos]
          and not _fits(pos, call)
      ):
        _set_call(pos, None)

  # Phase 3 moves calls between steps: drain the calls the steps hold now,
  # and those that a message names.
  used_calls = {a for a in assigned if a is not None} | partial_calls
  if used_calls and pending_llm_call_indices:
    pending_llm_call_indices[:] = [
        c for c in pending_llm_call_indices if c not in used_calls
    ]
  for slot in prior_slots:
    assigned.insert(slot, None)
    inferred.insert(slot, False)
    firm.insert(slot, False)
  if inferred_out is not None:
    inferred_out[:] = inferred
  if firm_out is not None:
    firm_out[:] = firm
  return assigned


def _clear_reply_text(state: dict[str, Any]) -> None:
  state["last_assistant_text"] = ""
  state["last_assistant_text_bytes"] = 0
  state["last_assistant_text_truncated"] = False


def _update_last_assistant_from_steps(
    state: dict[str, Any],
    steps: list[dict[str, Any]],
    *,
    state_mod: Any,
    privacy_mode: str,
) -> None:
  last_text = ""
  for step in steps:
    if str(step.get("type") or "").upper() == "PLANNER_RESPONSE":
      text = str(step.get("content") or "")
      if text:
        last_text = text
      model = str(step.get("model") or "")
      if model:
        state["last_model"] = model
  # Only the newest reply is kept, so redact just that one.
  if last_text:
    state_mod.remember_reply_text(state, last_text, privacy_mode)


def _steps_repeat_prompt_hash(
    steps: list[dict[str, Any]], target_hash: str, transcript_mod: Any
) -> bool:
  if not target_hash:
    return False
  for step in steps:
    if str(step.get("type") or "").upper() != "USER_INPUT":
      continue
    u_text = transcript_mod.extract_user_request_text(
        str(step.get("content") or "")
    )
    if u_text and transcript_mod.user_input_hash(u_text) == target_hash:
      return True
  return False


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
) -> str:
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
    return cleaned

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
      return cleaned
    if not _has_unexpanded_tilde(expanded_user) and expanded_user.is_absolute():
      user_dir = expanded_user

  if user_dir is None:
    return cleaned
  suffix = rest.lstrip("/\\")
  if not suffix:
    return str(user_dir)
  return str(user_dir / f"./{suffix}")


def _expand_workspace_home(
    raw: str,
    env: Mapping[str, str] | None = None,
    *,
    config_mod: Any = None,
) -> str:
  """Expands ``~`` / ``~/`` / ``~\\`` without calling ``realpath``.

  A ``./~name`` path is taken against the current directory (see
  _dot_tilde_path()), with or without config.py.
  """
  cleaned = raw.strip()
  if not cleaned:
    return ""
  anchored = _dot_tilde_path(cleaned)
  if anchored is not None:
    return anchored
  if config_mod is None:
    pkg = __package__ or ""
    try:
      config_mod = importlib.import_module(f"{pkg}.config" if pkg else "config")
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
    return str(expand_fn(cleaned, env))
  active_env = os.environ if env is None else env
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
      return cleaned
    if cleaned == "~":
      return str(home_path)
    suffix = cleaned[2:].lstrip("/\\")
    return str(home_path / f"./{suffix}") if suffix else str(home_path)
  return cleaned


def _canonical_workspace_path(
    raw: str, env: Mapping[str, str] | None = None
) -> str:
  cleaned = raw.strip()
  if not cleaned:
    return ""
  expanded = _expand_workspace_home(cleaned, env=env)
  if not expanded or _has_unexpanded_tilde(expanded):
    return ""
  try:
    return os.path.normpath(os.path.realpath(os.path.abspath(expanded)))
  except OSError:
    return os.path.normpath(os.path.abspath(expanded))


def _find_matching_ancestor(
    canon_path: str,
    target_hash: str,
    hash_fn: Callable[[str], str],
) -> str:
  if not canon_path or not target_hash:
    return ""
  p = Path(canon_path)
  for anc in (p, *p.parents):
    anc_str = str(anc)
    if hash_fn(anc_str) == target_hash:
      return anc_str
  return ""


# What a failed call's output starts with when it is the error's text.
_ERROR_LEAD_RE = re.compile(
    r"(?:api\s+)?error(?:\s+\(?\d{3}\)?)?\s*:\s*", re.IGNORECASE
)
_ERROR_WRAP_CHARS = " \t\r\n[](){}<>`'\"*."


def _gives_error_alone(out_text: str, err_text: str) -> bool:
  """True when a failed call's output only tells its error.

  That is the error itself, also behind a label on its line, such as
  "API Error: " or "Request failed: ", or an output that starts as an error.
  """
  out_clean = out_text.strip(_ERROR_WRAP_CHARS)
  err_clean = err_text.strip(_ERROR_WRAP_CHARS)
  if not out_clean or _ERROR_LEAD_RE.match(out_clean):
    return True
  err_clean = _ERROR_LEAD_RE.sub("", err_clean, count=1) or err_clean
  if not err_clean or not out_clean.casefold().endswith(err_clean.casefold()):
    return False
  label = out_clean[: len(out_clean) - len(err_clean)].rstrip()
  return not label or (label.endswith(":") and "\n" not in label)


def _content_sigs(
    output_text: str,
    thinking_text: str,
    *,
    privacy_mode: str,
    sanitize_mod: Any,
) -> tuple[str, str]:
  """Returns (full_sig, output_only_sig) without storing raw text."""
  if privacy_mode == "metadata_only":
    out_b = len(output_text.encode("utf-8", errors="replace"))
    think_b = len(thinking_text.encode("utf-8", errors="replace"))
    return f"bytes:{out_b}:{think_b}", f"bytes:{out_b}:0"
  red_out = sanitize_mod.redact_text(output_text)
  red_think = sanitize_mod.redact_text(thinking_text)
  full_sig = hashlib.sha256(
      f"{red_out}\0{red_think}".encode("utf-8", errors="replace")
  ).hexdigest()[:16]
  out_sig = hashlib.sha256(
      f"{red_out}\0".encode("utf-8", errors="replace")
  ).hexdigest()[:16]
  return full_sig, out_sig


def _error_sigs_differ(sig_a: Any, sig_b: Any) -> bool:
  """True when two failed reports' errors differ, or one keeps none."""
  norm_a = sig_a if isinstance(sig_a, str) else ""
  norm_b = sig_b if isinstance(sig_b, str) else ""
  return norm_a != norm_b


def _extract_call_telemetry(
    obj: Mapping[str, Any], *, fallback_model: str = ""
) -> dict[str, Any]:
  """Extracts non-text operational telemetry fields permitted under metadata_only."""
  meta: dict[str, Any] = {}
  for raw_m in (obj.get("model"), obj.get("modelName"), fallback_model):
    if isinstance(raw_m, str) and raw_m.strip():
      meta["m"] = _normalize_model_tag(raw_m)
      break
  usage = obj.get("usageMetadata")
  usage_map = usage if isinstance(usage, Mapping) else {}
  for dst_key, candidates in (
      ("out", (obj.get("output_tokens"), obj.get("outputTokens"), usage_map.get("candidatesTokenCount"))),
      ("th", (obj.get("thought_tokens"), obj.get("thoughtTokens"), usage_map.get("thoughtsTokenCount"))),
      ("ca", (obj.get("cache_read_tokens"), obj.get("cachedTokens"), usage_map.get("cachedContentTokenCount"))),
  ):
    for val in candidates:
      if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
        meta[dst_key] = val
        break
  uncached_in: int | None = None
  for val in (obj.get("input_tokens"), obj.get("inputTokens")):
    if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
      uncached_in = val
      break
  if uncached_in is None:
    raw_prompt_toks = usage_map.get("promptTokenCount")
    if (
        isinstance(raw_prompt_toks, int)
        and not isinstance(raw_prompt_toks, bool)
        and raw_prompt_toks >= 0
    ):
      cached_in = meta.get("ca")
      if isinstance(cached_in, int) and raw_prompt_toks >= cached_in:
        uncached_in = raw_prompt_toks - cached_in
      else:
        uncached_in = raw_prompt_toks
  if uncached_in is not None:
    meta["in"] = uncached_in
  for tc_key in ("tool_calls", "toolCalls"):
    if tc_key in obj and isinstance(obj.get(tc_key), list):
      meta["tc"] = len(obj[tc_key])
      break
  return meta


def _telemetry_compatible(
    comp: Mapping[str, Any], cur_meta: Mapping[str, Any]
) -> bool:
  for key in ("m", "in", "out", "th", "ca", "tc"):
    cv = comp.get(key)
    nv = cur_meta.get(key)
    if cv is not None and nv is not None and cv != nv:
      return False
  return True


def _record_completed_turn_calls(
    steps: list[dict[str, Any]],
    planner_meta: list[dict[str, int | None]],
    completed_turn_calls: list[dict[str, Any]],
    *,
    privacy_mode: str,
    sanitize_mod: Any,
    fallback_model: str = "",
    execution_id: str = "",
    execution_fp: str = "",
    invocation_id: str = "",
    user_hash: str = "",
    user_hash_fn: Any = None,
    step_records: dict[str, dict[str, Any]] | None = None,
) -> None:
  if not steps or not planner_meta:
    return
  exec_fp = (
      execution_fp
      if execution_fp
      else (
          hashlib.sha256(
              execution_id.encode("utf-8", errors="replace")
          ).hexdigest()[:12]
          if execution_id
          else ""
      )
  )
  meta_by_step: dict[int, int | None] = {}
  unindexed_calls: list[int | None] = []
  for meta in planner_meta:
    if meta.get("is_error"):
      continue
    s_idx = meta.get("step_index")
    c_idx = meta.get("call_index")
    if isinstance(s_idx, int) and not isinstance(s_idx, bool) and s_idx >= 0:
      meta_by_step[s_idx] = c_idx
    else:
      unindexed_calls.append(c_idx)
  unindexed_pos = 0
  cur_user_hash = user_hash
  for step in steps:
    s_type = str(step.get("type") or "").upper()
    if s_type == "USER_INPUT":
      if user_hash_fn is not None:
        u_content = step.get("content")
        if isinstance(u_content, str) and u_content.strip():
          cur_user_hash = str(user_hash_fn(u_content) or "")
      continue
    if s_type != "PLANNER_RESPONSE":
      continue
    s_idx = step.get("step_index")
    has_int_idx = (
        isinstance(s_idx, int) and not isinstance(s_idx, bool) and s_idx >= 0
    )
    if has_int_idx:
      if s_idx not in meta_by_step:
        continue
      c_idx = meta_by_step[s_idx]
    else:
      if unindexed_pos >= len(unindexed_calls):
        continue
      c_idx = unindexed_calls[unindexed_pos]
      unindexed_pos += 1
    c_val = (
        c_idx
        if isinstance(c_idx, int) and not isinstance(c_idx, bool) and c_idx >= 0
        else -1
    )
    full_sig, out_sig = _content_sigs(
        str(step.get("content") or ""),
        str(step.get("thinking") or ""),
        privacy_mode=privacy_mode,
        sanitize_mod=sanitize_mod,
    )
    entry: dict[str, Any] = {"c": c_val, "f": full_sig, "o": out_sig}
    if has_int_idx:
      entry["p"] = s_idx
    if exec_fp:
      entry["x"] = exec_fp
      if invocation_id:
        entry["i"] = _normalize_inv_id(invocation_id)
      if cur_user_hash:
        entry["uh"] = cur_user_hash
    elif not has_int_idx and invocation_id:
      entry["i"] = _normalize_inv_id(invocation_id)
    step_tel = _extract_call_telemetry(step, fallback_model=fallback_model)
    entry.update(step_tel)
    if entry not in completed_turn_calls:
      completed_turn_calls.append(entry)
    if has_int_idx and step_records is not None:
      step_rec: dict[str, Any] = {"c": c_val}
      if (
          privacy_mode != "metadata_only"
          and full_sig
          and not full_sig.startswith("bytes:")
      ):
        step_rec["f"] = full_sig
      step_rec.update(step_tel)
      step_records[str(s_idx)] = step_rec


def _has_completed_exec_call(
    completed_exec_calls: list[str],
    conversation_id: str,
    exec_id_str: str,
    eff_call_idx: int | None,
    *,
    allow_any_call_when_none: bool = False,
    allow_wildcard: bool = True,
) -> bool:
  if not exec_id_str:
    return False
  inv_prefix = f"{conversation_id}:inv-"

  def _parse_pos_inv_num(token: str) -> int | None:
    if not token or len(token) > 20 or not (token.isascii() and token.isdigit()):
      return None
    val = int(token)
    return val if 0 < val <= _MAX_INT64 else None

  def _extract_exec_tail_for_conv(key: str) -> str | None:
    if key.startswith(inv_prefix):
      rest = key[len(inv_prefix) :]
      sep = rest.find("|")
      if sep > 0 and _parse_pos_inv_num(rest[:sep]) is not None:
        return rest[sep + 1 :]
      return None
    if ":inv-" in key and "|" in key:
      inv_part, tail = key.split("|", 1)
      if ":inv-" in inv_part:
        inv_num_s = inv_part.rsplit(":inv-", 1)[1]
        inv_n = _parse_pos_inv_num(inv_num_s)
        if (
            inv_n is not None
            and inv_part == _normalize_inv_id(f"{conversation_id}:inv-{inv_n}")
        ):
          return tail
    return None

  if eff_call_idx is None:
    if not allow_any_call_when_none:
      return False

    def _matches_any_exec_tail(tail: str) -> bool:
      parts = tail.rsplit(":", 1)
      return (
          len(parts) == 2
          and parts[0] == exec_id_str
          and (parts[1] == "*" or (parts[1].isascii() and parts[1].isdigit()))
      )

    for key in completed_exec_calls:
      if _matches_any_exec_tail(key):
        return True
      tail = _extract_exec_tail_for_conv(key)
      if tail is not None and _matches_any_exec_tail(tail):
        return True
    return False
  target = f"{exec_id_str}:{eff_call_idx}"
  wildcard_target = f"{exec_id_str}:*"
  for key in completed_exec_calls:
    if key == target or (allow_wildcard and key == wildcard_target):
      return True
    tail = _extract_exec_tail_for_conv(key)
    if tail is not None and (
        tail == target or (allow_wildcard and tail == wildcard_target)
    ):
      return True
  return False


def _record_completed_exec_calls(
    completed_exec_calls: list[str],
    inv_id: str | None,
    execution_id: str,
    emitted_meta: list[dict[str, int | None]],
) -> None:
  if not inv_id or not execution_id or not emitted_meta:
    return
  for meta in emitted_meta:
    # An error completes no call: a retry can run it again.
    if meta.get("is_error"):
      continue
    c_idx = meta.get("call_index")
    if isinstance(c_idx, int) and not isinstance(c_idx, bool) and c_idx >= 0:
      key = f"{inv_id}|{execution_id}:{c_idx}"
    else:
      key = f"{inv_id}|{execution_id}:*"
    if key not in completed_exec_calls:
      completed_exec_calls.append(key)


def _matches_prior_completed_call(
    completed_turn_calls: list[dict[str, Any]],
    *,
    cur_inv_id: str,
    exec_fp: str,
    eff_call_idx: int | None,
    model_output: str,
    model_thinking: str,
    cur_full_sig: str,
    cur_out_sig: str,
    cur_telemetry: Mapping[str, Any],
    privacy_mode: str,
    require_prior_inv: bool = True,
    fb_step_idx: int | None = None,
    ex_init_steps: int | None = None,
    block_rotated_zero_init: bool = False,
    active_user_hash: str = "",
    raw_active_user_hash: str = "",
    fallback_user_hash: str = "",
    allow_empty_wildcard: bool = True,
) -> bool:
  for comp in completed_turn_calls:
    comp_i = str(comp.get("i") or "")
    if require_prior_inv and (not comp_i or comp_i == cur_inv_id):
      continue
    if str(comp.get("x") or "") != exec_fp:
      continue
    comp_uh = str(comp.get("uh") or fallback_user_hash or "")
    if active_user_hash and comp_uh and active_user_hash != comp_uh:
      continue
    comp_c = comp.get("c")
    if eff_call_idx is not None and comp_c not in (None, -1, eff_call_idx):
      continue
    comp_p = comp.get("p")
    has_comp_p = isinstance(comp_p, int) and not isinstance(comp_p, bool)
    if fb_step_idx is not None and has_comp_p and comp_p != fb_step_idx:
      continue
    if ex_init_steps is not None and has_comp_p and ex_init_steps > comp_p:
      continue
    user_matches_comp = bool(
        raw_active_user_hash and comp_uh and raw_active_user_hash == comp_uh
    )
    if (
        block_rotated_zero_init
        and not user_matches_comp
        and ex_init_steps == 0
        and has_comp_p
        and comp_p > 0
    ):
      continue
    if not _telemetry_compatible(comp, cur_telemetry):
      continue
    comp_f = str(comp.get("f") or "")
    is_bytes_only = privacy_mode == "metadata_only" or comp_f.startswith("bytes:")
    if is_bytes_only and (model_output or model_thinking):
      has_usage = any(
          comp.get(uk) is not None
          and cur_telemetry.get(uk) is not None
          and comp.get(uk) == cur_telemetry.get(uk)
          for uk in ("in", "out", "th", "ca")
      )
      if not has_usage:
        continue
    if not model_output and not model_thinking:
      if allow_empty_wildcard or comp_f == cur_full_sig:
        return True
      continue
    if comp_f == cur_full_sig or (not model_thinking and comp.get("o") == cur_out_sig):
      return True
  return False


def _has_unemitted_planner_response_match(
    steps: list[dict[str, Any]] | None,
    *,
    emitted_steps: set[int],
    min_step_idx: int | None,
    model_output: str,
    model_thinking: str,
    cur_full_sig: str,
    cur_out_sig: str,
    cur_telemetry: Mapping[str, Any],
    fallback_model: str,
    privacy_mode: str,
    sanitize_mod: Any,
    has_fb_step_idx: bool = False,
    fb_step_idx: int | None = None,
    allow_empty_wildcard: bool = True,
) -> bool:
  if not steps:
    return False
  for step in steps:
    if str(step.get("type") or "").upper() != "PLANNER_RESPONSE":
      continue
    s_idx = step.get("step_index")
    if isinstance(s_idx, int) and not isinstance(s_idx, bool):
      if s_idx in emitted_steps:
        continue
      if min_step_idx is not None and s_idx < min_step_idx:
        continue
      if has_fb_step_idx and fb_step_idx is not None and s_idx != fb_step_idx:
        continue
    s_content = str(step.get("content") or "")
    s_thinking = str(step.get("thinking") or "")
    s_tel = _extract_call_telemetry(step, fallback_model=fallback_model)
    if not _telemetry_compatible(s_tel, cur_telemetry):
      continue
    if not model_output and not model_thinking:
      if allow_empty_wildcard or (not s_content and not s_thinking):
        return True
      continue
    s_full, s_out = _content_sigs(
        s_content,
        s_thinking,
        privacy_mode=privacy_mode,
        sanitize_mod=sanitize_mod,
    )
    if s_full == cur_full_sig or (not model_thinking and s_out == cur_out_sig):
      return True
  return False


def _matched_project_prefix(source_chain: list[str]) -> str:
  for entry in source_chain:
    if entry.startswith("global:project:"):
      return entry[len("global:project:") :]
  return ""


def _has_more_specific_project_rule(
    child_cfg: Any,
    owner_cfg: Any,
    *,
    env: Mapping[str, str] | None = None,
) -> bool:
  child_pref = _matched_project_prefix(child_cfg.source_chain)
  if not child_pref:
    return False
  owner_pref = _matched_project_prefix(owner_cfg.source_chain)
  if not owner_pref:
    return True
  c_canon = _canonical_workspace_path(child_pref, env=env)
  o_canon = _canonical_workspace_path(owner_pref, env=env)
  if c_canon == o_canon:
    return False
  return (
      len(Path(c_canon).parts) > len(Path(o_canon).parts)
      or len(c_canon) > len(o_canon)
  )


def _merge_child_with_owner_policy(
    child_cfg: Any,
    owner_cfg: Any,
    *,
    has_workspace_policy: bool,
    env: Mapping[str, str] | None = None,
) -> Any:
  if not owner_cfg.enabled:
    return dataclasses.replace(
        owner_cfg,
        enabled=False,
        privacy_mode="metadata_only",
        dry_run=bool(child_cfg.dry_run or owner_cfg.dry_run),
    )
  if has_workspace_policy or _has_more_specific_project_rule(
      child_cfg, owner_cfg, env=env
  ):
    merged = child_cfg
    if (
        owner_cfg.privacy_mode == "metadata_only"
        and merged.privacy_mode != "metadata_only"
    ):
      merged = dataclasses.replace(merged, privacy_mode="metadata_only")
    if owner_cfg.dry_run and not merged.dry_run:
      merged = dataclasses.replace(merged, dry_run=True)
    return merged
  return owner_cfg


def _rotated_steps_match_live_turn(
    steps: list[dict[str, Any]],
    *,
    state: Mapping[str, Any],
    emitted_steps: set[int],
    pending_llm_call_indices: list[int],
    emitted_planner_call_indices: set[int],
    step_tool_meta: Mapping[str, Any],
    open_tool_spans: Mapping[str, Any],
) -> bool:
  bounds_map = _extract_bounds_map(state)
  exact_steps = {
      b["exact"]
      for b in bounds_map.values()
      if isinstance(b.get("exact"), int) and not isinstance(b.get("exact"), bool)
  }
  tracked_tools = _tracked_tool_step_indices(step_tool_meta, open_tool_spans)
  if exact_steps or tracked_tools:
    for step in steps:
      s_idx = step.get("step_index")
      if not isinstance(s_idx, int) or isinstance(s_idx, bool) or s_idx < 0:
        continue
      if s_idx in exact_steps or s_idx in tracked_tools:
        return True
  if steps:
    first_idx = steps[0].get("step_index")
    if (
        isinstance(first_idx, int)
        and not isinstance(first_idx, bool)
        and first_idx >= 0
    ):
      active_calls = set(pending_llm_call_indices)
      cur_call = state.get("current_call_index")
      if (
          isinstance(cur_call, int)
          and not isinstance(cur_call, bool)
          and cur_call >= 0
          and cur_call not in emitted_planner_call_indices
      ):
        active_calls.add(cur_call)
      active_mins = {
          bounds_map[ci]["min"]
          for ci in active_calls
          if ci in bounds_map
          and isinstance(bounds_map[ci].get("min"), int)
          and not isinstance(bounds_map[ci].get("min"), bool)
          and bounds_map[ci]["min"] > 0
      }
      if first_idx in active_mins:
        return True
      pending_exact_steps = {
          b["exact"]
          for ci, b in bounds_map.items()
          if ci in active_calls
          and isinstance(b.get("exact"), int)
          and not isinstance(b.get("exact"), bool)
      }
      if not pending_exact_steps:
        if emitted_steps and first_idx == max(emitted_steps) + 1:
          return True
        baseline = int(state.get("pre_inv_step_baseline") or 0)
        if baseline > 0 and first_idx == baseline:
          return True
  return False


def _spawn_drainer(
    cfg: Any,
    rows: list[dict[str, Any]],
    env_map: Mapping[str, str],
    *,
    state_mod: Any,
    drainer_fn: Callable[[Any], Any] | None = None,
) -> None:
  if not rows:
    return
  if not cfg.dry_run and (not cfg.gcp_project or not cfg.dataset):
    return
  if cfg.dry_run or (env_map.get("BQAA_NO_SPAWN_DRAINER") or "").strip() == "1":
    return

  pkg = __package__ or ""
  if drainer_fn is not None:
    drainer_fn(cfg)
  else:
    try:
      drainer_mod = importlib.import_module(
          f"{pkg}.drainer" if pkg else "drainer"
      )
      drainer_mod.ensure_drainer(cfg)
    except Exception as exc:
      state_mod.append_error_log(
          cfg.state_dir,
          f"Drainer spawn error ({type(exc).__name__}): {exc}",
          env=env_map,
      )


def _dispatch_to_spool_and_drainer(
    cfg: Any,
    rows: list[dict[str, Any]],
    env_map: Mapping[str, str],
    *,
    state_mod: Any,
    enqueue_fn: Callable[[Any, list[dict[str, Any]]], Any] | None = None,
    drainer_fn: Callable[[Any], Any] | None = None,
    spawn_drainer: bool = True,
    batch_id: str | None = None,
) -> bool:
  if not rows:
    return True
  if not cfg.dry_run and (not cfg.gcp_project or not cfg.dataset):
    return True

  pkg = __package__ or ""
  if enqueue_fn is not None:
    enqueue_fn(cfg, rows)
  else:
    try:
      spool_mod = importlib.import_module(f"{pkg}.spool" if pkg else "spool")
      spool_mod.enqueue_rows(cfg, rows, batch_id=batch_id)
    except Exception as exc:
      state_mod.append_error_log(
          cfg.state_dir,
          f"Spool enqueue error ({type(exc).__name__}): {exc}",
          env=env_map,
      )
      return False

  if spawn_drainer:
    _spawn_drainer(
        cfg, rows, env_map, state_mod=state_mod, drainer_fn=drainer_fn
    )
  return True


def handle_hook(
    event_name: str,
    payload: Mapping[str, Any],
    *,
    env: Mapping[str, str] | None = None,
    config_path: str | None = None,
    enqueue_fn: Callable[[Any, list[dict[str, Any]]], Any] | None = None,
    drainer_fn: Callable[[Any], Any] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
  """Processes one hook event, returning (stdout_response, emitted_rows)."""
  response = _fail_open_response(event_name)
  env_map = os.environ if env is None else env
  config_mod, schema_mod, state_mod, transcript_mod = _load_siblings()

  raw_ws = payload.get("workspacePaths")
  workspace_paths = (
      [str(p) for p in raw_ws if isinstance(p, str)]
      if isinstance(raw_ws, list)
      else None
  )
  cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else None
  explicit_ws_paths = [
      p.strip()
      for p in (workspace_paths or ())
      if isinstance(p, str) and p.strip()
  ]
  cwd_clean = cwd.strip() if isinstance(cwd, str) and cwd.strip() else ""
  has_explicit_ws_paths = bool(explicit_ws_paths)

  cfg = config_mod.resolve_config(
      workspace_paths=workspace_paths,
      cwd=cwd,
      env=env_map,
      config_path=config_path,
  )
  if not cfg.enabled:
    return response, []
  has_workspace_policy = any(
      s.startswith("workspace:") for s in cfg.source_chain
  )
  matched_proj_prefix = _matched_project_prefix(cfg.source_chain)
  has_project_policy = bool(matched_proj_prefix)

  if cfg.warnings:
    for warn in cfg.warnings:
      state_mod.append_error_log(
          cfg.state_dir, f"config warning: {warn}", env=env_map
      )

  conversation_id = str(
      payload.get("conversationId")
      or env_map.get("ANTIGRAVITY_CONVERSATION_ID")
      or "unknown-conversation"
  )
  transcript_path = str(payload.get("transcriptPath") or "")
  extra_1p = _extract_correlation_attrs(payload)
  now_ms = _now_ms()
  rows: list[dict[str, Any]] = []
  stop_reply_backup: tuple[str, int, bool, str] | None = None
  stop_inv_id = ""
  stop_exec_key = ""
  sweeper_workspace_hash = ""
  disabled_by_owner = False
  owner_dest_verified = False

  lock_timeout_s = (
      state_mod.PRE_TOOL_LOCK_TIMEOUT_S
      if event_name == "PreToolUse"
      else state_mod.DEFAULT_LOCK_TIMEOUT_S
  )
  if event_name == "PostToolUse" and _POST_TOOL_WAIT_OPEN_SPAN_S > 0:
    pt_tool_call = payload.get("toolCall")
    pt_tc_map = pt_tool_call if isinstance(pt_tool_call, Mapping) else {}
    pt_tool_call_id = str(pt_tc_map.get("id") or "")
    pt_step_idx = payload.get("stepIdx")
    pt_has_step = isinstance(pt_step_idx, int) and not isinstance(
        pt_step_idx, bool
    )
    if pt_tool_call_id or pt_has_step:
      wait_deadline = time.monotonic() + _POST_TOOL_WAIT_OPEN_SPAN_S
      while True:
        found_open = False
        with state_mod.locked_conversation_state(
            cfg.state_dir,
            conversation_id,
            lock_timeout_s=lock_timeout_s,
            privacy_mode=None,
            write_back=False,
            env=env_map,
        ) as peek_st:
          open_now = peek_st.get("open_tool_spans", {})
          if isinstance(open_now, Mapping) and _has_tool_span_entry(
              open_now, pt_tool_call_id, pt_has_step, pt_step_idx
          ):
            found_open = True
        if found_open or time.monotonic() >= wait_deadline:
          break
        time.sleep(
            min(_POST_TOOL_WAIT_POLL_S, max(0.0, wait_deadline - time.monotonic()))
        )

  needs_enqueue = False
  pre_raw_bytes: bytes | None = None
  committed_bytes: bytes | None = None
  outbox_handle: Any = None
  with state_mod.locked_conversation_state(
      cfg.state_dir,
      conversation_id,
      lock_timeout_s=lock_timeout_s,
      privacy_mode=None,
      write_back=False,
      env=env_map,
  ) as st:
    pre_raw_bytes = state_mod.snapshot_raw_state_file(
        cfg.state_dir, conversation_id, env=env_map
    )
    prev_inv_id_at_start = str(st.get("invocation_id") or "")
    scrubbed_unexpanded_root = bool(
        st.pop("_unexpanded_tilde_root_scrubbed", False)
    )
    saved_root = str(st.get("workspace_root") or "")
    saved_root_hash = str(st.get("workspace_root_hash") or "")
    saved_eff_root = str(st.get("effective_workspace_root") or "")
    saved_eff_root_hash = str(st.get("effective_workspace_root_hash") or "")
    canon_saved_eff_root = ""
    if saved_eff_root:
      try:
        expanded_saved_eff = _expand_workspace_home(
            saved_eff_root, env=env_map, config_mod=config_mod
        )
        if expanded_saved_eff and not _has_unexpanded_tilde(expanded_saved_eff):
          raw_eff_abs = os.path.normpath(os.path.abspath(expanded_saved_eff))
          if not os.path.islink(raw_eff_abs):
            canon_eff = os.path.normpath(os.path.realpath(raw_eff_abs))
            if (
                canon_eff
                and not os.path.islink(canon_eff)
                and (
                    not saved_eff_root_hash
                    or state_mod.path_hash(canon_eff) == saved_eff_root_hash
                )
            ):
              canon_saved_eff_root = canon_eff
      except (OSError, ValueError):
        pass
    resolved_saved_eff_root_hash = (
        saved_eff_root_hash
        or (
            state_mod.path_hash(canon_saved_eff_root)
            if canon_saved_eff_root
            else ""
        )
    )
    match_root_hash = saved_root_hash
    if not match_root_hash and saved_root:
      try:
        expanded_saved_root = _expand_workspace_home(
            saved_root, env=env_map, config_mod=config_mod
        )
        if expanded_saved_root and not _has_unexpanded_tilde(expanded_saved_root):
          raw_saved_abs = os.path.normpath(os.path.abspath(expanded_saved_root))
          if not os.path.islink(raw_saved_abs):
            canon_saved_root = os.path.normpath(os.path.realpath(raw_saved_abs))
            if canon_saved_root and not os.path.islink(canon_saved_root):
              match_root_hash = state_mod.path_hash(canon_saved_root)
      except (OSError, ValueError):
        pass
    saved_cfg_path = str(st.get("config_path") or "")
    stored_pm = state_mod._sanitize_privacy_mode(st.get("privacy_mode"))
    stored_dry_run = bool(st.get("dry_run") is True)
    eff_cfg_path = (
        config_path
        if isinstance(config_path, str) and config_path.strip()
        else (saved_cfg_path or None)
    )

    def _pick_child_effective_root(cand_child: str) -> tuple[str, str]:
      cand_hash = state_mod.path_hash(cand_child)
      if (
          canon_saved_eff_root
          and _find_matching_ancestor(
              canon_saved_eff_root, cand_hash, state_mod.path_hash
          )
          == cand_child
      ):
        return canon_saved_eff_root, state_mod.path_hash(canon_saved_eff_root)
      if (
          not canon_saved_eff_root
          and saved_eff_root_hash
          and saved_eff_root_hash != cand_hash
          and not _find_matching_ancestor(
              cand_child, saved_eff_root_hash, state_mod.path_hash
          )
      ):
        keep_eff_root = (
            saved_eff_root
            if (
                saved_eff_root
                and _has_unexpanded_tilde(
                    _expand_workspace_home(
                        saved_eff_root.strip(),
                        env=env_map,
                        config_mod=config_mod,
                    )
                )
            )
            else ""
        )
        return keep_eff_root, saved_eff_root_hash
      if not canon_saved_eff_root and not saved_eff_root_hash and saved_eff_root:
        return saved_eff_root, ""
      return cand_child, cand_hash

    def _apply_saved_roots_policy(
        cur_cfg: Any,
        *,
        roots_to_check: tuple[str, ...] = (saved_root, saved_eff_root),
        hashes_to_check: tuple[str, ...] = (saved_root_hash, saved_eff_root_hash),
        meta_flag_out: list[bool] | None = None,
        adopt_owner_destination: bool = False,
        owner_verified_out: list[bool] | None = None,
    ) -> Any:
      res = cur_cfg
      candidate_roots: list[str] = []
      root_expected_hashes: dict[str, str] = {}
      covered_hashes: set[str] = set()
      all_roots_verified = True
      verified_count = 0
      def _expand_saved_root(raw_root: str) -> str:
        stripped_root = raw_root.strip()
        if not stripped_root.startswith("~"):
          return raw_root
        return _expand_workspace_home(
            stripped_root, env=env_map, config_mod=config_mod
        )

      def _root_sort_key(raw_root: str) -> tuple[int, int, int, str]:
        exp = _expand_saved_root(raw_root)
        if _has_unexpanded_tilde(exp):
          return (1, len(Path(exp).parts), len(exp), raw_root)
        norm = os.path.normpath(os.path.abspath(exp))
        try:
          canon = os.path.normpath(os.path.realpath(norm))
        except OSError:
          canon = norm
        return (0, len(Path(canon).parts), len(canon), canon)

      for idx, rpath in enumerate(roots_to_check):
        if rpath:
          exp_h = (
              str(hashes_to_check[idx] or "").strip()
              if idx < len(hashes_to_check)
              else ""
          )
          root_expected_hashes.setdefault(rpath, exp_h)
          exp_r = _expand_saved_root(rpath)
          if _has_unexpanded_tilde(exp_r):
            all_roots_verified = False
            if res.enabled:
              res = dataclasses.replace(res, enabled=False)
            continue
          abs_r = os.path.normpath(os.path.abspath(exp_r))
          real_r = os.path.normpath(os.path.realpath(abs_r))
          if not os.path.islink(abs_r) and not os.path.islink(real_r) and (
              real_r == abs_r or not exp_h or state_mod.path_hash(real_r) == exp_h
          ):
            covered_hashes.add(state_mod.path_hash(rpath))
            covered_hashes.add(state_mod.path_hash(abs_r))
            covered_hashes.add(state_mod.path_hash(real_r))
          if rpath not in candidate_roots:
            candidate_roots.append(rpath)
      uncovered_hashes = {
          h for h in hashes_to_check if h and h not in covered_hashes
      }
      if uncovered_hashes:
        resolved_hashed: set[str] = set()
        gpath_unexpanded = False
        projects_has_unexpanded_tilde = False
        try:
          gpath = (
              config_mod._expand_path(eff_cfg_path, env_map)
              if eff_cfg_path is not None
              else config_mod.default_global_config_path(env_map)
          )
          gpath_unexpanded = _has_unexpanded_tilde(gpath)
          global_cfg = None
          if not gpath_unexpanded and os.path.lexists(gpath):
            global_cfg, _ = config_mod._read_json_dict(
                gpath, reject_symlink=False
            )
          projects_has_unexpanded_tilde = (
              state_mod._global_projects_has_unexpanded_tilde(
                  global_cfg, env=env_map, config_mod=config_mod
              )
          )
          hashed_roots, hashed_symlink = state_mod._matching_global_project_roots(
              uncovered_hashes,
              global_cfg=global_cfg,
              env=env_map,
              config_mod=config_mod,
          )
          if hashed_symlink:
            all_roots_verified = False
            if res.privacy_mode != "metadata_only":
              res = dataclasses.replace(res, privacy_mode="metadata_only")
            if meta_flag_out is not None:
              meta_flag_out.append(True)
          for hpath in sorted(hashed_roots, key=_root_sort_key):
            resolved_hashed.add(state_mod.path_hash(hpath))
            root_expected_hashes.setdefault(hpath, state_mod.path_hash(hpath))
            if hpath not in candidate_roots:
              candidate_roots.append(hpath)
        except Exception:
          pass
        if not uncovered_hashes.issubset(resolved_hashed):
          all_roots_verified = False
          if gpath_unexpanded or projects_has_unexpanded_tilde:
            if res.enabled:
              res = dataclasses.replace(res, enabled=False)
      candidate_roots.sort(key=_root_sort_key)
      adopted_owner: Any = None
      for rpath in candidate_roots:
        if not rpath:
          continue
        exp_r = _expand_saved_root(rpath)
        if _has_unexpanded_tilde(exp_r):
          all_roots_verified = False
          if res.enabled:
            res = dataclasses.replace(res, enabled=False)
          continue
        abs_r = os.path.normpath(os.path.abspath(exp_r))
        real_r = os.path.normpath(os.path.realpath(abs_r))
        exp_h = root_expected_hashes.get(rpath, "")
        if (
            os.path.islink(abs_r)
            or os.path.islink(real_r)
            or (
                real_r != abs_r
                and exp_h
                and state_mod.path_hash(real_r) != exp_h
            )
        ):
          all_roots_verified = False
          if res.privacy_mode != "metadata_only":
            res = dataclasses.replace(res, privacy_mode="metadata_only")
          if meta_flag_out is not None:
            meta_flag_out.append(True)
          continue
        if os.path.isdir(real_r):
          verified_count += 1
        else:
          all_roots_verified = False
        rcfg = config_mod.resolve_config(
            workspace_paths=[real_r],
            env=env_map,
            config_path=eff_cfg_path,
        )
        if not rcfg.enabled:
          res = dataclasses.replace(
              rcfg,
              enabled=False,
              privacy_mode="metadata_only",
              dry_run=bool(res.dry_run or rcfg.dry_run),
          )
          if meta_flag_out is not None:
            meta_flag_out.append(True)
        else:
          if rcfg.privacy_mode == "metadata_only":
            if res.privacy_mode != "metadata_only":
              res = dataclasses.replace(res, privacy_mode="metadata_only")
            if meta_flag_out is not None:
              meta_flag_out.append(True)
          if rcfg.dry_run and not res.dry_run:
            res = dataclasses.replace(res, dry_run=True)
        if adopt_owner_destination:
          if adopted_owner is None:
            adopted_owner = rcfg
          else:
            has_child_ws = any(
                s.startswith("workspace:") for s in rcfg.source_chain
            )
            adopted_owner = _merge_child_with_owner_policy(
                rcfg,
                adopted_owner,
                has_workspace_policy=has_child_ws,
                env=env_map,
            )
      if owner_verified_out is not None and all_roots_verified and verified_count > 0:
        owner_verified_out.append(True)
      if adopt_owner_destination and adopted_owner is not None:
        if not res.enabled and adopted_owner.enabled:
          adopted_owner = dataclasses.replace(
              adopted_owner,
              enabled=False,
              privacy_mode=(
                  "metadata_only"
                  if res.privacy_mode == "metadata_only"
                  else adopted_owner.privacy_mode
              ),
          )
        if (
            res.privacy_mode == "metadata_only"
            and adopted_owner.privacy_mode != "metadata_only"
        ):
          adopted_owner = dataclasses.replace(
              adopted_owner, privacy_mode="metadata_only"
          )
        if res.dry_run and not adopted_owner.dry_run:
          adopted_owner = dataclasses.replace(adopted_owner, dry_run=True)
        return adopted_owner
      return res

    if has_explicit_ws_paths:
      cand_ws = _canonical_workspace_path(explicit_ws_paths[0], env=env_map)
      cand_ws_hash = state_mod.path_hash(cand_ws)
      matched_anc = (
          _find_matching_ancestor(cand_ws, match_root_hash, state_mod.path_hash)
          if match_root_hash
          else ""
      )
      if matched_anc and matched_anc != cand_ws:
        owner_cfg = config_mod.resolve_config(
            workspace_paths=[matched_anc],
            cwd=cwd,
            env=env_map,
            config_path=eff_cfg_path,
        )
        cfg = _merge_child_with_owner_policy(
            cfg, owner_cfg, has_workspace_policy=has_workspace_policy, env=env_map
        )
        eff_root_cmp = canon_saved_eff_root or saved_eff_root
        child_roots_chk = (
            (saved_eff_root,)
            if (saved_eff_root and eff_root_cmp != cand_ws)
            else ()
        )
        child_hashes_chk = (
            (saved_eff_root_hash,)
            if (saved_eff_root_hash and saved_eff_root_hash != cand_ws_hash)
            else ()
        )
        if child_roots_chk or child_hashes_chk:
          cfg = _apply_saved_roots_policy(
              cfg,
              roots_to_check=child_roots_chk,
              hashes_to_check=child_hashes_chk,
          )
        auth_root = matched_anc
        auth_root_hash = saved_root_hash or match_root_hash
        eff_root, eff_root_hash = _pick_child_effective_root(cand_ws)
      else:
        auth_root = cand_ws
        auth_root_hash = cand_ws_hash
        if matched_anc:
          eff_root = canon_saved_eff_root or saved_eff_root
          eff_root_hash = (
              state_mod.path_hash(canon_saved_eff_root)
              if canon_saved_eff_root
              else resolved_saved_eff_root_hash
          )
          eff_root_cmp = canon_saved_eff_root or saved_eff_root
          child_roots_chk = (
              (saved_eff_root,)
              if (saved_eff_root and eff_root_cmp != cand_ws)
              else ()
          )
          child_hashes_chk = (
              (saved_eff_root_hash,)
              if (saved_eff_root_hash and saved_eff_root_hash != cand_ws_hash)
              else ()
          )
          if child_roots_chk or child_hashes_chk:
            cfg = _apply_saved_roots_policy(
                cfg,
                roots_to_check=child_roots_chk,
                hashes_to_check=child_hashes_chk,
            )
        else:
          eff_root = ""
          eff_root_hash = ""
      st["workspace_root"] = auth_root
      st["workspace_root_hash"] = auth_root_hash
      st["effective_workspace_root"] = eff_root
      st["effective_workspace_root_hash"] = eff_root_hash
      if cfg.config_path:
        st["config_path"] = cfg.config_path[:1024]
      st["privacy_mode"] = cfg.privacy_mode
      st["dry_run"] = bool(cfg.dry_run)
      st["owner_destination_key"] = config_mod.destination_key(cfg)
      owner_dest_verified = True
      sweeper_workspace_hash = eff_root_hash or auth_root_hash
    elif cwd_clean:
      cand_cwd = _canonical_workspace_path(cwd_clean, env=env_map)
      cand_cwd_hash = state_mod.path_hash(cand_cwd)
      matched_anc = (
          _find_matching_ancestor(cand_cwd, match_root_hash, state_mod.path_hash)
          if match_root_hash
          else ""
      )
      if matched_anc:
        eff_root = canon_saved_eff_root or saved_eff_root
        eff_root_hash = (
            state_mod.path_hash(canon_saved_eff_root)
            if canon_saved_eff_root
            else resolved_saved_eff_root_hash
        )
        if matched_anc != cand_cwd:
          owner_cfg = config_mod.resolve_config(
              workspace_paths=[matched_anc],
              cwd=cwd,
              env=env_map,
              config_path=eff_cfg_path,
          )
          cfg = _merge_child_with_owner_policy(
              cfg, owner_cfg, has_workspace_policy=has_workspace_policy, env=env_map
          )
          eff_root, eff_root_hash = _pick_child_effective_root(cand_cwd)
        eff_root_cmp = canon_saved_eff_root or saved_eff_root
        child_roots_chk = (
            (saved_eff_root,)
            if (saved_eff_root and eff_root_cmp != cand_cwd)
            else ()
        )
        child_hashes_chk = (
            (saved_eff_root_hash,)
            if (saved_eff_root_hash and saved_eff_root_hash != cand_cwd_hash)
            else ()
        )
        if child_roots_chk or child_hashes_chk:
          cfg = _apply_saved_roots_policy(
              cfg,
              roots_to_check=child_roots_chk,
              hashes_to_check=child_hashes_chk,
          )
        st["workspace_root"] = matched_anc
        st["workspace_root_hash"] = saved_root_hash or match_root_hash
        st["effective_workspace_root"] = eff_root
        st["effective_workspace_root_hash"] = eff_root_hash
        if cfg.config_path:
          st["config_path"] = cfg.config_path[:1024]
        st["privacy_mode"] = cfg.privacy_mode
        st["dry_run"] = bool(cfg.dry_run)
        st["owner_destination_key"] = config_mod.destination_key(cfg)
        owner_dest_verified = True
        sweeper_workspace_hash = eff_root_hash or saved_root_hash or match_root_hash
      elif not saved_root_hash and not saved_root:
        proj_owner = (
            _canonical_workspace_path(matched_proj_prefix, env=env_map)
            if has_project_policy
            else ""
        )
        if proj_owner:
          auth_root = proj_owner
          auth_root_hash = state_mod.path_hash(proj_owner)
          if cand_cwd != proj_owner:
            eff_root = cand_cwd
            eff_root_hash = cand_cwd_hash
          else:
            eff_root = ""
            eff_root_hash = ""
        else:
          auth_root = cand_cwd
          auth_root_hash = cand_cwd_hash
          eff_root = ""
          eff_root_hash = ""
        st["workspace_root"] = auth_root
        st["workspace_root_hash"] = auth_root_hash
        st["effective_workspace_root"] = eff_root
        st["effective_workspace_root_hash"] = eff_root_hash
        if cfg.config_path:
          st["config_path"] = cfg.config_path[:1024]
        st["privacy_mode"] = cfg.privacy_mode
        st["dry_run"] = bool(cfg.dry_run)
        st["owner_destination_key"] = config_mod.destination_key(cfg)
        owner_dest_verified = True
        sweeper_workspace_hash = eff_root_hash or auth_root_hash
      else:
        # Unrelated or unowned bare cwd: never overwrite saved owner root or
        # widen a saved metadata_only / dry_run restriction.
        saved_meta_hit: list[bool] = []
        owner_ver_list: list[bool] = []
        cfg = _apply_saved_roots_policy(
            cfg,
            meta_flag_out=saved_meta_hit,
            adopt_owner_destination=True,
            owner_verified_out=owner_ver_list,
        )
        owner_dest_verified = bool(owner_ver_list)
        if cfg.config_path and not st.get("config_path"):
          st["config_path"] = cfg.config_path[:1024]
        if stored_dry_run and not cfg.dry_run:
          cfg = dataclasses.replace(cfg, dry_run=True)
        if cfg.privacy_mode == "metadata_only" and (
            saved_root or not saved_root_hash or bool(saved_meta_hit)
        ):
          st["privacy_mode"] = "metadata_only"
        if cfg.dry_run:
          st["dry_run"] = True
        sweeper_workspace_hash = (
            resolved_saved_eff_root_hash
            or saved_root_hash
            or match_root_hash
        )
    else:
      # Neither workspacePaths nor cwd: re-check saved owner + child workspace
      # roots (and hashed project identities) on disk so tightened
      # privacy/dry_run/opt-out take effect immediately.
      saved_meta_hit = []
      owner_ver_list = []
      cfg = _apply_saved_roots_policy(
          cfg,
          meta_flag_out=saved_meta_hit,
          adopt_owner_destination=True,
          owner_verified_out=owner_ver_list,
      )
      owner_dest_verified = bool(owner_ver_list)
      if cfg.config_path and not st.get("config_path"):
        st["config_path"] = cfg.config_path[:1024]
      if stored_dry_run and not cfg.dry_run:
        cfg = dataclasses.replace(cfg, dry_run=True)
      if cfg.privacy_mode == "metadata_only" and (
          saved_root or not saved_root_hash or bool(saved_meta_hit)
      ):
        st["privacy_mode"] = "metadata_only"
      if cfg.dry_run:
        st["dry_run"] = True
      sweeper_workspace_hash = (
          resolved_saved_eff_root_hash
          or saved_root_hash
          or match_root_hash
      )
    # One-way privacy & active-turn dry_run ratchets: once restricted to
    # metadata_only, never widen back to full; once dry_run is active on a
    # conversation (other than an explicit idle SessionStart transition), never
    # widen back to live uploads mid-conversation.
    if stored_pm == "metadata_only" and cfg.privacy_mode != "metadata_only":
      cfg = dataclasses.replace(cfg, privacy_mode="metadata_only")
      st["privacy_mode"] = "metadata_only"
    if (
        stored_dry_run
        and not cfg.dry_run
        and (
            event_name != "SessionStart"
            or bool(st.get("turn_active", False))
            or bool(st.get("turn_preseeded", False))
            or bool(st.get("stop_retry_replies"))
            or not has_explicit_ws_paths
        )
    ):
      cfg = dataclasses.replace(cfg, dry_run=True)
      st["dry_run"] = True
    state_mod._drop_text_for_privacy_mode(st, cfg.privacy_mode, env=env_map)
    if st.pop("_unexpanded_tilde_root_scrubbed", False):
      scrubbed_unexpanded_root = True
    if scrubbed_unexpanded_root and cfg.enabled:
      cfg = dataclasses.replace(cfg, enabled=False)
    if not cfg.enabled:
      disabled_by_owner = True
    emitted_steps: set[int] = {
        int(x) for x in st.get("emitted_steps", []) if isinstance(x, int)
    }
    emitted_planner_steps: set[int] = {
        int(x) for x in st.get("emitted_planner_steps", []) if isinstance(x, int)
    }
    awaiting_emitted_steps: set[int] = {
        int(x)
        for x in st.get("awaiting_emitted_steps", [])
        if isinstance(x, int) and not isinstance(x, bool) and x >= 0
    }
    pending_hook_user_hashes: list[str] = [
        str(x)
        for x in st.get("pending_hook_user_hashes", [])
        if isinstance(x, str) and x
    ]
    pending_hook_turns: list[dict[str, Any]] = [
        dict(x)
        for x in st.get("pending_hook_turns", [])
        if isinstance(x, Mapping) and isinstance(x.get("h"), str)
    ]
    transcript_emitted_user_hashes: list[str] = [
        str(x)
        for x in st.get("transcript_emitted_user_hashes", [])
        if isinstance(x, str)
    ]
    prior_tx_user_hashes: list[str] = [
        str(x)
        for x in st.get("prior_tx_user_hashes", [])
        if state_mod._is_hex_hash(x)
    ]
    prior_tx_exec_fps: list[str] = [
        str(x)
        for x in st.get("prior_tx_exec_fps", [])
        if state_mod._is_hex_hash(x)
    ]

    def _record_prior_turn_identity(
        user_hash: str = "",
        exec_id: str = "",
        *,
        extra_user_hashes: Iterable[str] = (),
        extra_exec_fps: Iterable[str] = (),
    ) -> None:
      for raw_uh in (user_hash, *extra_user_hashes):
        uh = str(raw_uh or "")
        if state_mod._is_hex_hash(uh):
          if uh in prior_tx_user_hashes:
            prior_tx_user_hashes.remove(uh)
          prior_tx_user_hashes.append(uh)
      del prior_tx_user_hashes[:-32]
      fp_candidates: list[str] = list(extra_exec_fps)
      ex = str(exec_id or "")
      if ex:
        fp_candidates.append(hashlib.sha256(ex.encode("utf-8")).hexdigest()[:12])
      for raw_fp in fp_candidates:
        fp_s = str(raw_fp or "")
        if state_mod._is_hex_hash(fp_s):
          if fp_s in prior_tx_exec_fps:
            prior_tx_exec_fps.remove(fp_s)
          prior_tx_exec_fps.append(fp_s)
      del prior_tx_exec_fps[:-32]

    def _snapshot_prior_turn_identity(
        *,
        extra_exec_id: str = "",
        completed_steps: Iterable[Mapping[str, Any]] = (),
    ) -> None:
      prev_lst = st.get("last_stopped_turn")
      prev_lst_uh = (
          str(prev_lst.get("uh") or "")
          if isinstance(prev_lst, Mapping)
          else ""
      )
      prev_lst_x = (
          str(prev_lst.get("x") or "")
          if isinstance(prev_lst, Mapping)
          else ""
      )
      steps_list = list(completed_steps)
      step_uhs: list[str] = []
      if steps_list and any(
          str(s.get("type") or "").upper() == "PLANNER_RESPONSE"
          for s in steps_list
      ):
        for s in steps_list:
          if str(s.get("type") or "").upper() == "USER_INPUT":
            txt = s.get("content")
            if isinstance(txt, str) and txt.strip():
              step_uhs.append(transcript_mod.user_input_hash(txt))
      extra_fps: list[str] = [prev_lst_x]
      for raw_ex in (extra_exec_id, str(st.get("turn_execution_id") or "")):
        if raw_ex:
          extra_fps.append(hashlib.sha256(raw_ex.encode("utf-8")).hexdigest()[:12])
      for fb_item in recent_fallbacks:
        if isinstance(fb_item, Mapping) and fb_item.get("x"):
          extra_fps.append(str(fb_item.get("x") or ""))
      for c_item in last_turn_completed_calls:
        if isinstance(c_item, Mapping) and c_item.get("x"):
          extra_fps.append(str(c_item.get("x") or ""))
      fb_uhs = [
          str(fb_item.get("uh") or "")
          for fb_item in recent_fallbacks
          if isinstance(fb_item, Mapping) and fb_item.get("uh")
      ]
      call_uhs = [
          str(c_item.get("uh") or "")
          for c_item in last_turn_completed_calls
          if isinstance(c_item, Mapping) and c_item.get("uh")
      ]
      _record_prior_turn_identity(
          str(st.get("turn_user_hash") or ""),
          extra_user_hashes=(
              *transcript_emitted_user_hashes,
              prev_lst_uh,
              *step_uhs,
              *fb_uhs,
              *call_uhs,
          ),
          extra_exec_fps=extra_fps,
      )

    def _err_call_floor_cap(
        cur_inv_id: str, incoming_call_num: int | None = None
    ) -> int | None:
      base_cap = _current_call_floor_cap(st, incoming_call_num)
      fb_pending = {
          int(r["c"])
          for r in recent_fallbacks
          if isinstance(r, Mapping)
          and str(r.get("i") or "") == cur_inv_id
          and isinstance(r.get("c"), int)
          and not isinstance(r.get("c"), bool)
          and r["c"] in pending_llm_call_indices
      }
      if fb_pending:
        min_fb = min(fb_pending)
        return min(base_cap, min_fb) if base_cap is not None else min_fb
      if (
          incoming_call_num is None or incoming_call_num <= 0
      ) and pending_llm_call_indices:
        min_p = min(pending_llm_call_indices)
        return min(base_cap, min_p) if base_cap is not None else min_p
      return base_cap

    def _clear_per_file_step_tracking(cur_inv_id: str) -> None:
      """Clears per-file step tracking on a mid-turn cross-file switch
      (`tx1 -> tx2`) while preserving turn-level call indices and counts."""
      emitted_steps.clear()
      emitted_planner_steps.clear()
      step_tool_meta.clear()
      pending_planner_tool_names.clear()
      st["tool_planner_floor"] = 0
      st["unplaced_tool_runs"] = 0
      emitted_planner_step_calls.clear()
      emitted_planner_step_records.clear()
      for rec in last_turn_completed_calls:
        if isinstance(rec, dict) and (
            not str(rec.get("i") or "")
            or str(rec.get("i") or "") == cur_inv_id
        ):
          rec.pop("p", None)

    def _reconcile_active_cursor_reset_steps(
        steps_list: list[dict[str, Any]],
        cur_inv_id: str,
        *,
        active_call_num: int | None = None,
        active_is_pre_inv: bool = False,
    ) -> list[dict[str, int | None]]:
      """Reconciles previously emitted PLANNER_RESPONSE steps across an
      in-place active cursor reset (`_active_cursor_reset`) so unchanged steps
      under full/redacted modes skip re-emission, while modified, truncated, or
      metadata_only steps (where byte-length + telemetry cannot prove unchanged
      content) reclaim their original call_index without stealing later pending
      call indices.

      Returns the unchanged `matched_meta` list so callers merge it with newly
      emitted planner metadata in transcript step_index order and advance
      `turn_emitted_tx_count` once compositionally.
      """
      tx_pool: list[dict[str, Any]] = []
      seen_pool_ps: set[int] = set()
      for k_p, rec in emitted_planner_step_records.items():
        if isinstance(k_p, bool) or not isinstance(k_p, (int, str)):
          continue
        if not isinstance(rec, Mapping):
          continue
        try:
          rec_p = int(k_p)
        except (TypeError, ValueError):
          continue
        if rec_p < 0 or rec_p in seen_pool_ps:
          continue
        seen_pool_ps.add(rec_p)
        pool_item = dict(rec)
        pool_item["p"] = rec_p
        tx_pool.append(pool_item)
      for rec in last_turn_completed_calls:
        if (
            isinstance(rec, Mapping)
            and (
                not str(rec.get("i") or "")
                or str(rec.get("i") or "") == cur_inv_id
            )
            and isinstance(rec.get("p"), int)
            and not isinstance(rec.get("p"), bool)
            and rec["p"] >= 0
            and rec["p"] not in seen_pool_ps
        ):
          seen_pool_ps.add(rec["p"])
          tx_pool.append(dict(rec))
      if not tx_pool and not emitted_planner_step_calls:
        return []
      matched_meta: list[dict[str, int | None]] = []
      seen_planner_steps: set[int] = set()
      reclaimed_exact_calls: set[int] = set()
      prior_planner_floor = 0
      max_present_step = -1
      raw_eff_active_call = (
          active_call_num
          if active_call_num is not None
          else st.get("current_call_index")
      )
      eff_active_call = (
          raw_eff_active_call
          if (
              isinstance(raw_eff_active_call, int)
              and not isinstance(raw_eff_active_call, bool)
              and raw_eff_active_call >= 0
          )
          else None
      )

      def _bound_later_calls(step_idx: int) -> None:
        calls_to_bound = list(pending_llm_call_indices)
        if (
            eff_active_call is not None
            and eff_active_call not in calls_to_bound
            and eff_active_call not in emitted_planner_call_indices
            and (active_is_pre_inv or eff_active_call >= prior_planner_floor)
        ):
          calls_to_bound.append(eff_active_call)
        for pend_c in calls_to_bound:
          if pend_c not in reclaimed_exact_calls:
            _record_llm_call_bound(
                llm_call_bounds, pend_c, min_step=step_idx + 1
            )

      for s_item in steps_list:
        s_any_idx = state_mod._sanitize_step_index(s_item.get("step_index"))
        if s_any_idx is not None and s_any_idx > max_present_step:
          max_present_step = s_any_idx
        if str(s_item.get("type") or "").upper() != "PLANNER_RESPONSE":
          continue
        if s_any_idx is None:
          continue
        s_idx = s_any_idx
        seen_planner_steps.add(s_idx)
        s_full, _ = _content_sigs(
            str(s_item.get("content") or ""),
            str(s_item.get("thinking") or ""),
            privacy_mode=cfg.privacy_mode,
            sanitize_mod=state_mod.sanitize_mod,
        )
        s_tel = _extract_call_telemetry(s_item, fallback_model=model_name)
        hit_pos: int | None = None
        if cfg.privacy_mode != "metadata_only":
          for pos, rec in enumerate(tx_pool):
            if rec.get("p") != s_idx:
              continue
            rec_f = str(rec.get("f") or "")
            if not rec_f or rec_f.startswith("bytes:") or rec_f != s_full:
              continue
            if not _telemetry_compatible(rec, s_tel):
              continue
            hit_pos = pos
            break
        if hit_pos is not None:
          rec_hit = tx_pool.pop(hit_pos)
          emitted_steps.add(s_idx)
          emitted_planner_steps.add(s_idx)
          rec_c = rec_hit.get("c")
          if isinstance(rec_c, int) and not isinstance(rec_c, bool) and rec_c >= 0:
            emitted_planner_call_indices.add(rec_c)
            emitted_planner_step_calls[str(s_idx)] = rec_c
            prior_planner_floor = max(prior_planner_floor, rec_c + 1)
            matched_meta.append({"step_index": s_idx, "call_index": rec_c, "is_error": False})
          else:
            prior_planner_floor += 1
            matched_meta.append({"step_index": s_idx, "call_index": None, "is_error": False})
          _bound_later_calls(s_idx)
        else:
          old_c = emitted_planner_step_calls.pop(str(s_idx), None)
          had_prior_step_rec = old_c is not None
          if not (
              isinstance(old_c, int)
              and not isinstance(old_c, bool)
              and old_c >= 0
          ):
            for rec in tx_pool:
              if rec.get("p") == s_idx:
                had_prior_step_rec = True
                cand_old_c = rec.get("c")
                if (
                    isinstance(cand_old_c, int)
                    and not isinstance(cand_old_c, bool)
                    and cand_old_c >= 0
                ):
                  old_c = cand_old_c
                  break
          tx_pool[:] = [rec for rec in tx_pool if rec.get("p") != s_idx]
          emitted_planner_step_records.pop(str(s_idx), None)
          last_turn_completed_calls[:] = [
              rec
              for rec in last_turn_completed_calls
              if not (
                  isinstance(rec, Mapping)
                  and (
                      not str(rec.get("i") or "")
                      or str(rec.get("i") or "") == cur_inv_id
                  )
                  and rec.get("p") == s_idx
              )
          ]
          if (
              isinstance(old_c, int)
              and not isinstance(old_c, bool)
              and old_c >= 0
          ):
            prior_planner_floor = max(prior_planner_floor, old_c + 1)
            reclaimed_exact_calls.add(old_c)
            emitted_planner_call_indices.discard(old_c)
            if old_c not in pending_llm_call_indices:
              pending_llm_call_indices.append(old_c)
              pending_llm_call_indices.sort()
            _record_llm_call_bound(llm_call_bounds, old_c, exact_step=s_idx)
          elif had_prior_step_rec:
            prior_planner_floor += 1
            _bound_later_calls(s_idx)
      trunc_ps: set[int] = set()
      trunc_old_cs: set[int] = set()
      for k_step in list(emitted_planner_step_calls.keys()):
        try:
          k_int = int(k_step)
        except ValueError:
          continue
        if k_int not in seen_planner_steps:
          trunc_ps.add(k_int)
          c_val = emitted_planner_step_calls.pop(k_step, None)
          if isinstance(c_val, int) and not isinstance(c_val, bool) and c_val >= 0:
            trunc_old_cs.add(c_val)
      for rec in tx_pool:
        rec_p = rec.get("p")
        if (
            isinstance(rec_p, int)
            and not isinstance(rec_p, bool)
            and rec_p not in seen_planner_steps
        ):
          trunc_ps.add(rec_p)
          rec_c = rec.get("c")
          if isinstance(rec_c, int) and not isinstance(rec_c, bool) and rec_c >= 0:
            trunc_old_cs.add(rec_c)
      if trunc_ps:
        for tp in trunc_ps:
          emitted_planner_step_records.pop(str(tp), None)
        last_turn_completed_calls[:] = [
            rec
            for rec in last_turn_completed_calls
            if not (
                isinstance(rec, Mapping)
                and (
                    not str(rec.get("i") or "")
                    or str(rec.get("i") or "") == cur_inv_id
                )
                and rec.get("p") in trunc_ps
            )
        ]
      if trunc_old_cs:
        next_min_step = max(0, max_present_step + 1)
        for old_c in sorted(trunc_old_cs):
          emitted_planner_call_indices.discard(old_c)
          if old_c not in pending_llm_call_indices:
            pending_llm_call_indices.append(old_c)
          b_entry = llm_call_bounds.get(str(old_c))
          if isinstance(b_entry, dict):
            b_entry.pop("exact", None)
            b_entry.pop("min", None)
        pending_llm_call_indices.sort()
        min_trunc_c = min(trunc_old_cs)
        for earlier_c in pending_llm_call_indices:
          if earlier_c >= min_trunc_c:
            break
          b_prev = llm_call_bounds.get(str(earlier_c))
          prev_min = (
              b_prev.get("min")
              if isinstance(b_prev, Mapping)
              and isinstance(b_prev.get("min"), int)
              and not isinstance(b_prev.get("min"), bool)
              else None
          )
          if prev_min is not None and prev_min >= next_min_step:
            next_min_step = prev_min + 1
        calls_for_trunc_bounds = list(pending_llm_call_indices)
        if (
            eff_active_call is not None
            and eff_active_call not in calls_for_trunc_bounds
            and eff_active_call not in emitted_planner_call_indices
            and (active_is_pre_inv or eff_active_call >= prior_planner_floor)
        ):
          calls_for_trunc_bounds.append(eff_active_call)
          calls_for_trunc_bounds.sort()
        offset_slot = 0
        for pend_c in calls_for_trunc_bounds:
          if pend_c < min_trunc_c:
            continue
          _record_llm_call_bound(
              llm_call_bounds, pend_c, min_step=next_min_step + offset_slot
          )
          offset_slot += 1
      return matched_meta

    def _filter_already_emitted_prior_steps(
        candidate_steps: list[dict[str, Any]],
        p_inv: str,
        prev_stopped: Mapping[str, Any] | None = None,
        *,
        extra_completed_calls: list[dict[str, Any]] | None = None,
        suppressed_calls_out: set[int] | None = None,
    ) -> list[dict[str, Any]]:
      """Deduplicates candidate prior-turn planner steps against unconsumed hook fallbacks for `p_inv`.

      Counts unique already-emitted transcript step indices (`rec_p in
      emitted_planner_steps`) and persisted stopped-turn emitted call indices
      (including `LLM_ERROR` calls) to compute sequential call indices, retires
      both indexed (`c >= 0`) and unindexed (`c < 0`) fallbacks already paired
      with transcript steps, never double-counts across
      `last_turn_completed_calls` and `recent_fallbacks`, and retires Call 0's
      fallback on tool-calling steps while keeping their rows so tool_calls
      metadata is preserved. Adds the call index of each suppressed step whose
      matched fallback has one to `suppressed_calls_out`.
      """
      paired_tx_calls: set[int] = set()
      if (
          isinstance(prev_stopped, Mapping)
          and str(prev_stopped.get("i") or "") == p_inv
      ):
        for ec in prev_stopped.get("ec") or ():
          if isinstance(ec, int) and not isinstance(ec, bool) and ec >= 0:
            paired_tx_calls.add(ec)
      if str(st.get("invocation_id") or "") == p_inv:
        paired_tx_calls.update(emitted_planner_call_indices)
      all_completed_calls: list[dict[str, Any]] = list(last_turn_completed_calls)
      if extra_completed_calls:
        for extra_rec in extra_completed_calls:
          if extra_rec not in all_completed_calls:
            all_completed_calls.append(extra_rec)
      paired_tx_steps: set[int] = set()
      paired_unindexed_tx: list[Mapping[str, Any]] = []
      for rec in all_completed_calls:
        if not isinstance(rec, Mapping):
          continue
        rec_p = rec.get("p")
        if not (
            isinstance(rec_p, int)
            and not isinstance(rec_p, bool)
            and rec_p in emitted_planner_steps
        ):
          continue
        rec_i = str(rec.get("i") or "")
        if rec_i and rec_i != p_inv:
          continue
        if rec_p in paired_tx_steps:
          continue
        paired_tx_steps.add(rec_p)
        rec_c = rec.get("c")
        if isinstance(rec_c, int) and not isinstance(rec_c, bool) and rec_c >= 0:
          paired_tx_calls.add(rec_c)
        else:
          paired_unindexed_tx.append(rec)
      prior_emitted_tx_count = len(paired_tx_steps)

      def _pop_matching_unindexed(
          pool_list: list[Mapping[str, Any]], candidate: Mapping[str, Any]
      ) -> bool:
        c_f = str(candidate.get("f") or "")
        c_o = str(candidate.get("o") or "")
        c_p = candidate.get("p")
        has_c_p = isinstance(c_p, int) and not isinstance(c_p, bool)
        for idx_u, u_rec in enumerate(pool_list):
          u_p = u_rec.get("p")
          has_u_p = isinstance(u_p, int) and not isinstance(u_p, bool)
          if has_c_p and has_u_p and c_p != u_p:
            continue
          if not _telemetry_compatible(u_rec, candidate):
            continue
          if (c_f and str(u_rec.get("f") or "") == c_f) or (
              c_o and str(u_rec.get("o") or "") == c_o
          ):
            pool_list.pop(idx_u)
            return True
        return False

      emitted_fb_pool: list[dict[str, Any]] = []
      seen_fb_calls: set[int] = set()
      seen_unindexed_fbs: list[Mapping[str, Any]] = []
      for prior_rec in all_completed_calls:
        if (
            not isinstance(prior_rec, Mapping)
            or str(prior_rec.get("i") or "") != p_inv
        ):
          continue
        rec_p = prior_rec.get("p")
        has_rec_p = isinstance(rec_p, int) and not isinstance(rec_p, bool)
        if has_rec_p and rec_p in emitted_planner_steps:
          continue
        rec_c = prior_rec.get("c")
        has_rec_c = (
            isinstance(rec_c, int)
            and not isinstance(rec_c, bool)
            and rec_c >= 0
        )
        if not has_rec_p:
          if has_rec_c:
            if rec_c in paired_tx_calls:
              continue
          elif _pop_matching_unindexed(paired_unindexed_tx, prior_rec):
            continue
        emitted_fb_pool.append(dict(prior_rec))
        if has_rec_c:
          seen_fb_calls.add(rec_c)
        else:
          seen_unindexed_fbs.append(prior_rec)
      for prior_rec in recent_fallbacks:
        if (
            not isinstance(prior_rec, Mapping)
            or str(prior_rec.get("i") or "") != p_inv
        ):
          continue
        rec_p = prior_rec.get("p")
        has_rec_p = isinstance(rec_p, int) and not isinstance(rec_p, bool)
        if has_rec_p and rec_p in emitted_planner_steps:
          continue
        rec_c = prior_rec.get("c")
        has_rec_c = (
            isinstance(rec_c, int)
            and not isinstance(rec_c, bool)
            and rec_c >= 0
        )
        if has_rec_c:
          if rec_c in paired_tx_calls or rec_c in seen_fb_calls:
            continue
        else:
          if _pop_matching_unindexed(seen_unindexed_fbs, prior_rec):
            continue
          if not has_rec_p and _pop_matching_unindexed(
              paired_unindexed_tx, prior_rec
          ):
            continue
        fb_pool_entry = dict(prior_rec)
        fb_pool_entry["_from_fb"] = True
        emitted_fb_pool.append(fb_pool_entry)
        if has_rec_c:
          seen_fb_calls.add(rec_c)
      steps_for_rows: list[dict[str, Any]] = []
      prev_stopped_et = (
          int(prev_stopped.get("et") or 0)
          if isinstance(prev_stopped, Mapping)
          and str(prev_stopped.get("i") or "") == p_inv
          and isinstance(prev_stopped.get("et"), int)
          and not isinstance(prev_stopped.get("et"), bool)
          and prev_stopped["et"] > 0
          else 0
      )
      next_prior_call_idx = max(
          prior_emitted_tx_count,
          prev_stopped_et,
          (max(paired_tx_calls) + 1) if paired_tx_calls else 0,
      )
      for p_step in candidate_steps:
        p_idx_s = state_mod._sanitize_step_index(p_step.get("step_index"))
        if str(p_step.get("type") or "").upper() == "PLANNER_RESPONSE" and (
            p_idx_s is None or p_idx_s not in emitted_planner_steps
        ):
          step_c = next_prior_call_idx
          next_prior_call_idx += 1
          has_tool_calls = bool(p_step.get("tool_calls"))
          if emitted_fb_pool:
            p_full, p_out = _content_sigs(
                str(p_step.get("content") or ""),
                str(p_step.get("thinking") or ""),
                privacy_mode=cfg.privacy_mode,
                sanitize_mod=state_mod.sanitize_mod,
            )
            p_tel = _extract_call_telemetry(p_step, fallback_model=model_name)
            matched_pool_pos: int | None = None
            for pool_pos, rec in enumerate(emitted_fb_pool):
              rec_p = rec.get("p")
              if (
                  p_idx_s is not None
                  and isinstance(rec_p, int)
                  and not isinstance(rec_p, bool)
                  and rec_p != p_idx_s
              ):
                continue
              rec_c = rec.get("c")
              if (
                  isinstance(rec_c, int)
                  and not isinstance(rec_c, bool)
                  and rec_c >= 0
                  and rec_c != step_c
              ):
                continue
              if not _telemetry_compatible(rec, p_tel):
                continue
              rec_f = str(rec.get("f") or "")
              fb_fp_match = False
              if rec.get("_from_fb") and p_full and not rec.get("x"):
                rec_p_str = (
                    str(rec_p)
                    if isinstance(rec_p, int) and not isinstance(rec_p, bool)
                    else (str(p_idx_s) if p_idx_s is not None else "")
                )
                cand_fps = {
                    hashlib.sha256(
                        f"||{p_full}".encode("utf-8", errors="replace")
                    ).hexdigest()[:12]
                }
                if rec_p_str:
                  cand_fps.add(
                      hashlib.sha256(
                          f"|{rec_p_str}|{p_full}".encode(
                              "utf-8", errors="replace"
                          )
                      ).hexdigest()[:12]
                  )
                fb_fp_match = rec_f in cand_fps
              if (
                  fb_fp_match
                  or (p_full and rec_f == p_full)
                  or (
                      not str(p_step.get("thinking") or "")
                      and p_out
                      and rec.get("o") == p_out
                  )
              ):
                matched_pool_pos = pool_pos
                break
            if matched_pool_pos is not None:
              matched_rec = emitted_fb_pool.pop(matched_pool_pos)
              rec_has_tc = (
                  isinstance(matched_rec.get("tc"), int)
                  and not isinstance(matched_rec.get("tc"), bool)
                  and matched_rec["tc"] > 0
              )
              if not has_tool_calls or (p_idx_s is None and rec_has_tc):
                if p_idx_s is not None:
                  emitted_steps.add(p_idx_s)
                  emitted_planner_steps.add(p_idx_s)
                matched_fb_c = matched_rec.get("c")
                has_fb_c = (
                    isinstance(matched_fb_c, int)
                    and not isinstance(matched_fb_c, bool)
                    and matched_fb_c >= 0
                )
                supp_call = matched_fb_c if has_fb_c else step_c
                if has_fb_c and suppressed_calls_out is not None:
                  suppressed_calls_out.add(matched_fb_c)
                _pop_matching_fallback_latency(
                    p_step,
                    cur_inv_id=p_inv,
                    target_call=supp_call,
                    pop_on_suppress=True,
                )
                continue
        steps_for_rows.append(p_step)
      return steps_for_rows

    def _split_and_emit_undrained_prior_steps(
        steps: list[dict[str, Any]],
        prev_stopped: Mapping[str, Any],
        *,
        cur_path_hash: str,
        split_if_no_user: bool = False,
        allow_missing_tx: bool = False,
        emitted_meta_out: list[dict[str, int | None]] | None = None,
        extra_completed_calls: list[dict[str, Any]] | None = None,
        prior_call_latencies: Mapping[str, int] | None = None,
        prior_pending_calls: list[int] | None = None,
        prior_call_bounds: Mapping[str, Any] | None = None,
        prior_emitted_calls: set[int] | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
      if not steps or not prev_stopped:
        return steps, 0
      prev_tx = str(prev_stopped.get("tx") or "")
      p_inv = str(prev_stopped.get("i") or "")
      p_trace = str(prev_stopped.get("t") or "")
      p_span = str(prev_stopped.get("s") or "")
      if (
          (not prev_tx and not allow_missing_tx)
          or (prev_tx and prev_tx != cur_path_hash)
          or not p_inv
          or not state_mod._is_hex_hash(p_trace)
          or not state_mod._is_hex_hash(p_span)
      ):
        return steps, 0
      first_u_pos = next(
          (
              idx
              for idx, step in enumerate(steps)
              if str(step.get("type") or "").upper() == "USER_INPUT"
          ),
          None,
      )
      if first_u_pos is None:
        if not split_if_no_user:
          return steps, 0
        prior_steps = list(steps)
        remaining_steps: list[dict[str, Any]] = []
      elif first_u_pos == 0:
        leading_uh = ""
        lead_txt = transcript_mod.extract_user_request_text(
            str(steps[0].get("content") or "")
        )
        if lead_txt:
          leading_uh = transcript_mod.user_input_hash(lead_txt)
        prev_uh = str(prev_stopped.get("uh") or "")
        if (
            not bool(prev_stopped.get("du", True))
            and prev_uh
            and leading_uh == prev_uh
        ):
          next_u_pos = next(
              (
                  idx
                  for idx in range(1, len(steps))
                  if str(steps[idx].get("type") or "").upper() == "USER_INPUT"
              ),
              None,
          )
          if next_u_pos is None:
            if not split_if_no_user:
              return steps, 0
            prior_steps = list(steps)
            remaining_steps = []
          else:
            prior_steps = list(steps[:next_u_pos])
            remaining_steps = list(steps[next_u_pos:])
        else:
          return steps, 0
      else:
        prior_steps = list(steps[:first_u_pos])
        remaining_steps = list(steps[first_u_pos:])
      if not prev_tx and not _has_unemitted_planner_step(
          prior_steps, emitted_planner_steps, state_mod=state_mod
      ):
        return steps, 0
      suppressed_calls: set[int] = set()
      steps_for_rows = _filter_already_emitted_prior_steps(
          prior_steps,
          p_inv,
          prev_stopped=prev_stopped,
          extra_completed_calls=extra_completed_calls,
          suppressed_calls_out=suppressed_calls,
      )
      base_prior_latencies = (
          prior_call_latencies
          if prior_call_latencies is not None
          else llm_call_latencies
      )
      prior_meta: list[dict[str, int | None]] = []
      prior_inferred: list[bool] = []
      prior_firm: list[bool] = []
      if prior_pending_calls is not None:
        # A suppressed step's call already has its row, so it is drained.
        prior_pending_calls[:] = [
            c for c in prior_pending_calls if c not in suppressed_calls
        ]
      eff_prior_pending = (
          prior_pending_calls
          if prior_pending_calls is not None
          else pending_llm_call_indices
      )
      eff_prior_emitted_calls = (
          prior_emitted_calls
          if prior_emitted_calls is not None
          else emitted_planner_call_indices
      )
      if not prev_tx and steps_for_rows:
        saved_bounds_for_prior = st.get("llm_call_bounds")
        if prior_call_bounds is not None:
          st["llm_call_bounds"] = dict(prior_call_bounds)
        # The call this hook reports is of this turn, so no prior step takes
        # it as the hook's own.
        had_cur_call = "current_call_index" in st
        saved_cur_call = st.pop("current_call_index", None)
        try:
          prior_call_indices: list[int | None] = _assign_planner_calls(
              steps_for_rows,
              eff_prior_pending,
              cur_inv_id=p_inv,
              confirm_by_content=True,
              own_inv=prior_pending_calls is not None,
              emitted_steps=emitted_steps,
              emitted_planner_call_indices=eff_prior_emitted_calls,
              inferred_out=prior_inferred,
              firm_out=prior_firm,
          )
        finally:
          if prior_call_bounds is not None:
            st["llm_call_bounds"] = saved_bounds_for_prior
          if had_cur_call:
            st["current_call_index"] = saved_cur_call
      else:
        prior_call_indices = []
      # A call with a confirmed step drains, and so does every earlier one.
      max_done = max(
          (
              c
              for c, inf in zip(prior_call_indices, prior_inferred)
              if c is not None and not inf
          ),
          default=None,
      )
      prior_fb_eids: dict[str, str] = {}
      prior_late_steps: set[int] = set()
      effective_prior_latencies: dict[str, int | None]
      if steps_for_rows:
        effective_prior_latencies, _ = _resolve_planner_step_latencies(
            steps_for_rows,
            dict(base_prior_latencies),
            cur_inv_id=p_inv,
            assigned_call_indices=prior_call_indices,
            assigned_call_inferred=prior_inferred,
            assigned_call_firm=prior_firm,
            strict_call_assignment=False,
            fallback_eids_out=prior_fb_eids,
            prior_steps_out=prior_late_steps,
            pending_calls=prior_pending_calls if not prev_tx else None,
        )
      else:
        effective_prior_latencies = {}
      prior_rows = (
          transcript_mod.steps_to_rows(
              steps_for_rows,
              cfg,
              conversation_id,
              invocation_id=p_inv,
              trace_id=p_trace,
              parent_span_id=p_span,
              emitted_steps=emitted_steps,
              emitted_planner_steps=emitted_planner_steps,
              pending_user_input_hashes=pending_hook_user_hashes,
              transcript_emitted_user_hashes=transcript_emitted_user_hashes,
              step_tool_meta=step_tool_meta,
              pending_planner_tool_names=pending_planner_tool_names,
              planner_call_indices=prior_call_indices,
              planner_call_inferred=prior_inferred,
              planner_call_latencies=effective_prior_latencies,
              planner_fallback_event_ids=prior_fb_eids,
              planner_fallback_models=fallback_models_by_eid,
              planner_failed_positions=failed_step_positions,
              emitted_planner_meta=prior_meta,
              hook_context=payload,
          )
          if steps_for_rows
          else []
      )
      _drop_prior_step_meta(prior_meta, prior_late_steps)
      if not prev_tx and prior_rows and str(st.get("invocation_id") or "") == p_inv:
        _record_emitted_planner_calls(
            prior_rows,
            emitted_planner_call_indices,
            emitted_planner_step_calls,
            emitted_planner_meta=prior_meta,
        )
      prior_exec_fp = (
          str(prev_stopped.get("x") or "")
          if bool(prev_stopped.get("has_x"))
          else ""
      )
      _record_completed_turn_calls(
          prior_steps,
          prior_meta,
          last_turn_completed_calls,
          privacy_mode=cfg.privacy_mode,
          sanitize_mod=state_mod.sanitize_mod,
          fallback_model=model_name,
          execution_id="",
          execution_fp=prior_exec_fp,
          invocation_id=p_inv,
          user_hash=str(prev_stopped.get("uh") or "") if not prev_tx else "",
          user_hash_fn=transcript_mod.user_input_hash,
          step_records=(
              emitted_planner_step_records
              if str(st.get("invocation_id") or "") == p_inv
              else None
          ),
      )
      rows.extend(prior_rows)
      if emitted_meta_out is not None and prior_meta:
        emitted_meta_out.extend(prior_meta)
      if prev_tx or remaining_steps:
        # Past the next turn's USER_INPUT, no prior step is still to come. A
        # rotated transcript does not track pending calls, so drop them all.
        _drop_fallbacks_for_inv(llm_fallback_latencies, p_inv)
        _drop_fallbacks_for_inv(llm_call_errors, p_inv)
        _drop_fallbacks_for_inv(llm_error_replies, p_inv)
        if prior_pending_calls is not None:
          prior_pending_calls.clear()
      else:
        if max_done is not None:
          eff_prior_pending[:] = [c for c in eff_prior_pending if c > max_done]
        came = _calls_whose_message_came(p_inv)
        if came:
          eff_prior_pending[:] = [c for c in eff_prior_pending if c not in came]
        # Until then, keep the records of prior calls still pending.
        _drop_drained_fallbacks_for_inv(
            llm_fallback_latencies, p_inv, eff_prior_pending
        )
        _drop_drained_fallbacks_for_inv(
            llm_call_errors, p_inv, eff_prior_pending
        )
        _drop_drained_fallbacks_for_inv(
            llm_error_replies, p_inv, eff_prior_pending
        )
      max_step = 0
      for s in prior_steps:
        s_idx = state_mod._sanitize_step_index(s.get("step_index"))
        if s_idx is not None:
          max_step = max(max_step, s_idx + 1)
      return remaining_steps, max_step
    step_tool_meta: dict[str, Any] = st.setdefault("step_tool_meta", {})
    completed_spans: dict[str, Any] = st.setdefault("completed_tool_spans", {})
    pending_planner_tool_names: list[str] = [
        str(x)
        for x in st.get("pending_planner_tool_names", [])
        if isinstance(x, str)
    ]
    pending_llm_call_indices: list[int] = [
        int(x)
        for x in st.get("pending_llm_call_indices", [])
        if isinstance(x, int) and not isinstance(x, bool) and x >= 0
    ]
    llm_call_bounds: dict[str, dict[str, int]] = state_mod._sanitize_llm_call_bounds(
        st.get("llm_call_bounds")
    )
    st["llm_call_bounds"] = llm_call_bounds
    llm_call_start_ms: dict[str, int] = state_mod._sanitize_llm_call_start_ms(
        st.get("llm_call_start_ms")
    )
    st["llm_call_start_ms"] = llm_call_start_ms
    llm_call_identity: dict[str, dict[str, Any]] = (
        state_mod._sanitize_llm_call_identity(
            st.get("llm_call_identity"), llm_call_start_ms
        )
    )
    st["llm_call_identity"] = llm_call_identity
    # The earlier attempts of calls beside those under "l" in their identity.
    llm_call_attempts: list[dict[str, Any]] = (
        state_mod._sanitize_llm_call_attempts(
            st.get("llm_call_attempts"), privacy_mode=cfg.privacy_mode
        )
    )
    st["llm_call_attempts"] = llm_call_attempts

    def _forget_left_unindexed_attempts() -> None:
      # A tool hook comes after the report of the call without a call number
      # that ran: the attempts that its retry left are of that call alone.
      # A later such call, whose PreInvocation can be missed, is none of
      # theirs, so its report is not taken for theirs.
      if "_" not in llm_call_start_ms:
        llm_call_identity.pop("_", None)
        llm_call_attempts[:] = [
            a for a in llm_call_attempts if a["c"] != -1 or "f" in a
        ]

    llm_call_latencies: dict[str, int] = state_mod._sanitize_llm_call_latencies(
        st.get("llm_call_latencies")
    )
    st["llm_call_latencies"] = llm_call_latencies
    llm_fallback_latencies: list[dict[str, Any]] = (
        state_mod._sanitize_llm_fallback_latencies(
            st.get("llm_fallback_latencies"), privacy_mode=cfg.privacy_mode
        )
    )
    st["llm_fallback_latencies"] = llm_fallback_latencies
    # The model of each hook fallback row by its event ID, for a linked
    # transcript step without its own model (see the resolver).
    fallback_models_by_eid: dict[str, str] = {}
    # The planner steps, by their position in the batch that was resolved last,
    # that repeat the report of a call that failed without a reply: each is
    # that call's error too, and no reply.
    failed_step_positions: set[int] = set()
    # The ERROR_MESSAGEs of that batch whose failed call's step had its time,
    # by position, with that step's mark in `llm_error_replies`, and those
    # that can be of either of two turns. Neither kind takes a latency.
    step_error_messages: dict[int, dict[str, Any]] = {}
    unsure_error_positions: set[int] = set()
    # The reply steps of that batch, by identity, that end their turns.
    last_reply_steps: set[int] = set()
    # The calls that failed without a reply, by their error. Like the hook
    # fallback latencies, they last past Stop while the turn's late steps can
    # still come.
    llm_call_errors: list[dict[str, Any]] = (
        state_mod._sanitize_llm_call_errors(
            st.get("llm_call_errors"), privacy_mode=cfg.privacy_mode
        )
    )
    st["llm_call_errors"] = llm_call_errors
    # The hook rows that give a failed call's error as its reply, for the
    # call's ERROR_MESSAGE to link to. They last as long as those notes.
    llm_error_replies: list[dict[str, Any]] = (
        state_mod._sanitize_llm_error_replies(
            st.get("llm_error_replies"), privacy_mode=cfg.privacy_mode
        )
    )
    st["llm_error_replies"] = llm_error_replies
    st["pending_unindexed_empty_calls"] = (
        state_mod._sanitize_pending_unindexed_empty_calls(
            st.get("pending_unindexed_empty_calls")
        )
    )
    st["unindexed_post_latched"] = bool(
        st.get("unindexed_post_latched") is True
    )
    st["tool_since_last_post"] = bool(
        st.get("tool_since_last_post") is True
    )
    st["turn_seen_user_input"] = bool(st.get("turn_seen_user_input") is True)
    st["turn_post_undrained"] = bool(st.get("turn_post_undrained") is True)
    st["prior_turn_clean_drain"] = bool(
        st.get("prior_turn_clean_drain") is True
    )
    # A continued turn's still pending prior-turn calls (see the resolver).
    prior_turn_pending_calls: list[int] = state_mod._sanitize_call_index_list(
        st.get("prior_turn_pending_call_indices")
    )
    st["prior_turn_pending_call_indices"] = prior_turn_pending_calls
    # The ones of them that the prior turn's stop cut (see Stop).
    prior_turn_cut_calls: list[int] = state_mod._sanitize_call_index_list(
        st.get("prior_turn_cut_call_indices")
    )
    st["prior_turn_cut_call_indices"] = prior_turn_cut_calls

    _MAX_LLM_CALL_START_AGE_MS = 3_600_000
    _MAX_DUP_PRE_INVOCATION_AGE_MS = 15_000

    def _norm_fb_inv(value: str) -> str:
      return state_mod.normalize_inv_id(value)

    def _norm_fb_model(value: str) -> str:
      return state_mod.normalize_model_tag(value)

    def _reset_turn_latency_state(*, clear_fallbacks: bool = True) -> None:
      llm_call_start_ms.clear()
      llm_call_identity.clear()
      llm_call_attempts.clear()
      llm_call_latencies.clear()
      if clear_fallbacks:
        llm_fallback_latencies.clear()
        llm_call_errors.clear()
        llm_error_replies.clear()
      st["pending_unindexed_empty_calls"] = 0
      st["unindexed_post_latched"] = False
      st["tool_since_last_post"] = False
      st["tool_planner_floor"] = 0
      st["unplaced_tool_runs"] = 0
      st["turn_seen_user_input"] = False
      st["turn_post_undrained"] = False
      st["prior_turn_clean_drain"] = False
      prior_turn_pending_calls.clear()

    def _prune_fallback_latencies_for_rotation(cur_inv_id: str) -> None:
      _keep_fallbacks_for_inv(llm_fallback_latencies, cur_inv_id)
      _keep_fallbacks_for_inv(llm_call_errors, cur_inv_id)
      _keep_fallbacks_for_inv(llm_error_replies, cur_inv_id)
      prior_turn_pending_calls.clear()

    def _tool_planner_floor() -> int:
      # The steps emitted before the tools that ran since the last report
      # end below this floor. It holds only while such a tool ran.
      floor_v = st.get("tool_planner_floor")
      if (
          st.get("tool_since_last_post") is True
          and isinstance(floor_v, int)
          and not isinstance(floor_v, bool)
          and floor_v > 0
      ):
        return floor_v
      return 0

    def _is_valid_call_start(start: Any) -> bool:
      """True for a call start that is not after now and at most 1h old.

      A start in the same millisecond as now is valid on purpose: a coarse
      clock can report {"total_ms": 0} for a fast call.
      """
      return (
          isinstance(start, int)
          and not isinstance(start, bool)
          and 0 < start <= now_ms
          and (now_ms - start) <= _MAX_LLM_CALL_START_AGE_MS
      )

    def _record_llm_call_start(
        call_num: int | None,
        *,
        model: str = "",
        exec_id: str = "",
        exec_num: int | None = None,
        retried: Mapping[str, Any] | None = None,
        opens_turn: bool = False,
        initial_steps: int | None = None,
    ) -> None:
      """Records the start of a call, with its model and execution.

      `retried` is the identity of the pending start of a first call, or of a
      call without a call number, that this call retries in its turn.
      `opens_turn` tells that no call of the turn replied before this one,
      which is then its call 0, also without a call number. `initial_steps`
      is the number of steps that the call started with.
      """
      st["unindexed_post_latched"] = False
      st["tool_since_last_post"] = False
      _forget_last_reply()
      if now_ms <= 0 or now_ms > _MAX_INT64:
        return
      key = str(call_num) if call_num is not None else "_"
      if call_num is None:
        llm_call_latencies.pop("_", None)
      cur_id: dict[str, Any] = {
          k: v
          for k, v in (("m", model), ("x", exec_id), ("n", exec_num))
          if v is not None and v != ""
      }
      if call_num is None:
        if opens_turn:
          cur_id["z"] = True
        if initial_steps is not None:
          cur_id["b"] = initial_steps
      else:
        # What an attempt that failed before this one left is not of this one,
        # and nor is its message, if it is still to come. The note of an
        # earlier turn's call is told by its turn alone.
        norm_inv = _norm_fb_inv(inv_id)
        for left in (
            *(ce for ce in llm_call_errors if ce["i"] == norm_inv),
            *llm_error_replies,
        ):
          if left["c"] == call_num:
            left["a"] = True
      start = llm_call_start_ms.get(key)
      old_id = llm_call_identity.get(key) or {}
      # Only a duplicate delivery of this PreInvocation keeps the earliest
      # start: within 15s, with no differing model or execution. A retry after
      # a lost PostInvocation times from its own start.
      if (
          _is_valid_call_start(start)
          and now_ms - start <= _MAX_DUP_PRE_INVOCATION_AGE_MS
          and all(old_id.get(k, v) == v for k, v in cur_id.items())
      ):
        if cur_id or old_id:
          llm_call_identity[key] = {**cur_id, **old_id, "t": start}
        return
      # A retry under another model or execution leaves the earlier attempt,
      # whose report can still come after the retry's own (see
      # `_report_of_left_attempt`). It stays left when a later retry runs
      # with its model and execution again: the running attempt reports
      # while its start is pending, and a later report of either cannot be
      # told apart. A PreInvocation of a first call, or one without a call
      # number, starts a new invocation, which drops the starts first: the
      # start that it retries comes as `retried` then.
      left_id = old_id if start is not None else dict(retried or {})
      left: list[Any] = list(
          (left_id if start is None and retried else old_id).get("l") or []
      )
      if _identities_differ(left_id, model, exec_id, None):
        left.append(
            {k: str(left_id[k]) for k in ("m", "x") if left_id.get(k)}
        )
        if left_id.get("n") is not None:
          # Its execution number can be all that tells its report from the
          # retry's (see `_left_attempts`).
          _keep_call_attempt({
              "c": call_num if call_num is not None else -1,
              **left[-1],
              "n": left_id["n"],
          })
      elif _identities_differ(left_id, model, exec_id, exec_num):
        # Only the execution number tells such an attempt from the retry.
        _keep_call_attempt({
            "c": call_num if call_num is not None else -1,
            "n": left_id["n"],
        })
      if left:
        left = [
            e
            for i, e in enumerate(left)
            if isinstance(e, dict) and e and e not in left[i + 1 :]
        ][-state_mod._MAX_LEFT_CALL_ATTEMPTS :]
      llm_call_start_ms[key] = now_ms
      # A repeat of an earlier turn's reply that names no execution is told
      # from this call's by its model alone.
      llm_call_attempts[:] = [
          a
          for a in llm_call_attempts
          if not (
              a.get("p") is True
              and a.get("o") is True
              and model in ("", a.get("m"))
          )
      ]
      new_id: dict[str, Any] = {**cur_id, "t": now_ms} if cur_id else {}
      if left:
        new_id["l"] = left
      if new_id:
        llm_call_identity[key] = new_id
      else:
        llm_call_identity.pop(key, None)

    def _identities_differ(
        attempt: Mapping[str, Any],
        model: str,
        exec_id: str,
        exec_num: int | None,
    ) -> bool:
      """True when `attempt` ran with another model or execution.

      Only what both know can differ.
      """
      a_m = str(attempt.get("m") or "")
      return bool(
          a_m and model and a_m != model
      ) or _executions_differ(attempt, exec_id, exec_num)

    def _executions_differ(
        attempt: Mapping[str, Any], exec_id: str, exec_num: int | None
    ) -> bool:
      """True when `attempt` ran in another execution, by its ID or number."""
      a_x = str(attempt.get("x") or "")
      a_n = attempt.get("n")
      return bool(a_x and exec_id and a_x != exec_id[:128]) or (
          a_n is not None and exec_num is not None and a_n != exec_num
      )

    def _keep_call_attempt(attempt: dict[str, Any]) -> None:
      # Only the last attempt that reported is kept: a later call follows it.
      llm_call_attempts[:] = [
          a
          for a in llm_call_attempts
          if a != attempt and not ("f" in a and "f" in attempt)
      ][-(state_mod._MAX_EARLIER_CALL_ATTEMPTS - 1) :]
      llm_call_attempts.append(attempt)

    def _last_tool_step() -> int:
      # The step index of the last tool known to have run, or -1.
      return max(
          _tracked_tool_step_indices(
              step_tool_meta, st.get("open_tool_spans", {})
          ),
          default=-1,
      )

    def _keep_waiting_reports(count: int) -> None:
      # The reports without a call number whose replies' steps are to come.
      st["pending_unindexed_empty_calls"] = count
      if count == 0:
        st["textless_report_bounds"] = None
        st["textless_report"] = None

    def _bound_waiting_report(
        tool_started_ms: int | None, new_tool_step: int | None
    ) -> None:
      """Bounds the reply of a waiting report by the step of a tool.

      `new_tool_step` is the step index of a tool that no hook told of
      before: that reply comes ahead of it, or past it when the tool began
      before the report. It is None, as `tool_started_ms` is, when unknown.
      """
      bounds = st.get("textless_report_bounds")
      if bounds and new_tool_step is not None and new_tool_step > bounds[0]:
        after, before = bounds
        reported_ms = (st.get("textless_report") or {}).get("t")
        if (
            tool_started_ms is not None
            and reported_ms is not None
            and tool_started_ms < reported_ms
        ):
          after = new_tool_step
        else:
          before = new_tool_step if before < 0 else min(before, new_tool_step)
        st["textless_report_bounds"] = [after, before]

    def _count_unplaced_tool(change: int) -> None:
      # The turn's tools whose step no hook named and no batch had yet.
      st["unplaced_tool_runs"] = state_mod._sanitize_unplaced_tool_runs(
          state_mod._sanitize_unplaced_tool_runs(st.get("unplaced_tool_runs"))
          + change
      )

    def _place_tool_steps(tool_steps: Iterable[int]) -> None:
      """Bounds the reply of a waiting report by the tools of a batch.

      `tool_steps` are the steps that no hook named. The first ones are of
      the tools that the hooks told of before the report, and the next ones
      of those since: the reply comes ahead of these. One that no hook told
      of at all can be of a tool on either side, and bounds nothing.
      """
      report = st.get("textless_report")
      for tool_step in sorted(tool_steps):
        if not st.get("unplaced_tool_runs"):
          return
        _count_unplaced_tool(-1)
        n_ahead = (
            state_mod._sanitize_unplaced_tool_runs(report.get("u"))
            if isinstance(report, dict)
            else 0
        )
        if n_ahead:
          report["u"] = n_ahead - 1
        else:
          _bound_waiting_report(None, tool_step)

    def _mark_starts_before_tool(
        tool_started_ms: int | None, new_tool_step: int | None
    ) -> None:
      """Marks the pending starts that a tool began after.

      The tool's start is None when unknown: the tool can then be one that
      began after them too. Its step also bounds the reply of a waiting
      report (see `_bound_waiting_report`).
      """
      _bound_waiting_report(tool_started_ms, new_tool_step)
      for key, start in llm_call_start_ms.items():
        if tool_started_ms is None or tool_started_ms >= start:
          llm_call_identity[key] = {
              **(llm_call_identity.get(key) or {}), "t": start, "s": True
          }

    def _start_before_tool(key: str) -> bool:
      """True when a tool ran since the pending start under `key`.

      The call that started then replied before the tool, so a report that
      comes now is a late one, or it is of the next call, whose
      PreInvocation was missed after this one's report was lost. Either way
      the time since the start is not the call's. With an earlier attempt of
      the call left, the tool can be that attempt's.
      """
      identity = llm_call_identity.get(key) or {}
      return identity.get("s") is True and (
          identity.get("k") is True or not _left_attempts(key)
      )

    def _mark_start_undecided(key: str) -> None:
      # A report that may be of the attempt of this pending start came, and
      # left the start to a surer one. A tool that ran is no other attempt's
      # for sure then (see `_start_before_tool`).
      if key in llm_call_start_ms:
        llm_call_identity[key] = {
            **(llm_call_identity.get(key) or {}),
            "t": llm_call_start_ms[key],
            "k": True,
        }

    def _end_turn_attempts(
        unreported: Iterable[tuple[int, Mapping[str, Any]]]
    ) -> None:
      """Keeps the ended turn's attempts that a report can still name.

      `unreported` holds the call number, or -1, and the identity of each
      attempt that the turn's end cut before it reported. The next turn's
      calls run under the same numbers and models, so only the execution
      tells a late report of such an attempt from one of theirs: an attempt
      whose execution is unknown is dropped. Only a reply from the model that
      its call started with is kept without one ("o"): it can still come again
      while a call of another model runs.
      """
      llm_call_attempts[:] = [
          {**a, "p": True} if "f" in a else a
          for a in llm_call_attempts
          if ("f" in a or "w" in a)
          and ("x" in a or "n" in a or a.get("o") is True)
      ]
      for call_num, identity in unreported:
        if "x" in identity or "n" in identity:
          _keep_call_attempt({
              "c": call_num,
              **{k: identity[k] for k in ("m", "x", "n") if k in identity},
              "w": True,
          })

    def _is_left_attempt(
        left: Any,
        model: str,
        exec_id: str,
        exec_num: int | None,
        *,
        lenient: bool,
    ) -> bool:
      """True when a report of this identity can be of the attempt `left`.

      `left` is an attempt of {"m": model, "x": execution_id,
      "n": execution_num}. Nothing that both know may differ, and one of
      them must be known to both. Unless `lenient`, the report must also
      name the model and the execution ID that the attempt knows.
      """
      if not isinstance(left, dict) or _identities_differ(
          left, model, exec_id, exec_num
      ):
        return False
      l_m = str(left.get("m") or "")
      l_x = str(left.get("x") or "")
      if not lenient and ((l_m and not model) or (l_x and not exec_id)):
        return False
      return bool(
          (l_m and model)
          or (l_x and exec_id)
          or (left.get("n") is not None and exec_num is not None)
      )

    def _left_attempts(key: str) -> list[dict[str, Any]]:
      # The attempts of the call under `key` that its retries left. One whose
      # execution number is known too is in both lists, and counts with it.
      call_num = int(key) if key != "_" else -1
      numbered = [
          a
          for a in llm_call_attempts
          if a["c"] == call_num and "f" not in a and "w" not in a
      ]
      return [
          *(
              left
              for left in (llm_call_identity.get(key) or {}).get("l") or ()
              if not any(
                  all(a.get(k) == left.get(k) for k in ("m", "x"))
                  for a in numbered
              )
          ),
          *numbered,
      ]

    def _report_of_left_attempt(
        key: str, model: str, exec_id: str, exec_num: int | None
    ) -> bool:
      """True when a report of this identity is of a left attempt.

      That is an earlier attempt of the call under `key` that a retry under
      another model or execution left. Its report, even one that comes after
      the retry's own report, reports no call: the retry ran the call.

      A report can lack a part of its attempt's identity. While the retry's
      start is pending, or for a call with a call number, what it does tell
      is enough. Without either, it can be the report of a later call whose
      PreInvocation was missed, so it must name all of the attempt.
      """
      lenient = key != "_" or key in llm_call_start_ms
      return any(
          _is_left_attempt(left, model, exec_id, exec_num, lenient=lenient)
          for left in _left_attempts(key)
      )

    def _may_be_earlier_attempt(
        key: str, model: str, exec_id: str, exec_num: int | None
    ) -> bool:
      """True when a report that the pending start allows points elsewhere.

      The report names a model or an execution that the start does not know,
      and that an attempt which a retry left, or one that an earlier turn's
      end cut, ran under. The time since the start may not be its attempt's
      then. A report that names nothing of the kind is the running attempt's:
      one that was left has most likely reported before its retry, if at all.
      """
      if key not in llm_call_start_ms:
        return False
      start_id = llm_call_identity.get(key) or {}
      call_num = int(key) if key != "_" else -1
      named = [
          (k, v)
          for k, v in (("m", model), ("x", exec_id[:128]), ("n", exec_num))
          if v is not None and v != "" and start_id.get(k) in (None, "")
      ]
      return any(
          any(a.get(k) == v for k, v in named)
          and not _identities_differ(a, model, exec_id, exec_num)
          for a in _left_attempts(key)
      ) or any(
          a["c"] == call_num
          and a.get("w") is True
          and any(k != "m" and a.get(k) == v for k, v in named)
          and not _identities_differ(a, model, exec_id, exec_num)
          for a in llm_call_attempts
      )

    def _names_execution(
        attempt: Mapping[str, Any], exec_id: str, exec_num: int | None
    ) -> bool:
      """True when `attempt` is known to run in this execution."""
      return bool(
          (attempt.get("x") and exec_id)
          or (attempt.get("n") is not None and exec_num is not None)
      ) and not _executions_differ(attempt, exec_id, exec_num)

    def _report_of_ended_attempt(
        key: str,
        model: str,
        exec_id: str,
        exec_num: int | None,
        *,
        reply_sig: str,
        err_sig: str,
    ) -> bool:
      """True when a report is of an attempt before the one of the start.

      That is while the start of the call under `key` is pending: a report
      of the call's last attempt that repeats that one's, or the late report
      of an earlier turn's attempt or execution. An earlier turn's attempt
      can be known by its execution alone: any other report is of the start's
      turn, and keeps its reply. So does one that repeats no earlier report
      unless the start is known to run in another execution. Without any
      execution, only a reply that comes again from the model of its call is
      an earlier turn's (see `_may_be_running_attempts`).
      """
      call_num = int(key) if key != "_" else -1
      start_id = llm_call_identity.get(key) or {}
      if (
          _executions_differ(start_id, exec_id, None)
          and hashlib.sha256(exec_id.encode("utf-8", errors="replace")).hexdigest()[:12]
          in prior_tx_exec_fps
      ):
        return True
      return any(
          a["c"] == call_num
          and (
              a.get("w") is True
              or ("f" in a and (a["f"], a["e"]) == (reply_sig, err_sig))
          )
          and (
              _names_execution(a, exec_id, exec_num)
              and (
                  _executions_differ(start_id, exec_id, exec_num)
                  if a.get("w") is True
                  else not _names_execution(start_id, exec_id, exec_num)
              )
              and not _identities_differ(a, model, "", None)
              if a.get("w") is True or a.get("p") is True
              else _is_left_attempt(
                  a, model, exec_id, exec_num, lenient=False
              )
          )
          for a in llm_call_attempts
      ) or (
          not exec_id
          and exec_num is None
          and any(
              a["c"] == call_num
              and a.get("p") is True
              and a.get("o") is True
              and a.get("m") == model
              and (a["f"], a["e"]) == (reply_sig, err_sig)
              for a in llm_call_attempts
          )
      )

    def _may_be_running_attempts(
        key: str,
        model: str,
        exec_id: str,
        exec_num: int | None,
        *,
        reply_sig: str,
        err_sig: str,
    ) -> bool:
      """True when a report taken for an earlier attempt's is not surely that.

      The attempt of the pending start under `key` can have changed its model
      and replied alike. Only the execution tells that it did not, or a reply
      that this same call, by its call number, has reported before. The reply
      of an attempt that a retry left is the call's too, if the retry never
      reports.
      """
      if _report_of_left_attempt(key, model, exec_id, exec_num):
        return True
      if _executions_differ(
          llm_call_identity.get(key) or {}, exec_id, exec_num
      ):
        return False
      return key == "_" or not any(
          a["c"] == int(key)
          and a.get("p") is not True
          and (a.get("f"), a.get("e")) == (reply_sig, err_sig)
          for a in llm_call_attempts
      )

    def _is_second_reply_of_left_attempt(
        key: str,
        model: str,
        exec_id: str,
        exec_num: int | None,
        *,
        reply_sig: str,
    ) -> bool:
      """True when this report and the held one both fit one left attempt only.

      An attempt replies once, so one of two different replies is the running
      attempt's. Which one is unknown, so both are kept. A reply that repeats
      an earlier turn's does not count.
      """
      held = st.get("held_report")
      if not isinstance(held, dict) or held["k"] != key:
        return False
      sigs = {held["rec"]["f"], reply_sig}
      return (
          len(sigs) == 2
          and sum(
              _is_left_attempt(left, model, exec_id, exec_num, lenient=True)
              for left in _left_attempts(key)
          )
          == 1
          and not any(
              a.get("w") is True and a.get("f") in sigs
              for a in llm_call_attempts
          )
      )

    def _release_held_report() -> None:
      """Writes the reply row that was held for the running attempt's report.

      The attempt that ran reported nothing else until its turn went on or
      stopped, so the held reply is the only one that its call has. It is
      untimed, and its step can still come and link to the row.
      """
      held = st.get("held_report")
      st["held_report"] = None
      if not isinstance(held, dict):
        return
      row, rec = held["row"], held["rec"]
      rows.append(row)
      _forget_last_reply()
      llm_fallback_latencies.append({**rec, "z": True})
      del llm_fallback_latencies[: -state_mod._MAX_LLM_FALLBACK_LATENCIES]
      if rec["c"] >= 0 and rec["c"] not in pending_llm_call_indices:
        pending_llm_call_indices.append(rec["c"])
      st["turn_post_undrained"] = True
      state_mod.remember_row_reply(st, row, cfg.privacy_mode)

    def _drop_held_report_whose_step_came() -> None:
      # A reply that the transcript shows has its row: none is held for it.
      held = st.get("held_report")
      if isinstance(held, dict) and any(
          row["event_type"] == "LLM_RESPONSE"
          and row["invocation_id"] == held["row"]["invocation_id"]
          and state_mod.row_reply(row) == state_mod.row_reply(held["row"])
          for row in rows
      ):
        st["held_report"] = None

    def _start_of_other_attempt(
        key: str, model: str, exec_id: str, exec_num: int | None
    ) -> bool:
      """True when the pending start under `key` is of another attempt.

      That is an attempt with another model or execution than the hook's.
      A late or repeated report of an earlier attempt leaves that start to
      its own call, and a retry's PreInvocation leaves the earlier attempt's
      steps to it.
      """
      return key in llm_call_start_ms and _identities_differ(
          llm_call_identity.get(key) or {}, model, exec_id, exec_num
      )

    def _is_partial_reply(
        out_text: str, think_text: str, err_text: str = ""
    ) -> bool:
      """True when a failed call's report carries a partial reply.

      That is its thinking, or an output that is not its error message. Its
      step can still come.
      """
      if think_text.strip():
        return True
      if err_text.strip():
        return not _gives_error_alone(out_text, err_text)
      return bool(
          out_text.strip()
          and not out_text.lstrip().lower().startswith("error:")
      )

    def _is_error_only_rec(fb: Mapping[str, Any]) -> bool:
      # The record of a failed call whose reply is its error alone.
      return fb.get("e") is True and fb.get("p") is not True

    def _error_sig(err_text: str, out_text: str = "") -> str:
      # The signature of a failed call's error, as its record keeps it: that
      # of its report, or of the output that gives it when the report gives
      # none, without a leading "Error:", as its ERROR_MESSAGE may give it.
      err_clean = err_text.strip()
      if not err_clean and out_text.lstrip().lower().startswith("error:"):
        err_clean = out_text.strip()
      if err_clean.lower().startswith("error:") and err_clean[6:].strip():
        err_clean = err_clean[6:].strip()
      if not err_clean:
        return ""
      return _content_sigs(
          err_clean,
          "",
          privacy_mode=cfg.privacy_mode,
          sanitize_mod=state_mod.sanitize_mod,
      )[0]

    def _record_error_reply(
        inv_id_val: str,
        call_idx: int | None,
        out_text: str,
        think_text: str,
        err_text: str,
        event_id: Any,
        lat_ms: int | None,
    ) -> None:
      """Keeps the hook row of a failed call that gives its error as its reply.

      Its ERROR_MESSAGE takes it with its latency (see `_error_reply_of`), so
      that the row counts as that error and not as a reply.
      """
      norm_inv = _norm_fb_inv(inv_id_val)
      err_sig = _error_sig(err_text, out_text)
      if (
          not norm_inv
          or not err_sig
          or not (out_text.strip() or think_text.strip())
          or (
              not _gives_error_alone(out_text, err_text)
              if err_text.strip()
              else _is_partial_reply(out_text, think_text)
          )
          or not state_mod._is_valid_event_id(event_id)
      ):
        return
      reply_sig = _content_sigs(
          out_text,
          think_text,
          privacy_mode=cfg.privacy_mode,
          sanitize_mod=state_mod.sanitize_mod,
      )[0]
      llm_error_replies[:] = [
          er for er in llm_error_replies if er["eid"] != event_id
      ][-(state_mod._MAX_LLM_FALLBACK_LATENCIES - 1) :]
      llm_error_replies.append({
          "i": norm_inv,
          "c": call_idx if call_idx is not None else -1,
          "f": err_sig,
          "o": reply_sig,
          "eid": event_id,
          **({"lat": lat_ms} if lat_ms is not None else {}),
      })

    def _error_reply_of(
        replies: Iterable[Mapping[str, Any]],
        err_sigs: set[str],
        *,
        call: int | None = None,
        named: bool = False,
        taken: Iterable[Any] = (),
        floor: int = -1,
    ) -> Mapping[str, Any] | None:
      """Returns the hook row in `replies` that gives an ERROR_MESSAGE's error.

      `replies` are those of the message's turn. That is the row of the
      message's call, when `call` is known: one with its error, or any when
      the message names the call, or else the first with its error that has
      no call number. Without a known call it is the first with its error,
      as the messages come in call order, of no call that a step ahead of
      the message holds (`taken`) nor one before the call `floor`.
      """
      alike = [
          er for er in replies if er["f"] in err_sigs or er["o"] in err_sigs
      ]
      if call is None:
        cands = [
            er
            for er in alike
            if er["c"] not in taken and not _call_before(er["c"], floor)
        ]
      else:
        cands = (
            [er for er in alike if er["c"] == call]
            or [er for er in replies if named and er["c"] == call]
            or [er for er in alike if er["c"] == -1]
        )
      return cands[0] if cands else None

    def _calls_whose_message_came(inv_id_val: str) -> set[int]:
      """Returns the calls whose ERROR_MESSAGE took their error reply's row.

      Those are the calls of that turn that left no note, so that the message
      settled none, and no other record: no step of theirs is to come.
      """
      norm_inv = _norm_fb_inv(inv_id_val)
      return {
          er["c"]
          for er in llm_error_replies
          if er["i"] == norm_inv
          and er.get("d") is True
          and not any(
              rec.get("i") == norm_inv and rec.get("c") == er["c"]
              for rec in (*llm_fallback_latencies, *llm_call_errors)
          )
      }

    def _record_fallback_latency(
        *,
        inv_id_val: str,
        call_idx: int | None,
        out_text: str,
        think_text: str,
        model_val: str,
        lat_ms: int | None,
        is_new: bool,
        is_error_like: bool = False,
        err_text: str = "",
        out_truncated: bool = False,
        think_truncated: bool = False,
        is_kept: bool = True,
    ) -> dict[str, Any] | None:
      # Unless `is_kept`, the record is only returned, for a report that is
      # held (see `_release_held_report`).
      if (
          not inv_id_val
          or (
              lat_ms is not None
              and (
                  isinstance(lat_ms, bool)
                  or not isinstance(lat_ms, int)
                  or not (0 <= lat_ms <= _MAX_INT64)
              )
          )
          or not (out_text.strip() or think_text.strip())
      ):
        return None
      f_sig, o_sig = _content_sigs(
          out_text,
          think_text,
          privacy_mode=cfg.privacy_mode,
          sanitize_mod=state_mod.sanitize_mod,
      )
      if not f_sig:
        return None
      c_val = call_idx if call_idx is not None else -1
      rec: dict[str, Any] = {
          "i": _norm_fb_inv(inv_id_val),
          "c": c_val,
          "f": f_sig,
          "lat": lat_ms,
      }
      if o_sig:
        rec["o"] = o_sig
      # A late step can hold a cut copy of the reply, or the hook did.
      extents = {
          key: state_mod.text_extent(
              stem, is_cut=is_cut, hashed=cfg.privacy_mode != "metadata_only"
          )
          for key, (stem, is_cut) in _reply_stems(
              out_text,
              think_text,
              out_truncated=out_truncated,
              think_truncated=think_truncated,
          ).items()
      }
      if extents:
        rec["x"] = extents
      m_clean = _norm_fb_model(model_val)
      if m_clean:
        rec["m"] = m_clean
      if not is_kept:
        return rec
      if is_error_like:
        rec["e"] = True
        if _is_partial_reply(out_text, think_text, err_text):
          # The record of a failed call's partial reply: that reply's step
          # is no error, and takes the record as a reply step.
          rec["p"] = True
        # Its error, so that only a report that failed with the same error
        # repeats it.
        err_sig = _error_sig(err_text, out_text)
        if err_sig:
          rec["es"] = err_sig
      if not is_new:
        # A report takes the record of one that failed alike only. Without a
        # call number, it takes none whose call's message came, which waits
        # for its reply's step: the report may be of another call.
        for existing in llm_fallback_latencies:
          if (
              existing.get("i") == rec["i"]
              and existing.get("c") == c_val
              and existing.get("f") == f_sig
              and existing.get("o") == rec.get("o")
              and bool(existing.get("e")) is bool(rec.get("e"))
              and not _error_sigs_differ(existing.get("es"), rec.get("es"))
              and (c_val >= 0 or existing.get("r") is not True)
          ):
            return existing
      llm_fallback_latencies.append(rec)
      if len(llm_fallback_latencies) > state_mod._MAX_LLM_FALLBACK_LATENCIES:
        del llm_fallback_latencies[: -state_mod._MAX_LLM_FALLBACK_LATENCIES]
      return rec

    def _extract_valid_fb_lat(fb_obj: Mapping[str, Any]) -> int | None:
      lat_val = fb_obj.get("lat")
      if (
          isinstance(lat_val, int)
          and not isinstance(lat_val, bool)
          and 0 <= lat_val <= _MAX_INT64
      ):
        return lat_val
      return None

    def _extract_valid_fb_eid(fb_obj: Mapping[str, Any]) -> str | None:
      eid_val = fb_obj.get("eid")
      if state_mod._is_valid_event_id(eid_val):
        return eid_val
      return None

    def _reply_stems(
        out_text: str,
        think_text: str,
        *,
        out_truncated: bool,
        think_truncated: bool,
    ) -> dict[str, tuple[str, bool]]:
      # A reply's redacted output ("o") and thinking ("k"), without a
      # truncation marker, and whether each was cut. A text too short to tell
      # a cut copy by is left out.
      stems = {
          key: _planner_strip_trunc_marker(
              _normalize_redacted_text(text.strip(), state_mod.sanitize_mod),
              field_truncated=truncated,
          )
          for key, text, truncated in (
              ("o", out_text, out_truncated),
              ("k", think_text, think_truncated),
          )
      }
      return {
          key: stem
          for key, stem in stems.items()
          if len(stem[0]) >= state_mod.MIN_TEXT_PREFIX
      }

    def _fallback_matches_cut_copy(
        fb: Mapping[str, Any], step: Mapping[str, Any]
    ) -> bool:
      """True when `step` and the reply of `fb` differ by a truncation alone.

      The transcript can cut the step's text short, or the hook its own. All
      of the one that is cut must be a prefix of the other: by its content,
      or by its length alone when nothing tells of the text (see
      `_knows_text_by_size`). Thinking that one of them lacks is no
      difference, as for a whole copy.
      """
      rec_ext = fb.get("x")
      if not isinstance(rec_ext, Mapping):
        return False
      raw_trunc = step.get("truncated_fields")
      step_out = _planner_step_text_field(step)
      step_think = str(step.get("thinking") or "")
      step_stems = _reply_stems(
          step_out,
          step_think,
          out_truncated=_planner_field_is_truncated(
              raw_trunc, ("content", "response", "text")
          ),
          think_truncated=_planner_field_is_truncated(raw_trunc, ("thinking",)),
      )
      if not any(
          cut_v[1] for cut_v in (*rec_ext.values(), *step_stems.values())
      ):
        return False
      if ("o" in rec_ext) != ("o" in step_stems) or (
          "o" not in rec_ext and step_out.strip()
      ):
        return False
      shared = [key for key in ("o", "k") if key in step_stems and key in rec_ext]
      return bool(shared) and all(
          state_mod.text_has_extent(
              step_stems[key][0],
              rec_ext[key],
              is_cut=step_stems[key][1],
              hashed=not _knows_text_by_size(fb),
          )
          for key in shared
      )

    def _find_last_reply_steps(steps: Iterable[Mapping[str, Any]]) -> None:
      """Notes in `last_reply_steps` each reply step that ends its turn.

      No tool or reply step comes after it in the batch, ahead of the next
      USER_INPUT, nor a tool step before it that no hook told of: the last
      reply that the hooks told of may have come before that tool.
      """
      last_reply_steps.clear()
      hooked_tools = _tracked_tool_step_indices(
          step_tool_meta, st.get("open_tool_spans", {})
      )
      last: int | None = None
      tool_unknown = False
      for step in steps:
        s_type = str(step.get("type") or "").upper()
        if s_type == "USER_INPUT":
          if last is not None:
            last_reply_steps.add(last)
          last, tool_unknown = None, False
        elif s_type == "PLANNER_RESPONSE":
          last = None if tool_unknown or step.get("tool_calls") else id(step)
        elif transcript_mod.step_is_tool_step(step):
          last = None
          s_idx = state_mod._sanitize_step_index(step.get("step_index"))
          if s_idx not in hooked_tools:
            tool_unknown = True
      if last is not None:
        last_reply_steps.add(last)

    def _is_last_reply(fb: Mapping[str, Any], step: Mapping[str, Any]) -> bool:
      # Whether `fb` is the turn's only record left, that of the last report
      # of the turn, and `step` the turn's last reply step.
      return (
          fb.get("z") is True
          and id(step) in last_reply_steps
          and sum(o.get("i") == fb.get("i") for o in llm_fallback_latencies) == 1
      )

    def _forget_last_reply() -> None:
      # The turn goes on: the reply of its last report is not its last one.
      norm_inv = _norm_fb_inv(str(st.get("invocation_id") or ""))
      for fb in llm_fallback_latencies:
        if fb.get("i") == norm_inv:
          fb.pop("z", None)

    def _knows_text_by_size(fb: Mapping[str, Any]) -> bool:
      # Under metadata_only, and once the turn ended, only the length of the
      # reply of `fb` is known. That tells a cut copy of it only for a step
      # that names its own call, or that is the turn's last reply as `fb` is
      # (see `_find_last_reply_steps`).
      exts = fb.get("x")
      return cfg.privacy_mode == "metadata_only" or (
          isinstance(exts, Mapping)
          # An earlier version kept no marks of the text (see `text_extent`).
          and any(len(ext) < 4 for ext in exts.values())
      )

    def _fallback_can_be_of(
        fb: Mapping[str, Any],
        *,
        s_model: str,
        target_call: int | None,
        is_prior_bucket: bool,
        require_prior_turn: bool,
        by_size: bool = False,
    ) -> bool:
      # Whether the model, call number and turn of `fb` allow the step.
      # `by_size` is for a copy that only the reply's size can tell.
      is_meta_only = cfg.privacy_mode == "metadata_only"
      fb_f = str(fb.get("f") or "")
      fb_is_bytes = by_size or is_meta_only or fb_f.startswith("bytes:")
      if fb_is_bytes and is_prior_bucket and not require_prior_turn:
        return False
      fb_m = _norm_fb_model(str(fb.get("m") or ""))
      s_model_norm = _norm_fb_model(s_model)
      if s_model_norm and fb_m and s_model_norm != fb_m:
        return False
      fb_c = fb.get("c", -1)
      if target_call is not None:
        if fb_is_bytes:
          if (
              not isinstance(fb_c, int)
              or isinstance(fb_c, bool)
              or fb_c != target_call
          ):
            return False
        elif (
            isinstance(fb_c, int)
            and not isinstance(fb_c, bool)
            and fb_c >= 0
            and fb_c != target_call
            and not is_prior_bucket
        ):
          return False
      elif fb_is_bytes and not is_prior_bucket:
        if (
            not isinstance(fb_c, int)
            or isinstance(fb_c, bool)
            or fb_c != -1
        ):
          return False
      return True

    def _fallback_matches_sigs(
        fb: Mapping[str, Any],
        *,
        s_full: str,
        s_out: str,
        has_thinking: bool,
        s_model: str,
        target_call: int | None,
        is_prior_bucket: bool,
        require_prior_turn: bool,
        output_only: bool = False,
    ) -> bool:
      if not _fallback_can_be_of(
          fb,
          s_model=s_model,
          target_call=target_call,
          is_prior_bucket=is_prior_bucket,
          require_prior_turn=require_prior_turn,
      ):
        return False
      fb_f = str(fb.get("f") or "")
      if output_only:
        # The record of a hook without the thinking: its signature is that
        # of the output alone.
        return bool(s_out and fb_f == s_out and fb.get("o") == s_out)
      return bool(
          (s_full and fb_f == s_full)
          or (not has_thinking and s_out and fb.get("o") == s_out)
      )

    def _step_fallback_sig_spec(
        step: Mapping[str, Any],
    ) -> tuple[list[tuple[str, str]], bool, str, bool, str]:
      s_content = _planner_step_text_field(step)
      s_thinking = str(step.get("thinking") or "")
      s_model = str(step.get("model") or "").strip()
      has_thinking = bool(s_thinking.strip())
      if s_content.strip() or has_thinking:
        s_full, s_out = _content_sigs(
            s_content,
            s_thinking,
            privacy_mode=cfg.privacy_mode,
            sanitize_mod=state_mod.sanitize_mod,
        )
        sig_key = f"c:{s_full}" if s_full else ""
        return [(s_full, s_out)], False, sig_key, has_thinking, s_model
      is_err_s = (
          str(step.get("status") or "").strip().upper() in ("ERROR", "INVALID")
          or bool(step.get("error"))
      )
      s_err = str(step.get("error") or "").strip() if is_err_s else ""
      if not s_err:
        return [], False, "", False, s_model
      err_cands: list[str] = [s_err, f"Error: {s_err}"]
      if s_err.lower().startswith("error:") and s_err[6:].strip():
        err_cands.append(s_err[6:].strip())
      seen_ep: set[tuple[str, str]] = set()
      sig_pairs: list[tuple[str, str]] = []
      for cand_txt in err_cands:
        ep = _content_sigs(
            cand_txt,
            "",
            privacy_mode=cfg.privacy_mode,
            sanitize_mod=state_mod.sanitize_mod,
        )
        if ep not in seen_ep:
          seen_ep.add(ep)
          sig_pairs.append(ep)
      err_sig_parts = sorted({p[0] for p in sig_pairs if p[0]})
      sig_key = f"e:{'|'.join(err_sig_parts)}" if err_sig_parts else ""
      return sig_pairs, True, sig_key, False, s_model

    # The calls of the planner steps ahead of the one that
    # `_resolve_planner_step_latencies` resolves, in its batch.
    batch_earlier_calls: set[int] = set()

    def _matching_fallback_indices_by_bucket(
        step: Mapping[str, Any],
        *,
        cur_inv_id: str,
        prefer_prior_turn: bool = False,
        target_call: int | None = None,
        require_prior_turn: bool = False,
        skip_open: bool = False,
    ) -> tuple[list[int], bool]:
      if not llm_fallback_latencies:
        return [], False
      sig_pairs, is_err_step_fb, _, has_thinking, s_model = (
          _step_fallback_sig_spec(step)
      )
      if not sig_pairs:
        return [], False
      is_meta_only = cfg.privacy_mode == "metadata_only"
      norm_cur_inv = _norm_fb_inv(cur_inv_id)

      def _kind_fits(fb: Mapping[str, Any], *, by_size: bool = False) -> bool:
        # A step takes a record known by its size alone only as its kind
        # allows: an error step only a failed call's record, and a reply step
        # only another record or that of a failed call's partial reply, as a
        # failed call's error alone is no reply.
        if not (
            by_size
            or is_meta_only
            or str(fb.get("f") or "").startswith("bytes:")
        ):
          return True
        return bool(fb.get("e")) is is_err_step_fb or (
            not is_err_step_fb and fb.get("p") is True
        )

      # With `skip_open`, the records of failed calls' partial replies whose
      # messages came already are left out. So they are for a step whose tool
      # ran, as a failed call's partial reply runs none.
      step_idx_b = step.get("step_index")
      skip_open_b = skip_open or (
          isinstance(step_idx_b, int)
          and not isinstance(step_idx_b, bool)
          and step_idx_b
          in _tracked_tool_step_indices(
              step_tool_meta, st.get("open_tool_spans", {})
          )
      )
      all_idxs = [
          i
          for i in range(len(llm_fallback_latencies))
          if not (skip_open_b and llm_fallback_latencies[i].get("r") is True)
      ]
      prior_idxs = [
          i for i in all_idxs if llm_fallback_latencies[i].get("i") != norm_cur_inv
      ]
      same_idxs = [
          i for i in all_idxs if llm_fallback_latencies[i].get("i") == norm_cur_inv
      ]
      if require_prior_turn:
        buckets: list[tuple[list[int], bool]] = [(prior_idxs, True)]
      elif prefer_prior_turn:
        buckets = [(prior_idxs, True), (same_idxs, False)]
      else:
        buckets = [(same_idxs, False)]
      is_cur_turn_b = bool(
          cur_inv_id and cur_inv_id == str(st.get("invocation_id") or "")
      )
      # The earlier calls of the turn that have no step yet.
      missing_calls = (
          sum(
              1
              for c in range(target_call)
              if c not in batch_earlier_calls
              and not (is_cur_turn_b and c in emitted_planner_call_indices)
          )
          if target_call is not None
          else 0
      )
      for bucket_idxs, is_prior_b in buckets:
        # A record without a call number that is still open, that of a
        # failed call's partial reply whose message came, may be that of
        # each earlier call that has no step yet: the step of this call
        # takes one only past as many open records ahead of it, as it takes
        # the sole such record below.
        open_left: set[int] = set()
        if target_call is not None and not is_prior_b and missing_calls:
          open_ahead = [
              idx
              for idx in bucket_idxs
              if llm_fallback_latencies[idx].get("c") == -1
              and llm_fallback_latencies[idx].get("r") is True
          ]
          open_left = {
              idx
              for idx in open_ahead
              if missing_calls > sum(1 for u in open_ahead if u < idx)
          }
        matched_idxs = [
            idx
            for idx in bucket_idxs
            if idx not in open_left
            and _kind_fits(llm_fallback_latencies[idx])
            and any(
                _fallback_matches_sigs(
                    llm_fallback_latencies[idx],
                    s_full=sf_p,
                    s_out=so_p,
                    has_thinking=has_thinking,
                    s_model=s_model,
                    target_call=target_call,
                    is_prior_bucket=is_prior_b,
                    require_prior_turn=require_prior_turn,
                )
                for sf_p, so_p in sig_pairs
            )
        ]
        if not matched_idxs and has_thinking:
          # A hook may leave out the thinking. A step with thinking takes
          # the record of its output alone only when no other one matches.
          out_idxs = [
              idx
              for idx in bucket_idxs
              if idx not in open_left
              and _kind_fits(llm_fallback_latencies[idx])
              and any(
                  _fallback_matches_sigs(
                      llm_fallback_latencies[idx],
                      s_full=sf_p,
                      s_out=so_p,
                      has_thinking=has_thinking,
                      s_model=s_model,
                      target_call=target_call,
                      is_prior_bucket=is_prior_b,
                      require_prior_turn=require_prior_turn,
                      output_only=True,
                  )
                  for sf_p, so_p in sig_pairs
              )
          ]
          if len(out_idxs) == 1:
            matched_idxs = out_idxs
        unidx_in_bucket = [
            idx for idx in bucket_idxs if llm_fallback_latencies[idx].get("c") == -1
        ]
        if (
            not matched_idxs
            and target_call is not None
            and not is_prior_b
            and not any(
                llm_fallback_latencies[idx].get("c") == target_call
                for idx in bucket_idxs
            )
        ):
          # A hook without a call number leaves a record without one. When
          # it is the turn's only such record and no record is the call's
          # own, the step that the transcript names as that call's takes it
          # by its bytes, as it would by content, once each earlier call of
          # the turn has its step: an earlier call without one may be the
          # record's. So it is beside one open record, that of a failed
          # call's partial reply whose message came: each earlier call
          # without a step may be the call of an open record ahead of it, or
          # else of the record itself. The step takes the first that fits.
          settled_u = [
              idx
              for idx in unidx_in_bucket
              if llm_fallback_latencies[idx].get("r") is not True
          ]
          open_u = [
              idx
              for idx in unidx_in_bucket
              if llm_fallback_latencies[idx].get("r") is True
          ]
          # Beside two or more open records it takes none, as any of them
          # may be an earlier call's.
          sole_cands = (
              settled_u if len(settled_u) == 1 and len(open_u) <= 1 else []
          )
          if len(settled_u) <= 1 and len(open_u) == 1:
            sole_cands = sorted(sole_cands + open_u)
          for sole_idx in sole_cands:
            sole_fb = llm_fallback_latencies[sole_idx]
            if (
                missing_calls <= sum(1 for idx in open_u if idx < sole_idx)
                and (
                    is_meta_only
                    or str(sole_fb.get("f") or "").startswith("bytes:")
                )
                and _kind_fits(sole_fb)
                and any(
                    _fallback_matches_sigs(
                        sole_fb,
                        s_full=sf_p,
                        s_out=so_p,
                        has_thinking=has_thinking,
                        s_model=s_model,
                        target_call=None,
                        is_prior_bucket=False,
                        require_prior_turn=require_prior_turn,
                        output_only=out_only,
                    )
                    for out_only in ((False, True) if has_thinking else (False,))
                    for sf_p, so_p in sig_pairs
                )
            ):
              matched_idxs = [sole_idx]
              break
        if not matched_idxs and not is_err_step_fb:
          # The transcript or the hook can cut a long reply short: the step
          # takes the one record that such a cut alone tells it from.
          names_call = (
              target_call is not None and step.get("call_index") == target_call
          )
          cut_idxs = [
              idx
              for idx in bucket_idxs
              if idx not in open_left
              and _kind_fits(
                  llm_fallback_latencies[idx],
                  by_size=_knows_text_by_size(llm_fallback_latencies[idx]),
              )
              and (
                  names_call
                  or not _knows_text_by_size(llm_fallback_latencies[idx])
                  or _is_last_reply(llm_fallback_latencies[idx], step)
              )
              and _fallback_can_be_of(
                  llm_fallback_latencies[idx],
                  s_model=s_model,
                  target_call=target_call,
                  is_prior_bucket=is_prior_b,
                  require_prior_turn=require_prior_turn,
                  by_size=_knows_text_by_size(llm_fallback_latencies[idx]),
              )
              and _fallback_matches_cut_copy(llm_fallback_latencies[idx], step)
          ]
          if len(cut_idxs) == 1:
            matched_idxs = cut_idxs
        if matched_idxs:
          return matched_idxs, is_prior_b
      return [], False

    def _matching_same_turn_fallback_indices(
        step: Mapping[str, Any],
        *,
        cur_inv_id: str,
        target_call: int | None = None,
        skip_open: bool = False,
    ) -> list[int]:
      matched_idxs, _ = _matching_fallback_indices_by_bucket(
          step,
          cur_inv_id=cur_inv_id,
          prefer_prior_turn=False,
          target_call=target_call,
          require_prior_turn=False,
          skip_open=skip_open,
      )
      return matched_idxs

    def _pop_matching_fallback_latency(
        step: Mapping[str, Any],
        *,
        cur_inv_id: str,
        prefer_prior_turn: bool = False,
        target_call: int | None = None,
        require_prior_turn: bool = False,
        expected_matches: int = 1,
        pop_on_suppress: bool = False,
        allow_fifo_staggered: bool = False,
        skip_open: bool = False,
        popped_out: list[dict[str, Any]] | None = None,
    ) -> tuple[bool, int | None, str | None]:
      if not llm_fallback_latencies:
        return False, None, None
      is_meta_only = cfg.privacy_mode == "metadata_only"

      def _pop_fb(idx: int) -> dict[str, Any]:
        # With `popped_out`, the caller learns the record that it takes.
        taken_fb = llm_fallback_latencies.pop(idx)
        if popped_out is not None:
          popped_out.append(taken_fb)
        return taken_fb

      def _failed_apart(idxs: list[int]) -> bool:
        # Records without call numbers of calls that failed with distinct
        # errors are of distinct calls, in the order of their reports.
        fbs_fa = [llm_fallback_latencies[i] for i in idxs]
        return all(
            fb.get("c") == -1 and fb.get("e") is True for fb in fbs_fa
        ) and all(
            _error_sigs_differ(fb_a.get("es"), fb_b.get("es"))
            for n_fa, fb_a in enumerate(fbs_fa)
            for fb_b in fbs_fa[n_fa + 1 :]
        )

      matched_idxs, is_prior_b = _matching_fallback_indices_by_bucket(
          step,
          cur_inv_id=cur_inv_id,
          prefer_prior_turn=prefer_prior_turn,
          target_call=target_call,
          require_prior_turn=require_prior_turn,
          skip_open=skip_open,
      )
      if not matched_idxs:
        return False, None, None
      if pop_on_suppress:
        popped_fb = _pop_fb(matched_idxs[0])
        return True, None, _extract_valid_fb_eid(popped_fb)
      if expected_matches > len(matched_idxs):
        return True, None, None
      if len(matched_idxs) == 1:
        matched_fb = _pop_fb(matched_idxs[0])
        return (
            True,
            _extract_valid_fb_lat(matched_fb),
            _extract_valid_fb_eid(matched_fb),
        )
      if expected_matches > 1 and len(matched_idxs) == expected_matches:
        matched_fb = _pop_fb(matched_idxs[0])
        return (
            True,
            _extract_valid_fb_lat(matched_fb),
            _extract_valid_fb_eid(matched_fb),
        )
      if (
          allow_fifo_staggered
          and not is_meta_only
          and not is_prior_b
          and target_call is not None
          and (
              all(
                  _extract_valid_fb_lat(llm_fallback_latencies[i])
                  is not None
                  for i in matched_idxs
              )
              or _failed_apart(matched_idxs)
          )
      ):
        matched_fb = _pop_fb(matched_idxs[0])
        return (
            True,
            _extract_valid_fb_lat(matched_fb),
            _extract_valid_fb_eid(matched_fb),
        )
      return True, None, None

    # Reply steps of the active turn's call that a PreInvocation starting a
    # new turn reads after that call's lost PostInvocation (see there): late
    # steps of the prior turn that take no call of the new one.
    retiring_reply_steps: set[int] = set()

    def _classify_turn_steps(
        steps: list[dict[str, Any]],
        *,
        cur_inv_id: str,
        is_post_invocation: bool = False,
        was_new_call: bool = False,
        prior_turn_fallback_only_before_user: bool = False,
        await_cur_turn_user: bool = False,
        is_pre_inv_before_append: bool = False,
    ) -> _TurnSteps:
      """Splits `steps` between late steps of the prior turn and this turn's.

      It reads the state without changing it, so the call assignment and the
      latency resolution of one batch split it the same way. With
      `prior_turn_fallback_only_before_user`, the steps before this turn's
      USER_INPUT are late prior steps. With `await_cur_turn_user`, so are all
      steps while that USER_INPUT, which the hook saw, is still to come.
      """
      out = _TurnSteps()
      norm_cur_inv_id = _norm_fb_inv(cur_inv_id)
      is_cur_turn_inv = bool(
          cur_inv_id and cur_inv_id == str(st.get("invocation_id") or "")
      )
      was_turn_seen_user_input = bool(st.get("turn_seen_user_input", False))
      turn_uh = str(st.get("turn_user_hash") or "")
      prior_pending = list(pending_hook_user_hashes)
      if not is_pre_inv_before_append and turn_uh:
        for p_idx in range(len(prior_pending) - 1, -1, -1):
          if prior_pending[p_idx] == turn_uh:
            prior_pending.pop(p_idx)
            break
      seen_cur_turn_user = was_turn_seen_user_input
      for pos, st_obj in enumerate(steps):
        stype_u = str(st_obj.get("type") or "").upper()
        if stype_u == "ERROR_MESSAGE":
          out.error_message_positions.append(pos)
          continue
        if stype_u != "USER_INPUT":
          continue
        u_idx = st_obj.get("step_index")
        if (
            isinstance(u_idx, int)
            and not isinstance(u_idx, bool)
            and u_idx in emitted_steps
        ):
          continue
        u_txt = str(st_obj.get("content") or "")
        u_norm = transcript_mod.extract_user_request_text(u_txt)
        u_hash = transcript_mod.user_input_hash(u_norm) if u_norm else ""
        if u_hash and u_hash in prior_pending:
          prior_pending.remove(u_hash)
          continue
        is_unhooked_u = bool(
            is_cur_turn_inv
            and not is_pre_inv_before_append
            and (
                seen_cur_turn_user
                or (
                    is_post_invocation
                    and not was_new_call
                    and bool(turn_uh)
                    and u_hash != turn_uh
                )
            )
        )
        if is_unhooked_u:
          if out.unhooked_new_user_pos is None:
            out.unhooked_new_user_pos = pos
        else:
          out.cur_turn_user_pos = pos
          out.has_cur_turn_user = True
          seen_cur_turn_user = True
      out.awaiting_cur_turn_user = bool(
          await_cur_turn_user
          and cur_inv_id
          and int(st.get("invocation_num") or 0) > 1
          and (
              is_pre_inv_before_append
              or (turn_uh and turn_uh in pending_hook_user_hashes)
          )
          and out.cur_turn_user_pos is None
          and not was_turn_seen_user_input
          and not bool(st.get("prior_turn_clean_drain", False))
      )
      seen_idxs: set[int] = set()
      for pos, st_obj in enumerate(steps):
        if str(st_obj.get("type") or "").upper() != "PLANNER_RESPONSE":
          continue
        s_idx = st_obj.get("step_index")
        has_int = isinstance(s_idx, int) and not isinstance(s_idx, bool)
        if has_int:
          if s_idx in emitted_steps or s_idx in seen_idxs:
            continue
          seen_idxs.add(s_idx)
        out.unemitted_planners.append((pos, st_obj))
      # A continued turn has no USER_INPUT boundary. Its first steps can be the
      # late ones of the prior turn's still pending calls, one per call.
      if is_cur_turn_inv and not out.has_cur_turn_user:
        out.quota_left = list(prior_turn_pending_calls)
      out.awaiting_all_prior = bool(
          out.awaiting_cur_turn_user and not out.quota_left
      )
      quota_left = out.quota_left
      prior_rec_calls = {
          fb.get("c")
          for fb in llm_fallback_latencies
          if fb.get("i") != norm_cur_inv_id
      }
      em_positions = set(out.error_message_positions)
      uh_pos = out.unhooked_new_user_pos

      def _match_obj(pos: int) -> Mapping[str, Any]:
        """Returns the step at `pos`, an error as its error reply."""
        s_obj: Mapping[str, Any] = steps[pos]
        if pos in em_positions:
          err = str(s_obj.get("error") or s_obj.get("content") or "")
          s_obj = {"status": "ERROR", "error": err, "content": ""}
        return s_obj

      def _prior_record_idxs(pos: int) -> list[int]:
        """Returns the prior-turn records the step at `pos` matches."""
        return _matching_fallback_indices_by_bucket(
            _match_obj(pos), cur_inv_id=cur_inv_id, require_prior_turn=True
        )[0]

      def _em_call(pos: int) -> int | None:
        """Returns the call index of the step at `pos`, if it has one."""
        raw_c = steps[pos].get("call_index")
        if isinstance(raw_c, int) and not isinstance(raw_c, bool):
          return raw_c if raw_c >= 0 else None
        return None

      em_sig_keys: dict[int, str] = {}

      def _em_sig_key(pos: int) -> str:
        """Returns the key of the error at `pos`, computed once."""
        if pos not in em_sig_keys:
          em_sig_keys[pos] = _step_fallback_sig_spec(_match_obj(pos))[2]
        return em_sig_keys[pos]

      cur_call_errors = [
          ce for ce in llm_call_errors if ce.get("i") == norm_cur_inv_id
      ]
      prior_call_errors = [
          ce for ce in llm_call_errors if ce.get("i") != norm_cur_inv_id
      ]

      def _cur_error_count(pos: int) -> int:
        """Counts this turn's calls that failed with the error at `pos`.

        A call counts once, by its records or, for a call that failed
        without a reply, by its note, and each record of an unknown call
        counts too. An error with its own call index counts only the calls
        with that index.
        """
        s_obj = _match_obj(pos)
        em_c = _em_call(pos)
        sigs = {p[0] for p in _step_fallback_sig_spec(s_obj)[0] if p[0]}
        cur_calls: set[Any] = set()
        cur_err_n = 0
        for i in _matching_fallback_indices_by_bucket(
            s_obj, cur_inv_id=cur_inv_id, target_call=em_c
        )[0]:
          fb_c = llm_fallback_latencies[i].get("c")
          if fb_c == -1:
            cur_err_n += 1
          elif fb_c not in cur_calls:
            cur_calls.add(fb_c)
            cur_err_n += 1
        for ce in cur_call_errors:
          ce_c = ce.get("c")
          if (
              ce.get("f") in sigs
              and em_c in (None, ce_c)
              and ce_c not in cur_calls
          ):
            cur_calls.add(ce_c)
            cur_err_n += 1
        return cur_err_n

      def _prior_error_calls(pos: int) -> list[Any]:
        """Returns the pending prior-turn calls the error at `pos` can be of.

        An ERROR_MESSAGE with its own call index can be of that call only,
        unless the call's prior-turn records show no such error. One without
        can be of each call whose prior-turn error record or, for a call
        that failed without a reply, prior-turn note it matches.
        """
        raw_c = _em_call(pos)
        e_calls = [
            llm_fallback_latencies[i].get("c")
            for i in _prior_record_idxs(pos)
            if llm_fallback_latencies[i].get("c") in quota_left
        ]
        if raw_c is not None:
          c_recs = [
              fb
              for fb in llm_fallback_latencies
              if fb.get("i") != norm_cur_inv_id and fb.get("c") == raw_c
          ]
          if raw_c not in quota_left or (
              c_recs
              and (
                  not all(fb.get("e") for fb in c_recs)
                  or raw_c not in e_calls
              )
          ):
            return []
          return [raw_c]
        sigs = {
            p[0]
            for p in _step_fallback_sig_spec(_match_obj(pos))[0]
            if p[0]
        }
        e_calls.extend(
            ce.get("c")
            for ce in prior_call_errors
            if ce.get("f") in sigs and ce.get("c") in quota_left
        )
        return e_calls

      def _prior_call_failed(c: Any) -> bool:
        """Tells whether prior call `c` failed, by its note or error records."""
        if any(ce.get("c") == c for ce in prior_call_errors):
          return True
        c_recs = [
            fb
            for fb in llm_fallback_latencies
            if fb.get("i") != norm_cur_inv_id and fb.get("c") == c
        ]
        return bool(c_recs) and all(fb.get("e") for fb in c_recs)

      def _is_cur_turn_error(
          pos: int, prior_claim: int | None = None, before_user: bool = False
      ) -> bool:
        """Tells whether the error at `pos` is of this turn's own call.

        A call of this turn must have failed with it, as its record or, for
        a call that failed without a reply, its note shows. When a call of
        the prior turn failed with it too, it is this turn's only if the
        errors like it left from `pos` on are no more than this turn's
        failed calls, as the prior turn's late ones come first. An error
        with its own call index counts only the calls with that index.
        With `before_user`, the error comes before this turn's USER_INPUT,
        and it is the prior turn's then, as that call's step comes first,
        while fewer errors like it come before it than prior calls failed
        with it: past those, it can be this turn's own.
        With `prior_claim`, the pending prior call the error would claim,
        it is the prior turn's when the next planner step, or a later error
        that no call of this turn failed with, is the late step of a later
        pending prior call, as this turn's own errors can still be to come
        then. Before Stop, it is the prior turn's also when it is the last
        step and a later pending prior call did not fail and was not cut by
        the prior turn's stop: steps come in order, and that call's step is
        still to come.
        """
        s_obj = _match_obj(pos)
        em_c = _em_call(pos)
        sigs = {p[0] for p in _step_fallback_sig_spec(s_obj)[0] if p[0]}
        cur_err_n = _cur_error_count(pos)
        if not cur_err_n:
          return False
        prior_match = any(
            em_c is None or llm_fallback_latencies[i].get("c") in (em_c, -1)
            for i in _prior_record_idxs(pos)
        ) or any(
            ce.get("f") in sigs and em_c in (None, ce.get("c"))
            for ce in prior_call_errors
        )
        if not prior_match:
          return True
        if before_user:
          # Each prior call failed with it leaves one error, an unknown
          # call's record one each, and those errors come first.
          prior_keys: set[tuple[Any, Any]] = set()
          n_prior = 0
          for i in _prior_record_idxs(pos):
            fb_c = llm_fallback_latencies[i].get("c")
            fb_key = (llm_fallback_latencies[i].get("i"), fb_c)
            if em_c is not None and fb_c not in (em_c, -1):
              continue
            if fb_c == -1:
              n_prior += 1
            elif fb_key not in prior_keys:
              prior_keys.add(fb_key)
              n_prior += 1
          for ce in prior_call_errors:
            ce_key = (ce.get("i"), ce.get("c"))
            if (
                ce.get("f") in sigs
                and em_c in (None, ce.get("c"))
                and ce_key not in prior_keys
            ):
              prior_keys.add(ce_key)
              n_prior += 1
          before_key = _em_sig_key(pos)
          n_before = sum(
              1
              for p in out.error_message_positions
              if p < pos
              and not transcript_mod._is_denied_tool_error(steps[p])
              and _em_sig_key(p) == before_key
              and (em_c is None or _em_call(p) in (None, em_c))
          )
          if n_before < n_prior:
            return False
        if prior_claim is not None:
          next_pos = next(
              (
                  p
                  for p, _ in out.unemitted_planners
                  if p > pos and (uh_pos is None or p <= uh_pos)
              ),
              None,
          )
          if next_pos is not None and any(
              llm_fallback_latencies[i].get("c") in quota_left
              and llm_fallback_latencies[i].get("c") > prior_claim
              for i in _prior_record_idxs(next_pos)
          ):
            return False
          if any(
              pos < ep2
              and (uh_pos is None or ep2 <= uh_pos)
              and not transcript_mod._is_denied_tool_error(steps[ep2])
              and not _cur_error_count(ep2)
              and any(c > prior_claim for c in _prior_error_calls(ep2))
              for ep2 in out.error_message_positions
          ):
            return False
          is_last = next_pos is None and not any(
              pos < ep2 and (uh_pos is None or ep2 <= uh_pos)
              for ep2 in out.error_message_positions
          )
          if (
              is_last
              and event_name != "Stop"
              and any(
                  c > prior_claim
                  and not _prior_call_failed(c)
                  and c not in prior_turn_cut_calls
                  for c in quota_left
              )
          ):
            return False
        sig_key = _em_sig_key(pos)
        n_left = sum(
            1
            for p in out.error_message_positions
            if p >= pos
            and (uh_pos is None or p <= uh_pos)
            and not transcript_mod._is_denied_tool_error(steps[p])
            and _em_sig_key(p) == sig_key
            and (em_c is None or _em_call(p) in (None, em_c))
        )
        return n_left <= cur_err_n

      def _take_prior_call(claim: int) -> None:
        # A late step of a pending call ends the earlier ones, which show no
        # step then.
        quota_left[:] = [c for c in quota_left if c > claim]

      def _claim_prior_quota(pos: int) -> bool:
        """Claims the still pending prior-turn call of the step at `pos`.

        A step matching prior-turn records claims the earliest of their calls.
        An empty step claims a call without a record, as an empty call leaves
        none.
        """
        st_obj = steps[pos]
        q_calls = [
            llm_fallback_latencies[i].get("c")
            for i in _prior_record_idxs(pos)
            if llm_fallback_latencies[i].get("c") in quota_left
        ]
        claim = min(q_calls) if q_calls else None
        if claim is None and not (
            _planner_step_text_field(st_obj).strip()
            or str(st_obj.get("thinking") or "").strip()
        ):
          claim = next(
              (c for c in quota_left if c not in prior_rec_calls), None
          )
        if claim is None:
          return False
        _take_prior_call(claim)
        return True

      def _claim_prior_error(pos: int) -> bool:
        """Claims the still pending prior-turn call the error at `pos` is of.

        An error of this turn's own call claims none. An ERROR_MESSAGE with
        its own call index claims that call, unless the call's prior-turn
        records show no such error. One without claims the earliest call
        of the prior-turn error records it matches or, for a call that
        failed without a reply, of the prior-turn notes.
        """
        e_calls = _prior_error_calls(pos)
        if not e_calls:
          return False
        claim = min(e_calls)
        if _is_cur_turn_error(pos, prior_claim=claim):
          return False
        _take_prior_call(claim)
        return True

      step_positions = sorted(
          {pos for pos, _ in out.unemitted_planners} | em_positions
      )
      # Without this turn's USER_INPUT and with no call left pending, the
      # leading steps that match prior-turn records are late prior steps.
      lead_prior = bool(
          prior_turn_fallback_only_before_user
          and not await_cur_turn_user
          and is_cur_turn_inv
          and out.cur_turn_user_pos is None
          and not was_turn_seen_user_input
          and not st.get("prior_turn_clean_drain")
          and not quota_left
      )
      lead_used: set[int] = set()

      def _claim_lead_prior(pos: int) -> bool:
        """Claims a prior-turn record for the leading step at `pos`.

        Each record goes to one step. An error of this turn's own call takes
        none, and one with its own call index takes only a record of that
        call or an unindexed one. A step that this turn's records match too
        is this turn's, unless more steps with its reply are left than this
        turn has records for that reply.
        """
        em_c = None
        if pos in em_positions:
          if _is_cur_turn_error(pos):
            return False
          em_c = _em_call(pos)
        avail = [
            i
            for i in _prior_record_idxs(pos)
            if i not in lead_used
            and (
                em_c is None
                or llm_fallback_latencies[i].get("c") in (em_c, -1)
            )
        ]
        if not avail:
          return False
        s_obj = _match_obj(pos)
        cur_n = sum(
            1
            for i in _matching_fallback_indices_by_bucket(
                s_obj, cur_inv_id="", require_prior_turn=True
            )[0]
            if llm_fallback_latencies[i].get("i") == norm_cur_inv_id
        )
        if cur_n:
          sig_key = _step_fallback_sig_spec(s_obj)[2]
          n_left = sum(
              1
              for p in step_positions
              if p >= pos
              and (uh_pos is None or p <= uh_pos)
              and _step_fallback_sig_spec(_match_obj(p))[2] == sig_key
          )
          if n_left <= cur_n:
            return False
        lead_used.add(avail[0])
        return True

      for pos in step_positions:
        if not quota_left or out.prior_phantom:
          break
        if uh_pos is not None and pos > uh_pos:
          break
        if pos in em_positions:
          # A denied tool's error is no call's.
          if transcript_mod._is_denied_tool_error(steps[pos]):
            continue
          claimed = _claim_prior_error(pos)
          claimed_pos = out.prior_em_pos
        else:
          claimed = _claim_prior_quota(pos)
          claimed_pos = out.quota_prior_pos
        if claimed:
          claimed_pos.add(pos)
        else:
          # Steps come in order: past a step of this turn, the prior calls
          # left show no step.
          out.prior_phantom = True
      cu_pos = out.cur_turn_user_pos
      for pos in step_positions:
        if uh_pos is not None and pos > uh_pos:
          continue
        before_u = bool(
            prior_turn_fallback_only_before_user
            and cu_pos is not None
            and pos < cu_pos
        )
        if pos in em_positions:
          # An error of this turn's own call does not wait for its USER_INPUT
          # and is not the prior turn's, even when it comes before it, unless
          # a call of the prior turn failed with it too.
          cur_err = _is_cur_turn_error(pos, before_user=before_u)
          is_prior = bool(
              (before_u and not cur_err)
              or pos in out.prior_em_pos
              or (out.awaiting_all_prior and not cur_err)
          )
        else:
          is_prior = (
              before_u or out.awaiting_all_prior or pos in out.quota_prior_pos
          )
        if lead_prior:
          lead_prior = is_prior = _claim_lead_prior(pos)
        is_retiring_reply = bool(
            retiring_reply_steps
            and pos not in em_positions
            and state_mod._sanitize_step_index(steps[pos].get("step_index"))
            in retiring_reply_steps
        )
        if not (is_prior or is_retiring_reply):
          continue
        out.prior_positions.add(pos)
        # A step taken as prior only while this turn's USER_INPUT is still to
        # come can be this turn's own, when the prior turn's same prompt took
        # that USER_INPUT. It keeps its call unless a prior record matches it.
        if (
            pos in em_positions
            or before_u
            or is_retiring_reply
            or pos in out.quota_prior_pos
            or _prior_record_idxs(pos)
        ):
          out.call_free_pos.add(pos)
      return out

    def _em_error_sigs(em_obj: Mapping[str, Any]) -> tuple[str, set[str]]:
      """Returns an ERROR_MESSAGE's error and the keys its notes match by."""
      err = str(em_obj.get("error") or em_obj.get("content") or "")
      sigs = {
          p[0]
          for p in _step_fallback_sig_spec(
              {"status": "ERROR", "error": err, "content": ""}
          )[0]
          if p[0]
      }
      return err, sigs

    def _call_before(c: Any, floor: int) -> bool:
      """Returns whether `c` is a call before the call `floor`."""
      return isinstance(c, int) and not isinstance(c, bool) and 0 <= c < floor

    def _last_step_call(cur_inv_id: str) -> int:
      """Returns the last call of the active turn with a step so far, or -1."""
      if not cur_inv_id or cur_inv_id != str(st.get("invocation_id") or ""):
        return -1
      return max(emitted_planner_call_indices, default=-1)

    def _note_taken_by_error(
        rec_calls: Iterable[Any], notes: list[dict[str, Any]]
    ) -> dict[str, Any] | None:
      """Returns the note an ERROR_MESSAGE without a call index takes.

      The message is the step of one call: the earliest call that failed
      with its error, by the records it took, of `rec_calls`, or by the
      `notes` it matches. It takes that call's note, if the call left one.
      A record of an unknown call leaves its call unknown, so the message
      takes no note then.
      """
      rec_set = set(rec_calls)
      if -1 in rec_set:
        return None
      calls = [
          c
          for c in [*rec_set, *(ce.get("c") for ce in notes)]
          if isinstance(c, int) and not isinstance(c, bool) and c >= 0
      ]
      if not calls:
        return None
      earliest = min(calls)
      return next((ce for ce in notes if ce.get("c") == earliest), None)

    def _calls_settled_ahead(
        steps: list[dict[str, Any]],
        pending: list[int],
        split: _TurnSteps,
        cur_inv_id: str,
        failed_call: int | None = None,
        content_call: (
            Callable[[Mapping[str, Any], list[int]], int | None] | None
        ) = None,
    ) -> set[int]:
      """Returns this turn's calls that the errors in the batch settle.

      The latency resolution consumes each ERROR_MESSAGE before the planner
      steps after it. This replays, without changing the state, how it
      consumes the ones of this turn, and returns the calls whose notes they
      take. Like an ERROR_MESSAGE with its own call index, each such message
      is its call's step, so no planner step of the batch takes that call.
      The steps of this turn ahead of a message hold the calls they name, or
      the call whose recorded reply, by `content_call`, one alone matches,
      and the others take the earliest calls that no step or message names,
      so the message takes no note or record of any of those calls, nor of
      a call before the last of them, as the steps come in call order: no
      later message takes the alike note of such an earlier call, and one
      that waits shows no step, so it is returned too.
      `failed_call`, the call that failed in this hook, waits for its step
      like a pending call. A message after a step that holds it may still
      take its note, as its error, but the call keeps that step, so it is
      not returned then. An ERROR_MESSAGE with its index settles it too, as
      the call assignment would still give it to a step as the hook's own
      call.
      """
      norm_cur = _norm_fb_inv(cur_inv_id)
      settled: set[int] = set()

      def _own_call(obj: Mapping[str, Any]) -> int | None:
        c = obj.get("call_index")
        if isinstance(c, int) and not isinstance(c, bool) and c >= 0:
          return c
        return None

      cur_planners = [
          (p, _own_call(s))
          for p, s in split.unemitted_planners
          if p not in split.call_free_pos
      ]
      if not cur_planners:
        return settled
      named = {c for _, c in cur_planners if c is not None} | {
          c
          for c in (
              _own_call(steps[ep])
              for ep in split.error_message_positions
              if ep not in split.prior_positions
              and not transcript_mod._is_denied_tool_error(steps[ep])
          )
          if c is not None
      }
      uh_pos = split.unhooked_new_user_pos
      used_fbs: set[int] = set()
      used_notes: set[int] = set()
      for ep in split.error_message_positions:
        if uh_pos is not None and ep > uh_pos:
          break
        if ep in split.prior_positions:
          continue
        err, sigs = _em_error_sigs(steps[ep])
        raw_c = _own_call(steps[ep])
        if raw_c is not None:
          used_fbs.update(
              i
              for i, fb in enumerate(llm_fallback_latencies)
              if fb.get("i") == norm_cur and fb.get("c") == raw_c
          )
          used_notes.update(
              j
              for j, ce in enumerate(llm_call_errors)
              if ce.get("i") == norm_cur
              and ce.get("c") == raw_c
              and ce.get("f") in sigs
          )
          if raw_c == failed_call and not (
              transcript_mod._is_denied_tool_error(steps[ep])
          ):
            settled.add(raw_c)
          continue
        waiting = set(pending)
        if failed_call is not None:
          waiting.add(failed_call)
        waiting -= settled
        taken = {c for p, c in cur_planners if p < ep and c is not None}
        free = sorted(waiting - named)
        # A call that a message settled or names may still have left the
        # step of a partial reply, which its recorded reply matches: one
        # step, unless a step ahead is known to be that call's already.
        partial = sorted(
            c
            for c in (settled | named)
            if (c in pending or c == failed_call) and c not in taken
        )
        n_left = 0
        for p, c in cur_planners:
          if p >= ep or c is not None:
            continue
          hit = content_call(steps[p], free) if content_call else None
          if hit is None:
            part_hit = (
                content_call(steps[p], partial)
                if content_call and partial
                else None
            )
            if part_hit is None:
              n_left += 1
            else:
              taken.add(part_hit)
              partial.remove(part_hit)
          else:
            taken.add(hit)
            free.remove(hit)
        taken.update(free[:n_left])
        waiting -= taken
        floor = max(taken, default=-1)
        idxs: list[int] = []
        if err.strip():
          idxs = [
              i
              for i in _matching_fallback_indices_by_bucket(
                  {"status": "ERROR", "error": err, "content": ""},
                  cur_inv_id=cur_inv_id,
              )[0]
              if i not in used_fbs
              and llm_fallback_latencies[i].get("c") not in taken
              and not _call_before(llm_fallback_latencies[i].get("c"), floor)
          ]
        rec_calls = {llm_fallback_latencies[i].get("c") for i in idxs}
        if not idxs:
          idxs = [
              i
              for i, fb in enumerate(llm_fallback_latencies)
              if i not in used_fbs
              and fb.get("i") == norm_cur
              and fb.get("c") == -1
              and fb.get("e") is True
          ]
        used_fbs.update(idxs)
        # The note of an earlier attempt whose call another attempt now runs
        # settles no call.
        alike = [
            (j, ce)
            for j, ce in enumerate(llm_call_errors)
            if j not in used_notes
            and ce.get("i") == norm_cur
            and ce.get("f") in sigs
            and ce.get("a") is not True
        ]
        gone = [(j, ce) for j, ce in alike if _call_before(ce.get("c"), floor)]
        note = _note_taken_by_error(
            rec_calls,
            [
                ce
                for _, ce in alike
                if ce.get("c") in waiting
                and not _call_before(ce.get("c"), floor)
            ],
        )
        if note is not None:
          used_notes.update(
              j for j, ce in enumerate(llm_call_errors) if ce == note
          )
          settled.add(note["c"])
        used_notes.update(j for j, _ in gone)
        settled.update(ce["c"] for _, ce in gone if ce.get("c") in waiting)
      return settled

    def _assign_planner_calls(
        steps: list[dict[str, Any]],
        pending: list[int],
        explicit_call_num: int | None = None,
        *,
        cur_inv_id: str,
        is_post_invocation: bool = False,
        was_new_call: bool = False,
        prior_turn_fallback_only_before_user: bool = False,
        await_cur_turn_user: bool = False,
        is_pre_inv_before_append: bool = False,
        confirm_by_content: bool = False,
        confirm_after_errors: bool = False,
        failed_call: int | None = None,
        own_inv: bool = False,
        **kwargs: Any,
    ) -> list[int | None]:
      """Assigns call indices to `steps`, leaving late prior-turn steps theirs.

      The flags must match the latency resolution of the same batch, so both
      split it the same way. With `confirm_by_content`, a step's recorded
      reply confirms its call. A call of this turn whose note an error of
      the batch takes goes to no step. So it is with `failed_call`, the call
      that failed in this hook, whose ERROR_MESSAGE is in the batch, unless
      a step matches its reply. With `confirm_after_errors`, a recorded
      reply confirms a call only when errors of the batch are of calls of
      this turn, as the steps then take the calls left only by
      elimination, and a step keeps an inferred call its reply does not
      match. With `own_inv`, `pending` holds the calls of the turn of
      `cur_inv_id` even after a later turn began, so the errors of the batch
      settle that turn's calls alike.
      """
      split = _classify_turn_steps(
          steps,
          cur_inv_id=cur_inv_id,
          is_post_invocation=is_post_invocation,
          was_new_call=was_new_call,
          prior_turn_fallback_only_before_user=(
              prior_turn_fallback_only_before_user
          ),
          await_cur_turn_user=await_cur_turn_user,
          is_pre_inv_before_append=is_pre_inv_before_append,
      )

      def _content_call(
          step: Mapping[str, Any], cands: list[int]
      ) -> int | None:
        hits = [
            c
            for c in cands
            if any(
                llm_fallback_latencies[i].get("c") == c
                for i in _matching_fallback_indices_by_bucket(
                    step, cur_inv_id=cur_inv_id, target_call=c
                )[0]
            )
        ]
        return hits[0] if len(hits) == 1 else None

      settled = (
          _calls_settled_ahead(
              steps,
              pending,
              split,
              cur_inv_id,
              failed_call,
              _content_call
              if confirm_by_content or confirm_after_errors
              else None,
          )
          if (pending or failed_call is not None)
          and cur_inv_id
          and (own_inv or cur_inv_id == str(st.get("invocation_id") or ""))
          else set()
      )
      if (
          failed_call is not None
          and failed_call in settled
          and not str(kwargs.get("explicit_call_output") or "").strip()
          and not str(kwargs.get("explicit_call_thinking") or "").strip()
      ):
        # Nor does a step take the failed call as the hook's own, as the
        # call left no reply for a step to match.
        kwargs["emitted_planner_call_indices"] = {
            *(kwargs.get("emitted_planner_call_indices") or ()),
            failed_call,
        }
      def _names_a_call(step: Mapping[str, Any]) -> bool:
        c = step.get("call_index")
        return isinstance(c, int) and not isinstance(c, bool) and c >= 0

      # A settled call stays a call for a step whose reply matches its
      # record: the partial reply of a call that failed after it.
      partial_left = (
          {
              c
              for c in settled
              if any(
                  _content_call(s, [c]) == c
                  for p, s in split.unemitted_planners
                  if p not in split.call_free_pos and not _names_a_call(s)
              )
          }
          if settled and (confirm_by_content or confirm_after_errors)
          else set()
      )
      # A pending call whose message came, while the record of its partial
      # reply waits, takes only the step of that reply: it competes for no
      # other step, unless a step of the batch names it. A step that names
      # another call is not that reply, even when it reads alike.
      norm_cur_asg = _norm_fb_inv(cur_inv_id)
      batch_named_calls = {
          s.get("call_index")
          for s in steps
          if isinstance(s.get("call_index"), int)
          and not isinstance(s.get("call_index"), bool)
      }
      open_calls = {
          c
          for c in pending
          if c not in batch_named_calls
          and any(
              fb.get("i") == norm_cur_asg
              and fb.get("c") == c
              and fb.get("r") is True
              for fb in llm_fallback_latencies
          )
          and not any(
              _content_call(s, [c]) == c
              for p, s in split.unemitted_planners
              if p not in split.call_free_pos and not _names_a_call(s)
          )
      }
      work = (
          [
              c
              for c in pending
              if (c not in settled or c in partial_left) and c not in open_calls
          ]
          if settled or open_calls
          else pending
      )
      emitted = kwargs.get("emitted_steps") or ()

      def _em_tells_calls(ep: int) -> bool:
        # A message that names a call left, or that comes without a call
        # index: a step ahead of it can be the partial reply of its call.
        em = steps[ep]
        c, s_idx = em.get("call_index"), em.get("step_index")
        return (
            (c in work if _names_a_call(em) else bool(work))
            and ep not in split.call_free_pos
            and not (isinstance(s_idx, int) and s_idx in emitted)
            and not transcript_mod._is_denied_tool_error(em)
        )

      confirm = confirm_by_content or (
          confirm_after_errors
          and (
              bool(settled)
              or any(map(_em_tells_calls, split.error_message_positions))
          )
      )
      assigned = _planner_call_indices_for_steps(
          st,
          steps,
          work,
          explicit_call_num,
          prior_step_positions=split.call_free_pos,
          content_call=_content_call if confirm else None,
          keep_inferred=not confirm_by_content,
          **kwargs,
      )
      if settled or open_calls:
        # A settled call stays pending until the resolution of the batch
        # drains it, so that the resolution consumes the errors alike.
        kept = set(work)
        pending[:] = [
            c for c in pending if c in settled or c in kept or c in open_calls
        ]
      return assigned

    def _resolve_planner_step_latencies(
        steps: list[dict[str, Any]],
        base_latencies: Mapping[str, int] | None,
        *,
        model_output: str = "",
        model_thinking: str = "",
        fallback_eids_out: dict[str, str] | None = None,
        post_failed: bool = False,
        **resolve_kw: Any,
    ) -> tuple[dict[str, int | None], bool]:
      """Resolves the latencies of a batch (see `_resolve_step_latencies`).

      It also notes in `failed_step_positions` the steps that repeat the
      report of a call that failed without a reply: that of a record that
      they took, or with `post_failed` the one of this PostInvocation. A step
      whose call's ERROR_MESSAGE is there too is none of them: that message
      is the call's one error, and takes its time and hook row.
      """
      _find_last_reply_steps(steps)
      notes_before = list(llm_call_errors)
      cur_norm_inv = _norm_fb_inv(resolve_kw["cur_inv_id"])
      earlier_recs = [
          fb for fb in llm_fallback_latencies if fb["i"] != cur_norm_inv
      ]
      # The calls of this turn whose reports gave an error and no text.
      textless_failed_calls = {
          ce["c"] for ce in notes_before if ce["i"] == cur_norm_inv
      } - {fb["c"] for fb in llm_fallback_latencies if fb["i"] == cur_norm_inv}
      if model_output.strip() or model_thinking.strip():
        textless_failed_calls.discard(resolve_kw.get("explicit_call_num"))
      step_error_messages.clear()
      unsure_error_positions.clear()
      failed_recs = [fb for fb in llm_fallback_latencies if fb.get("er") is True]
      eids_out = fallback_eids_out if fallback_eids_out is not None else {}
      resolved = _resolve_step_latencies(
          steps,
          base_latencies,
          model_output=model_output,
          model_thinking=model_thinking,
          fallback_eids_out=eids_out,
          **resolve_kw,
      )
      _return_earlier_turns_steps(
          steps, resolved[0], eids_out, earlier_recs, textless_failed_calls
      )
      failed_step_positions.clear()
      echo_calls = resolve_kw.get("assigned_call_indices")
      echo_inv = _norm_fb_inv(resolve_kw["cur_inv_id"])
      if isinstance(echo_calls, list) and cfg.privacy_mode != "metadata_only":
        for pos, step_f in enumerate(steps):
          if str(step_f.get("type") or "").upper() != "PLANNER_RESPONSE":
            continue
          echo_c = echo_calls[pos] if pos < len(echo_calls) else None
          if echo_c is None:
            echo_c = step_f.get("call_index")
          if not isinstance(echo_c, int) or isinstance(echo_c, bool):
            continue
          echo_msgs = [
              (j, o)
              for j, o in enumerate(steps)
              if str(o.get("type") or "").upper() == "ERROR_MESSAGE"
          ]
          echo_notes = [
              ce
              for ce in llm_call_errors
              if ce.get("i") == echo_inv and ce.get("c") == echo_c
          ]
          if not echo_notes and echo_msgs and not any(
              fb.get("er") is True for fb in failed_recs
          ):
            # The call's message took its note already: it is the call's error.
            echo_taken = [
                _content_sigs(
                    cand,
                    "",
                    privacy_mode=cfg.privacy_mode,
                    sanitize_mod=state_mod.sanitize_mod,
                )[0]
                for _, o in echo_msgs
                for cand in {str(o.get("error") or o.get("content") or "").strip()}
                if cand
            ]
            echo_txt0 = _planner_step_text_field(step_f).strip()
            echo_s0 = {
                _content_sigs(
                    cand,
                    "",
                    privacy_mode=cfg.privacy_mode,
                    sanitize_mod=state_mod.sanitize_mod,
                )[0]
                for cand in {echo_txt0, _ERROR_LEAD_RE.sub("", echo_txt0, count=1).strip()}
                if cand
            }
            echo_linked = {
                eids_out.get(f"pos:{p}")
                for p in range(len(steps))
                if str(steps[p].get("type") or "").upper() == "PLANNER_RESPONSE"
            } - {None}
            echo_msgs = [
                (j, o)
                for j, o in echo_msgs
                if o.get("call_index") == echo_c
                or (
                    o.get("call_index") is None
                    and eids_out.get(f"pos:{j}") in echo_linked
                    and eids_out.get(f"pos:{pos}") is not None
                )
            ]
            echo_taken = [
                _content_sigs(
                    cand,
                    "",
                    privacy_mode=cfg.privacy_mode,
                    sanitize_mod=state_mod.sanitize_mod,
                )[0]
                for _, o in echo_msgs
                for cand in {str(o.get("error") or o.get("content") or "").strip()}
                if cand
            ]
            if echo_s0 & set(echo_taken) and not any(
                fb.get("i") == echo_inv and fb.get("c") == echo_c
                for fb in llm_fallback_latencies
            ):
              echo_lat = resolved[0].get(f"pos:{pos}")
              resolved[0][f"pos:{pos}"] = None
              if echo_lat is not None:
                for j, _ in echo_msgs:
                  if resolved[0].get(f"pos:{j}") is None:
                    resolved[0][f"pos:{j}"] = echo_lat
                    break
            continue
          if not echo_notes or any(
              fb.get("i") == echo_inv and fb.get("c") == echo_c
              for fb in llm_fallback_latencies
          ):
            continue
          echo_txt = _planner_step_text_field(step_f).strip()
          if not echo_txt:
            continue
          echo_cands = {echo_txt, _ERROR_LEAD_RE.sub("", echo_txt, count=1).strip()}
          echo_sigs = {
              _content_sigs(
                  cand,
                  "",
                  privacy_mode=cfg.privacy_mode,
                  sanitize_mod=state_mod.sanitize_mod,
              )[0]
              for cand in echo_cands
              if cand
          }
          if not any(ce.get("f") in echo_sigs for ce in echo_notes):
            continue
          if any(
              ce.get("f") in echo_sigs
              for _, o in echo_msgs
              for ce in [{
                  "f": _content_sigs(
                      str(o.get("error") or o.get("content") or "").strip(),
                      "",
                      privacy_mode=cfg.privacy_mode,
                      sanitize_mod=state_mod.sanitize_mod,
                  )[0]
              }]
          ):
            resolved[0][f"pos:{pos}"] = None
            continue
          if resolved[0].get(f"pos:{pos}") is not None:
            failed_step_positions.add(pos)
      taken_recs = [
          fb
          for fb in failed_recs
          if not any(fb is left for left in llm_fallback_latencies)
      ]
      if not taken_recs and not post_failed:
        return resolved
      post_sigs = (
          _content_sigs(
              model_output,
              model_thinking,
              privacy_mode=cfg.privacy_mode,
              sanitize_mod=state_mod.sanitize_mod,
          )[0]
          if post_failed
          else ""
      )
      for pos, step_f in enumerate(steps):
        if str(step_f.get("type") or "").upper() != "PLANNER_RESPONSE":
          continue
        pos_key, latencies = f"pos:{pos}", resolved[0]
        link_eid = eids_out.get(pos_key)
        if link_eid:
          step_recs = [fb for fb in taken_recs if fb.get("eid") == link_eid]
          if not step_recs:
            continue
        else:
          if latencies.get(pos_key) is None:
            continue
          # A record without a hook row, or the report of this hook: the step
          # that took its latency has its text.
          step_sigs = {full_f for full_f, _ in _step_fallback_sig_spec(step_f)[0]}
          step_recs = [fb for fb in taken_recs if fb["f"] in step_sigs]
          if not step_recs and not (post_sigs and post_sigs in step_sigs):
            continue
        rec = (
            step_recs[0]
            if step_recs
            else {
                "i": cur_norm_inv,
                "c": resolve_kw.get("explicit_call_num"),
                "es": resolve_kw.get("post_error_sig"),
            }
        )
        if latencies.get(pos_key) is None and (
            rec.get("r") is True
            or link_eid
            and any(
                eid == link_eid
                and str(steps[int(key[4:])].get("type") or "").upper()
                == "ERROR_MESSAGE"
                for key, eid in eids_out.items()
            )
        ):
          # The call's message came and has its time.
          continue
        own_em = _own_error_message(
            steps, pos, rec, notes_before, latencies, eids_out
        )
        if own_em is None:
          failed_step_positions.add(pos)
          if not link_eid and rec.get("es") and rec["i"]:
            # The step has the call's time, so that its message, if it is
            # still to come, takes none, and not that of another call.
            llm_error_replies.append({
                "i": rec["i"],
                "c": rec["c"] if rec["c"] is not None else -1,
                "f": rec["es"],
                "o": rec["es"],
                "eid": schema_mod.deterministic_event_id(
                    conversation_id,
                    "LLM_ERROR",
                    f"{rec['i']}:step-{step_f.get('step_index')}",
                    "step_error",
                ),
                "s": True,
            })
            del llm_error_replies[: -state_mod._MAX_LLM_FALLBACK_LATENCIES]
          continue
        latencies[f"pos:{own_em}"] = latencies.get(pos_key)
        latencies[pos_key] = None
        if link_eid:
          eids_out[f"pos:{own_em}"] = link_eid
          llm_error_replies[:] = [
              er for er in llm_error_replies if er["eid"] != link_eid
          ]
      return resolved

    def _return_earlier_turns_steps(
        steps: list[dict[str, Any]],
        latencies: dict[str, int | None],
        eids: dict[str, str],
        earlier_recs: list[dict[str, Any]],
        failed_calls: set[int],
    ) -> None:
      """Gives late steps of the turn before their own records, not a failed call's time.

      A turn that retries the last one has no USER_INPUT, so a late step of
      that one can have the number of a call of this turn. When that call's
      report gave an error and no text (`failed_calls`), a step with the text
      of the one record of the turn before that waited (`earlier_recs`) is
      that turn's. It has no time if that call's message took it.
      """
      if not failed_calls or st.get("turn_seen_user_input") is True:
        return
      for pos, step in enumerate(steps):
        pos_key, call = f"pos:{pos}", step.get("call_index")
        if (
            str(step.get("type") or "").upper() != "PLANNER_RESPONSE"
            or not isinstance(call, int)
            or call not in failed_calls
            or latencies.get(pos_key) is None
            or pos_key in eids
        ):
          continue
        step_sigs = {
            full_s for full_s, _ in _step_fallback_sig_spec(step)[0] if full_s
        }
        recs = [
            fb
            for fb in earlier_recs
            if fb.get("c") in (call, -1) and fb.get("f") in step_sigs
        ]
        if len(recs) != 1:
          continue
        rec_eid = _extract_valid_fb_eid(recs[0])
        waits = any(fb is recs[0] for fb in llm_fallback_latencies)
        if not waits and (not rec_eid or rec_eid not in eids.values()):
          continue
        llm_fallback_latencies[:] = [
            fb for fb in llm_fallback_latencies if fb is not recs[0]
        ]
        latencies[pos_key] = _extract_valid_fb_lat(recs[0]) if waits else None
        if rec_eid:
          eids[pos_key] = rec_eid

    def _own_error_message(
        steps: list[dict[str, Any]],
        pos: int,
        rec: Mapping[str, Any],
        notes: Iterable[Mapping[str, Any]],
        latencies: Mapping[str, int | None],
        eids: Mapping[str, str],
    ) -> int | None:
      """Returns the position of the ERROR_MESSAGE of a failed call's step.

      `rec` has the call and the error of the step at `pos`. The message has
      that error, names no other call and is next to the step: no planner
      step or prompt is between them. One ahead of the step names its call.
      There is none if the message is taken, or can be that of another call
      that failed alike (`notes`): one of another turn, or any if the message
      does not name the call.
      """
      err_sig, call = rec.get("es"), rec.get("c")
      alike = [ce for ce in notes if ce.get("f") == err_sig]
      if not err_sig or any(
          ce.get("c") == call and ce.get("i") != rec.get("i") for ce in alike
      ):
        return None
      alone = not any(ce.get("c") != call for ce in alike)
      step_calls = {
          c
          for c in (call, steps[pos].get("call_index"))
          if isinstance(c, int) and not isinstance(c, bool) and c >= 0
      }
      link_eid = eids.get(f"pos:{pos}")
      for positions in (range(pos + 1, len(steps)), range(pos - 1, -1, -1)):
        for ep in positions:
          em = steps[ep]
          step_mark = step_error_messages.get(ep)
          em_call, em_idx = em.get("call_index"), em.get("step_index")
          em_kind = str(em.get("type") or "").upper()
          if em_kind in ("PLANNER_RESPONSE", "USER_INPUT"):
            break
          if (
              em_kind == "ERROR_MESSAGE"
              and err_sig in _em_error_sigs(em)[1]
              and (
                  isinstance(em_call, int)
                  and em_call in step_calls
                  or ep > pos
                  and alone
                  and (em_call is None or not step_calls)
              )
              and ep not in unsure_error_positions
              and (step_mark is None or step_mark["eid"] == link_eid)
              and not (isinstance(em_idx, int) and em_idx in emitted_steps)
              and f"pos:{ep}" not in eids
              and latencies.get(f"pos:{ep}") is None
              and not transcript_mod._is_denied_tool_error(em)
          ):
            return ep
      return None

    def _resolve_step_latencies(
        steps: list[dict[str, Any]],
        base_latencies: Mapping[str, int] | None,
        *,
        cur_inv_id: str,
        assigned_call_indices: list[int | None] | None = None,
        assigned_call_inferred: list[bool] | None = None,
        assigned_call_firm: list[bool] | None = None,
        strict_call_assignment: bool = True,
        explicit_call_num: int | None = None,
        is_post_invocation: bool = False,
        was_new_call: bool = False,
        cur_call_untimed: bool = False,
        model_output: str = "",
        model_thinking: str = "",
        model_name: str = "",
        output_truncated: bool = False,
        thinking_truncated: bool = False,
        prior_turn_fallback_only_before_user: bool = False,
        await_cur_turn_user: bool = False,
        is_pre_inv_before_append: bool = False,
        diag_out: dict[str, bool] | None = None,
        fallback_eids_out: dict[str, str] | None = None,
        prior_steps_out: set[int] | None = None,
        failed_call: int | None = None,
        settled_calls_out: set[int] | None = None,
        error_owners_out: dict[int, set[int]] | None = None,
        pending_calls: list[int] | None = None,
        earlier_reply_steps_out: set[int] | None = None,
        earlier_reply_fbs_out: list[dict[str, Any]] | None = None,
        post_error_like: bool = False,
        post_error_sig: str = "",
        post_after_tool: bool = False,
        textless_bounds: list[int] | None = None,
    ) -> tuple[dict[str, int | None], bool]:
      effective: dict[str, int | None] = {}

      def _later_own_error(
          step_pos: int, taken_fb: dict[str, Any]
      ) -> bool:
        # Whether more later messages of the batch without a call index fail
        # with the report's error than the notes and records of this turn,
        # `taken_fb` among them, whose messages are still to come can take:
        # one of them is the error of the report's own call then. Each call
        # counts once: one with a call index by its note, one without by its
        # failed record.
        n_later = 0
        later_sigs: set[str] = set()
        for ep in error_message_positions:
          if (
              ep <= step_pos
              or ep in prior_positions
              or (
                  unhooked_new_user_pos is not None
                  and ep > unhooked_new_user_pos
              )
          ):
            continue
          em_c = steps[ep].get("call_index")
          if (
              isinstance(em_c, int)
              and not isinstance(em_c, bool)
              and em_c >= 0
          ):
            continue
          em_sigs_l = _em_error_sigs(steps[ep])[1]
          if post_error_sig in em_sigs_l:
            n_later += 1
            later_sigs |= em_sigs_l
        if not n_later:
          return False
        n_takers = sum(
            1
            for ce in llm_call_errors
            if ce.get("i") == norm_cur_inv_id and ce.get("f") in later_sigs
        )
        for fb in [
            *(fb_l for fb_l in llm_fallback_latencies if fb_l is not taken_fb),
            taken_fb,
        ]:
          if (
              fb.get("i") == norm_cur_inv_id
              and fb.get("c") == -1
              and fb.get("e") is True
              and fb.get("r") is not True
              and (not fb.get("es") or fb.get("es") in later_sigs)
          ):
            n_takers += 1
        return n_later > n_takers

      def _took_failed_record(
          taken: list[dict[str, Any]], step_pos: int
      ) -> bool:
        # A step that took a failed call's record at the report of a call
        # that the hook does not name as a new one, and that does not fail
        # alike, took an earlier call's record: that report is of another
        # call, whose reply is still to come. So is one that fails with
        # another error, or alike while a later message of the batch is its
        # call's own error, as no other call can take that message.
        return bool(
            taken
            and is_post_invocation
            and not was_new_call
            and explicit_call_num is None
            and bool(taken[0].get("e"))
            and (
                not post_error_like
                or _error_sigs_differ(taken[0].get("es"), post_error_sig)
                or _later_own_error(step_pos, taken[0])
            )
        )

      def _note_earlier_reply(
          step_obj: Mapping[str, Any],
          took: bool,
          *,
          other_call: bool = False,
          fbs: Iterable[dict[str, Any]] = (),
      ) -> None:
        # A step that took the record of an earlier call at the report of a
        # new call without a call number is that earlier call's reply. So it
        # is with `other_call`, at a report of another call that the hook
        # does not name as a new one. The records `fbs` that it took are
        # that call's then.
        s_idx = step_obj.get("step_index")
        if (
            took
            and earlier_reply_steps_out is not None
            and is_post_invocation
            and (was_new_call or other_call)
            and explicit_call_num is None
            and isinstance(s_idx, int)
            and not isinstance(s_idx, bool)
        ):
          earlier_reply_steps_out.add(s_idx)
          if earlier_reply_fbs_out is not None:
            earlier_reply_fbs_out.extend(fbs)

      # Before the pass pops the records that it links.
      # A call without a model maps to "", so its steps get no model.
      for fb_rec in llm_fallback_latencies:
        rec_eid, rec_model = fb_rec.get("eid"), fb_rec.get("m")
        if state_mod._is_valid_event_id(rec_eid):
          fallback_models_by_eid[rec_eid] = (
              rec_model if isinstance(rec_model, str) else ""
          )
      norm_cur_inv_id = _norm_fb_inv(cur_inv_id)
      is_meta_only = cfg.privacy_mode == "metadata_only"
      is_cur_turn_inv = bool(
          cur_inv_id and cur_inv_id == str(st.get("invocation_id") or "")
      )
      # The pending calls of the batch's turn: `pending_calls` for the late
      # steps of a prior turn, else this turn's.
      own_pending = (
          pending_calls
          if pending_calls is not None
          else (pending_llm_call_indices if is_cur_turn_inv else None)
      )
      split = _classify_turn_steps(
          steps,
          cur_inv_id=cur_inv_id,
          is_post_invocation=is_post_invocation,
          was_new_call=was_new_call,
          prior_turn_fallback_only_before_user=(
              prior_turn_fallback_only_before_user
          ),
          await_cur_turn_user=await_cur_turn_user,
          is_pre_inv_before_append=is_pre_inv_before_append,
      )
      cur_turn_user_pos = split.cur_turn_user_pos
      unhooked_new_user_pos = split.unhooked_new_user_pos
      error_message_positions = split.error_message_positions
      awaiting_all_prior = split.awaiting_all_prior
      # A copy, as the pass over the planner steps below may take a step
      # back into this turn.
      prior_positions = set(split.prior_positions)
      if prior_steps_out is not None:
        # A late prior step is no step of this turn.
        for p_pos in split.call_free_pos:
          p_idx = steps[p_pos].get("step_index")
          if isinstance(p_idx, int) and not isinstance(p_idx, bool):
            prior_steps_out.add(p_idx)

      def _set_fb_eid(pos_key: str, fb_eid: str | None) -> None:
        if fallback_eids_out is not None and fb_eid:
          fallback_eids_out[pos_key] = fb_eid
          pos = int(pos_key.partition(":")[2])
          is_step = pos not in error_message_positions
          # A planner step of that failed call leaves a mark in the row's
          # place, for the call's message (see `_take_step_error`).
          llm_error_replies[:] = [
              {**{k: v for k, v in er.items() if k != "lat"}, "s": True}
              if er["eid"] == fb_eid
              else er
              for er in llm_error_replies
              if er["eid"] != fb_eid or is_step and er.get("d") is not True
          ]

      if split.has_cur_turn_user and is_cur_turn_inv:
        st["turn_seen_user_input"] = True
        prior_turn_pending_calls.clear()

      def _has_error_message_before(
          pos_limit: int,
          *,
          is_prior_segment: bool = False,
          target_call: int | None = None,
      ) -> bool:
        seg_floor = (
            -1
            if is_prior_segment or cur_turn_user_pos is None
            else cur_turn_user_pos
        )
        for ep in error_message_positions:
          if not (seg_floor < ep < pos_limit):
            continue
          if target_call is not None:
            em_c = steps[ep].get("call_index")
            if (
                isinstance(em_c, int)
                and not isinstance(em_c, bool)
                and em_c >= 0
                and em_c != target_call
            ):
              continue
          return True
        return False

      # This turn's calls whose note an ERROR_MESSAGE without a call index
      # took. The note shows that the call failed with that error, so the
      # message is the call's step, like one with its call index, and the
      # call drains once the batch is resolved. A reply that the message
      # matches by its text alone settles no call. The call assignment of
      # the batch gave no step the calls that the messages of this turn
      # settle. `failed_call`, the call that failed in this hook, waits for
      # its step like a pending call, and `settled_calls_out` gets each call
      # of this turn whose step an ERROR_MESSAGE is. `error_owners_out` maps
      # the step index of each such message of this turn to the calls whose
      # note or record it took, with -1 for a record of an unknown call.
      em_calls: set[int] = set()
      # The calls that this turn's planner steps hold, by their position,
      # whether by their own call index or by the call assignment. A message
      # takes no record of a call that a step ahead of it holds, as in the
      # call assignment. It takes the note of such a call, which the call
      # assignment took off the pending calls, only when it is the call that
      # failed in this hook, as a message after that call's step is the
      # call's own error, or when the message took no record and no waiting
      # call failed with its error, as it is then the error of a call that
      # left its step without draining its note.
      step_call_at: dict[int, int] = {}
      # The calls of this turn whose note a message without a call index
      # took, with that message's step index.
      em_note_calls: list[tuple[Any, Any]] = []

      def _drain_em_calls() -> None:
        if own_pending is not None and em_calls:
          own_pending[:] = [c for c in own_pending if c not in em_calls]
        if own_pending is not pending_llm_call_indices:
          return
        # Such a message is the call's step, as one with its call index is,
        # unless the record of a partial reply still waits for its step. So
        # a repeated report of the failed call notes it no more. The call of
        # this PostInvocation is left to it.
        for em_s, em_c in em_note_calls:
          if (
              not isinstance(em_c, int)
              or isinstance(em_c, bool)
              or em_c < 0
              or (is_post_invocation and em_c == explicit_call_num)
              or any(
                  fb.get("i") == norm_cur_inv_id and fb.get("c") == em_c
                  for fb in llm_fallback_latencies
              )
          ):
            continue
          emitted_planner_call_indices.add(em_c)
          if isinstance(em_s, int) and not isinstance(em_s, bool) and em_s >= 0:
            emitted_planner_step_calls.setdefault(str(em_s), em_c)

      def _find_error_reply(
          ep: int, em_sigs: set[str], **which: Any
      ) -> Mapping[str, Any] | None:
        # The hook row that gave the error of the message at `ep` as the
        # call's reply.
        if transcript_mod._is_denied_tool_error(steps[ep]):
          return None
        em_is_late = ep in prior_positions
        own_replies: list[Mapping[str, Any]] = []
        other_replies: list[Mapping[str, Any]] = []
        for er in llm_error_replies:
          if er.get("d") is not True and er.get("s") is not True:
            is_own = (er["i"] == norm_cur_inv_id) != em_is_late
            (own_replies if is_own else other_replies).append(er)
        reply = _error_reply_of(own_replies, em_sigs, **which)
        if em_is_late or st.get("turn_seen_user_input") is True:
          return reply
        # Without a USER_INPUT of this turn, as when it retries the last one,
        # the message can be a late one of the turn before.
        em_call = which.get("call")
        late_reply = _error_reply_of(other_replies, em_sigs, call=em_call)
        # The calls that failed with its error, of this turn and of others.
        alike_calls: tuple[set[Any], set[Any]] = (set(), set())
        marks = [er for er in llm_error_replies if er.get("s") is True]
        for rec in (*own_replies, *other_replies, *marks, *llm_call_errors):
          if (rec["f"] in em_sigs or rec.get("o") in em_sigs) and (
              em_call is None or rec["c"] in (em_call, -1)
          ):
            alike_calls[rec["i"] != norm_cur_inv_id].add(
                (rec["i"], rec["c"])
                if rec["c"] >= 0
                else (rec["i"], rec["eid"])
            )
        if is_post_invocation and post_error_like and post_error_sig in em_sigs:
          # The call that this report ends failed so too.
          alike_calls[0].add(
              (norm_cur_inv_id, -1 if explicit_call_num is None else explicit_call_num)
          )
        if alike_calls[1] and not alike_calls[0]:
          # Only a call of the turn before failed with its error.
          return late_reply
        if not alike_calls[1]:
          return reply if reply is not None else late_reply
        # Calls of both turns did. Nothing but the order tells whose message
        # it is, and that only when the batch has one for each of them: the
        # earlier turn's come first. Else it takes none, as it could swap the
        # rows and latencies of the two turns, and neither does a later one,
        # as it cannot be told which of them this one is of.
        alike_ems = [
            later_ep
            for later_ep in error_message_positions
            if later_ep >= ep
            and later_ep not in prior_positions
            and (unhooked_new_user_pos is None or later_ep < unhooked_new_user_pos)
            and em_sigs & _em_error_sigs(steps[later_ep])[1]
            and (em_call is None or steps[later_ep].get("call_index") in (None, em_call))
        ]
        if len(alike_ems) < sum(len(calls) for calls in alike_calls):
          unsure_error_positions.update(alike_ems)
          llm_error_replies[:] = [
              er
              for er in llm_error_replies
              if er.get("d") is True
              or not (er["f"] in em_sigs or er["o"] in em_sigs)
              or not (em_call is None or er["c"] in (em_call, -1))
          ]
          return None
        if late_reply is None:
          # It is that of the earlier turn's call, which has no row to link
          # and left a note: the next one is not.
          unsure_error_positions.add(ep)
          late_note = next(
              (
                  ce
                  for ce in llm_call_errors
                  if ce["i"] != norm_cur_inv_id
                  and ce["f"] in em_sigs
                  and em_call in (None, ce["c"])
              ),
              None,
          )
          llm_call_errors[:] = [ce for ce in llm_call_errors if ce is not late_note]
        return late_reply

      def _take_step_error(ep: int, em_sigs: set[str], call: int | None) -> bool:
        """Takes the mark of the failed call whose step came, if it is the message's.

        That step has the call's time, so the message at `ep` takes none, and
        no record, note or row of another call that failed alike. The mark is
        that of the step ahead of the message, or else the first that the
        message can be of among the rows and marks. A message that names no
        call takes none of a numbered call: a call leaves one step, so such a
        message after it is a later call's.
        """
        if not any(er.get("s") is True for er in llm_error_replies) or (
            transcript_mod._is_denied_tool_error(steps[ep])
        ):
          return False
        em_is_late = ep in prior_positions
        any_turn = not em_is_late and st.get("turn_seen_user_input") is not True
        pool = [
            er
            for er in llm_error_replies
            if er.get("d") is not True
            and (any_turn or (er["i"] == norm_cur_inv_id) != em_is_late)
        ]
        if call is None and any(er["c"] >= 0 for er in pool):
          return False
        mark: Mapping[str, Any] | None = None
        for p in range(ep - 1, -1, -1):
          p_kind = str(steps[p].get("type") or "").upper()
          if p_kind == "PLANNER_RESPONSE":
            step_eid = (fallback_eids_out or {}).get(f"pos:{p}")
            mark = next(
                (
                    er
                    for er in pool
                    if er["eid"] == step_eid
                    and (er["f"] in em_sigs or er["o"] in em_sigs)
                    and (call is None or er["c"] in (call, -1))
                ),
                None,
            )
          if p_kind in ("PLANNER_RESPONSE", "ERROR_MESSAGE", "USER_INPUT"):
            break
        if mark is None:
          mark = _error_reply_of(
              pool,
              em_sigs,
              call=call,
              named=call is not None,
              floor=(
                  -1
                  if em_is_late
                  else max(
                      _last_step_call(cur_inv_id),
                      *(c for p, c in step_call_at.items() if p < ep),
                      -1,
                  )
              ),
          )
        if mark is None or mark.get("s") is not True:
          return False
        llm_error_replies[:] = [er for er in llm_error_replies if er is not mark]
        step_error_messages[ep] = dict(mark)
        if mark["c"] >= 0:
          llm_call_errors[:] = [
              ce
              for ce in llm_call_errors
              if ce.get("c") != mark["c"]
              or ce.get("i") != mark["i"]
              or ce.get("f") not in em_sigs
          ]
          if (
              settled_calls_out is not None
              and mark["i"] == norm_cur_inv_id
              and mark.get("a") is not True
          ):
            settled_calls_out.add(mark["c"])
        em_idx = steps[ep].get("step_index")
        if (
            error_owners_out is not None
            and not em_is_late
            and isinstance(em_idx, int)
            and not isinstance(em_idx, bool)
        ):
          error_owners_out[em_idx] = {mark["c"]}
        return True

      def _link_error_reply(ep: int, reply: Mapping[str, Any]) -> None:
        # Links the message at `ep` to that row, with its latency. Its
        # record, if left, has no step to come, or only that of its thinking,
        # which takes the latency no second time.
        _set_fb_eid(f"pos:{ep}", reply["eid"])
        if reply.get("lat") is not None:
          effective[f"pos:{ep}"] = reply["lat"]
        llm_fallback_latencies[:] = [
            fb
            for fb in llm_fallback_latencies
            if fb.get("eid") != reply["eid"] or not _is_error_only_rec(fb)
        ]
        for fb in llm_fallback_latencies:
          if fb.get("eid") == reply["eid"]:
            fb["lat"] = None

      def _take_error_reply(
          ep: int, em_sigs: set[str], **which: Any
      ) -> Mapping[str, Any] | None:
        reply = _find_error_reply(ep, em_sigs, **which)
        if reply is not None:
          _link_error_reply(ep, reply)
        return reply

      def _is_partial_size_rec(fb: Mapping[str, Any]) -> bool:
        # The record of a failed call's partial reply known by its size
        # alone: an error of that size is no match for it.
        return fb.get("p") is True and (
            is_meta_only or str(fb.get("f") or "").startswith("bytes:")
        )

      def _consume_error_message(ep: int) -> None:
        if unhooked_new_user_pos is not None and ep > unhooked_new_user_pos:
          return
        em_is_prior = ep in prior_positions
        em_obj = steps[ep]
        raw_em_call = em_obj.get("call_index")
        em_err_str, em_sigs = _em_error_sigs(em_obj)
        em_names_call = (
            isinstance(raw_em_call, int)
            and not isinstance(raw_em_call, bool)
            and raw_em_call >= 0
        )
        if _take_step_error(ep, em_sigs, raw_em_call if em_names_call else None):
          return
        if em_names_call:
          em_call_notes = [
              ce
              for ce in llm_call_errors
              if ce.get("c") == raw_em_call
              and ce.get("f") in em_sigs
              and (ce.get("i") == norm_cur_inv_id) != em_is_prior
          ]
          if em_call_notes and all(ce.get("a") is True for ce in em_call_notes):
            # The message of an earlier attempt whose call another attempt
            # now runs takes that attempt's note only: it leaves the call,
            # with its records and latency, to the running attempt.
            left_note = em_call_notes[0]
            llm_call_errors[:] = [
                ce for ce in llm_call_errors if ce is not left_note
            ]
            _take_error_reply(ep, em_sigs, call=raw_em_call)
            return
          if not em_is_prior and not em_call_notes:
            # So does one of an attempt that only gave its error as its reply.
            left_reply = _find_error_reply(ep, em_sigs, call=raw_em_call)
            if left_reply is not None and left_reply.get("a") is True:
              _link_error_reply(ep, left_reply)
              return
          n_open = len(llm_fallback_latencies) + len(llm_call_errors)
          if not em_is_prior:
            # A record of the call that the message's error does not match is
            # that of its partial reply, whose step alone can still take it:
            # it is marked so, and stays, as when a message without a call
            # index took the call's note. The step comes in a later batch when
            # no step follows the message in this one: the call stays pending
            # with its latency then.
            em_reply_recs = [
                fb
                for fb in llm_fallback_latencies
                if fb.get("i") == norm_cur_inv_id
                and fb.get("c") == raw_em_call
                and not _is_error_only_rec(fb)
                and (fb.get("f") not in em_sigs or _is_partial_size_rec(fb))
            ]
            em_denied = transcript_mod._is_denied_tool_error(em_obj)
            if not em_denied:
              for fb in em_reply_recs:
                fb["r"] = True
            em_reply_open = bool(
                em_reply_recs
                and not em_denied
                and own_pending is pending_llm_call_indices
                and raw_em_call != failed_call
                and raw_em_call in own_pending
                and not any(p > ep for p, _ in split.unemitted_planners)
            )
            # A denied tool's error leaves its call pending, as in the call
            # assignment. The failed call drains with the batch, as the call
            # assignment kept it pending if it was.
            if not em_denied and not em_reply_open:
              if settled_calls_out is not None:
                settled_calls_out.add(raw_em_call)
              if raw_em_call == failed_call:
                em_calls.add(raw_em_call)
            if isinstance(base_latencies, dict) and not em_reply_open:
              base_latencies.pop(str(raw_em_call), None)
            llm_fallback_latencies[:] = [
                fb
                for fb in llm_fallback_latencies
                if not (
                    fb.get("i") == norm_cur_inv_id
                    and fb.get("c") == raw_em_call
                    and (em_denied or not any(fb is r for r in em_reply_recs))
                )
            ]
          else:
            # The message of an earlier turn takes its call's records but
            # that of its partial reply, whose step can still come in this
            # batch: that one is marked so.
            prior_kept_fbs: list[dict[str, Any]] = []
            for fb in llm_fallback_latencies:
              if fb.get("i") != norm_cur_inv_id and fb.get("c") == raw_em_call:
                if fb.get("p") is not True:
                  continue
                fb["r"] = True
              prior_kept_fbs.append(fb)
            llm_fallback_latencies[:] = prior_kept_fbs
          em_reply_named = _take_error_reply(
              ep, em_sigs, call=raw_em_call, named=True
          )
          # So does the note of that call, if it failed with this error
          # without a reply.
          llm_call_errors[:] = [
              ce
              for ce in llm_call_errors
              if ce.get("c") != raw_em_call
              or ce.get("f") not in em_sigs
              or (ce.get("i") == norm_cur_inv_id) == em_is_prior
          ]
          if (
              own_pending is not None
              and not em_is_prior
              and not transcript_mod._is_denied_tool_error(em_obj)
          ):
            # It is that call's step, and the steps come in call order, so
            # no later message is the error of an earlier call that left its
            # step: the alike notes of such calls go too. One that still
            # waits keeps its note, as the call assignment may give it a step.
            waiting = set(own_pending)
            if failed_call is not None:
              waiting.add(failed_call)
            waiting -= em_calls
            llm_call_errors[:] = [
                ce
                for ce in llm_call_errors
                if ce.get("i") != norm_cur_inv_id
                or ce.get("f") not in em_sigs
                or not _call_before(ce.get("c"), raw_em_call)
                or ce.get("c") in waiting
            ]
          if (
              error_owners_out is not None
              and explicit_call_num is None
              and post_error_like
              and post_error_sig in em_sigs
              and not em_is_prior
              and not transcript_mod._is_denied_tool_error(em_obj)
              and em_reply_named is None
              and len(llm_fallback_latencies) + len(llm_call_errors) == n_open
              and isinstance(em_obj.get("step_index"), int)
              and not isinstance(em_obj.get("step_index"), bool)
          ):
            # No earlier report gave its error, so it is the one that this
            # report, which has no call number, fails with.
            error_owners_out[em_obj["step_index"]] = set()
          if (
              em_reply_named is None
              and len(llm_fallback_latencies) + len(llm_call_errors) == n_open
              and not em_is_prior
              and not transcript_mod._is_denied_tool_error(em_obj)
          ):
            unclaimed_steps.append((ep, em_obj))
          return
        em_idxs: list[int] = []
        if em_err_str.strip():
          em_idxs, _ = _matching_fallback_indices_by_bucket(
              {"status": "ERROR", "error": em_err_str, "content": ""},
              cur_inv_id=cur_inv_id,
              require_prior_turn=em_is_prior,
              prefer_prior_turn=False,
          )
        ahead = (
            set()
            if em_is_prior
            else {c for p, c in step_call_at.items() if p < ep}
        )
        # The steps come in call order, so a message after a call's step is
        # the error of that call or of a later one: it takes no record or
        # note of an earlier call, and no later message is the error of one.
        # The alike note of each earlier call goes then, and a pending one
        # that no step ahead of it holds shows no step: it goes with its
        # records too, as when such a message took its note.
        floor = max(ahead, default=-1)
        em_idxs = [
            i
            for i in em_idxs
            if llm_fallback_latencies[i].get("c") not in ahead
            and not _call_before(llm_fallback_latencies[i].get("c"), floor)
            and not _is_partial_size_rec(llm_fallback_latencies[i])
        ]
        popped_calls: set[Any] = set()
        took_unknown = False
        took_partial = False
        if em_idxs:
          left_eids = {
              er["eid"]
              for er in llm_error_replies
              if er.get("a") is True and not em_is_prior
          }
          for d_idx in sorted(em_idxs, reverse=True):
            popped_em_fb = llm_fallback_latencies.pop(d_idx)
            if popped_em_fb.get("eid") in left_eids:
              # That of an earlier attempt, whose call another now runs.
              continue
            popped_em_c = popped_em_fb.get("c")
            popped_calls.add(popped_em_c)
            if (
                not em_is_prior
                and isinstance(base_latencies, dict)
                and isinstance(popped_em_c, int)
                and not isinstance(popped_em_c, bool)
                and popped_em_c >= 0
            ):
              base_latencies.pop(str(popped_em_c), None)
        else:
          # It takes the record of the first call without a call number that
          # failed with its error in its turn, as far as the record keeps it:
          # it is the step of one call. That of a failed call's partial reply
          # stays for that reply's step, which alone can still take it: it is
          # marked so, as when such a message took the call's note. One so
          # marked is of a call whose message came already, so this message
          # is none of its call's.
          for n_u, fb_u in enumerate(llm_fallback_latencies):
            if (
                (fb_u.get("i") == norm_cur_inv_id) != em_is_prior
                and fb_u.get("c") == -1
                and fb_u.get("e") is True
                and fb_u.get("r") is not True
                and (not fb_u.get("es") or fb_u.get("es") in em_sigs)
            ):
              took_unknown = True
              if fb_u.get("p") is True:
                # That of a call that gave only its thinking has the row of
                # its error, which the message takes below.
                took_partial = fb_u.get("er") is not True
                fb_u["r"] = True
              else:
                del llm_fallback_latencies[n_u]
              break
        # It also takes the note, in its turn, of the one call it is the step
        # of, and that call drains without its latency: a pending call's
        # first. Else, when it took no record, it is the error of a call
        # that left a step without draining its note, ahead of it or in an
        # earlier batch, so it takes that call's note.
        em_notes = [
            ce
            for ce in llm_call_errors
            if ce.get("f") in em_sigs
            and (ce.get("i") == norm_cur_inv_id) != em_is_prior
        ]
        # The notes of earlier attempts whose calls other attempts now run.
        attempt_notes = [ce for ce in em_notes if ce.get("a") is True]
        em_notes = [ce for ce in em_notes if ce.get("a") is not True]
        left_notes: list[dict[str, Any]] = []
        gone_notes: set[int] = set()
        gone: set[int] = set()
        if own_pending is not None and not em_is_prior:
          waiting = set(own_pending)
          if failed_call is not None:
            waiting.add(failed_call)
          waiting -= em_calls
          gone_notes = {
              ce.get("c") for ce in em_notes if _call_before(ce.get("c"), floor)
          }
          gone = gone_notes & (waiting - ahead)
          em_notes = [
              ce
              for ce in em_notes
              if not _call_before(ce.get("c"), floor)
              and ce.get("c") not in em_calls
          ]
          left_notes = [ce for ce in em_notes if ce.get("c") not in waiting]
          em_notes = [ce for ce in em_notes if ce.get("c") in waiting]
        drop_note = _note_taken_by_error(popped_calls, em_notes)
        if drop_note is not None:
          # It is that call's step then, so no later message is the error of
          # an earlier call: the alike notes such calls left go too.
          gone_notes.update(
              ce.get("c")
              for ce in left_notes
              if _call_before(ce.get("c"), drop_note.get("c"))
          )
        if drop_note is None and not popped_calls and not took_unknown:
          drop_note = _note_taken_by_error((), left_notes)
        attempt_note = None
        if drop_note is None and not popped_calls and not took_unknown:
          # Else it may be the message of an earlier attempt whose call
          # another attempt now runs: it takes that attempt's note, and
          # settles no call.
          attempt_note = _note_taken_by_error((), attempt_notes)
          if attempt_note is not None:
            llm_call_errors[:] = [
                ce for ce in llm_call_errors if ce is not attempt_note
            ]
        em_reply: Mapping[str, Any] | None = None
        if attempt_note is not None:
          # That attempt's row is the message's too, if it gave its error.
          left_reply = _find_error_reply(ep, em_sigs, call=attempt_note["c"])
          if left_reply is not None and left_reply.get("a") is True:
            _link_error_reply(ep, left_reply)
        elif not took_partial:
          em_reply = _take_error_reply(
              ep,
              em_sigs,
              call=drop_note.get("c") if drop_note is not None else None,
              taken=ahead,
              floor=(
                  floor
                  if em_is_prior
                  else max(floor, _last_step_call(cur_inv_id))
              ),
          )
        if (
            drop_note is None
            and em_reply is not None
            and em_reply["c"] >= 0
            and em_reply.get("a") is not True
            and not em_is_prior
        ):
          # A call whose hook gave its error as its reply only left no note.
          # The message matches that reply by its text alone, so it settles
          # no call while the turn goes on. But it came, so the call shows
          # no step once the turn stops: the row is kept, marked so, for the
          # Stop to drop the call. One that another attempt now runs is left
          # to that attempt.
          llm_error_replies.append({**em_reply, "d": True})
          if isinstance(base_latencies, dict):
            base_latencies.pop(str(em_reply["c"]), None)
        if drop_note is not None:
          llm_call_errors[:] = [
              ce for ce in llm_call_errors if ce != drop_note
          ]
          if not em_is_prior:
            drop_c = drop_note.get("c")
            # A record of its error alone has no step to come but the message.
            llm_fallback_latencies[:] = [
                fb
                for fb in llm_fallback_latencies
                if fb.get("i") != norm_cur_inv_id
                or fb.get("c") != drop_c
                or not _is_error_only_rec(fb)
            ]
            # A record of the call that is left is that of its partial reply,
            # whose step alone can still take it: it is marked so, and a Stop
            # drops it once that step can come no more.
            for fb in llm_fallback_latencies:
              if fb.get("i") == norm_cur_inv_id and fb.get("c") == drop_c:
                fb["r"] = True
            # The step of a pending call's partial reply, whose record still
            # waits, comes in a later batch when no step follows the message
            # in this one: the call stays pending with its latency then, as
            # when its own PostInvocation saw its message.
            reply_open = (
                own_pending is pending_llm_call_indices
                and drop_c != failed_call
                and drop_c in own_pending
                and not any(p > ep for p, _ in split.unemitted_planners)
                and any(
                    fb.get("i") == norm_cur_inv_id and fb.get("c") == drop_c
                    for fb in llm_fallback_latencies
                )
            )
            if not reply_open:
              em_calls.add(drop_c)
              em_note_calls.append((em_obj.get("step_index"), drop_c))
              if settled_calls_out is not None:
                settled_calls_out.add(drop_c)
              if isinstance(base_latencies, dict):
                base_latencies.pop(str(drop_c), None)
          else:
            # The message of an earlier turn takes its call's records but that
            # of its partial reply, whose step can still come in this batch:
            # that one is marked so, and the next turn's PreInvocation drops
            # it once no step took it.
            drop_c_p = drop_note.get("c")
            if (
                isinstance(drop_c_p, int)
                and not isinstance(drop_c_p, bool)
                and drop_c_p >= 0
            ):
              prior_left_fbs: list[dict[str, Any]] = []
              for fb in llm_fallback_latencies:
                if (
                    fb.get("i") == drop_note.get("i")
                    and fb.get("i") != norm_cur_inv_id
                    and fb.get("c") == drop_c_p
                ):
                  if fb.get("p") is not True:
                    continue
                  fb["r"] = True
                prior_left_fbs.append(fb)
              llm_fallback_latencies[:] = prior_left_fbs
          # A later call of the message's turn that failed alike may have
          # left this message just as well. Its note stays, as its own
          # message can still come, but is marked: a Stop that ends the turn,
          # or the next turn's PreInvocation, drops it, so that it takes no
          # alike error of the next turn.
          if em_is_prior:
            mark_inv = drop_note.get("i")
          elif own_pending is pending_llm_call_indices:
            mark_inv = norm_cur_inv_id
          else:
            mark_inv = None
          if mark_inv is not None:
            for ce in llm_call_errors:
              ce_c = ce.get("c")
              if (
                  ce.get("i") == mark_inv
                  and ce.get("f") in em_sigs
                  and isinstance(ce_c, int)
                  and not isinstance(ce_c, bool)
                  and _call_before(drop_note.get("c"), ce_c)
              ):
                ce["s"] = True
        if gone_notes:
          llm_call_errors[:] = [
              ce
              for ce in llm_call_errors
              if ce.get("i") != norm_cur_inv_id or ce.get("c") not in gone_notes
          ]
        if gone and own_pending is not None:
          llm_fallback_latencies[:] = [
              fb
              for fb in llm_fallback_latencies
              if fb.get("i") != norm_cur_inv_id or fb.get("c") not in gone
          ]
          if isinstance(base_latencies, dict):
            for gone_c in gone:
              base_latencies.pop(str(gone_c), None)
          own_pending[:] = [c for c in own_pending if c not in gone]
        if not (
            popped_calls
            or took_unknown
            or em_reply is not None
            or drop_note is not None
            or attempt_note is not None
            or em_is_prior
            or transcript_mod._is_denied_tool_error(em_obj)
        ):
          unclaimed_steps.append((ep, em_obj))
        em_step = em_obj.get("step_index")
        if (
            error_owners_out is not None
            and not em_is_prior
            and isinstance(em_step, int)
            and not isinstance(em_step, bool)
        ):
          owners = {
              c
              for c in popped_calls
              if isinstance(c, int) and not isinstance(c, bool)
          }
          if took_unknown:
            owners.add(-1)
          if em_reply is not None:
            owners.add(em_reply["c"])
          if drop_note is not None:
            owners.add(drop_note.get("c"))
          if attempt_note is not None:
            owners.add(attempt_note.get("c"))
          error_owners_out[em_step] = owners

      def _settle_prior_quota() -> None:
        claimed = split.quota_prior_pos or split.prior_em_pos
        if split.prior_phantom or (claimed and not split.quota_left):
          # The prior turn drained: its leftover records are stale now.
          prior_turn_pending_calls.clear()
          _keep_fallbacks_for_inv(llm_fallback_latencies, cur_inv_id)
          _keep_fallbacks_for_inv(llm_call_errors, cur_inv_id)
          _keep_fallbacks_for_inv(llm_error_replies, cur_inv_id)
          st["prior_turn_clean_drain"] = True
        elif claimed:
          prior_turn_pending_calls[:] = split.quota_left
          # Keep the records of the prior calls still pending only.
          llm_fallback_latencies[:] = [
              fb
              for fb in llm_fallback_latencies
              if fb.get("i") == norm_cur_inv_id
              or fb.get("c") in split.quota_left
          ]
          for call_notes in (llm_call_errors, llm_error_replies):
            call_notes[:] = [
                ce
                for ce in call_notes
                if ce.get("i") == norm_cur_inv_id
                or ce.get("c") in split.quota_left
            ]

      matched_current_post = False
      saw_unmatched_empty = False
      base_unidx = (
          base_latencies.get("_")
          if isinstance(base_latencies, Mapping)
          else None
      )
      # A new call whose start was unusable still owns the current Post's
      # latency slot, like a timed call; the slot just resolves to None.
      untimed_post = bool(
          is_post_invocation and was_new_call and cur_call_untimed
      )
      untimed_call = explicit_call_num if untimed_post else None
      has_valid_unidx = (
          isinstance(base_unidx, int)
          and not isinstance(base_unidx, bool)
          and 0 <= base_unidx <= _MAX_INT64
      ) or (untimed_post and explicit_call_num is None)
      rem_unidx_empty = (
          state_mod._sanitize_pending_unindexed_empty_calls(
              st.get("pending_unindexed_empty_calls")
          )
          if is_cur_turn_inv
          else 0
      )
      has_post_text = bool(model_output.strip() or model_thinking.strip())
      if is_cur_turn_inv and not awaiting_all_prior:
        hook_tool_steps = _tracked_tool_step_indices(
            step_tool_meta, st.get("open_tool_spans", {})
        )
        _place_tool_steps(
            t_obj["step_index"]
            for t_pos, t_obj in enumerate(steps)
            if transcript_mod.step_is_tool_step(t_obj)
            and isinstance(t_obj.get("step_index"), int)
            and not isinstance(t_obj.get("step_index"), bool)
            and t_obj["step_index"] not in hook_tool_steps
            and t_obj["step_index"] not in emitted_steps
            and (cur_turn_user_pos is None or t_pos > cur_turn_user_pos)
            and (unhooked_new_user_pos is None or t_pos < unhooked_new_user_pos)
        )
      # The report of this event or one that waits left its text fields out,
      # so its reply can be any step that no record or number accounts for.
      # Which one is told once the whole batch is known.
      wait_bounds = (
          st.get("textless_report_bounds") if rem_unidx_empty > 0 else None
      )
      wait_report = st.get("textless_report") or {}
      own_textless = is_post_invocation and textless_bounds is not None
      by_place = own_textless or (
          wait_bounds is not None and wait_report.get("e") is not True
      )
      unclaimed_steps: list[tuple[int, dict[str, Any]]] = []
      if wait_bounds is not None and not by_place and wait_bounds[1] >= 0:
        # A report that gave an empty reply waits for an empty step, one no
        # later than the first tool since. Once the steps passed that tool,
        # it comes no more: a later empty step is another call's.
        planner_idxs = [
            (p_obj.get("step_index"), _step_fallback_sig_spec(p_obj)[2])
            for _, p_obj in split.unemitted_planners
            if isinstance(p_obj.get("step_index"), int)
            and not isinstance(p_obj.get("step_index"), bool)
        ]
        if any(i > wait_bounds[1] for i, _ in planner_idxs) and not any(
            wait_bounds[0] < i <= wait_bounds[1] and not sig
            for i, sig in planner_idxs
        ):
          rem_unidx_empty = 0
          if not (is_post_invocation and was_new_call):
            has_valid_unidx = False
            if isinstance(base_latencies, dict):
              base_latencies.pop("_", None)

      def _settle_textless_reports() -> None:
        """Gives a report without text fields the one step it can be of.

        Its step is an unclaimed one between the tools that ran before the
        report and the first one since, whose hooks can name the reply's own
        step. An ERROR_MESSAGE that no report accounts for is one too, though
        it takes no latency. When as many such steps came as reports wait,
        the last is that of the last report, whose latency is kept. A step
        past that tool is a later call's. The report's step comes no more
        then, nor is it told when more steps fit, so its latency is dropped
        rather than left to a later step.

        A report that names its step, which leaves that step alone between
        the bounds, takes no other one, and the step of another model is not
        that of a report that names its model.
        """
        nonlocal rem_unidx_empty, matched_current_post, saw_unmatched_empty

        def _between(
            items: list[tuple[int, dict[str, Any]]], after: int, before: int = -1
        ) -> list[tuple[int, dict[str, Any]]]:
          out = []
          for item in items:
            idx = item[1].get("step_index")
            if (
                not isinstance(idx, int)
                or isinstance(idx, bool)
                or (idx > after and (before < 0 or idx <= before))
            ):
              out.append(item)
          return out

        def _of_model(item: tuple[int, dict[str, Any]], model: str) -> bool:
          s_model = _norm_fb_model(_step_fallback_sig_spec(item[1])[4])
          return not (s_model and model) or s_model == model

        def _take(item: tuple[int, dict[str, Any]]) -> None:
          effective[f"pos:{item[0]}"] = base_unidx
          if isinstance(base_latencies, dict):
            base_latencies.pop("_", None)

        can_take = has_valid_unidx and not any(
            fb.get("c") == -1
            and fb.get("i") == norm_cur_inv_id
            and fb.get("r") is not True
            for fb in llm_fallback_latencies
        )
        left = sorted(unclaimed_steps, key=lambda item: item[0])
        n_waiting = rem_unidx_empty
        if n_waiting:
          after, before = wait_bounds or (-1, -1)
          wait_model = _norm_fb_model(str(wait_report.get("m") or ""))
          left = _between(left, after)
          is_named = 0 <= before == after + 1
          if is_named:
            # The replies of the other reports came ahead of this step.
            n_waiting = 1
          elif n_waiting == 1:
            left = [
                item
                for item in left
                if _of_model(item, wait_model)
                or not _between([item], after, before)
            ]
          fits = _between(left, after, before)
          if (
              can_take
              and len(fits) == n_waiting
              and fits[-1][0] not in error_message_positions
              and (is_named or _of_model(fits[-1], wait_model))
              and (not is_post_invocation or post_after_tool)
          ):
            _take(fits[-1])
            if post_after_tool:
              _note_earlier_reply(fits[-1][1], True, other_call=True)
          rem_unidx_empty = max(0, n_waiting - len(left))
          if (
              not is_post_invocation
              and rem_unidx_empty == 0
              and isinstance(base_latencies, dict)
          ):
            base_latencies.pop("_", None)
          left = left[n_waiting:]
        if own_textless:
          # A message ahead of the one reply is an earlier call's. After it,
          # it can be that reply's, which then came before this report's.
          after, before = textless_bounds
          own = _between(left, after, before)
          if not 0 <= before == after + 1:
            own = [
                item for item in own if _of_model(item, _norm_fb_model(model_name))
            ]
          n_replies = sum(p not in error_message_positions for p, _ in own)
          if (
              n_replies == 1
              and own[-1][0] not in error_message_positions
              and not n_waiting
              and can_take
          ):
            _take(own[-1])
            matched_current_post = True
          elif own:
            saw_unmatched_empty = True

      unemitted_planners = split.unemitted_planners
      if not unemitted_planners:
        for ep in error_message_positions:
          _consume_error_message(ep)
        if by_place and unclaimed_steps:
          _settle_textless_reports()
          if is_cur_turn_inv:
            _keep_waiting_reports(rem_unidx_empty)
          if diag_out is not None:
            diag_out["saw_unmatched_empty"] = saw_unmatched_empty
        _settle_prior_quota()
        _drain_em_calls()
        if unhooked_new_user_pos is not None:
          llm_fallback_latencies.clear()
          llm_call_errors.clear()
          llm_error_replies.clear()
          if isinstance(base_latencies, dict):
            base_latencies.clear()
          if is_cur_turn_inv:
            st["pending_unindexed_empty_calls"] = 0
        elif is_cur_turn_inv and cur_turn_user_pos is not None:
          _keep_fallbacks_for_inv(llm_fallback_latencies, cur_inv_id)
          _keep_fallbacks_for_inv(llm_call_errors, cur_inv_id)
          _keep_fallbacks_for_inv(llm_error_replies, cur_inv_id)
        return effective, False

      last_unemitted_pos = unemitted_planners[-1][0]
      call_idx_queue = (
          list(assigned_call_indices) if assigned_call_indices is not None else None
      )
      call_inf_queue = (
          list(assigned_call_inferred)
          if assigned_call_inferred is not None
          else None
      )
      call_firm_queue = list(assigned_call_firm or ())
      # A step settled by its reply keeps its latency in a mixed batch.
      firm_pos: set[int] = set()
      planner_entries: list[
          tuple[int, dict[str, Any], int | None, bool, bool, str, bool, bool]
      ] = []
      last_pos_for_call: dict[int, int] = {}
      last_sig_for_call: dict[int, str] = {}
      last_contradicts_for_call: dict[int, bool] = {}
      remaining_count_for_call_sig: dict[tuple[int, str], int] = {}
      prior_sig_counts: dict[str, int] = {}
      rem_prior_steps = 0
      unidx_sig_counts: dict[str, int] = {}
      all_batch_sig_counts: dict[str, int] = {}
      last_unidx_sig: str = ""
      last_unidx_contradicts = False
      # The empty steps of the batch without their call's own latency, each
      # of which could be that of a call without a call number.
      empty_unmeasured_in_batch = 0
      rem_unassigned_active = 0
      has_assigned_non_explicit = False
      has_unassigned_non_explicit = False
      for step_pos, st_obj in unemitted_planners:
        raw_sc = st_obj.get("call_index")
        has_explicit_sc = (
            isinstance(raw_sc, int) and not isinstance(raw_sc, bool) and raw_sc >= 0
        )
        if has_explicit_sc:
          sc: int | None = int(raw_sc)
          sc_inferred = False
        elif call_idx_queue is not None:
          cand_c = call_idx_queue.pop(0) if call_idx_queue else None
          cand_inf = bool(call_inf_queue.pop(0)) if call_inf_queue else False
          if call_firm_queue and call_firm_queue.pop(0):
            firm_pos.add(step_pos)
          sc = (
              cand_c
              if isinstance(cand_c, int)
              and not isinstance(cand_c, bool)
              and cand_c >= 0
              else None
          )
          sc_inferred = cand_inf if sc is not None else False
        else:
          sc = None
          sc_inferred = False
        _, is_err_fb_s, sig_key_s, _, _ = _step_fallback_sig_spec(st_obj)
        applies_s = bool(
            is_post_invocation
            and (
                explicit_call_num is None
                or sc is None
                or sc == explicit_call_num
            )
        )
        contradicts_s = bool(
            applies_s
            and _planner_step_contradicts_post(
                st_obj,
                model_output=model_output,
                model_thinking=model_thinking,
                model_name=model_name,
                output_truncated=output_truncated,
                thinking_truncated=thinking_truncated,
                sanitize_mod=state_mod.sanitize_mod,
            )
        )
        planner_entries.append((
            step_pos,
            st_obj,
            sc,
            sc_inferred,
            has_explicit_sc,
            sig_key_s,
            is_err_fb_s,
            contradicts_s,
        ))
        is_after_unhooked = bool(
            unhooked_new_user_pos is not None
            and step_pos > unhooked_new_user_pos
        )
        if is_after_unhooked:
          continue
        if (
            step_pos in prior_positions
            and step_pos not in split.call_free_pos
            and step_pos == last_unemitted_pos
            and is_post_invocation
            and was_new_call
            and applies_s
            and not contradicts_s
            and (
                (
                    model_output.strip()
                    and _planner_step_text_field(st_obj).strip()
                )
                or (
                    model_thinking.strip()
                    and str(st_obj.get("thinking") or "").strip()
                )
            )
        ):
          # A step waits for this turn's USER_INPUT as a late prior step when
          # a retry of the turn's prompt brought no new USER_INPUT. The last
          # step, whose reply is that of this PostInvocation's new call, is
          # this turn's own.
          prior_positions.discard(step_pos)
        if step_pos in prior_positions:
          rem_prior_steps += 1
          if sig_key_s:
            prior_sig_counts[sig_key_s] = prior_sig_counts.get(sig_key_s, 0) + 1
          continue
        if sc is not None:
          step_call_at[step_pos] = sc
        if not sig_key_s:
          own_lat_s = (
              base_latencies.get(str(sc))
              if sc is not None and isinstance(base_latencies, Mapping)
              else None
          )
          if not (
              isinstance(own_lat_s, int)
              and not isinstance(own_lat_s, bool)
              and 0 <= own_lat_s <= _MAX_INT64
          ):
            empty_unmeasured_in_batch += 1
        if not has_explicit_sc:
          if sc is not None:
            has_assigned_non_explicit = True
          else:
            has_unassigned_non_explicit = True
        if sig_key_s:
          all_batch_sig_counts[sig_key_s] = (
              all_batch_sig_counts.get(sig_key_s, 0) + 1
          )
        if sc is not None:
          last_pos_for_call[sc] = step_pos
          last_sig_for_call[sc] = sig_key_s
          last_contradicts_for_call[sc] = contradicts_s
          cs_key = (sc, sig_key_s)
          remaining_count_for_call_sig[cs_key] = (
              remaining_count_for_call_sig.get(cs_key, 0) + 1
          )
        else:
          rem_unassigned_active += 1
          if sig_key_s:
            unidx_sig_counts[sig_key_s] = unidx_sig_counts.get(sig_key_s, 0) + 1
            if step_pos == last_unemitted_pos:
              last_unidx_sig = sig_key_s
              last_unidx_contradicts = contradicts_s

      batch_has_mixed_assignment = bool(
          not strict_call_assignment
          and has_assigned_non_explicit
          and has_unassigned_non_explicit
      )

      ambiguous_prior_sigs: set[str] = set()
      ambiguous_call_sigs: set[tuple[int, str]] = set()
      ambiguous_unidx_sigs: set[str] = set()
      def _count_active_error_claimants(*, exclude_current_post: bool) -> int:
        same_fbs = [
            fb for fb in llm_fallback_latencies if fb.get("i") == norm_cur_inv_id
        ]
        claimants = len(same_fbs)
        covered_idx = {
            fb["c"]
            for fb in same_fbs
            if isinstance(fb.get("c"), int)
            and not isinstance(fb.get("c"), bool)
            and fb["c"] >= 0
        }
        other_idx: set[int] = set()
        if isinstance(base_latencies, Mapping):
          for k_raw in base_latencies:
            if isinstance(k_raw, str) and k_raw.isdigit():
              k_int = int(k_raw)
              if k_int not in covered_idx:
                other_idx.add(k_int)
        if untimed_call is not None and untimed_call not in covered_idx:
          other_idx.add(untimed_call)
        if is_cur_turn_inv:
          for p_c in pending_llm_call_indices:
            if p_c not in covered_idx:
              other_idx.add(p_c)
          for s_raw in llm_call_start_ms:
            if isinstance(s_raw, str) and s_raw.isdigit():
              s_int = int(s_raw)
              if s_int not in covered_idx:
                other_idx.add(s_int)
        if exclude_current_post and explicit_call_num is not None:
          other_idx.discard(explicit_call_num)
        claimants += len(other_idx)
        if is_cur_turn_inv and "_" in llm_call_start_ms:
          claimants += 1
        if is_post_invocation:
          claimants += rem_unidx_empty
          if (
              not exclude_current_post
              and was_new_call
              and has_valid_unidx
              and not has_post_text
          ):
            claimants += 1
        else:
          claimants += max(rem_unidx_empty, 1 if has_valid_unidx else 0)
        return claimants

      em_cursor = 0
      batch_earlier_calls.clear()
      prev_entry: tuple[int, int | None] | None = None
      for (
          step_pos,
          st_obj,
          step_call_idx,
          step_call_inferred,
          step_has_explicit_call,
          sig_key_cur,
          is_err_fb_cur,
          contradicts_cur,
      ) in planner_entries:
        if (
            prev_entry is not None
            and prev_entry[1] is not None
            and prev_entry[0] not in prior_positions
        ):
          batch_earlier_calls.add(prev_entry[1])
        prev_entry = (step_pos, step_call_idx)
        while (
            em_cursor < len(error_message_positions)
            and error_message_positions[em_cursor] < step_pos
        ):
          _consume_error_message(error_message_positions[em_cursor])
          em_cursor += 1
        pos_key = f"pos:{step_pos}"
        after_unhooked_user = bool(
            unhooked_new_user_pos is not None
            and step_pos > unhooked_new_user_pos
        )
        applies_to_cur_post = bool(
            is_post_invocation
            and (
                explicit_call_num is None
                or step_call_idx is None
                or step_call_idx == explicit_call_num
            )
        )
        step_txt = _planner_step_text_field(st_obj)
        step_thk = str(st_obj.get("thinking") or "")
        step_is_empty = not (step_txt.strip() or step_thk.strip())

        if after_unhooked_user:
          effective[pos_key] = None
          continue

        if step_pos in prior_positions:
          cur_rem_prior = rem_prior_steps
          rem_prior_steps = max(0, rem_prior_steps - 1)
          if (
              awaiting_all_prior
              and step_call_idx is None
              and step_is_empty
              and rem_unidx_empty > 0
          ):
            rem_unidx_empty -= 1
          if not sig_key_cur:
            effective[pos_key] = None
            continue
          prior_exp = prior_sig_counts.get(sig_key_cur, 1)
          prior_sig_counts[sig_key_cur] = max(0, prior_exp - 1)
          if sig_key_cur in ambiguous_prior_sigs:
            effective[pos_key] = None
            continue
          matched_prior_idxs, _ = _matching_fallback_indices_by_bucket(
              st_obj, cur_inv_id=cur_inv_id, require_prior_turn=True
          )
          prior_err_ambig = bool(
              is_err_fb_cur
              and (
                  sum(
                      1
                      for fb in llm_fallback_latencies
                      if fb.get("i") != norm_cur_inv_id
                  )
                  > cur_rem_prior
                  or _has_error_message_before(step_pos, is_prior_segment=True)
              )
          )
          if matched_prior_idxs and (
              len(matched_prior_idxs) != prior_exp or prior_err_ambig
          ):
            ambiguous_prior_sigs.add(sig_key_cur)
            # The steps take the earliest of these records. Each other one
            # of a call still pending stays, without its latency and hook
            # link, so that the call still shows a record.
            taken = set(matched_prior_idxs[:prior_exp])
            for d_idx in sorted(matched_prior_idxs, reverse=True):
              d_fb = llm_fallback_latencies[d_idx]
              if d_idx in taken or d_fb.get("c") not in split.quota_left:
                llm_fallback_latencies.pop(d_idx)
              else:
                d_fb["lat"] = None
                d_fb.pop("eid", None)
            effective[pos_key] = None
            continue
          if matched_prior_idxs:
            matched_prior_fb = llm_fallback_latencies.pop(matched_prior_idxs[0])
            effective[pos_key] = _extract_valid_fb_lat(matched_prior_fb)
            _set_fb_eid(pos_key, _extract_valid_fb_eid(matched_prior_fb))
          else:
            effective[pos_key] = None
          continue

        if contradicts_cur:
          if step_call_idx is not None:
            if step_call_inferred or (
                batch_has_mixed_assignment
                and not step_has_explicit_call
                and step_pos not in firm_pos
            ):
              effective[pos_key] = None
              continue
            is_error_step_cc = (
                is_err_fb_cur
                or str(st_obj.get("status") or "").strip().upper()
                in ("ERROR", "INVALID")
                or bool(st_obj.get("error"))
            )
            if is_error_step_cc and _has_error_message_before(
                step_pos, is_prior_segment=False, target_call=step_call_idx
            ):
              effective[pos_key] = None
              if isinstance(base_latencies, dict):
                base_latencies.pop(str(step_call_idx), None)
              if step_call_idx == untimed_call:
                untimed_call = None
              continue
            cs_key = (step_call_idx, sig_key_cur)
            rem_for_sig = remaining_count_for_call_sig.get(cs_key, 1)
            remaining_count_for_call_sig[cs_key] = max(0, rem_for_sig - 1)
            if cs_key in ambiguous_call_sigs or not sig_key_cur:
              effective[pos_key] = None
              continue
            c_key = str(step_call_idx)
            c_lat = (
                base_latencies.get(c_key)
                if isinstance(base_latencies, Mapping)
                else None
            )
            has_valid_c_lat = (
                isinstance(c_lat, int)
                and not isinstance(c_lat, bool)
                and 0 <= c_lat <= _MAX_INT64
            ) or step_call_idx == untimed_call
            last_consumes_fresh_post = bool(
                is_post_invocation
                and was_new_call
                and applies_to_cur_post
                and has_valid_c_lat
            )
            f_cnt_contr = (
                1
                if (
                    last_consumes_fresh_post
                    and sig_key_cur == last_sig_for_call.get(step_call_idx, "")
                    and not last_contradicts_for_call.get(step_call_idx, False)
                )
                else 0
            )
            exp_fb_c = max(1, rem_for_sig - f_cnt_contr)
            matched_contr_idxs, _ = _matching_fallback_indices_by_bucket(
                st_obj,
                cur_inv_id=cur_inv_id,
                prefer_prior_turn=False,
                target_call=step_call_idx,
            )
            if matched_contr_idxs and len(matched_contr_idxs) != exp_fb_c:
              ambiguous_call_sigs.add(cs_key)
              for d_idx in sorted(matched_contr_idxs, reverse=True):
                llm_fallback_latencies.pop(d_idx)
              effective[pos_key] = None
              continue
            if matched_contr_idxs:
              matched_contr_fb = llm_fallback_latencies.pop(
                  matched_contr_idxs[0]
              )
              effective[pos_key] = _extract_valid_fb_lat(matched_contr_fb)
              _set_fb_eid(pos_key, _extract_valid_fb_eid(matched_contr_fb))
              # A step that contradicts the report is another call's reply.
              _note_earlier_reply(
                  st_obj, True, other_call=True, fbs=(matched_contr_fb,)
              )
            else:
              effective[pos_key] = None
              unclaimed_steps.append((step_pos, st_obj))
            continue

          cur_rem_unassigned = rem_unassigned_active
          rem_unassigned_active = max(0, rem_unassigned_active - 1)
          if (
              post_after_tool
              and not by_place
              and has_valid_unidx
              and step_is_empty
              and rem_unidx_empty == 1
              and empty_unmeasured_in_batch == 1
              and not any(
                  fb.get("c") == -1
                  and fb.get("i") == norm_cur_inv_id
                  and fb.get("r") is not True
                  for fb in llm_fallback_latencies
              )
          ):
            # At a report with text after a tool, its PreInvocation missed,
            # the sole empty step that waits for the latency of a call
            # without a call number is that call's, as no reply of the
            # report's call.
            effective[pos_key] = base_unidx
            if isinstance(base_latencies, dict):
              base_latencies.pop("_", None)
            has_valid_unidx = False
            rem_unidx_empty -= 1
            _note_earlier_reply(st_obj, True, other_call=True)
            continue
          if step_is_empty and rem_unidx_empty > 0 and not by_place:
            rem_unidx_empty -= 1
          if not sig_key_cur:
            effective[pos_key] = None
            unclaimed_steps.append((step_pos, st_obj))
            continue
          unidx_exp_c = unidx_sig_counts.get(sig_key_cur, 1)
          unidx_sig_counts[sig_key_cur] = max(0, unidx_exp_c - 1)
          if (
              batch_has_mixed_assignment
              and all_batch_sig_counts.get(sig_key_cur, 0) > 1
          ):
            effective[pos_key] = None
            continue
          if sig_key_cur in ambiguous_unidx_sigs:
            effective[pos_key] = None
            continue
          f_cnt_cu = (
              1
              if (
                  step_pos != last_unemitted_pos
                  and is_post_invocation
                  and (
                      (was_new_call and has_valid_unidx)
                      or has_post_text
                  )
                  and sig_key_cur == last_unidx_sig
                  and not last_unidx_contradicts
              )
              else 0
          )
          exp_fb_cu = max(1, unidx_exp_c - f_cnt_cu)
          matched_cu_idxs, _ = _matching_fallback_indices_by_bucket(
              st_obj, cur_inv_id=cur_inv_id, prefer_prior_turn=False
          )
          cu_err_ambig = False
          if is_err_fb_cur:
            cu_claimants = _count_active_error_claimants(
                exclude_current_post=True
            )
            cu_err_ambig = bool(
                cu_claimants > cur_rem_unassigned
                or _has_error_message_before(step_pos, is_prior_segment=False)
            )
          if matched_cu_idxs and (
              len(matched_cu_idxs) != exp_fb_cu or cu_err_ambig
          ):
            ambiguous_unidx_sigs.add(sig_key_cur)
            for d_idx in sorted(matched_cu_idxs, reverse=True):
              llm_fallback_latencies.pop(d_idx)
            effective[pos_key] = None
            continue
          if matched_cu_idxs:
            matched_cu_fb = llm_fallback_latencies.pop(matched_cu_idxs[0])
            effective[pos_key] = _extract_valid_fb_lat(matched_cu_fb)
            _set_fb_eid(pos_key, _extract_valid_fb_eid(matched_cu_fb))
            _note_earlier_reply(
                st_obj, True, other_call=True, fbs=(matched_cu_fb,)
            )
          else:
            effective[pos_key] = None
            unclaimed_steps.append((step_pos, st_obj))
          continue

        if step_call_idx is not None:
          if step_call_inferred or (
              batch_has_mixed_assignment
              and not step_has_explicit_call
              and step_pos not in firm_pos
          ):
            effective[pos_key] = None
            continue
          is_error_step_c = (
              is_err_fb_cur
              or str(st_obj.get("status") or "").strip().upper()
              in ("ERROR", "INVALID")
              or bool(st_obj.get("error"))
          )
          if is_error_step_c and _has_error_message_before(
              step_pos, is_prior_segment=False, target_call=step_call_idx
          ):
            effective[pos_key] = None
            if isinstance(base_latencies, dict):
              base_latencies.pop(str(step_call_idx), None)
            if step_call_idx == untimed_call:
              untimed_call = None
            continue
          cs_key = (step_call_idx, sig_key_cur)
          rem_for_sig = remaining_count_for_call_sig.get(cs_key, 1)
          remaining_count_for_call_sig[cs_key] = max(0, rem_for_sig - 1)
          if cs_key in ambiguous_call_sigs:
            effective[pos_key] = None
            continue
          c_key = str(step_call_idx)
          c_lat = (
              base_latencies.get(c_key)
              if isinstance(base_latencies, Mapping)
              else None
          )
          has_valid_c_lat = (
              isinstance(c_lat, int)
              and not isinstance(c_lat, bool)
              and 0 <= c_lat <= _MAX_INT64
          ) or step_call_idx == untimed_call
          last_consumes_fresh_post = bool(
              is_post_invocation
              and was_new_call
              and applies_to_cur_post
              and has_valid_c_lat
          )
          if step_pos < last_pos_for_call[step_call_idx]:
            matched_idxs_c = _matching_same_turn_fallback_indices(
                st_obj, cur_inv_id=cur_inv_id, target_call=step_call_idx
            )
            m_cnt = len(matched_idxs_c)
            f_cnt = (
                1
                if (
                    last_consumes_fresh_post
                    and sig_key_cur == last_sig_for_call.get(step_call_idx, "")
                    and not last_contradicts_for_call.get(step_call_idx, False)
                )
                else 0
            )
            if is_post_invocation:
              is_unambiguous_c = m_cnt >= 1 and (m_cnt + f_cnt == rem_for_sig)
            else:
              is_unambiguous_c = m_cnt >= 1 and (
                  m_cnt == rem_for_sig
                  or (m_cnt > rem_for_sig and not is_meta_only)
              )
            if is_unambiguous_c:
              matched_fb_c = llm_fallback_latencies.pop(matched_idxs_c[0])
              effective[pos_key] = _extract_valid_fb_lat(matched_fb_c)
              _set_fb_eid(pos_key, _extract_valid_fb_eid(matched_fb_c))
              if not last_consumes_fresh_post and isinstance(
                  base_latencies, dict
              ):
                base_latencies.pop(c_key, None)
            else:
              ambiguous_call_sigs.add(cs_key)
              effective[pos_key] = None
              drop_n = min(rem_for_sig, m_cnt)
              for d_idx in sorted(matched_idxs_c[:drop_n], reverse=True):
                llm_fallback_latencies.pop(d_idx)
              if not last_consumes_fresh_post and isinstance(
                  base_latencies, dict
              ):
                base_latencies.pop(c_key, None)
            continue
          if (
              step_is_empty
              and last_consumes_fresh_post
              and any(
                  fb.get("i") == norm_cur_inv_id and fb.get("c") == step_call_idx
                  for fb in llm_fallback_latencies
              )
          ):
            effective[pos_key] = None
            continue
          if (
              is_post_invocation
              and not was_new_call
              and applies_to_cur_post
          ):
            taken_r: list[dict[str, Any]] = []
            fb_matched_r, fb_lat_r, fb_eid_r = _pop_matching_fallback_latency(
                st_obj,
                cur_inv_id=cur_inv_id,
                target_call=step_call_idx,
                expected_matches=1,
                allow_fifo_staggered=False,
                popped_out=taken_r,
            )
            if fb_matched_r:
              effective[pos_key] = fb_lat_r
              _set_fb_eid(pos_key, fb_eid_r)
              if _took_failed_record(taken_r, step_pos):
                _note_earlier_reply(st_obj, True, other_call=True, fbs=taken_r)
              elif fb_lat_r is not None:
                matched_current_post = True
                if isinstance(base_latencies, dict):
                  base_latencies.pop(c_key, None)
              continue
            if has_post_text or not step_is_empty:
              effective[pos_key] = None
              continue
          if (
              last_consumes_fresh_post
              or not is_post_invocation
              or not applies_to_cur_post
          ):
            fb_matched, fb_lat, fb_eid = _pop_matching_fallback_latency(
                st_obj,
                cur_inv_id=cur_inv_id,
                target_call=step_call_idx,
                expected_matches=1,
                allow_fifo_staggered=True,
            )
            if fb_matched:
              effective[pos_key] = fb_lat
              _set_fb_eid(pos_key, fb_eid)
              if not last_consumes_fresh_post and isinstance(
                  base_latencies, dict
              ):
                base_latencies.pop(c_key, None)
              continue
          matched_post_before = matched_current_post
          if applies_to_cur_post:
            matched_current_post = True
          has_same_turn_call_fb = any(
              fb.get("i") == norm_cur_inv_id and fb.get("c") == step_call_idx
              for fb in llm_fallback_latencies
          )
          if has_same_turn_call_fb and not last_consumes_fresh_post:
            effective[pos_key] = None
            continue
          # A record without a call number waits for its step. One that is
          # open, that of a failed call's partial reply whose message came,
          # waits only for a step that fits it, and a step that this report
          # gives is none such.
          open_fits = (
              set()
              if is_post_invocation and applies_to_cur_post
              else set(
                  _matching_same_turn_fallback_indices(
                      st_obj, cur_inv_id=cur_inv_id
                  )
              )
          )
          unidx_rec_waits = any(
              fb.get("c") == -1
              and fb.get("i") == norm_cur_inv_id
              and (fb.get("r") is not True or fb_i in open_fits)
              for fb_i, fb in enumerate(llm_fallback_latencies)
          )
          if has_valid_c_lat:
            effective[pos_key] = c_lat
            if isinstance(base_latencies, dict):
              base_latencies.pop(c_key, None)
            if step_call_idx == untimed_call:
              untimed_call = None
            if last_consumes_fresh_post:
              llm_fallback_latencies[:] = [
                  fb
                  for fb in llm_fallback_latencies
                  if not (
                      fb.get("i") == norm_cur_inv_id
                      and fb.get("c") == step_call_idx
                  )
              ]
            else:
              _, _, fb_eid_sup = _pop_matching_fallback_latency(
                  st_obj,
                  cur_inv_id=cur_inv_id,
                  target_call=step_call_idx,
                  pop_on_suppress=True,
              )
              _set_fb_eid(pos_key, fb_eid_sup)
          elif (
              is_post_invocation
              and was_new_call
              and explicit_call_num is None
              and has_valid_unidx
              and step_pos == last_unemitted_pos
              and not unidx_rec_waits
              and (
                  (has_post_text and not step_is_empty)
                  or (
                      not has_post_text
                      and not by_place
                      and step_is_empty
                      and len(unemitted_planners) == 1
                      and rem_unidx_empty == 0
                  )
              )
          ):
            # A PostInvocation without a call number times the reply that
            # it takes, as for a step without a call index, though the
            # transcript gives that reply its call index, unless the record
            # of an earlier such call still waits for its step.
            effective[pos_key] = base_unidx
            if isinstance(base_latencies, dict):
              base_latencies.pop("_", None)
            has_valid_unidx = False
          elif (
              not is_post_invocation
              and not by_place
              and has_valid_unidx
              and step_pos == last_unemitted_pos
              and step_is_empty
              and rem_unidx_empty == 1
              and empty_unmeasured_in_batch == 1
              and not unidx_rec_waits
          ):
            # So does the one empty reply of such a PostInvocation that
            # comes later.
            effective[pos_key] = base_unidx
            if isinstance(base_latencies, dict):
              base_latencies.pop("_", None)
            has_valid_unidx = False
            rem_unidx_empty -= 1
          else:
            n_fb_c = len(llm_fallback_latencies)
            fb_matched_c, fb_lat_c, fb_eid_c = _pop_matching_fallback_latency(
                st_obj,
                cur_inv_id=cur_inv_id,
                target_call=step_call_idx,
                allow_fifo_staggered=(not is_post_invocation),
            )
            effective[pos_key] = fb_lat_c if fb_matched_c else None
            if fb_matched_c:
              _set_fb_eid(pos_key, fb_eid_c)
              _note_earlier_reply(
                  st_obj, len(llm_fallback_latencies) < n_fb_c
              )
              if (
                  is_post_invocation
                  and was_new_call
                  and explicit_call_num is None
              ):
                # It took the record of an earlier call without a call
                # number, so this PostInvocation's reply is still to come.
                matched_current_post = matched_post_before
            elif by_place:
              unclaimed_steps.append((step_pos, st_obj))
              if own_textless:
                matched_current_post = matched_post_before
          continue

        # Unindexed step (`step_call_idx is None`).
        cur_rem_unassigned = rem_unassigned_active
        rem_unassigned_active = max(0, rem_unassigned_active - 1)
        unidx_exp = 1
        if sig_key_cur and sig_key_cur in unidx_sig_counts:
          unidx_exp = unidx_sig_counts[sig_key_cur]
          unidx_sig_counts[sig_key_cur] = max(0, unidx_exp - 1)
        if (
            batch_has_mixed_assignment
            and sig_key_cur
            and all_batch_sig_counts.get(sig_key_cur, 0) > 1
        ):
          effective[pos_key] = None
          continue
        if sig_key_cur and sig_key_cur in ambiguous_unidx_sigs:
          effective[pos_key] = None
          continue
        unidx_exp_fb = (
            max(1, unidx_exp - 1)
            if (
                step_pos != last_unemitted_pos
                and is_post_invocation
                and was_new_call
                and has_valid_unidx
                and sig_key_cur
                and sig_key_cur == last_unidx_sig
                and not last_unidx_contradicts
            )
            else unidx_exp
        )
        skip_open_u = False
        if sig_key_cur:
          matched_idxs_u = _matching_same_turn_fallback_indices(
              st_obj, cur_inv_id=cur_inv_id
          )
          open_idxs_u = [
              i
              for i in matched_idxs_u
              if llm_fallback_latencies[i].get("r") is True
          ]
          # An open record, that of a failed call's partial reply whose
          # message came, is not that of the reply that this report gives,
          # nor of a step that the other records it matches account for,
          # beside the steps ahead with call indices that they may be of.
          rem_idx_sig = sum(
              cnt
              for (_, sk), cnt in remaining_count_for_call_sig.items()
              if sk == sig_key_cur
          )
          skip_open_u = bool(
              open_idxs_u
              and (
                  (
                      is_post_invocation
                      and was_new_call
                      and explicit_call_num is None
                      and has_valid_unidx
                      and step_pos == last_unemitted_pos
                      and has_post_text
                      and not step_is_empty
                  )
                  or len(matched_idxs_u) - len(open_idxs_u)
                  == unidx_exp_fb + rem_idx_sig
              )
          )
          if skip_open_u:
            matched_idxs_u = [
                i for i in matched_idxs_u if i not in open_idxs_u
            ]
          err_ambig_u = bool(
              is_err_fb_cur
              and (
                  _count_active_error_claimants(exclude_current_post=False)
                  > cur_rem_unassigned
                  or _has_error_message_before(step_pos, is_prior_segment=False)
              )
          )
          if matched_idxs_u and (
              len(matched_idxs_u) < unidx_exp_fb
              or (
                  len(matched_idxs_u) > 1
                  and len(matched_idxs_u) != unidx_exp_fb
              )
              or err_ambig_u
          ):
            ambiguous_unidx_sigs.add(sig_key_cur)
            for d_idx in sorted(matched_idxs_u, reverse=True):
              llm_fallback_latencies.pop(d_idx)
            if not (is_post_invocation and was_new_call):
              if isinstance(base_latencies, dict):
                base_latencies.pop("_", None)
              has_valid_unidx = False
            effective[pos_key] = None
            continue
        n_fb_u = len(llm_fallback_latencies)
        taken_u: list[dict[str, Any]] = []
        fb_matched_u, fb_lat_u, fb_eid_u = _pop_matching_fallback_latency(
            st_obj,
            cur_inv_id=cur_inv_id,
            expected_matches=unidx_exp_fb,
            skip_open=skip_open_u,
            popped_out=taken_u,
        )
        if fb_matched_u:
          effective[pos_key] = fb_lat_u
          _set_fb_eid(pos_key, fb_eid_u)
          took_failed_u = _took_failed_record(taken_u, step_pos)
          _note_earlier_reply(
              st_obj,
              len(llm_fallback_latencies) < n_fb_u,
              other_call=took_failed_u,
              fbs=taken_u,
          )
          if is_post_invocation:
            if not was_new_call and fb_lat_u is not None and not took_failed_u:
              matched_current_post = True
              if isinstance(base_latencies, dict):
                base_latencies.pop("_", None)
              has_valid_unidx = False
          continue

        # An open record waits only for a step that fits it, as above.
        open_fits_u = (
            set()
            if is_post_invocation and applies_to_cur_post
            else set(
                _matching_same_turn_fallback_indices(
                    st_obj, cur_inv_id=cur_inv_id
                )
            )
        )
        has_prior_unidx_text_fb = any(
            fb.get("c") == -1
            and fb.get("i") == norm_cur_inv_id
            and (fb.get("r") is not True or fb_i in open_fits_u)
            for fb_i, fb in enumerate(llm_fallback_latencies)
        )
        is_error_step_u = (
            str(st_obj.get("status") or "").strip().upper()
            in ("ERROR", "INVALID")
            or bool(st_obj.get("error"))
        )
        s_err_u = (
            str(st_obj.get("error") or "").strip() if is_error_step_u else ""
        )
        err_step_matches_post_u = bool(
            is_error_step_u
            and step_is_empty
            and s_err_u
            and model_output.strip()
            and _error_text_matches_output(
                s_err_u,
                model_output.strip(),
                exp_truncated=output_truncated,
                sanitize_mod=state_mod.sanitize_mod,
            )
        )
        if by_place and not (
            step_pos == last_unemitted_pos
            and has_valid_unidx
            and was_new_call
            and has_post_text
            and not step_is_empty
        ):
          effective[pos_key] = None
          unclaimed_steps.append((step_pos, st_obj))
          continue
        if step_pos == last_unemitted_pos and has_valid_unidx:
          if is_post_invocation:
            allow_post_unidx = (
                was_new_call
                and has_post_text
                and (
                    not step_is_empty
                    or (
                        err_step_matches_post_u
                        and len(unemitted_planners) == 1
                        and rem_unidx_empty == 0
                        and not has_prior_unidx_text_fb
                    )
                )
            ) or (
                not has_post_text
                and step_is_empty
                and len(unemitted_planners) == 1
                and rem_unidx_empty == 0
                and not has_prior_unidx_text_fb
            )
            if allow_post_unidx:
              effective[pos_key] = base_unidx
              if isinstance(base_latencies, dict):
                base_latencies.pop("_", None)
              has_valid_unidx = False
              matched_current_post = True
            else:
              effective[pos_key] = None
              if step_is_empty:
                if rem_unidx_empty > 0:
                  rem_unidx_empty -= 1
                else:
                  saw_unmatched_empty = True
          else:
            if (
                not has_prior_unidx_text_fb
                and step_is_empty
                and rem_unidx_empty == 1
                and empty_unmeasured_in_batch == 1
            ):
              effective[pos_key] = base_unidx
              if isinstance(base_latencies, dict):
                base_latencies.pop("_", None)
              has_valid_unidx = False
              rem_unidx_empty -= 1
            else:
              effective[pos_key] = None
              if step_is_empty:
                if rem_unidx_empty > 0:
                  rem_unidx_empty -= 1
                else:
                  saw_unmatched_empty = True
        else:
          effective[pos_key] = None
          if step_is_empty:
            if rem_unidx_empty > 0:
              rem_unidx_empty -= 1
            else:
              saw_unmatched_empty = True

      batch_earlier_calls.clear()
      while em_cursor < len(error_message_positions):
        _consume_error_message(error_message_positions[em_cursor])
        em_cursor += 1
      if by_place and unclaimed_steps:
        _settle_textless_reports()

      _settle_prior_quota()
      _drain_em_calls()

      if unhooked_new_user_pos is not None:
        llm_fallback_latencies.clear()
        llm_call_errors.clear()
        llm_error_replies.clear()
        if isinstance(base_latencies, dict):
          base_latencies.clear()
        rem_unidx_empty = 0
      elif is_cur_turn_inv and cur_turn_user_pos is not None:
        _keep_fallbacks_for_inv(llm_fallback_latencies, cur_inv_id)
        _keep_fallbacks_for_inv(llm_call_errors, cur_inv_id)
        _keep_fallbacks_for_inv(llm_error_replies, cur_inv_id)
      if is_cur_turn_inv:
        _keep_waiting_reports(rem_unidx_empty)
      if diag_out is not None:
        diag_out["saw_unmatched_empty"] = saw_unmatched_empty
      return effective, matched_current_post
    emitted_planner_call_indices: set[int] = {
        int(x)
        for x in st.get("emitted_planner_call_indices", [])
        if isinstance(x, int) and not isinstance(x, bool) and x >= 0
    }
    emitted_planner_step_calls: dict[str, int] = state_mod._sanitize_step_call_map(
        st.get("emitted_planner_step_calls")
    )
    emitted_planner_step_records: dict[str, dict[str, Any]] = (
        state_mod._sanitize_planner_step_records(
            st.get("emitted_planner_step_records"),
            privacy_mode=cfg.privacy_mode,
        )
    )
    recent_fallbacks: list[dict[str, Any]] = state_mod._sanitize_recent_fallbacks(
        st.get("recent_fallbacks")
    )
    completed_exec_calls: list[str] = state_mod._sanitize_completed_exec_calls(
        st.get("completed_exec_calls")
    )
    last_turn_completed_calls: list[dict[str, Any]] = (
        state_mod._sanitize_completed_turn_calls(
            st.get("last_turn_completed_calls")
        )
    )
    stop_retry_replies: dict[str, dict[str, Any]] = (
        state_mod._sanitize_stop_retry_replies(
            st.get("stop_retry_replies"), privacy_mode=cfg.privacy_mode
        )
    )
    stop_retry_destinations: dict[str, str] = (
        state_mod._sanitize_stop_retry_destinations(
            st.get("stop_retry_destinations")
        )
    )
    model_name = str(payload.get("modelName") or st.get("last_model") or "")
    if model_name and not disabled_by_owner:
      st["last_model"] = model_name

    if disabled_by_owner:
      pass
    elif event_name == "SessionStart":
      prev_tx_inode = int(st.get("transcript_inode") or 0)
      prev_tx_path_hash = str(st.get("transcript_path_hash") or "")
      prev_tx_offset = int(st.get("transcript_offset") or 0)
      new_steps = _tail_transcript_into_state(
          st,
          transcript_path,
          cfg.state_dir,
          state_mod=state_mod,
          transcript_mod=transcript_mod,
          privacy_mode=cfg.privacy_mode,
          env=env_map,
      )
      cur_tx_inode = int(st.get("transcript_inode") or 0)
      cur_tx_path_hash = str(st.get("transcript_path_hash") or "")
      _record_prior_transcript_path_hash(st, prev_tx_path_hash, cur_tx_path_hash)
      transcript_rotated = (
          bool(st.get("_active_cursor_reset"))
          or (prev_tx_inode > 0 and cur_tx_inode > 0 and cur_tx_inode != prev_tx_inode)
          or (
              bool(prev_tx_path_hash)
              and bool(cur_tx_path_hash)
              and cur_tx_path_hash != prev_tx_path_hash
          )
          or (prev_tx_offset > 0 and int(st.get("transcript_offset") or 0) < prev_tx_offset)
      )
      has_existing_ids = bool(
          st.get("trace_id")
          and st.get("invocation_id")
          and st.get("invocation_span_id")
      )
      session_last_user = transcript_mod.extract_user_request_text(
          str(payload.get("lastUserInput") or "")
      )
      session_last_user_hash = (
          transcript_mod.user_input_hash(session_last_user)
          if session_last_user
          else ""
      )
      active_hash = str(st.get("turn_user_hash") or "")
      awaiting_user_input = bool(st.get("turn_awaiting_user_input", False))
      preserve_live_turn = False
      if bool(st.get("turn_active", False)) and has_existing_ids:
        if awaiting_user_input:
          if not transcript_rotated:
            preserve_live_turn = True
        elif not active_hash:
          if not session_last_user_hash:
            preserve_live_turn = True
        elif not session_last_user_hash or active_hash == session_last_user_hash:
          preserve_live_turn = True
      if bool(st.get("_active_cursor_reset")) or (
          transcript_rotated and not preserve_live_turn
      ):
        emitted_steps.clear()
        emitted_planner_steps.clear()
        step_tool_meta.clear()
        pending_planner_tool_names.clear()
        st["tool_planner_floor"] = 0
        st["unplaced_tool_runs"] = 0
        st["turn_emitted_tx_count"] = 0
      if transcript_rotated and not new_steps and not preserve_live_turn:
        _snapshot_prior_turn_identity()
        awaiting_emitted_steps.clear()
        st["current_call_index"] = None
        pending_llm_call_indices.clear()
        llm_call_bounds.clear()
        _reset_turn_latency_state(clear_fallbacks=True)
        emitted_planner_call_indices.clear()
        emitted_planner_step_calls.clear()
        emitted_planner_step_records.clear()
        recent_fallbacks.clear()
        completed_exec_calls.clear()
        last_turn_completed_calls.clear()
        st["last_stopped_turn"] = {}
        st["turn_had_post_inv"] = False
        st["turn_had_tx_planner"] = False
        st["turn_emitted_tx_count"] = 0
        st["turn_transcript_rotated"] = False
      if new_steps:
        user_indices = [
            idx
            for idx, step in enumerate(new_steps)
            if _is_unemitted_user_input(step, emitted_steps)
        ]

        def _emit_segment(
            seg_steps: list[dict[str, Any]],
            *,
            inv_id: str | None,
            t_id: str | None,
            p_span: str | None,
            record_transcript_hashes: bool,
            planner_call_indices: list[int | None] | None = None,
            planner_call_inferred: list[bool] | None = None,
            track_emitted_calls: bool = False,
            planner_meta_out: list[dict[str, int | None]] | None = None,
        ) -> list[dict[str, Any]]:
          if not seg_steps:
            return []
          seg_planner_meta: list[dict[str, int | None]] = (
              planner_meta_out if planner_meta_out is not None else []
          )
          seg_fb_eids: dict[str, str] = {}
          seg_prior_steps: set[int] = set()
          seg_eff_latencies, _ = (
              _resolve_planner_step_latencies(
                  seg_steps,
                  llm_call_latencies,
                  cur_inv_id=str(inv_id or ""),
                  assigned_call_indices=planner_call_indices,
                  assigned_call_inferred=planner_call_inferred,
                  strict_call_assignment=False,
                  prior_turn_fallback_only_before_user=True,
                  fallback_eids_out=seg_fb_eids,
                  prior_steps_out=seg_prior_steps,
              )
              if track_emitted_calls
              else ({}, False)
          )
          seg_rows = transcript_mod.steps_to_rows(
              seg_steps,
              cfg,
              conversation_id,
              invocation_id=inv_id,
              trace_id=t_id,
              parent_span_id=p_span,
              emitted_steps=emitted_steps,
              emitted_planner_steps=emitted_planner_steps,
              pending_user_input_hashes=pending_hook_user_hashes,
              transcript_emitted_user_hashes=(
                  transcript_emitted_user_hashes
                  if record_transcript_hashes
                  else None
              ),
              step_tool_meta=step_tool_meta,
              pending_planner_tool_names=pending_planner_tool_names,
              planner_call_indices=planner_call_indices,
              planner_call_inferred=planner_call_inferred,
              planner_call_latencies=(
                  seg_eff_latencies if track_emitted_calls else None
              ),
              planner_fallback_event_ids=(
                  seg_fb_eids if track_emitted_calls else None
              ),
              planner_fallback_models=fallback_models_by_eid,
              planner_failed_positions=failed_step_positions,
              emitted_planner_meta=seg_planner_meta,
              hook_context=payload,
          )
          _drop_prior_step_meta(seg_planner_meta, seg_prior_steps)
          if track_emitted_calls:
            _record_emitted_planner_calls(
                seg_rows,
                emitted_planner_call_indices,
                emitted_planner_step_calls,
                emitted_planner_meta=seg_planner_meta,
            )
            _record_completed_turn_calls(
                seg_steps,
                seg_planner_meta,
                last_turn_completed_calls,
                privacy_mode=cfg.privacy_mode,
                sanitize_mod=state_mod.sanitize_mod,
                fallback_model=model_name,
                execution_id=str(
                    extra_1p.get("execution_id") or st.get("turn_execution_id") or ""
                ),
                invocation_id=str(inv_id or ""),
                user_hash=str(st.get("turn_user_hash") or ""),
                user_hash_fn=transcript_mod.user_input_hash,
                step_records=emitted_planner_step_records,
            )
            _record_completed_exec_calls(
                completed_exec_calls,
                inv_id,
                str(extra_1p.get("execution_id") or st.get("turn_execution_id") or ""),
                seg_planner_meta,
            )
            if any(not m.get("is_error") for m in seg_planner_meta):
              st["turn_had_tx_planner"] = True
            if seg_planner_meta:
              st["turn_emitted_tx_count"] = _advance_turn_tx_floor(
                  int(st.get("turn_emitted_tx_count") or 0),
                  seg_planner_meta,
              )
          return seg_rows

        def _emit_backlog_turn(
            seg_steps: list[dict[str, Any]],
            *,
            preserve_turn_user_hash: str = "",
        ) -> None:
          seg_inv_num = _alloc_invocation_num(st)
          seg_trace = schema_mod.deterministic_span(
              f"agy:trace:{conversation_id}:{seg_inv_num}", chars=32
          )
          seg_inv_id = state_mod.normalize_inv_id(
              f"{conversation_id}:inv-{seg_inv_num}"
          )
          seg_span = schema_mod.deterministic_span(
              f"agy:invspan:{conversation_id}:{seg_inv_num}", chars=16
          )
          if not preserve_live_turn:
            _snapshot_prior_turn_identity(
                completed_steps=() if preserve_turn_user_hash else seg_steps
            )
            _clear_reply_text(st)
            _update_last_assistant_from_steps(
                st, seg_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
            )
            st["invocation_num"] = seg_inv_num
            st["trace_id"] = seg_trace
            st["invocation_id"] = seg_inv_id
            st["invocation_span_id"] = seg_span
            st["invocation_start_ms"] = 0
            st["turn_active"] = False
            st["turn_awaiting_user_input"] = False
            awaiting_emitted_steps.clear()
            st["turn_preseeded"] = False
            st["turn_preseed_textless"] = False
            st["turn_preseed_user_step_index"] = None
            st["backlog_post_inv_seen"] = False
            st["turn_user_hash"] = preserve_turn_user_hash
            st["turn_execution_id"] = ""
            st["turn_execution_num"] = None
            st["fallback_seq"] = 0
            st["current_call_index"] = None
            pending_llm_call_indices.clear()
            llm_call_bounds.clear()
            _reset_turn_latency_state(clear_fallbacks=True)
            emitted_planner_call_indices.clear()
            emitted_planner_step_calls.clear()
            emitted_planner_step_records.clear()
            transcript_emitted_user_hashes.clear()
            stop_retry_replies.clear()
            stop_retry_destinations.clear()
            last_turn_completed_calls.clear()
            st["last_stopped_turn"] = {}
            st["turn_had_post_inv"] = False
            st["turn_had_tx_planner"] = False
            st["turn_emitted_tx_count"] = 0
            st["turn_transcript_rotated"] = False
          backlog_meta: list[dict[str, int | None]] = []
          rows.extend(
              _emit_segment(
                  seg_steps,
                  inv_id=seg_inv_id,
                  t_id=seg_trace,
                  p_span=seg_span,
                  record_transcript_hashes=False,
                  planner_call_indices=[],
                  planner_meta_out=backlog_meta,
              )
          )
          if not preserve_live_turn:
            _record_completed_turn_calls(
                seg_steps,
                backlog_meta,
                last_turn_completed_calls,
                privacy_mode=cfg.privacy_mode,
                sanitize_mod=state_mod.sanitize_mod,
                fallback_model=model_name,
                execution_id="",
                invocation_id=seg_inv_id,
                user_hash=preserve_turn_user_hash,
                user_hash_fn=transcript_mod.user_input_hash,
                step_records=emitted_planner_step_records,
            )
            if any(not m.get("is_error") for m in backlog_meta):
              st["turn_had_tx_planner"] = True
            if backlog_meta:
              st["turn_emitted_tx_count"] = _advance_turn_tx_floor(
                  int(st.get("turn_emitted_tx_count") or 0),
                  backlog_meta,
              )

        if not user_indices:
          if transcript_rotated:
            repeats_live_prompt = bool(
                preserve_live_turn
                and active_hash
                and (
                    not session_last_user_hash
                    or session_last_user_hash == active_hash
                )
                and _steps_repeat_prompt_hash(
                    new_steps, active_hash, transcript_mod
                )
            )
            matches_live_rotated_turn = repeats_live_prompt or (
                preserve_live_turn
                and _rotated_steps_match_live_turn(
                    new_steps,
                    state=st,
                    emitted_steps=emitted_steps,
                    pending_llm_call_indices=pending_llm_call_indices,
                    emitted_planner_call_indices=emitted_planner_call_indices,
                    step_tool_meta=step_tool_meta,
                    open_tool_spans=st.get("open_tool_spans", {}),
                )
            )
            if matches_live_rotated_turn:
              _update_last_assistant_from_steps(
                  st, new_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
              )
              seg_call_inferred: list[bool] = []
              seg_call_indices = (
                  _assign_planner_calls(
                      new_steps,
                      pending_llm_call_indices,
                      cur_inv_id=str(st["invocation_id"]),
                      prior_turn_fallback_only_before_user=True,
                      emitted_steps=emitted_steps,
                      emitted_planner_call_indices=emitted_planner_call_indices,
                      inferred_out=seg_call_inferred,
                  )
                  if has_existing_ids
                  else []
              )
              seg_rows = _emit_segment(
                  new_steps,
                  inv_id=str(st["invocation_id"]) if has_existing_ids else None,
                  t_id=str(st["trace_id"]) if has_existing_ids else None,
                  p_span=str(st["invocation_span_id"]) if has_existing_ids else None,
                  record_transcript_hashes=False,
                  planner_call_indices=seg_call_indices,
                  planner_call_inferred=seg_call_inferred,
                  track_emitted_calls=has_existing_ids,
              )
              rows.extend(seg_rows)
            elif preserve_live_turn:
              awaiting_emitted_steps.clear()
              _emit_backlog_turn(new_steps)
            else:
              _snapshot_prior_turn_identity(completed_steps=new_steps)
              awaiting_emitted_steps.clear()
              st["current_call_index"] = None
              pending_llm_call_indices.clear()
              llm_call_bounds.clear()
              _reset_turn_latency_state(clear_fallbacks=True)
              emitted_planner_call_indices.clear()
              emitted_planner_step_calls.clear()
              emitted_planner_step_records.clear()
              recent_fallbacks.clear()
              completed_exec_calls.clear()
              last_turn_completed_calls.clear()
              st["last_stopped_turn"] = {}
              st["turn_had_post_inv"] = False
              st["turn_had_tx_planner"] = False
              st["turn_emitted_tx_count"] = 0
              st["turn_transcript_rotated"] = False
              _update_last_assistant_from_steps(
                  st, new_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
              )
              seg_rows = _emit_segment(
                  new_steps,
                  inv_id=str(st["invocation_id"]) if has_existing_ids else None,
                  t_id=str(st["trace_id"]) if has_existing_ids else None,
                  p_span=str(st["invocation_span_id"]) if has_existing_ids else None,
                  record_transcript_hashes=False,
                  planner_call_indices=[],
                  track_emitted_calls=has_existing_ids,
              )
              if not has_existing_ids and seg_rows:
                st["invocation_num"] = max(int(st.get("invocation_num") or 0), 1)
                st["max_invocation_num"] = max(
                    int(st.get("max_invocation_num") or 0), st["invocation_num"]
                )
              if any(
                  r.get("event_type") in ("LLM_RESPONSE", "USER_MESSAGE_RECEIVED")
                  for r in seg_rows
              ):
                st["last_stopped_turn"] = {}
              rows.extend(seg_rows)
          else:
            _update_last_assistant_from_steps(
                st, new_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
            )
            seg_call_inferred = []
            seg_call_indices = (
                _assign_planner_calls(
                    new_steps,
                    pending_llm_call_indices,
                    cur_inv_id=str(st["invocation_id"]),
                    prior_turn_fallback_only_before_user=True,
                    emitted_steps=emitted_steps,
                    emitted_planner_call_indices=emitted_planner_call_indices,
                    strict_ambiguous=not bool(st.get("turn_active", False)),
                    inferred_out=seg_call_inferred,
                )
                if has_existing_ids
                else []
            )
            prev_emitted_before_seg = set(emitted_steps)
            seg_rows = _emit_segment(
                new_steps,
                inv_id=str(st["invocation_id"]) if has_existing_ids else None,
                t_id=str(st["trace_id"]) if has_existing_ids else None,
                p_span=str(st["invocation_span_id"]) if has_existing_ids else None,
                record_transcript_hashes=False,
                planner_call_indices=seg_call_indices,
                planner_call_inferred=seg_call_inferred,
                track_emitted_calls=has_existing_ids,
            )
            if has_existing_ids and bool(st.get("turn_awaiting_user_input", False)):
              awaiting_emitted_steps.update(
                  x for x in (emitted_steps - prev_emitted_before_seg) if x >= 0
              )
            if not has_existing_ids and seg_rows:
              st["invocation_num"] = max(int(st.get("invocation_num") or 0), 1)
              st["max_invocation_num"] = max(
                  int(st.get("max_invocation_num") or 0), st["invocation_num"]
              )
            if any(
                r.get("event_type") in ("LLM_RESPONSE", "USER_MESSAGE_RECEIVED")
                for r in seg_rows
            ):
              st["last_stopped_turn"] = {}
            rows.extend(seg_rows)
        else:
          if transcript_rotated and not preserve_live_turn:
            _snapshot_prior_turn_identity()
            st["current_call_index"] = None
            pending_llm_call_indices.clear()
            llm_call_bounds.clear()
            _reset_turn_latency_state(clear_fallbacks=True)
            emitted_planner_call_indices.clear()
            emitted_planner_step_calls.clear()
            emitted_planner_step_records.clear()
            recent_fallbacks.clear()
            completed_exec_calls.clear()
            last_turn_completed_calls.clear()
            st["last_stopped_turn"] = {}
            st["turn_had_post_inv"] = False
            st["turn_had_tx_planner"] = False
            st["turn_emitted_tx_count"] = 0
            st["turn_transcript_rotated"] = False
          first_u = user_indices[0]
          last_u = user_indices[-1]
          had_prefix_rows = False
          tracked_tool_steps = _tracked_tool_step_indices(
              step_tool_meta, st.get("open_tool_spans", {})
          )
          # 1. Flush trailing steps before the first USER_INPUT under prior turn
          #    IDs (if any) without forcing them onto the newly pre-seeded turn.
          if first_u > 0:
            prefix_steps = new_steps[:first_u]
            prefix_matches_live_rot = bool(
                transcript_rotated
                and preserve_live_turn
                and _rotated_steps_match_live_turn(
                    prefix_steps,
                    state=st,
                    emitted_steps=emitted_steps,
                    pending_llm_call_indices=pending_llm_call_indices,
                    emitted_planner_call_indices=emitted_planner_call_indices,
                    step_tool_meta=step_tool_meta,
                    open_tool_spans=st.get("open_tool_spans", {}),
                )
            )
            if transcript_rotated and preserve_live_turn and not prefix_matches_live_rot:
              _emit_backlog_turn(prefix_steps)
            else:
              _update_last_assistant_from_steps(
                  st, prefix_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
              )
              prefix_call_inferred: list[bool] = []
              prefix_call_indices = (
                  _assign_planner_calls(
                      prefix_steps,
                      pending_llm_call_indices,
                      cur_inv_id=str(st["invocation_id"]),
                      prior_turn_fallback_only_before_user=True,
                      emitted_steps=emitted_steps,
                      emitted_planner_call_indices=emitted_planner_call_indices,
                      strict_ambiguous=not bool(st.get("turn_active", False)),
                      inferred_out=prefix_call_inferred,
                  )
                  if has_existing_ids and (not transcript_rotated or prefix_matches_live_rot)
                  else []
              )
              prev_emitted_before_prefix = set(emitted_steps)
              prefix_rows = _emit_segment(
                  prefix_steps,
                  inv_id=str(st["invocation_id"]) if has_existing_ids else None,
                  t_id=str(st["trace_id"]) if has_existing_ids else None,
                  p_span=str(st["invocation_span_id"]) if has_existing_ids else None,
                  record_transcript_hashes=False,
                  planner_call_indices=prefix_call_indices,
                  planner_call_inferred=prefix_call_inferred,
                  track_emitted_calls=has_existing_ids,
              )
              if (
                  has_existing_ids
                  and awaiting_user_input
                  and not transcript_rotated
                  and not tracked_tool_steps
              ):
                awaiting_emitted_steps.update(
                    x
                    for x in (emitted_steps - prev_emitted_before_prefix)
                    if x >= 0
                )
              if not has_existing_ids and prefix_rows:
                st["invocation_num"] = max(int(st.get("invocation_num") or 0), 1)
                st["max_invocation_num"] = max(
                    int(st.get("max_invocation_num") or 0), st["invocation_num"]
                )
              rows.extend(prefix_rows)
              had_prefix_rows = bool(prefix_rows)
              if (
                  not awaiting_user_input
                  and active_hash not in pending_hook_user_hashes
                  and not transcript_rotated
                  and had_prefix_rows
              ):
                preserve_live_turn = False

          # 2. Emit earlier USER_INPUT turns in the backlog batch under their
          #    own deterministic per-turn IDs (or under the matching prior
          #    hook turn's IDs when it is a late flush of a hook-emitted prompt).
          for seg_start, seg_end in zip(user_indices[:-1], user_indices[1:]):
            seg_steps = new_steps[seg_start:seg_end]
            seg_u_text = transcript_mod.extract_user_request_text(
                str(seg_steps[0].get("content") or "")
            )
            seg_u_hash = (
                transcript_mod.user_input_hash(seg_u_text) if seg_u_text else ""
            )
            if (
                has_existing_ids
                and seg_u_hash
                and seg_u_hash in pending_hook_user_hashes
            ):
              seg_t_id, seg_inv_id, seg_span = _pop_pending_hook_turn_ids(
                  pending_hook_turns, seg_u_hash, conversation_id, st
              )
              is_current_inv = seg_inv_id == st.get("invocation_id")
              _update_last_assistant_from_steps(
                  st, seg_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
              )
              seg_call_inferred = []
              seg_call_indices = (
                  _assign_planner_calls(
                      seg_steps,
                      pending_llm_call_indices,
                      cur_inv_id=str(seg_inv_id or ""),
                      prior_turn_fallback_only_before_user=True,
                      emitted_steps=emitted_steps,
                      emitted_planner_call_indices=emitted_planner_call_indices,
                      inferred_out=seg_call_inferred,
                  )
                  if is_current_inv
                  else []
              )
              rows.extend(
                  _emit_segment(
                      seg_steps,
                      inv_id=seg_inv_id,
                      t_id=seg_t_id,
                      p_span=seg_span,
                      record_transcript_hashes=False,
                      planner_call_indices=seg_call_indices,
                      planner_call_inferred=seg_call_inferred,
                      track_emitted_calls=is_current_inv,
                  )
              )
              if is_current_inv:
                preserve_live_turn = False
            elif (
                preserve_live_turn
                and awaiting_user_input
                and has_existing_ids
                and tracked_tool_steps
                and any(
                    transcript_mod.step_is_tool_step(s)
                    and isinstance(s.get("step_index"), int)
                    and not isinstance(s.get("step_index"), bool)
                    and s.get("step_index") in tracked_tool_steps
                    for s in seg_steps[1:]
                )
            ):
              st["turn_user_hash"] = seg_u_hash
              st["turn_awaiting_user_input"] = False
              awaiting_user_input = False
              awaiting_emitted_steps.clear()
              _update_last_assistant_from_steps(
                  st, seg_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
              )
              seg_call_inferred = []
              seg_call_indices = _assign_planner_calls(
                  seg_steps,
                  pending_llm_call_indices,
                  cur_inv_id=str(st["invocation_id"]),
                  prior_turn_fallback_only_before_user=True,
                  emitted_steps=emitted_steps,
                  emitted_planner_call_indices=emitted_planner_call_indices,
                  inferred_out=seg_call_inferred,
              )
              rows.extend(
                  _emit_segment(
                      seg_steps,
                      inv_id=str(st["invocation_id"]),
                      t_id=str(st["trace_id"]),
                      p_span=str(st["invocation_span_id"]),
                      record_transcript_hashes=False,
                      planner_call_indices=seg_call_indices,
                      planner_call_inferred=seg_call_inferred,
                      track_emitted_calls=True,
                  )
              )
              preserve_live_turn = False
            else:
              _emit_backlog_turn(seg_steps)

          # 3. Inspect the final USER_INPUT slice: only pre-seed if it is the
          #    live turn starting now.
          live_steps = new_steps[last_u:]
          live_step_idx = state_mod._sanitize_step_index(
              live_steps[0].get("step_index")
          )
          final_u_text = transcript_mod.extract_user_request_text(
              str(live_steps[0].get("content") or "")
          )
          final_u_hash = (
              transcript_mod.user_input_hash(final_u_text) if final_u_text else ""
          )
          is_late_prior_hook_flush = (
              bool(final_u_hash)
              and final_u_hash in pending_hook_user_hashes
              and has_existing_ids
          )
          has_live_tool_step = any(
              transcript_mod.step_is_tool_step(s) for s in live_steps[1:]
          )
          if (
              preserve_live_turn
              and awaiting_user_input
              and not is_late_prior_hook_flush
              and (
                  (
                      live_step_idx is not None
                      and bool(tracked_tool_steps)
                      and live_step_idx > max(tracked_tool_steps)
                  )
                  or (
                      live_step_idx is not None
                      and bool(awaiting_emitted_steps)
                      and live_step_idx > max(awaiting_emitted_steps)
                  )
                  or (
                      not tracked_tool_steps
                      and not has_live_tool_step
                      and (len(user_indices) > 1 or had_prefix_rows)
                  )
              )
          ):
            preserve_live_turn = False
            awaiting_user_input = False
          if (
              preserve_live_turn
              and not awaiting_user_input
              and not is_late_prior_hook_flush
              and (
                  not active_hash
                  or active_hash not in pending_hook_user_hashes
              )
              and not transcript_rotated
              and (
                  (
                      live_step_idx is not None
                      and bool(emitted_steps)
                      and live_step_idx > max(emitted_steps)
                  )
                  or (
                      bool(final_u_hash)
                      and final_u_hash != active_hash
                      and _is_live_turn_candidate(
                          live_steps,
                          session_last_user_hash,
                          pending_hook_user_hashes,
                          transcript_mod,
                      )
                  )
              )
          ):
            preserve_live_turn = False
          if is_late_prior_hook_flush:
            late_t_id, late_inv_id, late_span = _pop_pending_hook_turn_ids(
                pending_hook_turns, final_u_hash, conversation_id, st
            )
            is_current_inv = late_inv_id == st.get("invocation_id")
            _update_last_assistant_from_steps(
                st, live_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
            )
            late_call_inferred: list[bool] = []
            late_call_indices = (
                _assign_planner_calls(
                    live_steps,
                    pending_llm_call_indices,
                    cur_inv_id=str(late_inv_id or ""),
                    prior_turn_fallback_only_before_user=True,
                    emitted_steps=emitted_steps,
                    emitted_planner_call_indices=emitted_planner_call_indices,
                    inferred_out=late_call_inferred,
                )
                if is_current_inv
                else []
            )
            rows.extend(
                _emit_segment(
                    live_steps,
                    inv_id=late_inv_id,
                    t_id=late_t_id,
                    p_span=late_span,
                    record_transcript_hashes=False,
                    planner_call_indices=late_call_indices,
                    planner_call_inferred=late_call_inferred,
                    track_emitted_calls=is_current_inv,
                )
            )
          elif (
              preserve_live_turn
              and awaiting_user_input
              and bool(st.get("turn_active", False))
              and not active_hash
              and has_existing_ids
              and _is_live_turn_candidate(
                  live_steps,
                  session_last_user_hash,
                  pending_hook_user_hashes,
                  transcript_mod,
                  step_tool_meta=step_tool_meta,
                  open_tool_spans=st.get("open_tool_spans", {}),
                  emitted_steps=emitted_steps,
              )
          ):
            st["turn_user_hash"] = final_u_hash
            st["turn_awaiting_user_input"] = False
            awaiting_emitted_steps.clear()
            _update_last_assistant_from_steps(
                st, live_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
            )
            live_call_inferred: list[bool] = []
            live_call_indices = _assign_planner_calls(
                live_steps,
                pending_llm_call_indices,
                cur_inv_id=str(st["invocation_id"]),
                prior_turn_fallback_only_before_user=True,
                emitted_steps=emitted_steps,
                emitted_planner_call_indices=emitted_planner_call_indices,
                inferred_out=live_call_inferred,
            )
            rows.extend(
                _emit_segment(
                    live_steps,
                    inv_id=str(st["invocation_id"]),
                    t_id=str(st["trace_id"]),
                    p_span=str(st["invocation_span_id"]),
                    record_transcript_hashes=False,
                    planner_call_indices=live_call_indices,
                    planner_call_inferred=live_call_inferred,
                    track_emitted_calls=True,
                )
            )
          elif (
              transcript_rotated
              and preserve_live_turn
              and active_hash
              and final_u_hash == active_hash
              and (
                  not session_last_user_hash
                  or session_last_user_hash == active_hash
              )
              and has_existing_ids
          ):
            if live_step_idx is not None:
              emitted_steps.add(live_step_idx)
            tail_live_steps = live_steps[1:]
            _update_last_assistant_from_steps(
                st,
                tail_live_steps,
                state_mod=state_mod,
                privacy_mode=cfg.privacy_mode,
            )
            live_call_indices = _assign_planner_calls(
                tail_live_steps,
                pending_llm_call_indices,
                cur_inv_id=str(st["invocation_id"]),
                prior_turn_fallback_only_before_user=True,
                emitted_steps=emitted_steps,
                emitted_planner_call_indices=emitted_planner_call_indices,
            )
            rows.extend(
                _emit_segment(
                    tail_live_steps,
                    inv_id=str(st["invocation_id"]),
                    t_id=str(st["trace_id"]),
                    p_span=str(st["invocation_span_id"]),
                    record_transcript_hashes=False,
                    planner_call_indices=live_call_indices,
                    track_emitted_calls=True,
                )
            )
          elif (
              not preserve_live_turn
              and _is_live_turn_candidate(
                  live_steps,
                  session_last_user_hash,
                  pending_hook_user_hashes,
                  transcript_mod,
              )
          ):
            _snapshot_prior_turn_identity()
            _clear_reply_text(st)
            stop_retry_replies.clear()
            stop_retry_destinations.clear()
            last_turn_completed_calls.clear()
            st["last_stopped_turn"] = {}
            st["turn_had_post_inv"] = False
            st["turn_had_tx_planner"] = False
            st["turn_emitted_tx_count"] = 0
            st["turn_transcript_rotated"] = bool(transcript_rotated)
            pre_inv_num = _alloc_invocation_num(st)
            st["invocation_num"] = pre_inv_num
            st["trace_id"] = uuid.uuid4().hex
            st["invocation_id"] = state_mod.normalize_inv_id(
                f"{conversation_id}:inv-{pre_inv_num}"
            )
            st["invocation_span_id"] = uuid.uuid4().hex[:16]
            st["invocation_start_ms"] = now_ms
            st["turn_active"] = False
            st["turn_awaiting_user_input"] = False
            awaiting_emitted_steps.clear()
            st["turn_preseeded"] = True
            st["turn_preseed_user_step_index"] = live_step_idx
            st["turn_preseed_textless"] = bool(
                not final_u_hash
                and (live_steps[0].get("media") or live_step_idx is not None)
            )
            st["backlog_post_inv_seen"] = False
            st["turn_user_hash"] = final_u_hash
            st["turn_execution_id"] = ""
            st["turn_execution_num"] = None
            st["fallback_seq"] = 0
            st["current_call_index"] = None
            st["pre_inv_step_baseline"] = max(
                (max(emitted_planner_steps) + 1) if emitted_planner_steps else 0,
                (live_step_idx + 1) if live_step_idx is not None else 0,
            )
            pending_llm_call_indices.clear()
            llm_call_bounds.clear()
            _reset_turn_latency_state(clear_fallbacks=True)
            emitted_planner_call_indices.clear()
            emitted_planner_step_calls.clear()
            emitted_planner_step_records.clear()
            transcript_emitted_user_hashes.clear()
            _update_last_assistant_from_steps(
                st, live_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
            )
            rows.extend(
                _emit_segment(
                    live_steps,
                    inv_id=st["invocation_id"],
                    t_id=st["trace_id"],
                    p_span=st["invocation_span_id"],
                    record_transcript_hashes=True,
                    planner_call_indices=[],
                    track_emitted_calls=True,
                )
            )
          else:
            # Preserve the last segment's prompt hash alongside its turn IDs
            # when it could still be continued (e.g. a force_continue hook
            # after a non-tool PLANNER_RESPONSE), unless SessionStart already
            # saw a different prompt or a pending hook turn owns this hash.
            preserve_hash = (
                final_u_hash
                if (
                    final_u_hash
                    and final_u_hash not in pending_hook_user_hashes
                    and not preserve_live_turn
                    and (
                        not session_last_user_hash
                        or final_u_hash == session_last_user_hash
                    )
                )
                else ""
            )
            _emit_backlog_turn(live_steps, preserve_turn_user_hash=preserve_hash)
      session_meta: dict[str, Any] = {}
      if cwd:
        session_meta["cwd"] = cwd
      if workspace_paths:
        session_meta["workspace_paths"] = workspace_paths
      if model_name:
        session_meta["model_name"] = model_name
      if cfg.record_hostname:
        try:
          session_meta["host_name"] = socket.gethostname()
        except OSError:
          pass
      rows.append(
          schema_mod.make_row(
              event_type="STATE_DELTA",
              session_id=conversation_id,
              span_id=uuid.uuid4().hex[:16],
              content={"session_start": True},
              attributes={"session_metadata": session_meta, **extra_1p},
              status="OK",
              cfg=cfg,
          )
      )
      st["session_started"] = True

    elif event_name == "PreInvocation":
      _release_held_report()
      raw_mc = payload.get("invocationNum")
      model_call_num = (
          raw_mc
          if (
              isinstance(raw_mc, int)
              and not isinstance(raw_mc, bool)
              and raw_mc >= 0
          )
          else None
      )
      last_user = transcript_mod.extract_user_request_text(
          str(payload.get("lastUserInput") or "")
      )
      uhash = transcript_mod.user_input_hash(last_user) if last_user else ""
      raw_init_steps = payload.get("initialNumSteps")
      explicit_initial_num_steps = (
          raw_init_steps
          if isinstance(raw_init_steps, int)
          and not isinstance(raw_init_steps, bool)
          and raw_init_steps >= 0
          else None
      )
      initial_num_steps = explicit_initial_num_steps or 0

      has_active_ids = bool(
          st.get("trace_id")
          and st.get("invocation_id")
          and st.get("invocation_span_id")
      )

      pre_init_path = str(st.get("transcript_path") or "")
      pre_init_path_hash = str(st.get("transcript_path_hash") or "")
      pre_init_offset = int(st.get("transcript_offset") or 0)
      pre_init_inode = int(st.get("transcript_inode") or 0)
      preseed_hash = str(st.get("turn_user_hash") or "")
      if (
          not preseed_hash
          and bool(st.get("turn_preseeded", False))
          and transcript_emitted_user_hashes
      ):
        preseed_hash = str(transcript_emitted_user_hashes[-1] or "")
      prompt_matches_preseed = bool(
          preseed_hash and uhash and uhash == preseed_hash
      )
      pretailed_steps: list[dict[str, Any]] | None = None
      preseed_step_idx = state_mod._sanitize_step_index(
          st.get("turn_preseed_user_step_index")
      )
      is_textless_preseed_adopt = False
      if (
          not prompt_matches_preseed
          and bool(st.get("turn_preseeded", False))
          and has_active_ids
          and not bool(st.get("turn_active", False))
          and not preseed_hash
          and not uhash
          and bool(st.get("turn_preseed_textless", False))
          and (model_call_num is None or model_call_num == 0)
          and (
              preseed_step_idx is None
              or (
                  preseed_step_idx in emitted_steps
                  and (
                      explicit_initial_num_steps is None
                      or explicit_initial_num_steps >= preseed_step_idx + 1
                  )
              )
          )
      ):
        pretailed_steps = _tail_transcript_into_state(
            st,
            transcript_path,
            cfg.state_dir,
            state_mod=state_mod,
            transcript_mod=transcript_mod,
            privacy_mode=cfg.privacy_mode,
            env=env_map,
        )
        eff_preseed_emitted = (
            set() if bool(st.get("_active_cursor_reset")) else emitted_steps
        )
        has_new_user_input = any(
            _is_unemitted_user_input(s, eff_preseed_emitted)
            for s in pretailed_steps
        )
        if not has_new_user_input:
          is_textless_preseed_adopt = True
      is_adopt_preseeded = (
          bool(st.get("turn_preseeded", False))
          and has_active_ids
          and not bool(st.get("turn_active", False))
          and (prompt_matches_preseed or is_textless_preseed_adopt)
      )
      cur_pre_exec_id = str(extra_1p.get("execution_id") or "")[:128]
      prev_pre_exec_id = str(st.get("turn_execution_id") or "")[:128]
      raw_pre_exec_num = payload.get("executionNum")
      cur_pre_exec_num: int | None = (
          raw_pre_exec_num
          if isinstance(raw_pre_exec_num, int)
          and not isinstance(raw_pre_exec_num, bool)
          and 0 <= raw_pre_exec_num <= _MAX_INT64
          else None
      )
      raw_prev_exec_num = st.get("turn_execution_num")
      prev_pre_exec_num: int | None = (
          raw_prev_exec_num
          if isinstance(raw_prev_exec_num, int)
          and not isinstance(raw_prev_exec_num, bool)
          and 0 <= raw_prev_exec_num <= _MAX_INT64
          else None
      )
      old_call0_start = llm_call_start_ms.get("0")
      is_fresh_dup_call0_candidate = (
          not is_adopt_preseeded
          and bool(st.get("turn_active", False))
          and has_active_ids
          and model_call_num == 0
          and not bool(st.get("turn_had_post_inv", False))
          and not bool(st.get("turn_had_tx_planner", False))
          and isinstance(old_call0_start, int)
          and not isinstance(old_call0_start, bool)
          and 0 < old_call0_start <= now_ms
          and (now_ms - old_call0_start) <= _MAX_DUP_PRE_INVOCATION_AGE_MS
          and bool(cur_pre_exec_id)
          and cur_pre_exec_id == prev_pre_exec_id
          and not (
              cur_pre_exec_num is not None
              and prev_pre_exec_num is not None
              and cur_pre_exec_num != prev_pre_exec_num
          )
          and (not uhash or not preseed_hash or uhash == preseed_hash)
      )
      is_fresh_dup_call0 = False
      if is_fresh_dup_call0_candidate:
        pretailed_steps = _tail_transcript_into_state(
            st,
            transcript_path,
            cfg.state_dir,
            state_mod=state_mod,
            transcript_mod=transcript_mod,
            privacy_mode=cfg.privacy_mode,
            env=env_map,
        )
        dup_rotated = bool(
            st.get("_active_cursor_reset")
        ) or _transcript_cursor_rotated(
            pre_init_path,
            pre_init_path_hash,
            pre_init_offset,
            pre_init_inode,
            st,
        )
        eff_dup_emitted = set() if dup_rotated else emitted_steps
        has_new_turn_signal_dup = any(
            _is_unemitted_user_input(s, eff_dup_emitted)
            or str(s.get("type") or "").upper()
            in ("PLANNER_RESPONSE", "ERROR_MESSAGE")
            for s in pretailed_steps
        )
        if not dup_rotated and not has_new_turn_signal_dup:
          is_fresh_dup_call0 = True
      is_continuation = (
          not is_adopt_preseeded
          and bool(st.get("turn_active", False))
          and has_active_ids
          and (
              (model_call_num is not None and model_call_num > 0)
              or is_fresh_dup_call0
          )
      )
      is_adopt_backlog_continuation = False
      if (
          not is_adopt_preseeded
          and not is_continuation
          and not bool(st.get("turn_active", False))
          and not bool(st.get("turn_preseeded", False))
          and has_active_ids
          and model_call_num is not None
          and model_call_num > 0
          and bool(preseed_hash)
          and prompt_matches_preseed
      ):
        pretailed_steps = _tail_transcript_into_state(
            st,
            transcript_path,
            cfg.state_dir,
            state_mod=state_mod,
            transcript_mod=transcript_mod,
            privacy_mode=cfg.privacy_mode,
            env=env_map,
        )
        eff_backlog_emitted = (
            set() if bool(st.get("_active_cursor_reset")) else emitted_steps
        )
        has_new_user_input = any(
            _is_unemitted_user_input(s, eff_backlog_emitted)
            for s in pretailed_steps
        )
        has_continuation_evidence = (not has_new_user_input) and (
            bool(st.get("backlog_post_inv_seen", False))
            or bool(pretailed_steps)
        )
        if has_continuation_evidence:
          is_adopt_backlog_continuation = True

      if is_continuation:
        trace_id = str(st["trace_id"])
        inv_id = str(st["invocation_id"])
        inv_span = str(st["invocation_span_id"])

        if pretailed_steps is not None:
          pre_cont_path = pre_init_path
          pre_cont_hash = pre_init_path_hash
          pre_cont_off = pre_init_offset
          pre_cont_ino = pre_init_inode
          new_steps = pretailed_steps
        else:
          pre_cont_path = str(st.get("transcript_path") or "")
          pre_cont_hash = str(st.get("transcript_path_hash") or "")
          pre_cont_off = int(st.get("transcript_offset") or 0)
          pre_cont_ino = int(st.get("transcript_inode") or 0)
          new_steps = _tail_transcript_into_state(
              st,
              transcript_path,
              cfg.state_dir,
              state_mod=state_mod,
              transcript_mod=transcript_mod,
              privacy_mode=cfg.privacy_mode,
              env=env_map,
          )
        pre_reconciled_meta: list[dict[str, int | None]] = []
        if bool(st.get("_active_cursor_reset")):
          emitted_steps.clear()
          emitted_planner_steps.clear()
          step_tool_meta.clear()
          pending_planner_tool_names.clear()
          st["turn_emitted_tx_count"] = 0
          st["turn_transcript_rotated"] = True
          _prune_fallback_latencies_for_rotation(inv_id)
          st["pending_unindexed_empty_calls"] = 0
          st["unindexed_post_latched"] = False
          st["tool_since_last_post"] = False
          st["tool_planner_floor"] = 0
          st["unplaced_tool_runs"] = 0
          st["turn_seen_user_input"] = False
          pre_reconciled_meta = _reconcile_active_cursor_reset_steps(
              new_steps,
              inv_id,
              active_call_num=model_call_num,
              active_is_pre_inv=True,
          )
        elif _transcript_cursor_rotated(
            pre_cont_path, pre_cont_hash, pre_cont_off, pre_cont_ino, st
        ):
          _clear_per_file_step_tracking(inv_id)
          st["pre_inv_step_baseline"] = 0
          st["turn_transcript_rotated"] = True
          _prune_fallback_latencies_for_rotation(inv_id)
          st["pending_unindexed_empty_calls"] = 0
          st["unindexed_post_latched"] = False
          st["tool_since_last_post"] = False
          st["turn_seen_user_input"] = False
        _record_prior_transcript_path_hash(
            st, pre_init_path_hash, str(st.get("transcript_path_hash") or "")
        )
        _update_last_assistant_from_steps(
            st, new_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
        )
        pre_planner_meta: list[dict[str, int | None]] = []
        # A retry of a call that an earlier attempt of another model or
        # execution began: that attempt's steps name the call by its index
        # only, and its report may still come.
        pre_left_call = (
            model_call_num
            if model_call_num is not None
            and _start_of_other_attempt(
                str(model_call_num),
                state_mod.normalize_model_tag(payload.get("modelName")),
                cur_pre_exec_id,
                cur_pre_exec_num,
            )
            else None
        )
        pre_left_exec = str(
            (llm_call_identity.get(str(model_call_num)) or {}).get("x") or ""
        )
        pre_prev_step_calls = dict(emitted_planner_step_calls)
        pre_prev_call_indices = set(emitted_planner_call_indices)
        pre_prev_exec_keys = set(completed_exec_calls)
        if new_steps:
          prev_emitted_before_pre = set(emitted_steps)
          pre_call_inferred: list[bool] = []
          pre_call_indices = _assign_planner_calls(
              new_steps,
              pending_llm_call_indices,
              cur_inv_id=inv_id,
              prior_turn_fallback_only_before_user=True,
              await_cur_turn_user=True,
              confirm_after_errors=True,
              emitted_steps=emitted_steps,
              emitted_planner_call_indices=emitted_planner_call_indices,
              inferred_out=pre_call_inferred,
          )
          pre_fb_eids: dict[str, str] = {}
          pre_prior_steps: set[int] = set()
          pre_eff_latencies, _ = _resolve_planner_step_latencies(
              new_steps,
              llm_call_latencies,
              cur_inv_id=inv_id,
              assigned_call_indices=pre_call_indices,
              assigned_call_inferred=pre_call_inferred,
              strict_call_assignment=False,
              prior_turn_fallback_only_before_user=True,
              await_cur_turn_user=True,
              fallback_eids_out=pre_fb_eids,
              prior_steps_out=pre_prior_steps,
          )
          emitted_pre_rows = transcript_mod.steps_to_rows(
              new_steps,
              cfg,
              conversation_id,
              invocation_id=inv_id,
              trace_id=trace_id,
              parent_span_id=inv_span,
              emitted_steps=emitted_steps,
              emitted_planner_steps=emitted_planner_steps,
              pending_user_input_hashes=pending_hook_user_hashes,
              transcript_emitted_user_hashes=transcript_emitted_user_hashes,
              step_tool_meta=step_tool_meta,
              pending_planner_tool_names=pending_planner_tool_names,
              planner_call_indices=pre_call_indices,
              planner_call_inferred=pre_call_inferred,
              planner_call_latencies=pre_eff_latencies,
              planner_fallback_event_ids=pre_fb_eids,
              planner_fallback_models=fallback_models_by_eid,
              planner_failed_positions=failed_step_positions,
              emitted_planner_meta=pre_planner_meta,
              hook_context=payload,
          )
          _drop_prior_step_meta(pre_planner_meta, pre_prior_steps)
          _record_emitted_planner_calls(
              emitted_pre_rows,
              emitted_planner_call_indices,
              emitted_planner_step_calls,
              emitted_planner_meta=pre_planner_meta,
          )
          _record_completed_turn_calls(
              new_steps,
              pre_planner_meta,
              last_turn_completed_calls,
              privacy_mode=cfg.privacy_mode,
              sanitize_mod=state_mod.sanitize_mod,
              fallback_model=model_name,
              execution_id=str(
                  extra_1p.get("execution_id") or st.get("turn_execution_id") or ""
              ),
              invocation_id=inv_id,
              user_hash=str(st.get("turn_user_hash") or ""),
              user_hash_fn=transcript_mod.user_input_hash,
              step_records=emitted_planner_step_records,
          )
          _record_completed_exec_calls(
              completed_exec_calls,
              inv_id,
              str(extra_1p.get("execution_id") or st.get("turn_execution_id") or ""),
              pre_planner_meta,
          )
          if any(not m.get("is_error") for m in pre_planner_meta):
            st["turn_had_tx_planner"] = True
          if any(
              r.get("event_type") == "USER_MESSAGE_RECEIVED"
              for r in emitted_pre_rows
          ):
            st["turn_awaiting_user_input"] = False
            awaiting_emitted_steps.clear()
          elif bool(st.get("turn_awaiting_user_input", False)):
            awaiting_emitted_steps.update(
                x for x in (emitted_steps - prev_emitted_before_pre) if x >= 0
            )
          rows.extend(emitted_pre_rows)
        if pre_left_call is not None:
          # The call is not complete before the retry reports it, and its
          # message or reply in the batch is the earlier attempt's step: it
          # leaves the call's index to the retry. The attempt's own report,
          # if it still comes, reports no call.
          for meta in pre_planner_meta:
            s_key = str(meta.get("step_index"))
            if (
                emitted_planner_step_calls.get(s_key) == pre_left_call
                and pre_prev_step_calls.get(s_key) != pre_left_call
            ):
              del emitted_planner_step_calls[s_key]
          if (
              pre_left_call not in pre_prev_call_indices
              and pre_left_call not in emitted_planner_step_calls.values()
          ):
            emitted_planner_call_indices.discard(pre_left_call)
          pre_exec_str = str(
              extra_1p.get("execution_id") or st.get("turn_execution_id") or ""
          )
          left_keys = {f"{inv_id}|{pre_exec_str}:{pre_left_call}"}
          if (
              pre_left_exec
              and cur_pre_exec_id
              and cur_pre_exec_id != pre_left_exec
          ):
            # A retry in another execution completed none of the steps that
            # came before it.
            left_keys.add(f"{inv_id}|{pre_exec_str}:*")
          completed_exec_calls[:] = [
              k
              for k in completed_exec_calls
              if k in pre_prev_exec_keys or k not in left_keys
          ]
        pre_combined_meta = _merge_planner_meta_in_transcript_order(
            pre_reconciled_meta, pre_planner_meta
        )
        if pre_combined_meta:
          st["turn_emitted_tx_count"] = _advance_turn_tx_floor(
              int(st.get("turn_emitted_tx_count") or 0),
              pre_combined_meta,
              max_call_floor=_current_call_floor_cap(st, model_call_num),
              err_call_floor=_err_call_floor_cap(inv_id, model_call_num),
          )
          if (
              not pending_llm_call_indices
              and int(st.get("pending_unindexed_empty_calls") or 0) == 0
              and not any(
                  fb.get("i") == _norm_fb_inv(inv_id)
                  for fb in llm_fallback_latencies
              )
          ):
            st["turn_post_undrained"] = False
        st["backlog_post_inv_seen"] = False
        if model_call_num is not None:
          st["current_call_index"] = model_call_num
          _record_llm_call_bound(
              llm_call_bounds,
              model_call_num,
              min_step=explicit_initial_num_steps,
          )
        _record_llm_call_start(
            model_call_num,
            model=state_mod.normalize_model_tag(payload.get("modelName")),
            exec_id=cur_pre_exec_id,
            exec_num=cur_pre_exec_num,
        )
      else:
        prev_active_inv_id_pre = ""
        is_same_active_unindexed_turn = False
        is_unanswered_prompt_retry = False
        retiring_call_unanswered = False
        # The identity of the pending start of a first call, or of a call
        # without a call number, whose place this call takes: that of the
        # attempt it retries, or of a call of a turn whose Stop was lost.
        prior_start_identity: dict[str, Any] = {}
        retries_failed_call_0 = False
        call_num_key = -1 if model_call_num is None else model_call_num
        # Whether the active turn has a reply, as far as the hooks tell.
        had_reply_pre = bool(
            st.get("turn_had_post_inv", False)
            or st.get("turn_had_tx_planner", False)
        )
        # Whether the prompt that this hook is the first one to name can be the
        # active turn's own, whose call then goes on after one that replied.
        may_name_active_turn_prompt = bool(
            st.get("turn_active", False)
            and model_call_num is None
            and uhash
            and not preseed_hash
            and had_reply_pre
        )
        active_turn_last_step = max(
            _last_tool_step(), max(emitted_planner_steps, default=-1)
        )
        if is_adopt_preseeded or is_adopt_backlog_continuation:
          prior_completed_for_backlog: list[dict[str, Any]] = []
          prior_llm_call_latencies: dict[str, int] = {}
          prior_pending_llm_call_indices: list[int] = []
          prior_llm_call_bounds: dict[str, dict[str, Any]] = {}
          prior_emitted_planner_call_indices: set[int] = set()
          inv_num = int(st.get("invocation_num") or 1)
          trace_id = str(st["trace_id"])
          inv_id = str(st["invocation_id"])
          inv_span = str(st["invocation_span_id"])
          if is_adopt_preseeded:
            st["turn_seen_user_input"] = True
        else:
          prev_active_inv_id_pre = str(st.get("invocation_id") or "")
          was_turn_active_pre = bool(st.get("turn_active", False))
          is_same_active_unindexed_turn = (
              was_turn_active_pre
              and model_call_num is None
              and (not uhash or uhash == preseed_hash)
          )
          # Whether the active turn's first call got no reply and left
          # nothing to drain, as far as the hooks tell.
          norm_prev_active_pre = _norm_fb_inv(prev_active_inv_id_pre)
          retiring_call_unanswered = bool(
              was_turn_active_pre
              and model_call_num == 0
              and not bool(st.get("turn_had_post_inv", False))
              and not bool(st.get("turn_had_tx_planner", False))
              and not pending_llm_call_indices
              and not prior_turn_pending_calls
              and int(st.get("pending_unindexed_empty_calls") or 0) == 0
              and not any(
                  fb.get("i") == norm_prev_active_pre
                  for fb in llm_fallback_latencies
              )
              and not any(
                  ce.get("i") == norm_prev_active_pre for ce in llm_call_errors
              )
          )
          # A first call that starts that turn's prompt over then retries
          # the prompt, which the turn received once already, also when the
          # turn was itself such a retry: the prompt's USER_INPUT, if one
          # comes, is the only one, so this turn does not wait for another.
          # A reply step of the turn in the transcript undoes this below.
          is_unanswered_prompt_retry = bool(
              retiring_call_unanswered and prompt_matches_preseed
          )
          _snapshot_prior_turn_identity()
          if (
              bool(st.get("turn_preseeded", False))
              and preseed_hash
              and preseed_hash in transcript_emitted_user_hashes
          ):
            transcript_emitted_user_hashes.remove(preseed_hash)
          inv_num = _alloc_invocation_num(st)
          trace_id = uuid.uuid4().hex
          inv_id = state_mod.normalize_inv_id(f"{conversation_id}:inv-{inv_num}")
          inv_span = uuid.uuid4().hex[:16]
          st["fallback_seq"] = 0
          st["current_call_index"] = None
          prior_llm_call_latencies = dict(llm_call_latencies)
          prior_pending_llm_call_indices = list(pending_llm_call_indices)
          prior_llm_call_bounds = dict(llm_call_bounds)
          prior_emitted_planner_call_indices = set(emitted_planner_call_indices)
          prior_start_key = "_" if model_call_num is None else str(model_call_num)
          if prior_start_key in llm_call_start_ms:
            prior_start_identity = dict(
                llm_call_identity.get(prior_start_key) or {}
            )
          pending_llm_call_indices.clear()
          llm_call_bounds.clear()
          llm_call_start_ms.clear()
          llm_call_identity.clear()
          if (
              is_same_active_unindexed_turn
              and st.get("tool_since_last_post") is not True
              and not bool(st.get("turn_had_tx_planner", False))
          ):
            # The turn's call 0 reported last, with its number, and failed: a
            # call that starts without one next retries it, and is call 0 too.
            for attempt in llm_call_attempts:
              if (
                  attempt["c"] == 0
                  and attempt.get("e")
                  and attempt.get("p") is not True
              ):
                attempt["c"] = -1
                retries_failed_call_0 = True
          llm_call_attempts[:] = [
              a for a in llm_call_attempts if a["c"] == call_num_key
          ]
          llm_call_latencies.clear()
          st["unindexed_post_latched"] = False
          st["tool_since_last_post"] = False
          st["tool_planner_floor"] = 0
          st["unplaced_tool_runs"] = 0
          st["turn_post_undrained"] = False
          st["prior_turn_clean_drain"] = False
          prior_turn_pending_calls.clear()
          if not is_same_active_unindexed_turn:
            st["pending_unindexed_empty_calls"] = 0
            st["turn_seen_user_input"] = False
          emitted_planner_call_indices.clear()
          emitted_planner_step_calls.clear()
          emitted_planner_step_records.clear()
          stop_retry_replies.clear()
          stop_retry_destinations.clear()
          # Retain prior-turn exec-tagged entries for cross-turn retry
          # disambiguation when a new turn's PreInvocation omits executionId,
          # while snapshotting all completed calls for undrained prior-step
          # deduplication during this transition.
          prior_completed_for_backlog = list(last_turn_completed_calls)
          last_turn_completed_calls[:] = [
              c for c in last_turn_completed_calls if c.get("x") and c.get("i")
          ]

        st["invocation_num"] = inv_num
        st["trace_id"] = trace_id
        st["invocation_id"] = inv_id
        st["invocation_span_id"] = inv_span
        st["invocation_start_ms"] = now_ms
        st["turn_active"] = True
        st["turn_awaiting_user_input"] = False
        awaiting_emitted_steps.clear()
        st["turn_preseeded"] = False
        st["turn_preseed_textless"] = False
        st["turn_preseed_user_step_index"] = None
        st["backlog_post_inv_seen"] = False
        st["turn_user_hash"] = (
            (uhash or preseed_hash) if is_adopt_backlog_continuation else uhash
        )
        st["turn_execution_id"] = str(extra_1p.get("execution_id") or "")[:128]
        st["turn_execution_num"] = cur_pre_exec_num
        prev_stopped_for_backlog = (
            dict(st.get("last_stopped_turn"))
            if not (is_adopt_preseeded or is_adopt_backlog_continuation)
            and isinstance(st.get("last_stopped_turn"), Mapping)
            else {}
        )
        if not (is_adopt_preseeded or is_adopt_backlog_continuation):
          st["last_stopped_turn"] = {}
          st["turn_had_post_inv"] = False
          st["turn_had_tx_planner"] = False
          st["turn_emitted_tx_count"] = 0
          st["turn_transcript_rotated"] = False
          _clear_reply_text(st)

        # Keep unconsumed pending_hook_user_hashes bounded rather than wiping
        # them so a prior turn's late-read USER_INPUT line is still
        # deduplicated, while consume-once pairing allows repeated identical
        # prompts across turns.
        turn_emitted_user_hashes: set[str] = set()

        if is_adopt_preseeded:
          prior_turn_planner_floor = int(st.get("pre_inv_step_baseline") or 0)
        else:
          prior_turn_planner_floor = (
              (max(emitted_planner_steps) + 1) if emitted_planner_steps else 0
          )
        if pretailed_steps is not None:
          pre_prev_inode = pre_init_inode
          pre_prev_path_hash = pre_init_path_hash
          pre_prev_offset = pre_init_offset
          new_steps = pretailed_steps
        else:
          pre_prev_inode = int(st.get("transcript_inode") or 0)
          pre_prev_path_hash = str(st.get("transcript_path_hash") or "")
          pre_prev_offset = int(st.get("transcript_offset") or 0)
          new_steps = _tail_transcript_into_state(
              st,
              transcript_path,
              cfg.state_dir,
              state_mod=state_mod,
              transcript_mod=transcript_mod,
              privacy_mode=cfg.privacy_mode,
              env=env_map,
          )
        pre_cur_inode = int(st.get("transcript_inode") or 0)
        pre_cur_path_hash = str(st.get("transcript_path_hash") or "")
        _record_prior_transcript_path_hash(st, pre_init_path_hash, pre_cur_path_hash)
        _record_prior_transcript_path_hash(st, pre_prev_path_hash, pre_cur_path_hash)
        pre_rotated = (
            bool(st.get("_active_cursor_reset"))
            or (pre_prev_inode > 0 and pre_cur_inode > 0 and pre_cur_inode != pre_prev_inode)
            or (
                bool(pre_prev_path_hash)
                and bool(pre_cur_path_hash)
                and pre_cur_path_hash != pre_prev_path_hash
            )
            or (pre_prev_offset > 0 and int(st.get("transcript_offset") or 0) < pre_prev_offset)
        )
        if pre_rotated:
          was_turn_seen_user_pre = bool(st.get("turn_seen_user_input", False))
          recent_fallbacks.clear()
          if is_same_active_unindexed_turn and prev_active_inv_id_pre:
            _prune_fallback_latencies_for_rotation(prev_active_inv_id_pre)
            st["turn_seen_user_input"] = was_turn_seen_user_pre
          else:
            llm_fallback_latencies.clear()
            llm_call_errors.clear()
            llm_error_replies.clear()
            st["turn_seen_user_input"] = False
          st["pending_unindexed_empty_calls"] = 0
          st["unindexed_post_latched"] = False
          st["tool_since_last_post"] = False
          st["tool_planner_floor"] = 0
          st["unplaced_tool_runs"] = 0
          st["turn_post_undrained"] = False
          st["prior_turn_clean_drain"] = False
          emitted_steps.clear()
          emitted_planner_steps.clear()
          emitted_planner_step_calls.clear()
          emitted_planner_step_records.clear()
          step_tool_meta.clear()
          pending_planner_tool_names.clear()
          prior_turn_planner_floor = 0
          st["turn_emitted_tx_count"] = 0
          st["turn_transcript_rotated"] = True
        else:
          drained_floor = 0
          if prev_stopped_for_backlog and new_steps:
            new_steps, drained_floor = _split_and_emit_undrained_prior_steps(
                new_steps,
                prev_stopped_for_backlog,
                cur_path_hash=pre_cur_path_hash,
                split_if_no_user=True,
                allow_missing_tx=True,
                extra_completed_calls=prior_completed_for_backlog,
                prior_call_latencies=prior_llm_call_latencies,
                prior_pending_calls=prior_pending_llm_call_indices,
                prior_call_bounds=prior_llm_call_bounds,
                prior_emitted_calls=prior_emitted_planner_call_indices,
            )
            prior_turn_planner_floor = max(prior_turn_planner_floor, drained_floor)
          # The split removes drained calls from the prior pending list.
          if (
              prev_stopped_for_backlog
              and not prior_pending_llm_call_indices
              and not any(
                  fb.get("i") != _norm_fb_inv(inv_id)
                  for fb in llm_fallback_latencies
              )
          ):
            if prev_stopped_for_backlog.get("up") is False or (
                prev_stopped_for_backlog.get("ca") is True and drained_floor > 0
            ):
              st["prior_turn_clean_drain"] = True
          if prev_stopped_for_backlog.get("ca") is True:
            prior_turn_pending_calls[:] = prior_pending_llm_call_indices
            prior_turn_cut_calls[:] = [
                c
                for c in prev_stopped_for_backlog.get("cx") or []
                if c in prior_turn_pending_calls
            ]
        # A turn whose Stop was lost and one whose prompt is told late look
        # alike, unless the step of a new prompt is there.
        if may_name_active_turn_prompt and any(
            _is_unemitted_user_input(s, emitted_steps)
            and (
                _s_idx := state_mod._sanitize_step_index(s.get("step_index"))
            ) is not None
            and _s_idx > active_turn_last_step
            for s in new_steps
        ):
          may_name_active_turn_prompt = False
        has_new_turn_user_in_pre = False
        if is_same_active_unindexed_turn:
          for s in new_steps:
            if not _is_unemitted_user_input(s, emitted_steps):
              continue
            s_u_norm = transcript_mod.extract_user_request_text(
                str(s.get("content") or "")
            )
            s_u_hash = (
                transcript_mod.user_input_hash(s_u_norm) if s_u_norm else ""
            )
            if s_u_hash and s_u_hash in pending_hook_user_hashes:
              continue
            has_new_turn_user_in_pre = True
            break
          if has_new_turn_user_in_pre:
            st["pending_unindexed_empty_calls"] = 0
            st["turn_seen_user_input"] = False
            if pre_rotated:
              llm_fallback_latencies.clear()
              llm_call_errors.clear()
              llm_error_replies.clear()
          elif prev_active_inv_id_pre:
            norm_prev_pre = _norm_fb_inv(prev_active_inv_id_pre)
            norm_new_pre = _norm_fb_inv(inv_id)
            for fb in (*llm_fallback_latencies, *llm_error_replies):
              if (
                  fb.get("c") == -1
                  and fb.get("i") == norm_prev_pre
              ):
                fb["i"] = norm_new_pre
            if not pre_rotated:
              # The turn goes on, and so do its calls: those whose steps it
              # emitted keep them, so that a later call's step can take the
              # turn's record without a call number (see
              # `_matching_fallback_indices_by_bucket`).
              emitted_planner_call_indices.update(
                  prior_emitted_planner_call_indices
              )
        if retiring_call_unanswered and not pre_rotated:
          # A reply step of the active turn's call, ahead of any new
          # USER_INPUT in this batch while its PostInvocation was lost, shows
          # that the call got its reply: this call starts a turn of its own,
          # and that step is a late step of the prior turn that takes none
          # of this turn's calls.
          retiring_user_hashes = list(pending_hook_user_hashes)
          for s in new_steps:
            if _is_unemitted_user_input(s, emitted_steps):
              s_u_norm = transcript_mod.extract_user_request_text(
                  str(s.get("content") or "")
              )
              s_u_hash = (
                  transcript_mod.user_input_hash(s_u_norm) if s_u_norm else ""
              )
              if s_u_hash and s_u_hash in retiring_user_hashes:
                retiring_user_hashes.remove(s_u_hash)
                continue
              break
            if str(s.get("type") or "").upper() != "PLANNER_RESPONSE":
              continue
            s_r_idx = state_mod._sanitize_step_index(s.get("step_index"))
            if (
                s_r_idx is None
                or s_r_idx in emitted_steps
                or str(s.get("status") or "").strip().upper()
                in ("ERROR", "INVALID")
                or bool(s.get("error"))
            ):
              continue
            retiring_reply_steps.add(s_r_idx)
          if retiring_reply_steps:
            is_unanswered_prompt_retry = False
        _update_last_assistant_from_steps(
            st, new_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
        )
        if new_steps:
          for s in new_steps:
            if str(s.get("type") or "").upper() == "USER_INPUT":
              s_u_idx = state_mod._sanitize_step_index(s.get("step_index"))
              if s_u_idx is not None:
                prior_turn_planner_floor = max(
                    prior_turn_planner_floor, s_u_idx + 1
                )
          pre_else_planner_meta: list[dict[str, int | None]] = []
          pre_adopt_inferred: list[bool] = []
          pre_adopt_before_append = not (
              is_adopt_preseeded
              or is_adopt_backlog_continuation
              or (
                  is_same_active_unindexed_turn
                  and not has_new_turn_user_in_pre
              )
          )
          pre_adopt_indices = _assign_planner_calls(
              new_steps,
              pending_llm_call_indices,
              explicit_call_num=model_call_num
              if model_call_num == 0
              else None,
              cur_inv_id=inv_id,
              prior_turn_fallback_only_before_user=True,
              await_cur_turn_user=True,
              is_pre_inv_before_append=pre_adopt_before_append,
              confirm_after_errors=True,
              emitted_steps=emitted_steps,
              emitted_planner_call_indices=emitted_planner_call_indices,
              inferred_out=pre_adopt_inferred,
          )
          pre_adopt_fb_eids: dict[str, str] = {}
          pre_adopt_prior_steps: set[int] = set()
          pre_adopt_eff_latencies, _ = _resolve_planner_step_latencies(
              new_steps,
              llm_call_latencies,
              cur_inv_id=inv_id,
              assigned_call_indices=pre_adopt_indices,
              assigned_call_inferred=pre_adopt_inferred,
              strict_call_assignment=False,
              prior_turn_fallback_only_before_user=True,
              await_cur_turn_user=True,
              is_pre_inv_before_append=pre_adopt_before_append,
              fallback_eids_out=pre_adopt_fb_eids,
              prior_steps_out=pre_adopt_prior_steps,
          )
          emitted_pre_rows = transcript_mod.steps_to_rows(
              new_steps,
              cfg,
              conversation_id,
              invocation_id=inv_id,
              trace_id=trace_id,
              parent_span_id=inv_span,
              emitted_steps=emitted_steps,
              emitted_planner_steps=emitted_planner_steps,
              pending_user_input_hashes=pending_hook_user_hashes,
              turn_emitted_user_hashes=turn_emitted_user_hashes,
              step_tool_meta=step_tool_meta,
              pending_planner_tool_names=pending_planner_tool_names,
              planner_call_indices=pre_adopt_indices,
              planner_call_inferred=pre_adopt_inferred,
              planner_call_latencies=pre_adopt_eff_latencies,
              planner_fallback_event_ids=pre_adopt_fb_eids,
              planner_fallback_models=fallback_models_by_eid,
              planner_failed_positions=failed_step_positions,
              emitted_planner_meta=pre_else_planner_meta,
              hook_context=payload,
          )
          _drop_prior_step_meta(pre_else_planner_meta, pre_adopt_prior_steps)
          _record_emitted_planner_calls(
              emitted_pre_rows,
              emitted_planner_call_indices,
              emitted_planner_step_calls,
              emitted_planner_meta=pre_else_planner_meta,
          )
          _record_completed_turn_calls(
              new_steps,
              pre_else_planner_meta,
              last_turn_completed_calls,
              privacy_mode=cfg.privacy_mode,
              sanitize_mod=state_mod.sanitize_mod,
              fallback_model=model_name,
              execution_id=str(
                  extra_1p.get("execution_id") or st.get("turn_execution_id") or ""
              ),
              invocation_id=inv_id,
              user_hash=(
                  str(st.get("turn_user_hash") or "")
                  if (is_adopt_preseeded or is_adopt_backlog_continuation)
                  else ""
              ),
              user_hash_fn=transcript_mod.user_input_hash,
              step_records=emitted_planner_step_records,
          )
          _record_completed_exec_calls(
              completed_exec_calls,
              inv_id,
              str(extra_1p.get("execution_id") or st.get("turn_execution_id") or ""),
              pre_else_planner_meta,
          )
          if any(not m.get("is_error") for m in pre_else_planner_meta):
            st["turn_had_tx_planner"] = True
          if pre_else_planner_meta:
            st["turn_emitted_tx_count"] = _advance_turn_tx_floor(
                int(st.get("turn_emitted_tx_count") or 0),
                pre_else_planner_meta,
                max_call_floor=_current_call_floor_cap(st, model_call_num),
                err_call_floor=_err_call_floor_cap(inv_id, model_call_num),
            )
          rows.extend(emitted_pre_rows)
        retiring_reply_steps.clear()
        if (
            is_same_active_unindexed_turn
            and not has_new_turn_user_in_pre
            and not pre_rotated
            and emitted_planner_steps
        ):
          # The steps that the transcript held at this PreInvocation of the
          # turn are those of its earlier calls, or of the attempt that this
          # call retries, also those that this batch emitted: the steps that
          # this call's report can take start past them.
          prior_turn_planner_floor = max(
              prior_turn_planner_floor, max(emitted_planner_steps) + 1
          )
        if not (is_same_active_unindexed_turn and not has_new_turn_user_in_pre):
          # The prior turn ended, though its Stop may be lost: like a Stop
          # that ends a turn, this drops its marked notes, and the records
          # of partial replies whose steps can come no more, once its steps
          # in the batch took theirs.
          norm_new_inv = _norm_fb_inv(inv_id)
          llm_call_errors[:] = [
              ce
              for ce in llm_call_errors
              if ce.get("s") is not True or ce.get("i") == norm_new_inv
          ]
          llm_fallback_latencies[:] = [
              fb
              for fb in llm_fallback_latencies
              if fb.get("r") is not True or fb.get("i") == norm_new_inv
          ]

        st["current_call_index"] = model_call_num
        _record_llm_call_bound(
            llm_call_bounds,
            model_call_num,
            min_step=explicit_initial_num_steps,
        )
        # Whether this call retries the active turn's pending call.
        is_turn_retry = (
            not has_new_turn_user_in_pre
            if is_same_active_unindexed_turn
            else retiring_call_unanswered
            and (not uhash or prompt_matches_preseed)
            and not retiring_reply_steps
        )
        if not is_turn_retry:
          _end_turn_attempts([(call_num_key, prior_start_identity)])
        _record_llm_call_start(
            model_call_num,
            model=state_mod.normalize_model_tag(payload.get("modelName")),
            exec_id=cur_pre_exec_id,
            exec_num=cur_pre_exec_num,
            retried=prior_start_identity if is_turn_retry else None,
            initial_steps=explicit_initial_num_steps,
            opens_turn=not is_adopt_backlog_continuation
            and (
                (
                    not is_same_active_unindexed_turn
                    # Then a report of call 0 can also be the late one of a
                    # call of that turn.
                    and not may_name_active_turn_prompt
                )
                or has_new_turn_user_in_pre
                or retries_failed_call_0
                or (
                    prior_start_identity.get("z") is True
                    and prior_start_identity.get("s") is not True
                    and not had_reply_pre
                    and not bool(st.get("turn_had_tx_planner", False))
                )
            ),
        )

        if last_user and not is_adopt_backlog_continuation:
          if uhash in turn_emitted_user_hashes:
            pass
          elif uhash in transcript_emitted_user_hashes:
            transcript_emitted_user_hashes.remove(uhash)
          elif (
              not pre_rotated
              and is_same_active_unindexed_turn
              and not has_new_turn_user_in_pre
              and uhash in pending_hook_user_hashes
          ):
            pass
          elif is_unanswered_prompt_retry and not pre_rotated:
            # The retried prompt was received once already.
            pass
          else:
            pending_hook_user_hashes.append(uhash)
            pending_hook_turns.append({
                "h": uhash,
                "n": inv_num,
                "t": trace_id,
                "s": inv_span,
            })
            rows.append(
                schema_mod.make_row(
                    event_type="USER_MESSAGE_RECEIVED",
                    session_id=conversation_id,
                    invocation_id=inv_id,
                    trace_id=trace_id,
                    span_id=uuid.uuid4().hex[:16],
                    parent_span_id=inv_span,
                    content={"text_summary": last_user},
                    attributes={
                        "source": "hook",
                        "invocation_num": inv_num,
                        **extra_1p,
                    },
                    status="OK",
                    cfg=cfg,
                )
            )

        inv_attrs: dict[str, Any] = {
            "invocation_num": inv_num,
            "initial_num_steps": initial_num_steps,
            **extra_1p,
        }
        if model_name:
          inv_attrs["model"] = model_name
        rows.append(
            schema_mod.make_row(
                event_type="INVOCATION_STARTING",
                session_id=conversation_id,
                invocation_id=inv_id,
                trace_id=trace_id,
                span_id=inv_span,
                content={
                    "invocation_num": inv_num,
                    "initial_num_steps": initial_num_steps,
                },
                attributes=inv_attrs,
                status="OK",
                cfg=cfg,
            )
        )
      if not is_continuation and model_call_num in (None, 0):
        st["pre_inv_step_baseline"] = max(
            initial_num_steps, prior_turn_planner_floor
        )
      else:
        st["pre_inv_step_baseline"] = max(
            initial_num_steps,
            (max(emitted_planner_steps) + 1) if emitted_planner_steps else 0,
        )

    elif event_name == "PreToolUse":
      _record_transcript_identity(st, transcript_path, state_mod=state_mod)
      tool_call = payload.get("toolCall")
      tc_map = tool_call if isinstance(tool_call, Mapping) else {}
      tool_name = str(tc_map.get("name") or "unknown")
      tool_args = tc_map.get("args")
      tool_call_id = str(tc_map.get("id") or "")
      step_idx = payload.get("stepIdx")
      has_step_idx = isinstance(step_idx, int) and not isinstance(step_idx, bool)

      tool_span = _deterministic_tool_span(
          schema_mod, conversation_id, tool_call_id, has_step_idx, step_idx
      )
      span_key = tool_call_id or (f"step:{step_idx}" if has_step_idx else tool_span)
      completed_entry = _pop_tool_span_entry(
          completed_spans, tool_call_id, has_step_idx, step_idx
      )
      if completed_entry is not None:
        tool_span = str(completed_entry.get("span_id") or tool_span)
        c_trace = str(completed_entry.get("trace_id") or "")
        c_inv = str(completed_entry.get("invocation_id") or "")
        c_parent = str(completed_entry.get("parent_span_id") or "")
        if c_trace and c_inv and c_parent:
          trace_id, inv_id, inv_span = c_trace, c_inv, c_parent
        else:
          trace_id, inv_id, inv_span = _ensure_active_turn(
              st,
              conversation_id,
              now_ms,
              awaiting_user_input=True,
              awaiting_emitted_steps=awaiting_emitted_steps,
          )
        completed_ms = int(completed_entry.get("completed_ms") or 0)
        if has_step_idx:
          meta_entry = step_tool_meta.get(str(step_idx))
          if not isinstance(meta_entry, dict):
            meta_entry = {}
            step_tool_meta[str(step_idx)] = meta_entry
          meta_entry.setdefault("tool_name", tool_name)
          if tool_call_id:
            meta_entry.setdefault("tool_call_id", tool_call_id)
          meta_entry.setdefault("span_id", tool_span)
          if completed_ms > 0 and "latency_ms" not in meta_entry:
            meta_entry["latency_ms"] = {
                "total_ms": max(0, completed_ms - now_ms)
            }
      else:
        trace_id, inv_id, inv_span = _ensure_active_turn(
            st,
            conversation_id,
            now_ms,
            awaiting_user_input=True,
            awaiting_emitted_steps=awaiting_emitted_steps,
        )
        open_spans = st.setdefault("open_tool_spans", {})
        open_spans[span_key] = {
            "span_id": tool_span,
            "started_ms": now_ms,
            "name": tool_name,
            "step_idx": step_idx if has_step_idx else None,
        }
        if has_step_idx:
          step_tool_meta[str(step_idx)] = {
              "tool_name": tool_name,
              "tool_call_id": tool_call_id,
              "span_id": tool_span,
          }
        else:
          _count_unplaced_tool(1)

      content_obj: dict[str, Any] = {
          "tool": tool_name,
          "tool_call_id": tool_call_id,
      }
      if tool_args is not None:
        content_obj["args"] = tool_args
      attrs = {"tool_name": tool_name, "tool_call_id": tool_call_id, **extra_1p}
      if has_step_idx:
        attrs["step_index"] = step_idx
      rows.append(
          schema_mod.make_row(
              event_type="TOOL_STARTING",
              session_id=conversation_id,
              invocation_id=inv_id,
              trace_id=trace_id,
              span_id=tool_span,
              parent_span_id=inv_span,
              content=content_obj,
              attributes=attrs,
              status="OK",
              cfg=cfg,
          )
      )
      # The steps emitted before the first tool since the last report ran
      # end below the floor, so that the next report without a call number
      # takes none of them as its reply, even when no hook names the tool's
      # step. A step emitted since, which can be that reply, stays past it.
      # The floor drops only when the turn or its file ends.
      st["tool_planner_floor"] = max(
          state_mod._sanitize_tool_planner_floor(st.get("tool_planner_floor")),
          max(emitted_planner_steps, default=-1) + 1
          if st.get("tool_since_last_post") is not True
          else 0,
      )
      st["unindexed_post_latched"] = False
      st["tool_since_last_post"] = True
      _forget_last_reply()
      _forget_left_unindexed_attempts()
      _mark_starts_before_tool(now_ms, step_idx if has_step_idx else None)

    elif event_name == "PostToolUse":
      trace_id, inv_id, inv_span = _ensure_active_turn(
          st,
          conversation_id,
          now_ms,
          awaiting_user_input=True,
          awaiting_emitted_steps=awaiting_emitted_steps,
      )
      tool_call = payload.get("toolCall")
      tc_map = tool_call if isinstance(tool_call, Mapping) else {}
      tool_name = str(tc_map.get("name") or "unknown")
      tool_call_id = str(tc_map.get("id") or "")
      step_idx = payload.get("stepIdx")
      has_step_idx = isinstance(step_idx, int) and not isinstance(step_idx, bool)
      hook_error = str(payload.get("error") or "")
      hook_result = str(payload.get("result") or "")

      open_spans = st.setdefault("open_tool_spans", {})
      span_entry = _pop_tool_span_entry(
          open_spans, tool_call_id, has_step_idx, step_idx
      )

      if isinstance(span_entry, Mapping):
        tool_span = str(span_entry.get("span_id") or uuid.uuid4().hex[:16])
        started_ms = int(span_entry.get("started_ms") or now_ms)
        latency_ms: dict[str, int] | None = {"total_ms": max(0, now_ms - started_ms)}
      else:
        tool_span = _deterministic_tool_span(
            schema_mod, conversation_id, tool_call_id, has_step_idx, step_idx
        )
        latency_ms = None
        if tool_call_id or has_step_idx:
          comp_key = tool_call_id or f"step:{step_idx}"
          completed_spans[comp_key] = {
              "span_id": tool_span,
              "completed_ms": now_ms,
              "name": tool_name,
              "step_idx": step_idx if has_step_idx else None,
              "trace_id": trace_id,
              "invocation_id": inv_id,
              "parent_span_id": inv_span,
          }
      if has_step_idx:
        if (
            isinstance(span_entry, Mapping)
            and not isinstance(span_entry.get("step_idx"), int)
        ):
          # This hook names the step that the tool's first one left out.
          _count_unplaced_tool(-1)
      elif not isinstance(span_entry, Mapping):
        _count_unplaced_tool(1)

      pt_prev_path = str(st.get("transcript_path") or "")
      pt_prev_path_hash = str(st.get("transcript_path_hash") or "")
      pt_prev_off = int(st.get("transcript_offset") or 0)
      pt_prev_ino = int(st.get("transcript_inode") or 0)
      new_steps = _tail_transcript_into_state(
          st,
          transcript_path,
          cfg.state_dir,
          state_mod=state_mod,
          transcript_mod=transcript_mod,
          privacy_mode=cfg.privacy_mode,
          env=env_map,
      )
      _record_prior_transcript_path_hash(
          st, pt_prev_path_hash, str(st.get("transcript_path_hash") or "")
      )
      pt_reconciled_meta: list[dict[str, int | None]] = []
      if bool(st.get("_active_cursor_reset")):
        emitted_steps.clear()
        emitted_planner_steps.clear()
        step_tool_meta.clear()
        pending_planner_tool_names.clear()
        st["pre_inv_step_baseline"] = 0
        st["turn_emitted_tx_count"] = 0
        st["turn_transcript_rotated"] = True
        _prune_fallback_latencies_for_rotation(inv_id)
        st["pending_unindexed_empty_calls"] = 0
        st["unindexed_post_latched"] = False
        st["tool_since_last_post"] = False
        st["tool_planner_floor"] = 0
        st["unplaced_tool_runs"] = 0
        st["turn_seen_user_input"] = False
        pt_reconciled_meta = _reconcile_active_cursor_reset_steps(
            new_steps, inv_id
        )
      elif _transcript_cursor_rotated(
          pt_prev_path, pt_prev_path_hash, pt_prev_off, pt_prev_ino, st
      ):
        _clear_per_file_step_tracking(inv_id)
        st["pre_inv_step_baseline"] = 0
        st["turn_transcript_rotated"] = True
        _prune_fallback_latencies_for_rotation(inv_id)
        st["pending_unindexed_empty_calls"] = 0
        st["unindexed_post_latched"] = False
        st["tool_since_last_post"] = False
        st["turn_seen_user_input"] = False
      if has_step_idx:
        meta_entry = step_tool_meta.get(str(step_idx))
        if not isinstance(meta_entry, dict):
          meta_entry = {}
          step_tool_meta[str(step_idx)] = meta_entry
        if tool_name and tool_name != "unknown":
          meta_entry["tool_name"] = tool_name
        elif meta_entry.get("tool_name"):
          tool_name = str(meta_entry["tool_name"])
        if tool_call_id:
          meta_entry["tool_call_id"] = tool_call_id
        elif meta_entry.get("tool_call_id"):
          tool_call_id = str(meta_entry["tool_call_id"])
        if tool_span:
          meta_entry["span_id"] = tool_span
        if latency_ms is not None:
          meta_entry["latency_ms"] = latency_ms
      _update_last_assistant_from_steps(
          st, new_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
      )

      matched_step: dict[str, Any] | None = None
      other_steps: list[dict[str, Any]] = []
      for s in new_steps:
        if (
            matched_step is None
            and has_step_idx
            and s.get("step_index") == step_idx
            and transcript_mod.step_is_tool_step(s)
        ):
          matched_step = s
        else:
          other_steps.append(s)

      # The floor is as at PreToolUse, which may be missed, and past the
      # steps of the batch that run or call a tool. It is set before the
      # batch is emitted, so that a later step of the batch, which can be
      # the next call's reply, stays past it, as does one emitted since an
      # earlier tool.
      pt_tool_floor = max(
          state_mod._sanitize_tool_planner_floor(st.get("tool_planner_floor")),
          max(emitted_planner_steps, default=-1) + 1
          if st.get("tool_since_last_post") is not True
          else 0,
      )
      for s in new_steps:
        s_idx_t = s.get("step_index")
        if (
            isinstance(s_idx_t, int)
            and not isinstance(s_idx_t, bool)
            and (transcript_mod.step_is_tool_step(s) or s.get("tool_calls"))
        ):
          pt_tool_floor = max(pt_tool_floor, s_idx_t + 1)
      st["tool_planner_floor"] = pt_tool_floor
      # The tool's step, when no hook names it: the last one of the batch.
      pt_tool_step = max(
          (
              s["step_index"]
              for s in new_steps
              if isinstance(s.get("step_index"), int)
              and not isinstance(s.get("step_index"), bool)
              and transcript_mod.step_is_tool_step(s)
          ),
          default=None,
      )
      pt_tool_started_ms = (
          int(span_entry.get("started_ms") or now_ms)
          if isinstance(span_entry, Mapping)
          else None
      )
      pt_new_tool_step = (
          None
          if isinstance(span_entry, Mapping)
          and isinstance(span_entry.get("step_idx"), int)
          else step_idx
          if has_step_idx
          else pt_tool_step
      )
      # Ahead of the batch, whose later steps are past the tool.
      _bound_waiting_report(pt_tool_started_ms, pt_new_tool_step)
      prev_emitted_before_pt = set(emitted_steps)
      pt_planner_meta: list[dict[str, int | None]] = []
      if other_steps:
        pt_call_inferred: list[bool] = []
        pt_call_indices = _assign_planner_calls(
            other_steps,
            pending_llm_call_indices,
            cur_inv_id=inv_id,
            prior_turn_fallback_only_before_user=True,
            await_cur_turn_user=True,
            confirm_after_errors=True,
            emitted_steps=emitted_steps,
            emitted_planner_call_indices=emitted_planner_call_indices,
            strict_ambiguous=True,
            inferred_out=pt_call_inferred,
        )
        pt_fb_eids: dict[str, str] = {}
        pt_prior_steps: set[int] = set()
        pt_eff_latencies, _ = _resolve_planner_step_latencies(
            other_steps,
            llm_call_latencies,
            cur_inv_id=inv_id,
            assigned_call_indices=pt_call_indices,
            assigned_call_inferred=pt_call_inferred,
            strict_call_assignment=True,
            prior_turn_fallback_only_before_user=True,
            await_cur_turn_user=True,
            fallback_eids_out=pt_fb_eids,
            prior_steps_out=pt_prior_steps,
        )
        emitted_other_rows = transcript_mod.steps_to_rows(
            other_steps,
            cfg,
            conversation_id,
            invocation_id=inv_id,
            trace_id=trace_id,
            parent_span_id=inv_span,
            emitted_steps=emitted_steps,
            emitted_planner_steps=emitted_planner_steps,
            pending_user_input_hashes=pending_hook_user_hashes,
            transcript_emitted_user_hashes=transcript_emitted_user_hashes,
            step_tool_meta=step_tool_meta,
            pending_planner_tool_names=pending_planner_tool_names,
            planner_call_indices=pt_call_indices,
            planner_call_inferred=pt_call_inferred,
            planner_call_latencies=pt_eff_latencies,
            planner_fallback_event_ids=pt_fb_eids,
            planner_fallback_models=fallback_models_by_eid,
            planner_failed_positions=failed_step_positions,
            emitted_planner_meta=pt_planner_meta,
            hook_context=payload,
        )
        _drop_prior_step_meta(pt_planner_meta, pt_prior_steps)
        _record_emitted_planner_calls(
            emitted_other_rows,
            emitted_planner_call_indices,
            emitted_planner_step_calls,
            emitted_planner_meta=pt_planner_meta,
        )
        _record_completed_turn_calls(
            other_steps,
            pt_planner_meta,
            last_turn_completed_calls,
            privacy_mode=cfg.privacy_mode,
            sanitize_mod=state_mod.sanitize_mod,
            fallback_model=model_name,
            execution_id=str(
                extra_1p.get("execution_id") or st.get("turn_execution_id") or ""
            ),
            invocation_id=inv_id,
            user_hash=str(st.get("turn_user_hash") or ""),
            user_hash_fn=transcript_mod.user_input_hash,
            step_records=emitted_planner_step_records,
        )
        _record_completed_exec_calls(
            completed_exec_calls,
            inv_id,
            str(extra_1p.get("execution_id") or st.get("turn_execution_id") or ""),
            pt_planner_meta,
        )
        if any(not m.get("is_error") for m in pt_planner_meta):
          st["turn_had_tx_planner"] = True
        if any(
            r.get("event_type") == "USER_MESSAGE_RECEIVED"
            for r in emitted_other_rows
        ):
          st["turn_awaiting_user_input"] = False
          awaiting_emitted_steps.clear()
        elif bool(st.get("turn_awaiting_user_input", False)):
          awaiting_emitted_steps.update(
              x for x in (emitted_steps - prev_emitted_before_pt) if x >= 0
          )
        rows.extend(emitted_other_rows)
      pt_combined_meta = _merge_planner_meta_in_transcript_order(
          pt_reconciled_meta, pt_planner_meta
      )
      if pt_combined_meta:
        st["turn_emitted_tx_count"] = _advance_turn_tx_floor(
            int(st.get("turn_emitted_tx_count") or 0),
            pt_combined_meta,
            max_call_floor=_current_call_floor_cap(st),
            err_call_floor=_err_call_floor_cap(inv_id),
        )
        if (
            not pending_llm_call_indices
            and int(st.get("pending_unindexed_empty_calls") or 0) == 0
            and not any(
                fb.get("i") == _norm_fb_inv(inv_id)
                for fb in llm_fallback_latencies
            )
        ):
          st["turn_post_undrained"] = False

      # If an earlier hook (e.g., a parallel tool's PostToolUse) already tailed
      # and emitted this step_idx from the transcript, do not emit a spurious
      # hook_fallback row.
      if not (has_step_idx and step_idx in emitted_steps):
        if (
            matched_step is not None
            and pending_planner_tool_names
            and pending_planner_tool_names[0] == tool_name
        ):
          pending_planner_tool_names.pop(0)
        step_status = (
            str(matched_step.get("status") or "").upper() if matched_step else ""
        )
        step_exit_code = (
            transcript_mod.extract_tool_exit_code(
                matched_step, tool_name=tool_name
            )
            if matched_step
            else None
        )
        step_error = str(matched_step.get("error") or "") if matched_step else ""
        step_error_code = (
            matched_step.get("error_code") if matched_step else None
        )
        step_result = (
            str(matched_step.get("content") or "") if matched_step else ""
        )
        step_created = matched_step.get("created_at") if matched_step else None

        eff_result = hook_result or step_result
        eff_error = hook_error or step_error
        is_error = (
            bool(eff_error)
            or step_status in ("ERROR", "INVALID")
            or (step_exit_code is not None and step_exit_code != 0)
        )
        if not eff_error and step_exit_code is not None and step_exit_code != 0:
          eff_error = f"Command exited with code {step_exit_code}"

        content_obj = {
            "tool": tool_name,
            "tool_call_id": tool_call_id,
            "result": eff_result,
            "result_bytes": len(eff_result.encode("utf-8", errors="replace")),
        }
        if step_exit_code is not None:
          content_obj["exit_code"] = step_exit_code

        attrs = {"tool_name": tool_name, "tool_call_id": tool_call_id, **extra_1p}
        if has_step_idx:
          attrs["step_index"] = step_idx
        if step_exit_code is not None:
          attrs["exit_code"] = step_exit_code
        if step_error_code:
          attrs["error_code"] = step_error_code
        if matched_step is None:
          attrs["transcript_pending"] = True
        elif matched_step.get("truncated_fields"):
          attrs["truncated_fields"] = matched_step["truncated_fields"]

        # Only mark step_idx emitted when the transcript step was observed.
        # When transcript delivery lags or sits behind a backlog, emit under
        # "hook_fallback" so the later authoritative transcript row is preserved.
        subkey = "tool" if matched_step is not None else "hook_fallback"
        event_id = (
            schema_mod.deterministic_event_id(
                conversation_id, "TOOL_COMPLETED", step_idx, subkey
            )
            if has_step_idx
            else schema_mod.deterministic_event_id(
                conversation_id,
                "TOOL_COMPLETED",
                tool_call_id or uuid.uuid4().hex,
                subkey,
            )
        )

        rows.append(
            schema_mod.make_row(
                event_type="TOOL_COMPLETED",
                session_id=conversation_id,
                invocation_id=inv_id,
                trace_id=trace_id,
                span_id=tool_span,
                parent_span_id=inv_span,
                content=content_obj,
                attributes=attrs,
                latency_ms=latency_ms,
                status="ERROR" if is_error else "OK",
                error_message=eff_error or None,
                event_id=event_id,
                timestamp=step_created,
                is_truncated=bool(
                    matched_step and matched_step.get("truncated_fields")
                ),
                cfg=cfg,
            )
        )
        if has_step_idx and matched_step is not None:
          emitted_steps.add(step_idx)
          if bool(st.get("turn_awaiting_user_input", False)) and step_idx >= 0:
            awaiting_emitted_steps.add(step_idx)
      st["unindexed_post_latched"] = False
      st["tool_since_last_post"] = True
      _forget_last_reply()
      _forget_left_unindexed_attempts()
      _mark_starts_before_tool(pt_tool_started_ms, pt_new_tool_step)

    elif event_name == "PostInvocation":
      trace_id, inv_id, inv_span = _ensure_active_turn(
          st,
          conversation_id,
          now_ms,
          awaiting_emitted_steps=awaiting_emitted_steps,
      )
      raw_mc = payload.get("invocationNum")
      model_call_num = (
          raw_mc
          if (
              isinstance(raw_mc, int)
              and not isinstance(raw_mc, bool)
              and raw_mc >= 0
          )
          else None
      )
      eff_call_idx_raw = (
          model_call_num
          if model_call_num is not None
          else st.get("current_call_index")
      )
      eff_call_idx = (
          eff_call_idx_raw
          if isinstance(eff_call_idx_raw, int)
          and not isinstance(eff_call_idx_raw, bool)
          and eff_call_idx_raw >= 0
          else None
      )
      model_output = str(payload.get("modelOutput") or "")
      model_thinking = str(payload.get("modelThinking") or "")
      # Not a reply known to be empty: the hook left its text fields out.
      post_textless = not (
          payload.get("error")
          or any(
              payload.get(field) is not None
              for field in ("modelOutput", "modelThinking")
          )
      )
      # The row of a report whose call failed without a reply is no response:
      # it gives the call's error, like the ERROR_MESSAGE that can still come.
      post_error = str(payload.get("error") or "")
      post_row_kind: dict[str, Any] = (
          {
              "event_type": "LLM_ERROR",
              "status": "ERROR",
              "error_message": post_error,
          }
          if post_error.strip() and _gives_error_alone(model_output, post_error)
          else {"event_type": "LLM_RESPONSE", "status": "OK"}
      )
      fb_step_idx = payload.get("stepIdx")
      has_fb_step_idx = (
          isinstance(fb_step_idx, int)
          and not isinstance(fb_step_idx, bool)
          and fb_step_idx >= 0
      )
      fb_fp = ""
      fb_out_sig = ""
      # The report's error, which tells a failed attempt from its retry.
      fb_err_sig = _error_sig(post_error, model_output)
      fb_err_fp = (
          hashlib.sha256(fb_err_sig.encode("utf-8", errors="replace")).hexdigest()[:12]
          if fb_err_sig
          else ""
      )
      # A report of the turn's call 0 while a later call, one without a call
      # number, runs, or while call 0's retry without one does and the report
      # fails as that call did. It comes late or again, and is not of the call
      # that runs.
      is_late_call0_report = (
          model_call_num == 0
          and "_" in llm_call_start_ms
          and (
              (llm_call_identity.get("_") or {}).get("z") is not True
              or any(
                  a["c"] == -1
                  and a.get("p") is not True
                  and bool(fb_err_sig)
                  and a.get("e") == fb_err_sig
                  for a in llm_call_attempts
              )
          )
      )
      exec_id_str = str(extra_1p.get("execution_id") or "")
      exec_fp = (
          hashlib.sha256(exec_id_str.encode("utf-8", errors="replace")).hexdigest()[:12]
          if exec_id_str
          else ""
      )
      raw_hook_trunc = (
          payload.get("truncatedFields")
          if payload.get("truncatedFields") is not None
          else payload.get("truncated_fields")
      )
      hook_trunc_set: set[str] = set()
      if isinstance(raw_hook_trunc, (list, tuple, set, frozenset)):
        hook_trunc_set = {
            item.strip().lower()
            for item in raw_hook_trunc
            if isinstance(item, str)
        }
      elif isinstance(raw_hook_trunc, Mapping):
        hook_trunc_set = {
            k.strip().lower()
            for k, v in raw_hook_trunc.items()
            if isinstance(k, str) and bool(v)
        }
      elif isinstance(raw_hook_trunc, str) and raw_hook_trunc.strip():
        hook_trunc_set = {raw_hook_trunc.strip().lower()}
      model_output_truncated = bool(payload.get("modelOutputTruncated")) or bool(
          hook_trunc_set & {"modeloutput", "model_output", "content", "response", "text"}
      )
      model_thinking_truncated = bool(payload.get("modelThinkingTruncated")) or bool(
          hook_trunc_set & {"modelthinking", "model_thinking", "thinking"}
      )
      raw_post_user = payload.get("lastUserInput")
      raw_post_user_hash = (
          transcript_mod.user_input_hash(raw_post_user)
          if isinstance(raw_post_user, str) and raw_post_user.strip()
          else ""
      )
      matched_same_turn_fb: dict[str, Any] | None = None
      matched_prior_turn_fb: dict[str, Any] | None = None
      has_same_turn_other_fb = False
      has_turn_discriminator = bool(exec_id_str) or has_fb_step_idx
      if (model_output or model_thinking) and model_call_num is not None:
        content_sig, fb_out_sig = _content_sigs(
            model_output,
            model_thinking,
            privacy_mode=cfg.privacy_mode,
            sanitize_mod=state_mod.sanitize_mod,
        )
        fb_fp_parts = (
            exec_id_str,
            str(fb_step_idx) if has_fb_step_idx else "",
            content_sig,
        )
        fb_fp = hashlib.sha256(
            "|".join(fb_fp_parts).encode("utf-8", errors="replace")
        ).hexdigest()[:12]
        for entry in reversed(recent_fallbacks):
          if entry.get("c") != model_call_num:
            continue
          entry_x = str(entry.get("x") or "")
          entry_p = entry.get("p")
          has_entry_p = (
              isinstance(entry_p, int)
              and not isinstance(entry_p, bool)
              and entry_p >= 0
          )
          x_conflict = bool(exec_fp and entry_x and exec_fp != entry_x)
          p_conflict = bool(has_fb_step_idx and has_entry_p and fb_step_idx != entry_p)
          stable_id_match = (not x_conflict and not p_conflict) and (
              (bool(exec_fp) and entry_x == exec_fp)
              or (has_fb_step_idx and has_entry_p and entry_p == fb_step_idx)
          )
          output_only_match = (
              not has_turn_discriminator
              and not entry_x
              and not has_entry_p
              and bool(fb_out_sig)
              and cfg.privacy_mode != "metadata_only"
              and entry.get("o") == fb_out_sig
          )
          if entry.get("i") == inv_id:
            if str(entry.get("es") or "") != fb_err_fp:
              # One of them failed, or both with distinct errors: they are of
              # distinct attempts, each with its own row.
              has_same_turn_other_fb = True
              continue
            same_text = entry.get("f") == fb_fp
            if stable_id_match or (
                not x_conflict
                and not p_conflict
                and (same_text or output_only_match)
            ):
              # The one that it repeats comes before one of the same execution
              # with another text.
              if matched_same_turn_fb is None or same_text:
                matched_same_turn_fb = entry
              if same_text:
                break
              continue
            has_same_turn_other_fb = True
          elif (
              has_turn_discriminator
              and matched_prior_turn_fb is None
              and not x_conflict
              and not p_conflict
              and not (
                  raw_post_user_hash
                  and entry.get("uh")
                  and raw_post_user_hash != str(entry.get("uh") or "")
              )
              and not (
                  bool(exec_id_str)
                  and exec_id_str == str(st.get("turn_execution_id") or "")
                  and not is_late_call0_report
              )
              and (
                  entry.get("f") == fb_fp
                  or (
                      stable_id_match
                      and cfg.privacy_mode != "metadata_only"
                      and bool(fb_out_sig)
                      and entry.get("o") == fb_out_sig
                  )
              )
          ):
            matched_prior_turn_fb = entry

      exec_call_key = (
          f"{inv_id}|{exec_id_str}:{eff_call_idx}"
          if (exec_id_str and eff_call_idx is not None)
          else ""
      )
      is_delayed_prior_retry = (
          matched_same_turn_fb is None and matched_prior_turn_fb is not None
      )
      prev_turn_active = bool(st.get("turn_active", False))
      is_stopped_state = (
          not prev_turn_active
          and not bool(st.get("turn_preseeded", False))
          and not bool(st.get("turn_user_hash"))
      )
      is_stopped_turn_retry = False
      matched_consumed_transcript_retry = False
      matched_stopped_empty_tx = False
      last_stopped = st.get("last_stopped_turn")
      pretailed_post_steps: list[dict[str, Any]] | None = None
      pre_peek_saved: tuple[str, str, int, int, str] | None = None
      pre_peek_prior_offsets: dict[str, Any] | None = None
      has_pre_peek_tx_user = False
      pre_peek_rotated = False
      incoming_tx_hash = (
          state_mod.path_hash(transcript_path) if transcript_path else ""
      )
      incoming_tx_differs = _incoming_transcript_rotated(
          st,
          transcript_path,
          state_mod=state_mod,
          privacy_mode=cfg.privacy_mode,
      )
      has_prior_exec_record = bool(
          exec_fp
          and any(
              isinstance(entry, Mapping)
              and str(entry.get("x") or "") == exec_fp
              and str(entry.get("i") or "") != inv_id
              for entry in (*last_turn_completed_calls, *recent_fallbacks)
          )
      )
      is_fresh_active_exec = bool(
          not is_stopped_state
          and not bool(st.get("turn_transcript_rotated", False))
          and exec_id_str
          and exec_id_str == str(st.get("turn_execution_id") or "")
          and not _has_completed_exec_call(
              completed_exec_calls,
              conversation_id,
              exec_id_str,
              None,
              allow_any_call_when_none=True,
          )
          and not has_prior_exec_record
      )
      lst_x = (
          str(last_stopped.get("x") or "")
          if isinstance(last_stopped, Mapping)
          else ""
      )
      lst_uh = (
          str(last_stopped.get("uh") or "")
          if isinstance(last_stopped, Mapping)
          else ""
      )
      turn_exec_cur = str(st.get("turn_execution_id") or "")
      turn_uh_cur = str(st.get("turn_user_hash") or "")
      stale_rot_prompt_mismatch = bool(
          raw_post_user_hash
          and turn_uh_cur
          and raw_post_user_hash != turn_uh_cur
      )
      if (
          not is_stopped_state
          and not is_delayed_prior_retry
          and bool(st.get("turn_transcript_rotated", False))
          and incoming_tx_differs
          and incoming_tx_hash
          and incoming_tx_hash != str(st.get("transcript_path_hash") or "")
          and incoming_tx_hash in (st.get("prior_transcript_path_hashes") or ())
          and bool(exec_id_str)
          and bool(turn_exec_cur)
          and exec_id_str == turn_exec_cur
          and not has_prior_exec_record
          and exec_fp not in prior_tx_exec_fps
          and not (bool(lst_x) and exec_fp == lst_x)
          and bool(turn_uh_cur)
          and not stale_rot_prompt_mismatch
      ):
        # Active rotated turn carrying a fresh declared executionId and
        # non-contradictory prompt, but attached to a stale pre-rotation
        # transcriptPath: never read the stale file for content; redirect to
        # the active turn's current transcript path so modelOutput/current tx emits.
        transcript_path = str(st.get("transcript_path") or "")
        incoming_tx_hash = (
            state_mod.path_hash(transcript_path) if transcript_path else ""
        )
        incoming_tx_differs = _incoming_transcript_rotated(
            st,
            transcript_path,
            state_mod=state_mod,
            privacy_mode=cfg.privacy_mode,
        )
      has_seen_exec = bool(
          exec_id_str
          and (
              has_prior_exec_record
              or (exec_fp in prior_tx_exec_fps)
              or _has_completed_exec_call(
                  completed_exec_calls,
                  conversation_id,
                  exec_id_str,
                  None,
                  allow_any_call_when_none=True,
              )
              or (bool(lst_x) and exec_fp == lst_x)
              or (
                  not is_stopped_state
                  and bool(st.get("turn_execution_id"))
                  and exec_id_str != str(st.get("turn_execution_id") or "")
              )
          )
      )
      known_prior_user_hashes = set(prior_tx_user_hashes)
      if lst_uh:
        known_prior_user_hashes.add(lst_uh)
      if is_stopped_state:
        known_prior_user_hashes.update(
            u for u in transcript_emitted_user_hashes if u
        )
      for prior_entry in (*recent_fallbacks, *last_turn_completed_calls):
        if (
            isinstance(prior_entry, Mapping)
            and prior_entry.get("uh")
            and (is_stopped_state or str(prior_entry.get("i") or "") != inv_id)
        ):
          known_prior_user_hashes.add(str(prior_entry.get("uh") or ""))
      user_seen_in_prior_turn = bool(
          raw_post_user_hash and raw_post_user_hash in known_prior_user_hashes
      )
      turn_uh_cur = str(st.get("turn_user_hash") or "")
      # Without executionId, a repeated prompt on a prior transcript path cannot
      # be distinguished from a delayed earlier retry and stays gated by
      # not user_seen_in_prior_turn.
      has_fresh_tx_evidence = (
          is_fresh_active_exec
          or (
              not is_stopped_state
              and not bool(st.get("turn_transcript_rotated", False))
              and bool(exec_id_str)
              and not has_seen_exec
              and (
                  not turn_uh_cur
                  or (bool(raw_post_user_hash) and raw_post_user_hash == turn_uh_cur)
              )
          )
          or (
              not is_stopped_state
              and not exec_id_str
              and bool(turn_uh_cur)
              and bool(raw_post_user_hash)
              and raw_post_user_hash == turn_uh_cur
              and not user_seen_in_prior_turn
          )
          or (
              is_stopped_state
              and matched_prior_turn_fb is None
              and matched_same_turn_fb is None
              and not has_seen_exec
              and (
                  bool(exec_id_str)
                  or (
                      bool(raw_post_user_hash)
                      and bool(lst_uh)
                      and raw_post_user_hash != lst_uh
                      and not user_seen_in_prior_turn
                  )
              )
          )
      )
      is_stale_prior_tx = bool(
          incoming_tx_differs
          and incoming_tx_hash
          and incoming_tx_hash != str(st.get("transcript_path_hash") or "")
          and incoming_tx_hash in (st.get("prior_transcript_path_hashes") or ())
          and not has_fresh_tx_evidence
      )
      if is_delayed_prior_retry and isinstance(matched_prior_turn_fb, Mapping):
        raw_pm_prior = payload.get("modelName")
        cur_tel_prior = _extract_call_telemetry(
            payload,
            fallback_model=raw_pm_prior
            if isinstance(raw_pm_prior, str)
            else model_name,
        )
        prior_tel_ok = _telemetry_compatible(matched_prior_turn_fb, cur_tel_prior)
        if not prior_tel_ok:
          is_delayed_prior_retry = False
          matched_prior_turn_fb = None
        elif not is_stale_prior_tx:
          p_path_d = str(st.get("transcript_path") or "")
          p_hash_d = str(st.get("transcript_path_hash") or "")
          p_off_d = int(st.get("transcript_offset") or 0)
          p_ino_d = int(st.get("transcript_inode") or 0)
          p_dig_d = str(st.get("transcript_prefix_digest") or "")
          p_poff_d = dict(st.get("prior_transcript_offsets") or {})
          peek_d = _tail_transcript_into_state(
              st,
              transcript_path,
              cfg.state_dir,
              state_mod=state_mod,
              transcript_mod=transcript_mod,
              privacy_mode=cfg.privacy_mode,
              env=env_map,
          )
          peek_d_rotated = _transcript_cursor_rotated(
              p_path_d, p_hash_d, p_off_d, p_ino_d, st
          )
          eff_emitted_d = set() if peek_d_rotated else emitted_steps
          eff_emitted_planner_d = (
              set() if peek_d_rotated else emitted_planner_steps
          )
          cur_full_d, cur_out_d = _content_sigs(
              model_output,
              model_thinking,
              privacy_mode=cfg.privacy_mode,
              sanitize_mod=state_mod.sanitize_mod,
          )
          peek_d_users = [
              s.get("step_index")
              for s in (peek_d or ())
              if _is_unemitted_user_input(s, eff_emitted_d)
              and isinstance(s.get("step_index"), int)
              and not isinstance(s.get("step_index"), bool)
          ]
          has_peek_d_user = any(
              _is_unemitted_user_input(s, eff_emitted_d) for s in (peek_d or ())
          )
          fb_uh_d = str(matched_prior_turn_fb.get("uh") or "")
          peek_d_user_hashes = {
              transcript_mod.user_input_hash(str(s.get("content") or ""))
              for s in (peek_d or ())
              if _is_unemitted_user_input(s, eff_emitted_d)
              and isinstance(s.get("content"), str)
              and str(s.get("content") or "").strip()
          }
          rot_fb_uh = raw_post_user_hash or str(st.get("turn_user_hash") or "")
          fb_active_exec_mismatch = bool(
              exec_id_str
              and st.get("turn_execution_id")
              and exec_id_str != str(st.get("turn_execution_id") or "")
          )
          fb_prompt_contradicts_rotated = bool(
              not is_stopped_state
              and not fb_active_exec_mismatch
              and peek_d_rotated
              and fb_uh_d
              and (
                  (rot_fb_uh and rot_fb_uh != fb_uh_d)
                  or (
                      not rot_fb_uh
                      and peek_d_user_hashes
                      and fb_uh_d not in peek_d_user_hashes
                  )
              )
          )
          has_cur_tx_match = False
          if is_stopped_state:
            if has_peek_d_user:
              first_du = min(peek_d_users) if peek_d_users else None
              min_du_planner = (
                  first_du + 1 if first_du is not None else None
              )
              cand_d = peek_d
              if first_du is None and peek_d:
                for d_pos, d_step in enumerate(peek_d):
                  if _is_unemitted_user_input(d_step, eff_emitted_d):
                    cand_d = peek_d[d_pos + 1 :]
                    break
              if _has_unemitted_planner_response_match(
                  cand_d,
                  emitted_steps=eff_emitted_d,
                  min_step_idx=min_du_planner,
                  model_output=model_output,
                  model_thinking=model_thinking,
                  cur_full_sig=cur_full_d,
                  cur_out_sig=cur_out_d,
                  cur_telemetry=cur_tel_prior,
                  fallback_model=model_name,
                  privacy_mode=cfg.privacy_mode,
                  sanitize_mod=state_mod.sanitize_mod,
                  has_fb_step_idx=has_fb_step_idx,
                  fb_step_idx=fb_step_idx if has_fb_step_idx else None,
              ):
                has_cur_tx_match = True
          else:
            active_exec_mismatch = (
                bool(exec_id_str)
                and bool(st.get("turn_execution_id"))
                and exec_id_str != str(st.get("turn_execution_id") or "")
            )
            if not active_exec_mismatch:
              cur_base_d = (
                  0
                  if peek_d_rotated
                  else int(st.get("pre_inv_step_baseline") or 0)
              )
              min_active_d = max(
                  cur_base_d,
                  (max(peek_d_users) + 1) if peek_d_users else 0,
              )
              if _has_unemitted_planner_response_match(
                  peek_d,
                  emitted_steps=eff_emitted_d,
                  min_step_idx=min_active_d,
                  model_output=model_output,
                  model_thinking=model_thinking,
                  cur_full_sig=cur_full_d,
                  cur_out_sig=cur_out_d,
                  cur_telemetry=cur_tel_prior,
                  fallback_model=model_name,
                  privacy_mode=cfg.privacy_mode,
                  sanitize_mod=state_mod.sanitize_mod,
                  has_fb_step_idx=has_fb_step_idx,
                  fb_step_idx=fb_step_idx if has_fb_step_idx else None,
              ):
                has_cur_tx_match = True
              elif (
                  not (has_fb_step_idx and cur_base_d > 0 and fb_step_idx < cur_base_d)
                  and (
                      (not peek_d_rotated and bool(st.get("turn_had_tx_planner", False)))
                      or any(idx >= cur_base_d for idx in eff_emitted_planner_d)
                  )
                  and _matches_prior_completed_call(
                      [
                          c
                          for c in last_turn_completed_calls
                          if str(c.get("i") or "") == inv_id
                          and not (
                              has_fb_step_idx
                              and isinstance(c.get("p"), int)
                              and not isinstance(c.get("p"), bool)
                              and c.get("p") != fb_step_idx
                          )
                      ],
                      cur_inv_id=inv_id,
                      exec_fp=exec_fp,
                      eff_call_idx=eff_call_idx,
                      model_output=model_output,
                      model_thinking=model_thinking,
                      cur_full_sig=cur_full_d,
                      cur_out_sig=cur_out_d,
                      cur_telemetry=cur_tel_prior,
                      privacy_mode=cfg.privacy_mode,
                      require_prior_inv=False,
                  )
              ):
                has_cur_tx_match = True
          if has_cur_tx_match or fb_prompt_contradicts_rotated:
            is_delayed_prior_retry = False
            matched_prior_turn_fb = None
            if peek_d or peek_d_rotated:
              pretailed_post_steps = peek_d
              pre_peek_saved = (p_path_d, p_hash_d, p_off_d, p_ino_d, p_dig_d)
              pre_peek_prior_offsets = p_poff_d
              has_pre_peek_tx_user = has_peek_d_user
              pre_peek_rotated = peek_d_rotated
          elif peek_d_rotated or (
              peek_d
              and any(
                  str(s.get("type") or "").upper() != "CHECKPOINT"
                  for s in peek_d
              )
          ):
            st["transcript_path"] = p_path_d
            st["transcript_path_hash"] = p_hash_d
            st["transcript_offset"] = p_off_d
            st["transcript_inode"] = p_ino_d
            st["transcript_prefix_digest"] = p_dig_d
            st["prior_transcript_offsets"] = p_poff_d
            st.pop("_active_cursor_reset", None)
      stop_tx_rotated = False
      has_new_turn_user = False
      if is_stopped_state and is_stale_prior_tx and not is_delayed_prior_retry:
        if pre_peek_saved is not None:
          (
              st["transcript_path"],
              st["transcript_path_hash"],
              st["transcript_offset"],
              st["transcript_inode"],
              st["transcript_prefix_digest"],
          ) = pre_peek_saved
          if pre_peek_prior_offsets is not None:
            st["prior_transcript_offsets"] = dict(pre_peek_prior_offsets)
          st.pop("_active_cursor_reset", None)
        pretailed_post_steps = None
        pre_peek_saved = None
        pre_peek_prior_offsets = None
        pre_peek_rotated = False
        matched_same_turn_fb = None
        matched_consumed_transcript_retry = True
        is_stopped_turn_retry = True
      elif is_stopped_state:
        post_exec_num_stop = _safe_nonneg_int(payload.get("executionNum"), 0)
        lst_en_stop = (
            _safe_nonneg_int(last_stopped.get("en"), 0)
            if isinstance(last_stopped, Mapping)
            else 0
        )
        exec_num_contradicts = bool(
            post_exec_num_stop > 0
            and lst_en_stop > 0
            and post_exec_num_stop != lst_en_stop
        )
        raw_ex_user = payload.get("lastUserInput")
        ex_user_hash = (
            transcript_mod.user_input_hash(raw_ex_user)
            if isinstance(raw_ex_user, str) and raw_ex_user.strip()
            else ""
        )
        lst_uh_ex = (
            str(last_stopped.get("uh") or "")
            if isinstance(last_stopped, Mapping)
            else ""
        )
        prompt_contradicts = bool(
            ex_user_hash and lst_uh_ex and ex_user_hash != lst_uh_ex
        )
        has_unemitted_tx_user = has_pre_peek_tx_user
        stop_tx_rotated = pre_peek_rotated
        if pre_peek_saved is not None:
          (
              pre_tail_path,
              pre_tail_path_hash,
              pre_tail_offset,
              pre_tail_inode,
              pre_tail_digest,
          ) = pre_peek_saved
          pre_tail_prior_offsets = (
              dict(pre_peek_prior_offsets)
              if pre_peek_prior_offsets is not None
              else dict(st.get("prior_transcript_offsets") or {})
          )
        else:
          pre_tail_path = str(st.get("transcript_path") or "")
          pre_tail_path_hash = str(st.get("transcript_path_hash") or "")
          pre_tail_offset = int(st.get("transcript_offset") or 0)
          pre_tail_inode = int(st.get("transcript_inode") or 0)
          pre_tail_digest = str(st.get("transcript_prefix_digest") or "")
          pre_tail_prior_offsets = dict(st.get("prior_transcript_offsets") or {})
        eff_emitted_stop = set() if stop_tx_rotated else emitted_steps
        emitted_pretailed_late = False
        matched_same_turn_fb_content = False
        deferred_same_turn_fb_retry = False

        def _sibling_ps_for_call(
            cand_c: Any,
            *,
            cand_f: str = "",
            cand_o: str = "",
            cand_tel: Mapping[str, Any] | None = None,
        ) -> set[int]:
          has_cand_c = (
              isinstance(cand_c, int)
              and not isinstance(cand_c, bool)
              and cand_c >= 0
          )
          if has_cand_c and cand_c in pending_llm_call_indices:
            return set()
          out_ps: set[int] = set()
          for rec_s in last_turn_completed_calls:
            if not isinstance(rec_s, Mapping):
              continue
            rec_i = str(rec_s.get("i") or "")
            if rec_i and rec_i != inv_id:
              continue
            rec_p = rec_s.get("p")
            if not (
                isinstance(rec_p, int)
                and not isinstance(rec_p, bool)
                and rec_p >= 0
            ):
              continue
            if has_cand_c:
              if rec_s.get("c") == cand_c:
                out_ps.add(rec_p)
            else:
              if cand_tel is not None and not _telemetry_compatible(
                  rec_s, cand_tel
              ):
                continue
              rec_f = str(rec_s.get("f") or "")
              rec_o = str(rec_s.get("o") or "")
              if cand_f or cand_o:
                if (cand_f and rec_f == cand_f) or (cand_o and rec_o == cand_o):
                  out_ps.add(rec_p)
              else:
                out_ps.add(rec_p)
          return out_ps
        if prompt_contradicts:
          matched_same_turn_fb = None
        if (
            matched_same_turn_fb is not None
            and has_turn_discriminator
            and not prompt_contradicts
            and not exec_num_contradicts
        ):
          peek_steps = _tail_transcript_into_state(
              st,
              transcript_path,
              cfg.state_dir,
              state_mod=state_mod,
              transcript_mod=transcript_mod,
              privacy_mode=cfg.privacy_mode,
              env=env_map,
          )
          if _transcript_cursor_rotated(
              pre_tail_path, pre_tail_path_hash, pre_tail_offset, pre_tail_inode, st
          ):
            stop_tx_rotated = True
            eff_emitted_stop = set()
          if peek_steps and any(
              _is_unemitted_user_input(s, eff_emitted_stop)
              for s in peek_steps
          ):
            has_unemitted_tx_user = True
            pretailed_post_steps = peek_steps
            raw_pm_same = payload.get("modelName")
            cur_fb_tel = _extract_call_telemetry(
                payload,
                fallback_model=raw_pm_same
                if isinstance(raw_pm_same, str)
                else model_name,
            )
            matched_same_turn_fb_content = (
                cfg.privacy_mode != "metadata_only"
                and _telemetry_compatible(matched_same_turn_fb, cur_fb_tel)
                and (
                    matched_same_turn_fb.get("f") == fb_fp
                    or (
                        bool(fb_out_sig)
                        and matched_same_turn_fb.get("o") == fb_out_sig
                    )
                )
            )
            matched_same_turn_fb = None
          elif stop_tx_rotated:
            pretailed_post_steps = peek_steps
            matched_same_turn_fb = None
          elif peek_steps and any(
              str(s.get("type") or "").upper() != "CHECKPOINT"
              for s in peek_steps
          ):
            if (
                isinstance(last_stopped, Mapping)
                and (
                    (
                        bool(str(last_stopped.get("tx") or ""))
                        and str(last_stopped.get("tx") or "")
                        == str(st.get("transcript_path_hash") or "")
                    )
                    or (
                        not str(last_stopped.get("tx") or "")
                        and str(last_stopped.get("i") or "") == inv_id
                        and _has_unemitted_planner_step(
                            peek_steps,
                            emitted_planner_steps,
                            state_mod=state_mod,
                        )
                    )
                )
            ):
              pretailed_post_steps = peek_steps
              deferred_same_turn_fb_retry = True
            else:
              st["transcript_path"] = pre_tail_path
              st["transcript_path_hash"] = pre_tail_path_hash
              st["transcript_offset"] = pre_tail_offset
              st["transcript_inode"] = pre_tail_inode
              st["transcript_prefix_digest"] = pre_tail_digest
              st["prior_transcript_offsets"] = dict(pre_tail_prior_offsets)
              st.pop("_active_cursor_reset", None)
              eff_emitted_stop = emitted_steps
          if (
              matched_same_turn_fb is not None
              and not has_unemitted_tx_user
              and not stop_tx_rotated
          ):
            fb_meta_mismatch = False
            raw_pm_fb_chk = payload.get("modelName")
            fb_tel_chk = _extract_call_telemetry(
                payload,
                fallback_model=raw_pm_fb_chk
                if isinstance(raw_pm_fb_chk, str)
                else "",
            )
            fb_cand_c = (
                matched_same_turn_fb.get("c")
                if isinstance(matched_same_turn_fb, Mapping)
                else eff_call_idx
            )
            fb_sibling_ps = _sibling_ps_for_call(
                fb_cand_c,
                cand_f=content_sig,
                cand_o=fb_out_sig,
                cand_tel=fb_tel_chk,
            )
            fb_entry_has_p = (
                isinstance(matched_same_turn_fb.get("p"), int)
                and not isinstance(matched_same_turn_fb.get("p"), bool)
                and matched_same_turn_fb["p"] >= 0
            )
            fb_fp_no_step = hashlib.sha256(
                f"{exec_id_str}||{content_sig}".encode(
                    "utf-8", errors="replace"
                )
            ).hexdigest()[:12]
            fb_fp_compat = matched_same_turn_fb.get("f") == fb_fp or (
                not fb_entry_has_p
                and matched_same_turn_fb.get("f") == fb_fp_no_step
            )
            same_pre_tail_file = (
                not stop_tx_rotated
                and pre_tail_offset > 0
                and (not pre_tail_path or pre_tail_path == transcript_path)
            )
            if not _telemetry_compatible(matched_same_turn_fb, fb_tel_chk):
              fb_meta_mismatch = True
            elif cfg.privacy_mode == "metadata_only":
              if not fb_fp_compat:
                fb_meta_mismatch = True
              elif (
                  same_pre_tail_file
                  and fb_sibling_ps
                  and (model_output or model_thinking)
                  and not _matches_consumed_transcript_step_in_memory(
                      transcript_path,
                      pre_tail_offset,
                      fb_sibling_ps,
                      model_output=model_output,
                      model_thinking=model_thinking,
                      cur_telemetry=fb_tel_chk,
                      fallback_model=model_name,
                      sanitize_mod=state_mod.sanitize_mod,
                      transcript_mod=transcript_mod,
                  )
              ):
                fb_meta_mismatch = True
            else:
              fb_out_compat = (
                  bool(model_output)
                  and not model_thinking
                  and bool(fb_out_sig)
                  and matched_same_turn_fb.get("o") == fb_out_sig
              )
              if not (fb_fp_compat or fb_out_compat):
                if not (
                    same_pre_tail_file
                    and fb_sibling_ps
                    and (model_output or model_thinking)
                    and _matches_consumed_transcript_step_in_memory(
                        transcript_path,
                        pre_tail_offset,
                        fb_sibling_ps,
                        model_output=model_output,
                        model_thinking=model_thinking,
                        cur_telemetry=fb_tel_chk,
                        fallback_model=model_name,
                        sanitize_mod=state_mod.sanitize_mod,
                        transcript_mod=transcript_mod,
                    )
                ):
                  fb_meta_mismatch = True
            if fb_meta_mismatch:
              matched_same_turn_fb = None
              deferred_same_turn_fb_retry = False
            elif not deferred_same_turn_fb_retry:
              is_stopped_turn_retry = True
              lst_ec_vals = (
                  last_stopped.get("ec")
                  if isinstance(last_stopped, Mapping)
                  and str(last_stopped.get("i") or "") == inv_id
                  else ()
              ) or ()
              if eff_call_idx is not None and (
                  eff_call_idx in emitted_planner_call_indices
                  or eff_call_idx in lst_ec_vals
              ):
                matched_consumed_transcript_retry = True
        if (
            not is_stopped_turn_retry
            and not is_delayed_prior_retry
            and pretailed_post_steps is None
        ):
          pretailed_post_steps = _tail_transcript_into_state(
              st,
              transcript_path,
              cfg.state_dir,
              state_mod=state_mod,
              transcript_mod=transcript_mod,
              privacy_mode=cfg.privacy_mode,
              env=env_map,
          )
          if _transcript_cursor_rotated(
              pre_tail_path, pre_tail_path_hash, pre_tail_offset, pre_tail_inode, st
          ):
            stop_tx_rotated = True
            eff_emitted_stop = set()
          if pretailed_post_steps and any(
              _is_unemitted_user_input(s, eff_emitted_stop)
              for s in pretailed_post_steps
          ):
            has_unemitted_tx_user = True
        if (
            not is_stopped_turn_retry
            and not stop_tx_rotated
            and not has_unemitted_tx_user
            and has_fb_step_idx
            and (
                fb_step_idx in emitted_planner_steps
                or (
                    eff_call_idx is not None
                    and (
                        emitted_planner_step_calls.get(str(fb_step_idx))
                        == eff_call_idx
                        or llm_call_bounds.get(str(eff_call_idx), {}).get(
                            "exact"
                        )
                        == fb_step_idx
                    )
                )
            )
        ):
          is_stopped_turn_retry = True
        if (
            not is_stopped_turn_retry
            and not is_delayed_prior_retry
        ):
          # Check consumed transcript BEFORE allocating a new invocation so a
          # replayed PostInvocation after Stop without stepIdx/executionId does
          # not inflate model call count or start a phantom turn. Snapshot
          # cursor state so unemitted non-CHECKPOINT steps are never lost if
          # this delivery turns out to be a retry.
          if pretailed_post_steps is None:
            pretailed_post_steps = _tail_transcript_into_state(
                st,
                transcript_path,
                cfg.state_dir,
                state_mod=state_mod,
                transcript_mod=transcript_mod,
                privacy_mode=cfg.privacy_mode,
                env=env_map,
            )
            if _transcript_cursor_rotated(
                pre_tail_path, pre_tail_path_hash, pre_tail_offset, pre_tail_inode, st
            ):
              stop_tx_rotated = True
              eff_emitted_stop = set()
          cur_full_sig, cur_out_sig = _content_sigs(
              model_output,
              model_thinking,
              privacy_mode=cfg.privacy_mode,
              sanitize_mod=state_mod.sanitize_mod,
          )
          raw_payload_model = payload.get("modelName")
          cur_telemetry = _extract_call_telemetry(
              payload,
              fallback_model=raw_payload_model
              if isinstance(raw_payload_model, str)
              else "",
          )
          has_new_turn_user = False
          has_unemitted_tx_steps = bool(
              pretailed_post_steps
              and any(
                  str(s.get("type") or "").upper() != "CHECKPOINT"
                  for s in pretailed_post_steps
              )
          )
          if pretailed_post_steps:
            # If the transcript holds Turn 1's late-flushed PLANNER_RESPONSE
            # (with no new Turn 2 USER_INPUT) matching a pending/fallback call
            # on the stopped invocation, flush it under inv_id rather than
            # allocating a phantom next invocation.
            cur_stopped_hash = str(st.get("transcript_path_hash") or "")
            undrained_lead_match = False
            if (
                not stop_tx_rotated
                and isinstance(last_stopped, Mapping)
                and not bool(last_stopped.get("du", True))
                and cur_stopped_hash
                and str(last_stopped.get("tx") or "") == cur_stopped_hash
                and str(last_stopped.get("uh") or "")
            ):
              u_positions = [
                  idx
                  for idx, s in enumerate(pretailed_post_steps)
                  if _is_unemitted_user_input(s, eff_emitted_stop)
              ]
              if u_positions == [0]:
                lead_u_txt = transcript_mod.extract_user_request_text(
                    str(pretailed_post_steps[0].get("content") or "")
                )
                if (
                    lead_u_txt
                    and transcript_mod.user_input_hash(lead_u_txt)
                    == str(last_stopped.get("uh") or "")
                ):
                  undrained_lead_match = True
            has_new_turn_user = (
                False
                if undrained_lead_match
                else any(
                    _is_unemitted_user_input(s, eff_emitted_stop)
                    for s in pretailed_post_steps
                )
            )
            has_conflicting_same_call_fb = bool(
                eff_call_idx is not None
                and matched_same_turn_fb is None
                and any(
                    isinstance(r, Mapping)
                    and str(r.get("i") or "") == inv_id
                    and r.get("c") == eff_call_idx
                    for r in recent_fallbacks
                )
            )
            is_pending_or_fb = (
                matched_same_turn_fb is not None
                or (
                    eff_call_idx is not None
                    and eff_call_idx in pending_llm_call_indices
                    and not has_conflicting_same_call_fb
                )
            )
            lst_exec_fp_late = (
                str(last_stopped.get("x") or "")
                if isinstance(last_stopped, Mapping)
                and bool(last_stopped.get("has_x"))
                else ""
            )
            exec_fp_contradicts_late = bool(
                exec_fp and lst_exec_fp_late and exec_fp != lst_exec_fp_late
            )
            if (
                not has_new_turn_user
                and not stop_tx_rotated
                and not prompt_contradicts
                and not exec_num_contradicts
                and not exec_fp_contradicts_late
                and is_pending_or_fb
            ):
              late_planner_match = False
              for p_step in pretailed_post_steps:
                if str(p_step.get("type") or "").upper() != "PLANNER_RESPONSE":
                  continue
                p_step_idx = p_step.get("step_index")
                if (
                    has_fb_step_idx
                    and isinstance(p_step_idx, int)
                    and not isinstance(p_step_idx, bool)
                    and p_step_idx != fb_step_idx
                ):
                  continue
                p_full, p_out = _content_sigs(
                    str(p_step.get("content") or ""),
                    str(p_step.get("thinking") or ""),
                    privacy_mode=cfg.privacy_mode,
                    sanitize_mod=state_mod.sanitize_mod,
                )
                p_meta = _extract_call_telemetry(p_step, fallback_model=model_name)
                if not _telemetry_compatible(p_meta, cur_telemetry):
                  continue
                if (
                    (not model_output and not model_thinking)
                    or p_full == cur_full_sig
                    or (not model_thinking and p_out == cur_out_sig)
                ):
                  late_planner_match = True
                  break
              if late_planner_match:
                late_meta: list[dict[str, int | None]] = []
                late_call_inferred: list[bool] = []
                late_call_indices = _assign_planner_calls(
                    pretailed_post_steps,
                    pending_llm_call_indices,
                    explicit_call_num=eff_call_idx,
                    cur_inv_id=inv_id,
                    emitted_steps=emitted_steps,
                    emitted_planner_call_indices=emitted_planner_call_indices,
                    inferred_out=late_call_inferred,
                )
                late_fb_eids: dict[str, str] = {}
                late_prior_steps: set[int] = set()
                late_eff_latencies, _ = _resolve_planner_step_latencies(
                    pretailed_post_steps,
                    llm_call_latencies,
                    cur_inv_id=inv_id,
                    assigned_call_indices=late_call_indices,
                    assigned_call_inferred=late_call_inferred,
                    strict_call_assignment=False,
                    fallback_eids_out=late_fb_eids,
                    prior_steps_out=late_prior_steps,
                )
                late_rows = transcript_mod.steps_to_rows(
                    pretailed_post_steps,
                    cfg,
                    conversation_id,
                    invocation_id=inv_id,
                    trace_id=trace_id,
                    parent_span_id=inv_span,
                    emitted_steps=emitted_steps,
                    emitted_planner_steps=emitted_planner_steps,
                    pending_user_input_hashes=pending_hook_user_hashes,
                    transcript_emitted_user_hashes=transcript_emitted_user_hashes,
                    step_tool_meta=step_tool_meta,
                    pending_planner_tool_names=pending_planner_tool_names,
                    planner_call_indices=late_call_indices,
                    planner_call_inferred=late_call_inferred,
                    planner_call_latencies=late_eff_latencies,
                    planner_fallback_event_ids=late_fb_eids,
                    planner_fallback_models=fallback_models_by_eid,
                    planner_failed_positions=failed_step_positions,
                    emitted_planner_meta=late_meta,
                    hook_context=payload,
                )
                _drop_prior_step_meta(late_meta, late_prior_steps)
                _record_emitted_planner_calls(
                    late_rows,
                    emitted_planner_call_indices,
                    emitted_planner_step_calls,
                    emitted_planner_meta=late_meta,
                )
                _record_completed_turn_calls(
                    pretailed_post_steps,
                    late_meta,
                    last_turn_completed_calls,
                    privacy_mode=cfg.privacy_mode,
                    sanitize_mod=state_mod.sanitize_mod,
                    fallback_model=model_name,
                    execution_id=exec_id_str or str(st.get("turn_execution_id") or ""),
                    invocation_id=inv_id,
                    user_hash=str(
                        (
                            last_stopped.get("uh")
                            if isinstance(last_stopped, Mapping)
                            else ""
                        )
                        or st.get("turn_user_hash")
                        or ""
                    ),
                    user_hash_fn=transcript_mod.user_input_hash,
                    step_records=(
                        emitted_planner_step_records
                        if str(st.get("invocation_id") or "") == inv_id
                        else None
                    ),
                )
                _record_completed_exec_calls(
                    completed_exec_calls,
                    inv_id,
                    exec_id_str or str(st.get("turn_execution_id") or ""),
                    late_meta,
                )
                rows.extend(late_rows)
                if (
                    late_meta
                    and isinstance(last_stopped, Mapping)
                    and str(last_stopped.get("i") or "") == inv_id
                ):
                  lst_late_upd = dict(last_stopped)
                  if _update_last_stopped_et_ec(lst_late_upd, late_meta):
                    st["last_stopped_turn"] = lst_late_upd
                emitted_pretailed_late = True
                is_stopped_turn_retry = True
                matched_consumed_transcript_retry = True
          if deferred_same_turn_fb_retry and not emitted_pretailed_late:
            is_stopped_turn_retry = True
            if (
                eff_call_idx is not None
                and eff_call_idx in emitted_planner_call_indices
            ):
              matched_consumed_transcript_retry = True
          if (
              not is_stopped_turn_retry
              and not has_new_turn_user
              and not has_unemitted_tx_steps
              and isinstance(last_stopped, Mapping)
              and last_stopped.get("empty_tx") is True
              and str(last_stopped.get("i") or "") == inv_id
          ):
            lst_has_x = bool(last_stopped.get("has_x"))
            lst_x = str(last_stopped.get("x") or "")
            lst_rh = str(last_stopped.get("rh") or "")
            lst_rb = int(last_stopped.get("rb") or 0)
            lst_emitted_fb = bool(last_stopped.get("emitted_fb"))
            cur_post_full_sig, cur_post_out_sig = _content_sigs(
                model_output,
                model_thinking,
                privacy_mode=cfg.privacy_mode,
                sanitize_mod=state_mod.sanitize_mod,
            )
            cur_post_out_bytes = (
                len(model_output.encode("utf-8", errors="replace"))
                if model_output
                else 0
            )
            cur_post_total_bytes = cur_post_out_bytes + (
                len(model_thinking.encode("utf-8", errors="replace"))
                if model_thinking
                else 0
            )
            has_sig_or_bytes = bool(lst_rh) or lst_rb > 0
            sig_or_bytes_matches = (
                (
                    bool(lst_rh)
                    and (
                        cur_post_full_sig == lst_rh
                        or (bool(model_output) and cur_post_out_sig == lst_rh)
                    )
                )
                or (
                    (
                        not lst_rh
                        or (
                            cfg.privacy_mode == "metadata_only"
                            and not lst_rh.startswith("bytes:")
                        )
                    )
                    and lst_rb > 0
                    and (
                        cur_post_out_bytes == lst_rb
                        or cur_post_total_bytes == lst_rb
                    )
                )
            )
            raw_lst_user = payload.get("lastUserInput")
            lst_user_hash = (
                transcript_mod.user_input_hash(raw_lst_user)
                if isinstance(raw_lst_user, str) and raw_lst_user.strip()
                else ""
            )
            lst_uh = str(last_stopped.get("uh") or "")
            prompt_conflicts_lst = bool(
                lst_user_hash and lst_uh and lst_user_hash != lst_uh
            )
            if not prompt_conflicts_lst and not exec_num_contradicts and (
                (lst_has_x and bool(exec_id_str) and exec_fp == lst_x)
                or (
                    not exec_id_str
                    and not lst_has_x
                    and not lst_emitted_fb
                    and not has_sig_or_bytes
                )
                or (
                    (not lst_has_x or not exec_id_str)
                    and (bool(model_output) or bool(model_thinking))
                    and sig_or_bytes_matches
                )
            ):
              matched_stopped_empty_tx = True
          raw_ex_init = payload.get("initialNumSteps")
          ex_init_steps = (
              raw_ex_init
              if (
                  isinstance(raw_ex_init, int)
                  and not isinstance(raw_ex_init, bool)
                  and raw_ex_init >= 0
              )
              else None
          )
          stored_exact_ex = (
              llm_call_bounds.get(str(eff_call_idx), {}).get("exact")
              if eff_call_idx is not None
              else None
          )
          has_stored_exact_ex = (
              isinstance(stored_exact_ex, int)
              and not isinstance(stored_exact_ex, bool)
          )
          max_prior_planner = (
              max(emitted_planner_steps)
              if (not stop_tx_rotated and emitted_planner_steps)
              else None
          )
          step_contradicts = bool(
              has_fb_step_idx
              and (
                  (
                      max_prior_planner is not None
                      and fb_step_idx > max_prior_planner
                  )
                  or (has_stored_exact_ex and fb_step_idx != stored_exact_ex)
              )
          )
          lower_bound_contradicts = bool(
              ex_init_steps is not None
              and (
                  (
                      max_prior_planner is not None
                      and ex_init_steps > max_prior_planner
                  )
                  or (has_stored_exact_ex and ex_init_steps > stored_exact_ex)
              )
          )
          if (
              not is_stopped_turn_retry
              and not matched_stopped_empty_tx
              and (
                  (
                      bool(exec_id_str)
                      and exec_id_str != str(st.get("turn_execution_id") or "")
                      and _has_completed_exec_call(
                          completed_exec_calls,
                          conversation_id,
                          exec_id_str,
                          eff_call_idx,
                          allow_any_call_when_none=True,
                      )
                  )
                  or has_unemitted_tx_user
              )
          ):
            exact_exec_match = (
                bool(exec_id_str)
                and eff_call_idx is not None
                and _has_completed_exec_call(
                    completed_exec_calls,
                    conversation_id,
                    exec_id_str,
                    eff_call_idx,
                    allow_wildcard=False,
                )
            )
            if not has_new_turn_user and exact_exec_match:
              matching_comps = [
                  c
                  for c in last_turn_completed_calls
                  if (
                      not str(c.get("i") or "")
                      or str(c.get("i") or "") == inv_id
                  )
                  and str(c.get("x") or "") == exec_fp
                  and c.get("c") in (None, -1, eff_call_idx)
              ]
              if matching_comps:
                comp_evidence_ok = False
                for comp in matching_comps:
                  comp_p = comp.get("p")
                  has_comp_p = (
                      isinstance(comp_p, int)
                      and not isinstance(comp_p, bool)
                  )
                  if has_fb_step_idx and has_comp_p and comp_p != fb_step_idx:
                    continue
                  if (
                      ex_init_steps is not None
                      and has_comp_p
                      and ex_init_steps > comp_p
                  ):
                    continue
                  if not _telemetry_compatible(comp, cur_telemetry):
                    continue
                  comp_f = str(comp.get("f") or "")
                  if cfg.privacy_mode == "metadata_only" and (
                      model_output or model_thinking
                  ):
                    has_usage_eq = any(
                        comp.get(uk) is not None
                        and cur_telemetry.get(uk) is not None
                        and comp.get(uk) == cur_telemetry.get(uk)
                        for uk in ("in", "out", "th", "ca")
                    )
                    exact_step_eq = (
                        has_fb_step_idx
                        and has_comp_p
                        and comp_p == fb_step_idx
                    )
                    comp_check_ps = (
                        {int(comp_p)}
                        if has_comp_p
                        else _sibling_ps_for_call(
                            comp.get("c"),
                            cand_f=comp_f,
                            cand_o=str(comp.get("o") or ""),
                            cand_tel=comp,
                        )
                    )
                    same_pre_tail_file_ex = (
                        not stop_tx_rotated
                        and pre_tail_offset > 0
                        and bool(transcript_path)
                        and (not pre_tail_path or pre_tail_path == transcript_path)
                    )
                    if (
                        same_pre_tail_file_ex
                        and comp_check_ps
                        and not _matches_consumed_transcript_step_in_memory(
                            transcript_path,
                            pre_tail_offset,
                            comp_check_ps,
                            model_output=model_output,
                            model_thinking=model_thinking,
                            cur_telemetry=cur_telemetry,
                            fallback_model=model_name,
                            sanitize_mod=state_mod.sanitize_mod,
                            transcript_mod=transcript_mod,
                        )
                    ):
                      continue
                    same_stopped_exec_no_usage = bool(
                        isinstance(last_stopped, Mapping)
                        and not stop_tx_rotated
                        and str(last_stopped.get("i") or "") == inv_id
                        and not bool(last_stopped.get("empty_tx"))
                        and bool(exec_fp)
                        and bool(last_stopped.get("has_x"))
                        and str(last_stopped.get("x") or "") == exec_fp
                        and str(comp.get("x") or "") == exec_fp
                        and not any(
                            comp.get(uk) is not None
                            for uk in ("in", "out", "th", "ca")
                        )
                        and not any(
                            cur_telemetry.get(uk) is not None
                            for uk in ("in", "out", "th", "ca")
                        )
                    )
                    if not (has_usage_eq or exact_step_eq or same_stopped_exec_no_usage):
                      continue
                  if comp_f == cur_full_sig or (
                      bool(model_output)
                      and not model_thinking
                      and comp.get("o") == cur_out_sig
                  ):
                    comp_evidence_ok = True
                    break
              else:
                comp_evidence_ok = True
              if (
                  not (stop_tx_rotated and has_unemitted_tx_steps)
                  and not prompt_contradicts
                  and not exec_num_contradicts
                  and not step_contradicts
                  and not lower_bound_contradicts
                  and comp_evidence_ok
              ):
                is_stopped_turn_retry = True
                matched_consumed_transcript_retry = True
            else:
              new_user_indices = [
                  s.get("step_index")
                  for s in (pretailed_post_steps or ())
                  if _is_unemitted_user_input(s, eff_emitted_stop)
                  and isinstance(s.get("step_index"), int)
                  and not isinstance(s.get("step_index"), bool)
              ]
              first_new_user_idx = min(new_user_indices) if new_user_indices else None
              min_turn_planner_idx = (
                  first_new_user_idx + 1
                  if first_new_user_idx is not None
                  else None
              )
              turn_candidate_steps = pretailed_post_steps
              if first_new_user_idx is None and pretailed_post_steps:
                for pos, step_item in enumerate(pretailed_post_steps):
                  if _is_unemitted_user_input(step_item, eff_emitted_stop):
                    turn_candidate_steps = pretailed_post_steps[pos + 1 :]
                    break
              if (
                  has_fb_step_idx
                  and (
                      (
                          not stop_tx_rotated
                          and first_new_user_idx is not None
                          and fb_step_idx < first_new_user_idx
                      )
                      or (
                          not stop_tx_rotated
                          and fb_step_idx in emitted_planner_steps
                      )
                  )
              ):
                is_stopped_turn_retry = True
                matched_consumed_transcript_retry = True
              elif (
                  not prompt_contradicts
                  and not exec_num_contradicts
                  and not step_contradicts
                  and not lower_bound_contradicts
                  and not (
                      not stop_tx_rotated
                      and ex_init_steps is not None
                      and first_new_user_idx is not None
                      and ex_init_steps >= first_new_user_idx
                  )
                  and not (
                      not stop_tx_rotated
                      and has_fb_step_idx
                      and first_new_user_idx is not None
                      and fb_step_idx >= first_new_user_idx
                  )
                  and not _has_unemitted_planner_response_match(
                      turn_candidate_steps,
                      emitted_steps=eff_emitted_stop,
                      min_step_idx=min_turn_planner_idx,
                      model_output=model_output,
                      model_thinking=model_thinking,
                      cur_full_sig=cur_full_sig,
                      cur_out_sig=cur_out_sig,
                      cur_telemetry=cur_telemetry,
                      fallback_model=model_name,
                      privacy_mode=cfg.privacy_mode,
                      sanitize_mod=state_mod.sanitize_mod,
                      has_fb_step_idx=has_fb_step_idx,
                      fb_step_idx=fb_step_idx if has_fb_step_idx else None,
                  )
                  and (
                      matched_same_turn_fb_content
                      or _matches_prior_completed_call(
                          last_turn_completed_calls,
                          cur_inv_id=inv_id,
                          exec_fp=exec_fp,
                          eff_call_idx=eff_call_idx,
                          model_output=model_output,
                          model_thinking=model_thinking,
                          cur_full_sig=cur_full_sig,
                          cur_out_sig=cur_out_sig,
                          cur_telemetry=cur_telemetry,
                          privacy_mode=cfg.privacy_mode,
                          require_prior_inv=False,
                          fb_step_idx=fb_step_idx if has_fb_step_idx else None,
                          ex_init_steps=ex_init_steps,
                          allow_empty_wildcard=False,
                      )
                      or (
                          cfg.privacy_mode == "metadata_only"
                          and not stop_tx_rotated
                          and isinstance(last_stopped, Mapping)
                          and str(last_stopped.get("i") or "") == inv_id
                          and not bool(last_stopped.get("empty_tx"))
                          and bool(exec_fp)
                          and bool(last_stopped.get("has_x"))
                          and str(last_stopped.get("x") or "") == exec_fp
                          and not any(
                              cur_telemetry.get(uk) is not None
                              for uk in ("in", "out", "th", "ca")
                          )
                          and any(
                              (
                                  not str(comp.get("i") or "")
                                  or str(comp.get("i") or "") == inv_id
                              )
                              and str(comp.get("x") or "") == exec_fp
                              and (
                                  eff_call_idx is None
                                  or comp.get("c") in (None, -1, eff_call_idx)
                              )
                              and not any(
                                  comp.get(uk) is not None
                                  for uk in ("in", "out", "th", "ca")
                              )
                              and _telemetry_compatible(comp, cur_telemetry)
                              and (
                                  str(comp.get("f") or "") == cur_full_sig
                                  or (
                                      not model_thinking
                                      and comp.get("o") == cur_out_sig
                                  )
                              )
                              and (
                                  (
                                      exact_exec_match
                                      and bool(ex_user_hash)
                                      and bool(lst_uh_ex)
                                      and ex_user_hash == lst_uh_ex
                                      and isinstance(comp.get("p"), int)
                                      and not isinstance(comp.get("p"), bool)
                                      and pre_tail_offset > 0
                                      and bool(
                                          _matches_consumed_transcript_step_in_memory(
                                              transcript_path,
                                              pre_tail_offset,
                                              {int(comp["p"])},
                                              model_output=model_output,
                                              model_thinking=model_thinking,
                                              cur_telemetry=cur_telemetry,
                                              fallback_model=model_name,
                                              sanitize_mod=state_mod.sanitize_mod,
                                              transcript_mod=transcript_mod,
                                          )
                                      )
                                  )
                                  or (
                                      bool(pretailed_post_steps)
                                      and _has_unemitted_planner_response_match(
                                          list(
                                              pretailed_post_steps[
                                                  : next(
                                                      (
                                                          idx
                                                          for idx, s in enumerate(
                                                              pretailed_post_steps
                                                          )
                                                          if _is_unemitted_user_input(
                                                              s, eff_emitted_stop
                                                          )
                                                      ),
                                                      0,
                                                  )
                                              ]
                                          ),
                                          emitted_steps=set(),
                                          min_step_idx=None,
                                          model_output=model_output,
                                          model_thinking=model_thinking,
                                          cur_full_sig=_content_sigs(
                                              model_output,
                                              model_thinking,
                                              privacy_mode="full",
                                              sanitize_mod=state_mod.sanitize_mod,
                                          )[0],
                                          cur_out_sig=_content_sigs(
                                              model_output,
                                              model_thinking,
                                              privacy_mode="full",
                                              sanitize_mod=state_mod.sanitize_mod,
                                          )[1],
                                          cur_telemetry=cur_telemetry,
                                          fallback_model=model_name,
                                          privacy_mode="full",
                                          sanitize_mod=state_mod.sanitize_mod,
                                          has_fb_step_idx=has_fb_step_idx,
                                          fb_step_idx=fb_step_idx
                                          if has_fb_step_idx
                                          else None,
                                          allow_empty_wildcard=False,
                                      )
                                      and not _has_unemitted_planner_response_match(
                                          list(
                                              pretailed_post_steps[
                                                  next(
                                                      (
                                                          idx
                                                          for idx, s in enumerate(
                                                              pretailed_post_steps
                                                          )
                                                          if _is_unemitted_user_input(
                                                              s, eff_emitted_stop
                                                          )
                                                      ),
                                                      len(pretailed_post_steps),
                                                  )
                                                  + 1 :
                                              ]
                                          ),
                                          emitted_steps=eff_emitted_stop,
                                          min_step_idx=None,
                                          model_output=model_output,
                                          model_thinking=model_thinking,
                                          cur_full_sig=_content_sigs(
                                              model_output,
                                              model_thinking,
                                              privacy_mode="full",
                                              sanitize_mod=state_mod.sanitize_mod,
                                          )[0],
                                          cur_out_sig=_content_sigs(
                                              model_output,
                                              model_thinking,
                                              privacy_mode="full",
                                              sanitize_mod=state_mod.sanitize_mod,
                                          )[1],
                                          cur_telemetry=cur_telemetry,
                                          fallback_model=model_name,
                                          privacy_mode="full",
                                          sanitize_mod=state_mod.sanitize_mod,
                                          has_fb_step_idx=has_fb_step_idx,
                                          fb_step_idx=fb_step_idx
                                          if has_fb_step_idx
                                          else None,
                                          allow_empty_wildcard=False,
                                      )
                                  )
                              )
                              for comp in last_turn_completed_calls
                          )
                      )
                  )
              ):
                is_stopped_turn_retry = True
                matched_consumed_transcript_retry = True
          if (
              not is_stopped_turn_retry
              and not matched_stopped_empty_tx
              and last_turn_completed_calls
              and not has_new_turn_user
              and not (stop_tx_rotated and has_unemitted_tx_steps)
              and not prompt_contradicts
              and not exec_num_contradicts
              and not step_contradicts
              and not lower_bound_contradicts
          ):
            for comp in last_turn_completed_calls:
              comp_i = str(comp.get("i") or "")
              if comp_i and comp_i != inv_id:
                continue
              comp_c = comp.get("c")
              call_matches = (
                  eff_call_idx is None
                  or comp_c is None
                  or comp_c == -1
                  or comp_c == eff_call_idx
              )
              if not call_matches:
                continue
              comp_p = comp.get("p")
              has_comp_p = (
                  isinstance(comp_p, int)
                  and not isinstance(comp_p, bool)
              )
              if has_fb_step_idx and has_comp_p and comp_p != fb_step_idx:
                continue
              if (
                  ex_init_steps is not None
                  and has_comp_p
                  and ex_init_steps > comp_p
              ):
                continue
              comp_x = str(comp.get("x") or "")
              if exec_fp and comp_x and comp_x != exec_fp:
                continue
              if not _telemetry_compatible(comp, cur_telemetry):
                continue
              comp_f = str(comp.get("f") or "")
              is_bytes_only = (
                  cfg.privacy_mode == "metadata_only"
                  or comp_f.startswith("bytes:")
              )
              if is_bytes_only and (model_output or model_thinking):
                # Under metadata_only, never drop a potentially new turn on a
                # bare byte-length collision alone; require matching token
                # usage telemetry on both sides.
                has_matching_usage = any(
                    comp.get(uk) is not None
                    and cur_telemetry.get(uk) is not None
                    and comp.get(uk) == cur_telemetry.get(uk)
                    for uk in ("in", "out", "th", "ca")
                )
                comp_check_ps2 = (
                    {int(comp_p)}
                    if has_comp_p
                    else _sibling_ps_for_call(
                        comp.get("c"),
                        cand_f=comp_f,
                        cand_o=str(comp.get("o") or ""),
                        cand_tel=comp,
                    )
                )
                same_pre_tail_file_c2 = (
                    not stop_tx_rotated
                    and pre_tail_offset > 0
                    and bool(transcript_path)
                    and (not pre_tail_path or pre_tail_path == transcript_path)
                )
                if (
                    same_pre_tail_file_c2
                    and comp_check_ps2
                    and not _matches_consumed_transcript_step_in_memory(
                        transcript_path,
                        pre_tail_offset,
                        comp_check_ps2,
                        model_output=model_output,
                        model_thinking=model_thinking,
                        cur_telemetry=cur_telemetry,
                        fallback_model=model_name,
                        sanitize_mod=state_mod.sanitize_mod,
                        transcript_mod=transcript_mod,
                    )
                ):
                  continue
                same_stopped_exec_no_usage = bool(
                    isinstance(last_stopped, Mapping)
                    and not stop_tx_rotated
                    and str(last_stopped.get("i") or "") == inv_id
                    and not bool(last_stopped.get("empty_tx"))
                    and bool(exec_fp)
                    and bool(last_stopped.get("has_x"))
                    and str(last_stopped.get("x") or "") == exec_fp
                    and comp_x == exec_fp
                    and not any(
                        comp.get(uk) is not None
                        for uk in ("in", "out", "th", "ca")
                    )
                    and not any(
                        cur_telemetry.get(uk) is not None
                        for uk in ("in", "out", "th", "ca")
                    )
                )
                same_stopped_tail_no_exec = bool(
                    isinstance(last_stopped, Mapping)
                    and str(last_stopped.get("i") or "") == inv_id
                    and not bool(last_stopped.get("empty_tx"))
                    and not stop_tx_rotated
                    and not exec_fp
                    and not any(
                        comp.get(uk) is not None
                        for uk in ("in", "out", "th", "ca")
                    )
                    and not any(
                        cur_telemetry.get(uk) is not None
                        for uk in ("in", "out", "th", "ca")
                    )
                    and (
                        _has_unemitted_planner_step(
                            pretailed_post_steps,
                            emitted_planner_steps,
                            state_mod=state_mod,
                        )
                        or (
                            bool(ex_user_hash)
                            and bool(lst_uh_ex)
                            and ex_user_hash == lst_uh_ex
                        )
                    )
                )
                if not (
                    has_matching_usage
                    or same_stopped_exec_no_usage
                    or same_stopped_tail_no_exec
                ):
                  continue
              if comp_f == cur_full_sig or (
                  bool(model_output)
                  and not model_thinking
                  and comp.get("o") == cur_out_sig
              ):
                is_stopped_turn_retry = True
                matched_consumed_transcript_retry = True
                break
          if (
              (is_stopped_turn_retry or matched_stopped_empty_tx)
              and not emitted_pretailed_late
              and (
                  stop_tx_rotated
                  or (
                      pretailed_post_steps
                      and any(
                          str(s.get("type") or "").upper() != "CHECKPOINT"
                          for s in pretailed_post_steps
                      )
                  )
              )
          ):
            drained_undrained_stopped = False
            if (
                is_stopped_turn_retry
                and not stop_tx_rotated
                and pretailed_post_steps
                and isinstance(last_stopped, Mapping)
            ):
              lst_tx = str(last_stopped.get("tx") or "")
              cur_tx_hash = str(st.get("transcript_path_hash") or "")
              if lst_tx and lst_tx == cur_tx_hash:
                split_meta: list[dict[str, int | None]] = []
                rem_steps, _ = _split_and_emit_undrained_prior_steps(
                    pretailed_post_steps,
                    last_stopped,
                    cur_path_hash=cur_tx_hash,
                    split_if_no_user=not has_new_turn_user,
                    emitted_meta_out=split_meta,
                )
                if not rem_steps:
                  drained_undrained_stopped = True
                  matched_consumed_transcript_retry = True
                  lst_upd = dict(last_stopped)
                  lst_upd.pop("tx", None)
                  lst_upd["du"] = True
                  lst_upd["empty_tx"] = False
                  if split_meta:
                    _update_last_stopped_et_ec(lst_upd, split_meta)
                  st["last_stopped_turn"] = lst_upd
                elif split_meta:
                  matched_consumed_transcript_retry = True
                  lst_upd = dict(last_stopped)
                  lst_upd["empty_tx"] = False
                  _update_last_stopped_et_ec(lst_upd, split_meta, rewound=True)
                  st["last_stopped_turn"] = lst_upd
              elif (
                  not lst_tx
                  and str(last_stopped.get("i") or "") == inv_id
                  and state_mod._is_hex_hash(str(last_stopped.get("t") or ""))
                  and state_mod._is_hex_hash(str(last_stopped.get("s") or ""))
              ):
                # Flush unemitted non-CHECKPOINT planner steps appended to the
                # current transcript after a normal Stop under the stopped
                # invocation before suppressing the redundant hook retry. When
                # a new turn's USER_INPUT has already flushed after those
                # steps, emit only the leading prior-turn slice and rewind the
                # cursor so the new turn's USER_INPUT stays unread for Turn 2.
                if has_new_turn_user:
                  first_new_u_pos = next(
                      (
                          idx
                          for idx, s in enumerate(pretailed_post_steps)
                          if _is_unemitted_user_input(s, eff_emitted_stop)
                      ),
                      0,
                  )
                  flush_steps = list(pretailed_post_steps[:first_new_u_pos])
                else:
                  flush_steps = list(pretailed_post_steps)
                if _has_unemitted_planner_step(
                    flush_steps,
                    emitted_planner_steps,
                    state_mod=state_mod,
                ):
                  p_inv = str(last_stopped["i"])
                  p_trace = str(last_stopped["t"])
                  p_span = str(last_stopped["s"])
                  flush_steps_to_emit = _filter_already_emitted_prior_steps(
                      flush_steps, p_inv, prev_stopped=last_stopped
                  )
                  late_stop_meta: list[dict[str, int | None]] = []
                  late_stop_inferred: list[bool] = []
                  late_stop_indices = (
                      _assign_planner_calls(
                          flush_steps_to_emit,
                          pending_llm_call_indices,
                          cur_inv_id=p_inv,
                          emitted_steps=emitted_steps,
                          emitted_planner_call_indices=emitted_planner_call_indices,
                          inferred_out=late_stop_inferred,
                      )
                      if flush_steps_to_emit
                      else []
                  )
                  late_stop_fb_eids: dict[str, str] = {}
                  late_stop_prior_steps: set[int] = set()
                  late_stop_eff_latencies, _ = (
                      _resolve_planner_step_latencies(
                          flush_steps_to_emit,
                          llm_call_latencies,
                          cur_inv_id=p_inv,
                          assigned_call_indices=late_stop_indices,
                          assigned_call_inferred=late_stop_inferred,
                          strict_call_assignment=False,
                          fallback_eids_out=late_stop_fb_eids,
                          prior_steps_out=late_stop_prior_steps,
                      )
                      if flush_steps_to_emit
                      else ({}, False)
                  )
                  late_stop_rows = (
                      transcript_mod.steps_to_rows(
                          flush_steps_to_emit,
                          cfg,
                          conversation_id,
                          invocation_id=p_inv,
                          trace_id=p_trace,
                          parent_span_id=p_span,
                          emitted_steps=emitted_steps,
                          emitted_planner_steps=emitted_planner_steps,
                          pending_user_input_hashes=pending_hook_user_hashes,
                          transcript_emitted_user_hashes=transcript_emitted_user_hashes,
                          step_tool_meta=step_tool_meta,
                          pending_planner_tool_names=pending_planner_tool_names,
                          planner_call_indices=late_stop_indices,
                          planner_call_inferred=late_stop_inferred,
                          planner_call_latencies=late_stop_eff_latencies,
                          planner_fallback_event_ids=late_stop_fb_eids,
                          planner_fallback_models=fallback_models_by_eid,
                          planner_failed_positions=failed_step_positions,
                          emitted_planner_meta=late_stop_meta,
                          hook_context=payload,
                      )
                      if flush_steps_to_emit
                      else []
                  )
                  _drop_prior_step_meta(late_stop_meta, late_stop_prior_steps)
                  rewound_late_stop = bool(has_new_turn_user)
                  late_stop_indexed_meta = (
                      [
                          m
                          for m in late_stop_meta
                          if isinstance(m.get("step_index"), int)
                          and not isinstance(m.get("step_index"), bool)
                      ]
                      if rewound_late_stop
                      else late_stop_meta
                  )
                  late_stop_comp_meta = (
                      [
                          (
                              m
                              if isinstance(m.get("step_index"), int)
                              and not isinstance(m.get("step_index"), bool)
                              else {**m, "call_index": None}
                          )
                          for m in late_stop_meta
                      ]
                      if rewound_late_stop
                      else late_stop_meta
                  )
                  if late_stop_rows and late_stop_indexed_meta:
                    _record_emitted_planner_calls(
                        late_stop_rows,
                        emitted_planner_call_indices,
                        emitted_planner_step_calls,
                        emitted_planner_meta=late_stop_indexed_meta,
                    )
                  late_stop_exec_fp = (
                      str(last_stopped.get("x") or "")
                      if bool(last_stopped.get("has_x"))
                      else ""
                  )
                  _record_completed_turn_calls(
                      flush_steps_to_emit,
                      late_stop_comp_meta,
                      last_turn_completed_calls,
                      privacy_mode=cfg.privacy_mode,
                      sanitize_mod=state_mod.sanitize_mod,
                      fallback_model=model_name,
                      execution_id=exec_id_str or str(st.get("turn_execution_id") or ""),
                      execution_fp=late_stop_exec_fp,
                      invocation_id=p_inv,
                      user_hash=str(
                          last_stopped.get("uh")
                          or st.get("turn_user_hash")
                          or ""
                      ),
                      user_hash_fn=transcript_mod.user_input_hash,
                      step_records=(
                          emitted_planner_step_records
                          if str(st.get("invocation_id") or "") == p_inv
                          else None
                      ),
                  )
                  _record_completed_exec_calls(
                      completed_exec_calls,
                      p_inv,
                      exec_id_str or str(st.get("turn_execution_id") or ""),
                      late_stop_indexed_meta,
                  )
                  rows.extend(late_stop_rows)
                  matched_consumed_transcript_retry = True
                  if last_stopped.get("empty_tx") or late_stop_indexed_meta:
                    lst_upd = dict(last_stopped)
                    lst_upd["empty_tx"] = False
                    if late_stop_indexed_meta:
                      _update_last_stopped_et_ec(
                          lst_upd, late_stop_meta, rewound=rewound_late_stop
                      )
                    st["last_stopped_turn"] = lst_upd
                  if not has_new_turn_user:
                    drained_undrained_stopped = True
            if not drained_undrained_stopped:
              st["transcript_path"] = pre_tail_path
              st["transcript_path_hash"] = pre_tail_path_hash
              st["transcript_offset"] = pre_tail_offset
              st["transcript_inode"] = pre_tail_inode
              st["transcript_prefix_digest"] = pre_tail_digest
              st["prior_transcript_offsets"] = dict(pre_tail_prior_offsets)
              st.pop("_active_cursor_reset", None)
          elif (
              not is_stopped_turn_retry
              and not matched_stopped_empty_tx
              and not emitted_pretailed_late
              and not stop_tx_rotated
              and has_new_turn_user
              and pretailed_post_steps
              and isinstance(last_stopped, Mapping)
              and str(last_stopped.get("i") or "") == inv_id
              and state_mod._is_hex_hash(str(last_stopped.get("t") or ""))
              and state_mod._is_hex_hash(str(last_stopped.get("s") or ""))
              and bool(exec_fp)
              and bool(last_stopped.get("has_x"))
              and str(last_stopped.get("x") or "") == exec_fp
              and not prompt_contradicts
              and not exec_num_contradicts
          ):
            # Late same-execution PostInvocation (e.g. invocationNum >= 1)
            # arriving after both Turn N's trailing post-Stop planner step and
            # Turn N+1's USER_INPUT have flushed: if the leading slice before
            # the new USER_INPUT matches this delivery (and no planner step
            # after the new USER_INPUT matches), flush only that leading slice
            # under last_stopped_turn and rewind the cursor so Turn N+1's
            # USER_INPUT stays unread without allocating a phantom invocation.
            first_new_u_pos_sc = next(
                (
                    idx
                    for idx, s in enumerate(pretailed_post_steps)
                    if _is_unemitted_user_input(s, eff_emitted_stop)
                ),
                0,
            )
            leading_sc_steps = list(pretailed_post_steps[:first_new_u_pos_sc])
            trailing_sc_steps = list(pretailed_post_steps[first_new_u_pos_sc + 1 :])
            # Compare actual in-memory content (never persisted to disk) so
            # metadata_only never matches a new turn's response on a bare
            # byte-length collision with a leading post-Stop step.
            sc_full_sig, sc_out_sig = _content_sigs(
                model_output,
                model_thinking,
                privacy_mode="full",
                sanitize_mod=state_mod.sanitize_mod,
            )
            if (
                leading_sc_steps
                and _has_unemitted_planner_response_match(
                    leading_sc_steps,
                    emitted_steps=eff_emitted_stop,
                    min_step_idx=None,
                    model_output=model_output,
                    model_thinking=model_thinking,
                    cur_full_sig=sc_full_sig,
                    cur_out_sig=sc_out_sig,
                    cur_telemetry=cur_telemetry,
                    fallback_model=model_name,
                    privacy_mode="full",
                    sanitize_mod=state_mod.sanitize_mod,
                    has_fb_step_idx=has_fb_step_idx,
                    fb_step_idx=fb_step_idx if has_fb_step_idx else None,
                    allow_empty_wildcard=False,
                )
                and not _has_unemitted_planner_response_match(
                    trailing_sc_steps,
                    emitted_steps=eff_emitted_stop,
                    min_step_idx=None,
                    model_output=model_output,
                    model_thinking=model_thinking,
                    cur_full_sig=sc_full_sig,
                    cur_out_sig=sc_out_sig,
                    cur_telemetry=cur_telemetry,
                    fallback_model=model_name,
                    privacy_mode="full",
                    sanitize_mod=state_mod.sanitize_mod,
                    has_fb_step_idx=has_fb_step_idx,
                    fb_step_idx=fb_step_idx if has_fb_step_idx else None,
                    allow_empty_wildcard=False,
                )
            ):
              p_inv_sc = str(last_stopped["i"])
              p_trace_sc = str(last_stopped["t"])
              p_span_sc = str(last_stopped["s"])
              sc_steps_to_emit = _filter_already_emitted_prior_steps(
                  leading_sc_steps, p_inv_sc, prev_stopped=last_stopped
              )
              sc_meta: list[dict[str, int | None]] = []
              sc_inferred: list[bool] = []
              sc_indices = (
                  _assign_planner_calls(
                      sc_steps_to_emit,
                      pending_llm_call_indices,
                      explicit_call_num=eff_call_idx,
                      cur_inv_id=p_inv_sc,
                      emitted_steps=emitted_steps,
                      emitted_planner_call_indices=emitted_planner_call_indices,
                      inferred_out=sc_inferred,
                  )
                  if sc_steps_to_emit
                  else []
              )
              sc_fb_eids: dict[str, str] = {}
              sc_prior_steps: set[int] = set()
              sc_eff_latencies, _ = (
                  _resolve_planner_step_latencies(
                      sc_steps_to_emit,
                      llm_call_latencies,
                      cur_inv_id=p_inv_sc,
                      assigned_call_indices=sc_indices,
                      assigned_call_inferred=sc_inferred,
                      strict_call_assignment=False,
                      fallback_eids_out=sc_fb_eids,
                      prior_steps_out=sc_prior_steps,
                  )
                  if sc_steps_to_emit
                  else ({}, False)
              )
              sc_rows = (
                  transcript_mod.steps_to_rows(
                      sc_steps_to_emit,
                      cfg,
                      conversation_id,
                      invocation_id=p_inv_sc,
                      trace_id=p_trace_sc,
                      parent_span_id=p_span_sc,
                      emitted_steps=emitted_steps,
                      emitted_planner_steps=emitted_planner_steps,
                      pending_user_input_hashes=pending_hook_user_hashes,
                      transcript_emitted_user_hashes=transcript_emitted_user_hashes,
                      step_tool_meta=step_tool_meta,
                      pending_planner_tool_names=pending_planner_tool_names,
                      planner_call_indices=sc_indices,
                      planner_call_inferred=sc_inferred,
                      planner_call_latencies=sc_eff_latencies,
                      planner_fallback_event_ids=sc_fb_eids,
                      planner_fallback_models=fallback_models_by_eid,
                      planner_failed_positions=failed_step_positions,
                      emitted_planner_meta=sc_meta,
                      hook_context=payload,
                  )
                  if sc_steps_to_emit
                  else []
              )
              _drop_prior_step_meta(sc_meta, sc_prior_steps)
              sc_indexed_meta = [
                  m
                  for m in sc_meta
                  if isinstance(m.get("step_index"), int)
                  and not isinstance(m.get("step_index"), bool)
              ]
              sc_comp_meta = [
                  (
                      m
                      if isinstance(m.get("step_index"), int)
                      and not isinstance(m.get("step_index"), bool)
                      else {**m, "call_index": None}
                  )
                  for m in sc_meta
              ]
              if sc_rows and sc_indexed_meta:
                _record_emitted_planner_calls(
                    sc_rows,
                    emitted_planner_call_indices,
                    emitted_planner_step_calls,
                    emitted_planner_meta=sc_indexed_meta,
                )
              sc_exec_fp = (
                  str(last_stopped.get("x") or "")
                  if bool(last_stopped.get("has_x"))
                  else ""
              )
              _record_completed_turn_calls(
                  sc_steps_to_emit,
                  sc_comp_meta,
                  last_turn_completed_calls,
                  privacy_mode=cfg.privacy_mode,
                  sanitize_mod=state_mod.sanitize_mod,
                  fallback_model=model_name,
                  execution_id=exec_id_str or str(st.get("turn_execution_id") or ""),
                  execution_fp=sc_exec_fp,
                  invocation_id=p_inv_sc,
                  user_hash=str(
                      last_stopped.get("uh") or st.get("turn_user_hash") or ""
                  ),
                  user_hash_fn=transcript_mod.user_input_hash,
                  step_records=(
                      emitted_planner_step_records
                      if str(st.get("invocation_id") or "") == p_inv_sc
                      else None
                  ),
              )
              _record_completed_exec_calls(
                  completed_exec_calls,
                  p_inv_sc,
                  exec_id_str or str(st.get("turn_execution_id") or ""),
                  sc_indexed_meta,
              )
              rows.extend(sc_rows)
              emitted_pretailed_late = True
              is_stopped_turn_retry = True
              matched_consumed_transcript_retry = True
              if last_stopped.get("empty_tx") or sc_indexed_meta:
                lst_upd_sc = dict(last_stopped)
                lst_upd_sc["empty_tx"] = False
                if sc_indexed_meta:
                  _update_last_stopped_et_ec(lst_upd_sc, sc_meta, rewound=True)
                st["last_stopped_turn"] = lst_upd_sc
              st["transcript_path"] = pre_tail_path
              st["transcript_path_hash"] = pre_tail_path_hash
              st["transcript_offset"] = pre_tail_offset
              st["transcript_inode"] = pre_tail_inode
              st["transcript_prefix_digest"] = pre_tail_digest
              st["prior_transcript_offsets"] = dict(pre_tail_prior_offsets)
              st.pop("_active_cursor_reset", None)
      elif not is_delayed_prior_retry:
        turn_exec_id = str(st.get("turn_execution_id") or "")
        cur_baseline = int(st.get("pre_inv_step_baseline") or 0)
        active_tx_rotated = (
            pre_peek_rotated
            if pretailed_post_steps is not None
            else _incoming_transcript_rotated(
                st,
                transcript_path,
                state_mod=state_mod,
                privacy_mode=cfg.privacy_mode,
            )
        )
        raw_active_user = payload.get("lastUserInput")
        raw_active_user_hash = (
            transcript_mod.user_input_hash(raw_active_user)
            if isinstance(raw_active_user, str) and raw_active_user.strip()
            else ""
        )
        turn_user_hash_cur = str(st.get("turn_user_hash") or "")
        stale_rot_prompt = bool(
            active_tx_rotated
            and raw_active_user_hash
            and turn_user_hash_cur
            and raw_active_user_hash != turn_user_hash_cur
        )
        same_active_exec_rotated = (
            active_tx_rotated
            and bool(exec_id_str)
            and bool(turn_exec_id)
            and exec_id_str == turn_exec_id
        )
        if is_stale_prior_tx or stale_rot_prompt:
          if pre_peek_saved is not None:
            (
                st["transcript_path"],
                st["transcript_path_hash"],
                st["transcript_offset"],
                st["transcript_inode"],
                st["transcript_prefix_digest"],
            ) = pre_peek_saved
            if pre_peek_prior_offsets is not None:
              st["prior_transcript_offsets"] = dict(pre_peek_prior_offsets)
            st.pop("_active_cursor_reset", None)
          pretailed_post_steps = None
          pre_peek_saved = None
          pre_peek_prior_offsets = None
          pre_peek_rotated = False
          matched_same_turn_fb = None
          matched_consumed_transcript_retry = True
          is_stopped_turn_retry = True
        elif active_tx_rotated and turn_user_hash_cur:
          if pretailed_post_steps is None:
            pre_tail_path_chk = str(st.get("transcript_path") or "")
            pre_tail_hash_chk = str(st.get("transcript_path_hash") or "")
            pre_tail_off_chk = int(st.get("transcript_offset") or 0)
            pre_tail_ino_chk = int(st.get("transcript_inode") or 0)
            pre_tail_dig_chk = str(st.get("transcript_prefix_digest") or "")
            pre_tail_poff_chk = dict(st.get("prior_transcript_offsets") or {})
            pretailed_post_steps = _tail_transcript_into_state(
                st,
                transcript_path,
                cfg.state_dir,
                state_mod=state_mod,
                transcript_mod=transcript_mod,
                privacy_mode=cfg.privacy_mode,
                env=env_map,
            )
            b_rot_chk = _transcript_cursor_rotated(
                pre_tail_path_chk,
                pre_tail_hash_chk,
                pre_tail_off_chk,
                pre_tail_ino_chk,
                st,
            )
            pre_peek_saved = (
                pre_tail_path_chk,
                pre_tail_hash_chk,
                pre_tail_off_chk,
                pre_tail_ino_chk,
                pre_tail_dig_chk,
            )
            pre_peek_prior_offsets = pre_tail_poff_chk
            pre_peek_rotated = b_rot_chk
          else:
            b_rot_chk = pre_peek_rotated
          eff_emitted_chk = set() if b_rot_chk else emitted_steps
          stale_prior_off_retry = False
          if (
              b_rot_chk
              and not pretailed_post_steps
              and transcript_path
              and state_mod.path_hash(transcript_path)
              in (pre_peek_prior_offsets or {})
          ):
            rot_full_chk, rot_out_chk = _content_sigs(
                model_output,
                model_thinking,
                privacy_mode=cfg.privacy_mode,
                sanitize_mod=state_mod.sanitize_mod,
            )
            rot_pm_chk = payload.get("modelName")
            rot_tel_chk = _extract_call_telemetry(
                payload,
                fallback_model=rot_pm_chk if isinstance(rot_pm_chk, str) else "",
            )
            stale_prior_off_retry = _matches_prior_completed_call(
                last_turn_completed_calls,
                cur_inv_id=inv_id,
                exec_fp=exec_fp,
                eff_call_idx=eff_call_idx,
                model_output=model_output,
                model_thinking=model_thinking,
                cur_full_sig=rot_full_chk,
                cur_out_sig=rot_out_chk,
                cur_telemetry=rot_tel_chk,
                privacy_mode=cfg.privacy_mode,
                require_prior_inv=True,
                fb_step_idx=fb_step_idx if has_fb_step_idx else None,
                active_user_hash=raw_active_user_hash,
                raw_active_user_hash=raw_active_user_hash,
            )
          if b_rot_chk and (
              stale_prior_off_retry
              or _is_stale_rotated_steps(
                  pretailed_post_steps,
                  emitted_steps=eff_emitted_chk,
                  turn_user_hash=turn_user_hash_cur,
                  transcript_mod=transcript_mod,
              )
          ):
            if pre_peek_saved is not None:
              (
                  st["transcript_path"],
                  st["transcript_path_hash"],
                  st["transcript_offset"],
                  st["transcript_inode"],
                  st["transcript_prefix_digest"],
              ) = pre_peek_saved
              if pre_peek_prior_offsets is not None:
                st["prior_transcript_offsets"] = dict(pre_peek_prior_offsets)
              st.pop("_active_cursor_reset", None)
            pretailed_post_steps = None
            pre_peek_saved = None
            pre_peek_prior_offsets = None
            pre_peek_rotated = False
            matched_same_turn_fb = None
            matched_consumed_transcript_retry = True
            is_stopped_turn_retry = True
        if is_stopped_turn_retry:
          pass
        elif (
            not active_tx_rotated
            and not same_active_exec_rotated
            and has_fb_step_idx
            and fb_step_idx in emitted_planner_steps
            and fb_step_idx < cur_baseline
        ):
          is_stopped_turn_retry = True
        elif (
            not same_active_exec_rotated
            and bool(exec_id_str)
            and (
                _has_completed_exec_call(
                    completed_exec_calls,
                    conversation_id,
                    exec_id_str,
                    eff_call_idx,
                    allow_any_call_when_none=True,
                )
                or has_prior_exec_record
            )
        ):
          if turn_exec_id:
            if exec_id_str != turn_exec_id:
              is_stopped_turn_retry = True
          else:
            # Turn's PreInvocation omitted executionId: only treat as a delayed
            # prior-turn retry when step bounds or prior-turn content+exec
            # signature confirm it is Turn 1's call rather than a fresh Turn 2
            # reusing the same executionId without an unemitted Turn 2
            # PLANNER_RESPONSE in the transcript.
            if (
                not active_tx_rotated
                and has_fb_step_idx
                and cur_baseline > 0
                and fb_step_idx < cur_baseline
            ):
              is_stopped_turn_retry = True
            elif not (
                not active_tx_rotated
                and has_fb_step_idx
                and fb_step_idx >= cur_baseline
            ):
              if pretailed_post_steps is None:
                pre_tail_path_b = str(st.get("transcript_path") or "")
                pre_tail_path_hash_b = str(st.get("transcript_path_hash") or "")
                pre_tail_offset_b = int(st.get("transcript_offset") or 0)
                pre_tail_inode_b = int(st.get("transcript_inode") or 0)
                pre_tail_digest_b = str(st.get("transcript_prefix_digest") or "")
                pre_tail_poff_b = dict(st.get("prior_transcript_offsets") or {})
                pretailed_post_steps = _tail_transcript_into_state(
                    st,
                    transcript_path,
                    cfg.state_dir,
                    state_mod=state_mod,
                    transcript_mod=transcript_mod,
                    privacy_mode=cfg.privacy_mode,
                    env=env_map,
                )
                b_rotated = _transcript_cursor_rotated(
                    pre_tail_path_b,
                    pre_tail_path_hash_b,
                    pre_tail_offset_b,
                    pre_tail_inode_b,
                    st,
                )
                if b_rotated and pre_peek_saved is None:
                  pre_peek_saved = (
                      pre_tail_path_b,
                      pre_tail_path_hash_b,
                      pre_tail_offset_b,
                      pre_tail_inode_b,
                      pre_tail_digest_b,
                  )
                  pre_peek_prior_offsets = pre_tail_poff_b
              else:
                if pre_peek_saved is not None:
                  (
                      pre_tail_path_b,
                      pre_tail_path_hash_b,
                      pre_tail_offset_b,
                      pre_tail_inode_b,
                      pre_tail_digest_b,
                  ) = pre_peek_saved
                  pre_tail_poff_b = (
                      dict(pre_peek_prior_offsets)
                      if pre_peek_prior_offsets is not None
                      else dict(st.get("prior_transcript_offsets") or {})
                  )
                else:
                  pre_tail_path_b = str(st.get("transcript_path") or "")
                  pre_tail_path_hash_b = str(st.get("transcript_path_hash") or "")
                  pre_tail_offset_b = int(st.get("transcript_offset") or 0)
                  pre_tail_inode_b = int(st.get("transcript_inode") or 0)
                  pre_tail_digest_b = str(st.get("transcript_prefix_digest") or "")
                  pre_tail_poff_b = dict(st.get("prior_transcript_offsets") or {})
                b_rotated = pre_peek_rotated
              eff_emitted_b = set() if b_rotated else emitted_steps
              eff_base_b = 0 if b_rotated else cur_baseline
              cur_full_a, cur_out_a = _content_sigs(
                  model_output,
                  model_thinking,
                  privacy_mode=cfg.privacy_mode,
                  sanitize_mod=state_mod.sanitize_mod,
              )
              raw_pm_a = payload.get("modelName")
              cur_tel_a = _extract_call_telemetry(
                  payload,
                  fallback_model=raw_pm_a if isinstance(raw_pm_a, str) else "",
              )
              active_new_user_indices = [
                  s.get("step_index")
                  for s in (pretailed_post_steps or [])
                  if _is_unemitted_user_input(s, eff_emitted_b)
                  and isinstance(s.get("step_index"), int)
                  and not isinstance(s.get("step_index"), bool)
              ]
              min_active_planner_idx = max(
                  eff_base_b,
                  (max(active_new_user_indices) + 1)
                  if active_new_user_indices
                  else 0,
              )
              has_active_planner_match = _has_unemitted_planner_response_match(
                  pretailed_post_steps,
                  emitted_steps=eff_emitted_b,
                  min_step_idx=min_active_planner_idx,
                  model_output=model_output,
                  model_thinking=model_thinking,
                  cur_full_sig=cur_full_a,
                  cur_out_sig=cur_out_a,
                  cur_telemetry=cur_tel_a,
                  fallback_model=model_name,
                  privacy_mode=cfg.privacy_mode,
                  sanitize_mod=state_mod.sanitize_mod,
                  has_fb_step_idx=has_fb_step_idx,
                  fb_step_idx=fb_step_idx if has_fb_step_idx else None,
              )
              raw_active_init = payload.get("initialNumSteps")
              active_init_steps = (
                  raw_active_init
                  if (
                      isinstance(raw_active_init, int)
                      and not isinstance(raw_active_init, bool)
                      and raw_active_init >= 0
                  )
                  else None
              )
              lst_active = st.get("last_stopped_turn")
              lst_uh_active = (
                  str(lst_active.get("uh") or "")
                  if isinstance(lst_active, Mapping)
                  else ""
              )
              raw_active_user = payload.get("lastUserInput")
              raw_active_user_hash = (
                  transcript_mod.user_input_hash(raw_active_user)
                  if isinstance(raw_active_user, str) and raw_active_user.strip()
                  else ""
              )
              pre_rotated_same_tx = bool(
                  st.get("turn_transcript_rotated")
                  and not active_tx_rotated
                  and not b_rotated
              )
              is_rotated_active = bool(
                  b_rotated or active_tx_rotated or pre_rotated_same_tx
              )
              rotated_tx_uh = ""
              if (
                  is_rotated_active
                  and not raw_active_user_hash
                  and not st.get("turn_user_hash")
              ):
                for u_step in (pretailed_post_steps or ()):
                  if _is_unemitted_user_input(u_step, eff_emitted_b):
                    u_txt = u_step.get("content")
                    if isinstance(u_txt, str) and u_txt.strip():
                      rotated_tx_uh = transcript_mod.user_input_hash(u_txt)
                      break
              active_user_hash = raw_active_user_hash or (
                  str(st.get("turn_user_hash") or "") or rotated_tx_uh
                  if is_rotated_active
                  else ""
              )
              has_rotated_turn2_evidence = bool(
                  st.get("turn_user_hash")
                  or pre_rotated_same_tx
                  or (0 in active_new_user_indices)
              )
              meta_active_retry_match = False
              if (
                  not has_active_planner_match
                  and cfg.privacy_mode == "metadata_only"
                  and not is_rotated_active
                  and bool(exec_fp)
                  and not any(
                      cur_tel_a.get(uk) is not None
                      for uk in ("in", "out", "th", "ca")
                  )
              ):
                active_post_en = _safe_nonneg_int(payload.get("executionNum"), 0)
                lst_en_active = (
                    _safe_nonneg_int(lst_active.get("en"), 0)
                    if isinstance(lst_active, Mapping)
                    else 0
                )
                active_en_contradicts = bool(
                    active_post_en > 0
                    and lst_en_active > 0
                    and active_post_en != lst_en_active
                )
                if not active_en_contradicts:
                  candidate_ps: set[int] = set()
                  for comp in last_turn_completed_calls:
                    comp_i = str(comp.get("i") or "")
                    if not comp_i or comp_i == inv_id:
                      continue
                    if str(comp.get("x") or "") != exec_fp:
                      continue
                    if eff_call_idx is not None and comp.get("c") not in (
                        None,
                        -1,
                        eff_call_idx,
                    ):
                      continue
                    comp_p = comp.get("p")
                    if (
                        not isinstance(comp_p, int)
                        or isinstance(comp_p, bool)
                        or comp_p < 0
                    ):
                      continue
                    if has_fb_step_idx and fb_step_idx != comp_p:
                      continue
                    if active_init_steps is not None and active_init_steps > comp_p:
                      continue
                    if (
                        active_init_steps is not None
                        and eff_base_b > 0
                        and active_init_steps >= eff_base_b
                    ):
                      continue
                    comp_uh = str(comp.get("uh") or lst_uh_active or "")
                    if (
                        raw_active_user_hash
                        and comp_uh
                        and raw_active_user_hash != comp_uh
                    ):
                      continue
                    if any(
                        comp.get(uk) is not None
                        for uk in ("in", "out", "th", "ca")
                    ):
                      continue
                    if not _telemetry_compatible(comp, cur_tel_a):
                      continue
                    if not (
                        str(comp.get("f") or "") == cur_full_a
                        or (not model_thinking and comp.get("o") == cur_out_a)
                    ):
                      continue
                    candidate_ps.add(comp_p)
                  if candidate_ps:
                    matched_ps = _matches_consumed_transcript_step_in_memory(
                        transcript_path,
                        pre_tail_offset_b,
                        candidate_ps,
                        model_output=model_output,
                        model_thinking=model_thinking,
                        cur_telemetry=cur_tel_a,
                        fallback_model=model_name,
                        sanitize_mod=state_mod.sanitize_mod,
                        transcript_mod=transcript_mod,
                    )
                    if matched_ps:
                      meta_active_retry_match = True
              if not has_active_planner_match and (
                  _matches_prior_completed_call(
                      last_turn_completed_calls,
                      cur_inv_id=inv_id,
                      exec_fp=exec_fp,
                      eff_call_idx=eff_call_idx,
                      model_output=model_output,
                      model_thinking=model_thinking,
                      cur_full_sig=cur_full_a,
                      cur_out_sig=cur_out_a,
                      cur_telemetry=cur_tel_a,
                      privacy_mode=cfg.privacy_mode,
                      require_prior_inv=True,
                      fb_step_idx=fb_step_idx if has_fb_step_idx else None,
                      ex_init_steps=active_init_steps,
                      block_rotated_zero_init=bool(
                          is_rotated_active
                          and active_init_steps == 0
                          and has_rotated_turn2_evidence
                      ),
                      active_user_hash=active_user_hash,
                      raw_active_user_hash=raw_active_user_hash,
                      fallback_user_hash=lst_uh_active,
                      allow_empty_wildcard=False,
                  )
                  or meta_active_retry_match
              ):
                is_stopped_turn_retry = True
                if b_rotated or (
                    pretailed_post_steps
                    and any(
                        str(s.get("type") or "").upper() != "CHECKPOINT"
                        for s in pretailed_post_steps
                    )
                ):
                  st["transcript_path"] = pre_tail_path_b
                  st["transcript_path_hash"] = pre_tail_path_hash_b
                  st["transcript_offset"] = pre_tail_offset_b
                  st["transcript_inode"] = pre_tail_inode_b
                  st["transcript_prefix_digest"] = pre_tail_digest_b
                  st["prior_transcript_offsets"] = dict(pre_tail_poff_b)
                  st.pop("_active_cursor_reset", None)
              elif b_rotated:
                pre_peek_rotated = True
        if (
            is_stopped_turn_retry
            and pre_peek_saved is not None
            and (
                pre_peek_rotated
                or (
                    pretailed_post_steps
                    and any(
                        str(s.get("type") or "").upper() != "CHECKPOINT"
                        for s in pretailed_post_steps
                    )
                )
            )
        ):
          (
              st["transcript_path"],
              st["transcript_path_hash"],
              st["transcript_offset"],
              st["transcript_inode"],
              st["transcript_prefix_digest"],
          ) = pre_peek_saved
          if pre_peek_prior_offsets is not None:
            st["prior_transcript_offsets"] = dict(pre_peek_prior_offsets)
          st.pop("_active_cursor_reset", None)

      if is_delayed_prior_retry:
        if not (bool(matched_prior_turn_fb.get("dr")) and not cfg.dry_run):
          content_obj = {
              "content": model_output,
              "content_bytes": len(model_output.encode("utf-8", errors="replace")),
          }
          if model_thinking:
            content_obj["thinking"] = model_thinking
            content_obj["thinking_bytes"] = len(
                model_thinking.encode("utf-8", errors="replace")
            )
          attrs: dict[str, Any] = {
              "source": "hook",
              "transcript_pending": True,
              **extra_1p,
          }
          if model_name:
            attrs["model"] = model_name
          if has_fb_step_idx:
            attrs["step_index"] = fb_step_idx
          if eff_call_idx is not None:
            attrs["call_index"] = eff_call_idx
          prior_lat_val = matched_prior_turn_fb.get("lat")
          prior_lat_ms = (
              {"total_ms": prior_lat_val}
              if isinstance(prior_lat_val, int)
              and not isinstance(prior_lat_val, bool)
              and prior_lat_val >= 0
              else None
          )
          rows.append(
              schema_mod.make_row(
                  **post_row_kind,
                  session_id=conversation_id,
                  invocation_id=str(matched_prior_turn_fb["i"]),
                  trace_id=str(matched_prior_turn_fb["t"]),
                  span_id=uuid.uuid4().hex[:16],
                  parent_span_id=str(matched_prior_turn_fb["s"]),
                  content=content_obj,
                  attributes=attrs,
                  latency_ms=prior_lat_ms,
                  event_id=str(matched_prior_turn_fb["e"]),
                  cfg=cfg,
              )
          )
      elif is_stopped_turn_retry:
        if (
            not matched_consumed_transcript_retry
            and matched_same_turn_fb is not None
            and eff_call_idx not in emitted_planner_call_indices
            and (model_output or model_thinking)
            and not (bool(matched_same_turn_fb.get("dr")) and not cfg.dry_run)
        ):
          content_obj = {
              "content": model_output,
              "content_bytes": len(model_output.encode("utf-8", errors="replace")),
          }
          if model_thinking:
            content_obj["thinking"] = model_thinking
            content_obj["thinking_bytes"] = len(
                model_thinking.encode("utf-8", errors="replace")
            )
          attrs = {
              "source": "hook",
              "transcript_pending": True,
              **extra_1p,
          }
          if model_name:
            attrs["model"] = model_name
          if has_fb_step_idx:
            attrs["step_index"] = fb_step_idx
          if eff_call_idx is not None:
            attrs["call_index"] = eff_call_idx
          # A matched fallback without "lat" was untimed; keep it untimed
          # rather than borrow a later attempt's latency.
          retry_lat_val = matched_same_turn_fb.get("lat")
          retry_lat_ms = (
              {"total_ms": retry_lat_val}
              if isinstance(retry_lat_val, int)
              and not isinstance(retry_lat_val, bool)
              and retry_lat_val >= 0
              else None
          )
          rows.append(
              schema_mod.make_row(
                  **post_row_kind,
                  session_id=conversation_id,
                  invocation_id=inv_id,
                  trace_id=trace_id,
                  span_id=uuid.uuid4().hex[:16],
                  parent_span_id=inv_span,
                  content=content_obj,
                  attributes=attrs,
                  latency_ms=retry_lat_ms,
                  event_id=str(matched_same_turn_fb["e"]),
                  cfg=cfg,
              )
          )
      elif matched_stopped_empty_tx and isinstance(last_stopped, Mapping):
        inv_id = str(last_stopped["i"])
        trace_id = str(last_stopped["t"])
        inv_span = str(last_stopped["s"])
        if model_output or model_thinking:
          content_obj = {
              "content": model_output,
              "content_bytes": len(model_output.encode("utf-8", errors="replace")),
          }
          if model_thinking:
            content_obj["thinking"] = model_thinking
            content_obj["thinking_bytes"] = len(
                model_thinking.encode("utf-8", errors="replace")
            )
          attrs = {
              "source": "hook",
              "transcript_pending": True,
              **extra_1p,
          }
          if model_name:
            attrs["model"] = model_name
          if has_fb_step_idx:
            attrs["step_index"] = fb_step_idx
          if eff_call_idx is not None:
            attrs["call_index"] = eff_call_idx
          lst_mutable = dict(last_stopped)
          raw_pm_att = payload.get("modelName")
          attach_tel = _extract_call_telemetry(
              payload,
              fallback_model=raw_pm_att if isinstance(raw_pm_att, str) else model_name,
          )
          matched_dry_run_fb = bool(lst_mutable.get("dr"))
          attach_lat_val: int | None = None
          if matched_same_turn_fb is not None:
            cand_att_lat = matched_same_turn_fb.get("lat")
            if (
                isinstance(cand_att_lat, int)
                and not isinstance(cand_att_lat, bool)
                and cand_att_lat >= 0
            ):
              attach_lat_val = cand_att_lat
          if attach_lat_val is None and matched_same_turn_fb is None:
            cand_att_lat = (
                llm_call_latencies.get(str(eff_call_idx))
                if eff_call_idx is not None
                else llm_call_latencies.get("_")
            )
            if (
                isinstance(cand_att_lat, int)
                and not isinstance(cand_att_lat, bool)
                and cand_att_lat >= 0
            ):
              attach_lat_val = cand_att_lat
          if matched_same_turn_fb is not None:
            attach_event_id = str(matched_same_turn_fb["e"])
            matched_dry_run_fb = bool(
                matched_same_turn_fb.get("dr") or lst_mutable.get("dr")
            )
          elif model_call_num is not None:
            disambig_fp = (
                f"x-{exec_fp}"
                if exec_fp
                else (f"s-{fb_step_idx}" if has_fb_step_idx else fb_fp)
            )
            fallback_step_key = (
                f"{inv_id}:call-{model_call_num}:{disambig_fp}"
                if has_same_turn_other_fb
                else f"{inv_id}:call-{model_call_num}"
            )
            attach_event_id = schema_mod.deterministic_event_id(
                conversation_id,
                "LLM_RESPONSE",
                fallback_step_key,
                "hook_fallback",
            )
            fb_rec = {
                "c": model_call_num,
                "i": inv_id,
                "t": trace_id,
                "s": inv_span,
                "f": fb_fp,
                "e": attach_event_id,
                **attach_tel,
            }
            is_dr_idx = bool(cfg.dry_run or matched_dry_run_fb)
            if is_dr_idx:
              fb_rec["dr"] = True
            matched_dry_run_fb = is_dr_idx
            if exec_fp:
              fb_rec["x"] = exec_fp
            if has_fb_step_idx:
              fb_rec["p"] = fb_step_idx
            if fb_out_sig and cfg.privacy_mode != "metadata_only":
              fb_rec["o"] = fb_out_sig
            attach_uh = str(
                (lst_mutable.get("uh") if isinstance(lst_mutable, Mapping) else "")
                or raw_post_user_hash
                or ""
            )
            if attach_uh:
              fb_rec["uh"] = attach_uh
            if attach_lat_val is not None:
              fb_rec["lat"] = attach_lat_val
            recent_fallbacks.append(fb_rec)
          else:
            unidx_sig, unidx_out_sig = _content_sigs(
                model_output,
                model_thinking,
                privacy_mode=cfg.privacy_mode,
                sanitize_mod=state_mod.sanitize_mod,
            )
            unidx_bytes = len(model_output.encode("utf-8", errors="replace")) + len(
                model_thinking.encode("utf-8", errors="replace")
            )
            unindexed_fbs = list(lst_mutable.get("unindexed_fbs") or [])
            matched_unidx_eid = ""
            for u_entry in reversed(unindexed_fbs):
              if not isinstance(u_entry, Mapping):
                continue
              u_p = u_entry.get("p")
              has_u_p = (
                  isinstance(u_p, int)
                  and not isinstance(u_p, bool)
                  and u_p >= 0
              )
              if has_fb_step_idx != has_u_p or (
                  has_fb_step_idx and u_p != fb_step_idx
              ):
                continue
              if not _telemetry_compatible(u_entry, attach_tel):
                continue
              u_rh = str(u_entry.get("rh") or "")
              u_rb = int(u_entry.get("rb") or 0)
              u_is_bytes = (
                  cfg.privacy_mode == "metadata_only"
                  or u_rh.startswith("bytes:")
              )
              u_has_usage = any(
                  u_entry.get(uk) is not None
                  and attach_tel.get(uk) is not None
                  and u_entry.get(uk) == attach_tel.get(uk)
                  for uk in ("in", "out", "th", "ca")
              )
              if (
                  not u_is_bytes
                  or u_has_usage
                  or (has_fb_step_idx and has_u_p and u_p == fb_step_idx)
              ) and (
                  (bool(u_rh) and u_rh == unidx_sig)
                  or (
                      (
                          not u_rh
                          or (
                              cfg.privacy_mode == "metadata_only"
                              and not u_rh.startswith("bytes:")
                          )
                      )
                      and u_rb > 0
                      and u_rb == unidx_bytes
                  )
              ):
                matched_unidx_eid = str(u_entry.get("e") or "")
                matched_dry_run_fb = bool(
                    u_entry.get("dr") or lst_mutable.get("dr")
                )
                break
            has_indexed_fb_for_inv = (
                lst_mutable.get("c") is not None
                or any(fb.get("i") == inv_id for fb in recent_fallbacks)
            )
            if not matched_unidx_eid and has_indexed_fb_for_inv:
              for fb in reversed(recent_fallbacks):
                if fb.get("i") != inv_id:
                  continue
                fb_x = str(fb.get("x") or "")
                if exec_fp and fb_x and exec_fp != fb_x:
                  continue
                fb_p = fb.get("p")
                has_fb_p = (
                    isinstance(fb_p, int)
                    and not isinstance(fb_p, bool)
                    and fb_p >= 0
                )
                if has_fb_step_idx and has_fb_p and fb_p != fb_step_idx:
                  continue
                if not _telemetry_compatible(fb, attach_tel):
                  continue
                if (
                    cfg.privacy_mode != "metadata_only"
                    and not model_thinking
                    and bool(unidx_out_sig)
                    and fb.get("o") == unidx_out_sig
                ):
                  matched_unidx_eid = str(fb.get("e") or "")
                  matched_dry_run_fb = bool(
                      fb.get("dr") or lst_mutable.get("dr")
                  )
                  break
            if (
                not matched_unidx_eid
                and not unindexed_fbs
                and not has_indexed_fb_for_inv
                and lst_mutable.get("emitted_fb")
                and lst_mutable.get("fb_event_id")
            ):
              prior_rh = str(lst_mutable.get("rh") or "")
              prior_rb = int(lst_mutable.get("rb") or 0)
              prior_is_bytes = (
                  cfg.privacy_mode == "metadata_only"
                  or prior_rh.startswith("bytes:")
              )
              prior_usage_ok = (not prior_is_bytes) or any(
                  attach_tel.get(uk) is not None
                  and attach_tel.get(uk) == lst_mutable.get(uk)
                  for uk in ("in", "out", "th", "ca")
              )
              if prior_usage_ok and (
                  (bool(prior_rh) and prior_rh == unidx_sig)
                  or (
                      (
                          not prior_rh
                          or (
                              cfg.privacy_mode == "metadata_only"
                              and not prior_rh.startswith("bytes:")
                          )
                      )
                      and prior_rb > 0
                      and prior_rb == unidx_bytes
                  )
              ):
                matched_unidx_eid = str(lst_mutable["fb_event_id"])
            if matched_unidx_eid:
              attach_event_id = matched_unidx_eid
            else:
              fallback_seq = int(st.get("fallback_seq") or 0) + 1
              st["fallback_seq"] = fallback_seq
              post_stop_step_key = (
                  f"{inv_id}:post-stop:s-{fb_step_idx}:seq-{fallback_seq}"
                  if has_fb_step_idx
                  else f"{inv_id}:post-stop:seq-{fallback_seq}"
              )
              attach_event_id = schema_mod.deterministic_event_id(
                  conversation_id,
                  "LLM_RESPONSE",
                  post_stop_step_key,
                  "hook_fallback",
              )
              new_unidx_entry: dict[str, Any] = {
                  "rh": unidx_sig,
                  "rb": unidx_bytes,
                  "e": attach_event_id,
                  **attach_tel,
              }
              if has_fb_step_idx:
                new_unidx_entry["p"] = fb_step_idx
              is_dr_unidx = bool(cfg.dry_run or matched_dry_run_fb)
              if is_dr_unidx:
                new_unidx_entry["dr"] = True
              unindexed_fbs.append(new_unidx_entry)
              lst_mutable["unindexed_fbs"] = unindexed_fbs[-8:]
              matched_dry_run_fb = is_dr_unidx
          lst_mutable["emitted_fb"] = True
          lst_mutable["fb_event_id"] = attach_event_id
          if model_output or model_thinking:
            attach_full_sig_rec, _ = _content_sigs(
                model_output,
                model_thinking,
                privacy_mode=cfg.privacy_mode,
                sanitize_mod=state_mod.sanitize_mod,
            )
            attach_bytes_rec = len(model_output.encode("utf-8", errors="replace")) + len(
                model_thinking.encode("utf-8", errors="replace")
            )
            if not lst_mutable.get("rh") and attach_full_sig_rec:
              lst_mutable["rh"] = attach_full_sig_rec
            if not lst_mutable.get("rb") and attach_bytes_rec > 0:
              lst_mutable["rb"] = attach_bytes_rec
          if eff_call_idx is not None:
            if (
                eff_call_idx not in pending_llm_call_indices
                and eff_call_idx not in emitted_planner_call_indices
            ):
              pending_llm_call_indices.append(eff_call_idx)
            raw_att_init = payload.get("initialNumSteps")
            att_init_steps = (
                raw_att_init
                if (
                    isinstance(raw_att_init, int)
                    and not isinstance(raw_att_init, bool)
                    and raw_att_init >= 0
                )
                else None
            )
            if att_init_steps is not None:
              _record_llm_call_bound(
                  llm_call_bounds, eff_call_idx, min_step=att_init_steps
              )
            if has_fb_step_idx:
              _record_llm_call_bound(
                  llm_call_bounds, eff_call_idx, exact_step=fb_step_idx
              )
            if lst_mutable.get("c") is None:
              lst_mutable["c"] = eff_call_idx
          if exec_id_str and not lst_mutable.get("has_x"):
            lst_mutable["x"] = exec_fp
            lst_mutable["has_x"] = True
          st["last_stopped_turn"] = lst_mutable
          if exec_id_str:
            _record_completed_exec_calls(
                completed_exec_calls,
                inv_id,
                exec_id_str,
                [{
                    "call_index": eff_call_idx,
                    "step_index": fb_step_idx if has_fb_step_idx else None,
                }],
            )
            attach_full_sig, attach_out_sig = _content_sigs(
                model_output,
                model_thinking,
                privacy_mode=cfg.privacy_mode,
                sanitize_mod=state_mod.sanitize_mod,
            )
            attach_comp: dict[str, Any] = {
                "i": inv_id,
                "c": eff_call_idx if eff_call_idx is not None else -1,
                "x": exec_fp,
                "f": attach_full_sig,
                "o": attach_out_sig,
                **attach_tel,
            }
            if has_fb_step_idx:
              attach_comp["p"] = fb_step_idx
            if matched_dry_run_fb:
              attach_comp["dr"] = True
            attach_comp_uh = str(
                (lst_mutable.get("uh") if isinstance(lst_mutable, Mapping) else "")
                or raw_post_user_hash
                or ""
            )
            if attach_comp_uh:
              attach_comp["uh"] = attach_comp_uh
            last_turn_completed_calls.append(attach_comp)
          if not (matched_dry_run_fb and not cfg.dry_run):
            if model_output.strip() or model_thinking.strip():
              att_is_error_like = bool(payload.get("error")) or (
                  model_output.lstrip().lower().startswith("error:")
              )
              att_fb_rec = _record_fallback_latency(
                  inv_id_val=inv_id,
                  call_idx=eff_call_idx,
                  out_text=model_output,
                  think_text=model_thinking,
                  model_val=model_name,
                  lat_ms=attach_lat_val,
                  is_new=False,
                  is_error_like=att_is_error_like,
                  err_text=str(payload.get("error") or ""),
                  out_truncated=model_output_truncated,
                  think_truncated=model_thinking_truncated,
              )
              if (
                  att_fb_rec is not None
                  and isinstance(attach_event_id, str)
                  and state_mod._is_valid_event_id(attach_event_id)
              ):
                att_fb_rec["eid"] = attach_event_id
              if att_is_error_like:
                _record_error_reply(
                    inv_id,
                    eff_call_idx,
                    model_output,
                    model_thinking,
                    post_error,
                    attach_event_id,
                    attach_lat_val,
                )
            rows.append(
                schema_mod.make_row(
                    **post_row_kind,
                    session_id=conversation_id,
                    invocation_id=inv_id,
                    trace_id=trace_id,
                    span_id=uuid.uuid4().hex[:16],
                    parent_span_id=inv_span,
                    content=content_obj,
                    attributes=attrs,
                    latency_ms=(
                        {"total_ms": attach_lat_val}
                        if attach_lat_val is not None
                        else None
                    ),
                    event_id=attach_event_id,
                    cfg=cfg,
                )
            )
      else:
        prev_current_call_index = st.get("current_call_index")
        attach_stopped_inv_id = (
            str(last_stopped.get("i") or "")
            if isinstance(last_stopped, Mapping)
            else ""
        )
        attach_stopped_exec_key = (
            f"{attach_stopped_inv_id}|{exec_id_str}:{eff_call_idx}"
            if (attach_stopped_inv_id and exec_id_str and eff_call_idx is not None)
            else ""
        )
        attach_stopped_uh = (
            str(last_stopped.get("uh") or "")
            if isinstance(last_stopped, Mapping)
            else ""
        )
        attach_stopped_prompt_ok = not raw_post_user_hash or (
            bool(attach_stopped_uh) and raw_post_user_hash == attach_stopped_uh
        )
        post_exec_num = _safe_nonneg_int(payload.get("executionNum"), 0)
        attach_stopped_en = (
            _safe_nonneg_int(last_stopped.get("en"), 0)
            if isinstance(last_stopped, Mapping)
            else 0
        )
        attach_exec_num_ok = not (
            post_exec_num > 0
            and attach_stopped_en > 0
            and post_exec_num != attach_stopped_en
        )
        # Reused-executionId post-Stop attach rule: when PreInvocation is
        # omitted after Stop, executionId matches last_stopped_turn,
        # lastUserInput is absent or unchanged, executionNum (if present on
        # both sides) matches, the transcript did not rotate, and no new
        # USER_INPUT step appeared in the transcript since Stop, an uncompleted
        # call (including invocationNum >= 1) attaches to last_stopped_turn
        # rather than allocating a phantom next invocation. Any of those
        # discriminators (distinct lastUserInput, distinct executionNum, a new
        # transcript USER_INPUT, or transcript rotation) opens a fresh turn.
        attach_has_conflicting_same_call_fb = bool(
            eff_call_idx is not None
            and matched_same_turn_fb is None
            and bool(attach_stopped_inv_id)
            and any(
                isinstance(r, Mapping)
                and str(r.get("i") or "") == attach_stopped_inv_id
                and r.get("c") == eff_call_idx
                for r in recent_fallbacks
            )
        )
        is_post_stop_attach_stopped_exec = bool(
            is_stopped_state
            and not stop_tx_rotated
            and not has_new_turn_user
            and isinstance(last_stopped, Mapping)
            and bool(attach_stopped_inv_id)
            and state_mod._is_hex_hash(str(last_stopped.get("t") or ""))
            and state_mod._is_hex_hash(str(last_stopped.get("s") or ""))
            and bool(exec_fp)
            and bool(last_stopped.get("has_x"))
            and str(last_stopped.get("x") or "") == exec_fp
            and attach_stopped_prompt_ok
            and attach_exec_num_ok
            and not attach_has_conflicting_same_call_fb
            and not (
                attach_stopped_exec_key
                and attach_stopped_exec_key in completed_exec_calls
            )
        )
        is_post_stop_missing_preinv = (
            is_stopped_state and not is_post_stop_attach_stopped_exec
        )
        if is_post_stop_attach_stopped_exec and isinstance(last_stopped, Mapping):
          inv_id = attach_stopped_inv_id
          trace_id = str(last_stopped["t"])
          inv_span = str(last_stopped["s"])
          exec_call_key = attach_stopped_exec_key
          prev_stopped_post_backlog = {}
          prior_llm_call_latencies_post: dict[str, int] = {}
          prior_pending_llm_call_indices_post: list[int] = []
          prior_llm_call_bounds_post: dict[str, dict[str, Any]] = {}
          prior_emitted_planner_call_indices_post: set[int] = set()
        elif is_post_stop_missing_preinv:
          inv_num = _alloc_invocation_num(st)
          trace_id = uuid.uuid4().hex
          inv_id = state_mod.normalize_inv_id(f"{conversation_id}:inv-{inv_num}")
          inv_span = uuid.uuid4().hex[:16]
          st["invocation_num"] = inv_num
          st["trace_id"] = trace_id
          st["invocation_id"] = inv_id
          st["invocation_span_id"] = inv_span
          st["invocation_start_ms"] = now_ms
          st["fallback_seq"] = 0
          st["current_call_index"] = None
          if model_call_num is None:
            eff_call_idx = None
          prior_llm_call_latencies_post = dict(llm_call_latencies)
          prior_pending_llm_call_indices_post = list(pending_llm_call_indices)
          prior_llm_call_bounds_post = dict(llm_call_bounds)
          prior_emitted_planner_call_indices_post = set(
              emitted_planner_call_indices
          )
          pending_llm_call_indices.clear()
          llm_call_bounds.clear()
          llm_call_start_ms.clear()
          llm_call_identity.clear()
          llm_call_attempts.clear()
          llm_call_latencies.clear()
          if not bool(st.get("turn_active", False)):
            st["pending_unindexed_empty_calls"] = 0
          st["unindexed_post_latched"] = False
          st["tool_since_last_post"] = False
          st["tool_planner_floor"] = 0
          st["unplaced_tool_runs"] = 0
          st["turn_seen_user_input"] = False
          st["turn_post_undrained"] = False
          st["prior_turn_clean_drain"] = False
          emitted_planner_call_indices.clear()
          emitted_planner_step_calls.clear()
          emitted_planner_step_records.clear()
          stop_retry_replies.clear()
          stop_retry_destinations.clear()
          if stop_tx_rotated:
            emitted_steps.clear()
            emitted_planner_steps.clear()
            step_tool_meta.clear()
            pending_planner_tool_names.clear()
            llm_fallback_latencies.clear()
            llm_call_errors.clear()
            llm_error_replies.clear()
            st["pending_unindexed_empty_calls"] = 0
            st["unindexed_post_latched"] = False
            st["tool_since_last_post"] = False
            st["turn_seen_user_input"] = False
            st["turn_post_undrained"] = False
            st["prior_turn_clean_drain"] = False
            st["pre_inv_step_baseline"] = 0
            _record_prior_transcript_path_hash(
                st, pre_tail_path_hash, str(st.get("transcript_path_hash") or "")
            )
          prior_completed_post_backlog = list(last_turn_completed_calls)
          last_turn_completed_calls[:] = [
              c for c in last_turn_completed_calls if c.get("x") and c.get("i")
          ]
          _snapshot_prior_turn_identity()
          prev_stopped_post_backlog = (
              dict(last_stopped)
              if isinstance(last_stopped, Mapping)
              else {}
          )
          st["turn_active"] = True
          st["turn_execution_id"] = exec_id_str[:128]
          st["turn_execution_num"] = None
          st["turn_user_hash"] = raw_post_user_hash
          st["last_stopped_turn"] = {}
          st["turn_had_post_inv"] = True
          st["turn_had_tx_planner"] = False
          st["turn_emitted_tx_count"] = 0
          st["turn_transcript_rotated"] = bool(stop_tx_rotated)
          matched_same_turn_fb = None
          has_same_turn_other_fb = False
          _clear_reply_text(st)
          exec_call_key = (
              f"{inv_id}|{exec_id_str}:{eff_call_idx}"
              if (exec_id_str and eff_call_idx is not None)
              else ""
          )
        else:
          prev_stopped_post_backlog = {}
          prior_completed_post_backlog = []
          prior_llm_call_latencies_post = {}
          prior_pending_llm_call_indices_post = []
          prior_llm_call_bounds_post = {}
          prior_emitted_planner_call_indices_post = set()
          st["turn_had_post_inv"] = True
        post_call_latency_ms: int | None = None
        post_was_new_call = False
        was_unidx_post_latched = bool(st.get("unindexed_post_latched", False))
        was_tool_since_last_post = bool(st.get("tool_since_last_post", False))
        was_tool_planner_floor = _tool_planner_floor()
        st["tool_since_last_post"] = False
        has_post_txt_p = bool(model_output.strip() or model_thinking.strip())
        post_is_error_like = bool(payload.get("error")) or (
            model_output.lstrip().lower().startswith("error:")
        )
        post_err_sig = _error_sig(str(payload.get("error") or ""), model_output)

        norm_post_inv_id = _norm_fb_inv(inv_id)

        def _has_same_turn_fallback(target_c_val: int) -> bool:
          return any(
              fb.get("i") == norm_post_inv_id and fb.get("c") == target_c_val
              for fb in llm_fallback_latencies
          )

        def _matching_same_turn_fallback_latency(
            target_c_val: int,
        ) -> tuple[bool, int | None, str | None, dict[str, Any] | None]:
          if not has_post_txt_p:
            return False, None, None, None
          pf_sig, po_sig = _content_sigs(
              model_output,
              model_thinking,
              privacy_mode=cfg.privacy_mode,
              sanitize_mod=state_mod.sanitize_mod,
          )
          # A report repeats only one that failed alike: one that does not
          # fail takes no failed call's record, nor the other way, nor one
          # that failed with another error. Nor does it take the record of a
          # failed call's partial reply whose message came, which waits for
          # that reply's step.
          for fb in reversed(llm_fallback_latencies):
            if (
                fb.get("i") == norm_post_inv_id
                and fb.get("c") == target_c_val
                and bool(fb.get("e")) is post_is_error_like
                and not _error_sigs_differ(fb.get("es"), post_err_sig)
                and fb.get("r") is not True
                and _fallback_matches_sigs(
                    fb,
                    s_full=pf_sig,
                    s_out=po_sig,
                    has_thinking=bool(model_thinking.strip()),
                    s_model=model_name.strip(),
                    target_call=target_c_val if target_c_val >= 0 else None,
                    is_prior_bucket=False,
                    require_prior_turn=False,
                )
            ):
              return (
                  True,
                  _extract_valid_fb_lat(fb),
                  _extract_valid_fb_eid(fb),
                  fb,
              )
          return False, None, None, None

        matched_retry_eid: str | None = None
        # The record that this report matched before the batch, if any.
        matched_retry_fb: dict[str, Any] | None = None
        post_model_tag = state_mod.normalize_model_tag(payload.get("modelName"))
        raw_post_exec_num = payload.get("executionNum")
        post_exec_num: int | None = (
            raw_post_exec_num
            if isinstance(raw_post_exec_num, int)
            and not isinstance(raw_post_exec_num, bool)
            and 0 <= raw_post_exec_num <= _MAX_INT64
            else None
        )
        post_identity = (post_model_tag, exec_id_str, post_exec_num)
        # What tells this report from another one of the same attempt.
        post_report_sigs = {
            "reply_sig": (
                _content_sigs(
                    model_output,
                    model_thinking,
                    privacy_mode=cfg.privacy_mode,
                    sanitize_mod=state_mod.sanitize_mod,
                )[0]
                if has_post_txt_p
                else ""
            ),
            "err_sig": post_err_sig,
        }

        def _end_call_start(key: str) -> tuple[int | None, dict[str, Any]]:
          # Ends the pending start under `key`, if any, with this report of
          # its call, and returns it with its identity. The attempts that the
          # call's retries left stay known, and so does this one, so that a
          # repeated report of it is known during a later retry.
          ended_id = llm_call_identity.pop(key, None) or {}
          if ended_id.get("l"):
            llm_call_identity[key] = {"l": ended_id["l"]}
          call_num_val = int(key) if key != "_" else -1
          llm_call_attempts[:] = [
              a
              for a in llm_call_attempts
              if a["c"] != call_num_val or "w" not in a
          ]
          ended_ms = llm_call_start_ms.pop(key, None)
          held = st.get("held_report")
          if ended_ms is not None and held and held["k"] == key:
            # The report held for this one is an earlier attempt's after all.
            st["held_report"] = None
          if ended_ms is not None:
            # The call runs again: its step can still come.
            llm_error_replies[:] = [
                er
                for er in llm_error_replies
                if er["c"] != call_num_val or er.get("d") is not True
            ]
          if ended_ms is not None and any(
              v is not None and v != "" for v in post_identity
          ):
            _keep_call_attempt({
                "c": call_num_val,
                **{
                    k: v
                    for k, v in (
                        ("m", post_model_tag),
                        ("x", exec_id_str[:128]),
                        ("n", post_exec_num),
                    )
                    if v is not None and v != ""
                },
                "f": post_report_sigs["reply_sig"],
                "e": post_report_sigs["err_sig"],
                **(
                    {"o": True}
                    if post_model_tag
                    and ended_id.get("m") == post_model_tag
                    and not exec_id_str
                    and post_exec_num is None
                    and post_report_sigs["reply_sig"]
                    and not post_is_error_like
                    else {}
                ),
            })
          return ended_ms, ended_id

        # Whether this PostInvocation left the pending start of its call to
        # another attempt.
        post_of_other_attempt = False
        # Whether it is the report of an attempt that a retry left, coming
        # after the retry's own report ended the start: no attempt of its
        # call runs then.
        post_left_after_report = False
        # The key of the pending start whose attempt this report, taken for an
        # earlier attempt's, can still be of: its reply is held then.
        post_held_key = ""
        # The execution of the start that this PostInvocation ended, if its
        # PreInvocation named one, and the steps that its call started with.
        post_start_exec = ""
        post_start_steps: int | None = None
        if (
            model_call_num == 0
            and set(llm_call_start_ms) == {"_"}
            and not is_late_call0_report
            and not _start_of_other_attempt("_", *post_identity)
            and not _report_of_left_attempt("_", *post_identity)
            and not _report_of_ended_attempt(
                "_", *post_identity, **post_report_sigs
            )
        ):
          # The turn's first call started without a call number and reports
          # with one: the only pending start is that call's. A start past a
          # reply of the turn is of a later call, and this report a late one.
          llm_call_start_ms["0"] = llm_call_start_ms.pop("_")
          if "_" in llm_call_identity:
            llm_call_identity["0"] = llm_call_identity.pop("_")
          for attempt in llm_call_attempts:
            if attempt["c"] == -1:
              attempt["c"] = 0
        post_start_before_tool = _start_before_tool(
            "_" if eff_call_idx is None else str(eff_call_idx)
        )
        if eff_call_idx is not None:
          call_lat_key = str(eff_call_idx)
          # A report of an earlier attempt leaves the pending start to the
          # later attempt. If it repeats a reply that this call recorded, it
          # resolves to that reply. One of the same model and execution is
          # the later attempt's own report, even when its text is the same.
          other_start = _start_of_other_attempt(call_lat_key, *post_identity)
          rep_ok, rep_lat, _, _ = (
              _matching_same_turn_fallback_latency(eff_call_idx)
              if other_start
              else (False, None, None, None)
          )
          other_attempt = other_start and (
              rep_ok
              or _report_of_left_attempt(call_lat_key, *post_identity)
              or _report_of_ended_attempt(
                  call_lat_key, *post_identity, **post_report_sigs
              )
          )
          if (
              other_attempt
              and not rep_ok
              and _may_be_running_attempts(
                  call_lat_key, *post_identity, **post_report_sigs
              )
          ):
            post_held_key = call_lat_key
          # So is the report of an attempt that a retry left when it comes
          # after the retry's own report ended the start.
          left_after_report = (
              call_lat_key not in llm_call_start_ms
              and _report_of_left_attempt(call_lat_key, *post_identity)
          )
          if left_after_report:
            rep_ok, rep_lat, _, _ = _matching_same_turn_fallback_latency(
                eff_call_idx
            )
          post_of_other_attempt = other_attempt or left_after_report
          post_left_after_report = left_after_report
          # Without a sign of another attempt, a report of another model is
          # the call's own: the model can change while the call runs. One of
          # another execution is of an attempt whose PreInvocation was
          # missed. Either keeps its reply, without a latency, as the start
          # cannot be told to be its own. So does a report that does not
          # tell the retry from an attempt that it left, which leaves the
          # start to the other one's report.
          post_keeps_start = (
              other_start
              and _executions_differ(
                  llm_call_identity.get(call_lat_key) or {},
                  exec_id_str,
                  post_exec_num,
              )
          ) or _may_be_earlier_attempt(call_lat_key, *post_identity)
          if post_keeps_start and not post_of_other_attempt:
            _mark_start_undecided(call_lat_key)
          call_start_ms, ended_id = (
              (None, {})
              if post_of_other_attempt or post_keeps_start
              else _end_call_start(call_lat_key)
          )
          post_start_exec = str(ended_id.get("x") or "")
          # Any recorded start means a PreInvocation began a new call, even
          # when that start cannot time it.
          post_was_new_call = call_start_ms is not None
          if (
              _is_valid_call_start(call_start_ms)
              and not other_start
              and not post_start_before_tool
          ):
            post_call_latency_ms = now_ms - call_start_ms
            llm_call_latencies[call_lat_key] = post_call_latency_ms
          elif post_was_new_call or post_keeps_start:
            # The clock stepped backward, the start is stale or before a
            # tool, or it is not known to be this report's: leave this call
            # untimed rather than report 0, a tool's run time or an earlier
            # attempt's latency.
            llm_call_latencies.pop(call_lat_key, None)
          elif rep_ok:
            post_call_latency_ms = rep_lat
          elif other_attempt:
            llm_call_latencies.pop(call_lat_key, None)
          elif left_after_report:
            # The latency of the retry that ran the call stays the call's.
            pass
          elif was_tool_since_last_post or has_same_turn_other_fb:
            llm_call_latencies.pop(call_lat_key, None)
          elif has_post_txt_p:
            fb_ok_p, fb_lat_p, fb_eid_p, fb_rec_p = (
                _matching_same_turn_fallback_latency(eff_call_idx)
            )
            if fb_ok_p:
              post_call_latency_ms = fb_lat_p
              matched_retry_eid = fb_eid_p
              matched_retry_fb = fb_rec_p
            else:
              llm_call_latencies.pop(call_lat_key, None)
          else:
            if _has_same_turn_fallback(eff_call_idx):
              llm_call_latencies.pop(call_lat_key, None)
            elif call_lat_key in llm_call_latencies:
              post_call_latency_ms = llm_call_latencies[call_lat_key]
        else:
          unidx_other_start = _start_of_other_attempt("_", *post_identity)
          unidx_other_attempt = unidx_other_start and (
              _matching_same_turn_fallback_latency(-1)[0]
              or _report_of_left_attempt("_", *post_identity)
              or _report_of_ended_attempt(
                  "_", *post_identity, **post_report_sigs
              )
          )
          if unidx_other_attempt and _may_be_running_attempts(
              "_", *post_identity, **post_report_sigs
          ):
            post_held_key = "_"
          # So is the report of an attempt that a retry left when it comes
          # after the retry's own report ended the start.
          unidx_left_after_report = (
              "_" not in llm_call_start_ms
              and _report_of_left_attempt("_", *post_identity)
          )
          # A late report of an earlier attempt reports no call: it leaves the
          # running attempt's report to latch the call.
          post_of_other_attempt = (
              unidx_other_attempt or unidx_left_after_report
          )
          post_left_after_report = unidx_left_after_report
          if not post_of_other_attempt:
            st["unindexed_post_latched"] = True
          # As with a call number, a report without a sign of another attempt,
          # or one that does not tell the two apart, keeps its reply, without
          # a latency.
          post_keeps_start = (
              unidx_other_start
              and _executions_differ(
                  llm_call_identity.get("_") or {}, exec_id_str, post_exec_num
              )
          ) or _may_be_earlier_attempt("_", *post_identity)
          if post_keeps_start and not post_of_other_attempt:
            _mark_start_undecided("_")
          call_start_ms, ended_id = (
              (None, {})
              if post_of_other_attempt or post_keeps_start
              else _end_call_start("_")
          )
          post_start_steps = ended_id.get("b")
          post_was_new_call = call_start_ms is not None
          if (
              _is_valid_call_start(call_start_ms)
              and not unidx_other_start
              and not post_start_before_tool
          ):
            post_call_latency_ms = now_ms - call_start_ms
            llm_call_latencies["_"] = post_call_latency_ms
          elif post_was_new_call or post_keeps_start:
            llm_call_latencies.pop("_", None)
          elif unidx_other_attempt:
            llm_call_latencies.pop("_", None)
          elif unidx_left_after_report:
            # The latency of the retry that ran the call stays the call's.
            pass
          elif (
              was_tool_since_last_post
              and has_post_txt_p
              and int(st.get("pending_unindexed_empty_calls") or 0) > 0
          ):
            # The latency of an earlier call whose empty step is still to
            # come stays that step's: a report with text after a tool is of
            # the next call.
            pass
          elif not was_unidx_post_latched or was_tool_since_last_post:
            llm_call_latencies.pop("_", None)
          elif has_post_txt_p:
            fb_ok_u, fb_lat_u, fb_eid_u, fb_rec_u = (
                _matching_same_turn_fallback_latency(-1)
            )
            if fb_ok_u:
              post_call_latency_ms = fb_lat_u
              matched_retry_eid = fb_eid_u
              matched_retry_fb = fb_rec_u
            else:
              llm_call_latencies.pop("_", None)
          else:
            if _has_same_turn_fallback(-1):
              llm_call_latencies.pop("_", None)
            elif "_" in llm_call_latencies:
              post_call_latency_ms = llm_call_latencies["_"]
        if not post_model_tag and ended_id.get("m"):
          # The report names no model, but its call's start does. The last
          # model seen can be that of an earlier call's or attempt's step.
          model_name = ended_id["m"]
          st["last_model"] = model_name
        # A late report of an earlier attempt whose call another attempt now
        # runs tells nothing of the running attempt: it moves no call index
        # and bounds no call's steps.
        if (
            model_call_num is not None
            and not is_post_stop_attach_stopped_exec
            and not post_of_other_attempt
            and not is_late_call0_report
        ):
          st["current_call_index"] = model_call_num
        raw_post_init = payload.get("initialNumSteps")
        post_init_steps = (
            raw_post_init
            if (
                isinstance(raw_post_init, int)
                and not isinstance(raw_post_init, bool)
                and raw_post_init >= 0
            )
            else None
        )
        # The steps around the reply of a report without a call number: past
        # the last tool and the steps that its call started with, or the one
        # that the report names.
        post_reply_bounds = (
            [fb_step_idx - 1, fb_step_idx]
            if has_fb_step_idx
            else [
                max(
                    _last_tool_step(),
                    *(
                        n - 1
                        for n in (post_init_steps, post_start_steps)
                        if n is not None
                    ),
                    -1,
                ),
                -1,
            ]
        )
        had_prev_call_bounds = bool(llm_call_bounds)
        bounds_call_idx = None if post_of_other_attempt else eff_call_idx
        if bounds_call_idx is not None and post_init_steps is not None:
          _record_llm_call_bound(
              llm_call_bounds, bounds_call_idx, min_step=post_init_steps
          )
        if bounds_call_idx is not None and has_fb_step_idx:
          _record_llm_call_bound(
              llm_call_bounds, bounds_call_idx, exact_step=fb_step_idx
          )
        active_pre_path = str(st.get("transcript_path") or "")
        active_pre_hash = str(st.get("transcript_path_hash") or "")
        active_pre_off = int(st.get("transcript_offset") or 0)
        active_pre_ino = int(st.get("transcript_inode") or 0)
        new_steps = (
            pretailed_post_steps
            if pretailed_post_steps is not None
            else _tail_transcript_into_state(
                st,
                transcript_path,
                cfg.state_dir,
                state_mod=state_mod,
                transcript_mod=transcript_mod,
                privacy_mode=cfg.privacy_mode,
                env=env_map,
            )
        )
        post_reconciled_meta: list[dict[str, int | None]] = []
        if (
            (pretailed_post_steps is not None and pre_peek_rotated)
            or (
                pretailed_post_steps is None
                and _transcript_cursor_rotated(
                    active_pre_path,
                    active_pre_hash,
                    active_pre_off,
                    active_pre_ino,
                    st,
                )
            )
        ):
          if bool(st.get("_active_cursor_reset")):
            emitted_steps.clear()
            emitted_planner_steps.clear()
            step_tool_meta.clear()
            pending_planner_tool_names.clear()
            st["pre_inv_step_baseline"] = 0
            st["turn_emitted_tx_count"] = 0
            post_reconciled_meta = _reconcile_active_cursor_reset_steps(
                new_steps, inv_id, active_call_num=eff_call_idx
            )
          else:
            _clear_per_file_step_tracking(inv_id)
            st["pre_inv_step_baseline"] = 0
          _record_prior_transcript_path_hash(
              st,
              pre_peek_saved[1]
              if (pretailed_post_steps is not None and pre_peek_saved is not None)
              else active_pre_hash,
              str(st.get("transcript_path_hash") or ""),
          )
          st["turn_transcript_rotated"] = True
          _prune_fallback_latencies_for_rotation(inv_id)
          st["pending_unindexed_empty_calls"] = 0
          st["unindexed_post_latched"] = False
          st["tool_since_last_post"] = False
          st["tool_planner_floor"] = 0
          st["unplaced_tool_runs"] = 0
          st["turn_seen_user_input"] = False
        elif (
            is_stopped_state
            and not stop_tx_rotated
            and prev_stopped_post_backlog
            and new_steps
        ):
          post_cur_sig, post_out_sig_cur = _content_sigs(
              model_output,
              model_thinking,
              privacy_mode=cfg.privacy_mode,
              sanitize_mod=state_mod.sanitize_mod,
          )
          post_tel_cur = _extract_call_telemetry(
              payload,
              fallback_model=str(payload.get("modelName") or model_name or ""),
          )
          split_headless = bool(model_output) and not _has_unemitted_planner_response_match(
              new_steps,
              emitted_steps=emitted_steps,
              min_step_idx=None,
              model_output=model_output,
              model_thinking=model_thinking,
              cur_full_sig=post_cur_sig,
              cur_out_sig=post_out_sig_cur,
              cur_telemetry=post_tel_cur,
              fallback_model=model_name,
              privacy_mode=cfg.privacy_mode,
              sanitize_mod=state_mod.sanitize_mod,
          )
          new_steps, post_drained_floor = _split_and_emit_undrained_prior_steps(
              new_steps,
              prev_stopped_post_backlog,
              cur_path_hash=str(st.get("transcript_path_hash") or ""),
              split_if_no_user=split_headless,
              allow_missing_tx=True,
              extra_completed_calls=prior_completed_post_backlog,
              prior_call_latencies=prior_llm_call_latencies_post,
              prior_pending_calls=prior_pending_llm_call_indices_post,
              prior_call_bounds=prior_llm_call_bounds_post,
              prior_emitted_calls=prior_emitted_planner_call_indices_post,
          )
          if (
              not prior_pending_llm_call_indices_post
              and not any(
                  fb.get("i") != norm_post_inv_id
                  for fb in llm_fallback_latencies
              )
          ) and (
              prev_stopped_post_backlog.get("up") is False
              or (
                  prev_stopped_post_backlog.get("ca") is True
                  and post_drained_floor > 0
              )
          ):
            st["prior_turn_clean_drain"] = True
        elif (
            is_stopped_state
            and not stop_tx_rotated
            and prev_stopped_post_backlog
            and prev_stopped_post_backlog.get("up") is False
            and not prior_pending_llm_call_indices_post
            and not any(
                fb.get("i") != norm_post_inv_id for fb in llm_fallback_latencies
            )
        ):
          st["prior_turn_clean_drain"] = True
        if prev_stopped_post_backlog.get("ca") is True and not st.get(
            "turn_transcript_rotated"
        ):
          prior_turn_pending_calls[:] = prior_pending_llm_call_indices_post
          prior_turn_cut_calls[:] = [
              c
              for c in prev_stopped_post_backlog.get("cx") or []
              if c in prior_turn_pending_calls
          ]
        prior_emitted_floor = (
            (max(emitted_planner_steps) + 1) if emitted_planner_steps else 0
        )
        _update_last_assistant_from_steps(
            st, new_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
        )

        baseline = max(
            int(st.get("pre_inv_step_baseline") or 0),
            post_init_steps or 0,
            prior_emitted_floor
            if (is_post_stop_missing_preinv or is_post_stop_attach_stopped_exec)
            else 0,
        )
        if is_post_stop_missing_preinv or is_post_stop_attach_stopped_exec:
          st["pre_inv_step_baseline"] = baseline
        prev_emitted_planner_steps = set(emitted_planner_steps)
        prev_emitted_planner_call_indices = set(emitted_planner_call_indices)
        prev_emitted_planner_step_calls = dict(emitted_planner_step_calls)
        prev_completed_exec_had_key = bool(
            exec_call_key and exec_call_key in completed_exec_calls
        )
        prev_completed_exec_keys = set(completed_exec_calls)
        emitted_rows: list[dict[str, Any]] = []
        post_planner_meta: list[dict[str, int | None]] = []
        matched_current_post_in_tail = False
        # The row of this failed call's own message, when that flushed ahead
        # of the report and the report writes a row for the call's thinking.
        post_own_em_row: dict[str, Any] | None = None
        # The steps of the batch that took the records of earlier calls, and
        # those records.
        post_earlier_reply_steps: set[int] = set()
        post_earlier_reply_fbs: list[dict[str, Any]] = []
        post_lat_diag: dict[str, bool] = {}
        post_err_txt = str(payload.get("error") or "").strip()
        post_err_rec: dict[str, Any] | None = None
        post_failed_call: int | None = None
        post_settled_calls: set[int] = set()
        post_em_owners: dict[int, set[int]] = {}
        post_turn_exec = str(st.get("turn_execution_id") or "")
        # Whether this PostInvocation is of another execution than the turn.
        post_other_exec = bool(
            post_turn_exec
            and exec_id_str
            and exec_id_str[:128] != post_turn_exec
        )
        # Whether this PostInvocation is the first report of its call in this
        # turn's execution. A late one of another execution, or of an earlier
        # attempt whose call another attempt now runs, or a repeated one for
        # a call that is pending, has a step or completed, is not: it notes
        # nothing and its message settles no call, as it must not settle a
        # live call, or bring back a note that one already took.
        # One without a call number whose PreInvocation was missed reports
        # its call, unless a PostInvocation since the last one did already.
        # One of another execution that ended the start its own execution's
        # PreInvocation recorded in this turn reports its call too: a retry
        # of this turn's call can run in another execution.
        post_reports_call = (
            (
                not post_other_exec
                or (post_was_new_call and bool(post_start_exec))
            )
            and not post_of_other_attempt
            and (
                post_was_new_call
                or (
                    eff_call_idx is not None
                    and eff_call_idx not in pending_llm_call_indices
                    and eff_call_idx not in prev_emitted_planner_call_indices
                    and not prev_completed_exec_had_key
                )
                or (eff_call_idx is None and not was_unidx_post_latched)
            )
        )
        if post_err_txt and eff_call_idx is not None and post_reports_call:
          # A call that fails without a reply leaves no record. Its error
          # is noted instead, so that its ERROR_MESSAGE goes with its turn.
          # The note comes ahead of the batch, as that message can be in it.
          post_failed_call = eff_call_idx
          post_err_rec = {
              "i": norm_post_inv_id,
              "c": eff_call_idx,
              "f": _content_sigs(
                  post_err_txt,
                  "",
                  privacy_mode=cfg.privacy_mode,
                  sanitize_mod=state_mod.sanitize_mod,
              )[0],
          }
          # One note stands for each attempt of the call that failed alike.
          llm_call_errors[:] = [
              ce
              for ce in llm_call_errors
              if ce not in (post_err_rec, {**post_err_rec, "a": True})
          ]
          llm_call_errors.append(post_err_rec)
          del llm_call_errors[: -state_mod._MAX_PENDING_LLM_CALLS]
        elif (
            post_err_txt
            and eff_call_idx is not None
            and post_of_other_attempt
            and not post_left_after_report
        ):
          # The failure of an earlier attempt whose call another attempt now
          # runs is noted too, so that its ERROR_MESSAGE, which is no step of
          # the running attempt, takes that note: the note is marked so, and
          # the message that takes it settles nothing. One that comes after
          # the retry's own report notes nothing: no attempt of its call runs
          # then, and a note that no message takes would outlive the turn.
          left_err_rec = {
              "i": norm_post_inv_id,
              "c": eff_call_idx,
              "f": _content_sigs(
                  post_err_txt,
                  "",
                  privacy_mode=cfg.privacy_mode,
                  sanitize_mod=state_mod.sanitize_mod,
              )[0],
              "a": True,
          }
          llm_call_errors[:] = [
              ce for ce in llm_call_errors if ce != left_err_rec
          ]
          llm_call_errors.append(left_err_rec)
          del llm_call_errors[: -state_mod._MAX_PENDING_LLM_CALLS]
        # A report with text after a tool, its PreInvocation missed, is of a
        # new call without a call number: the steps emitted before the tool
        # are of earlier calls, so none of them is its reply, while a step
        # emitted past the tool's step is the new call's.
        post_after_tool_unidx_call = (
            eff_call_idx is None
            and was_tool_since_last_post
            and not post_was_new_call
            and not post_of_other_attempt
            and has_post_txt_p
        )
        if new_steps:
          prev_emitted_before_post = set(emitted_steps)
          post_call_inferred: list[bool] = []
          # The report of an attempt that a retry left, coming after the
          # retry's own report, owns no step of the batch: it drains the batch
          # as a hook that reports no call does, so that the retry's steps
          # take the retry's records and latency, and its reply is no step's.
          post_owns_batch = not post_left_after_report
          post_call_arg = eff_call_idx if post_owns_batch else None
          post_out_arg = model_output if post_owns_batch else ""
          post_think_arg = model_thinking if post_owns_batch else ""
          post_model_arg = model_name if post_owns_batch else ""
          post_call_indices = _assign_planner_calls(
              new_steps,
              pending_llm_call_indices,
              explicit_call_num=post_call_arg,
              cur_inv_id=inv_id,
              is_post_invocation=post_owns_batch,
              was_new_call=post_was_new_call,
              prior_turn_fallback_only_before_user=True,
              await_cur_turn_user=True,
              confirm_after_errors=True,
              failed_call=post_failed_call,
              emitted_steps=emitted_steps,
              emitted_planner_call_indices=emitted_planner_call_indices,
              strict_ambiguous=True,
              inferred_out=post_call_inferred,
              explicit_call_output=post_out_arg,
              explicit_call_thinking=post_think_arg,
              explicit_call_model=post_model_arg,
              min_explicit_step=baseline,
              explicit_call_output_truncated=(
                  model_output_truncated and post_owns_batch
              ),
              explicit_call_thinking_truncated=(
                  model_thinking_truncated and post_owns_batch
              ),
          )
          post_fb_eids: dict[str, str] = {}
          post_prior_steps: set[int] = set()
          # The other failed calls that the batch's messages can be of.
          other_error_notes = [
              ce
              for ce in llm_call_errors
              if ce.get("i") == norm_post_inv_id
              and ce.get("c") != eff_call_idx
              and ce.get("f") == post_err_sig
          ]
          post_eff_latencies, matched_current_post_in_tail = (
              _resolve_planner_step_latencies(
                  new_steps,
                  llm_call_latencies,
                  cur_inv_id=inv_id,
                  assigned_call_indices=post_call_indices,
                  assigned_call_inferred=post_call_inferred,
                  strict_call_assignment=True,
                  explicit_call_num=post_call_arg,
                  is_post_invocation=post_owns_batch,
                  was_new_call=post_was_new_call,
                  cur_call_untimed=(
                      post_was_new_call and post_call_latency_ms is None
                  ),
                  model_output=post_out_arg,
                  model_thinking=post_think_arg,
                  model_name=post_model_arg,
                  output_truncated=model_output_truncated and post_owns_batch,
                  thinking_truncated=(
                      model_thinking_truncated and post_owns_batch
                  ),
                  prior_turn_fallback_only_before_user=True,
                  await_cur_turn_user=True,
                  diag_out=post_lat_diag,
                  fallback_eids_out=post_fb_eids,
                  prior_steps_out=post_prior_steps,
                  failed_call=post_failed_call,
                  settled_calls_out=post_settled_calls,
                  error_owners_out=post_em_owners,
                  earlier_reply_steps_out=post_earlier_reply_steps,
                  earlier_reply_fbs_out=post_earlier_reply_fbs,
                  post_error_like=post_is_error_like,
                  post_error_sig=post_err_sig,
                  post_failed=(
                      post_row_kind["event_type"] == "LLM_ERROR"
                      and post_owns_batch
                  ),
                  post_after_tool=post_after_tool_unidx_call,
                  textless_bounds=(
                      post_reply_bounds
                      if post_textless
                      and post_owns_batch
                      and eff_call_idx is None
                      else None
                  ),
              )
          )
          # The record that this report matched before the batch, when a step
          # of the batch took it as an earlier call's reply, is that call's:
          # its latency and hook link are none of this report's, whether or
          # not that record has an event id.
          if matched_retry_fb is not None and any(
              fb is matched_retry_fb for fb in post_earlier_reply_fbs
          ):
            post_call_latency_ms = None
            matched_retry_eid = None
            matched_retry_fb = None
          post_gives_thinking = bool(
              model_thinking.strip()
              and post_row_kind["event_type"] == "LLM_ERROR"
          )
          post_own_em_step: Any = None
          if (
              post_owns_batch
              and (
                  post_gives_thinking
                  or (
                      post_was_new_call
                      and post_call_latency_ms is not None
                      and model_output.strip()
                      and not _is_partial_reply(
                          model_output, model_thinking, post_error
                      )
                  )
              )
              and not matched_current_post_in_tail
              and not failed_step_positions
          ):
            # The failed call's own message flushed ahead of its report, so
            # that report writes no row of its own: the message is timed. If
            # the call gave thinking too, the report's row keeps that, and
            # the message links to it. A message that does not name the call
            # must be the only one it can be.
            own_ems = [
                (ep, em)
                for ep, em in enumerate(new_steps)
                if str(em.get("type") or "").upper() == "ERROR_MESSAGE"
                and (
                    state_mod._sanitize_step_index(em.get("step_index"))
                    not in post_prior_steps | emitted_steps
                )
                and f"pos:{ep}" not in post_fb_eids
                and post_eff_latencies.get(f"pos:{ep}") is None
                and ep not in step_error_messages
                and ep not in unsure_error_positions
                and post_err_sig in _em_error_sigs(em)[1]
                and not transcript_mod._is_denied_tool_error(em)
            ]
            named_ems = [
                ep
                for ep, em in own_ems
                if eff_call_idx is not None
                and em.get("call_index") == eff_call_idx
            ]
            if not named_ems and not other_error_notes:
              named_ems = [
                  ep for ep, em in own_ems if em.get("call_index") is None
              ]
            if len(own_ems) == 1 and len(named_ems) == 1:
              if post_gives_thinking:
                post_own_em_step = own_ems[0][1].get("step_index")
              else:
                post_eff_latencies[f"pos:{named_ems[0]}"] = post_call_latency_ms
          emitted_rows = transcript_mod.steps_to_rows(
              new_steps,
              cfg,
              conversation_id,
              invocation_id=inv_id,
              trace_id=trace_id,
              parent_span_id=inv_span,
              emitted_steps=emitted_steps,
              emitted_planner_steps=emitted_planner_steps,
              pending_user_input_hashes=pending_hook_user_hashes,
              transcript_emitted_user_hashes=transcript_emitted_user_hashes,
              step_tool_meta=step_tool_meta,
              pending_planner_tool_names=pending_planner_tool_names,
              planner_call_indices=post_call_indices,
              planner_call_inferred=post_call_inferred,
              planner_call_latencies=post_eff_latencies,
              planner_fallback_event_ids=post_fb_eids,
              planner_fallback_models=fallback_models_by_eid,
              planner_failed_positions=failed_step_positions,
              emitted_planner_meta=post_planner_meta,
              hook_context=payload,
          )
          if post_own_em_step is not None:
            post_own_em_row = next(
                (
                    r
                    for r in emitted_rows
                    if r["event_type"] == "LLM_ERROR"
                    and json.loads(r["attributes"]).get("step_index")
                    == post_own_em_step
                ),
                None,
            )
          _drop_prior_step_meta(post_planner_meta, post_prior_steps)
          _record_emitted_planner_calls(
              emitted_rows,
              emitted_planner_call_indices,
              emitted_planner_step_calls,
              emitted_planner_meta=post_planner_meta,
          )
          post_uh_val = str(
              st.get("turn_user_hash")
              or (attach_stopped_uh if is_post_stop_attach_stopped_exec else "")
              or raw_post_user_hash
              or ""
          )
          if (
              not is_post_stop_attach_stopped_exec
              and not st.get("turn_user_hash")
              and any(
                  r.get("event_type") == "USER_MESSAGE_RECEIVED"
                  for r in emitted_rows
              )
          ):
            for u_step in new_steps:
              if _is_unemitted_user_input(u_step, prev_emitted_before_post):
                u_txt = u_step.get("content")
                if isinstance(u_txt, str) and u_txt.strip():
                  post_uh_val = transcript_mod.user_input_hash(u_txt)
            if post_uh_val:
              st["turn_user_hash"] = post_uh_val
          _record_completed_turn_calls(
              new_steps,
              post_planner_meta,
              last_turn_completed_calls,
              privacy_mode=cfg.privacy_mode,
              sanitize_mod=state_mod.sanitize_mod,
              fallback_model=model_name,
              execution_id=exec_id_str or str(st.get("turn_execution_id") or ""),
              invocation_id=inv_id,
              user_hash=post_uh_val,
              user_hash_fn=transcript_mod.user_input_hash,
              step_records=(
                  emitted_planner_step_records
                  if str(st.get("invocation_id") or "") == inv_id
                  else None
              ),
          )
          _record_completed_exec_calls(
              completed_exec_calls,
              inv_id,
              exec_id_str or str(st.get("turn_execution_id") or ""),
              post_planner_meta,
          )
          if (
              not is_post_stop_attach_stopped_exec
              and any(not m.get("is_error") for m in post_planner_meta)
          ):
            st["turn_had_tx_planner"] = True
          if any(
              r.get("event_type") == "USER_MESSAGE_RECEIVED" for r in emitted_rows
          ):
            st["turn_awaiting_user_input"] = False
            awaiting_emitted_steps.clear()
          elif bool(st.get("turn_awaiting_user_input", False)):
            awaiting_emitted_steps.update(
                x for x in (emitted_steps - prev_emitted_before_post) if x >= 0
            )
          rows.extend(emitted_rows)

        post_combined_meta = _merge_planner_meta_in_transcript_order(
            post_reconciled_meta, post_planner_meta
        )
        # The calls of this turn whose steps the transcript held before this
        # batch, by the turn's step floor.
        post_tx_floor = int(st.get("turn_emitted_tx_count") or 0)
        if not is_post_stop_attach_stopped_exec and post_combined_meta:
          post_tx_cap = (
              (eff_call_idx + 1)
              if eff_call_idx is not None
              else _current_call_floor_cap(st)
          )
          st["turn_emitted_tx_count"] = _advance_turn_tx_floor(
              int(st.get("turn_emitted_tx_count") or 0),
              post_combined_meta,
              max_call_floor=post_tx_cap,
              err_call_floor=_err_call_floor_cap(inv_id),
          )

        saw_current_in_tail = False
        # Whether a planner step of this call, not an error, is in the batch.
        saw_current_reply_in_tail = False
        # Whether the step of this call in the batch is its ERROR_MESSAGE.
        post_em_step = False
        # A report without a call number that a report since the last tool
        # latched still reports its call when a step of the batch took an
        # earlier call's record at it: it is of another call then.
        post_fails_call = (
            post_reports_call
            or (
                eff_call_idx is None
                and not post_was_new_call
                and not post_of_other_attempt
                and bool(post_earlier_reply_steps)
            )
        ) and post_is_error_like
        bounds_map_post = _extract_bounds_map(st)
        call_interval_post = (
            _call_step_interval(eff_call_idx, bounds_map_post)
            if (eff_call_idx is not None and bounds_map_post)
            else (None, None)
        )
        # Whether a message without a call index is this call's step.
        post_em_stamped = False
        # The messages and the reply of this call, when it is an earlier
        # attempt whose call of the same index another attempt now runs: no
        # step of the running attempt.
        left_call_steps: set[int] = set()
        # A reply step of the batch that no call took can be the running
        # attempt's reply, which this report cannot tell from another step.
        # This call is then left as emitted, so that the running attempt's
        # report adds no second row for that reply. Once the retry reported,
        # no attempt runs: the steps of the batch are the retry's then.
        post_left_running_call = (
            post_of_other_attempt and not post_left_after_report
        ) and not any(
            not m.get("is_error")
            and m.get("call_index") is None
            and (
                m.get("step_index") is None
                or (
                    isinstance(m.get("step_index"), int)
                    and not isinstance(m.get("step_index"), bool)
                    and int(m.get("step_index") or 0) >= baseline
                )
            )
            for m in post_planner_meta
        )
        post_steps_by_idx = {
            state_mod._sanitize_step_index(s.get("step_index")): s
            for s in new_steps or ()
        }
        # A message that is not this call's step is skipped, so that a later
        # step of the batch can still be. This call's message ends the scan,
        # unless this call failed in this hook: its partial reply's step can
        # still come after its message then, so the scan goes on for it.
        for meta in post_planner_meta:
          row_step_idx = meta.get("step_index")
          is_ge_baseline = row_step_idx is None or (
              isinstance(row_step_idx, int)
              and not isinstance(row_step_idx, bool)
              and row_step_idx >= baseline
          )
          meta_is_error = bool(meta.get("is_error"))
          if eff_call_idx is not None:
            meta_call_idx = meta.get("call_index")
            if meta_call_idx == eff_call_idx:
              saw_current_in_tail = True
              if not meta_is_error:
                saw_current_reply_in_tail = True
                left_step = post_steps_by_idx.get(row_step_idx) or {}
                # A report without text is of a reply without text, such as
                # one of tool calls only.
                if (
                    post_left_running_call
                    and isinstance(row_step_idx, int)
                    and (
                        has_post_txt_p
                        or (
                            row_step_idx in post_steps_by_idx
                            and not _planner_step_text_field(left_step).strip()
                            and not str(left_step.get("thinking") or "").strip()
                        )
                    )
                    and not _planner_step_contradicts_post(
                        left_step,
                        model_output=model_output,
                        model_thinking=model_thinking,
                        model_name=model_name,
                        output_truncated=model_output_truncated,
                        thinking_truncated=model_thinking_truncated,
                        sanitize_mod=state_mod.sanitize_mod,
                    )
                ):
                  left_call_steps.add(row_step_idx)
              elif post_fails_call and eff_call_idx in post_settled_calls:
                post_em_step = True
              elif post_left_running_call and isinstance(row_step_idx, int):
                left_call_steps.add(row_step_idx)
              continue
            if post_em_step or not (
                meta_is_error
                and meta_call_idx is None
                and is_ge_baseline
                and (
                    row_step_idx is None
                    or _step_in_interval(row_step_idx, call_interval_post)
                )
            ):
              continue
            # A message without a call index is the step of this call, unless
            # it took another call's note or record, or it took none while an
            # earlier call is still pending, as the steps of the calls come in
            # order, or is still open or left no step in this turn while this
            # call reported no error, as that call may have failed without a
            # report or hooks.
            em_owners = post_em_owners.get(row_step_idx, {-1})
            if em_owners - {eff_call_idx}:
              continue
            if not em_owners and (
                any(c < eff_call_idx for c in pending_llm_call_indices)
                or (
                    not post_fails_call
                    and (
                        any(
                            k.isdigit() and int(k) < eff_call_idx
                            for k in llm_call_start_ms
                        )
                        or len({
                            c
                            for c in emitted_planner_call_indices
                            | post_settled_calls
                            if post_tx_floor <= c < eff_call_idx
                        })
                        < eff_call_idx - post_tx_floor
                    )
                )
            ):
              continue
            saw_current_in_tail = True
            post_em_step = post_fails_call
            if post_left_running_call:
              if isinstance(row_step_idx, int):
                left_call_steps.add(row_step_idx)
              break
            post_em_stamped = True
            if (
                isinstance(row_step_idx, int)
                and not isinstance(row_step_idx, bool)
                and row_step_idx >= 0
            ):
              emitted_planner_step_calls[str(row_step_idx)] = eff_call_idx
              rec_retro_err = emitted_planner_step_records.get(
                  str(row_step_idx)
              )
              if isinstance(rec_retro_err, dict):
                rec_retro_err["c"] = eff_call_idx
            if not post_fails_call:
              break
            continue
          if not is_ge_baseline:
            continue
          if not meta_is_error:
            # A step that took an earlier call's record is that call's reply.
            if row_step_idx in post_earlier_reply_steps:
              continue
            saw_current_in_tail = True
            # Without call indices, only a step that matched this call's
            # reply is that reply; another call's reply may come first. A
            # report whose start was lost matches no step for its latency,
            # so its text tells its step.
            own_step = post_steps_by_idx.get(row_step_idx) or {}
            if matched_current_post_in_tail or (
                not post_was_new_call
                and has_post_txt_p
                and row_step_idx is not None
                and _planner_step_text_field(own_step).strip()
                and not _planner_step_contradicts_post(
                    own_step,
                    model_output=model_output,
                    model_thinking=model_thinking,
                    model_name=model_name,
                    output_truncated=model_output_truncated,
                    thinking_truncated=model_thinking_truncated,
                    sanitize_mod=state_mod.sanitize_mod,
                )
            ):
              saw_current_reply_in_tail = True
          elif not post_em_owners.get(row_step_idx, {-1}):
            saw_current_in_tail = True
            post_em_step = post_fails_call
            if not post_fails_call:
              break
        # Such a step names the running call by its index only: it leaves
        # that call's steps to come, and the call to complete.
        for s_o in left_call_steps:
          if emitted_planner_step_calls.get(
              str(s_o)
          ) == eff_call_idx and prev_emitted_planner_step_calls.get(
              str(s_o)
          ) != eff_call_idx:
            del emitted_planner_step_calls[str(s_o)]
        if (
            left_call_steps
            and eff_call_idx not in prev_emitted_planner_call_indices
            and eff_call_idx not in emitted_planner_step_calls.values()
        ):
          emitted_planner_call_indices.discard(eff_call_idx)
          completed_exec_calls[:] = [
              k
              for k in completed_exec_calls
              if k in prev_completed_exec_keys
              or not k.endswith(f":{eff_call_idx}")
          ]

        # The failed call's ERROR_MESSAGE in the batch is its step: the call
        # is not pending then, and leaves no note, record or latency. So it
        # is when this PostInvocation repeats the report of the failed call.
        post_call_settled = post_em_step or (
            not post_other_exec
            and not post_of_other_attempt
            and eff_call_idx is not None
            and post_is_error_like
            and eff_call_idx in post_settled_calls
        )
        # A failed call's partial reply is still to come as a planner step,
        # so the call stays pending with its latency until that step takes
        # it. Its note goes, as its message is in the batch. So it is when
        # this PostInvocation repeats the report of the failed call.
        post_partial_reply = _is_partial_reply(
            model_output, model_thinking, post_err_txt
        )
        post_reply_open = (
            post_call_settled
            and post_partial_reply
            and not saw_current_reply_in_tail
        )
        if post_em_stamped and not post_reply_open:
          emitted_planner_call_indices.add(eff_call_idx)
        if post_err_rec is not None:
          llm_call_errors[:] = [
              ce for ce in llm_call_errors if ce != post_err_rec
          ]
          if not post_call_settled:
            llm_call_errors.append(post_err_rec)
            del llm_call_errors[: -state_mod._MAX_PENDING_LLM_CALLS]

        prev_emitted_floor = baseline
        if post_after_tool_unidx_call:
          prev_emitted_floor = max(
              baseline,
              was_tool_planner_floor,
              max(
                  _tracked_tool_step_indices(
                      step_tool_meta, st.get("open_tool_spans", {})
                  ),
                  default=-1,
              )
              + 1,
          )
        if eff_call_idx is None and not post_was_new_call:
          # So it is past a step of the batch that took an earlier call's
          # record at this report, and is that call's reply: the report is of
          # another call, and the steps emitted before are earlier still.
          prev_emitted_floor = max(
              [prev_emitted_floor, *(s + 1 for s in post_earlier_reply_steps)]
          )
        prev_emitted_ge_baseline = any(
            idx >= prev_emitted_floor for idx in prev_emitted_planner_steps
        )
        if (
            post_of_other_attempt
            and eff_call_idx is None
            and post_is_error_like
            and not prev_emitted_ge_baseline
            and not is_post_stop_attach_stopped_exec
        ):
          # The messages of an earlier attempt's failure in this batch are no
          # steps of the attempt that now runs without a call number: the
          # steps that its report can take start past them.
          left_ge_meta = [
              m
              for m in post_planner_meta
              if m.get("step_index") is None
              or (
                  isinstance(m.get("step_index"), int)
                  and not isinstance(m.get("step_index"), bool)
                  and int(m.get("step_index") or 0) >= baseline
              )
          ]
          if left_ge_meta and all(
              m.get("is_error")
              and isinstance(m.get("step_index"), int)
              and not isinstance(m.get("step_index"), bool)
              for m in left_ge_meta
          ):
            st["pre_inv_step_baseline"] = max(
                int(st.get("pre_inv_step_baseline") or 0),
                max(int(m.get("step_index") or 0) for m in left_ge_meta) + 1,
            )
        # A report without a call number whose PreInvocation was missed is of
        # a new call when an earlier failed call of this turn left the record
        # of its partial reply, whose message came, and the report does not
        # fail alike, or its own message came after that one: no step that
        # flushed before is its reply then, unless a reply step past the
        # earlier calls' steps flushed.
        post_beside_open = False
        # Such a report that fails alike without a message of its own repeats
        # that call's: the record of its partial reply stays the only one.
        post_repeats_open = False
        if (
            eff_call_idx is None
            and not post_was_new_call
            and not post_of_other_attempt
            and was_unidx_post_latched
            and has_post_txt_p
            and (post_partial_reply or not saw_current_in_tail)
        ):
          open_fbs = [
              fb
              for fb in llm_fallback_latencies
              if fb.get("i") == norm_post_inv_id
              and fb.get("c") == -1
              and fb.get("e") is True
              and fb.get("r") is True
          ]
          # A step emitted up to the tools that ran before this report is an
          # earlier call's, even once a report since cleared the tool floor,
          # and whether or not the tools' hooks named their steps.
          beside_floor = max(
              prev_emitted_floor,
              state_mod._sanitize_tool_planner_floor(
                  st.get("tool_planner_floor")
              ),
              max(
                  _tracked_tool_step_indices(
                      step_tool_meta, st.get("open_tool_spans", {})
                  ),
                  default=-1,
              )
              + 1,
          )
          reply_flushed = any(
              not m.get("is_error")
              and m.get("step_index") not in post_earlier_reply_steps
              and (
                  m.get("step_index") is None
                  or (
                      isinstance(m.get("step_index"), int)
                      and not isinstance(m.get("step_index"), bool)
                      and int(m.get("step_index") or 0) >= baseline
                  )
              )
              for m in post_planner_meta
          ) or any(
              isinstance(comp.get("p"), int)
              and not isinstance(comp.get("p"), bool)
              and int(comp.get("p") or 0) >= beside_floor
              and comp.get("p") in prev_emitted_planner_steps
              for comp in last_turn_completed_calls
          )
          pf_sig_b, po_sig_b = _content_sigs(
              model_output,
              model_thinking,
              privacy_mode=cfg.privacy_mode,
              sanitize_mod=state_mod.sanitize_mod,
          )
          open_alike = any(
              post_is_error_like
              and not _error_sigs_differ(fb.get("es"), post_err_sig)
              and _fallback_matches_sigs(
                  fb,
                  s_full=pf_sig_b,
                  s_out=po_sig_b,
                  has_thinking=bool(model_thinking.strip()),
                  s_model=model_name.strip(),
                  target_call=None,
                  is_prior_bucket=False,
                  require_prior_turn=False,
              )
              for fb in open_fbs
          )
          post_beside_open = (
              bool(open_fbs)
              and not reply_flushed
              and (saw_current_in_tail or not open_alike)
          )
          post_repeats_open = open_alike and not post_beside_open
        if post_beside_open and matched_retry_fb is not None:
          # A report of a new call beside an open record repeats none: the
          # record that it matched before the batch is an earlier call's, so
          # its latency and hook link are none of this report's.
          post_call_latency_ms = None
          matched_retry_eid = None
          matched_retry_fb = None
        # Whether a step of the call flushed before this report. One ahead of
        # the call's start is an earlier attempt's: this reply still counts.
        prev_emitted_cur_idx = (
            eff_call_idx is not None
            and (
                any(
                    k.isdigit() and int(k) >= baseline and v == eff_call_idx
                    for k, v in prev_emitted_planner_step_calls.items()
                )
                if post_was_new_call
                else eff_call_idx in prev_emitted_planner_call_indices
            )
        )
        if eff_call_idx is not None:
          # The message of a call whose partial reply is still to come is not
          # that reply: the call's first report stands for it until its step
          # comes, and a repeated report adds nothing.
          saw_planner = (
              (saw_current_in_tail or post_call_settled)
              and not (post_reply_open and post_reports_call)
          ) or prev_emitted_cur_idx
          is_legacy_untracked_state = (
              not bool(st.get("call_tracking_v2", False))
              and not prev_emitted_planner_call_indices
              and not prev_emitted_planner_step_calls
              and not pending_llm_call_indices
              and not had_prev_call_bounds
          )
          if (
              not saw_planner
              and not post_reply_open
              and (
                  not prev_turn_active
                  or eff_call_idx == 0
                  or is_legacy_untracked_state
              )
          ):
            bounds_map = _extract_bounds_map(st)
            call_interval = (
                _call_step_interval(eff_call_idx, bounds_map)
                if bounds_map
                else (None, None)
            )
            legacy_higher_call = (
                is_legacy_untracked_state
                and prev_turn_active
                and eff_call_idx > 0
            )
            legacy_call_allowed = True
            if legacy_higher_call:
              max_emitted_any = max(emitted_steps) if emitted_steps else -1
              max_tracked_tool = max(
                  _tracked_tool_step_indices(
                      step_tool_meta, st.get("open_tool_spans", {})
                  ),
                  default=-1,
              )
              prev_call_valid = (
                  prev_current_call_index is None
                  or (
                      isinstance(prev_current_call_index, int)
                      and not isinstance(prev_current_call_index, bool)
                      and prev_current_call_index >= eff_call_idx
                  )
              )
              legacy_call_allowed = baseline > 0 and prev_call_valid
              legacy_prior_floor = (
                  baseline
                  if (
                      int(st.get("invocation_num") or 0) > 1
                      or int(st.get("max_invocation_num") or 0) > 1
                  )
                  else 0
              )
            unlabeled_candidates = (
                [
                    idx
                    for idx in sorted(prev_emitted_planner_steps)
                    if idx >= baseline
                    and str(idx) not in prev_emitted_planner_step_calls
                    and _step_in_interval(idx, call_interval)
                    and (
                        not legacy_higher_call
                        or (
                            idx >= max_emitted_any
                            and idx >= max_tracked_tool
                            and sum(
                                1
                                for p in prev_emitted_planner_steps
                                if legacy_prior_floor <= p < idx
                            )
                            >= eff_call_idx
                        )
                    )
                ]
                if legacy_call_allowed
                else []
            )
            if unlabeled_candidates:
              saw_planner = True
              emitted_planner_step_calls[str(unlabeled_candidates[0])] = eff_call_idx
              rec_retro_un = emitted_planner_step_records.get(
                  str(unlabeled_candidates[0])
              )
              if isinstance(rec_retro_un, dict):
                rec_retro_un["c"] = eff_call_idx
              emitted_planner_call_indices.add(eff_call_idx)
        else:
          saw_planner = (
              (saw_current_in_tail and not post_reply_open)
              or prev_emitted_ge_baseline
          ) and not post_beside_open

        if exec_call_key and (
            prev_completed_exec_had_key
            or (exec_call_key in completed_exec_calls and not post_reply_open)
        ):
          saw_planner = True
        if (
            saw_planner
            and exec_call_key
            and exec_call_key not in completed_exec_calls
            and not post_left_running_call
            and not post_call_settled
        ):
          # Not a failed call whose message came: a retry can run it again.
          completed_exec_calls.append(exec_call_key)

        unidx_missed_pre_new_text_call = False
        if (
            eff_call_idx is None
            and not post_was_new_call
            and was_unidx_post_latched
            and not saw_current_in_tail
            and prev_emitted_ge_baseline
            and (model_output.strip() or model_thinking.strip())
        ):
          post_f_sig_m, post_o_sig_m = _content_sigs(
              model_output,
              model_thinking,
              privacy_mode=cfg.privacy_mode,
              sanitize_mod=state_mod.sanitize_mod,
          )
          matched_prev_emitted_m = False
          for comp in last_turn_completed_calls:
            comp_p = comp.get("p")
            if (
                isinstance(comp_p, int)
                and not isinstance(comp_p, bool)
                and comp_p >= baseline
            ):
              comp_f = str(comp.get("f") or "")
              comp_o = str(comp.get("o") or "")
              if (post_f_sig_m and comp_f == post_f_sig_m) or (
                  not model_thinking.strip()
                  and post_o_sig_m
                  and comp_o == post_o_sig_m
              ):
                matched_prev_emitted_m = True
                break
          if not matched_prev_emitted_m:
            unidx_missed_pre_new_text_call = True

        already_emitted_for_call = (
            matched_current_post_in_tail
            or (post_call_settled and not post_reply_open)
            or prev_completed_exec_had_key
            or (
                saw_planner
                and not saw_current_in_tail
                and (eff_call_idx is None or prev_emitted_cur_idx)
            )
            or prev_emitted_cur_idx
        )
        # A report of another attempt leaves the call's latency to the
        # attempt that ran it.
        if already_emitted_for_call and not post_of_other_attempt:
          llm_call_latencies.pop(
              str(eff_call_idx) if eff_call_idx is not None else "_", None
          )
        if not is_post_stop_attach_stopped_exec:
          if not already_emitted_for_call and not post_of_other_attempt:
            st["turn_post_undrained"] = True
          elif (
              not pending_llm_call_indices
              and int(st.get("pending_unindexed_empty_calls") or 0) == 0
              and not any(
                  fb.get("i") == norm_post_inv_id
                  for fb in llm_fallback_latencies
              )
          ):
            st["turn_post_undrained"] = False
        if (
            eff_call_idx is None
            and has_post_txt_p
            and not post_of_other_attempt
        ):
          llm_call_latencies.pop("_", None)
        if (
            eff_call_idx is not None
            and not post_was_new_call
            and not post_of_other_attempt
            and saw_current_in_tail
            and has_post_txt_p
        ):
          sw_f_sig, sw_o_sig = _content_sigs(
              model_output,
              model_thinking,
              privacy_mode=cfg.privacy_mode,
              sanitize_mod=state_mod.sanitize_mod,
          )
          kept_fbs_sw: list[dict[str, Any]] = []
          for fb_sw in llm_fallback_latencies:
            fb_c_sw = fb_sw.get("c")
            if (
                fb_sw.get("i") == norm_post_inv_id
                and isinstance(fb_c_sw, int)
                and not isinstance(fb_c_sw, bool)
                and fb_c_sw != eff_call_idx
                and (
                    (sw_f_sig and str(fb_sw.get("f") or "") == sw_f_sig)
                    or (
                        not model_thinking.strip()
                        and sw_o_sig
                        and str(fb_sw.get("o") or "") == sw_o_sig
                    )
                )
            ):
              if fb_c_sw >= 0:
                llm_call_latencies.pop(str(fb_c_sw), None)
              continue
            kept_fbs_sw.append(fb_sw)
          llm_fallback_latencies[:] = kept_fbs_sw
        recorded_fb_rec: dict[str, Any] | None = None
        if (
            (post_was_new_call or (post_reply_open and post_reports_call))
            and not already_emitted_for_call
            and has_post_txt_p
        ):
          # A new call records its own entry even when untimed (None), so it
          # never adopts an earlier call's latency or event id. A repeated
          # report records none, as the first one did, if any.
          recorded_fb_rec = _record_fallback_latency(
              inv_id_val=inv_id,
              call_idx=eff_call_idx,
              out_text=model_output,
              think_text=model_thinking,
              model_val=model_name,
              lat_ms=post_call_latency_ms,
              is_new=True,
              is_error_like=post_is_error_like,
              err_text=post_err_txt,
              out_truncated=model_output_truncated,
              think_truncated=model_thinking_truncated,
          )
        elif (
            post_call_latency_ms is None
            and not post_of_other_attempt
            and not post_repeats_open
            and matched_retry_fb is None
            and (
                (not already_emitted_for_call and not saw_planner)
                or unidx_missed_pre_new_text_call
            )
            and has_post_txt_p
        ):
          # A report that repeats the record it matched before the batch adds
          # none, even once the batch's message of its call marked that one.
          recorded_fb_rec = _record_fallback_latency(
              inv_id_val=inv_id,
              call_idx=eff_call_idx,
              out_text=model_output,
              think_text=model_thinking,
              model_val=model_name,
              lat_ms=None,
              is_new=bool(was_tool_since_last_post or has_same_turn_other_fb),
              is_error_like=post_is_error_like,
              err_text=post_err_txt,
              out_truncated=model_output_truncated,
              think_truncated=model_thinking_truncated,
          )
        elif (
            eff_call_idx is None
            and not post_of_other_attempt
            and not prev_emitted_ge_baseline
            and not bool(post_lat_diag.get("saw_unmatched_empty", False))
            and not matched_current_post_in_tail
            and not post_call_settled
            and not prev_completed_exec_had_key
            and not (model_output.strip() or model_thinking.strip())
            and (
                post_was_new_call
                or (post_call_latency_ms is None and not was_unidx_post_latched)
            )
        ):
          n_waiting_reports = int(st.get("pending_unindexed_empty_calls") or 0)
          waits_by_place = post_textless or bool(
              n_waiting_reports > 0
              and st.get("textless_report_bounds")
              and (st.get("textless_report") or {}).get("e") is not True
          )
          st["textless_report_bounds"] = post_reply_bounds
          st["textless_report"] = {
              "t": now_ms,
              **({"m": post_model_tag} if post_model_tag else {}),
              **({} if waits_by_place else {"e": True}),
              "u": st.get("unplaced_tool_runs") or 0,
          }
          st["pending_unindexed_empty_calls"] = min(
              n_waiting_reports + 1,
              state_mod._MAX_LLM_FALLBACK_LATENCIES,
          )
        if (
            post_reply_open or (post_beside_open and saw_current_in_tail)
        ) and recorded_fb_rec is not None:
          # The record of a partial reply whose call's message came: only that
          # reply's step can take it, and a Stop or the next turn drops it
          # once that step can come no more.
          recorded_fb_rec["r"] = True
        if (
            recorded_fb_rec is not None
            and post_row_kind["event_type"] == "LLM_ERROR"
        ):
          recorded_fb_rec["er"] = True

        if not post_of_other_attempt:
          _forget_last_reply()
          last_fb_rec = recorded_fb_rec or matched_retry_fb
          if last_fb_rec is not None:
            last_fb_rec["z"] = True

        if model_output and not post_of_other_attempt:
          state_mod.remember_reply_text(st, model_output, cfg.privacy_mode)

        # A late report of an earlier attempt whose call another attempt now
        # runs adds no record, pending call or reply row: that attempt's
        # reply is no reply of the call unless its step comes.
        if (
            (
                not saw_planner
                or (
                    not already_emitted_for_call
                    and (post_was_new_call or post_reply_open)
                )
            )
            and eff_call_idx is not None
            and not post_of_other_attempt
            and (
                not pending_llm_call_indices
                or pending_llm_call_indices[-1] != eff_call_idx
            )
        ):
          pending_llm_call_indices.append(eff_call_idx)

        def _make_reply_row(
            event_id: str, latency_ms: int | None
        ) -> dict[str, Any]:
          content_obj = {
              "content": model_output,
              "content_bytes": len(model_output.encode("utf-8", errors="replace")),
          }
          if model_thinking:
            content_obj["thinking"] = model_thinking
            content_obj["thinking_bytes"] = len(
                model_thinking.encode("utf-8", errors="replace")
            )
          attrs = {
              "source": "hook",
              "transcript_pending": True,
              **extra_1p,
          }
          if model_name:
            attrs["model"] = model_name
          if has_fb_step_idx:
            attrs["step_index"] = fb_step_idx
          if eff_call_idx is not None:
            attrs["call_index"] = eff_call_idx
          return schema_mod.make_row(
              **post_row_kind,
              session_id=conversation_id,
              invocation_id=inv_id,
              trace_id=trace_id,
              span_id=uuid.uuid4().hex[:16],
              parent_span_id=inv_span,
              content=content_obj,
              attributes=attrs,
              latency_ms=(
                  {"total_ms": latency_ms} if latency_ms is not None else None
              ),
              event_id=event_id,
              cfg=cfg,
          )

        # Unless its step comes, or the running attempt reports itself, that
        # reply is the only one of the call: its row waits for either.
        if (
            post_held_key
            and has_post_txt_p
            and not post_is_error_like
            and not is_post_stop_attach_stopped_exec
        ):
          held_eid = schema_mod.deterministic_event_id(
              conversation_id,
              "LLM_RESPONSE",
              f"{inv_id}:held-{post_held_key}"
              f":{llm_call_start_ms.get(post_held_key)}"
              f":{post_report_sigs['reply_sig']}",
              "hook_fallback",
          )
          held_rec = _record_fallback_latency(
              inv_id_val=inv_id,
              call_idx=eff_call_idx,
              out_text=model_output,
              think_text=model_thinking,
              model_val=model_name,
              lat_ms=None,
              is_new=True,
              out_truncated=model_output_truncated,
              think_truncated=model_thinking_truncated,
              is_kept=False,
          )
          if held_rec is not None:
            if _is_second_reply_of_left_attempt(
                post_held_key, *post_identity, reply_sig=held_rec["f"]
            ):
              _release_held_report()
            st["held_report"] = {
                "k": post_held_key,
                "row": _make_reply_row(held_eid, None),
                "rec": {**held_rec, "eid": held_eid},
            }

        # Emit hook-only fallback ONLY if no transcript PLANNER_RESPONSE for this
        # invocation (>= pre_inv_step_baseline) has been emitted yet.
        if (
            not saw_planner
            and not post_of_other_attempt
            and (model_output or model_thinking)
        ):
          if model_output.strip() or model_thinking.strip():
            _record_llm_call_bound(
                llm_call_bounds, eff_call_idx, text_fallback=True
            )
          raw_pm_fb = payload.get("modelName")
          fb_tel = _extract_call_telemetry(
              payload,
              fallback_model=raw_pm_fb
              if isinstance(raw_pm_fb, str)
              else model_name,
          )
          fb_uh_val = str(
              st.get("turn_user_hash")
              or (attach_stopped_uh if is_post_stop_attach_stopped_exec else "")
              or raw_post_user_hash
              or ""
          )
          if model_call_num is not None:
            if (
                matched_same_turn_fb is not None
                and post_was_new_call
                and (
                    matched_same_turn_fb.get("f") != fb_fp
                    or post_row_kind["event_type"] == "LLM_ERROR"
                )
            ):
              # This report ended the start of a new attempt, so it repeats
              # none of an earlier one, though the execution is the same.
              matched_same_turn_fb = None
              has_same_turn_other_fb = True
            if matched_same_turn_fb is not None:
              fallback_event_id = str(matched_same_turn_fb["e"])
            else:
              # A report that repeats one without a call number keeps that
              # one's row, as it takes its latency.
              disambig_fp = (
                  f"x-{exec_fp}"
                  if exec_fp
                  else (f"s-{fb_step_idx}" if has_fb_step_idx else fb_fp)
              )
              fallback_step_key = (
                  f"{inv_id}:call-{model_call_num}:{disambig_fp}"
                  if has_same_turn_other_fb
                  else f"{inv_id}:call-{model_call_num}"
              )
              fallback_event_id = (
                  matched_retry_eid
                  or schema_mod.deterministic_event_id(
                      conversation_id,
                      "LLM_RESPONSE",
                      fallback_step_key,
                      "hook_fallback",
                  )
              )
              attempt_eids = [
                  str(r.get("e") or "")
                  for r in recent_fallbacks
                  if r.get("i") == inv_id and r.get("c") == model_call_num
              ]
              if not matched_retry_eid and fallback_event_id in attempt_eids:
                # An earlier attempt of the call in the same execution has
                # that ID: each attempt's row has its own.
                fallback_event_id = schema_mod.deterministic_event_id(
                    conversation_id,
                    "LLM_RESPONSE",
                    f"{fallback_step_key}:a-{len(attempt_eids)}:{fb_fp}",
                    "hook_fallback",
                )
              fb_rec: dict[str, Any] = {
                  "c": model_call_num,
                  "i": inv_id,
                  "t": trace_id,
                  "s": inv_span,
                  "f": fb_fp,
                  "e": fallback_event_id,
                  **fb_tel,
              }
              if cfg.dry_run:
                fb_rec["dr"] = True
              if exec_fp:
                fb_rec["x"] = exec_fp
              if fb_err_fp:
                fb_rec["es"] = fb_err_fp
              if has_fb_step_idx:
                fb_rec["p"] = fb_step_idx
              if fb_out_sig and cfg.privacy_mode != "metadata_only":
                fb_rec["o"] = fb_out_sig
              if fb_uh_val:
                fb_rec["uh"] = fb_uh_val
              if post_call_latency_ms is not None:
                fb_rec["lat"] = post_call_latency_ms
              recent_fallbacks.append(fb_rec)
          else:
            reused_unidx_eid = matched_retry_eid
            if not reused_unidx_eid and recorded_fb_rec is not None:
              reused_unidx_eid = _extract_valid_fb_eid(recorded_fb_rec)
            if reused_unidx_eid and state_mod._is_valid_event_id(
                reused_unidx_eid
            ):
              fallback_event_id = reused_unidx_eid
            else:
              fallback_seq = int(st.get("fallback_seq") or 0) + 1
              st["fallback_seq"] = fallback_seq
              fallback_step_key = (
                  f"{inv_id}:baseline-{baseline}:seq-{fallback_seq}"
              )
              fallback_event_id = schema_mod.deterministic_event_id(
                  conversation_id,
                  "LLM_RESPONSE",
                  fallback_step_key,
                  "hook_fallback",
              )
          if (
              recorded_fb_rec is not None
              and isinstance(fallback_event_id, str)
              and state_mod._is_valid_event_id(fallback_event_id)
          ):
            recorded_fb_rec["eid"] = fallback_event_id
          if post_is_error_like and not post_call_settled:
            _record_error_reply(
                inv_id,
                eff_call_idx,
                model_output,
                model_thinking,
                post_err_txt,
                fallback_event_id,
                post_call_latency_ms,
            )
          if exec_fp:
            fb_full_sig, fb_comp_out_sig = _content_sigs(
                model_output,
                model_thinking,
                privacy_mode=cfg.privacy_mode,
                sanitize_mod=state_mod.sanitize_mod,
            )
            fb_comp: dict[str, Any] = {
                "i": inv_id,
                "c": eff_call_idx if eff_call_idx is not None else -1,
                "x": exec_fp,
                "f": fb_full_sig,
                "o": fb_comp_out_sig,
                **fb_tel,
            }
            if has_fb_step_idx:
              fb_comp["p"] = fb_step_idx
            if cfg.dry_run:
              fb_comp["dr"] = True
            if fb_uh_val:
              fb_comp["uh"] = fb_uh_val
            if fb_comp not in last_turn_completed_calls:
              last_turn_completed_calls.append(fb_comp)
          rows.append(_make_reply_row(fallback_event_id, post_call_latency_ms))
          if post_own_em_row is not None:
            # The same failure: the message has the row's time and names it,
            # and leaves no time to a step that brings the thinking.
            em_attrs = json.loads(post_own_em_row["attributes"])
            em_attrs["fallback_event_id"] = fallback_event_id
            post_own_em_row["attributes"] = schema_mod._serialize_json_col(
                em_attrs
            )
            if post_call_latency_ms is not None:
              post_own_em_row["latency_ms"] = schema_mod._serialize_json_col(
                  {"total_ms": post_call_latency_ms}
              )
            llm_error_replies[:] = [
                er for er in llm_error_replies if er["eid"] != fallback_event_id
            ]
            if eff_call_idx is not None:
              llm_call_latencies.pop(str(eff_call_idx), None)
            if recorded_fb_rec is not None:
              recorded_fb_rec["lat"] = None
              recorded_fb_rec["r"] = True
        if is_post_stop_attach_stopped_exec and isinstance(
            last_stopped, Mapping
        ):
          lst_attach_upd = dict(last_stopped)
          lst_changed = False
          if lst_attach_upd.get("empty_tx") and (
              emitted_rows or (not saw_planner and (model_output or model_thinking))
          ):
            lst_attach_upd["empty_tx"] = False
            lst_changed = True
          cur_att_tx_hash = str(st.get("transcript_path_hash") or "")
          if (
              emitted_rows
              and cur_att_tx_hash
              and str(lst_attach_upd.get("tx") or "") == cur_att_tx_hash
          ):
            lst_attach_upd.pop("tx", None)
            lst_attach_upd["du"] = True
            lst_changed = True
          if post_combined_meta:
            if post_reconciled_meta:
              recomp_et = _advance_turn_tx_floor(0, post_combined_meta)
              if recomp_et > 0:
                if lst_attach_upd.get("et") != recomp_et:
                  lst_attach_upd["et"] = recomp_et
                  lst_changed = True
              elif "et" in lst_attach_upd:
                lst_attach_upd.pop("et", None)
                lst_changed = True
              ec_set_att = {
                  int(c)
                  for c in (lst_attach_upd.get("ec") or ())
                  if isinstance(c, int) and not isinstance(c, bool) and c >= 0
              }
              prev_ec_att_len = len(ec_set_att)
              for m in post_combined_meta:
                c_att = m.get("call_index")
                if isinstance(c_att, int) and not isinstance(c_att, bool) and c_att >= 0:
                  ec_set_att.add(c_att)
              if len(ec_set_att) > prev_ec_att_len:
                lst_attach_upd["ec"] = sorted(ec_set_att)[-32:]
                lst_changed = True
            elif _update_last_stopped_et_ec(lst_attach_upd, post_planner_meta):
              lst_changed = True
          if lst_changed:
            st["last_stopped_turn"] = lst_attach_upd
        if not bool(st.get("turn_active", False)) and bool(st.get("turn_user_hash")):
          st["backlog_post_inv_seen"] = True

    elif event_name == "Stop":
      trace_id, inv_id, inv_span = _ensure_active_turn(
          st,
          conversation_id,
          now_ms,
          awaiting_emitted_steps=awaiting_emitted_steps,
      )
      stop_exec_num = _safe_nonneg_int(payload.get("executionNum"), 0)
      stop_exec_key = f"{inv_id}:exec-{stop_exec_num}"
      last_stopped_stop = st.get("last_stopped_turn")
      stop_prev_hash_chk = str(st.get("transcript_path_hash") or "")
      stop_in_hash_chk = (
          state_mod.path_hash(transcript_path) if transcript_path else ""
      )
      is_stale_stop_tx = bool(
          stop_in_hash_chk
          and stop_prev_hash_chk
          and stop_in_hash_chk != stop_prev_hash_chk
          and stop_in_hash_chk in (st.get("prior_transcript_path_hashes") or ())
      )
      is_already_stopped_stale_dup = (
          is_stale_stop_tx
          and not bool(st.get("turn_active", False))
          and not bool(st.get("turn_preseeded", False))
          and not bool(st.get("turn_user_hash"))
          and isinstance(last_stopped_stop, Mapping)
          and str(last_stopped_stop.get("i") or "") == inv_id
          and stop_exec_key not in stop_retry_replies
          and stop_exec_key not in stop_retry_destinations
      )
      final_text = (
          ""
          if is_already_stopped_stale_dup
          else str(payload.get("finalModelOutput") or "")
      )
      final_truncated = False
      pending_stop_backup_kept = False
      expected_dest = str(
          stop_retry_destinations.get(stop_exec_key)
          or st.get("owner_destination_key")
          or ""
      )
      cur_dest = config_mod.destination_key(cfg)
      has_saved_owner_identity = bool(
          saved_root or saved_eff_root or saved_root_hash or saved_eff_root_hash
      )
      has_dest_binding = (
          stop_exec_key in stop_retry_replies
          or stop_exec_key in stop_retry_destinations
          or (bool(expected_dest) and not owner_dest_verified)
      )
      dest_unverified = has_dest_binding and (
          (bool(expected_dest) and expected_dest != cur_dest)
          or (
              not expected_dest
              and has_saved_owner_identity
              and not owner_dest_verified
          )
      )
      if is_already_stopped_stale_dup and not dest_unverified:
        final_bytes = 0
        backup_text = ""
        backup_bytes = 0
        backup_truncated = False
        stop_undrained_tx_hash = ""
        new_steps = []
        stop_planner_meta = []
        pending_stop_backup_kept = True
      elif dest_unverified:
        pending_stop_backup_kept = True
        if stop_exec_key not in stop_retry_replies:
          if final_text:
            state_mod.remember_reply_text(st, final_text, cfg.privacy_mode)
          seeded_text = (
              ""
              if cfg.privacy_mode == "metadata_only"
              else str(st.get("last_assistant_text") or "")
          )
          seeded_bytes = int(st.get("last_assistant_text_bytes") or 0)
          if seeded_text and seeded_bytes <= 0:
            seeded_bytes = len(seeded_text.encode("utf-8", errors="replace"))
          seeded_trunc = (
              False
              if cfg.privacy_mode == "metadata_only"
              else bool(st.get("last_assistant_text_truncated"))
          )
          if seeded_text or seeded_bytes > 0:
            seeded_entry: dict[str, Any] = {
                "text": seeded_text,
                "bytes": seeded_bytes,
                "truncated": seeded_trunc,
            }
            if cfg.dry_run:
              seeded_entry["dry_run"] = True
            stop_retry_replies[stop_exec_key] = seeded_entry
        else:
          existing_entry = dict(stop_retry_replies[stop_exec_key])
          if cfg.privacy_mode == "metadata_only":
            existing_entry["text"] = ""
            existing_entry["truncated"] = False
          if cfg.dry_run:
            existing_entry["dry_run"] = True
          stop_retry_replies[stop_exec_key] = existing_entry
        if expected_dest and stop_exec_key not in stop_retry_destinations:
          stop_retry_destinations[stop_exec_key] = expected_dest
        final_text = ""
        final_bytes = 0
        final_truncated = False
        backup_text = ""
        backup_bytes = 0
        backup_truncated = False
        stop_undrained_tx_hash = ""
        new_steps = []
        stop_planner_meta = []
      else:
        _release_held_report()
        stop_prev_path = str(st.get("transcript_path") or "")
        stop_prev_path_hash = str(st.get("transcript_path_hash") or "")
        stop_prev_off = int(st.get("transcript_offset") or 0)
        stop_prev_ino = int(st.get("transcript_inode") or 0)
        stop_in_hash = (
            state_mod.path_hash(transcript_path) if transcript_path else ""
        )
        stop_tx_path = transcript_path
        stop_undrained_tx_hash = ""
        if (
            stop_in_hash
            and stop_prev_path_hash
            and stop_in_hash != stop_prev_path_hash
            and stop_in_hash in (st.get("prior_transcript_path_hashes") or ())
        ):
          stop_tx_path = str(st.get("transcript_path") or "")
          if not stop_tx_path:
            stop_undrained_tx_hash = stop_prev_path_hash
        new_steps = _tail_transcript_into_state(
            st,
            stop_tx_path,
            cfg.state_dir,
            state_mod=state_mod,
            transcript_mod=transcript_mod,
            drain_all=True,
            privacy_mode=cfg.privacy_mode,
            env=env_map,
        )
        _record_prior_transcript_path_hash(
            st, stop_prev_path_hash, str(st.get("transcript_path_hash") or "")
        )
        stop_reconciled_meta: list[dict[str, int | None]] = []
        if bool(st.get("_active_cursor_reset")):
          emitted_steps.clear()
          emitted_planner_steps.clear()
          step_tool_meta.clear()
          pending_planner_tool_names.clear()
          st["tool_planner_floor"] = 0
          st["unplaced_tool_runs"] = 0
          st["turn_emitted_tx_count"] = 0
          stop_reconciled_meta = _reconcile_active_cursor_reset_steps(
              new_steps, inv_id
          )
        elif _transcript_cursor_rotated(
            stop_prev_path, stop_prev_path_hash, stop_prev_off, stop_prev_ino, st
        ):
          _clear_per_file_step_tracking(inv_id)
          st["pre_inv_step_baseline"] = 0
          st["turn_transcript_rotated"] = True
          _prune_fallback_latencies_for_rotation(inv_id)
          st["pending_unindexed_empty_calls"] = 0
          st["unindexed_post_latched"] = False
          st["tool_since_last_post"] = False
          st["turn_seen_user_input"] = False
        _update_last_assistant_from_steps(
            st, new_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
        )
        stop_planner_meta = []
        if new_steps:
          stop_call_inferred: list[bool] = []
          stop_call_indices = _assign_planner_calls(
              new_steps,
              pending_llm_call_indices,
              cur_inv_id=inv_id,
              prior_turn_fallback_only_before_user=True,
              confirm_after_errors=True,
              emitted_steps=emitted_steps,
              emitted_planner_call_indices=emitted_planner_call_indices,
              strict_ambiguous=True,
              inferred_out=stop_call_inferred,
          )
          stop_fb_eids: dict[str, str] = {}
          stop_prior_steps: set[int] = set()
          stop_eff_latencies, _ = _resolve_planner_step_latencies(
              new_steps,
              llm_call_latencies,
              cur_inv_id=inv_id,
              assigned_call_indices=stop_call_indices,
              assigned_call_inferred=stop_call_inferred,
              strict_call_assignment=True,
              prior_turn_fallback_only_before_user=True,
              fallback_eids_out=stop_fb_eids,
              prior_steps_out=stop_prior_steps,
          )
          stop_tx_rows = transcript_mod.steps_to_rows(
              new_steps,
              cfg,
              conversation_id,
              invocation_id=inv_id,
              trace_id=trace_id,
              parent_span_id=inv_span,
              emitted_steps=emitted_steps,
              emitted_planner_steps=emitted_planner_steps,
              pending_user_input_hashes=pending_hook_user_hashes,
              transcript_emitted_user_hashes=transcript_emitted_user_hashes,
              step_tool_meta=step_tool_meta,
              pending_planner_tool_names=pending_planner_tool_names,
              planner_call_indices=stop_call_indices,
              planner_call_inferred=stop_call_inferred,
              planner_call_latencies=stop_eff_latencies,
              planner_fallback_event_ids=stop_fb_eids,
              planner_fallback_models=fallback_models_by_eid,
              planner_failed_positions=failed_step_positions,
              emitted_planner_meta=stop_planner_meta,
              hook_context=payload,
          )
          _drop_prior_step_meta(stop_planner_meta, stop_prior_steps)
          _record_emitted_planner_calls(
              stop_tx_rows,
              emitted_planner_call_indices,
              emitted_planner_step_calls,
              emitted_planner_meta=stop_planner_meta,
          )
          _record_completed_turn_calls(
              new_steps,
              stop_planner_meta,
              last_turn_completed_calls,
              privacy_mode=cfg.privacy_mode,
              sanitize_mod=state_mod.sanitize_mod,
              fallback_model=model_name,
              execution_id=str(
                  extra_1p.get("execution_id") or st.get("turn_execution_id") or ""
              ),
              invocation_id=inv_id,
              user_hash=str(st.get("turn_user_hash") or ""),
              user_hash_fn=transcript_mod.user_input_hash,
              step_records=emitted_planner_step_records,
          )
          _record_completed_exec_calls(
              completed_exec_calls,
              inv_id,
              str(extra_1p.get("execution_id") or st.get("turn_execution_id") or ""),
              stop_planner_meta,
          )
          rows.extend(stop_tx_rows)
        stop_combined_meta = _merge_planner_meta_in_transcript_order(
            stop_reconciled_meta, stop_planner_meta
        )
        if stop_combined_meta:
          st["turn_emitted_tx_count"] = _advance_turn_tx_floor(
              int(st.get("turn_emitted_tx_count") or 0),
              stop_combined_meta,
              max_call_floor=_current_call_floor_cap(st),
              err_call_floor=_err_call_floor_cap(inv_id),
          )
          if (
              not pending_llm_call_indices
              and int(st.get("pending_unindexed_empty_calls") or 0) == 0
              and not any(
                  fb.get("i") == _norm_fb_inv(inv_id)
                  for fb in llm_fallback_latencies
              )
          ):
            st["turn_post_undrained"] = False

        if final_text:
          final_bytes = len(final_text.encode("utf-8", errors="replace"))
          state_mod.remember_reply_text(st, final_text, cfg.privacy_mode)
          backup_text = str(st.get("last_assistant_text") or "")
          backup_bytes = int(st.get("last_assistant_text_bytes") or 0)
          backup_truncated = bool(st.get("last_assistant_text_truncated"))
        elif (
            st.get("last_assistant_text")
            or int(st.get("last_assistant_text_bytes") or 0) > 0
        ):
          # Fall back to the reply kept in state: redacted and capped text, or
          # just its byte count under metadata_only.
          final_text = str(st.get("last_assistant_text") or "")
          final_bytes = int(st.get("last_assistant_text_bytes") or 0)
          if final_text and final_bytes <= 0:
            final_bytes = len(final_text.encode("utf-8", errors="replace"))
          final_truncated = bool(st.get("last_assistant_text_truncated"))
          backup_text = final_text
          backup_bytes = final_bytes
          backup_truncated = final_truncated
        elif stop_exec_key in stop_retry_replies:
          retry_entry = stop_retry_replies[stop_exec_key]
          if retry_entry.get("dry_run") is True and not cfg.dry_run:
            cfg = dataclasses.replace(cfg, dry_run=True)
            st["dry_run"] = True
          final_text = str(retry_entry.get("text") or "")
          final_bytes = int(retry_entry.get("bytes") or 0)
          if final_text and final_bytes <= 0:
            final_bytes = len(final_text.encode("utf-8", errors="replace"))
          final_truncated = bool(retry_entry.get("truncated"))
          backup_text = final_text
          backup_bytes = final_bytes
          backup_truncated = final_truncated
        else:
          final_bytes = 0
          backup_text = ""
          backup_bytes = 0
          backup_truncated = False
      if final_text or final_bytes > 0:
        rows.append(
            schema_mod.make_row(
                event_type="AGENT_RESPONSE",
                session_id=conversation_id,
                invocation_id=inv_id,
                trace_id=trace_id,
                span_id=uuid.uuid4().hex[:16],
                parent_span_id=inv_span,
                content={"response": final_text, "response_bytes": final_bytes},
                attributes={**extra_1p},
                status="OK",
                event_id=schema_mod.deterministic_event_id(
                    conversation_id,
                    "AGENT_RESPONSE",
                    f"{inv_id}:exec-{stop_exec_num}",
                    "stop",
                ),
                is_truncated=final_truncated,
                cfg=cfg,
            )
        )

      term_reason = str(payload.get("terminationReason") or "")
      stop_err = str(payload.get("error") or "")
      is_err = (
          bool(stop_err) or term_reason.upper() in _ERROR_TERMINATION_REASONS
      )
      inv_start_ms = int(st.get("invocation_start_ms") or 0)
      lat_ms = (
          {"total_ms": max(0, now_ms - inv_start_ms)} if inv_start_ms > 0 else None
      )
      stop_content = {
          "execution_num": stop_exec_num,
          "termination_reason": term_reason,
          "fully_idle": bool(payload.get("fullyIdle", False)),
          "continuation_active": bool(payload.get("continuationActive", False)),
      }
      stop_attrs = {
          "execution_num": stop_content["execution_num"],
          "termination_reason": term_reason,
          "fully_idle": stop_content["fully_idle"],
          "continuation_active": stop_content["continuation_active"],
          **extra_1p,
      }
      if model_name:
        stop_attrs["model"] = model_name
      if not pending_stop_backup_kept:
        rows.append(
            schema_mod.make_row(
                event_type="INVOCATION_COMPLETED",
                session_id=conversation_id,
                invocation_id=inv_id,
                trace_id=trace_id,
                span_id=inv_span,
                content=stop_content,
                attributes=stop_attrs,
                latency_ms=lat_ms,
                status="ERROR" if is_err else "OK",
                error_message=stop_err or None,
                event_id=schema_mod.deterministic_event_id(
                    conversation_id,
                    "INVOCATION_COMPLETED",
                    f"{inv_id}:exec-{stop_content['execution_num']}",
                    "stop",
                ),
                cfg=cfg,
            )
        )
      if not is_already_stopped_stale_dup:
        stop_inv_id = inv_id
        if backup_text or backup_bytes > 0:
          stop_reply_backup = (
              backup_text,
              backup_bytes,
              backup_truncated,
              config_mod.destination_key(cfg),
          )
      if not pending_stop_backup_kept:
        stop_retry_replies.pop(stop_exec_key, None)
        stop_retry_destinations.pop(stop_exec_key, None)
      stop_exec_id = str(
          extra_1p.get("execution_id") or st.get("turn_execution_id") or ""
      )
      stop_exec_fp = (
          hashlib.sha256(stop_exec_id.encode("utf-8", errors="replace")).hexdigest()[:12]
          if stop_exec_id
          else ""
      )
      stop_call_idx = st.get("current_call_index")
      stop_had_tx_planner = (
          bool(st.get("turn_had_tx_planner", False))
          or bool(emitted_planner_call_indices)
          or bool(
              new_steps and any(not m.get("is_error") for m in stop_planner_meta)
          )
      )
      stop_had_post_inv = bool(st.get("turn_had_post_inv", False))
      _, stop_out_sig = _content_sigs(
          final_text,
          "",
          privacy_mode=cfg.privacy_mode,
          sanitize_mod=state_mod.sanitize_mod,
      )
      if not pending_stop_backup_kept:
        stop_uh_val = str(st.get("turn_user_hash") or "")
        stop_du = not (
            bool(stop_undrained_tx_hash)
            and bool(stop_uh_val)
            and stop_uh_val in pending_hook_user_hashes
        )
        stop_turn_tx_steps = int(st.get("turn_emitted_tx_count") or 0)
        # A pending call that failed without a reply shows no step once a
        # later call's step came, as steps come in order, or once an idle
        # stop errs or is canceled. Nor does the message of a call that so
        # failed after its partial reply's step took it. A call that failed
        # alike after an earlier call whose message without a call index came
        # may have left that message, so it shows none once a Stop ends the
        # turn. Their notes and pending calls go then, so the next turn's
        # errors are not taken as theirs and the turn has no call left
        # undrained for them.
        stop_norm_inv = _norm_fb_inv(inv_id)
        stop_last_call = max(emitted_planner_call_indices, default=-1)
        stop_ends_calls = not stop_content["continuation_active"] and (
            is_err or term_reason.upper() in ("CANCELED", "CANCELLED")
        )
        # So it is with the step of a partial reply whose call's message came:
        # its record, which alone that step can take, goes with the call and
        # its latency once a later call's step came. The last call's record
        # waits for a step that comes after the Stop, unless without a call
        # number the turn ends; the next turn's start drops what is left.
        # These go first: a record that goes holds back no failed call.
        stop_open_calls = {
            fb.get("c")
            for fb in llm_fallback_latencies
            if fb.get("i") == stop_norm_inv
            and fb.get("r") is True
            and (
                _call_before(fb.get("c"), stop_last_call)
                or (
                    not stop_content["continuation_active"]
                    and fb.get("c") == -1
                )
            )
        }
        if stop_open_calls:
          llm_fallback_latencies[:] = [
              fb
              for fb in llm_fallback_latencies
              if not (
                  fb.get("i") == stop_norm_inv
                  and fb.get("r") is True
                  and fb.get("c") in stop_open_calls
              )
          ]
          for open_c in stop_open_calls:
            llm_call_latencies.pop(str(open_c), None)
        stop_dead_calls = {
            c
            for c, shadowed in (
                (ce.get("c"), ce.get("s") is True)
                for ce in llm_call_errors
                if ce.get("i") == stop_norm_inv
            )
            if isinstance(c, int)
            and not isinstance(c, bool)
            and (
                stop_ends_calls
                or c < stop_last_call
                or (shadowed and not stop_content["continuation_active"])
            )
            and not any(
                fb.get("i") == stop_norm_inv and fb.get("c") in (c, -1)
                for fb in llm_fallback_latencies
            )
        } | _calls_whose_message_came(inv_id)
        llm_error_replies[:] = [
            er for er in llm_error_replies if er.get("d") is not True
        ]
        if stop_dead_calls or stop_open_calls:
          llm_call_errors[:] = [
              ce
              for ce in llm_call_errors
              if ce.get("i") != stop_norm_inv
              or ce.get("c") not in stop_dead_calls
          ]
          pending_llm_call_indices[:] = [
              c
              for c in pending_llm_call_indices
              if c not in stop_dead_calls and c not in stop_open_calls
          ]
          if (
              not pending_llm_call_indices
              and int(st.get("pending_unindexed_empty_calls") or 0) == 0
              and not any(
                  fb.get("i") == stop_norm_inv for fb in llm_fallback_latencies
              )
          ):
            st["turn_post_undrained"] = False
        stop_has_undrained = bool(
            st.get("turn_post_undrained", False)
            or pending_llm_call_indices
            or int(st.get("pending_unindexed_empty_calls") or 0) > 0
            or any(
                fb.get("i") == _norm_fb_inv(inv_id)
                for fb in llm_fallback_latencies
            )
            or ((not stop_had_tx_planner) and (not stop_had_post_inv))
        )
        # A stop that errs or is canceled cuts the calls still pending that
        # left no reply text: the next turn need not wait for their steps.
        stop_cut_calls = (
            [
                c
                for c in pending_llm_call_indices
                if not any(
                    fb.get("i") == _norm_fb_inv(inv_id)
                    and fb.get("c") in (c, -1)
                    for fb in llm_fallback_latencies
                )
            ]
            if stop_content["continuation_active"]
            and (is_err or term_reason.upper() in ("CANCELED", "CANCELLED"))
            else []
        )
        st["last_stopped_turn"] = {
            "i": inv_id,
            "t": trace_id,
            "s": inv_span,
            "x": stop_exec_fp,
            "has_x": bool(stop_exec_id),
            "c": (
                stop_call_idx
                if isinstance(stop_call_idx, int)
                and not isinstance(stop_call_idx, bool)
                and stop_call_idx >= 0
                else None
            ),
            "empty_tx": (not stop_had_tx_planner) and (not stop_had_post_inv),
            "rb": int(final_bytes or 0),
            "rh": stop_out_sig if (final_text or int(final_bytes or 0) > 0) else "",
            "emitted_fb": False,
            "fb_event_id": "",
            "up": stop_has_undrained,
            **({"ca": True} if stop_content["continuation_active"] else {}),
            **({"cx": stop_cut_calls} if stop_cut_calls else {}),
            **({"uh": stop_uh_val} if stop_uh_val else {}),
            **({"dr": True} if cfg.dry_run else {}),
            **({"tx": stop_undrained_tx_hash} if stop_undrained_tx_hash else {}),
            **({"du": False} if not stop_du else {}),
            **({"en": stop_exec_num} if stop_exec_num > 0 else {}),
            **(
                {"ec": sorted(emitted_planner_call_indices)[-32:]}
                if emitted_planner_call_indices
                else {}
            ),
            **({"et": stop_turn_tx_steps} if stop_turn_tx_steps > 0 else {}),
        }
        _snapshot_prior_turn_identity(extra_exec_id=stop_exec_id)
        st["turn_had_post_inv"] = False
        st["turn_had_tx_planner"] = False
        st["turn_emitted_tx_count"] = 0
        st["turn_transcript_rotated"] = False
        st["turn_active"] = False
        st["turn_awaiting_user_input"] = False
        awaiting_emitted_steps.clear()
        st["turn_preseeded"] = False
        st["turn_preseed_textless"] = False
        st["turn_preseed_user_step_index"] = None
        st["backlog_post_inv_seen"] = False
        st["turn_user_hash"] = ""
        st["turn_execution_id"] = ""
        st["turn_execution_num"] = None
        st["invocation_start_ms"] = 0
        st["fallback_seq"] = 0
        st["current_call_index"] = None
        _clear_reply_text(st)
        # Keep unresolved pending call indices, bounds, and latencies across
        # Stop ONLY when pending calls remain; clear all call maps immediately
        # when none remain.
        # A call that the stop cut can still report once the next turn's
        # first call runs.
        _end_turn_attempts([
            (call_num_v, llm_call_identity.get(start_key) or {})
            for start_key, call_num_v in (("0", 0), ("_", -1))
            if start_key in llm_call_start_ms
        ])
        llm_call_start_ms.clear()
        llm_call_identity.clear()
        st["pending_unindexed_empty_calls"] = 0
        st["unindexed_post_latched"] = False
        st["tool_since_last_post"] = False
        st["tool_planner_floor"] = 0
        st["unplaced_tool_runs"] = 0
        st["turn_seen_user_input"] = False
        st["turn_post_undrained"] = False
        st["prior_turn_clean_drain"] = False
        if prior_turn_pending_calls:
          # Past this turn, the prior turn's undrained calls are given up.
          prior_turn_pending_calls.clear()
          _keep_fallbacks_for_inv(llm_fallback_latencies, inv_id)
          _keep_fallbacks_for_inv(llm_call_errors, inv_id)
          _keep_fallbacks_for_inv(llm_error_replies, inv_id)
        if not pending_llm_call_indices:
          # With no call pending, no failed call's ERROR_MESSAGE is to come,
          # but that of a call that its hook gave no call number can be.
          llm_call_errors.clear()
          _keep_fallbacks_for_inv(llm_error_replies, inv_id)
          llm_call_bounds.clear()
          llm_call_latencies.clear()
          emitted_planner_call_indices.clear()
          emitted_planner_step_calls.clear()
          emitted_planner_step_records.clear()
        else:
          pending_lat_keys = {str(c) for c in pending_llm_call_indices}
          for lat_k in list(llm_call_latencies.keys()):
            if lat_k not in pending_lat_keys:
              llm_call_latencies.pop(lat_k, None)
        pending_planner_tool_names.clear()
        transcript_emitted_user_hashes.clear()

    _sync_pending_hook_turns(pending_hook_turns, pending_hook_user_hashes)
    if not disabled_by_owner and (
        event_name != "SessionStart"
        or bool(st.get("call_tracking_v2", False))
        or str(st.get("invocation_id") or "") != prev_inv_id_at_start
        or bool(pending_llm_call_indices)
        or bool(llm_call_bounds)
        or bool(emitted_planner_call_indices)
        or bool(emitted_planner_step_calls)
        or bool(emitted_planner_step_records)
    ):
      st["call_tracking_v2"] = True
    st["emitted_steps"] = sorted(emitted_steps)
    st["emitted_planner_steps"] = sorted(emitted_planner_steps)[-64:]
    st["awaiting_emitted_steps"] = sorted(awaiting_emitted_steps)[-64:]
    st["pending_hook_user_hashes"] = pending_hook_user_hashes[-32:]
    st["pending_hook_turns"] = pending_hook_turns[-32:]
    st["transcript_emitted_user_hashes"] = transcript_emitted_user_hashes[-32:]
    st["prior_tx_user_hashes"] = prior_tx_user_hashes[-32:]
    st["prior_tx_exec_fps"] = prior_tx_exec_fps[-32:]
    st["step_tool_meta"] = step_tool_meta
    st["pending_planner_tool_names"] = pending_planner_tool_names[-64:]
    st["pending_llm_call_indices"] = pending_llm_call_indices[-64:]
    st["prior_turn_pending_call_indices"] = prior_turn_pending_calls[-64:]
    st["prior_turn_cut_call_indices"] = [
        c for c in prior_turn_cut_calls if c in prior_turn_pending_calls
    ][-64:]
    st["llm_call_bounds"] = llm_call_bounds
    st["llm_call_start_ms"] = state_mod._sanitize_llm_call_start_ms(
        llm_call_start_ms
    )
    st["llm_call_identity"] = state_mod._sanitize_llm_call_identity(
        llm_call_identity, st["llm_call_start_ms"]
    )
    st["llm_call_attempts"] = llm_call_attempts
    _drop_held_report_whose_step_came()
    st["llm_call_latencies"] = state_mod._sanitize_llm_call_latencies(
        llm_call_latencies
    )
    st["llm_fallback_latencies"] = state_mod._sanitize_llm_fallback_latencies(
        llm_fallback_latencies, privacy_mode=cfg.privacy_mode
    )
    st["pending_unindexed_empty_calls"] = (
        state_mod._sanitize_pending_unindexed_empty_calls(
            st.get("pending_unindexed_empty_calls")
        )
    )
    st["unindexed_post_latched"] = bool(
        st.get("unindexed_post_latched") is True
    )
    st["tool_since_last_post"] = bool(
        st.get("tool_since_last_post") is True
    )
    st["turn_seen_user_input"] = bool(st.get("turn_seen_user_input") is True)
    st["turn_post_undrained"] = bool(st.get("turn_post_undrained") is True)
    st["prior_turn_clean_drain"] = bool(
        st.get("prior_turn_clean_drain") is True
    )
    st["emitted_planner_call_indices"] = sorted(emitted_planner_call_indices)[-64:]
    st["emitted_planner_step_calls"] = state_mod._sanitize_step_call_map(
        emitted_planner_step_calls
    )
    st["emitted_planner_step_records"] = (
        state_mod._sanitize_planner_step_records(
            emitted_planner_step_records,
            privacy_mode=cfg.privacy_mode,
        )
    )
    st["recent_fallbacks"] = recent_fallbacks[-16:]
    st["completed_exec_calls"] = completed_exec_calls[-32:]
    if len(last_turn_completed_calls) > 16 and pending_llm_call_indices:
      pending_set_save = set(pending_llm_call_indices)
      cur_inv_save = str(st.get("invocation_id") or "")
      pending_fbs_save = [
          rec
          for rec in last_turn_completed_calls
          if isinstance(rec, Mapping)
          and (
              not str(rec.get("i") or "")
              or str(rec.get("i") or "") == cur_inv_save
          )
          and not (
              isinstance(rec.get("p"), int)
              and not isinstance(rec.get("p"), bool)
          )
          and isinstance(rec.get("c"), int)
          and not isinstance(rec.get("c"), bool)
          and rec["c"] in pending_set_save
      ]
      other_comps_save = [
          rec for rec in last_turn_completed_calls if rec not in pending_fbs_save
      ]
      keep_other_save = max(0, 16 - len(pending_fbs_save))
      st["last_turn_completed_calls"] = (
          other_comps_save[-keep_other_save:] if keep_other_save > 0 else []
      ) + pending_fbs_save[-16:]
    else:
      st["last_turn_completed_calls"] = last_turn_completed_calls[-16:]
    st["stop_retry_replies"] = stop_retry_replies
    st["stop_retry_destinations"] = stop_retry_destinations

    if not disabled_by_owner:
      needs_enqueue = bool(rows) and (
          bool(cfg.dry_run) or bool(cfg.gcp_project and cfg.dataset)
      )
      # Stage a durable 0o600 in-flight outbox batch and commit state atomically
      # inside the short conversation lock BEFORE spool enqueue so:
      # (1) slow spool fsync never holds conv_lock and blocks parallel PreToolUse,
      # (2) overlapping hooks (including on Windows where fcntl is unavailable)
      #     immediately observe updated reply/cursor/turn/span state without
      #     stale post-enqueue overwrites,
      # (3) a failed state write discards the staged outbox and aborts BEFORE
      #     any rows are published to spool, and
      # (4) if spool enqueue fails after another hook already advanced state (so
      #     CAS rollback cannot revert), the staged outbox is promoted for
      #     idempotent recovery by the next hook or bqaa_agy flush/backfill.
      if needs_enqueue:
        outbox_handle = state_mod.stage_inflight_outbox(
            cfg.state_dir, conversation_id, rows, cfg=cfg, env=env_map
        )
    try:
      committed_bytes = state_mod.commit_locked_state(
          cfg.state_dir,
          conversation_id,
          st,
          privacy_mode=cfg.privacy_mode,
          unlink_replay=not needs_enqueue,
          env=env_map,
      )
    except BaseException:
      if outbox_handle is not None:
        state_mod.discard_inflight_outbox(outbox_handle)
        outbox_handle = None
      raise

  if disabled_by_owner:
    return response, []

  def _apply_stop_backup_to_state(st_restore: dict[str, Any]) -> None:
    if stop_reply_backup is None:
      return
    stored_pm = state_mod._sanitize_privacy_mode(
        st_restore.get("privacy_mode")
    )
    effective_pm = (
        "metadata_only"
        if (stored_pm == "metadata_only" or cfg.privacy_mode == "metadata_only")
        else (stored_pm or cfg.privacy_mode)
    )
    if effective_pm == "metadata_only":
      st_restore["privacy_mode"] = "metadata_only"
      restored_entry = {
          "text": "",
          "bytes": stop_reply_backup[1],
          "truncated": False,
      }
    else:
      restored_entry = {
          "text": stop_reply_backup[0],
          "bytes": stop_reply_backup[1],
          "truncated": stop_reply_backup[2],
      }
    if cfg.dry_run:
      st_restore["dry_run"] = True
      restored_entry["dry_run"] = True
    existing_dests = state_mod._sanitize_stop_retry_destinations(
        st_restore.get("stop_retry_destinations")
    )
    if stop_reply_backup[3]:
      existing_dests[stop_exec_key] = stop_reply_backup[3]
      if not st_restore.get("owner_destination_key"):
        st_restore["owner_destination_key"] = stop_reply_backup[3]
    st_restore["stop_retry_destinations"] = existing_dests
    existing_retries = state_mod._sanitize_stop_retry_replies(
        st_restore.get("stop_retry_replies"),
        privacy_mode=effective_pm,
    )
    existing_retries[stop_exec_key] = restored_entry
    st_restore["stop_retry_replies"] = existing_retries

  def _restore_stop_reply() -> bool:
    if (
        event_name != "Stop"
        or stop_reply_backup is None
        or not stop_inv_id
        or not stop_exec_key
    ):
      return False
    try:
      with state_mod.locked_conversation_state(
          cfg.state_dir,
          conversation_id,
          lock_timeout_s=lock_timeout_s,
          privacy_mode=None,
          env=env_map,
      ) as st_restore:
        if (
            not bool(st_restore.get("turn_active", False))
            and not bool(st_restore.get("turn_preseeded", False))
            and str(st_restore.get("invocation_id") or "") == stop_inv_id
        ):
          _apply_stop_backup_to_state(st_restore)
          return True
    except Exception:
      pass
    return False

  # Run prior-outbox recovery, spool enqueue, and drainer spawn strictly
  # outside the conversation lock.
  enqueued = False
  try:
    recovered_rows = 0
    can_enqueue = bool(cfg.dry_run) or bool(cfg.gcp_project and cfg.dataset)
    if can_enqueue:
      try:
        outbox_res = state_mod.drain_pending_outbox(
            cfg.state_dir,
            cfg,
            conversation_id=conversation_id,
            enqueue_fn=enqueue_fn,
            exclude_paths=(
                outbox_handle.all_paths() if outbox_handle is not None else None
            ),
            env=env_map,
        )
        recovered_rows = int(outbox_res.get("recovered_rows") or 0)
      except Exception as exc:
        state_mod.append_error_log(
            cfg.state_dir,
            f"Outbox drain error ({type(exc).__name__}): {exc}",
            env=env_map,
        )

    enqueued = (
        _dispatch_to_spool_and_drainer(
            cfg,
            rows,
            env_map,
            state_mod=state_mod,
            enqueue_fn=enqueue_fn,
            drainer_fn=drainer_fn,
            batch_id=(
                outbox_handle.batch_id if outbox_handle is not None else None
            ),
        )
        is not False
    )
    if recovered_rows > 0 and (not rows or not enqueued):
      _spawn_drainer(
          cfg, [{}], env_map, state_mod=state_mod, drainer_fn=drainer_fn
      )
    if needs_enqueue:
      if enqueued:
        if outbox_handle is not None:
          state_mod.discard_inflight_outbox(outbox_handle)
          outbox_handle = None
        state_mod.unlink_replay_if_present(
            cfg.state_dir, conversation_id, env=env_map
        )
      else:
        rolled_back = False
        if committed_bytes is not None:
          # Spool enqueue failed before publishing any batches (two-phase
          # staging); roll back conv-<digest>.json if no concurrent hook has
          # advanced it, sanitizing restored bytes under the active privacy_mode.
          try:
            with state_mod.locked_conversation_state(
                cfg.state_dir,
                conversation_id,
                lock_timeout_s=lock_timeout_s,
                privacy_mode=cfg.privacy_mode,
                write_back=False,
                env=env_map,
            ) as st_rb:
              rolled_back = state_mod.rollback_locked_state(
                  cfg.state_dir,
                  conversation_id,
                  expected_bytes=committed_bytes,
                  previous_raw_bytes=pre_raw_bytes,
                  privacy_mode=cfg.privacy_mode,
                  env=env_map,
              )
              if (
                  rolled_back
                  and event_name == "Stop"
                  and stop_reply_backup is not None
                  and stop_inv_id
                  and stop_exec_key
              ):
                st_rb_path = (
                    state_mod.ensure_private_dir(cfg.state_dir, env=env_map)
                    / f"conv-{state_mod._conv_digest(conversation_id or 'default')}.json"
                )
                st_rb_doc = state_mod._read_state_file(
                    st_rb_path, conversation_id, privacy_mode=None, env=env_map
                )
                if (
                    pre_raw_bytes is None
                    or str(st_rb_doc.get("invocation_id") or "") == stop_inv_id
                ):
                  if pre_raw_bytes is None and not st_rb_doc.get("invocation_id"):
                    st_rb_doc["invocation_id"] = stop_inv_id
                  st_rb_doc["turn_active"] = False
                  st_rb_doc["turn_preseeded"] = False
                  _clear_reply_text(st_rb_doc)
                  _apply_stop_backup_to_state(st_rb_doc)
                  state_mod.commit_locked_state(
                      cfg.state_dir,
                      conversation_id,
                      st_rb_doc,
                      privacy_mode=cfg.privacy_mode,
                      unlink_replay=True,
                      env=env_map,
                  )
          except Exception as exc:
            state_mod.append_error_log(
                cfg.state_dir,
                f"State rollback error ({type(exc).__name__}): {exc}",
                env=env_map,
            )
        if outbox_handle is not None:
          if rolled_back:
            state_mod.discard_inflight_outbox(outbox_handle)
          else:
            state_mod.promote_inflight_outbox_to_pending(outbox_handle)
          outbox_handle = None
  except BaseException:
    if enqueue_fn is not None:
      _restore_stop_reply()
      if outbox_handle is not None:
        state_mod.discard_inflight_outbox(outbox_handle)
        outbox_handle = None
    raise
  finally:
    if outbox_handle is not None:
      state_mod.promote_inflight_outbox_to_pending(outbox_handle)
      outbox_handle = None

  if (
      enqueued
      and event_name == "Stop"
      and cfg.state_dir
      and os.path.lexists(cfg.state_dir)
      and not os.path.islink(cfg.state_dir)
  ):
    try:
      sweep_cfg_path = (
          config_path
          or (env_map.get("BQAA_CONFIG_PATH") or "").strip()
          or None
      )
      state_mod.cleanup_stale_states(
          cfg.state_dir,
          privacy_mode=cfg.privacy_mode,
          owner_workspace_hash=sweeper_workspace_hash or None,
          env=env_map,
          config_path=sweep_cfg_path,
      )
    except Exception:
      pass
  return response, rows if enqueued else []


def _write_stdout_fail_open(payload_str: str) -> None:
  """Writes a JSON hook response to stdout, neutralizing EPIPE on exit."""
  try:
    sys.stdout.write(payload_str)
    sys.stdout.flush()
  except BrokenPipeError:
    # Redirect an underlying OS stdout fd to os.devnull so CPython's
    # Py_FinalizeEx flush succeeds silently instead of exiting 120.
    try:
      fd = sys.stdout.fileno()
    except BaseException:
      fd = None
    if isinstance(fd, int) and fd >= 0:
      devnull_fd: int | None = None
      try:
        devnull_fd = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull_fd, fd)
      except OSError:
        pass
      finally:
        if devnull_fd is not None and devnull_fd != fd:
          try:
            os.close(devnull_fd)
          except OSError:
            pass
  except BaseException:
    pass


def main(argv: list[str] | None = None) -> int:
  """Fail-open CLI entrypoint for all 6 hooks."""
  args = sys.argv if argv is None else argv
  event_name = args[1] if len(args) > 1 else ""
  response = _fail_open_response(event_name)
  emitted = False
  parsed_ws: list[str] | None = None
  parsed_cwd: str | None = None
  stdin_hints: dict[str, Any] = {}
  if event_name == "PreToolUse":
    _write_stdout_fail_open(json.dumps(response, separators=(",", ":")) + "\n")
    emitted = True
  try:
    _configure_sys_path()
    raw_stdin, oversized = _read_stdin_bounded(hints_out=stdin_hints)
    if oversized:
      try:
        parsed_ws = stdin_hints.get("workspacePaths")
        parsed_cwd = stdin_hints.get("cwd")
        if parsed_ws or parsed_cwd:
          config_mod, _, state_mod, _ = _load_siblings()
          cfg = config_mod.resolve_config(
              workspace_paths=parsed_ws, cwd=parsed_cwd
          )
          if cfg.enabled:
            state_mod.append_error_log(
                cfg.state_dir,
                f"Hook {event_name} skipped oversized stdin (> {_MAX_STDIN_BYTES} bytes)",
            )
      except BaseException:
        pass
    elif raw_stdin and raw_stdin.strip():
      parsed = json.loads(raw_stdin)
      if isinstance(parsed, dict):
        raw_ws = parsed.get("workspacePaths")
        if isinstance(raw_ws, list):
          parsed_ws = [str(p) for p in raw_ws if isinstance(p, str)]
        if isinstance(parsed.get("cwd"), str):
          parsed_cwd = parsed["cwd"]
        if not event_name:
          event_name = str(parsed.get("hookEventName") or "")
          response = _fail_open_response(event_name)
        response, _ = handle_hook(event_name, parsed)
  except BaseException as exc:
    try:
      config_mod, _, state_mod, _ = _load_siblings()
      cfg = config_mod.resolve_config(
          workspace_paths=parsed_ws or stdin_hints.get("workspacePaths"),
          cwd=parsed_cwd or stdin_hints.get("cwd") or os.getcwd(),
      )
      if cfg.enabled:
        state_mod.append_error_log(
            cfg.state_dir,
            f"Hook {event_name} fail-open ({type(exc).__name__}): {exc}",
        )
    except BaseException:
      pass
    response = _fail_open_response(event_name)
  finally:
    if not emitted:
      _write_stdout_fail_open(
          json.dumps(response, separators=(",", ":")) + "\n"
      )
  return 0


if __name__ == "__main__":
  raise SystemExit(main())
