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

import importlib
import json
import os
from pathlib import Path
import socket
import stat
import time
from typing import Any, Callable, Mapping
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


def _tail_transcript_into_state(
    state: dict[str, Any],
    transcript_path: str,
    state_dir: str,
    *,
    state_mod: Any,
    transcript_mod: Any,
    drain_all: bool = False,
) -> list[dict[str, Any]]:
  if not transcript_path:
    return []
  tpath = Path(transcript_path)
  if not os.path.lexists(tpath):
    return []
  prev_path = str(state.get("transcript_path") or "")
  prev_path_hash = str(state.get("transcript_path_hash") or "")
  cur_path_hash = state_mod.path_hash(transcript_path)
  cur_offset = int(state.get("transcript_offset") or 0)
  cur_inode = int(state.get("transcript_inode") or 0)
  if (prev_path and prev_path != transcript_path) or (
      not prev_path and prev_path_hash and prev_path_hash != cur_path_hash
  ):
    cur_offset = 0
    cur_inode = 0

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
          state_dir, f"Transcript tail skipped ({type(exc).__name__}): {exc}"
      )
      break
    collected.extend(steps)
    progressed = (new_offset != cur_offset) or (new_inode != cur_inode)
    cur_offset = new_offset
    cur_inode = new_inode
    if not drain_all or not progressed or time.monotonic() >= deadline:
      break

  state["transcript_path"] = transcript_path
  state["transcript_path_hash"] = cur_path_hash
  state["transcript_offset"] = cur_offset
  state["transcript_inode"] = cur_inode
  return collected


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
        return t_id, f"{conversation_id}:inv-{inv_num}", p_span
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
    inv_id = f"{conversation_id}:inv-{inv_num}"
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
    entry["min"] = min_step
  if (
      isinstance(exact_step, int)
      and not isinstance(exact_step, bool)
      and exact_step >= 0
  ):
    entry["exact"] = exact_step
    entry.setdefault("min", exact_step)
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


def _record_emitted_planner_calls(
    emitted_rows: list[dict[str, Any]],
    emitted_planner_call_indices: set[int],
    emitted_planner_step_calls: dict[str, int] | None = None,
) -> None:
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


def _planner_call_indices_for_steps(
    state: dict[str, Any],
    steps: list[dict[str, Any]],
    pending_llm_call_indices: list[int],
    explicit_call_num: int | None = None,
    *,
    emitted_steps: set[int] | None = None,
    emitted_planner_call_indices: set[int] | None = None,
    strict_ambiguous: bool = False,
    inferred_out: list[bool] | None = None,
    explicit_call_output: str = "",
    explicit_call_thinking: str = "",
    explicit_call_model: str = "",
    min_explicit_step: int | None = None,
    explicit_call_output_truncated: bool = False,
    explicit_call_thinking_truncated: bool = False,
) -> list[int | None]:
  seen_step_indices: set[int] = set()
  explicit_call_indices: list[int] = []
  target_steps: list[int | None] = []
  target_step_objs: list[dict[str, Any]] = []
  target_is_tool_only: list[bool] = []
  for s in steps:
    s_idx = s.get("step_index")
    has_int_idx = isinstance(s_idx, int) and not isinstance(s_idx, bool)
    if has_int_idx and emitted_steps is not None and s_idx in emitted_steps:
      continue
    if str(s.get("type") or "").upper() != "PLANNER_RESPONSE":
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
      explicit_call_indices.append(raw_step_call)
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
  for exp_call in explicit_call_indices:
    if exp_call in pending_llm_call_indices:
      pending_llm_call_indices.remove(exp_call)
  if not target_steps:
    if inferred_out is not None:
      inferred_out[:] = []
    return []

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
  if valid_fill and fill not in candidates and fill not in already_emitted_calls:
    candidates.append(fill)
  if not candidates:
    if inferred_out is not None:
      inferred_out[:] = [False] * len(target_steps)
    return [None] * len(target_steps)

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
        #    confirmed (`is_ambig=False`, `inferred=False`).
        # 2. Pending-call subset (`match_cands = rem_pending`, where
        #    `explicit_call_num is None` and `len(rem_pos) == len(rem_pending)`
        #    with extra candidate calls left in `rem_cands`, so
        #    `len(rem_cands) > len(rem_pos)`): pairs against the pending
        #    fallback subset, but marks each match ambiguous (`is_ambig=True`,
        #    `inferred=True`).
        is_ambig = len(rem_cands) > len(rem_pos)
        for pos, cand in zip(rem_pos, match_cands):
          assigned[pos] = cand
          used_calls.add(cand)
          if is_ambig:
            inferred[pos] = True
    elif not strict_ambiguous:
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

  if used_calls and pending_llm_call_indices:
    pending_llm_call_indices[:] = [
        c for c in pending_llm_call_indices if c not in used_calls
    ]
  if inferred_out is not None:
    inferred_out[:] = inferred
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
          cfg.state_dir, f"Drainer spawn error ({type(exc).__name__}): {exc}"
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
          cfg.state_dir, f"Spool enqueue error ({type(exc).__name__}): {exc}"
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

  cfg = config_mod.resolve_config(
      workspace_paths=workspace_paths,
      cwd=cwd,
      env=env_map,
      config_path=config_path,
  )
  if not cfg.enabled:
    return response, []

  if cfg.warnings:
    for warn in cfg.warnings:
      state_mod.append_error_log(cfg.state_dir, f"config warning: {warn}")

  conversation_id = str(
      payload.get("conversationId")
      or env_map.get("ANTIGRAVITY_CONVERSATION_ID")
      or "unknown-conversation"
  )
  transcript_path = str(payload.get("transcriptPath") or "")
  extra_1p = _extract_correlation_attrs(payload)
  now_ms = _now_ms()
  rows: list[dict[str, Any]] = []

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
            privacy_mode=cfg.privacy_mode,
            write_back=False,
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
      privacy_mode=cfg.privacy_mode,
      write_back=False,
  ) as st:
    pre_raw_bytes = state_mod.snapshot_raw_state_file(
        cfg.state_dir, conversation_id
    )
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
    emitted_planner_call_indices: set[int] = {
        int(x)
        for x in st.get("emitted_planner_call_indices", [])
        if isinstance(x, int) and not isinstance(x, bool) and x >= 0
    }
    emitted_planner_step_calls: dict[str, int] = state_mod._sanitize_step_call_map(
        st.get("emitted_planner_step_calls")
    )
    model_name = str(payload.get("modelName") or st.get("last_model") or "")
    if model_name:
      st["last_model"] = model_name

    if event_name == "SessionStart":
      prev_tx_inode = int(st.get("transcript_inode") or 0)
      prev_tx_path_hash = str(st.get("transcript_path_hash") or "")
      prev_tx_offset = int(st.get("transcript_offset") or 0)
      new_steps = _tail_transcript_into_state(
          st,
          transcript_path,
          cfg.state_dir,
          state_mod=state_mod,
          transcript_mod=transcript_mod,
      )
      cur_tx_inode = int(st.get("transcript_inode") or 0)
      cur_tx_path_hash = str(st.get("transcript_path_hash") or "")
      transcript_rotated = (
          (prev_tx_inode > 0 and cur_tx_inode > 0 and cur_tx_inode != prev_tx_inode)
          or (
              bool(prev_tx_path_hash)
              and bool(cur_tx_path_hash)
              and cur_tx_path_hash != prev_tx_path_hash
          )
          or (prev_tx_offset > 0 and int(st.get("transcript_offset") or 0) < prev_tx_offset)
      )
      if new_steps:
        has_existing_ids = bool(
            st.get("trace_id")
            and st.get("invocation_id")
            and st.get("invocation_span_id")
        )
        user_indices = [
            idx
            for idx, step in enumerate(new_steps)
            if _is_unemitted_user_input(step, emitted_steps)
        ]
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
        ) -> list[dict[str, Any]]:
          if not seg_steps:
            return []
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
              hook_context=payload,
          )
          if track_emitted_calls:
            _record_emitted_planner_calls(
                seg_rows,
                emitted_planner_call_indices,
                emitted_planner_step_calls,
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
          seg_inv_id = f"{conversation_id}:inv-{seg_inv_num}"
          seg_span = schema_mod.deterministic_span(
              f"agy:invspan:{conversation_id}:{seg_inv_num}", chars=16
          )
          if not preserve_live_turn:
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
            st["fallback_seq"] = 0
            st["current_call_index"] = None
            pending_llm_call_indices.clear()
            llm_call_bounds.clear()
            emitted_planner_call_indices.clear()
            emitted_planner_step_calls.clear()
            transcript_emitted_user_hashes.clear()
          rows.extend(
              _emit_segment(
                  seg_steps,
                  inv_id=seg_inv_id,
                  t_id=seg_trace,
                  p_span=seg_span,
                  record_transcript_hashes=False,
                  planner_call_indices=[],
              )
          )

        if not user_indices:
          _update_last_assistant_from_steps(
              st, new_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
          )
          seg_call_inferred: list[bool] = []
          seg_call_indices = (
              _planner_call_indices_for_steps(
                  st,
                  new_steps,
                  pending_llm_call_indices,
                  emitted_steps=emitted_steps,
                  emitted_planner_call_indices=emitted_planner_call_indices,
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
          rows.extend(seg_rows)
        else:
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
            _update_last_assistant_from_steps(
                st, prefix_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
            )
            prefix_call_inferred: list[bool] = []
            prefix_call_indices = (
                _planner_call_indices_for_steps(
                    st,
                    prefix_steps,
                    pending_llm_call_indices,
                    emitted_steps=emitted_steps,
                    emitted_planner_call_indices=emitted_planner_call_indices,
                    inferred_out=prefix_call_inferred,
                )
                if has_existing_ids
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
                  _planner_call_indices_for_steps(
                      st,
                      seg_steps,
                      pending_llm_call_indices,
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
              seg_call_indices = _planner_call_indices_for_steps(
                  st,
                  seg_steps,
                  pending_llm_call_indices,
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
                _planner_call_indices_for_steps(
                    st,
                    live_steps,
                    pending_llm_call_indices,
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
            live_call_indices = _planner_call_indices_for_steps(
                st,
                live_steps,
                pending_llm_call_indices,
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
              not preserve_live_turn
              and _is_live_turn_candidate(
                  live_steps,
                  session_last_user_hash,
                  pending_hook_user_hashes,
                  transcript_mod,
              )
          ):
            _clear_reply_text(st)
            pre_inv_num = _alloc_invocation_num(st)
            st["invocation_num"] = pre_inv_num
            st["trace_id"] = uuid.uuid4().hex
            st["invocation_id"] = f"{conversation_id}:inv-{pre_inv_num}"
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
            st["fallback_seq"] = 0
            st["current_call_index"] = None
            st["pre_inv_step_baseline"] = max(
                (max(emitted_planner_steps) + 1) if emitted_planner_steps else 0,
                (live_step_idx + 1) if live_step_idx is not None else 0,
            )
            pending_llm_call_indices.clear()
            llm_call_bounds.clear()
            emitted_planner_call_indices.clear()
            emitted_planner_step_calls.clear()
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
        )
        has_new_user_input = any(
            _is_unemitted_user_input(s, emitted_steps) for s in pretailed_steps
        )
        if not has_new_user_input:
          is_textless_preseed_adopt = True
      is_adopt_preseeded = (
          bool(st.get("turn_preseeded", False))
          and has_active_ids
          and not bool(st.get("turn_active", False))
          and (prompt_matches_preseed or is_textless_preseed_adopt)
      )
      is_continuation = (
          not is_adopt_preseeded
          and bool(st.get("turn_active", False))
          and has_active_ids
          and model_call_num is not None
          and model_call_num > 0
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
        )
        has_new_user_input = any(
            _is_unemitted_user_input(s, emitted_steps) for s in pretailed_steps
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

        new_steps = _tail_transcript_into_state(
            st,
            transcript_path,
            cfg.state_dir,
            state_mod=state_mod,
            transcript_mod=transcript_mod,
        )
        _update_last_assistant_from_steps(
            st, new_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
        )
        if new_steps:
          prev_emitted_before_pre = set(emitted_steps)
          pre_call_inferred: list[bool] = []
          pre_call_indices = _planner_call_indices_for_steps(
              st,
              new_steps,
              pending_llm_call_indices,
              emitted_steps=emitted_steps,
              emitted_planner_call_indices=emitted_planner_call_indices,
              inferred_out=pre_call_inferred,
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
              hook_context=payload,
          )
          _record_emitted_planner_calls(
              emitted_pre_rows,
              emitted_planner_call_indices,
              emitted_planner_step_calls,
          )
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
        st["backlog_post_inv_seen"] = False
        if model_call_num is not None:
          st["current_call_index"] = model_call_num
          _record_llm_call_bound(
              llm_call_bounds,
              model_call_num,
              min_step=explicit_initial_num_steps,
          )
      else:
        if is_adopt_preseeded or is_adopt_backlog_continuation:
          inv_num = int(st.get("invocation_num") or 1)
          trace_id = str(st["trace_id"])
          inv_id = str(st["invocation_id"])
          inv_span = str(st["invocation_span_id"])
        else:
          if (
              bool(st.get("turn_preseeded", False))
              and preseed_hash
              and preseed_hash in transcript_emitted_user_hashes
          ):
            transcript_emitted_user_hashes.remove(preseed_hash)
          inv_num = _alloc_invocation_num(st)
          trace_id = uuid.uuid4().hex
          inv_id = f"{conversation_id}:inv-{inv_num}"
          inv_span = uuid.uuid4().hex[:16]
          st["fallback_seq"] = 0
          st["current_call_index"] = None
          pending_llm_call_indices.clear()
          llm_call_bounds.clear()
          emitted_planner_call_indices.clear()
          emitted_planner_step_calls.clear()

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
        if not (is_adopt_preseeded or is_adopt_backlog_continuation):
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
        new_steps = (
            pretailed_steps
            if pretailed_steps is not None
            else _tail_transcript_into_state(
                st,
                transcript_path,
                cfg.state_dir,
                state_mod=state_mod,
                transcript_mod=transcript_mod,
            )
        )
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
          pre_adopt_inferred: list[bool] = []
          pre_adopt_indices = _planner_call_indices_for_steps(
              st,
              new_steps,
              pending_llm_call_indices,
              emitted_steps=emitted_steps,
              emitted_planner_call_indices=emitted_planner_call_indices,
              inferred_out=pre_adopt_inferred,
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
              hook_context=payload,
          )
          _record_emitted_planner_calls(
              emitted_pre_rows,
              emitted_planner_call_indices,
              emitted_planner_step_calls,
          )
          rows.extend(emitted_pre_rows)

        st["current_call_index"] = model_call_num
        _record_llm_call_bound(
            llm_call_bounds,
            model_call_num,
            min_step=explicit_initial_num_steps,
        )

        if last_user and not is_adopt_backlog_continuation:
          if uhash in turn_emitted_user_hashes:
            pass
          elif uhash in transcript_emitted_user_hashes:
            transcript_emitted_user_hashes.remove(uhash)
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

      new_steps = _tail_transcript_into_state(
          st,
          transcript_path,
          cfg.state_dir,
          state_mod=state_mod,
          transcript_mod=transcript_mod,
      )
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

      prev_emitted_before_pt = set(emitted_steps)
      if other_steps:
        pt_call_inferred: list[bool] = []
        pt_call_indices = _planner_call_indices_for_steps(
            st,
            other_steps,
            pending_llm_call_indices,
            emitted_steps=emitted_steps,
            emitted_planner_call_indices=emitted_planner_call_indices,
            strict_ambiguous=True,
            inferred_out=pt_call_inferred,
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
            hook_context=payload,
        )
        _record_emitted_planner_calls(
            emitted_other_rows,
            emitted_planner_call_indices,
            emitted_planner_step_calls,
        )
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
      if model_call_num is not None:
        st["current_call_index"] = model_call_num
      fb_step_idx = payload.get("stepIdx")
      if (
          eff_call_idx is not None
          and isinstance(fb_step_idx, int)
          and not isinstance(fb_step_idx, bool)
          and fb_step_idx >= 0
      ):
        _record_llm_call_bound(
            llm_call_bounds, eff_call_idx, exact_step=fb_step_idx
        )
      new_steps = _tail_transcript_into_state(
          st,
          transcript_path,
          cfg.state_dir,
          state_mod=state_mod,
          transcript_mod=transcript_mod,
      )
      _update_last_assistant_from_steps(
          st, new_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
      )

      baseline = int(st.get("pre_inv_step_baseline") or 0)
      prev_turn_active = bool(st.get("turn_active", False))
      prev_emitted_planner_steps = set(emitted_planner_steps)
      prev_emitted_planner_call_indices = set(emitted_planner_call_indices)
      prev_emitted_planner_step_calls = dict(emitted_planner_step_calls)
      model_output = str(payload.get("modelOutput") or "")
      model_thinking = str(payload.get("modelThinking") or "")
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
      emitted_rows: list[dict[str, Any]] = []
      if new_steps:
        prev_emitted_before_post = set(emitted_steps)
        post_call_inferred: list[bool] = []
        post_call_indices = _planner_call_indices_for_steps(
            st,
            new_steps,
            pending_llm_call_indices,
            explicit_call_num=eff_call_idx,
            emitted_steps=emitted_steps,
            emitted_planner_call_indices=emitted_planner_call_indices,
            strict_ambiguous=True,
            inferred_out=post_call_inferred,
            explicit_call_output=model_output,
            explicit_call_thinking=model_thinking,
            explicit_call_model=model_name,
            min_explicit_step=baseline,
            explicit_call_output_truncated=model_output_truncated,
            explicit_call_thinking_truncated=model_thinking_truncated,
        )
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
            hook_context=payload,
        )
        _record_emitted_planner_calls(
            emitted_rows,
            emitted_planner_call_indices,
            emitted_planner_step_calls,
        )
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

      saw_current_in_tail = False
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
        if eff_call_idx is not None:
          if row_attrs.get("call_index") == eff_call_idx:
            saw_current_in_tail = True
            break
        else:
          row_step_idx = row_attrs.get("step_index")
          if row_step_idx is None or (
              isinstance(row_step_idx, int)
              and not isinstance(row_step_idx, bool)
              and row_step_idx >= baseline
          ):
            saw_current_in_tail = True
            break

      if eff_call_idx is not None:
        saw_planner = saw_current_in_tail or (
            eff_call_idx in prev_emitted_planner_call_indices
        )
        if not saw_planner and (not prev_turn_active or eff_call_idx == 0):
          unlabeled_candidates = [
              idx
              for idx in sorted(prev_emitted_planner_steps)
              if idx >= baseline and str(idx) not in prev_emitted_planner_step_calls
          ]
          if unlabeled_candidates:
            saw_planner = True
            emitted_planner_step_calls[str(unlabeled_candidates[0])] = eff_call_idx
            emitted_planner_call_indices.add(eff_call_idx)
      else:
        saw_planner = saw_current_in_tail or any(
            idx >= baseline for idx in prev_emitted_planner_steps
        )

      if model_output:
        state_mod.remember_reply_text(st, model_output, cfg.privacy_mode)

      if (
          not saw_planner
          and eff_call_idx is not None
          and (
              not pending_llm_call_indices
              or pending_llm_call_indices[-1] != eff_call_idx
          )
      ):
        pending_llm_call_indices.append(eff_call_idx)

      # Emit hook-only fallback ONLY if no transcript PLANNER_RESPONSE for this
      # invocation (>= pre_inv_step_baseline) has been emitted yet.
      if not saw_planner and (model_output or model_thinking):
        if model_output.strip() or model_thinking.strip():
          _record_llm_call_bound(
              llm_call_bounds, eff_call_idx, text_fallback=True
          )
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
        fb_step_idx = payload.get("stepIdx")
        if isinstance(fb_step_idx, int) and not isinstance(fb_step_idx, bool):
          attrs["step_index"] = fb_step_idx
        if eff_call_idx is not None:
          attrs["call_index"] = eff_call_idx
        if model_call_num is not None:
          fallback_step_key = f"{inv_id}:call-{model_call_num}"
        else:
          fallback_seq = int(st.get("fallback_seq") or 0) + 1
          st["fallback_seq"] = fallback_seq
          fallback_step_key = f"{inv_id}:baseline-{baseline}:seq-{fallback_seq}"
        fallback_event_id = schema_mod.deterministic_event_id(
            conversation_id, "LLM_RESPONSE", fallback_step_key, "hook_fallback"
        )
        rows.append(
            schema_mod.make_row(
                event_type="LLM_RESPONSE",
                session_id=conversation_id,
                invocation_id=inv_id,
                trace_id=trace_id,
                span_id=uuid.uuid4().hex[:16],
                parent_span_id=inv_span,
                content=content_obj,
                attributes=attrs,
                status="OK",
                event_id=fallback_event_id,
                cfg=cfg,
            )
        )
      if not bool(st.get("turn_active", False)) and bool(st.get("turn_user_hash")):
        st["backlog_post_inv_seen"] = True

    elif event_name == "Stop":
      trace_id, inv_id, inv_span = _ensure_active_turn(
          st,
          conversation_id,
          now_ms,
          awaiting_emitted_steps=awaiting_emitted_steps,
      )
      new_steps = _tail_transcript_into_state(
          st,
          transcript_path,
          cfg.state_dir,
          state_mod=state_mod,
          transcript_mod=transcript_mod,
          drain_all=True,
      )
      _update_last_assistant_from_steps(
          st, new_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
      )
      if new_steps:
        stop_call_inferred: list[bool] = []
        stop_call_indices = _planner_call_indices_for_steps(
            st,
            new_steps,
            pending_llm_call_indices,
            emitted_steps=emitted_steps,
            emitted_planner_call_indices=emitted_planner_call_indices,
            strict_ambiguous=True,
            inferred_out=stop_call_inferred,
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
            hook_context=payload,
        )
        _record_emitted_planner_calls(
            stop_tx_rows,
            emitted_planner_call_indices,
            emitted_planner_step_calls,
        )
        rows.extend(stop_tx_rows)

      final_text = str(payload.get("finalModelOutput") or "")
      final_truncated = False
      if final_text:
        final_bytes = len(final_text.encode("utf-8", errors="replace"))
      else:
        # Fall back to the reply kept in state: redacted and capped text, or
        # just its byte count under metadata_only.
        final_text = str(st.get("last_assistant_text") or "")
        final_bytes = int(st.get("last_assistant_text_bytes") or 0)
        if final_text and final_bytes <= 0:
          final_bytes = len(final_text.encode("utf-8", errors="replace"))
        final_truncated = bool(st.get("last_assistant_text_truncated"))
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
          "execution_num": int(payload.get("executionNum") or 0),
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
              cfg=cfg,
          )
      )
      st["turn_active"] = False
      st["turn_awaiting_user_input"] = False
      awaiting_emitted_steps.clear()
      st["turn_preseeded"] = False
      st["turn_preseed_textless"] = False
      st["turn_preseed_user_step_index"] = None
      st["backlog_post_inv_seen"] = False
      st["turn_user_hash"] = ""
      st["invocation_start_ms"] = 0
      st["fallback_seq"] = 0
      st["current_call_index"] = None
      _clear_reply_text(st)
      pending_llm_call_indices.clear()
      llm_call_bounds.clear()
      emitted_planner_call_indices.clear()
      emitted_planner_step_calls.clear()
      pending_planner_tool_names.clear()
      transcript_emitted_user_hashes.clear()

    _sync_pending_hook_turns(pending_hook_turns, pending_hook_user_hashes)
    st["emitted_steps"] = sorted(emitted_steps)
    st["emitted_planner_steps"] = sorted(emitted_planner_steps)[-64:]
    st["awaiting_emitted_steps"] = sorted(awaiting_emitted_steps)[-64:]
    st["pending_hook_user_hashes"] = pending_hook_user_hashes[-32:]
    st["pending_hook_turns"] = pending_hook_turns[-32:]
    st["transcript_emitted_user_hashes"] = transcript_emitted_user_hashes[-32:]
    st["step_tool_meta"] = step_tool_meta
    st["pending_planner_tool_names"] = pending_planner_tool_names[-64:]
    st["pending_llm_call_indices"] = pending_llm_call_indices[-64:]
    st["llm_call_bounds"] = llm_call_bounds
    st["emitted_planner_call_indices"] = sorted(emitted_planner_call_indices)[-64:]
    st["emitted_planner_step_calls"] = emitted_planner_step_calls

    needs_enqueue = bool(rows) and (
        bool(cfg.dry_run) or bool(cfg.gcp_project and cfg.dataset)
    )
    # Stage a durable 0o600 in-flight outbox batch and commit state atomically
    # inside the short conversation lock BEFORE spool enqueue so:
    # (1) slow spool fsync never holds conv_lock and blocks parallel PreToolUse,
    # (2) overlapping hooks (including on Windows where fcntl is unavailable)
    #     immediately observe updated reply/cursor/turn/span state without
    #     stale post-enqueue overwrites,
    # (3) a failed state write discards the staged outbox and aborts BEFORE any
    #     rows are published to spool, and
    # (4) if spool enqueue fails after another hook already advanced state (so
    #     CAS rollback cannot revert), the staged outbox is promoted for
    #     idempotent recovery by the next hook or bqaa_agy flush/backfill.
    if needs_enqueue:
      outbox_handle = state_mod.stage_inflight_outbox(
          cfg.state_dir, conversation_id, rows, cfg=cfg
      )
    try:
      committed_bytes = state_mod.commit_locked_state(
          cfg.state_dir,
          conversation_id,
          st,
          privacy_mode=cfg.privacy_mode,
          unlink_replay=not needs_enqueue,
      )
    except BaseException:
      if outbox_handle is not None:
        state_mod.discard_inflight_outbox(outbox_handle)
        outbox_handle = None
      raise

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
        )
        recovered_rows = int(outbox_res.get("recovered_rows") or 0)
      except Exception as exc:
        state_mod.append_error_log(
            cfg.state_dir,
            f"Outbox drain error ({type(exc).__name__}): {exc}",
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
        state_mod.unlink_replay_if_present(cfg.state_dir, conversation_id)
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
            ):
              rolled_back = state_mod.rollback_locked_state(
                  cfg.state_dir,
                  conversation_id,
                  expected_bytes=committed_bytes,
                  previous_raw_bytes=pre_raw_bytes,
                  privacy_mode=cfg.privacy_mode,
              )
          except Exception as exc:
            state_mod.append_error_log(
                cfg.state_dir,
                f"State rollback error ({type(exc).__name__}): {exc}",
            )
        if outbox_handle is not None:
          if rolled_back:
            state_mod.discard_inflight_outbox(outbox_handle)
          else:
            state_mod.promote_inflight_outbox_to_pending(outbox_handle)
          outbox_handle = None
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
      state_mod.cleanup_stale_states(
          cfg.state_dir, privacy_mode=cfg.privacy_mode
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
