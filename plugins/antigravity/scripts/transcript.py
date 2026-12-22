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

"""Safe incremental transcript_full.jsonl reader and step-to-row normalizer."""

from __future__ import annotations

import errno
import hashlib
import importlib
import json
import math
import os
from pathlib import Path
import re
import stat
from typing import Any, Iterable, Mapping

_pkg = __package__ or ""
schema_mod = importlib.import_module(f"{_pkg}.schema" if _pkg else "schema")
state_mod = importlib.import_module(f"{_pkg}.state" if _pkg else "state")

_MAX_SINGLE_LINE_BYTES = 4 * 1024 * 1024
_UTF8_BOM = b"\xef\xbb\xbf"
_LOWER_HEX_CHARS = frozenset("0123456789abcdef")


def _is_valid_event_id(value: Any) -> bool:
  return (
      isinstance(value, str)
      and len(value) == 32
      and all(ch in _LOWER_HEX_CHARS for ch in value)
  )


_CMD_EXIT_LINE_RE = re.compile(r"^Command exited with code (\d+)\.\s*$")
_CMD_TIMESTAMP_HDR_RE = re.compile(r"^(?:Created|Completed)\s+At:\s+")
_CMD_BODY_MARKERS = frozenset({
    "Command output:",
    "No output from the command.",
})
_COMMAND_TOOL_NAMES = frozenset({
    "run_command",
    "bash",
    "shell",
    "execute_command",
    "command_status",
})
_EXPLICIT_TOOL_DENIAL_PHRASES = (
    "rejected by hook",
    "blocked by hook",
    "denied by hook",
    "tool execution denied",
    "tool call denied",
    "tool denied",
    "tool blocked",
    "command denied",
    "command blocked",
)


def iter_transcript_steps(
    path: Path | str,
    offset: int = 0,
    max_bytes: int = 262_144,
    *,
    prev_inode: int | None = None,
    include_unterminated_eof: bool = False,
) -> tuple[list[dict[str, Any]], int, int]:
  """Tails complete JSONL lines from a regular non-symlink transcript file.

  Args:
    path: Path to transcript_full.jsonl (or transcript.jsonl).
    offset: Byte offset to resume reading from.
    max_bytes: Maximum bytes to read in one call (<= 0 reads to EOF).
    prev_inode: Optional prior inode to detect file replacement/rotation.
    include_unterminated_eof: Also return a final line that has no trailing
      newline, when the read stopped at end-of-file and the line is a complete
      JSON object. Live tails keep the default so a line the writer has not
      finished stays pending; a static import of a finished file sets it so the
      last step is not dropped.

  Returns:
    Tuple of (parsed_steps, new_offset, file_inode).
  """
  tpath = Path(path)
  if os.path.islink(tpath):
    raise PermissionError(f"Refusing symlink transcript file: {tpath}")

  flags = (
      os.O_RDONLY
      | getattr(os, "O_BINARY", 0)
      | getattr(os, "O_NOFOLLOW", 0)
      | getattr(os, "O_CLOEXEC", 0)
      | getattr(os, "O_NONBLOCK", 0)
  )
  try:
    fd = os.open(tpath, flags)
  except OSError as exc:
    if exc.errno in (errno.ELOOP, errno.EMLINK):
      raise PermissionError(f"Refusing symlink transcript file: {tpath}") from exc
    raise

  skipped_oversized_offset: int | None = None
  at_eof = False
  try:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
      raise PermissionError(f"Refusing non-regular transcript file: {tpath}")
    inode = int(info.st_ino)
    file_size = int(info.st_size)

    eff_offset = offset
    if prev_inode is not None and prev_inode > 0 and inode != prev_inode:
      eff_offset = 0
    if eff_offset < 0 or eff_offset > file_size:
      eff_offset = 0
    if eff_offset == file_size:
      return [], eff_offset, inode

    os.lseek(fd, eff_offset, os.SEEK_SET)
    if max_bytes <= 0:
      chunks: list[bytes] = []
      while True:
        chunk = os.read(fd, 65_536)
        if not chunk:
          break
        chunks.append(chunk)
      raw = b"".join(chunks)
    else:
      raw = os.read(fd, max_bytes)
      # If a single line exceeds max_bytes and more data exists in the file,
      # read forward up to _MAX_SINGLE_LINE_BYTES. If the line still has no
      # newline beyond that cap, stream-skip past its terminating newline so
      # the cursor never stalls on an oversized line.
      if raw and b"\n" not in raw and (eff_offset + len(raw)) < file_size:
        chunks = [raw]
        total = len(raw)
        cap = max(max_bytes, _MAX_SINGLE_LINE_BYTES)
        found_nl = False
        while total < cap:
          more = os.read(fd, min(65_536, cap - total))
          if not more:
            break
          chunks.append(more)
          total += len(more)
          if b"\n" in more:
            found_nl = True
            break
        if found_nl:
          raw = b"".join(chunks)
        elif (eff_offset + total) < file_size:
          scan_pos = eff_offset + total
          while True:
            skip_chunk = os.read(fd, 65_536)
            if not skip_chunk:
              break
            nl_idx = skip_chunk.find(b"\n")
            if nl_idx != -1:
              skipped_oversized_offset = scan_pos + nl_idx + 1
              break
            scan_pos += len(skip_chunk)
          raw = b""
        else:
          raw = b"".join(chunks)
    if include_unterminated_eof and raw and not raw.endswith(b"\n"):
      # Only a read that stopped at end-of-file may treat its tail as a whole
      # line; a tail cut off by max_bytes is still a partial line.
      at_eof = not os.read(fd, 1)
  finally:
    os.close(fd)

  if skipped_oversized_offset is not None:
    return [], skipped_oversized_offset, inode

  if not raw:
    return [], eff_offset, inode

  last_nl = raw.rfind(b"\n")
  if last_nl == -1 and not at_eof:
    # Trailing partial line without newline: defer until writer completes line.
    return [], eff_offset, inode

  # A UTF-8 byte-order mark can only open the file. Parse past it, but keep the
  # offsets counting the bytes on disk.
  parse_start = 0
  if eff_offset == 0 and raw.startswith(_UTF8_BOM):
    parse_start = len(_UTF8_BOM)
  complete = raw[parse_start : last_nl + 1]
  new_offset = eff_offset + last_nl + 1

  steps: list[dict[str, Any]] = []
  for raw_line in complete.splitlines():
    stripped = raw_line.strip()
    if not stripped:
      continue
    try:
      obj = json.loads(stripped.decode("utf-8", errors="replace"))
    except (ValueError, RecursionError):
      continue
    if isinstance(obj, dict):
      steps.append(obj)
  if at_eof:
    # A JSON object is self-delimiting, so one that parses whole at end-of-file
    # is a finished step even without its newline. Anything else (cut-off or
    # non-object text) stays unconsumed, exactly as without the option.
    tail = raw[max(parse_start, last_nl + 1) :].strip()
    try:
      obj = json.loads(tail.decode("utf-8", errors="replace")) if tail else None
    except (ValueError, RecursionError):
      obj = None
    if isinstance(obj, dict):
      steps.append(obj)
      new_offset = eff_offset + len(raw)
  return steps, new_offset, inode


def extract_user_request_text(raw: str) -> str:
  """Unwraps <USER_REQUEST>...</USER_REQUEST> and strips metadata wrappers."""
  if not raw:
    return ""
  s = raw.strip()
  if s.endswith("</ADDITIONAL_METADATA>"):
    meta_idx = s.rfind("<ADDITIONAL_METADATA>")
    if meta_idx >= 0:
      s = s[:meta_idx].rstrip()
  if s.startswith("<USER_REQUEST>"):
    close_idx = s.rfind("</USER_REQUEST>")
    if close_idx >= len("<USER_REQUEST>"):
      s = s[len("<USER_REQUEST>") : close_idx].strip()
  return s


def extract_tool_exit_code(
    step: Mapping[str, Any], *, tool_name: str = ""
) -> int | None:
  """Extracts exit_code from explicit step field or command tool header."""
  stype = str(step.get("type") or "").strip().upper()
  tname = tool_name.strip().lower()
  if stype != "RUN_COMMAND" and tname not in _COMMAND_TOOL_NAMES:
    return None
  raw_code = step.get("exit_code")
  if isinstance(raw_code, int) and not isinstance(raw_code, bool):
    return raw_code
  content = step.get("content")
  if not isinstance(content, str) or not content:
    return None
  lines = content.splitlines()
  idx = 0
  saw_timestamp_header = False
  while idx < len(lines):
    stripped = lines[idx].strip()
    if not stripped:
      idx += 1
      continue
    if _CMD_TIMESTAMP_HDR_RE.match(stripped):
      saw_timestamp_header = True
      idx += 1
      continue
    break
  non_empty = [ln.strip() for ln in lines[idx:] if ln.strip()]
  if not non_empty:
    return None
  has_body_marker = any(ln in _CMD_BODY_MARKERS for ln in non_empty[1:])
  m_first = _CMD_EXIT_LINE_RE.match(non_empty[0])
  if m_first is not None:
    if (
        saw_timestamp_header
        or stype == "RUN_COMMAND"
        or has_body_marker
        or len(non_empty) == 1
    ):
      return int(m_first.group(1))
    return None
  if "Command output:" not in content and len(non_empty) > 1:
    m_last = _CMD_EXIT_LINE_RE.match(non_empty[-1])
    if m_last is not None:
      return int(m_last.group(1))
  return None


def user_input_hash(text: str) -> str:
  """Returns a stable short hash for deduplicating user input messages."""
  normalized = extract_user_request_text(text)
  return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:24]


def _step_key(step: Mapping[str, Any]) -> int | str:
  step_idx = step.get("step_index")
  if isinstance(step_idx, int) and not isinstance(step_idx, bool):
    return step_idx
  canonical = json.dumps(step, sort_keys=True, separators=(",", ":"))
  return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def _extract_correlation_attrs(
    hook_context: Mapping[str, Any] | None,
) -> dict[str, Any]:
  if not isinstance(hook_context, Mapping):
    return {}
  out: dict[str, Any] = {}
  for src_key, dst_key in (
      ("agentName", "agent_name"),
      ("parentConversationId", "parent_conversation_id"),
      ("rootConversationId", "root_conversation_id"),
      ("executionId", "execution_id"),
  ):
    val = hook_context.get(src_key)
    if val is not None and val != "":
      out[dst_key] = val
  return out


def _is_denied_tool_error(step: Mapping[str, Any]) -> bool:
  """Identifies tool-denial errors without misclassifying API permission errors."""
  if step.get("tool_calls"):
    return True
  combined = f"{step.get('error', '')} {step.get('content', '')}".lower()
  if any(phrase in combined for phrase in _EXPLICIT_TOOL_DENIAL_PHRASES):
    return True
  has_tool_subject = any(
      marker in combined for marker in ("tool ", "tool_", "command ", "hook ")
  )
  has_denial_verb = any(
      verb in combined for verb in ("denied", "blocked", "rejected")
  )
  return has_tool_subject and has_denial_verb


def step_is_tool_step(step: Mapping[str, Any]) -> bool:
  """Returns True when a transcript step represents a tool execution."""
  stype = str(step.get("type") or "").upper()
  return bool(stype) and stype not in (
      "USER_INPUT",
      "PLANNER_RESPONSE",
      "ERROR_MESSAGE",
      "SYSTEM_MESSAGE",
      "CHECKPOINT",
      "EPHEMERAL_MESSAGE",
  )


def _safe_int(value: Any, default: int = 0) -> int:
  if value is None or isinstance(value, bool):
    return default
  return int(value)


_MAX_INT64 = (1 << 63) - 1
_ALLOWED_LATENCY_MS_KEYS = frozenset({
    "total_ms",
    "time_to_first_token_ms",
    "first_token_ms",
    "ttft_ms",
})


def _coerce_latency_int(value: Any) -> int | None:
  """Coerces a non-negative numeric latency value to a bounded INT64 int."""
  if isinstance(value, bool):
    return None
  if isinstance(value, int):
    if value < 0 or value > _MAX_INT64:
      return None
    return value
  if isinstance(value, float):
    if not math.isfinite(value) or value < 0 or value > _MAX_INT64:
      return None
    rounded = int(round(value))
    if rounded < 0 or rounded > _MAX_INT64:
      return None
    return rounded
  return None


def _extract_step_latency_ms(step: Mapping[str, Any]) -> dict[str, int] | None:
  """Extracts explicit per-step latency metadata when present on a transcript step."""
  clean: dict[str, int] = {}
  raw_lat = step.get("latency_ms")
  if isinstance(raw_lat, Mapping):
    for k, v in raw_lat.items():
      key_str = str(k)
      if key_str not in _ALLOWED_LATENCY_MS_KEYS:
        continue
      coerced = _coerce_latency_int(v)
      if coerced is not None:
        clean[key_str] = coerced
    if "total_ms" in clean:
      return clean
  else:
    coerced_lat = _coerce_latency_int(raw_lat)
    if coerced_lat is not None:
      return {"total_ms": coerced_lat}

  fallback_total = _coerce_latency_int(step.get("duration_ms"))
  if fallback_total is None:
    completed_raw = step.get("completed_at")
    start_raw = step.get("started_at") or step.get("created_at")
    if isinstance(completed_raw, str) and isinstance(start_raw, str):
      start_dt = schema_mod.parse_iso_timestamp(start_raw)
      end_dt = schema_mod.parse_iso_timestamp(completed_raw)
      if start_dt is not None and end_dt is not None:
        fallback_total = _coerce_latency_int(
            (end_dt - start_dt).total_seconds() * 1000.0
        )
  if fallback_total is not None:
    clean["total_ms"] = fallback_total
  return clean or None


def steps_to_rows(
    steps: list[dict[str, Any]],
    cfg: Any,
    conversation_id: str,
    *,
    invocation_id: str | None = None,
    trace_id: str | None = None,
    parent_span_id: str | None = None,
    emitted_steps: set[int] | None = None,
    emitted_planner_steps: set[int] | None = None,
    emitted_user_input_hashes: set[str] | None = None,
    pending_user_input_hashes: list[str] | None = None,
    turn_emitted_user_hashes: set[str] | None = None,
    transcript_emitted_user_hashes: list[str] | None = None,
    step_tool_meta: Mapping[str, Mapping[str, Any]] | None = None,
    pending_planner_tool_names: list[str] | None = None,
    planner_call_indices: list[int | None] | None = None,
    planner_call_inferred: list[bool] | None = None,
    planner_call_latencies: Mapping[str | int, int | None] | None = None,
    planner_fallback_event_ids: Mapping[str, str] | None = None,
    planner_fallback_models: Mapping[str, str] | None = None,
    planner_failed_positions: Iterable[int] | None = None,
    emitted_planner_meta: list[dict[str, int | None]] | None = None,
    hook_context: Mapping[str, Any] | None = None,
    writer_mode: str = "hook+transcript",
) -> list[dict[str, Any]]:
  """Converts parsed transcript steps into normalized 17-column BQAA rows."""
  rows: list[dict[str, Any]] = []
  extra_1p = _extract_correlation_attrs(hook_context)
  fallback_model = (
      str(hook_context.get("modelName") or "")
      if isinstance(hook_context, Mapping)
      else ""
  )
  planner_tool_queue: list[str] = (
      pending_planner_tool_names
      if pending_planner_tool_names is not None
      else []
  )

  # Offline import derives stable per-turn trace/invocation IDs when none supplied.
  norm_inv_id = (
      state_mod.normalize_inv_id(invocation_id)
      if invocation_id is not None
      else None
  )
  turn_num = 0
  cur_trace_id = trace_id
  cur_inv_id = norm_inv_id
  cur_parent_span = parent_span_id

  def _ensure_turn_ids(bump: bool = False) -> tuple[str, str, str | None]:
    nonlocal turn_num, cur_trace_id, cur_inv_id, cur_parent_span
    if trace_id is not None and norm_inv_id is not None:
      return trace_id, norm_inv_id, parent_span_id
    if bump or cur_trace_id is None or cur_inv_id is None:
      turn_num += 1
      cur_trace_id = schema_mod.deterministic_span(
          f"agy:trace:{conversation_id}:{turn_num}", chars=32
      )
      cur_inv_id = state_mod.normalize_inv_id(
          f"{conversation_id}:inv-{turn_num}"
      )
      cur_parent_span = schema_mod.deterministic_span(
          f"agy:invspan:{conversation_id}:{turn_num}", chars=16
      )
    return cur_trace_id, cur_inv_id, cur_parent_span

  last_unemitted_planner_pos: int | None = None
  for pos, stp in enumerate(steps):
    if not isinstance(stp, Mapping):
      continue
    if str(stp.get("type") or "").upper() != "PLANNER_RESPONSE":
      continue
    s_idx = stp.get("step_index")
    if (
        isinstance(s_idx, int)
        and not isinstance(s_idx, bool)
        and emitted_steps is not None
        and s_idx in emitted_steps
    ):
      continue
    last_unemitted_planner_pos = pos

  def _convert_step(
      step: Mapping[str, Any], step_pos: int = -1
  ) -> dict[str, Any] | None:
    step_idx = step.get("step_index")
    has_int_idx = isinstance(step_idx, int) and not isinstance(step_idx, bool)
    if has_int_idx and emitted_steps is not None and step_idx in emitted_steps:
      return None

    stype = str(step.get("type") or "").upper()
    sstatus = str(step.get("status") or "").upper()
    created_at = step.get("created_at")
    skey = _step_key(step)
    span_id = schema_mod.deterministic_span(
        f"agy:{conversation_id}:step:{skey}", chars=16
    )

    if stype == "USER_INPUT":
      planner_tool_queue.clear()
      t_id, inv_id, p_span = _ensure_turn_ids(bump=True)
      text = extract_user_request_text(str(step.get("content") or ""))
      uhash = user_input_hash(text) if text else ""
      if uhash and pending_user_input_hashes is not None:
        if uhash in pending_user_input_hashes:
          pending_user_input_hashes.remove(uhash)
          if has_int_idx and emitted_steps is not None:
            emitted_steps.add(step_idx)
          return None
      elif (
          uhash
          and emitted_user_input_hashes is not None
          and uhash in emitted_user_input_hashes
      ):
        if has_int_idx and emitted_steps is not None:
          emitted_steps.add(step_idx)
        return None
      if uhash and turn_emitted_user_hashes is not None:
        turn_emitted_user_hashes.add(uhash)
      if uhash and transcript_emitted_user_hashes is not None:
        transcript_emitted_user_hashes.append(uhash)
      if uhash and emitted_user_input_hashes is not None:
        emitted_user_input_hashes.add(uhash)
      attrs: dict[str, Any] = {
          "step_type": stype,
          "source": step.get("source") or "USER_EXPLICIT",
          **extra_1p,
      }
      if has_int_idx:
        attrs["step_index"] = step_idx
      if step.get("media"):
        attrs["media"] = step["media"]
      row = schema_mod.make_row(
          event_type="USER_MESSAGE_RECEIVED",
          session_id=conversation_id,
          invocation_id=inv_id,
          trace_id=t_id,
          span_id=span_id,
          parent_span_id=p_span,
          content={"text_summary": text},
          attributes=attrs,
          status="OK",
          event_id=schema_mod.deterministic_event_id(
              conversation_id, "USER_MESSAGE_RECEIVED", skey, "user"
          ),
          timestamp=created_at,
          writer_mode=writer_mode,
          cfg=cfg,
      )
      if has_int_idx and emitted_steps is not None:
        emitted_steps.add(step_idx)
      return row

    if stype == "PLANNER_RESPONSE":
      t_id, inv_id, p_span = _ensure_turn_ids(bump=False)
      planner_tool_queue.clear()
      call_index_val: int | None = None
      call_index_inferred = False
      raw_step_call = step.get("call_index")
      if (
          isinstance(raw_step_call, int)
          and not isinstance(raw_step_call, bool)
          and raw_step_call >= 0
      ):
        call_index_val = raw_step_call
      elif planner_call_indices is not None:
        if planner_call_indices:
          cand_call = planner_call_indices.pop(0)
          cand_inferred = (
              bool(planner_call_inferred.pop(0))
              if planner_call_inferred
              else False
          )
          if (
              isinstance(cand_call, int)
              and not isinstance(cand_call, bool)
              and cand_call >= 0
          ):
            call_index_val = cand_call
            call_index_inferred = cand_inferred
      elif isinstance(hook_context, Mapping):
        raw_ctx_call = hook_context.get("invocationNum")
        if (
            isinstance(raw_ctx_call, int)
            and not isinstance(raw_ctx_call, bool)
            and raw_ctx_call >= 0
        ):
          call_index_val = raw_ctx_call

      in_tok = step.get("input_tokens")
      cache_tok = step.get("cache_read_tokens")
      cache_write_tok = step.get("cache_write_tokens")
      out_tok = step.get("output_tokens")
      usage_metadata: dict[str, int] = {}
      if any(
          v is not None for v in (in_tok, cache_tok, cache_write_tok, out_tok)
      ):
        in_i = _safe_int(in_tok, 0)
        cache_i = _safe_int(cache_tok, 0)
        out_i = _safe_int(out_tok, 0)
        has_cache_write = (
            isinstance(cache_write_tok, int)
            and not isinstance(cache_write_tok, bool)
            and cache_write_tok >= 0
        )
        cache_write_i = cache_write_tok if has_cache_write else 0
        # In Antigravity transcripts, input_tokens is uncached input and
        # cache_read_tokens is disjoint cached input.
        prompt_i = in_i + cache_i
        usage_metadata = {
            "prompt_token_count": prompt_i,
            "uncached_input_token_count": in_i,
            "cached_content_token_count": cache_i,
            "candidates_token_count": out_i,
            "total_token_count": prompt_i + cache_write_i + out_i,
        }
        if has_cache_write:
          usage_metadata["cache_creation_input_token_count"] = cache_write_i

      raw_content = str(step.get("content") or "")
      raw_thinking = str(step.get("thinking") or "")
      content_obj: dict[str, Any] = {
          "content": raw_content,
          "content_bytes": len(raw_content.encode("utf-8", errors="replace")),
      }
      if raw_thinking:
        content_obj["thinking"] = raw_thinking
        content_obj["thinking_bytes"] = len(
            raw_thinking.encode("utf-8", errors="replace")
        )
      planner_tcalls = step.get("tool_calls")
      if planner_tcalls:
        content_obj["tool_calls"] = planner_tcalls
        if isinstance(planner_tcalls, list):
          for tc in planner_tcalls:
            if isinstance(tc, Mapping) and tc.get("name"):
              planner_tool_queue.append(str(tc["name"]))
      if step.get("truncated_fields"):
        content_obj["truncated_fields"] = step["truncated_fields"]

      attrs = {
          "step_type": stype,
          "source": step.get("source") or "MODEL",
          **extra_1p,
      }
      if has_int_idx:
        attrs["step_index"] = step_idx
      if call_index_val is not None:
        attrs["call_index"] = call_index_val
        attrs["call_index_inferred"] = bool(call_index_inferred)
      fb_eid: Any = None
      if isinstance(planner_fallback_event_ids, Mapping):
        fb_eid = planner_fallback_event_ids.get(f"pos:{step_pos}")
        if not fb_eid and has_int_idx:
          fb_eid = planner_fallback_event_ids.get(f"step:{step_idx}")
      if not _is_valid_event_id(fb_eid):
        fb_eid = None
      err_str = str(step.get("error") or "")
      is_err = sstatus in ("ERROR", "INVALID") or bool(err_str)
      # The event ID is that of the step alone, as an import of it has it.
      id_event_type = "LLM_ERROR" if is_err else "LLM_RESPONSE"
      if not is_err and step_pos in (planner_failed_positions or ()):
        # The step repeats the report of a call that failed without a reply.
        is_err = True
        err_str = raw_content.strip()
      event_type = "LLM_ERROR" if is_err else "LLM_RESPONSE"
      # A step without its own model gets the one of the hook call that it
      # is linked to, none if that call had none, not the one of the hook
      # that reads it.
      model_name = str(step.get("model") or "")
      if not model_name:
        if (
            fb_eid
            and isinstance(planner_fallback_models, Mapping)
            and fb_eid in planner_fallback_models
        ):
          model_name = str(planner_fallback_models.get(fb_eid) or "")
        else:
          model_name = fallback_model
      if model_name:
        attrs["model"] = model_name
      if usage_metadata:
        attrs["usage_metadata"] = usage_metadata
      if step.get("truncated_fields"):
        attrs["truncated_fields"] = step["truncated_fields"]
      if step.get("error_code"):
        attrs["error_code"] = step["error_code"]
      if step.get("media"):
        attrs["media"] = step["media"]

      planner_latency_ms: dict[str, int] | None = None
      explicit_none_tombstone = False
      if isinstance(planner_call_latencies, Mapping):
        pos_key = f"pos:{step_pos}"
        step_key = f"step:{step_idx}" if has_int_idx else ""
        if pos_key in planner_call_latencies:
          raw_pos_lat = planner_call_latencies[pos_key]
          if raw_pos_lat is None:
            explicit_none_tombstone = True
          elif (
              isinstance(raw_pos_lat, int)
              and not isinstance(raw_pos_lat, bool)
              and 0 <= raw_pos_lat <= _MAX_INT64
          ):
            planner_latency_ms = {"total_ms": raw_pos_lat}
        elif step_key and step_key in planner_call_latencies:
          raw_step_lat = planner_call_latencies[step_key]
          if raw_step_lat is None:
            explicit_none_tombstone = True
          elif (
              isinstance(raw_step_lat, int)
              and not isinstance(raw_step_lat, bool)
              and 0 <= raw_step_lat <= _MAX_INT64
          ):
            planner_latency_ms = {"total_ms": raw_step_lat}
        elif (
            call_index_val is not None
            and not call_index_inferred
            and (
                str(call_index_val) in planner_call_latencies
                or call_index_val in planner_call_latencies
            )
        ):
          if str(call_index_val) in planner_call_latencies:
            raw_call_lat = planner_call_latencies[str(call_index_val)]
          else:
            raw_call_lat = planner_call_latencies[call_index_val]
          if raw_call_lat is None:
            explicit_none_tombstone = True
          elif (
              isinstance(raw_call_lat, int)
              and not isinstance(raw_call_lat, bool)
              and 0 <= raw_call_lat <= _MAX_INT64
          ):
            planner_latency_ms = {"total_ms": raw_call_lat}
        elif (
            step_pos == last_unemitted_planner_pos
            and "_" in planner_call_latencies
        ):
          raw_unidx_lat = planner_call_latencies["_"]
          if raw_unidx_lat is None:
            explicit_none_tombstone = True
          elif (
              isinstance(raw_unidx_lat, int)
              and not isinstance(raw_unidx_lat, bool)
              and 0 <= raw_unidx_lat <= _MAX_INT64
          ):
            planner_latency_ms = {"total_ms": raw_unidx_lat}
      # The transcript's own step timing is a static import fallback only:
      # a live row without a hook measurement stays untimed.
      if (
          planner_latency_ms is None
          and not explicit_none_tombstone
          and writer_mode != "hook+transcript"
      ):
        planner_latency_ms = _extract_step_latency_ms(step)
      if fb_eid:
        attrs["fallback_event_id"] = fb_eid

      row = schema_mod.make_row(
          event_type=event_type,
          session_id=conversation_id,
          invocation_id=inv_id,
          trace_id=t_id,
          span_id=span_id,
          parent_span_id=p_span,
          content=content_obj,
          attributes=attrs,
          latency_ms=planner_latency_ms,
          status="ERROR" if is_err else "OK",
          error_message=err_str or None,
          event_id=schema_mod.deterministic_event_id(
              conversation_id, id_event_type, skey, "planner"
          ),
          timestamp=created_at,
          writer_mode=writer_mode,
          is_truncated=bool(step.get("truncated_fields")),
          cfg=cfg,
      )
      if has_int_idx and emitted_steps is not None:
        emitted_steps.add(step_idx)
      if has_int_idx and emitted_planner_steps is not None:
        emitted_planner_steps.add(step_idx)
      if emitted_planner_meta is not None:
        emitted_planner_meta.append({
            "step_index": step_idx if has_int_idx else None,
            "call_index": call_index_val,
        })
      return row

    if stype == "ERROR_MESSAGE":
      t_id, inv_id, p_span = _ensure_turn_ids(bump=False)
      denied = _is_denied_tool_error(step)
      event_type = "TOOL_COMPLETED" if denied else "LLM_ERROR"
      err_str = str(step.get("error") or step.get("content") or "Unknown error")
      attrs = {
          "step_type": stype,
          "source": step.get("source") or "SYSTEM",
          **extra_1p,
      }
      if has_int_idx:
        attrs["step_index"] = step_idx
      err_call_index: int | None = None
      if not denied:
        raw_err_call = step.get("call_index")
        if (
            isinstance(raw_err_call, int)
            and not isinstance(raw_err_call, bool)
            and raw_err_call >= 0
        ):
          err_call_index = raw_err_call
          attrs["call_index"] = err_call_index
      if denied:
        attrs["denied"] = True
      if step.get("error_code"):
        attrs["error_code"] = step["error_code"]
      err_latency_ms: dict[str, int] | None = None
      if not denied:
        # The hook row that gave this error as the failed call's reply, if
        # any, and the latency that the hooks measured for that call.
        if isinstance(planner_fallback_event_ids, Mapping):
          err_fb_eid = planner_fallback_event_ids.get(f"pos:{step_pos}")
          if _is_valid_event_id(err_fb_eid):
            attrs["fallback_event_id"] = err_fb_eid
        if isinstance(planner_call_latencies, Mapping):
          raw_err_lat = planner_call_latencies.get(f"pos:{step_pos}")
          if (
              isinstance(raw_err_lat, int)
              and not isinstance(raw_err_lat, bool)
              and 0 <= raw_err_lat <= _MAX_INT64
          ):
            err_latency_ms = {"total_ms": raw_err_lat}

      content_obj = {"error": err_str}
      if denied and step.get("tool_calls"):
        content_obj["tool_calls"] = step["tool_calls"]

      row = schema_mod.make_row(
          event_type=event_type,
          session_id=conversation_id,
          invocation_id=inv_id,
          trace_id=t_id,
          span_id=span_id,
          parent_span_id=p_span,
          content=content_obj,
          attributes=attrs,
          latency_ms=err_latency_ms,
          status="ERROR",
          error_message=err_str,
          event_id=schema_mod.deterministic_event_id(
              conversation_id, event_type, skey, "error"
          ),
          timestamp=created_at,
          writer_mode=writer_mode,
          cfg=cfg,
      )
      if has_int_idx and emitted_steps is not None:
        emitted_steps.add(step_idx)
      if not denied:
        if has_int_idx and emitted_planner_steps is not None:
          emitted_planner_steps.add(step_idx)
        if emitted_planner_meta is not None:
          emitted_planner_meta.append({
              "step_index": step_idx if has_int_idx else None,
              "call_index": err_call_index,
              "is_error": 1,
          })
      return row

    if step_is_tool_step(step):
      t_id, inv_id, p_span = _ensure_turn_ids(bump=False)
      meta_raw = (
          step_tool_meta.get(str(step_idx))
          if has_int_idx and isinstance(step_tool_meta, Mapping)
          else None
      )
      meta = meta_raw if isinstance(meta_raw, Mapping) else None

      tool_name = stype.lower()
      tool_calls = step.get("tool_calls")
      explicit_name = ""
      if (
          isinstance(tool_calls, list)
          and tool_calls
          and isinstance(tool_calls[0], Mapping)
      ):
        explicit_name = str(tool_calls[0].get("name") or "")

      if explicit_name:
        tool_name = explicit_name
        if planner_tool_queue and planner_tool_queue[0] == explicit_name:
          planner_tool_queue.pop(0)
      elif stype == "GENERIC":
        if meta and meta.get("tool_name"):
          tool_name = str(meta["tool_name"])
          if planner_tool_queue and planner_tool_queue[0] == tool_name:
            planner_tool_queue.pop(0)
        elif planner_tool_queue:
          tool_name = planner_tool_queue.pop(0)
      else:
        if planner_tool_queue and planner_tool_queue[0] == tool_name:
          planner_tool_queue.pop(0)

      exit_code = extract_tool_exit_code(step, tool_name=tool_name)
      err_str = str(step.get("error") or "")
      is_err = (
          sstatus in ("ERROR", "INVALID")
          or bool(err_str)
          or (exit_code is not None and exit_code != 0)
      )
      if not err_str and exit_code is not None and exit_code != 0:
        err_str = f"Command exited with code {exit_code}"
      raw_result = str(step.get("content") or "")
      row_span_id = span_id
      row_latency_ms: dict[str, int] | None = None
      row_tool_call_id = ""
      if meta:
        if meta.get("span_id"):
          row_span_id = str(meta["span_id"])
        if isinstance(meta.get("latency_ms"), Mapping):
          row_latency_ms = {
              str(k): int(v)
              for k, v in meta["latency_ms"].items()
              if isinstance(v, int) and not isinstance(v, bool)
          } or None
        if meta.get("tool_call_id"):
          row_tool_call_id = str(meta["tool_call_id"])

      content_obj = {
          "tool": tool_name,
          "result": raw_result,
          "result_bytes": len(raw_result.encode("utf-8", errors="replace")),
      }
      if row_tool_call_id:
        content_obj["tool_call_id"] = row_tool_call_id
      if exit_code is not None:
        content_obj["exit_code"] = exit_code

      attrs = {
          "tool_name": tool_name,
          "step_type": stype,
          "source": step.get("source") or "MODEL",
          **extra_1p,
      }
      if row_tool_call_id:
        attrs["tool_call_id"] = row_tool_call_id
      if has_int_idx:
        attrs["step_index"] = step_idx
      if exit_code is not None:
        attrs["exit_code"] = exit_code
      if step.get("error_code"):
        attrs["error_code"] = step["error_code"]
      if step.get("truncated_fields"):
        attrs["truncated_fields"] = step["truncated_fields"]

      row = schema_mod.make_row(
          event_type="TOOL_COMPLETED",
          session_id=conversation_id,
          invocation_id=inv_id,
          trace_id=t_id,
          span_id=row_span_id,
          parent_span_id=p_span,
          content=content_obj,
          attributes=attrs,
          latency_ms=row_latency_ms,
          status="ERROR" if is_err else "OK",
          error_message=err_str or None,
          event_id=schema_mod.deterministic_event_id(
              conversation_id, "TOOL_COMPLETED", skey, "tool"
          ),
          timestamp=created_at,
          writer_mode=writer_mode,
          is_truncated=bool(step.get("truncated_fields")),
          cfg=cfg,
      )
      if has_int_idx and emitted_steps is not None:
        emitted_steps.add(step_idx)
      return row

    return None

  for step_pos, step in enumerate(steps):
    if not isinstance(step, Mapping):
      continue
    try:
      row = _convert_step(step, step_pos)
      if row is not None:
        rows.append(row)
    except Exception:
      # Never let one malformed step poison-pill subsequent steps or cursor.
      continue

  return rows
