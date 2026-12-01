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
  cur_offset = int(state.get("transcript_offset") or 0)
  cur_inode = int(state.get("transcript_inode") or 0)
  if prev_path and prev_path != transcript_path:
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
  state["transcript_offset"] = cur_offset
  state["transcript_inode"] = cur_inode
  return collected


def _ensure_active_turn(
    state: dict[str, Any],
    conversation_id: str,
    now_ms: int,
    *,
    schema_mod: Any,
) -> tuple[str, str, str]:
  trace_id = str(state.get("trace_id") or "")
  inv_id = str(state.get("invocation_id") or "")
  inv_span = str(state.get("invocation_span_id") or "")
  if not trace_id or not inv_id or not inv_span:
    inv_num = int(state.get("invocation_num") or 0) + 1
    state["invocation_num"] = inv_num
    trace_id, inv_id, inv_span = schema_mod.turn_ids(conversation_id, inv_num)
    state["trace_id"] = trace_id
    state["invocation_id"] = inv_id
    state["invocation_span_id"] = inv_span
    state["invocation_start_ms"] = now_ms
  return trace_id, inv_id, inv_span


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


def _dispatch_to_spool_and_drainer(
    cfg: Any,
    rows: list[dict[str, Any]],
    env_map: Mapping[str, str],
    *,
    state_mod: Any,
    enqueue_fn: Callable[[Any, list[dict[str, Any]]], Any] | None = None,
    drainer_fn: Callable[[Any], Any] | None = None,
) -> None:
  if not rows:
    return
  if not cfg.dry_run and (not cfg.gcp_project or not cfg.dataset):
    return

  pkg = __package__ or ""
  if enqueue_fn is not None:
    enqueue_fn(cfg, rows)
  else:
    try:
      spool_mod = importlib.import_module(f"{pkg}.spool" if pkg else "spool")
      spool_mod.enqueue_rows(cfg, rows)
    except Exception as exc:
      state_mod.append_error_log(
          cfg.state_dir, f"Spool enqueue error ({type(exc).__name__}): {exc}"
      )
      return

  if cfg.dry_run or (env_map.get("BQAA_NO_SPAWN_DRAINER") or "").strip() == "1":
    return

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
  if cfg.warnings:
    for warn in cfg.warnings:
      state_mod.append_error_log(cfg.state_dir, f"config warning: {warn}")

  if not cfg.enabled:
    return response, []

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
  with state_mod.locked_conversation_state(
      cfg.state_dir,
      conversation_id,
      lock_timeout_s=lock_timeout_s,
      privacy_mode=cfg.privacy_mode,
  ) as st:
    emitted_steps: set[int] = {
        int(x) for x in st.get("emitted_steps", []) if isinstance(x, int)
    }
    pending_hook_user_hashes: list[str] = [
        str(x)
        for x in st.get("pending_hook_user_hashes", [])
        if isinstance(x, str)
    ]
    transcript_emitted_user_hashes: list[str] = [
        str(x)
        for x in st.get("transcript_emitted_user_hashes", [])
        if isinstance(x, str)
    ]
    model_name = str(payload.get("modelName") or st.get("last_model") or "")
    if model_name:
      st["last_model"] = model_name

    if event_name == "SessionStart":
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
        rows.extend(
            transcript_mod.steps_to_rows(
                new_steps,
                cfg,
                conversation_id,
                invocation_id=st.get("invocation_id") or None,
                trace_id=st.get("trace_id") or None,
                parent_span_id=st.get("invocation_span_id") or None,
                emitted_steps=emitted_steps,
                pending_user_input_hashes=pending_hook_user_hashes,
                transcript_emitted_user_hashes=transcript_emitted_user_hashes,
                hook_context=payload,
            )
        )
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
      inv_num_raw = payload.get("invocationNum")
      if isinstance(inv_num_raw, int) and inv_num_raw > 0:
        inv_num = inv_num_raw
      else:
        inv_num = int(st.get("invocation_num") or 0) + 1
      st["invocation_num"] = inv_num
      # Same ids the transcript reader derives for this turn, so a USER_INPUT
      # step SessionStart already emitted stays in this invocation's trace.
      trace_id, inv_id, inv_span = schema_mod.turn_ids(conversation_id, inv_num)
      st["trace_id"] = trace_id
      st["invocation_id"] = inv_id
      st["invocation_span_id"] = inv_span
      st["invocation_start_ms"] = now_ms
      st["last_assistant_text"] = ""
      st["last_assistant_text_bytes"] = 0
      st["last_assistant_text_truncated"] = False

      # Keep unconsumed pending_hook_user_hashes bounded rather than wiping them
      # so a prior turn's late-read USER_INPUT line is still deduplicated, while
      # consume-once pairing allows repeated identical prompts across turns.
      turn_emitted_user_hashes: set[str] = set()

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
        rows.extend(
            transcript_mod.steps_to_rows(
                new_steps,
                cfg,
                conversation_id,
                invocation_id=inv_id,
                trace_id=trace_id,
                parent_span_id=inv_span,
                emitted_steps=emitted_steps,
                pending_user_input_hashes=pending_hook_user_hashes,
                turn_emitted_user_hashes=turn_emitted_user_hashes,
                hook_context=payload,
            )
        )

      last_user = str(payload.get("lastUserInput") or "")
      if last_user:
        uhash = transcript_mod.user_input_hash(last_user)
        if uhash in turn_emitted_user_hashes:
          pass
        elif uhash in transcript_emitted_user_hashes:
          transcript_emitted_user_hashes.remove(uhash)
        else:
          pending_hook_user_hashes.append(uhash)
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
          "initial_num_steps": int(payload.get("initialNumSteps") or 0),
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
                  "initial_num_steps": int(payload.get("initialNumSteps") or 0),
              },
              attributes=inv_attrs,
              status="OK",
              cfg=cfg,
          )
      )

    elif event_name == "PreToolUse":
      trace_id, inv_id, inv_span = _ensure_active_turn(
          st, conversation_id, now_ms, schema_mod=schema_mod
      )
      tool_call = payload.get("toolCall")
      tc_map = tool_call if isinstance(tool_call, Mapping) else {}
      tool_name = str(tc_map.get("name") or "unknown")
      tool_args = tc_map.get("args")
      tool_call_id = str(tc_map.get("id") or "")
      step_idx = payload.get("stepIdx")
      has_step_idx = isinstance(step_idx, int) and not isinstance(step_idx, bool)

      tool_span = (
          schema_mod.deterministic_span(
              f"agy:{conversation_id}:tool:{tool_call_id}", chars=16
          )
          if tool_call_id
          else uuid.uuid4().hex[:16]
      )
      span_key = tool_call_id or (f"step:{step_idx}" if has_step_idx else tool_span)
      open_spans = st.setdefault("open_tool_spans", {})
      open_spans[span_key] = {
          "span_id": tool_span,
          "started_ms": now_ms,
          "name": tool_name,
          "step_idx": step_idx if has_step_idx else None,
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
          st, conversation_id, now_ms, schema_mod=schema_mod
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
      span_entry = None
      if tool_call_id and tool_call_id in open_spans:
        span_entry = open_spans.pop(tool_call_id)
      elif has_step_idx and f"step:{step_idx}" in open_spans:
        span_entry = open_spans.pop(f"step:{step_idx}")

      if isinstance(span_entry, Mapping):
        tool_span = str(span_entry.get("span_id") or uuid.uuid4().hex[:16])
        started_ms = int(span_entry.get("started_ms") or now_ms)
        latency_ms: dict[str, int] | None = {"total_ms": max(0, now_ms - started_ms)}
      else:
        tool_span = (
            schema_mod.deterministic_span(
                f"agy:{conversation_id}:tool:{tool_call_id}", chars=16
            )
            if tool_call_id
            else uuid.uuid4().hex[:16]
        )
        latency_ms = None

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

      if other_steps:
        rows.extend(
            transcript_mod.steps_to_rows(
                other_steps,
                cfg,
                conversation_id,
                invocation_id=inv_id,
                trace_id=trace_id,
                parent_span_id=inv_span,
                emitted_steps=emitted_steps,
                pending_user_input_hashes=pending_hook_user_hashes,
                transcript_emitted_user_hashes=transcript_emitted_user_hashes,
                hook_context=payload,
            )
        )

      # If an earlier hook (e.g., a parallel tool's PostToolUse) already tailed
      # and emitted this step_idx from the transcript, do not emit a spurious
      # hook_fallback row.
      if not (has_step_idx and step_idx in emitted_steps):
        step_status = (
            str(matched_step.get("status") or "").upper() if matched_step else ""
        )
        step_exit_code = matched_step.get("exit_code") if matched_step else None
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

    elif event_name == "PostInvocation":
      trace_id, inv_id, inv_span = _ensure_active_turn(
          st, conversation_id, now_ms, schema_mod=schema_mod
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

      saw_planner = any(
          str(s.get("type") or "").upper() == "PLANNER_RESPONSE" for s in new_steps
      )
      if new_steps:
        rows.extend(
            transcript_mod.steps_to_rows(
                new_steps,
                cfg,
                conversation_id,
                invocation_id=inv_id,
                trace_id=trace_id,
                parent_span_id=inv_span,
                emitted_steps=emitted_steps,
                pending_user_input_hashes=pending_hook_user_hashes,
                transcript_emitted_user_hashes=transcript_emitted_user_hashes,
                hook_context=payload,
            )
        )

      model_output = str(payload.get("modelOutput") or "")
      model_thinking = str(payload.get("modelThinking") or "")
      if model_output:
        state_mod.remember_reply_text(st, model_output, cfg.privacy_mode)

      # Emit hook-only fallback ONLY if transcript did not yield PLANNER_RESPONSE.
      if not saw_planner and (model_output or model_thinking):
        content_obj = {
            "content": model_output,
            "content_bytes": len(model_output.encode("utf-8", errors="replace")),
        }
        if model_thinking:
          content_obj["thinking"] = model_thinking
          content_obj["thinking_bytes"] = len(
              model_thinking.encode("utf-8", errors="replace")
          )
        attrs = {"source": "hook", **extra_1p}
        if model_name:
          attrs["model"] = model_name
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
                cfg=cfg,
            )
        )

    elif event_name == "Stop":
      trace_id, inv_id, inv_span = _ensure_active_turn(
          st, conversation_id, now_ms, schema_mod=schema_mod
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
        rows.extend(
            transcript_mod.steps_to_rows(
                new_steps,
                cfg,
                conversation_id,
                invocation_id=inv_id,
                trace_id=trace_id,
                parent_span_id=inv_span,
                emitted_steps=emitted_steps,
                pending_user_input_hashes=pending_hook_user_hashes,
                transcript_emitted_user_hashes=transcript_emitted_user_hashes,
                hook_context=payload,
            )
        )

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

    st["emitted_steps"] = sorted(emitted_steps)
    st["pending_hook_user_hashes"] = pending_hook_user_hashes[-32:]
    st["transcript_emitted_user_hashes"] = transcript_emitted_user_hashes[-32:]

  _dispatch_to_spool_and_drainer(
      cfg,
      rows,
      env_map,
      state_mod=state_mod,
      enqueue_fn=enqueue_fn,
      drainer_fn=drainer_fn,
  )
  return response, rows


def main(argv: list[str] | None = None) -> int:
  """Fail-open CLI entrypoint for all 6 hooks."""
  args = sys.argv if argv is None else argv
  event_name = args[1] if len(args) > 1 else ""
  response = _fail_open_response(event_name)
  try:
    _configure_sys_path()
    raw_stdin = sys.stdin.read()
    if raw_stdin and raw_stdin.strip():
      parsed = json.loads(raw_stdin)
      if isinstance(parsed, dict):
        if not event_name:
          event_name = str(parsed.get("hookEventName") or "")
          response = _fail_open_response(event_name)
        response, _ = handle_hook(event_name, parsed)
  except BaseException as exc:
    try:
      config_mod, _, state_mod, _ = _load_siblings()
      cfg = config_mod.resolve_config()
      state_mod.append_error_log(
          cfg.state_dir, f"Hook {event_name} fail-open ({type(exc).__name__}): {exc}"
      )
    except BaseException:
      pass
    response = _fail_open_response(event_name)
  finally:
    sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
    sys.stdout.flush()
  return 0


if __name__ == "__main__":
  raise SystemExit(main())
