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

"""Measures a model call from its PreInvocation to its PostInvocation hook.

This module only says how long a call took and which transcript step is that
call's reply. It never decides whether a row is written, or what is in it. When
the hooks leave any doubt about whose time it is, the answer is None and the
row stays without a latency.

`timing` is the `llm_timing` dict of the conversation state:

  start  the running call: its start time and what its PreInvocation named
  open   calls whose report never came, so a later report may be theirs
  seen   signatures of the newest reports, to know a report that is delivered
         again
  late   times of textless reports whose transcript step has not come yet, by
         step index
  last   turn and first step index of the newest start

It holds numbers, IDs, model names and the same kind of short signatures as
`recent_fallbacks`, never text.
"""

from __future__ import annotations

import hashlib
from typing import Any, Callable, Iterable, Mapping

_MAX_OPEN = 8
_MAX_SEEN = 16
_MAX_LATE = 16
_MAX_CALL_MS = 3_600_000
_TRUNCATION_MARKER = "...[TRUNCATED]"
_IDENTITY_KEYS = ("c", "n", "x", "m", "u")


def _nonneg_int(value: Any) -> int | None:
  if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
    return value
  return None


def _digest(text: str) -> str:
  return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:16]


def identity(
    payload: Mapping[str, Any], user_input_hash: Callable[[str], str]
) -> dict[str, Any]:
  """Returns what a hook names of its call; a missing field names nothing."""
  out: dict[str, Any] = {}
  for key, field in (("c", "invocationNum"), ("n", "initialNumSteps")):
    num = _nonneg_int(payload.get(field))
    if num is not None:
      out[key] = num
  if payload.get("executionId"):
    out["x"] = _digest(str(payload["executionId"]))
  if isinstance(payload.get("modelName"), str) and payload["modelName"].strip():
    out["m"] = payload["modelName"].strip()[:128]
  if isinstance(payload.get("lastUserInput"), str) and payload["lastUserInput"].strip():
    out["u"] = user_input_hash(payload["lastUserInput"])[:16]
  return out


def _conflict(a: Mapping[str, Any], b: Mapping[str, Any]) -> bool:
  return any(k in a and k in b and a[k] != b[k] for k in _IDENTITY_KEYS)


def _clean_call(raw: Any) -> dict[str, Any] | None:
  if not isinstance(raw, Mapping) or not isinstance(raw.get("i"), str):
    return None
  started = _nonneg_int(raw.get("t"))
  if started is None:
    return None
  out: dict[str, Any] = {"t": started, "i": raw["i"][:512]}
  for key in ("c", "n", "s"):
    num = _nonneg_int(raw.get(key))
    if num is not None:
      out[key] = num
  for key in ("x", "m", "u"):
    if isinstance(raw.get(key), str) and raw[key]:
      out[key] = raw[key][:128]
  for key in ("spans", "maybe"):
    if raw.get(key) is True:
      out[key] = True
  return out


def sanitize(raw: Any, privacy_mode: str) -> dict[str, Any]:
  """Returns a well-formed `llm_timing` dict from saved state.

  Signatures are made for one privacy mode, so another mode starts afresh.
  """
  src = raw if isinstance(raw, Mapping) else {}
  if src.get("privacy_mode") != privacy_mode:
    src = {}
  open_raw = src.get("open") if isinstance(src.get("open"), list) else []
  seen_raw = src.get("seen") if isinstance(src.get("seen"), list) else []
  late_raw = src.get("late") if isinstance(src.get("late"), Mapping) else {}
  last_raw = src.get("last") if isinstance(src.get("last"), Mapping) else {}
  seen = [
      {k: item[k][:128] for k in ("k", "o") if isinstance(item.get(k), str)}
      for item in seen_raw[-_MAX_SEEN:]
      if isinstance(item, Mapping) and isinstance(item.get("k"), str)
  ]
  late: dict[str, dict[str, Any]] = {}
  for key, item in list(late_raw.items())[-_MAX_LATE:]:
    if not (isinstance(key, str) and key.isascii() and key.isdigit()):
      continue
    if not isinstance(item, Mapping) or _nonneg_int(item.get("ms")) is None:
      continue
    late[key] = {"ms": item["ms"]}
    if _nonneg_int(item.get("c")) is not None:
      late[key]["c"] = item["c"]
    if isinstance(item.get("m"), str) and item["m"]:
      late[key]["m"] = item["m"][:128]
  last: dict[str, Any] = {}
  if isinstance(last_raw.get("i"), str):
    last["i"] = last_raw["i"][:512]
  if _nonneg_int(last_raw.get("n")) is not None:
    last["n"] = last_raw["n"]
  return {
      "privacy_mode": privacy_mode,
      "start": _clean_call(src.get("start")),
      "open": [c for c in map(_clean_call, open_raw[-_MAX_OPEN:]) if c],
      "seen": seen,
      "late": late,
      "last": last,
  }


def _leave_open(timing: dict[str, Any], call: Mapping[str, Any]) -> None:
  timing["open"] = [*timing["open"], dict(call)][-_MAX_OPEN:]


def _stop_waiting(timing: dict[str, Any], first_step: int | None) -> None:
  """Another call writes from `first_step` on, so those steps can be its own."""
  timing["late"] = {
      k: v
      for k, v in timing["late"].items()
      if first_step is not None and int(k) < first_step
  }


def call_started(
    timing: dict[str, Any], named: Mapping[str, Any], inv_id: str, now_ms: int
) -> None:
  """PreInvocation: a call of turn `inv_id` starts now."""
  if timing["start"] is not None:
    # Its report was lost, or this is a retry or the same hook again.
    _leave_open(timing, timing["start"])
  start = {"t": now_ms, "i": inv_id, **named}
  first_step = named.get("n")
  _stop_waiting(timing, first_step)
  if first_step is not None and first_step > timing["last"].get("n", -1):
    # The call's reply is the first step written after its start. A retry can
    # name the same step as the attempt before it, and then it tells nothing.
    start["s"] = first_step
  timing["start"] = start
  timing["last"] = {"i": inv_id}
  if first_step is not None:
    timing["last"]["n"] = first_step


def tool_ran(timing: dict[str, Any]) -> None:
  """PreToolUse or PostToolUse: a running call's time now spans a tool."""
  if timing["start"] is not None:
    timing["start"]["spans"] = True


def session_started(timing: dict[str, Any]) -> None:
  """SessionStart: a call that ran before it is not timed."""
  if timing["start"] is not None:
    _leave_open(timing, timing["start"])
    timing["start"] = None


def turn_stopped(timing: dict[str, Any]) -> None:
  """Stop: a call still running gets no time, and its report can still come.

  A report that is still missing when a later turn stops is not waited for, nor
  is the step of a textless report after its own turn.
  """
  timing["open"] = [
      o
      for o in timing["open"]
      if not o.get("maybe") and o["i"] == timing["last"].get("i")
  ]
  session_started(timing)
  timing["late"] = {}


def call_reported(
    timing: dict[str, Any],
    named: Mapping[str, Any],
    inv_id: str,
    now_ms: int,
    *,
    content_sig: str,
    step_index: int | None,
    failed: bool,
) -> dict[str, Any] | None:
  """PostInvocation: returns the reported call with its time as `ms`, or None.

  Args:
    timing: The conversation's `llm_timing`.
    named: `identity` of the hook.
    inv_id: The turn that the report's rows go to.
    now_ms: The hook's time.
    content_sig: Signature of the reported text, or "" when it has none.
    step_index: The report's own `stepIdx`, if any.
    failed: Whether the report gives an error.
  """
  key = ""
  if content_sig or step_index is not None or "n" in named or "x" in named:
    parts = [named.get(k, "") for k in _IDENTITY_KEYS]
    key = _digest(repr([*parts, step_index, content_sig]))
  repeated = bool(key) and any(s.get("k") == key for s in timing["seen"])
  earlier_texts = {s["o"] for s in timing["seen"] if s.get("o")}
  if key and not repeated:
    note = {"k": key}
    if content_sig:
      # Removed again once the report's transcript step is known.
      note["o"] = content_sig
    timing["seen"] = [*timing["seen"], note][-_MAX_SEEN:]
  _stop_waiting(timing, named.get("n"))

  start = timing["start"]
  others = [o for o in timing["open"] if not _conflict(o, named)]
  if (
      start is None
      or start["i"] != inv_id
      or _conflict(start, named)
      # Only one of the two hooks names its execution, which can be another one.
      or ("x" in start) != ("x" in named)
  ):
    if len(others) == 1:
      timing["open"].remove(others[0])
    elif not others and not repeated and start is not None:
      # A call whose start never came ran while this one did.
      start["spans"] = True
    return None
  if repeated:
    # Most likely an earlier report again, so the running call's is to come.
    return None
  timing["start"] = None
  if others:
    # One of these calls reported, and nothing tells which one.
    _leave_open(timing, {**start, "maybe": True})
    return None
  elapsed = now_ms - start["t"]
  if failed or start.get("spans") or not 0 <= elapsed <= _MAX_CALL_MS:
    return None
  call = {**start, **named, "ms": elapsed}
  if step_index is not None:
    call["s"] = step_index
  call["key"] = key
  call["text_is_new"] = bool(content_sig) and content_sig not in earlier_texts
  return call


def _step_text(step: Mapping[str, Any]) -> str:
  for key in ("content", "response", "text"):
    if step.get(key):
      return str(step[key]).strip()
  return ""


def _is_reply_step(
    step: Mapping[str, Any], call: Mapping[str, Any], emitted_steps: Iterable[int]
) -> bool:
  """Whether a step is a new reply that `call` can have written."""
  if str(step.get("type") or "").upper() != "PLANNER_RESPONSE":
    return False
  if str(step.get("status") or "").upper() in ("ERROR", "INVALID") or step.get("error"):
    return False
  index = _nonneg_int(step.get("step_index"))
  if index is None or index in emitted_steps or index < call.get("n", 0):
    return False
  step_call = _nonneg_int(step.get("call_index"))
  if step_call is not None and "c" in call and step_call != call["c"]:
    return False
  step_model = str(step.get("model") or "").strip()[:128]
  return not (step_model and "m" in call and step_model != call["m"])


def reply_step(
    timing: dict[str, Any],
    call: Mapping[str, Any],
    steps: Iterable[Mapping[str, Any]],
    emitted_steps: Iterable[int],
    *,
    output: str,
    thinking: str,
    truncated: bool,
) -> int | None:
  """Returns the index of the step among `steps` that is `call`'s reply.

  The step is the one at the index that the hooks named, unless its text says
  otherwise, or else the only one with exactly the reported text while no other
  call can have written it.
  """
  output, thinking = output.strip(), thinking.strip()
  steps = [s for s in steps if isinstance(s, Mapping)]
  replies = [s for s in steps if _is_reply_step(s, call, emitted_steps)]

  def _same_text(step: Mapping[str, Any]) -> bool:
    step_thinking = str(step.get("thinking") or "").strip()
    return _step_text(step) == output and (
        thinking == step_thinking or (bool(output) and not (thinking and step_thinking))
    )

  def _cut(step: Mapping[str, Any]) -> bool:
    return (
        truncated
        or bool(step.get("truncated_fields"))
        or _step_text(step).endswith(_TRUNCATION_MARKER)
    )

  found: int | None = None
  at_index = [s for s in replies if s["step_index"] == call.get("s")]
  if len(at_index) == 1 and (
      not (output or thinking) or _same_text(at_index[0]) or _cut(at_index[0])
  ):
    found = at_index[0]["step_index"]
  elif (output or thinking) and call.get("text_is_new") and not timing["open"]:
    same = [s for s in replies if _same_text(s)]
    if len(same) == 1:
      found = same[0]["step_index"]
  if found is not None and sum(s.get("step_index") == found for s in steps) != 1:
    return None
  if found is not None:
    for note in timing["seen"]:
      if note.get("k") == call["key"]:
        note.pop("o", None)
  return found


def expect_step(
    timing: dict[str, Any], call: Mapping[str, Any], emitted_steps: Iterable[int]
) -> None:
  """Keeps the time of a textless report until its transcript step comes."""
  index = call.get("s")
  if index is None or index in emitted_steps:
    return
  late = {**timing["late"], str(index): {k: call[k] for k in ("ms", "c", "m") if k in call}}
  timing["late"] = dict(list(late.items())[-_MAX_LATE:])


def late_steps(
    timing: dict[str, Any],
    steps: Iterable[Mapping[str, Any]],
    emitted_steps: Iterable[int],
) -> dict[int, int]:
  """Returns, by step index, the times of `steps` that were waited for."""
  found: dict[int, int] = {}
  steps = [s for s in steps if isinstance(s, Mapping)]
  for step in steps:
    index = _nonneg_int(step.get("step_index"))
    call = timing["late"].get(str(index)) if index is not None else None
    if call is None:
      continue
    if (
        _is_reply_step(step, call, emitted_steps)
        and sum(s.get("step_index") == index for s in steps) == 1
    ):
      found[index] = call["ms"]
  for index in found:
    del timing["late"][str(index)]
  return found
