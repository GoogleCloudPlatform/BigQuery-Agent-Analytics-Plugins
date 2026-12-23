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

This module only says which transcript reply gets which time. It never decides
whether a row is written, or what else is in it.

Only step indexes tell whose a reply is. `initialNumSteps` is the index of the
first step that a call can write, so the steps from one call's index up to the
next call's are its part of the transcript. A reply gets a time only if

* both hooks of the call name the same new `initialNumSteps`, and no other hook
  came between them;
* it was read before its turn ended;
* its part of the transcript was read to the end and has one reply, then nothing
  but tools whose own hooks name their steps and began after the report;
* the part before it is just as complete, so nothing is left over from there.

Anything else leaves the time out. Text, call number, model and timestamps never
make a match, they only rule one out.

`timing` is the `llm_timing` dict of the conversation state:

  top      highest first step index that a hook named, -1 before the first one,
           None if earlier ones are unknown
  last     index of the last step that was read, -1 before the first one, None
           if it is not known
  gap      whether the reader left out a part of the transcript
  doubt    whether any part so far was not ordinary. The reply of an older call
           can then still come, so a reply needs `created_at` to get a time
  running  whether the last of `calls` still waits for its report
  calls    the calls whose part of the transcript is not over yet, in order. The
           first one can be what comes before all calls. See `_new_call`
  tools    step indexes that PreToolUse hooks named and that were not read yet
  open     those of them whose PostToolUse hook did not come yet

It holds numbers, flags and short hashes, never text.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Callable, Iterable, Mapping

_MAX_CALLS = 16
_MAX_TOOLS = 64
_MAX_CALL_MS = 3_600_000
_QUIET_STEPS = ("SYSTEM_MESSAGE", "CHECKPOINT", "EPHEMERAL_MESSAGE")


def _index(value: Any) -> int | None:
  if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
    return value
  return None


def _digest(text: str) -> str:
  return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:16]


def _new_call(first_step: int) -> dict[str, Any]:
  """Returns an entry of `calls`.

  It always has these four. A call also has what its hooks name and, while it can
  still get a time, `t` (its start) and `ms` (its time, once it was reported).
  """
  return {
      "n": first_step,
      # Its reply was read.
      "replied": False,
      # Its hooks or its part of the transcript are not those of an ordinary call.
      "odd": False,
      # The part before it is complete, and not odd.
      "after_ordinary": False,
  }


def _unknown_past(first_step: int = -1) -> list[dict[str, Any]]:
  return [{**_new_call(first_step), "replied": True, "odd": True}]


def _valid_call(raw: Any) -> bool:
  if not isinstance(raw, Mapping) or not {"n", "replied", "odd", "after_ordinary"} <= set(raw):
    return False
  for key, value in raw.items():
    if key in ("replied", "odd", "after_ordinary"):
      ok = isinstance(value, bool)
    elif key in ("who", "model", "user", "text", "thought"):
      ok = isinstance(value, str)
    else:
      ok = key in ("n", "t", "ms", "c", "p") and (_index(value) is not None or (key, value) == ("n", -1))
    if not ok:
      return False
  return "t" in raw or "ms" not in raw


def sanitize(raw: Any, privacy_mode: str) -> dict[str, Any]:
  """Returns the `llm_timing` dict to go on with.

  Args:
    raw: The saved dict, or `{"new": True}` for a conversation that is known to
      have no state yet. If anything in it is missing or damaged, or it was
      saved in another privacy mode (hashes are made for one), all of it is
      dropped and earlier calls are unknown.
    privacy_mode: The privacy mode of this hook.
  """
  is_new = isinstance(raw, Mapping) and raw.get("new") is True
  afresh: dict[str, Any] = {
      "privacy_mode": privacy_mode,
      "top": -1 if is_new else None,
      "last": -1 if is_new else None,
      "gap": False,
      "doubt": False,
      "running": False,
      "calls": [{**_new_call(-1), "replied": True}] if is_new else _unknown_past(),
      "tools": [],
      "open": [],
  }
  if is_new or not isinstance(raw, Mapping) or set(raw) != set(afresh):
    return afresh
  calls, tools, still_open = raw["calls"], raw["tools"], raw["open"]
  if (
      raw["privacy_mode"] != privacy_mode
      or not all(isinstance(raw[k], bool) for k in ("gap", "doubt", "running"))
      or not all(raw[k] in (None, -1) or _index(raw[k]) is not None for k in ("top", "last"))
      or not all(isinstance(v, list) for v in (calls, tools, still_open))
      or not 0 < len(calls) <= _MAX_CALLS
      or not all(_valid_call(c) for c in calls)
      or any(a["n"] >= b["n"] for a, b in zip(calls, calls[1:]))
      or (raw["running"] and "who" not in calls[-1])
      or max(len(tools), len(still_open)) > _MAX_TOOLS
      or any(_index(i) is None for i in (*tools, *still_open))
  ):
    return afresh
  return {**raw, "calls": [dict(c) for c in calls], "tools": list(tools), "open": list(still_open)}


def identity(
    payload: Mapping[str, Any], prompt_text: Callable[[str], str]
) -> dict[str, Any]:
  """Returns what a hook names of its call; a missing field names nothing.

  Args:
    payload: The hook's payload.
    prompt_text: Returns the user's own words of a prompt.
  """
  numbers = [_index(payload.get(k)) for k in ("invocationNum", "executionNum")]
  out: dict[str, Any] = {"who": _digest(repr([*numbers, str(payload.get("executionId") or "")]))}
  first_step, own_step = (_index(payload.get(k)) for k in ("initialNumSteps", "stepIdx"))
  out.update({k: v for k, v in (("n", first_step), ("p", own_step), ("c", numbers[0])) if v is not None})
  model, prompt = payload.get("modelName"), payload.get("lastUserInput")
  if isinstance(model, str) and model.strip():
    out["model"] = _digest(model.strip())
  if isinstance(prompt, str) and prompt.strip():
    out["user"] = _digest(prompt_text(prompt))
  return out


def _spoil(timing: dict[str, Any]) -> None:
  """Something is not ordinary: no time for the last call, nor for the next one."""
  timing["calls"][-1]["odd"] = True
  timing["running"] = False


def call_started(timing: dict[str, Any], named: Mapping[str, Any], now_ms: int) -> None:
  """PreInvocation: a call starts now. All steps so far were read before."""
  if timing["running"]:
    # The report of the call before was lost, or this is a retry.
    _spoil(timing)
  if named.get("c") == 0:
    turn_ended(timing)
  calls, top = timing["calls"], timing["top"]
  tools_ended, timing["open"] = not timing["open"], []
  first_step = named.get("n")
  if first_step is None:
    # Nothing tells where the part of the call before ends.
    _spoil(timing)
    return
  if top == -1 and named.get("c"):
    # This is not the conversation's first call.
    _spoil(timing)
  timing["top"] = first_step if top is None else max(first_step, top)
  if first_step <= calls[-1]["n"]:
    for call in calls:
      call["odd"] = True
    return
  # A retry can name the same index as the attempt before it, and a step that is
  # there already is another call's.
  is_new = None not in (top, timing["last"]) and first_step > max(top, timing["last"])
  call = {**_new_call(first_step), **{k: v for k, v in named.items() if k != "p"}}
  if is_new and tools_ended:
    call["t"] = now_ms
  timing["calls"] = [*calls, call] if len(calls) < _MAX_CALLS else [*_unknown_past(), call]
  timing["running"] = True


def tool_began(timing: dict[str, Any], step_index: int | None) -> None:
  """PreToolUse. The tool can only be one of the last call."""
  call = timing["calls"][-1]
  if timing["running"]:
    # The time of the call now spans a tool.
    call.pop("t", None)
  if step_index is None or step_index <= call["n"] or len(timing["tools"]) >= _MAX_TOOLS:
    call["odd"] = True
    return
  for key in ("tools", "open"):
    timing[key] = sorted({*timing[key], step_index})


def tool_ended(timing: dict[str, Any], step_index: int | None) -> None:
  """PostToolUse."""
  if timing["running"]:
    timing["calls"][-1].pop("t", None)
  timing["open"] = [i for i in timing["open"] if i != step_index]


def turn_ended(timing: dict[str, Any]) -> None:
  """No time for a call that still runs, nor for a reply that was not read yet."""
  if timing["running"]:
    _spoil(timing)
  for call in timing["calls"]:
    call.pop("ms", None)


def call_reported(
    timing: dict[str, Any],
    named: Mapping[str, Any],
    now_ms: int,
    *,
    texts: Mapping[str, str] | None,
    failed: bool,
) -> None:
  """PostInvocation: the running call ends now, if the report is its own.

  Args:
    timing: The conversation's `llm_timing`.
    named: `identity` of the hook.
    now_ms: The hook's time.
    texts: `text_hashes` of the reported reply.
    failed: Whether the report gives an error.
  """
  call = timing["calls"][-1]
  first_step = named.get("n")
  if first_step is not None and timing["top"] is not None:
    timing["top"] = max(first_step, timing["top"])
  if (
      not timing["running"]
      or failed
      or first_step != call["n"]
      or named["who"] != call["who"]
      or any(k in call and k in named and call[k] != named[k] for k in ("model", "user"))
  ):
    _spoil(timing)
    return
  timing["running"] = False
  if "t" in call and texts is not None and 0 <= now_ms - call["t"] <= _MAX_CALL_MS:
    call.update(texts, ms=now_ms - call["t"])
    if "p" in named:
      call["p"] = named["p"]


def text_hashes(
    output: Any, thinking: Any, is_cut: bool, signature: Callable[[str, str], str]
) -> dict[str, str] | None:
  """Returns hashes of a reply's `text` and `thought`, None if one is cut short."""
  text, thought = str(output or "").strip(), str(thinking or "").strip()
  if not text and not thought:
    return {}
  if is_cut or text.endswith("[TRUNCATED]") or thought.endswith("[TRUNCATED]"):
    return None
  hashes = {"text": signature(text, "")} if text else {}
  return {**hashes, "thought": signature("", thought)} if thought else hashes


def _kind(step: Mapping[str, Any]) -> str:
  kind = str(step.get("type") or "").upper()
  if kind == "PLANNER_RESPONSE":
    is_done = str(step.get("status") or "DONE").upper() == "DONE"
    return "reply" if is_done and not step.get("error") else "error"
  if kind in ("", "ERROR_MESSAGE"):
    return "error"
  if kind == "USER_INPUT":
    return "user"
  return "quiet" if kind in _QUIET_STEPS else "tool"


def _was_created(
    step: Mapping[str, Any], since: int, until: int | None, parse_time: Callable[[str], Any]
) -> bool:
  """Whether `created_at` can be in this time. It often only has whole seconds."""
  raw = step.get("created_at")
  if not raw:
    return True
  parsed = parse_time(str(raw))
  if parsed is None:
    return False
  fraction = re.search(r"\.(\d+)", str(raw))
  digits = min(len(fraction[1]), 3) if fraction else 0
  first = round(parsed.timestamp() * 1_000_000) // 1_000
  return since < first + 10 ** (3 - digits) and (until is None or first <= until)


def _contradicts(
    call: Mapping[str, Any],
    step: Mapping[str, Any],
    signature: Callable[[str, str], str],
    parse_time: Callable[[str], Any],
) -> bool:
  """Whether a step says that it is not the reply of this timed call."""
  if call.get("p", step["step_index"]) != step["step_index"]:
    return True
  if "c" in call and step.get("call_index") not in (None, call["c"]):
    return True
  model = str(step.get("model") or "").strip()
  if model and "model" in call and _digest(model) != call["model"]:
    return True
  said = {k: call[k] for k in ("text", "thought") if k in call}
  if said:
    is_cut = bool(step.get("truncated_fields"))
    own = text_hashes(step.get("content"), step.get("thinking"), is_cut, signature)
    if own is None:
      return True
    if "text" in said and "thought" not in own:
      # A step can leave out the thinking of a reply that has a text.
      said.pop("thought", None)
    if any(own.get(k) != v for k, v in said.items()):
      return True
  return not _was_created(step, call["t"], call["t"] + call["ms"], parse_time)


def read_steps(
    timing: dict[str, Any],
    steps: Iterable[Mapping[str, Any]],
    signature: Callable[[str, str], str],
    parse_time: Callable[[str], Any],
    *,
    renumbered: bool,
) -> dict[int, dict[str, int]]:
  """Follows the transcript and returns the `latency_ms` of its replies by index.

  Args:
    timing: The conversation's `llm_timing`.
    steps: All transcript steps that this hook read, in their order.
    signature: Returns the hash of an output or of a thinking text.
    parse_time: Returns the datetime of a timestamp, or None.
    renumbered: Whether the transcript is not the file that was read before.
  """
  steps = list(steps)
  index = [_index(s.get("step_index")) for s in steps]
  row = index if timing["last"] is None else [timing["last"], *index]
  if renumbered or timing["gap"] or None in row or any(b != a + 1 for a, b in zip(row, row[1:])):
    # Steps that were not read can be of any call.
    timing["last"] = index[-1] if index else (None if renumbered else timing["last"])
    timing.update(gap=False, running=False, tools=[], open=[])
    timing["calls"] = _unknown_past(timing["calls"][-1]["n"])
    return {}
  if not steps:
    return {}

  replies: list[tuple[Mapping[str, Any], dict[str, Any]]] = []
  for step in steps:
    at = step["step_index"]
    calls = timing["calls"]
    while len(calls) > 1 and calls[1]["n"] <= at:
      over = calls.pop(0)
      calls[0]["after_ordinary"] = over["replied"] and not over["odd"]
      timing["doubt"] = timing["doubt"] or not calls[0]["after_ordinary"]
    call, kind = calls[0], _kind(step)
    if kind == "reply" and not call["replied"]:
      call["replied"] = True
      replies.append((step, call))
    elif kind == "tool" and call["replied"] and at in timing["tools"]:
      if "ms" in call and not _was_created(step, call["t"] + call["ms"], None, parse_time):
        # It was there before the report.
        call["odd"] = True
    elif kind != "quiet" and not (kind == "user" and call["replied"]):
      # An error, a second reply, a tool without its hook, or a step that comes
      # before the call's reply.
      call["odd"] = True
  if len(timing["calls"]) > 1 and index[-1] + 1 < timing["calls"][1]["n"]:
    # The part that was just read is known to go on.
    timing["calls"][0]["odd"] = True
  timing["last"] = index[-1]
  timing["tools"] = [i for i in timing["tools"] if i > index[-1]]
  return {
      step["step_index"]: {"total_ms": call["ms"]}
      for step, call in replies
      if "ms" in call
      and call["after_ordinary"]
      and not call["odd"]
      and (step.get("created_at") or not timing["doubt"])
      and not _contradicts(call, step, signature, parse_time)
  }
