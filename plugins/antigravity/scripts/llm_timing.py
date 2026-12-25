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
whether a row is written, or what else is in it. A written row is not corrected,
so a time is only given out when everything known by then speaks for it:

* The call is the last one of its turn so far. A reply is timed when it is read
  by the call's own PostInvocation, or by the Stop right after that. Any other
  hook in between ends it. At the PostInvocation, the rest of the call's part
  can still come, like the next reply of a retry, so the report needs a text.
* The reply asks for no tools, neither in its step nor in its report. A tool can
  run before the PostInvocation, and its hooks and its step can be missing or
  come later.
* The step indexes prove whose the reply is. `initialNumSteps` is the index of
  the first step that a call can write, so the steps from one call's index up to
  the next call's are its part of the transcript. The reply is the first thing in
  its call's part, and the part before it is complete.
* The call's start is known: the hook before it left its state, or it was the
  conversation's SessionStart.
* Nothing disagrees: not the two hooks of the call, not the step, not the
  finished row. Text, call number, model and timestamps never make a match, they
  only rule one out. A byte count does not even do that.

`timing` is the `llm_timing` dict of the conversation state:

  top      highest first step index that a hook named, -1 if there was no call
           yet, None if that is not known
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

  It always has these five. A call also has what its hooks name, `asks` (how many
  tools its reply or its report asks for), `done` (how many steps of tools with
  hooks were read after its reply), and, if it is known, `t` (its start) and `ms`
  (its time, once it was reported). `text` and `thought` hash the reply of its
  report, or under `full` a reply that was read before its report. `unsaved`
  says that its report had a reply that cannot be compared: one cut short or
  redacted, or a text of which nothing may be saved.
  """
  return {
      "n": first_step,
      # Index of its reply, -1 if that is not known, None before it was read.
      "reply": None,
      # Its hooks or its part of the transcript are not those of an ordinary call.
      "odd": False,
      # The part before it is complete, and not odd.
      "after_ordinary": False,
      # Another hook came since its report, or a tool's hook since its start. Its
      # reply gets no time any more.
      "closed": False,
  }


def _unknown_past(first_step: int = -1) -> list[dict[str, Any]]:
  return [{**_new_call(first_step), "reply": -1, "odd": True}]


def _valid_call(raw: Any) -> bool:
  if not isinstance(raw, Mapping) or not set(_new_call(0)) <= set(raw):
    return False
  for key, value in raw.items():
    if key in ("odd", "after_ordinary", "closed", "unsaved"):
      ok = isinstance(value, bool)
    elif key in ("who", "model", "user", "text", "thought"):
      ok = isinstance(value, str)
    elif key in ("n", "reply"):
      ok = _index(value) is not None or value == -1 or (key, value) == ("reply", None)
    else:
      ok = key in ("t", "ms", "c", "p", "asks", "done") and _index(value) is not None
      ok = ok and not (key == "ms" and value > _MAX_CALL_MS)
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
      "top": None,
      "last": -1 if is_new else None,
      "gap": False,
      "doubt": False,
      "running": False,
      "calls": [{**_new_call(-1), "reply": -1}] if is_new else _unknown_past(),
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
      # Only `full` keeps hashes of a reply.
      or (privacy_mode != "full" and any({"text", "thought"} & set(c) for c in calls))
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


def turn_ended(timing: dict[str, Any]) -> None:
  """No time for a call that still runs, nor for a reply that was not read yet."""
  if timing["running"]:
    _spoil(timing)
  for call in timing["calls"]:
    call.pop("ms", None)


def session_started(timing: dict[str, Any], transcript_found: bool) -> None:
  """SessionStart, after its steps were read.

  Only this hook can tell that there was no call yet: the transcript that it
  names is there, and no step in it is a call's. Its first prompt can be there
  already. Otherwise a state with earlier calls can have been lost, and a
  missing transcript can be back later with their steps.
  """
  turn_ended(timing)
  before = timing["calls"][-1]
  # A reply, an error or a call's hook makes what comes before all calls odd.
  if transcript_found and before["n"] == -1 and not before["odd"]:
    timing["top"] = -1


def call_started(timing: dict[str, Any], named: Mapping[str, Any], now_ms: int) -> None:
  """PreInvocation: a call starts now. All steps so far were read before."""
  if timing["running"]:
    # The report of the call before was lost, or this is a retry.
    _spoil(timing)
  calls, top = timing["calls"], timing["top"]
  for call in calls:
    call["closed"] = True
  tools_ended, timing["open"] = not timing["open"], []
  first_step = named.get("n")
  if first_step is None:
    # Nothing tells where the part of the call before ends.
    _spoil(timing)
    return
  if top in (None, -1) and named.get("c"):
    # There was a call before the first known one.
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
  # A call that still runs now spans a tool, so its report gives it no time. Its
  # start still rules out a reply that was made before it.
  call["closed"] = True
  if step_index is None or step_index <= call["n"] or len(timing["tools"]) >= _MAX_TOOLS:
    call["odd"] = True
    return
  for key in ("tools", "open"):
    timing[key] = sorted({*timing[key], step_index})


def tool_ended(timing: dict[str, Any], step_index: int | None) -> None:
  """PostToolUse."""
  timing["calls"][-1]["closed"] = True
  timing["open"] = [i for i in timing["open"] if i != step_index]


def call_reported(
    timing: dict[str, Any],
    named: Mapping[str, Any],
    now_ms: int,
    reported: Mapping[str, str] | None,
    *,
    failed: bool,
    asks: int | None = 0,
) -> None:
  """PostInvocation: the running call ends now, if the report is its own.

  Args:
    timing: The conversation's `llm_timing`.
    named: `identity` of the hook.
    now_ms: The hook's time.
    reported: `text_hashes` of the reported reply.
    failed: Whether the report gives an error.
    asks: How many tools the report names, None if that is not clear.
  """
  call = timing["calls"][-1]
  first_step, own_step = named.get("n"), named.get("p")
  if first_step is not None and timing["top"] is not None:
    timing["top"] = max(first_step, timing["top"])
  if (
      not timing["running"]
      or failed
      or asks is None
      or first_step != call["n"]
      or named["who"] != call["who"]
      or named.get("model") != call.get("model")
      or ("user" in call and named.get("user", call["user"]) != call["user"])
      or (own_step is not None and call["reply"] not in (None, own_step))
  ):
    _spoil(timing)
    return
  timing["running"] = False
  if own_step is not None:
    call["p"] = own_step
  if asks:
    # The step can name fewer tools, and it can have been read already.
    call["asks"] = max(call.get("asks", 0), asks)
  kept = {k: call[k] for k in ("text", "thought") if k in call}
  if call["reply"] is not None and (
      reported is None or (reported and not _agree(kept, reported))
  ):
    # A tool's hook read the reply before this report, which does not show it.
    # Nothing of that reply is kept under metadata_only, so a report with a text
    # or a thinking cannot show it there.
    call["odd"] = True
  if reported is None or (reported and timing["privacy_mode"] == "metadata_only"):
    call["unsaved"] = True
  else:
    call.update(reported)
  if (
      "t" in call
      and not call["closed"]
      and reported is not None
      and 0 <= now_ms - call["t"] <= _MAX_CALL_MS
  ):
    call["ms"] = now_ms - call["t"]


def text_hashes(
    output: Any, thinking: Any, is_cut: bool, text_hash: Callable[[str, str], str | None]
) -> dict[str, str] | None:
  """Returns hashes of a reply's `text` and `thought`.

  It is None if the reply is cut short, or if one of them has no hash.
  """
  text, thought = str(output or "").strip(), str(thinking or "").strip()
  if is_cut or text.endswith("[TRUNCATED]") or thought.endswith("[TRUNCATED]"):
    return None
  hashes = {"text": text_hash(text, "")} if text else {}
  if thought:
    hashes["thought"] = text_hash("", thought)
  return None if None in hashes.values() else hashes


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


def _cut_has(cut: Any, names: tuple[str, ...]) -> bool:
  """Whether `truncated_fields` names one of `names`, the way the hooks read it."""
  if isinstance(cut, (list, tuple, set, frozenset)):
    return any(isinstance(n, str) and n.strip().lower() in names for n in cut)
  if isinstance(cut, Mapping):
    return any(v and isinstance(n, str) and n.strip().lower() in names for n, v in cut.items())
  return cut.strip().lower() in names if isinstance(cut, str) else bool(cut)


def _tools_asked(step: Mapping[str, Any]) -> int | None:
  """Returns how many tools a reply asks for, None if that is not clear."""
  asked = step.get("tool_calls")
  if _cut_has(step.get("truncated_fields"), ("tool_calls", "toolcalls")):
    return None
  if asked is None:
    return 0
  if not isinstance(asked, list) or not all(isinstance(t, Mapping) for t in asked):
    return None
  return len(asked)


def _fits(
    call: Mapping[str, Any],
    step: Mapping[str, Any],
    reported: Mapping[str, str] | None,
    text_hash: Callable[[str, str], str | None],
    parse_time: Callable[[str], Any],
) -> bool | None:
  """Whether a step can be the reply of this call, None if that cannot be told."""
  if call.get("p", step["step_index"]) != step["step_index"]:
    return False
  if "c" in call and step.get("call_index") not in (None, call["c"]):
    return False
  model = str(step.get("model") or "").strip()
  if model and "model" in call and _digest(model) != call["model"]:
    return False
  if "t" in call:
    until = call["t"] + call["ms"] if "ms" in call else None
    if not _was_created(step, call["t"], until, parse_time):
      return False
  own = _step_said(step, text_hash)
  if own is None:
    # A reply cut short or changed by redaction can be the start of another one,
    # also when no text is there to compare it with.
    return None
  said = dict(reported or {k: call[k] for k in ("text", "thought") if k in call})
  if not said:
    return None if "unsaved" in call else True
  return _agree(own, said)


def _step_said(
    step: Mapping[str, Any], text_hash: Callable[[str, str], str | None]
) -> dict[str, str] | None:
  """Returns `text_hashes` of a step's reply."""
  is_cut = bool(step.get("truncated_fields"))
  return text_hashes(step.get("content"), step.get("thinking"), is_cut, text_hash)


def _agree(own: Mapping[str, str], said: Mapping[str, str]) -> bool:
  """Whether a step whose reply `own` hashes can have the reply that `said` hashes."""
  if ("text" in said) != ("text" in own):
    # A reply with a text is not one without, whatever their thinking.
    return False
  said = dict(said)
  if "text" in said and "thought" not in own:
    # A step can leave out the thinking of a reply that has a text.
    said.pop("thought", None)
  return all(own.get(k) == v for k, v in said.items())


def _says(
    step: Mapping[str, Any],
    said: Mapping[str, str],
    text_hash: Callable[[str, str], str | None],
) -> bool | None:
  """Whether a step has the reply that `said` hashes, None if that cannot be told."""
  own = _step_said(step, text_hash)
  return None if own is None else _agree(own, said)


def read_steps(
    timing: dict[str, Any],
    steps: Iterable[Mapping[str, Any]],
    text_hash: Callable[[str, str], str | None],
    parse_time: Callable[[str], Any],
    *,
    reported: Mapping[str, str] | None,
    renumbered: bool,
    final: Mapping[str, str] | None = None,
    cut: bool = False,
) -> dict[int, dict[str, Any]]:
  """Follows the transcript and returns the timed calls by their reply's index.

  Args:
    timing: The conversation's `llm_timing`.
    steps: All transcript steps that this hook read, in their order.
    text_hash: Returns the hash of an output or of a thinking text.
    parse_time: Returns the datetime of a timestamp, or None.
    reported: `text_hashes` of this hook's own report, if it is one. A report
      without a text times no reply.
    renumbered: Whether the transcript is not the file that was read before.
    final: `text_hashes` of the reply that a Stop gives as its turn's last. It
      can rule out the last call's reply, never prove it.
    cut: Whether the steps end where a read limit put them, not where the
      transcript ended. The steps after them are read later, in order, so the
      part read last is not taken for one that the transcript is behind on.
      Its call gets no time from these steps: the rest can still make it odd.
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

  timed: dict[int, dict[str, Any]] = {}
  for step in steps:
    at = step["step_index"]
    calls = timing["calls"]
    while len(calls) > 1 and calls[1]["n"] <= at:
      over = calls.pop(0)
      # Each tool that a reply or its report asked for has its step, or it can
      # still run.
      calls[0]["after_ordinary"] = (
          over["reply"] is not None
          and not over["odd"]
          and over.get("done", 0) >= over.get("asks", 0)
      )
      timing["doubt"] = timing["doubt"] or not calls[0]["after_ordinary"]
    call, kind = calls[0], _kind(step)
    if kind == "reply" and call["reply"] is None:
      asks, is_last = _tools_asked(step), call is calls[-1]
      # The report can name tools that the step does not.
      call["reply"] = at
      call["asks"] = max(call.get("asks", 0), 1 if asks is None else asks)
      fits = _fits(call, step, reported if is_last else None, text_hash, parse_time)
      if fits and final and is_last:
        fits = _says(step, final, text_hash)
      if is_last and timing["running"] and timing["privacy_mode"] == "full":
        # Its report is still to come, and has to agree with it.
        call.update(_step_said(step, text_hash) or {})
      if not fits or asks is None:
        # What cannot be told can also be another call's reply.
        call["odd"] = True
      elif (
          not call["asks"]
          and (reported is None or "text" in reported)
          and (step.get("created_at") or not timing["doubt"])
      ):
        # Doubt as of this reply is enough: a later part of these steps is a later
        # call's, and that call closed this one.
        timed[at] = call
    elif kind == "tool" and call["reply"] is not None and at in timing["tools"]:
      call["done"] = call.get("done", 0) + 1
      if "ms" in call and not _was_created(step, call["t"] + call["ms"], None, parse_time):
        # It was there before the report.
        call["odd"] = True
    elif kind != "quiet" and not (kind == "user" and call["reply"] is not None):
      # An error, a second reply, a tool without its hook, or a step that comes
      # before the call's reply.
      call["odd"] = True
  calls, held = timing["calls"], None
  if index:
    goes_on = len(calls) > 1 and index[-1] + 1 < calls[1]["n"]
    if goes_on and not cut:
      # The part that was just read is known to go on.
      calls[0]["odd"] = True
    elif cut and (goes_on or len(calls) == 1):
      # The rest of the part comes after the limit.
      held = calls[0]
    timing["last"] = index[-1]
    timing["tools"] = [i for i in timing["tools"] if i > index[-1]]
  return {
      at: dict(call)
      for at, call in timed.items()
      if "ms" in call and call["after_ordinary"] and not (call["odd"] or call["closed"])
      and call is not held
  }


def row_latency(
    timed: Mapping[int, Mapping[str, Any]], attributes: Mapping[str, Any]
) -> dict[str, int] | None:
  """Returns the `latency_ms` of a finished row.

  Its call number and model can come from another hook than the call's own. Then
  the row says something else than what was timed, and gets no time.
  """
  call = timed.get(attributes.get("step_index"))
  if call is None or attributes.get("call_index") not in (None, call.get("c")):
    return None
  model = str(attributes.get("model") or "").strip()
  if model and _digest(model) != call.get("model"):
    return None
  return {"total_ms": call["ms"]}
