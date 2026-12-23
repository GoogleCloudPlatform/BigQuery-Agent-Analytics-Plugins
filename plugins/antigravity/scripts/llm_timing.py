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
call's reply. It never decides whether a row is written, or what is in it.

A step gets a time only if the hooks explain everything that the transcript has
had since the turn's prompt: one reply per call, in the order of the calls, and
no more tools than the hooks showed. After anything else (an error, a retry, a
reply or a report too many, a step that was not read) no step of that turn gets
a time any more. The next prompt starts afresh.

`timing` is the `llm_timing` dict of the conversation state:

  start   the running call: its start time and what its PreInvocation named
  open    calls whose report never came, so a later report may be theirs
  seen    signatures of the newest reports, to know a report that is delivered
          again
  forgot  whether there can be earlier calls that are not in `open` or `seen`.
          Then only `initialNumSteps` can tell a report from an older one
  top     highest first step index of all starts, None if that is not known, or
          -1 before the first start
  wait    reported calls whose reply the transcript does not have yet, in their
          order. One without `ms` only accounts for a step
  said    the last call whose reply the transcript has, to count its tools
  asked   hash of the prompt, if the transcript ends with one, else ""
  last    index of the last step that was read, or None
  told    index of the last one that was not just a note, or None
  gap     whether the hook's own reader left out a part of the transcript
  over    whether no call has started since the last turn ended
  doubt   see the constants below

It holds numbers, IDs and short hashes and signatures, never text.
"""

from __future__ import annotations

import hashlib
from typing import Any, Callable, Iterable, Mapping, NamedTuple

_MAX_OPEN = 8
_MAX_SEEN = 64
_MAX_WAIT = 16
_MAX_CALL_MS = 3_600_000
_TRUNCATION_MARKER = "...[TRUNCATED]"
_IDENTITY_KEYS = ("c", "n", "x", "e", "m", "u")
_NUMBERS = (("c", "invocationNum"), ("n", "initialNumSteps"), ("e", "executionNum"))
_OUTPUT_FIELDS = ("content", "response", "text")
_QUIET_STEPS = ("SYSTEM_MESSAGE", "CHECKPOINT", "EPHEMERAL_MESSAGE")

# Values of `doubt`. The hooks explain all of this turn's steps so far.
_CLEAR = 0
# An unclear turn came before, and no prompt was read since. Only a reply's own
# text, not its place, tells whose it is.
_TEXT_ONLY = 1
# An unclear turn is over, and nothing of the next one was read yet.
_ENDED = 2
# This turn is unclear: none of its further steps gets a time.
_UNCLEAR = 3


class Reply(NamedTuple):
  """The text that a report gives, and whether it is cut short."""

  output: str = ""
  thinking: str = ""
  output_cut: bool = False
  thinking_cut: bool = False


def as_reply(
    output: str, thinking: str, *, output_cut: bool, thinking_cut: bool
) -> Reply:
  """Returns a reply without the marks that a cut leaves in its text."""

  def _uncut(text: str, cut: bool) -> tuple[str, bool]:
    text = text.strip()
    if text.endswith(_TRUNCATION_MARKER):
      return text[: -len(_TRUNCATION_MARKER)].rstrip(), True
    return (text[:-3].rstrip() if cut and text.endswith("...") else text), cut

  (out, out_cut), (think, think_cut) = _uncut(output, output_cut), _uncut(thinking, thinking_cut)
  return Reply(out, think, out_cut, think_cut)


def _nonneg_int(value: Any) -> int | None:
  if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
    return value
  return None


def _digest(text: str) -> str:
  return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:16]


def _prompt_hash(text: Any, prompt_text: Callable[[str], str]) -> str:
  if not isinstance(text, str) or not text.strip():
    return ""
  return _digest(prompt_text(text))


def identity(
    payload: Mapping[str, Any], prompt_text: Callable[[str], str]
) -> dict[str, Any]:
  """Returns what a hook names of its call; a missing field names nothing.

  Args:
    payload: The hook's payload.
    prompt_text: Returns the user's own words of a prompt.
  """
  out: dict[str, Any] = {}
  for key, field in _NUMBERS:
    num = _nonneg_int(payload.get(field))
    if num is not None:
      out[key] = num
  if payload.get("executionId"):
    out["x"] = _digest(str(payload["executionId"]))
  if isinstance(payload.get("modelName"), str) and payload["modelName"].strip():
    out["m"] = _digest(payload["modelName"].strip())
  prompt = _prompt_hash(payload.get("lastUserInput"), prompt_text)
  if prompt:
    out["u"] = prompt
  return out


def _conflict(a: Mapping[str, Any], b: Mapping[str, Any]) -> bool:
  return any(k in a and k in b and a[k] != b[k] for k in _IDENTITY_KEYS)


def _valid(
    raw: Any, needed: str, numbers: str, texts: str, flags: str
) -> dict[str, Any] | None:
  """Returns a copy of a saved entry, or None if any part of it is not right.

  Each group of names is a string of words. A `needed` word like `g+o` means
  that both or neither have to be there.
  """
  if not isinstance(raw, Mapping):
    return None
  kinds = {k: _nonneg_int for k in numbers.split()}
  kinds.update({k: (lambda v: v if isinstance(v, str) and v else None) for k in texts.split()})
  kinds.update({k: (lambda v: v if v is True else None) for k in flags.split()})
  if any(k not in kinds or kinds[k](v) is None for k, v in raw.items()):
    return None
  for word in needed.split():
    keys = word.split("+")
    if (len(keys) == 1 and word not in raw) or len({k in raw for k in keys}) > 1:
      return None
  return dict(raw)


def _valid_call(raw: Any) -> dict[str, Any] | None:
  return _valid(
      raw, "t i", "t c n e pre post ran", "i x m u", "spans top asked fresh said"
  )


def _valid_wait(raw: Any) -> dict[str, Any] | None:
  return _valid(
      raw,
      "i g+o",
      "ms c n p end pre post ran",
      "i k g o m u",
      "sure new hook asked fresh",
  )


def _valid_said(raw: Any) -> dict[str, Any] | None:
  return _valid(raw, "i asked", "c pre post ran", "i", "asked")


def _valid_seen(raw: Any) -> dict[str, Any] | None:
  return _valid(raw, "k", "", "k o", "")


def sanitize(raw: Any, privacy_mode: str) -> dict[str, Any]:
  """Returns the `llm_timing` dict to go on with.

  Args:
    raw: The saved dict, or `{"new": True}` for a conversation that is known to
      have no state yet. Anything that is missing or damaged, or was saved in
      another privacy mode (signatures are made for one), means that earlier
      calls are unknown.
    privacy_mode: The privacy mode of this hook.
  """
  is_new = isinstance(raw, Mapping) and raw.get("new") is True
  afresh: dict[str, Any] = {
      "privacy_mode": privacy_mode,
      "start": None,
      "open": [],
      "seen": [],
      "forgot": not is_new,
      "top": -1 if is_new else None,
      "wait": [],
      "said": None,
      "asked": "",
      "last": None,
      "told": None,
      "gap": False,
      "over": True,
      "doubt": _CLEAR if is_new else _ENDED,
  }
  if is_new or not isinstance(raw, Mapping) or set(raw) != set(afresh):
    return afresh
  out = dict(raw)
  for key, valid in (("start", _valid_call), ("said", _valid_said)):
    if raw[key] is not None:
      out[key] = valid(raw[key])
      if out[key] is None:
        return afresh
  for key, valid, most in (
      ("open", _valid_call, _MAX_OPEN),
      ("seen", _valid_seen, _MAX_SEEN),
      ("wait", _valid_wait, _MAX_WAIT),
  ):
    items = raw[key] if isinstance(raw[key], list) else [None]
    out[key] = [valid(item) for item in items]
    if None in out[key] or len(items) > most:
      return afresh
  if (
      raw["privacy_mode"] != privacy_mode
      or not all(isinstance(raw[k], bool) for k in ("forgot", "gap", "over"))
      or not isinstance(raw["asked"], str)
      or any(raw[k] is not None and _nonneg_int(raw[k]) is None for k in ("last", "told"))
      or not (raw["top"] in (None, -1) or _nonneg_int(raw["top"]) is not None)
      or _nonneg_int(raw["doubt"]) is None
      or raw["doubt"] > _UNCLEAR
  ):
    return afresh
  return out


def _unclear(timing: dict[str, Any]) -> None:
  """Something happened that an ordinary turn does not have."""
  timing["doubt"] = max(timing["doubt"], _ENDED if timing["over"] else _UNCLEAR)
  timing["wait"] = []


def _leave_open(timing: dict[str, Any], call: Mapping[str, Any]) -> None:
  if len(timing["open"]) >= _MAX_OPEN:
    timing["forgot"] = True
  timing["open"] = [*timing["open"], dict(call)][-_MAX_OPEN:]
  _unclear(timing)


def _as_said(call: Mapping[str, Any]) -> dict[str, Any]:
  kept = {k: v for k, v in call.items() if k in ("i", "c", "pre", "post", "ran")}
  return {**kept, "asked": True}


def _give_up(calls: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
  """Returns calls that only account for their steps, without their times."""
  return [{k: v for k, v in c.items() if k not in ("ms", "hook")} for c in calls]


def call_started(
    timing: dict[str, Any], named: Mapping[str, Any], inv_id: str, now_ms: int
) -> None:
  """PreInvocation: a call of turn `inv_id` starts now."""
  if timing["top"] == -1 and (named.get("c") or timing["forgot"]):
    # This is the first start here, but not the conversation's first call.
    timing.update(forgot=True, top=None)
  if timing["start"] is not None:
    # Its report was lost, or this is a retry or the same hook again.
    _leave_open(timing, timing["start"])
  before = timing["wait"][-1] if timing["wait"] else timing["said"]
  if before and before["i"] == inv_id and "c" in named and before.get("c") == named["c"]:
    # The same call once more: what was reported was no success.
    _unclear(timing)
  is_first, timing["over"] = timing["over"], False
  if any(w["i"] != inv_id for w in timing["wait"]):
    timing["wait"] = _give_up(timing["wait"])

  start = {"t": now_ms, "i": inv_id, **named}
  first_step = named.get("n")
  if first_step is not None:
    if any(w.get("n", -1) >= first_step for w in timing["wait"]) or (
        timing["told"] is not None and first_step <= timing["told"]
    ):
      # A retry from the same step on, or one after a step that is there already.
      _unclear(timing)
    if any("n" not in w for w in timing["wait"]):
      timing["wait"] = _give_up(timing["wait"])
    for w in timing["wait"]:
      w["end"] = min(first_step, w.get("end", first_step))
    # A retry can name the same index as the attempt before it, and then the
    # steps can still be that attempt's.
    if timing["top"] is not None and first_step > timing["top"]:
      start["top"] = True
    timing["top"] = max(first_step, timing["top"] or 0)
  elif timing["top"] == -1:
    timing["top"] = 0
  if before and not is_first:
    # As with the call before it in this turn.
    start.update({k: True for k in ("asked", "fresh") if before.get(k)})
  elif timing["asked"]:
    start["asked"] = True
    if first_step is None and named.get("u") != timing["asked"]:
      # It is not certain that this prompt is the call's.
      timing["doubt"] = max(timing["doubt"], _TEXT_ONLY)
  elif timing["last"] is None and not timing["forgot"]:
    start["fresh"] = True
  timing["start"] = start


def tool_ran(timing: dict[str, Any], *, ended: bool) -> None:
  """PreToolUse, or PostToolUse if `ended`."""
  call = timing["start"]
  if call is not None:
    # The running call's time now spans a tool.
    call["spans"] = True
  else:
    call = timing["wait"][-1] if timing["wait"] else timing["said"]
  if call is not None:
    key = "post" if ended else "pre"
    call[key] = call.get(key, 0) + 1


def turn_ended(timing: dict[str, Any]) -> None:
  """Stop or SessionStart: a call still running or waiting gets no time."""
  if timing["start"] is not None:
    _leave_open(timing, timing["start"])
    timing["start"] = None
  timing["wait"] = _give_up(timing["wait"])
  timing["said"] = None
  timing["over"] = True
  timing["doubt"] = {_UNCLEAR: _ENDED, _TEXT_ONLY: _CLEAR}.get(timing["doubt"], timing["doubt"])


def call_reported(
    timing: dict[str, Any],
    named: Mapping[str, Any],
    inv_id: str,
    now_ms: int,
    *,
    sigs: tuple[str, str],
    step_index: int | None,
    failed: bool,
) -> dict[str, Any] | None:
  """PostInvocation: returns the reported call, or None if it is not certain.

  Args:
    timing: The conversation's `llm_timing`.
    named: `identity` of the hook.
    inv_id: The turn that the report's rows go to.
    now_ms: The hook's time.
    sigs: Signatures of the reported text with its thinking, and of the output
      alone (of both, if there is only thinking). Empty when it has no text.
    step_index: The report's own `stepIdx`, if any.
    failed: Whether the report gives an error.

  Returns:
    The call, with its time as `ms` unless the time spans a tool or is not
    plausible. It goes to `read_steps` next.
  """
  full_sig, text_sig = sigs
  key = ""
  if full_sig or failed or step_index is not None or "n" in named or "x" in named:
    parts = [named.get(k, "") for k in _IDENTITY_KEYS]
    key = _digest(repr([*parts, step_index, full_sig, failed]))
  repeated = bool(key) and any(s["k"] == key for s in timing["seen"])
  text_is_new = bool(text_sig) and not timing["forgot"]
  text_is_new = text_is_new and all(s.get("o") != text_sig for s in timing["seen"])
  if key and not repeated:
    note = {"k": key}
    if text_sig:
      # Removed again once the report's transcript step is known.
      note["o"] = text_sig
    if len(timing["seen"]) >= _MAX_SEEN:
      timing["forgot"] = True
    timing["seen"] = [*timing["seen"], note][-_MAX_SEEN:]

  if repeated and full_sig and not failed:
    # An earlier report again. The running call's own is still to come.
    return None
  start = timing["start"]
  others = [o for o in timing["open"] if not _conflict(o, named)]
  # `initialNumSteps` grows, so a report that names the highest one so far, like
  # its start, is no older call's.
  is_newest = start is not None and "n" in named and bool(start.get("top"))
  is_known = bool(key) and (is_newest or not timing["forgot"])
  if (
      start is None
      or start["i"] != inv_id
      or _conflict(start, named)
      # Only one of the two hooks names its execution, which can be another one.
      or any((k in start) != (k in named) for k in ("x", "e"))
  ):
    _unclear(timing)
    if len(others) == 1 and key and not repeated and not timing["forgot"]:
      timing["open"].remove(others[0])
    elif not others and not repeated and start is not None:
      # A call whose start never came ran while this one did.
      start["spans"] = True
    return None
  if repeated:
    # An earlier report again, or two attempts that failed or gave no text
    # report alike.
    _unclear(timing)
    start["spans"] = True
    return None
  timing["start"] = None
  if others or not is_known:
    # It can be another call's report, so this one's can still come.
    _leave_open(timing, start)
    return None
  if failed:
    _unclear(timing)
    return None
  if start.get("said"):
    # Its reply was read while it ran. Only its tools are still to be counted.
    timing["said"] = _as_said(start)
    return None
  kept = ("i", "c", "n", "m", "u", "pre", "post", "asked", "fresh")
  call = {k: v for k, v in {**start, **named}.items() if k in kept}
  elapsed = now_ms - start["t"]
  if not start.get("spans") and 0 <= elapsed <= _MAX_CALL_MS:
    call["ms"] = elapsed
  if key:
    call["k"] = key
  if full_sig:
    call.update({"g": full_sig, "o": text_sig})
  if step_index is not None:
    call["p"] = step_index
  if text_is_new:
    call["new"] = True
  if step_index is not None or is_newest:
    call["sure"] = True
  return call


def is_on_hook_row(call: dict[str, Any]) -> None:
  """Notes that the call's provisional hook row has its time."""
  call["hook"] = True


def _kind(step: Mapping[str, Any]) -> str:
  kind = str(step.get("type") or "").upper()
  if kind == "PLANNER_RESPONSE":
    failed = str(step.get("status") or "").upper() in ("ERROR", "INVALID")
    return "error" if failed or step.get("error") else "reply"
  if kind in ("", "ERROR_MESSAGE"):
    return "error"
  if kind == "USER_INPUT":
    return "user"
  return "quiet" if kind in _QUIET_STEPS else "tool"


def _step_reply(step: Mapping[str, Any]) -> Reply:
  output = next((str(step[k]) for k in _OUTPUT_FIELDS if step.get(k)), "")
  raw = step.get("truncated_fields")
  if isinstance(raw, Mapping):
    raw = [k for k, v in raw.items() if v]
  named = {str(f).strip().lower() for f in raw} if isinstance(raw, (list, tuple, set)) else set()
  # Marks that name no known field can mean any of them.
  unclear = bool(raw) and not named & {*_OUTPUT_FIELDS, "thinking"}
  return as_reply(
      output,
      str(step.get("thinking") or ""),
      output_cut=unclear or bool(named & set(_OUTPUT_FIELDS)),
      thinking_cut=unclear or "thinking" in named,
  )


def _same(a: str, a_cut: bool, b: str, b_cut: bool) -> bool:
  """Whether two texts agree, as far as the one that is cut short goes."""
  if a_cut and b_cut:
    return a.startswith(b) or b.startswith(a)
  if a_cut:
    return b.startswith(a)
  return a.startswith(b) if b_cut else a == b


def _agreement(
    call: Mapping[str, Any],
    step: Mapping[str, Any],
    reply: Reply | None,
    signatures: Callable[[str, str], tuple[str, str]],
    by_size: bool,
) -> str:
  """Tells how a step's text fits a call.

  Args:
    call: The reported call.
    step: A transcript step with a reply.
    reply: The reported text. None if only its signatures were kept.
    signatures: Returns the `sigs` of a text and its thinking.
    by_size: Whether signatures only tell the size of a text.

  Returns:
    "text" if it is the reported text, "weak" if it can be, "cut" if that cannot
    be told, and "" if it is another text.
  """
  if "g" not in call:
    return "weak"
  own = _step_reply(step)
  cut = own.output_cut or own.thinking_cut
  if reply is None:
    if cut:
      return "cut"
    full_sig, text_sig = signatures(own.output, own.thinking)
    # One of the two can leave the thinking out.
    if text_sig != call["o"] or (
        full_sig != call["g"] and own.thinking and call["g"] != call["o"]
    ):
      return ""
    return "weak" if by_size else "text"
  if not _same(own.output, own.output_cut, reply.output, reply.output_cut):
    return ""
  if (own.thinking or own.thinking_cut) and (reply.thinking or reply.thinking_cut):
    if not _same(own.thinking, own.thinking_cut, reply.thinking, reply.thinking_cut):
      return ""
  elif not (own.output and reply.output):
    return "weak" if cut else ""
  if cut or reply.output_cut or reply.thinking_cut:
    return "weak"
  return "text"


def _is_in(call: Mapping[str, Any] | None, calls: Iterable[Mapping[str, Any]]) -> bool:
  return any(c is call for c in calls)


def _begins_after(call: Mapping[str, Any], at: int) -> bool:
  """Whether a call's own steps can only come after step `at`."""
  if "n" in call:
    return call["n"] > at
  # Its prompt was not read yet. A new conversation can be without one.
  return not (call.get("asked") or call.get("fresh"))


def _is_reply_of(
    timing: Mapping[str, Any],
    call: Mapping[str, Any],
    step: Mapping[str, Any],
    at: int,
    reply: Reply | None,
    signatures: Callable[[str, str], tuple[str, str]],
    by_size: bool,
) -> bool | None:
  """Tells whether the next reply of the transcript is this call's.

  Returns:
    True if it is certain enough for a time, False if it only accounts for the
    step, and None if the step is not this call's.
  """
  if _begins_after(call, at):
    return None
  if call.get("p", at) != at or at >= call.get("end", at + 1):
    return None
  if "c" in call and step.get("call_index") is not None and step["call_index"] != call["c"]:
    return None
  model = str(step.get("model") or "").strip()
  if model and "m" in call and _digest(model) != call["m"]:
    return None
  fits = _agreement(call, step, reply, signatures, by_size)
  if not fits:
    return None
  if "ms" not in call or fits == "cut":
    return False
  has_index = "n" in call or "p" in call
  if not has_index and (not call.get("new") or timing["open"]):
    return False
  if fits == "text":
    return True
  # Its place has to tell it, or without an index at least its size.
  return timing["doubt"] == _CLEAR and (bool(call.get("sure")) if has_index else reply is None)


def read_steps(
    timing: dict[str, Any],
    steps: Iterable[Mapping[str, Any]],
    signatures: Callable[[str, str], tuple[str, str]],
    prompt_text: Callable[[str], str],
    *,
    by_size: bool,
    renumbered: bool,
    call: dict[str, Any] | None = None,
    reply: Reply = Reply(),
) -> tuple[dict[int, dict[str, int]], bool]:
  """Follows the transcript and finds the replies of the timed calls.

  Args:
    timing: The conversation's `llm_timing`.
    steps: All transcript steps that this hook read, in their order.
    signatures: Returns the `sigs` of a text and its thinking.
    prompt_text: Returns the user's own words of a prompt.
    by_size: Whether signatures only tell the size of a text.
    renumbered: Whether the transcript is not the file that was read before.
    call: The call that is being reported now.
    reply: The text of that report.

  Returns:
    The `latency_ms` of the replies by step index, and whether `call` has a time
    and its step is still to come.
  """
  steps = list(steps)
  index = [_nonneg_int(s.get("step_index")) for s in steps]
  last = timing["last"]
  running = timing["start"]
  queue = [*timing["wait"], *([] if call is None else [call])]
  in_a_row = None not in index and all(
      b == a + 1 for a, b in zip([*([] if last is None else [last]), *index], index[last is None :])
  )
  if index:
    timing["last"] = index[-1]
  if index and last is None and in_a_row:
    # The steps before the first one that was ever read are not known.
    in_a_row = all(c.get("n", index[0]) >= index[0] for c in queue)
  if renumbered or timing["gap"] or not in_a_row:
    # Steps that were not seen can be of calls that no hook has shown.
    timing["forgot"] = timing["forgot"] or renumbered or timing["gap"] or None not in index
    timing["gap"] = False
    timing["said"], timing["asked"] = None, ""
    if running is not None:
      running["spans"] = True
    _unclear(timing)
    return {}, False

  timing["wait"] = []
  found: dict[int, dict[str, int]] = {}
  # Replies of this turn that got a time in this read. What follows can still
  # show that the turn is not an ordinary one.
  recent: list[int] = []
  seen_own = False

  def _doubt_step(at: int) -> None:
    """A step that no hook explains can be of the call that is not told yet."""
    nonlocal seen_own
    seen_own = seen_own or (call is not None and not _begins_after(call, at))
    if running is not None and not _begins_after(running, at):
      running["spans"] = True

  for step, at in zip(steps, index):
    kind = _kind(step)
    if kind == "quiet":
      continue
    timing["told"] = at
    if kind == "user":
      if timing["asked"] and timing["top"] == -1:
        # No call was seen to start for the prompt before.
        timing["forgot"] = True
      asked = _prompt_hash(step.get("content"), prompt_text)
      started = [*queue, *([] if running is None else [running])]
      # Without an index, it is the prompt of the turn that names it, or else of
      # the first turn that still waits for one.
      waits = [c for c in started if "n" not in c and not c.get("asked")]
      named = [c for c in waits if asked and c.get("u") == asked]
      turn = (named or waits or [{"i": ""}])[0]["i"]
      # A reply that has not come before the next prompt is not told any more.
      kept: list[dict[str, Any]] = []
      is_later = False
      for c in started:
        if _is_in(c, waits):
          is_later = is_later or c["i"] == turn
          if is_later:
            kept.append(c)
          if c["i"] == turn:
            c["asked"] = True
            c.pop("fresh", None)
        elif "n" in c and c["n"] > at:
          kept.append(c)
          c["asked"] = True
      seen_own = seen_own or (_is_in(call, queue) and not _is_in(call, kept))
      if running is not None and not _is_in(running, kept):
        running["spans"] = True
      queue = [c for c in queue if _is_in(c, kept)]
      timing["said"], timing["asked"] = None, asked
      if timing["doubt"] != _UNCLEAR:
        timing["doubt"] = _TEXT_ONLY if waits and not named else _CLEAR
      recent = []
      continue
    timing["asked"] = ""
    started = [*queue, *([] if running is None else [running])]
    # Whether this step comes after the start of the next call that has no reply.
    is_after_start = bool(started) and at >= started[0].get("n", at + 1)
    if timing["doubt"] == _ENDED and is_after_start:
      timing["doubt"] = _TEXT_ONLY
    if timing["doubt"] >= _ENDED:
      _doubt_step(at)
      continue
    if kind == "reply" and queue:
      is_now = queue[0] is call
      own = _is_reply_of(timing, queue[0], step, at, reply if is_now else None, signatures, by_size)
      if own is not None:
        timed = queue.pop(0)
        timing["said"] = _as_said(timed)
        seen_own = seen_own or is_now
        if own:
          found[at] = {"hook_row_total_ms" if timed.get("hook") else "total_ms": timed["ms"]}
          recent.append(at)
          for note in timing["seen"]:
            if note["k"] == timed.get("k"):
              note.pop("o", None)
        continue
    elif kind == "reply" and started and not running.get("said") and not _begins_after(running, at):
      running["said"] = True
      timing["said"] = None
      continue
    elif kind == "tool":
      is_running = running is not None and running.get("said")
      caller = running if is_running else timing["said"]
      if caller is not None and (is_running or not is_after_start):
        caller["ran"] = caller.get("ran", 0) + 1
        if caller["ran"] > max(caller.get("pre", 0), caller.get("post", 0)):
          # The hooks of this tool were lost, so the call's time can span it.
          for i in recent:
            del found[i]
          recent = []
        continue
    # The hooks do not explain this step.
    _doubt_step(at)
    if kind == "reply" and not queue and running is None and not timing["open"]:
      # It is the reply of a call that no hook has shown. Its report may come.
      timing["forgot"] = True
    for i in recent:
      del found[i]
    recent = []
    is_earlier = bool(started) and not any(
        c.get("asked") or c.get("fresh") or not _begins_after(c, at) for c in started
    )
    # It is of a turn that is over if every call here still waits for its prompt.
    timing["doubt"] = _ENDED if timing["over"] or is_earlier else _UNCLEAR
    queue = queue if is_earlier else []

  if len(queue) > _MAX_WAIT:
    _unclear(timing)
  elif timing["doubt"] != _UNCLEAR:
    timing["wait"] = queue
  to_come = call is not None and "ms" in call and not seen_own
  return found, to_come
