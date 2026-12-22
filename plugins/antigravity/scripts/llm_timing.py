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
the hooks or the transcript leave any doubt about whose time it is, the answer
is None and the row stays without a latency.

`timing` is the `llm_timing` dict of the conversation state:

  start   the running call: its start time and what its PreInvocation named
  open    calls whose report never came, so a later report may be theirs
  seen    signatures of the newest reports, to know a report that is delivered
          again
  forgot  whether an entry of `open` or `seen` was dropped or lost. From then
          on only `initialNumSteps` can tell a report from an older one
  top     highest first step index of all starts, or None if that is not known
  wait    timed calls of this turn whose transcript step has not come yet
  doubt   whether the call before the next report failed, or was not seen to
          start or end, so that its reply can still be written
  blind   for how many more turns the transcript can have a reply that the
          hooks do not account for

It holds numbers, IDs, model names and the same kind of short signatures as
`recent_fallbacks`, never text.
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


def identity(
    payload: Mapping[str, Any], user_input_hash: Callable[[str], str]
) -> dict[str, Any]:
  """Returns what a hook names of its call; a missing field names nothing."""
  out: dict[str, Any] = {}
  for key, field in _NUMBERS:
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


def _clean(
    raw: Any, numbers: Iterable[str], texts: Iterable[str], flags: Iterable[str]
) -> dict[str, Any]:
  """Returns the well-formed ones of the named fields of a saved entry."""
  if not isinstance(raw, Mapping):
    return {}
  out: dict[str, Any] = {}
  for key in numbers:
    if _nonneg_int(raw.get(key)) is not None:
      out[key] = raw[key]
  for key in texts:
    if isinstance(raw.get(key), str) and raw[key]:
      out[key] = raw[key][:512 if key == "i" else 128]
  for key in flags:
    if raw.get(key) is True:
      out[key] = True
  return out


def _clean_call(raw: Any) -> dict[str, Any] | None:
  out = _clean(raw, ("t", "c", "n", "e"), ("i", "x", "m", "u"), ("spans", "top"))
  return out if "t" in out and "i" in out else None


def _clean_wait(raw: Any) -> dict[str, Any] | None:
  out = _clean(
      raw, ("ms", "c", "n", "p", "end", "pre", "post"), ("i", "k", "g", "o", "m"), ("sure", "new", "hook")
  )
  return out if "ms" in out else None


def _clean_seen(raw: Any) -> dict[str, Any] | None:
  out = _clean(raw, (), ("k", "o"), ())
  return out if "k" in out else None


def sanitize(raw: Any, privacy_mode: str, *, had_calls: bool) -> dict[str, Any]:
  """Returns a well-formed `llm_timing` dict from saved state.

  Signatures are made for one privacy mode, so another mode starts afresh.

  Args:
    raw: The saved dict.
    privacy_mode: The privacy mode of this hook.
    had_calls: Whether the conversation had turns before. Without their saved
      dict, nothing is known of their calls.
  """
  src = raw if isinstance(raw, Mapping) else {}
  known = src.get("privacy_mode") == privacy_mode
  if not known:
    src = {}
  out: dict[str, Any] = {"privacy_mode": privacy_mode, "start": _clean_call(src.get("start"))}
  forgot = src.get("forgot") is not False if known else had_calls
  for key, clean, most in (
      ("open", _clean_call, _MAX_OPEN),
      ("seen", _clean_seen, _MAX_SEEN),
      ("wait", _clean_wait, _MAX_WAIT),
  ):
    items = src.get(key)
    kept = [c for c in map(clean, items) if c] if isinstance(items, list) else []
    if known and (not isinstance(items, list) or len(kept) != len(items) or len(kept) > most):
      forgot = True
      kept = [] if key == "wait" else kept
    out[key] = kept[-most:]
  out["forgot"] = forgot
  out["top"] = _nonneg_int(src.get("top"))
  if out["top"] is None and not forgot:
    out["top"] = -1
  out["doubt"] = forgot if not known else src.get("doubt") is not False
  blind = _nonneg_int(src.get("blind"))
  out["blind"] = (2 if forgot else 0) if not known else 2 if blind is None else min(blind, 2)
  return out


def _irregular(timing: dict[str, Any]) -> None:
  """A call failed, or was not seen to start or to end."""
  timing["doubt"] = True
  timing["blind"] = 2


def _leave_open(timing: dict[str, Any], call: Mapping[str, Any]) -> None:
  if len(timing["open"]) >= _MAX_OPEN:
    timing["forgot"] = True
  timing["open"] = [*timing["open"], dict(call)][-_MAX_OPEN:]
  _irregular(timing)


def stop_waiting(timing: dict[str, Any], first_step: int | None = None) -> None:
  """Stops waiting for any step, or for those that can be from `first_step` on."""
  kept = []
  if first_step is not None:
    kept = [w for w in timing["wait"] if w.get("n", first_step) < first_step]
    for w in kept:
      w["end"] = min(first_step, w.get("end", first_step))
  if len(kept) != len(timing["wait"]):
    timing["blind"] = 2
  timing["wait"] = kept


def call_started(
    timing: dict[str, Any], named: Mapping[str, Any], inv_id: str, now_ms: int
) -> None:
  """PreInvocation: a call of turn `inv_id` starts now."""
  if timing["start"] is not None:
    # Its report was lost, or this is a retry or the same hook again.
    _leave_open(timing, timing["start"])
  if any(w.get("i") != inv_id for w in timing["wait"]):
    stop_waiting(timing)
  start = {"t": now_ms, "i": inv_id, **named}
  first_step = named.get("n")
  if first_step is not None:
    # The steps from there on can be this call's now.
    stop_waiting(timing, first_step)
    # A retry can name the same index as the attempt before it, and then the
    # steps can still be that attempt's.
    if timing["top"] is not None and first_step > timing["top"]:
      start["top"] = True
    timing["top"] = max(first_step, -1 if timing["top"] is None else timing["top"])
  timing["start"] = start


def tool_ran(timing: dict[str, Any], *, ended: bool) -> None:
  """PreToolUse, or PostToolUse if `ended`."""
  if timing["start"] is not None:
    # The running call's time now spans a tool.
    timing["start"]["spans"] = True
  elif timing["wait"]:
    key = "post" if ended else "pre"
    timing["wait"][-1][key] = timing["wait"][-1].get(key, 0) + 1


def session_started(timing: dict[str, Any]) -> None:
  """SessionStart: a call that ran before it is not timed."""
  if timing["start"] is not None:
    _leave_open(timing, timing["start"])
    timing["start"] = None
  stop_waiting(timing)


def turn_stopped(timing: dict[str, Any]) -> None:
  """Stop: a call still running gets no time, and its report can still come."""
  session_started(timing)
  timing["blind"] = max(0, timing["blind"] - 1)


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
  """PostInvocation: returns the reported call with its time as `ms`, or None.

  Args:
    timing: The conversation's `llm_timing`.
    named: `identity` of the hook.
    inv_id: The turn that the report's rows go to.
    now_ms: The hook's time.
    sigs: Signatures of the reported text with its thinking, and of the output
      alone (of both, if there is only thinking). Empty when it has no text.
    step_index: The report's own `stepIdx`, if any.
    failed: Whether the report gives an error.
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
  if "n" in named:
    # The reported call can have written the steps from there on.
    stop_waiting(timing, named["n"])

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
    _irregular(timing)
    if len(others) == 1 and key and not repeated and not timing["forgot"]:
      timing["open"].remove(others[0])
    elif not others and not repeated and start is not None:
      # A call whose start never came ran while this one did.
      start["spans"] = True
    return None
  if repeated:
    # Most likely an earlier report again, so the running call's is to come.
    _irregular(timing)
    if not full_sig:
      # But two attempts that give no text can report alike.
      start["spans"] = True
    return None
  timing["start"] = None
  if others or not is_known:
    # It can be another call's report, so this one's can still come.
    _leave_open(timing, start)
    return None
  if failed:
    _irregular(timing)
    return None
  elapsed = now_ms - start["t"]
  sure, timing["doubt"] = not timing["doubt"], False
  if start.get("spans") or not 0 <= elapsed <= _MAX_CALL_MS:
    timing["blind"] = 2
    return None
  call = {k: v for k, v in {**start, **named}.items() if k in ("i", "c", "n", "m")}
  call.update({"ms": elapsed, "k": key})
  if full_sig:
    call.update({"g": full_sig, "o": text_sig})
  if step_index is not None:
    call["p"] = step_index
  if text_is_new:
    call["new"] = True
  if sure and (step_index is not None or is_newest):
    call["sure"] = True
  return call


def wait_for_step(
    timing: dict[str, Any], call: Mapping[str, Any], *, on_hook_row: bool
) -> None:
  """Keeps the time of a call whose transcript step has not come yet."""
  if len(timing["wait"]) >= _MAX_WAIT:
    stop_waiting(timing)
  timing["wait"].append({**call, **({"hook": True} if on_hook_row else {})})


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


def _evidence(
    call: Mapping[str, Any],
    step: Mapping[str, Any],
    reply: Reply | None,
    signatures: Callable[[str, str], tuple[str, str]],
    by_size: bool,
) -> str:
  """Tells how a step's content fits a call: "text", "weak", or "" if it does not.

  Args:
    call: The timed call.
    step: A transcript step.
    reply: The reported text. None if only its signatures were kept.
    signatures: Returns the `sigs` of a text and its thinking.
    by_size: Whether signatures only tell the size of a text.
  """
  if _kind(step) != "reply":
    return ""
  if "c" in call and step.get("call_index") is not None and step["call_index"] != call["c"]:
    return ""
  model = str(step.get("model") or "").strip()[:128]
  if model and "m" in call and model != call["m"]:
    return ""
  if "g" not in call:
    return "weak"
  own = _step_reply(step)
  cut = own.output_cut or own.thinking_cut
  if reply is None:
    full_sig, text_sig = signatures(own.output, own.thinking)
    if text_sig != call["o"]:
      return ""
    # One of the two can leave the thinking out.
    if full_sig != call["g"] and own.thinking and call["g"] != call["o"]:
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


def match_steps(
    timing: dict[str, Any],
    steps: Iterable[Mapping[str, Any]],
    signatures: Callable[[str, str], tuple[str, str]],
    *,
    by_size: bool,
    renumbered: bool,
    call: dict[str, Any] | None = None,
    reply: Reply = Reply(),
) -> tuple[dict[int, dict[str, int]], bool]:
  """Finds the replies of the timed calls among new transcript steps.

  The transcript has to tell the same story as the hooks. From a call's first
  step on, its reply comes first, then no more tools than hooks were seen after
  its report, and then the next call's steps. A call that does not fit has no
  latency. Nor has a reply that is known by its index or its size alone, if an
  attempt before it can still have written it.

  Args:
    timing: The conversation's `llm_timing`.
    steps: The transcript steps that are written now, in their order.
    signatures: Returns the `sigs` of a text and its thinking.
    by_size: Whether signatures only tell the size of a text.
    renumbered: Whether the transcript is not the file that the hooks named
      their step indexes in.
    call: The call that is being reported now, if it is timed.
    reply: The text of that report.

  Returns:
    The `latency_ms` of the replies by step index, and whether the step of
    `call` is still to come.
  """
  calls = [*timing["wait"], *([] if call is None else [call])]
  timing["wait"] = []
  batch = list(steps)
  kinds = [_kind(s) for s in batch]
  index = [_nonneg_int(s.get("step_index")) for s in batch]
  in_order = None not in index and all(a < b for a, b in zip(index, index[1:]))
  if renumbered or not in_order:
    timing["blind"] = 2
    return {}, False

  found: dict[int, dict[str, int]] = {}
  to_come = False
  pos = 0
  for k, timed in enumerate(calls):
    is_now = timed is call
    has_later = k + 1 < len(calls) or timing["start"] is not None
    first, named = timed.get("n"), timed.get("p")
    end = timed.get("end")

    def _is_there(i: int) -> bool:
      return i < len(batch) and (end is None or index[i] < end)

    if first is not None:
      pos = next((i for i, n in enumerate(index) if n >= first), len(batch))
    lead = {"quiet"} if first is not None or {*kinds[:pos]} - {"quiet", "user"} else {"quiet", "user"}
    notes = 0
    while pos < len(batch) and kinds[pos] in lead:
      pos += 1
      notes += 1
    if pos == len(batch):
      if is_now:
        to_come = True
      else:
        timing["wait"].append(timed)
      continue

    fits = ""
    if _is_there(pos):
      fits = _evidence(timed, batch[pos], reply if is_now else None, signatures, by_size)
    if named is not None:
      bound = index[pos] == named
    elif first is not None:
      # No step may be missing before the reply.
      bound = index[pos] == first + notes
    else:
      bound = bool(timed.get("new")) and not timing["open"]
    if fits == "weak" and (named is not None or first is not None):
      bound = bound and bool(timed.get("sure"))
    elif fits == "weak":
      bound = bound and not is_now and not timing["blind"]
    at = index[pos]
    tools = 0
    if fits and bound:
      pos += 1
      while _is_there(pos) and kinds[pos] in ("tool", "quiet"):
        tools += kinds[pos] == "tool"
        pos += 1
      # The rest has to be a later call's, or the next turn's.
      bound = not _is_there(pos) or kinds[pos] == "user" or (end is None and has_later)
    if not (fits and bound) or tools > max(timed.get("pre", 0), timed.get("post", 0)):
      timing["blind"] = 2
      continue
    found[at] = {"hook_row_total_ms" if timed.get("hook") else "total_ms": timed["ms"]}
    for note in timing["seen"]:
      if note["k"] == timed.get("k"):
        note.pop("o", None)
  return found, to_come
