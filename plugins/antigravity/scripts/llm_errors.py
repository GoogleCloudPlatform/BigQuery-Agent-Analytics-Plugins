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

"""Says which LLM rows of failed model calls are errors.

A PostInvocation hook reports one model call. The report of a failed call gives
its `error`, and it can still give a reply in `modelOutput`. The report gives the
error alone when its reply is blank, is only its error, or is its error after a
one-line label, like "Request failed: <error>". Thinking is never a reply, and a
reply that was cut short is never taken for the error alone. Nor is a reply of
only brackets, quotes and the like, such as the empty JSON result "[]" or "{}",
unless the error too is only such characters.

`outcome` sorts a report into one of three:

  NO_ERROR          its `error` is blank.
  ERROR_WITH_REPLY  a real or partial reply with an error. Its hook row stays an
                    `LLM_RESPONSE` with status OK.
  ERROR_ALONE       its hook row is an `LLM_ERROR` with status ERROR, and its
                    error is the row's `error_message`.

The state entries that a hook row leaves keep its report's outcome as `er`. A
failed attempt and its retry can share a call number, an execution and a step
index, so an entry is only taken for the attempt of a report when their outcomes
agree.

A failed call can also write a transcript step, an echo: a planner step without
tool calls or an error of its own that says only the call's error, like "API
Error: <error>". `plan_errors` says which steps of a batch are echoes, from the
error of the hook's own report, of a failed `Stop`, of the `ERROR_MESSAGE` step
right after the echo, or, under `full`, from the digest of the error of an
earlier report whose call starts at the step. A step that the hook may time is
never one. An `ERROR_MESSAGE` step of the same failure as an echo names the
echo's event id in `attributes.error_of`, so the failure counts once.

This module is pure and uses only the standard library. The text of an error is
only held in memory: nothing here keeps it or logs it. `error_digest` gives the
digest that a `full` hook may keep, and only of a text that redaction leaves
unchanged; `reply_digest` does the same for a reply, and `says_error` compares
the text of a step with the digest of an error. `report_facts` also gives
digests of a report's call, prompt and model, so that a later hook can tell
when the report comes again (see `llm_links`).
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Callable, Collection, Iterable, Mapping, Sequence

NO_ERROR = 0
ERROR_WITH_REPLY = 1
ERROR_ALONE = 2

# Steps that never become a row and never end a call, as in `llm_timing`.
QUIET_STEPS = ("SYSTEM_MESSAGE", "CHECKPOINT", "EPHEMERAL_MESSAGE")
# How many echoes a `full` hook keeps for the messages of later batches.
MAX_ECHOES = 4

# What can wrap an error or its label, as in "[Error] boom." or "`boom`".
_WRAP = " \t\r\n[](){}<>`'\"*."
# A lead that names a text an error, like "Error:", "API error (503):" or
# "error]". It is only ever used with `match`, so it is anchored at the start.
_ERROR_LEAD_RE = re.compile(r"(?:api\s+)?error\b(?:\s*\(?\d{3}\)?)?[\s\])}>`'\"*]*:?")
# How far into its first line `says_error` looks for the ":" of a label.
_LABEL_CHARS = 200


def _norm(text: str) -> str:
  return text.casefold().strip(_WRAP)


def _after_lead(text: str) -> str:
  """Returns a normalized `text` without its error lead, if it has one."""
  lead = _ERROR_LEAD_RE.match(text)
  return text[lead.end() :].strip(_WRAP) if lead else text


def gives_error_alone(reply: str, error: str) -> bool:
  """Returns whether `reply` says nothing but `error`.

  That is when the reply is blank, equals the error, or is the error after a
  one-line label that ends in ":", like "Request failed: <error>". Case and the
  characters that wrap a text are ignored. A reply of only such characters,
  such as the empty JSON result "[]" or "{}", is not blank: it only gives an
  error of only such characters, like "{}". A blank error is never given.

  Args:
    reply: The reply of a report, or the text of a step.
    error: The error that the reply is compared with.
  """
  if not error.strip():
    return False
  if not reply.strip():
    return True
  reply, error = _norm(reply), _norm(error)
  if not reply:
    return not error
  rest = _after_lead(reply)
  if not rest:
    return True
  if not error:
    return False
  if rest in (error, _after_lead(error)):
    return True
  if not reply.endswith(error):
    return False
  label = reply[: -len(error)].strip(_WRAP)
  return label.endswith(":") and "\n" not in label and "\r" not in label


def outcome(reply: str, error: str, *, cut: bool = False) -> int:
  """Returns NO_ERROR, ERROR_WITH_REPLY or ERROR_ALONE for a report.

  Args:
    reply: The report's `modelOutput`. Its thinking does not count.
    error: The report's `error`.
    cut: Whether the reply was cut short. Its missing part can be a real reply.
  """
  if not error.strip():
    return NO_ERROR
  if not cut and gives_error_alone(reply, error):
    return ERROR_ALONE
  return ERROR_WITH_REPLY


def hook_row_kwargs(er: int | None, error: str) -> dict[str, Any]:
  """Returns the `make_row` keywords that a report's outcome sets on a hook row."""
  if er == ERROR_ALONE:
    return {"event_type": "LLM_ERROR", "status": "ERROR", "error_message": error}
  return {"event_type": "LLM_RESPONSE", "status": "OK"}


def report_facts(
    payload: Mapping[str, Any],
    *,
    inv: str,
    cut: bool = False,
    redact: Callable[[str], str] | None = None,
    ud: str = "",
    model: str = "",
) -> dict[str, Any]:
  """Returns what a hook needs of a PostInvocation report, for this hook only.

  Args:
    payload: The PostInvocation payload.
    inv: The hook's invocation id. Only rows of this invocation are the report's.
    cut: Whether the report's reply was cut short.
    redact: The redaction of row text. Without it, no digest is made.
    ud: The digest of the report's `lastUserInput`, or '' if it has none.
    model: The model that the report's hook row names.

  Returns:
    `inv`; `err`, the error text, which is never saved; `er`, the outcome;
    `row`, the `make_row` keywords of the report's hook row; when they are
    valid, `n` (`initialNumSteps`), `p` (`stepIdx`) and `c`, its call number
    (`invocationNum`); when the report gives any of them, `id`, a digest of
    its `invocationNum`, `executionNum` and `executionId`; `ud`, when given;
    `md`, a digest of a known model; and,
    with `redact`, when there is one, `ed`, the `error_digest` of an error
    alone, or `o`, the `reply_digest` of any other reply that was not cut
    short.
  """
  err = str(payload.get("error") or "")
  reply = str(payload.get("modelOutput") or "")
  er = outcome(reply, err, cut=cut)
  facts = {"inv": inv, "err": err, "er": er, "row": hook_row_kwargs(er, err)}
  for key, field in (
      ("n", "initialNumSteps"), ("p", "stepIdx"), ("c", "invocationNum")
  ):
    if _index(payload.get(field)) is not None:
      facts[key] = payload[field]
  call = (
      _index(payload.get("invocationNum")),
      _index(payload.get("executionNum")),
      str(payload.get("executionId") or ""),
  )
  if call != (None, None, ""):
    # The two numbers never hold a newline, so the joined text tells all three.
    facts["id"] = _digest("\n".join(map(str, call)))
  if ud:
    facts["ud"] = ud
  if model and model != "(unknown)":
    facts["md"] = _digest(model)
  if redact is not None:
    if er == ERROR_ALONE:
      key, digest = "ed", error_digest(err, redact)
    else:
      key, digest = "o", None if cut else reply_digest(reply, redact)
    if digest:
      facts[key] = digest
  return facts


def stop_facts(payload: Mapping[str, Any], *, inv: str) -> dict[str, Any]:
  """Returns what a hook needs of a `Stop` payload, for this hook only.

  Its `err` is held like a report's. A `Stop` that fails only by its
  `terminationReason` has no error text, so it makes no step an error.
  """
  return {"inv": inv, "err": str(payload.get("error") or ""), "stop": True}


def same_outcome(er: int | None, entry: Any) -> bool:
  """Returns whether a saved entry can be the attempt of a report with outcome `er`.

  An entry saved without an outcome, by an older version, and a report whose
  outcome is not known match any. Otherwise the two outcomes must be equal.
  """
  saved = entry.get("er") if isinstance(entry, Mapping) else None
  return er is None or saved is None or saved == er


def _index(value: Any) -> int | None:
  """Returns `value` if it is a step index or a call number, else None."""
  if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
    return value
  return None


def _kind(step: Mapping[str, Any]) -> str:
  return str(step.get("type") or "").upper()


def _live(steps: Iterable[Any]) -> list[Mapping[str, Any]]:
  """Returns the steps that become rows: those with a type that is not quiet.

  A step without a type never becomes a row, so here it is quiet.
  """
  quiet = ("", *QUIET_STEPS)
  return [s for s in steps if isinstance(s, Mapping) and _kind(s) not in quiet]


def steps_by_index(steps: Iterable[Any]) -> dict[int, Mapping[str, Any]]:
  """Returns the steps that become rows and have an index, by their index."""
  by_index = {_index(s.get("step_index")): s for s in _live(steps)}
  by_index.pop(None, None)
  return by_index


def row_kind(
    step: Mapping[str, Any],
    planned: Mapping[str, Any] | None,
    denied: Callable[[Mapping[str, Any]], bool],
) -> str | None:
  """Returns "error" or "reply", the LLM row that a step becomes, or None.

  A planner step becomes an error when it has an error of its own or its plan
  (`planned`) gives it one. An `ERROR_MESSAGE` step that is not a denied tool
  call is an error. Other steps become no LLM row.
  """
  kind = _kind(step)
  if kind == "ERROR_MESSAGE":
    return None if denied(step) else "error"
  if kind != "PLANNER_RESPONSE":
    return None
  err = planned.get("error") if isinstance(planned, Mapping) else None
  if (
      str(step.get("status") or "").upper() in ("ERROR", "INVALID")
      or str(step.get("error") or "")
      or (isinstance(err, str) and err.strip())
  ):
    return "error"
  return "reply"


def first_at(
    n: int,
    steps: Sequence[Any],
    emitted: Collection[Any] = (),
    starts: Collection[Any] = (),
) -> int | None:
  """Returns the index of the first step at `n` of a call, or None.

  That is the lowest index `s >= n` of a live step of `steps`, when it is
  certain that no step between them was written: no index of `emitted` (the
  steps written before this batch) is in [n, s), and no other call starts in
  (n, s]. A live step without an index leaves that open.
  """
  indexes = [_index(s.get("step_index")) for s in _live(steps)]
  if None in indexes or not any(i >= n for i in indexes):
    return None
  s = min(i for i in indexes if i >= n)
  if any(_index(j) is not None and n <= j < s for j in emitted):
    return None
  if any(_index(j) is not None and n < j <= s for j in starts):
    return None
  return s


def _echo_text(step: Mapping[str, Any]) -> str:
  """Returns the text of a planner step that can be an echo, else ''.

  It has no tool calls and no error of its own, and nothing of it was cut.
  """
  if (
      _kind(step) != "PLANNER_RESPONSE"
      or step.get("tool_calls")
      or step.get("truncated_fields")
      or str(step.get("status") or "").upper() in ("ERROR", "INVALID")
      or str(step.get("error") or "")
  ):
    return ""
  text = str(step.get("content") or "")
  return text if text.strip() else ""


def last_echo(steps: Sequence[Any]) -> int | None:
  """Returns the position of the last live step if it can be an echo, or None.

  After a read that was cut short, the message that it repeats can be the next
  step.
  """
  for pos in range(len(steps) - 1, -1, -1):
    if _live(steps[pos : pos + 1]):
      return pos if _echo_text(steps[pos]) else None
  return None


def stop_echo(steps: Iterable[Any], err: str) -> int | None:
  """Returns the index of the step that is an echo of a failed `Stop`, or None.

  That is the last live step that is not an `ERROR_MESSAGE`, when it is a
  planner step whose text says the error alone.
  """
  rest = [s for s in _live(steps) if _kind(s) != "ERROR_MESSAGE"]
  text = _echo_text(rest[-1]) if rest else ""
  if not text or not err.strip() or not gives_error_alone(text, err):
    return None
  return _index(rest[-1].get("step_index"))


def _message_text(
    step: Mapping[str, Any], denied: Callable[[Mapping[str, Any]], bool]
) -> str:
  """Returns the error of a non-denied `ERROR_MESSAGE` step, or ''."""
  if _kind(step) != "ERROR_MESSAGE" or denied(step):
    return ""
  return str(step.get("error") or step.get("content") or "")


def is_cut(text: str) -> bool:
  """Returns whether a text ends with the mark of one that was cut short.

  What wraps a text can follow the mark, as in '{"error": "boom [TRUNCATED]"}'.
  """
  return text.rstrip(_WRAP).upper().endswith("[TRUNCATED")


def whole_error(payload: Mapping[str, Any], *, cut: bool = False) -> str:
  """Returns the error of a report or a `Stop`, or '' if it was cut short.

  Two errors that start alike can be cut to the same text, so such a text does
  not tell which step says it. It still makes an error row.

  Args:
    payload: The hook's payload.
    cut: Whether the fields that the payload names as cut can include the error.
  """
  error = str(payload.get("error") or "")
  return "" if cut or payload.get("errorTruncated") or is_cut(error) else error


def says_failure(
    step: Mapping[str, Any],
    err: str,
    ed: str | None,
    *,
    denied: Callable[[Mapping[str, Any]], bool],
    redact: Callable[[str], str],
) -> bool:
  """Returns whether a step says only the error of a failed call.

  It is an echo, a planner step with an error of its own, or an `ERROR_MESSAGE`
  that is not a denied tool call. Nothing of it was cut or has a secret, and each
  of its texts gives the error alone. A bare error lead, like "API Error:", names
  no error, so it says none here.

  Args:
    step: A transcript step.
    err: The call's `whole_error`, if this hook has it. It then counts, not `ed`.
    ed: The `error_digest` of the call's error, if the state has it.
    denied: Whether an `ERROR_MESSAGE` step is a denied tool call.
    redact: The redaction of row text.
  """
  if step.get("truncated_fields"):
    return False
  if _kind(step) == "PLANNER_RESPONSE":
    texts = [str(step.get(k) or "") for k in ("error", "content")]
  else:
    texts = [_message_text(step, denied)]
  texts = [t for t in texts if t.strip()]
  if not texts or any(
      not _after_lead(_norm(t)) or is_cut(t) or redact(t) != t for t in texts
  ):
    return False
  if err.strip():
    return all(gives_error_alone(t, err) for t in texts)
  return all(says_error(t, ed, redact) for t in texts)


def _same_call(a: Mapping[str, Any], b: Mapping[str, Any]) -> bool:
  """Returns whether two steps can be of one call: their call numbers agree."""
  x, y = _index(a.get("call_index")), _index(b.get("call_index"))
  return x is None or y is None or x == y


def plan_errors(
    steps: Sequence[Any],
    emitted: Collection[Any] = (),
    *,
    denied: Callable[[Mapping[str, Any]], bool],
    report: Mapping[str, Any] | None = None,
    starts: Collection[Any] = (),
    keep: Collection[Any] = (),
    renumbered: bool = False,
    earlier: Mapping[Any, Any] | None = None,
    redact: Callable[[str], str] | None = None,
) -> dict[int, dict[str, Any]]:
  """Returns which steps of a batch are echoes of failed calls, by step index.

  Only a live step with an index that is not in `emitted` can be one. Its text
  must say the error alone (`gives_error_alone`), and it must be the step of a
  failed call:
    - of the hook's own report, when the report gives its error alone: its
      `stepIdx`, or the first step at its `initialNumSteps` (`first_at`), unless
      the transcript was replaced or renumbered (`renumbered`), or that step
      names another call than the report (`c`);
    - of a failed `Stop`: `stop_echo` of the batch, or, when a later hook
      writes the steps, the step that the Stop found (`echo`). Then the step's
      own text is its error, and the digest of the Stop's stays its `ed`;
    - of an earlier report that gives its error alone, at the step at which
      its call starts (`earlier`), when the step's text says the error that
      the report's digest names (`says_error`). Then the step's own text is
      its error, and the report's digest stays its `ed`;
    - of the `ERROR_MESSAGE` step right after it, when it is written as an LLM
      error, their call numbers agree, and no known call starts in between.
  A step of `keep`, which the hook may time, is never one.

  Args:
    steps: The batch, in transcript order.
    emitted: The indexes of the steps written before this batch.
    denied: Whether an `ERROR_MESSAGE` step is a denied tool call.
    report: `report_facts` or `stop_facts` of this hook, if these rows are its.
    starts: The step indexes at which known calls start (`initialNumSteps`).
    keep: The indexes of the steps that the hook may time.
    renumbered: Whether step indexes of earlier hooks may no longer hold.
    earlier: The `ed` of earlier reports, by the step at which their call
      starts.
    redact: The redaction of row text, which `earlier` needs.

  Returns:
    `{i: {"error": err}}` for each echo `i`, and `{m: {"echo": i}}` for each
    `ERROR_MESSAGE` step `m` right after echo `i` whose error `i` says alone.
    An echo of an earlier report or Stop also has `"ed"`, its digest.
  """
  emitted = {j for j in emitted if _index(j) is not None}
  starts = {j for j in starts if _index(j) is not None}
  keep = {j for j in keep if _index(j) is not None}
  live = _live(steps)
  by_index = steps_by_index(live)
  relabels: dict[int, dict[str, Any]] = {}
  pairs: dict[int, dict[str, Any]] = {}

  def relabel(i: int | None, err: str) -> None:
    if i is None or i in emitted or i in keep or i in relabels:
      return
    if i not in by_index:
      return
    text = _echo_text(by_index[i])
    if text and gives_error_alone(text, err):
      relabels[i] = {"error": err}

  err = str(report.get("err") or "") if report else ""
  if report and report.get("stop"):
    relabel(stop_echo(live, err), err)
    i = _index(report.get("echo"))
    if i in by_index:
      relabel(i, _echo_text(by_index[i]).strip())
      if i in relabels and report.get("ed"):
        relabels[i]["ed"] = report["ed"]
  elif report and err.strip():
    if report.get("er") == ERROR_ALONE and not renumbered:
      p, n = _index(report.get("p")), _index(report.get("n"))
      if p is None and n is not None:
        p = first_at(n, steps, emitted, starts - {n})
      if p in by_index and not _same_call(
          by_index[p], {"call_index": report.get("c")}
      ):
        p = None
      relabel(p, err)
  if redact is not None and not renumbered:
    for key, ed in (earlier or {}).items():
      i = _index(key)
      if i is None or i in emitted or i in keep or i in relabels:
        continue
      text = _echo_text(by_index[i]) if i in by_index else ""
      if text and says_error(text, ed, redact):
        relabels[i] = {"error": text.strip(), "ed": ed}
  for a, b in zip(live, live[1:]):
    i, m = _index(a.get("step_index")), _index(b.get("step_index"))
    msg = _message_text(b, denied)
    if (
        i is None
        or m is None
        or m in emitted
        or not msg.strip()
        or not _same_call(a, b)
        or any(i < j <= m for j in starts)
    ):
      continue
    relabel(i, msg)
    if i in relabels and gives_error_alone(_echo_text(a), msg):
      pairs[m] = {"echo": i}
  return {**relabels, **pairs}


def _digest(text: str) -> str:
  return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:16]


def error_digest(text: str, redact: Callable[[str], str]) -> str | None:
  """Returns a digest of an error that a `full` hook may keep, or None.

  It is None when the text is blank, or when redaction changes it: a text with
  a secret is never hashed. Texts that differ only in case or in the characters
  that wrap them have one digest.
  """
  if not text.strip() or redact(text) != text:
    return None
  norm = _norm(text)
  return _digest(norm) if norm else None


def reply_digest(text: str, redact: Callable[[str], str]) -> str | None:
  """Returns a digest of a reply that a `full` hook may keep, or None.

  It is None when the reply is blank, was cut short, or has a secret. Only the
  space around the reply is ignored.
  """
  text = text.strip()
  if not text or text.endswith("[TRUNCATED]") or redact(text) != text:
    return None
  return _digest(text)


def says_error(text: str, ed: Any, redact: Callable[[str], str]) -> bool:
  """Returns whether `text` says nothing but the error whose digest is `ed`.

  As `gives_error_alone`, with an `error_digest` for the error: the text is the
  error, or the error after an error lead or after a one-line label that ends
  in ":". A blank text, or one with a secret, says none. The label must end in
  the first `_LABEL_CHARS` characters, so a long text of one line with many
  ":" is hashed only a bounded number of times.
  """
  if not isinstance(ed, str) or not ed or not text.strip():
    return False
  if redact(text) != text:
    return False
  norm = _norm(text)
  if any(rest and _digest(rest) == ed for rest in {norm, _after_lead(norm)}):
    return True
  # The rest after each ":" near the start of the first line, after a label.
  first = re.split(r"[\r\n]", norm[:_LABEL_CHARS], maxsplit=1)[0]
  ends = [i + 1 for i, c in enumerate(first) if c == ":"]
  rests = (norm[i:].strip(_WRAP) for i in ends)
  return any(rest and _digest(rest) == ed for rest in rests)


def plan_error_of(
    echoes: Iterable[Any],
    steps: Sequence[Any],
    emitted: Collection[Any] = (),
    *,
    tx: str,
    denied: Callable[[Mapping[str, Any]], bool],
    redact: Callable[[str], str],
    starts: Collection[Any] = (),
) -> dict[int, dict[str, Any]]:
  """Pairs the `ERROR_MESSAGE` steps of a batch with echoes of earlier batches.

  An echo kept by `remember_echoes` gets the first step after it, in the same
  transcript, when that step is an `ERROR_MESSAGE` written as an LLM error whose
  error has the echo's digest, their call numbers agree, and no known call
  starts in between.

  Returns:
    `{m: {"error_of": event id of the echo}}` for each such step `m`.
  """
  emitted = {j for j in emitted if _index(j) is not None}
  starts = {j for j in starts if _index(j) is not None}
  by_index = steps_by_index(steps)
  out: dict[int, dict[str, Any]] = {}
  for entry in echoes:
    pi = _index(entry.get("pi")) if isinstance(entry, Mapping) else None
    if pi is None or not tx or entry.get("tx") != tx:
      continue
    m = first_at(pi + 1, steps, emitted)
    if m is None or m in emitted or m in out:
      continue
    if any(pi < j <= m for j in starts):
      continue
    if not _same_call({"call_index": entry.get("ci")}, by_index[m]):
      continue
    msg = _message_text(by_index[m], denied)
    if msg and entry.get("ed") and error_digest(msg, redact) == entry.get("ed"):
      out[m] = {"error_of": entry.get("pe")}
  return out


def remember_echoes(
    echoes: Iterable[Any],
    steps: Sequence[Any],
    overrides: Mapping[int, Mapping[str, Any]],
    written: Collection[str],
    *,
    tx: str,
    event_id: Callable[[int], str],
    redact: Callable[[str], str],
) -> list[dict[str, Any]]:
  """Returns the echoes that a `full` hook keeps for later batches.

  An echo is kept until a batch reads a later step of its transcript, since
  its message can only be the first such step. The last live step of the
  batch is added if it is an echo whose row was written and whose error has a
  digest, with its call number if it has one. That digest is the plan's `ed`
  if it has one: the digest of the report's error, which the message of the
  echo says, while the echo's own text can also have a label. At most
  `MAX_ECHOES` are kept.
  """
  live = _live(steps)
  read = [_index(s.get("step_index")) for s in live]
  top = max((i for i in read if i is not None), default=None)
  kept = [
      dict(e)
      for e in echoes
      if isinstance(e, Mapping)
      and tx
      and e.get("tx") == tx
      and _index(e.get("pi")) is not None
      and (top is None or e["pi"] >= top)
  ]
  last = read[-1] if read else None
  planned = overrides.get(last, {}) if last is not None else {}
  err = planned.get("error")
  if err is not None and event_id(last) in written:
    ed = planned.get("ed")
    if not isinstance(ed, str) or not ed:
      ed = error_digest(str(err), redact)
    if ed and tx:
      kept = [e for e in kept if e["pi"] != last]
      echo = {"pe": event_id(last), "pi": last, "tx": tx, "ed": ed}
      ci = _index(live[-1].get("call_index"))
      kept.append(echo if ci is None else {**echo, "ci": ci})
  return kept[-MAX_ECHOES:]
