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

"""Plans the LLM rows that a hook builds from a batch of transcript steps.

A hook reads the transcript in batches. `plan_rows` gives `steps_to_rows` the
complete plan of a batch: which planner steps are echoes of failed calls and
which `ERROR_MESSAGE` steps repeat them (see `llm_errors`), and which steps
are the calls of reports of earlier hooks. `Plan.commit` runs after the rows
are built. It returns the event ids of the rows that became errors, and keeps
what a later batch needs to pair a message with its echo: under `full` only,
as digests, and only within one transcript.

`remember_report` keeps an entry for each PostInvocation report in
`llm_reports`. A later step of the report's call names the report's hook row
in `attributes.fallback_event_id`, so that the call counts once. That step is:
  - the step at the report's `stepIdx`, or else the first step at its
    `initialNumSteps` (`llm_errors.first_at`), in the same transcript, while
    its step indexes hold;
  - under `full` only, for a report with neither, the step of the same turn
    that has the report's reply or says its error alone, by digest, until
    another call of the turn starts (`call_started`): a step of that call can
    have the same text. The report is taken to be of the call whose
    `PreInvocation` came last before it, so a step before the start that the
    hook knew for that call (`b`) is not that step. An `ERROR_MESSAGE` step
    that repeats an echo, of the batch or of an earlier one (`error_of`), is
    of the echo's failure, and the step at which the call of an earlier
    error alone starts is of that failure when it says the error, also for a
    report that wrote no hook row, so neither is ever that step.
A step names at most one report, and a report is named by at most one step. A
step that two reports can claim names neither, unless, under `full`, each of
them has a digest of its reply or its error alone, the step was not cut, it
has the reply or says the error of just one of them, and that one is of an
earlier hook. The hook's own report is no other report when it is that of an
entry once more: the hook gives it the event id of the entry's hook row (`e`),
and the two have the same turn and facts. Under `full`, a step that one report
claims does not name it when the step was not cut, both have a digest of a
reply, or of an error for an error alone, and the step has another reply or
does not say the error: it can be the step of a retry that starts at the same
step. A step that names another call (the `call_index` that its row confirms)
than a report's (`invocationNum`) is not of its call: two calls can start at
one step. The step's row must be of the report's kind (an error for an error
alone, else a reply), and the two must not name different models. Under
`full`, the step at which the call of an error alone starts also becomes an
error when it says that error, also for a report that wrote no hook row when
each report that claims the step is of an earlier hook and the step has
another reply or error than it (`other`). The entry of a report that wrote no
hook row claims no step.

`is_redelivery` tells when a report comes again in a later turn, so that the
hook writes no second row for it: an entry of an earlier turn in the same
transcript has the same call, model and outcome, and either the same start,
from before the start of this turn's latest call, or, under `full` only, the
same prompt and reply, where the prompt is not this turn's. Under
`metadata_only` no reply is kept, so a second attempt of the same call at the
same start that is only reported in a later turn also counts as one. Once the
hook is live, a report of a call of a dry run's turn counts as one whatever
its outcome or reply, so that no live row has its text: by its start, or,
under either mode, by its prompt.

`is_replay` tells when a report is the one of a dry run's hook row once more:
the entry of that row is of a dry run, and has the report's turn, transcript,
call, start, step, prompt, model and outcome, and, under `full`, its reply or
error. Under `metadata_only` no text is kept, so another attempt of the call
at the same start with the same outcome also counts as one.

This module is pure and uses only the standard library. It never imports
`llm_errors`, which the hook passes in, so a broken module only costs the plan.
"""

from __future__ import annotations

import hashlib
import json
from typing import (
    Any,
    Callable,
    Collection,
    Mapping,
    MutableMapping,
    NamedTuple,
    Sequence,
)

# How many reports a hook keeps for the steps of later batches.
MAX_REPORTS = 16


class Plan(NamedTuple):
  """The plan of a batch: `steps_to_rows` overrides, and what to save after."""

  overrides: dict[int, dict[str, Any]]
  commit: Callable[..., set[str]]


def _index(value: Any) -> int | None:
  if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
    return value
  return None


def _digest(text: str) -> str:
  return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:16]


def _renumbered(st: Mapping[str, Any]) -> bool:
  """Whether step indexes of earlier hooks may no longer hold in this hook."""
  return bool(
      st.get("turn_transcript_rotated") or st.get("_active_cursor_reset")
  )


def _attrs(row: Any) -> Mapping[str, Any]:
  """Returns the attributes of a row, which rows keep as JSON."""
  raw = row.get("attributes") if isinstance(row, Mapping) else None
  if isinstance(raw, str):
    try:
      raw = json.loads(raw)
    except ValueError:
      return {}
  return raw if isinstance(raw, Mapping) else {}


def _model(name: Any) -> str:
  """Returns the model that a row names, or '' if it names none."""
  name = str(name or "")
  return "" if name == "(unknown)" else name


def plan_rows(
    steps: Sequence[Any],
    st: Mapping[str, Any],
    errors: Any,
    *,
    report: Mapping[str, Any] | None,
    inv: str | None,
    keep: Collection[int],
    emitted: Collection[int] | None,
    privacy_mode: str,
    denied: Callable[[Mapping[str, Any]], bool],
    redact: Callable[[str], str],
    event_id: Callable[[int], str],
    model: str | None = None,
) -> Plan:
  """Returns the plan of the rows of `steps`.

  Args:
    steps: The batch, as `steps_to_rows` gets it. A planner step names the
      call that its row confirms (`transcript.planner_calls`) in
      `call_index`; a call that the row only infers is unknown here.
    st: The hook's state.
    errors: The `llm_errors` module.
    report: `report_facts` or `stop_facts` of this hook, or None. With `e`,
      the event id of an entry's hook row, it can be that entry's report.
    inv: The invocation id of the rows. The report of an error only makes a
      step of its own turn an error, but the step at which its call starts is
      known in any batch.
    keep: The indexes of the steps that the hook may time. They stay replies.
    emitted: The indexes of the steps written before this batch.
    privacy_mode: `full` or `metadata_only`.
    denied: Whether an `ERROR_MESSAGE` step is a denied tool call.
    redact: The redaction of row text.
    event_id: The event id of the planner row of a step index.
    model: The model that a planner row names when its step names none.
  """
  steps = list(steps)
  emitted = set(emitted or ())
  renumbered = _renumbered(st)
  own = bool(report) and inv == report.get("inv")
  n = report.get("n") if report and not report.get("stop") else None
  tx = str(st.get("transcript_path_hash") or "")[:16]
  full = privacy_mode == "full"
  saved = st.get("llm_reports")
  # The reports of earlier hooks in this transcript, while its indexes hold.
  reports = {
      j: e
      for j, e in enumerate(saved if isinstance(saved, list) else ())
      if isinstance(e, Mapping) and tx and not renumbered and e.get("tx") == tx
  }
  # Known call starts: the report's, that of the hook's latest call, and those
  # of the reports of earlier hooks.
  starts = {
      v
      for v in (
          n,
          st.get("pre_inv_step_baseline"),
          *(e.get("n") for e in reports.values()),
      )
      if _index(v) is not None
  }
  by_index = errors.steps_by_index(steps)
  rowable = {i for i in by_index if i not in emitted}

  def other_call(i: int, e: Mapping[str, Any]) -> bool:
    """Whether step `i` names another call than report `e`."""
    c, ci = _index(e.get("c")), _index(by_index[i].get("call_index"))
    return c is not None and ci is not None and c != ci

  def claim(e: Mapping[str, Any]) -> int | None:
    """Returns the step of the batch at which a report's call starts."""
    p, first = _index(e.get("p")), _index(e.get("n"))
    if p is None and first is not None:
      p = errors.first_at(first, steps, emitted, starts - {first})
    return p if p in rowable and not other_call(p, e) else None

  # Which reports claim each step: those of earlier hooks that no step took,
  # and this hook's report, which is None here.
  open_reports = {j: e for j, e in reports.items() if e.get("k") is not True}
  claims: dict[int, list[int | None]] = {}
  for j, e in open_reports.items():
    i = claim(e)
    if i is not None:
      claims.setdefault(i, []).append(j)
  same = ("c", "id", "md", "er", "ud", "n", "p", *(("o", "ed") if full else ()))

  def again(e: Mapping[str, Any]) -> bool:
    """Whether this hook's report is that of entry `e` once more, in its turn.

    The hook tells so by the event id of the entry's hook row (`e`).
    """
    return (
        bool(report and report.get("e"))
        and e.get("e") == report.get("e")
        and e.get("t") == _digest(str(report.get("inv") or ""))
        and all(e.get(k) == report.get(k) for k in same)
    )

  if report and not report.get("stop") and not renumbered:
    i = claim(report)
    if i is not None and not any(
        again(open_reports[j]) for j in claims.get(i, ())
    ):
      claims.setdefault(i, []).append(None)

  def says(i: int, e: Mapping[str, Any]) -> bool:
    """Whether step `i` has the reply of report `e`, or says its error."""
    step = by_index[i]
    if e.get("er") == errors.ERROR_ALONE:
      text = str(step.get("error") or step.get("content") or "")
      return errors.says_error(text, e.get("ed"), redact)
    if step.get("truncated_fields") or not e.get("o"):
      return False
    content = str(step.get("content") or "")
    return errors.reply_digest(content, redact) == e.get("o")

  def other(i: int, e: Mapping[str, Any]) -> bool:
    """Whether step `i`, not cut, has another reply or error than `e`.

    It has when both have a digest, and the step has another reply than the
    report's, or does not say its error alone.
    """
    step = by_index[i]
    if step.get("truncated_fields"):
      return False
    if e.get("er") == errors.ERROR_ALONE:
      text = str(step.get("error") or step.get("content") or "")
      digest = errors.error_digest(text, redact)
      return bool(e.get("ed") and digest) and not says(i, e)
    digest = errors.reply_digest(str(step.get("content") or ""), redact)
    return bool(e.get("o") and digest) and digest != e.get("o")

  def claimant(i: int, js: list[int | None]) -> int | None:
    """Returns the report of an earlier hook that step `i` is of, or None.

    It is the one report that claims the step, unless, under `full`, the step
    has another reply or error than the report (`other`). Of more, under
    `full`, it is the one whose reply or error the step has, if each has a
    digest of its own.
    """
    if len(js) == 1:
      j = js[0]
      return None if j is not None and full and other(i, open_reports[j]) else j
    if not full or by_index[i].get("truncated_fields"):
      return None
    of = {j: report if j is None else open_reports[j] for j in js}
    for e in of.values():
      if not (e and e.get("ed" if e.get("er") == errors.ERROR_ALONE else "o")):
        return None
    told = [j for j, e in of.items() if says(i, e)]
    return told[0] if len(told) == 1 else None

  at = {}
  for i, js in claims.items():
    j = claimant(i, js)
    if j is not None:
      at[i] = j
  earlier = {
      i: open_reports[j]["ed"]
      for i, j in at.items()
      if full
      and open_reports[j].get("er") == errors.ERROR_ALONE
      and open_reports[j].get("ed")
  }
  # A report that wrote no hook row claims no step, but the step that its call
  # starts at still becomes an error by the report's digest when it says the
  # report's error, and each report that claims the step is of an earlier hook
  # and has another reply or error than the step. Of two, the later one.
  for e in reports.values() if full else ():
    if e.get("e") or e.get("er") != errors.ERROR_ALONE or not e.get("ed"):
      continue
    i = claim(e)
    if i is None or not says(i, e):
      continue
    js = claims.get(i, ())
    if all(j is not None and other(i, open_reports[j]) for j in js):
      earlier[i] = e["ed"]
  overrides = errors.plan_errors(
      steps,
      emitted,
      denied=denied,
      report=report if own else None,
      starts=starts,
      keep=keep,
      renumbered=renumbered,
      earlier=earlier,
      redact=redact,
  )
  # Under `metadata_only` nothing of an error is kept, so a message of a later
  # batch is never paired with its echo; nor across a replaced transcript.
  cross = full and not renumbered and bool(tx)
  if cross:
    echoes = st.get("error_echoes")
    paired = errors.plan_error_of(
        echoes if isinstance(echoes, list) else [],
        steps,
        emitted,
        tx=tx,
        denied=denied,
        redact=redact,
        starts=starts,
    )
    for m, link in paired.items():
      overrides.setdefault(m, link)

  def fits(i: int, e: Mapping[str, Any]) -> bool:
    """Whether step `i` becomes a row of the kind, model and call of `e`."""
    if other_call(i, e):
      return False
    step = by_index[i]
    kind = errors.row_kind(step, overrides.get(i), denied)
    if kind != ("error" if e.get("er") == errors.ERROR_ALONE else "reply"):
      return False
    planner = str(step.get("type") or "").upper() == "PLANNER_RESPONSE"
    named = _model(step.get("model") or model) if planner else ""
    return not (named and e.get("md") and _digest(named) != e.get("md"))

  # A report's hook row is named by the step that its call starts at...
  links = {
      i: j
      for i, j in at.items()
      if open_reports[j].get("e") and fits(i, open_reports[j])
  }
  if full and inv:
    # ... or, for a report of this turn without either position, under `full`,
    # by the one step left that has its reply or says its error.
    turn = _digest(str(inv))
    loose = [
        j
        for j, e in open_reports.items()
        if e.get("e")
        and e.get("t") == turn
        and e.get("nc") is not True
        and _index(e.get("n")) is None
        and _index(e.get("p")) is None
    ]
    # A message that repeats an echo, of the batch or of an earlier one, is of
    # the echo's failure, and the step at which the call of an earlier report
    # starts is that report's when it says the report's error (`earlier`),
    # also when the report wrote no hook row. Nor is a step before the start
    # that the hook knew for the call of a report (`b`) that report's.
    pairs = [
        (i, j)
        for i in sorted(rowable - set(claims) - set(earlier))
        if not overrides.get(i, {}).keys() & {"echo", "error_of"}
        for j in loose
        if i >= (_index(open_reports[j].get("b")) or 0)
        and fits(i, open_reports[j])
        and says(i, open_reports[j])
    ]
    # A step and a report that are each in just one pair go together.
    per_step: dict[int, int] = {}
    per_report: dict[int, int] = {}
    for i, j in pairs:
      per_step[i] = per_step.get(i, 0) + 1
      per_report[j] = per_report.get(j, 0) + 1
    for i, j in pairs:
      if per_step[i] == per_report[j] == 1:
        links[i] = j
  for i, j in links.items():
    overrides[i] = {
        **overrides.get(i, {}),
        "fallback_event_id": open_reports[j]["e"],
    }

  def commit(
      state: MutableMapping[str, Any],
      rows: Sequence[Mapping[str, Any]],
      done: int | None = None,
  ) -> set[str]:
    """Saves the echoes for later batches; returns the ids of new error rows.

    A report is taken by a step whose row names its hook row, or whose row
    became an error by its digest. With `done`, only that many steps of the
    batch were written: a later batch has the rest.
    """
    written = {
        str(r.get("event_id") or "") for r in rows if isinstance(r, Mapping)
    }
    named = {str(_attrs(r).get("fallback_event_id") or "") for r in rows}
    saved = state.get("error_echoes")
    kept = (
        errors.remember_echoes(
            saved if isinstance(saved, list) else [],
            steps[:done],
            overrides,
            written,
            tx=tx,
            event_id=event_id,
            redact=redact,
        )
        if cross
        else []
    )
    if kept:
      state["error_echoes"] = kept
    else:
      state.pop("error_echoes", None)
    errs = {event_id(i) for i, o in overrides.items() if "error" in o}
    errs &= written
    taken = {j for j in links.values() if open_reports[j]["e"] in named}
    taken.update(
        j for i, j in at.items() if i in earlier and event_id(i) in errs
    )
    entries = state.get("llm_reports")
    for j, entry in enumerate(entries if isinstance(entries, list) else ()):
      if not isinstance(entry, MutableMapping):
        continue
      if j in taken and all(
          entry.get(k) == open_reports[j].get(k) for k in ("t", "e")
      ):
        entry["k"] = True
      if renumbered:
        entry.pop("n", None)
        entry.pop("p", None)
        entry.pop("b", None)
    return errs

  return Plan(overrides, commit)


def call_started(st: MutableMapping[str, Any], inv: str | None) -> None:
  """Marks the reports of turn `inv` when another call of the turn starts.

  A step of the new call can have the reply or the error of an earlier one,
  so from then on a marked report (`nc`) takes no step by digest.
  """
  saved = st.get("llm_reports")
  turn = _digest(str(inv or ""))
  for entry in saved if inv and isinstance(saved, list) else ():
    if isinstance(entry, MutableMapping) and entry.get("t") == turn:
      entry["nc"] = True


def is_redelivery(
    st: Mapping[str, Any],
    report: Any,
    *,
    privacy_mode: str,
    dry_run: bool = False,
) -> bool:
  """Returns whether a PostInvocation report comes again from an earlier turn.

  It does when an entry of an earlier turn in the same transcript has the
  same `id`, `md` and `er` as the report (a field that only one of them has
  counts as different), and either:
    - the same `n`, which is below the start of this turn's latest call, in
      step indexes that still hold; the same `ud` when both have one; and,
      under `full`, the same `o` and `ed`; or
    - under `full` only, for a report without `n`: the same `ud` and `o`,
      which the report has, when this turn's prompt is known and another.
  Once the hook is live (not `dry_run`), the entry of a dry run (`dr`) needs
  no `er` of the report, nor its `o` and `ed`, and for a report without `n`
  the second rule holds under either privacy mode: a call of that turn keeps
  its text out of live rows whatever its outcome.
  """
  if not isinstance(report, Mapping) or report.get("stop"):
    return False
  tx = str(st.get("transcript_path_hash") or "")[:16]
  saved = st.get("llm_reports")
  if not tx or not isinstance(saved, list):
    return False
  full = privacy_mode == "full"
  turn = _digest(str(report.get("inv") or ""))
  n, start = _index(report.get("n")), _index(st.get("pre_inv_step_baseline"))
  ud, ours = report.get("ud"), str(st.get("turn_user_hash") or "")
  # A start from before this turn's latest call, in indexes that still hold.
  earlier = n is not None and start is not None and n < start
  earlier = earlier and not _renumbered(st)

  def same(e: Mapping[str, Any], *keys: str) -> bool:
    return all(e.get(k) == report.get(k) for k in keys)

  for e in saved:
    if not isinstance(e, Mapping) or e.get("tx") != tx or e.get("t") == turn:
      continue
    held = e.get("dr") is True and not dry_run
    if not same(e, "id", "md") or not (held or same(e, "er")):
      continue
    if n is not None:
      if (
          earlier
          and _index(e.get("n")) == n
          and not (ud and e.get("ud") and e.get("ud") != ud)
          and (held or not full or same(e, "o", "ed"))
      ):
        return True
    elif ud and ours and ud != ours and same(e, "ud"):
      if held or (full and report.get("o") and same(e, "o")):
        return True
  return False


def is_replay(
    st: Mapping[str, Any],
    report: Any,
    event_id: str,
    *,
    privacy_mode: str,
) -> bool:
  """Returns whether a report is the one of a dry run's hook row once more.

  It is when the entry of hook row `event_id` in the same transcript is of a
  dry run (`dr`) and of the report's turn, and has the same `c`, `id`, `md`,
  `er`, `ud`, `n` and `p` as the report (a field that only one of them has
  counts as different), and, under `full`, the same `o` and `ed`.
  """
  if not isinstance(report, Mapping) or report.get("stop") or not event_id:
    return False
  tx = str(st.get("transcript_path_hash") or "")[:16]
  saved = st.get("llm_reports")
  if not tx or not isinstance(saved, list):
    return False
  keys = ("c", "id", "md", "er", "ud", "n", "p")
  keys += ("o", "ed") if privacy_mode == "full" else ()
  turn = _digest(str(report.get("inv") or ""))
  return any(
      isinstance(e, Mapping)
      and e.get("e") == event_id
      and e.get("tx") == tx
      and e.get("t") == turn
      and e.get("dr") is True
      and all(e.get(k) == report.get(k) for k in keys)
      for e in saved
  )


def remember_report(
    st: MutableMapping[str, Any],
    report: Mapping[str, Any] | None,
    rows: Sequence[Any],
    *,
    privacy_mode: str,
    transcript: str = "",
    dry_run: bool = False,
) -> None:
  """Keeps the report of a PostInvocation hook for the steps of later batches.

  Its entry in `llm_reports` has digests of its turn (`t`) and transcript
  (`tx`), its outcome (`er`), and, while the transcript's step indexes hold,
  where its call starts (`n`, `p`). From the report, it has its call number
  (`c`), the digests of its call (`id`), prompt (`ud`) and model (`md`), and
  only `full` keeps that of its reply (`o`) or of its error alone (`ed`).
  When the hook wrote one hook row, it has that row's event id (`e`), and its
  turn is that row's. Such an entry of a report with neither `n` nor `p` also
  has the start that the hook knows for its latest call, if above 0 and while
  the step indexes hold (`b`, from `pre_inv_step_baseline`): the report is
  taken to be of that call, so no step before that start is the report's.
  The entry of a report that wrote the same hook row is replaced, and this
  one is taken (`k`) or marked (`nc`) if that one was. Without such a row, no
  step can name the report, so its entry is taken from the start. It still
  tells when the report comes again (`is_redelivery`), and its `n` is a known
  call start, which parts an echo from a message. Under `full`, the step at
  which its call starts, by `n` or `p`, still becomes an error by the
  report's digest when the step says the report's error alone, unless the
  hook's own report or another that claims the step can be the step's (see
  `plan_rows`); then no report without either position takes that step.
  A report that comes again and wrote no row is not kept. Nor is a report of
  another transcript than the hook's, when the hook knows it (`transcript`,
  the hash of its path). The entry of a report of a dry run (`dry_run`) has
  `dr`. At most `MAX_REPORTS` are kept.
  """
  if not isinstance(report, Mapping) or report.get("stop"):
    return
  tx = str(st.get("transcript_path_hash") or "")[:16]
  er = report.get("er")
  if not tx or isinstance(er, bool) or er not in (0, 1, 2):
    return
  if transcript and str(transcript)[:16] != tx:
    return
  renumbered = _renumbered(st)
  entry: dict[str, Any] = {
      "t": _digest(str(report.get("inv") or "")),
      "tx": tx,
      "er": er,
  }
  if dry_run:
    entry["dr"] = True
  for key in ("n", "p") if not renumbered else ():
    if _index(report.get(key)) is not None:
      entry[key] = report[key]
  if _index(report.get("c")) is not None:
    entry["c"] = report["c"]  # A call number holds when step indexes do not.
  hooks = [
      r
      for r in rows
      if isinstance(r, Mapping)
      and r.get("event_type") in ("LLM_RESPONSE", "LLM_ERROR")
      and _attrs(r).get("source") == "hook"
      and "step_type" not in _attrs(r)
  ]
  texts = ("o", "ed") if privacy_mode == "full" else ()
  for key in ("id", "ud", "md", *texts):
    if isinstance(report.get(key), str) and report[key]:
      entry[key] = report[key]
  one = hooks[0] if len(hooks) == 1 else {}
  if one.get("invocation_id"):
    entry["t"] = _digest(str(one["invocation_id"]))
  if one.get("event_id"):
    entry["e"] = str(one["event_id"])
    start = _index(st.get("pre_inv_step_baseline"))
    if start and not renumbered and not entry.keys() & {"n", "p"}:
      entry["b"] = start
  elif is_redelivery(st, report, privacy_mode=privacy_mode, dry_run=dry_run):
    return
  else:
    entry["k"] = True
  saved = st.get("llm_reports")
  kept = [
      dict(x)
      for x in (saved if isinstance(saved, list) else ())
      if isinstance(x, Mapping)
  ]
  for old in kept if renumbered else ():
    old.pop("n", None)
    old.pop("p", None)
    old.pop("b", None)
  if "e" in entry:
    for key in ("k", "nc"):
      if any(x.get("e") == entry["e"] and x.get(key) is True for x in kept):
        entry[key] = True
    kept = [x for x in kept if x.get("e") != entry["e"]]
  st["llm_reports"] = [*kept, entry][-MAX_REPORTS:]
