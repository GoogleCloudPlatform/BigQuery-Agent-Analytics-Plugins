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

"""Tests for the LLM rows of failed model calls, and for what their state keeps.

A report that gives its error alone writes an `LLM_ERROR` hook row, and so does
a planner step that only says the error of its failed call, an echo. A failed
attempt and its retry never share a row. Once the privacy mode is metadata_only,
no digest of a reply's text or of an error is kept. A step of a reported call
that a later batch reads names the call's hook row, so that the call counts once.

An import has no hooks, so a reply's row there takes only the time that its
step gives.

A retry, or an error message of an earlier turn that comes late, leaves a reply
untimed unless the hooks can show which attempt it is of. Each of those tests
says why its replies have no time. When hooks are lost, they can show the wrong
attempt; the README lists this and the other known limits, each with the tests
that show it.
"""

from __future__ import annotations

import ast
import copy
import functools
import json
from pathlib import Path
import re
import sys
import tempfile
from typing import Any, Callable
import unittest
from unittest import mock

_TESTS_DIR = str(Path(__file__).resolve().parent)
if _TESTS_DIR not in sys.path:
  sys.path.insert(0, _TESTS_DIR)

import test_llm_latency as latency_tests  # noqa: E402  (it puts scripts/ on the path)

import config  # noqa: E402
import hook_entrypoint  # noqa: E402
import llm_errors  # noqa: E402
import llm_links  # noqa: E402
import llm_timing  # noqa: E402
import state  # noqa: E402
import transcript  # noqa: E402

PRO = latency_tests.PRO
ERR = "stream reset"
TEXT = f"API Error: {ERR}"  # What the echo of a failed call says.
_MODES = ("full", "metadata_only")


def _hook_rows(c: latency_tests._Conversation) -> list[tuple[Any, ...]]:
  """Returns (type, status, error_message, event id) of each hook LLM row."""
  return [
      (r["event_type"], r["status"], r["error_message"], r["event_id"])
      for r in c.rows
      if r["event_type"] in ("LLM_RESPONSE", "LLM_ERROR")
      and json.loads(str(r["attributes"])).get("source") == "hook"
  ]


def _shape(c: latency_tests._Conversation) -> tuple[str, str]:
  """Returns the LLM rows and the turn that the state is in, in short.

  Each row is its invocation's number, h (hook) or s (step), and a letter per
  event id. The turn is its invocation's number, with "*" while it runs.
  """
  ids: dict[object, str] = {}
  rows = []
  for r in c.rows:
    if r["event_type"] not in ("LLM_RESPONSE", "LLM_ERROR"):
      continue
    writer = "h" if json.loads(str(r["attributes"])).get("source") == "hook" else "s"
    letter = ids.setdefault(r["event_id"], "ABCDEFGH"[len(ids)])
    rows.append(f"{str(r['invocation_id'])[-1]}{writer}{letter}")
  st = c.state()
  return " ".join(rows), f"{str(st.get('invocation_id'))[-1]}{'*' if st.get('turn_active') else ''}"


def _keys(value: Any) -> set[str]:
  """Returns every key of every dict in `value`."""
  if isinstance(value, dict):
    return set(value).union(*(_keys(v) for v in value.values()))
  if isinstance(value, list):
    return set().union(*(_keys(v) for v in value))
  return set()


def _attrs(row: dict[str, Any]) -> dict[str, Any]:
  return json.loads(str(row["attributes"]))


def _step_rows(rows: list[dict[str, Any]]) -> dict[int, dict[str, Any]]:
  """Returns the LLM rows of transcript steps, by step index."""
  return {
      _attrs(r)["step_index"]: r
      for r in rows
      if r["event_type"] in ("LLM_RESPONSE", "LLM_ERROR") and _attrs(r).get("source") != "hook"
  }


def _cfg(privacy: str) -> config.ResolvedConfig:
  return config.ResolvedConfig(
      enabled=True,
      agy_project="lat-proj",
      gcp_project="gcp-lat",
      dataset="agent_analytics",
      user_id="dev",
      privacy_mode=privacy,
  )


def _imported(c: latency_tests._Conversation) -> list[dict[str, Any]]:
  """Returns the rows that an import of the conversation's transcript writes."""
  steps, _, _ = transcript.iter_transcript_steps(c.tx, offset=0, max_bytes=0)
  return transcript.steps_to_rows(steps, _cfg(c.privacy), "conv", writer_mode="import")


def _view_steps(rows: list[dict[str, Any]]) -> list[tuple[Any, Any]]:
  """Returns (type, step index) of the dedup view's model call rows."""
  view = latency_tests.sql_tests._eval_dedup_in_sqlite(rows)
  found = [(r["event_type"], r["step_index"]) for r in view if r["event_type"] in ("LLM_RESPONSE", "LLM_ERROR")]
  return sorted(found, key=lambda t: (str(t[0]), -1 if t[1] is None else t[1]))


def _errors_log(c: latency_tests._Conversation) -> str:
  path = c.root / "state" / "errors.log"
  return path.read_text(encoding="utf-8") if path.exists() else ""


# Sequences whose first report can fail (`first`), and its next one (`again`).


def _retry_of_call_1(c, first, again, *, pre=None, post=None):
  """A retry of call 1 in its turn. `pre` names the hooks' calls, and `post` the attempts."""
  pre, post = pre or {}, post or {}
  c.user(0, "Q1")
  c.pre(100, 0, n=1, **pre)
  c.reply(1, "Run", tool_calls=latency_tests._RUN)
  c.post(300, 0, "Run", n=1, **pre)
  c.tool(400, 900, 2)
  c.pre(1_000, 1, n=3, **pre)
  c.post(1_300, 1, "Here it is.", n=3, **post, **first)
  c.pre(1_700, 1, n=3, **pre)
  c.post(2_200, 1, "Here it is.", n=3, **post, **again)
  c.stop(2_300)


def _retry_of_another_type(c, said, reply, **failed):
  """Call 1's first attempt says `said` and fails before any step; its retry writes step 3, `reply`, which can fail too."""
  c.user(0, "Q1")
  c.pre(100, 0, n=1)
  c.reply(1, "Run", tool_calls=latency_tests._RUN)
  c.post(300, 0, "Run", n=1)
  c.tool(400, 900, 2)
  c.pre(1_000, 1, n=3)
  c.post(1_300, 1, said, n=3, error=ERR)
  c.pre(1_700, 1, n=3)
  c.reply(3, reply, 1, **({"status": "ERROR", "error": failed["error"]} if failed else {}))
  c.post(2_200, 1, reply, n=3, **failed)
  c.stop(2_300)


def _late_report_and_retry(c, first, again, *, retry_call=0):
  """After a Stop with no steps, a report of call 0 and then its retry."""
  c.pre(1_000, None, user="q1", executionId="exec-1")
  c.stop(1_100, executionId="exec-1", finalModelOutput="Done", modelName=PRO)
  c.post(1_300, 0, "Done", executionId="exec-1", **first)
  c.post(1_500, retry_call, "Done", executionId="exec-1", **again)


def _late_unnamed_reports(c, first, again):
  """After a Stop with no steps, two reports that name no call."""
  c.pre(1_000, None, user="q1")
  c.stop(1_100, modelName=PRO)
  c.post(1_300, None, "Answer 1", **first)
  c.post(1_500, None, "Answer 1", **again)


def _report_again_after_stop(c, first, again, *, next_prompt=False):
  """A report, then the same report after the Stop."""
  c.user(0, "Q1")
  c.pre(1_000, 0, n=1, executionId="e1")
  c.post(1_300, 0, "Done", n=1, executionId="e1", **first)
  c.stop(1_400)
  if next_prompt:
    c.user(2, "Q2")
  c.post(2_000, 0, "Done", n=1, executionId="e1", **again)


def _retry_after_stop(c, first, again, *, execution=True, step=False, go_on=False, other_execution=False, **usage):
  """A report of call 0, a Stop, and the call's next report, with no PreInvocation before it.

  `first` and `again` are the (text, fields) of the two reports. Both can name
  step 1, where the call starts, which is never written; the Stop can let the
  turn go on. The next report can name another execution.
  """
  e1 = {"executionId": "e1"} if execution else {}
  e2 = {"executionId": "e2"} if other_execution else e1
  at = {"stepIdx": 1} if step else {}
  c.user(0, "Q1")
  c.pre(1_000, 0, n=1, **e1)
  c.post(1_300, 0, first[0], n=1, **at, **e1, **usage, **first[1])
  if go_on:
    _continue(c, 1_400)
  else:
    c.stop(1_400)
  c.post(2_000, 0, again[0], n=1, **at, **e2, **usage, **again[1])


def _delayed_report_in_next_turn(c, first, again, *, n=1):
  """A report of turn 1 again while turn 2 runs."""
  c.user(0, "Q1")
  c.pre(1_000, 0, n=1, executionId="e1")
  c.post(1_300, 0, "Done", n=1, executionId="e1", **first)
  c.stop(1_400)
  c.user(2, "Q2")
  c.pre(2_000, 0, n=3, user="Q2", executionId="e2")
  c.post(2_100, 0, "Done", n=n, executionId="e1", **again)
  c.post(2_400, 0, "Second", n=3, executionId="e2")
  c.stop(2_500, 2)


_SAME = (("both succeed", {}, {}), ("both fail", {"error": ERR}, {"error": ERR}))
_FAILED = {"error": ERR}


# Turns with an echo. Its step and the import's copy of it are made at one time.


def _echo_named_by_its_report(c):
  """The report of the failed call names its echo by stepIdx."""
  c.user(0, "Q1", at=900)
  c.pre(1_000, 0, n=1)
  c.reply(1, TEXT, at=1_200)
  c.post(1_300, 0, n=1, stepIdx=1, error=ERR)
  c.stop(1_400)


def _echo_after_quiet_steps(c):
  """The echo is the first step at the report's initialNumSteps that becomes a row."""
  c.user(0, "Q1", at=900)
  c.pre(1_000, 0, n=1)
  c.step(1, "CHECKPOINT")
  c.step(2, "EPHEMERAL_MESSAGE")
  c.reply(3, TEXT, at=1_200)
  c.post(1_300, 0, n=1, error=ERR)
  c.stop(1_400)


def _echo_of_a_failed_stop(c):
  """The echo comes after the report, and the Stop fails with its error."""
  c.user(0, "Q1", at=900)
  c.pre(1_000, 0, n=1)
  c.post(1_300, 0, n=1, error=ERR)
  c.reply(1, TEXT, at=1_350)
  c.stop(1_400, error=ERR)


def _echo_and_its_message(c):
  """No report; the ERROR_MESSAGE step right after the echo gives its error."""
  c.user(0, "Q1", at=900)
  c.pre(1_000, 0, n=1)
  c.reply(1, TEXT, at=1_200)
  c.step(2, "ERROR_MESSAGE", at=1_200, error=ERR)
  c.stop(1_400)


_ECHOES = {
    "named by its report": (_echo_named_by_its_report, 1),
    "after quiet steps": (_echo_after_quiet_steps, 3),
    "of a failed Stop": (_echo_of_a_failed_stop, 1),
    "with its message": (_echo_and_its_message, 1),
}
# A report gives the error of these. The step of a failed Stop's echo is dated
# after its report, so that echo has no time.
_TIMED_ECHOES = ("named by its report", "after quiet steps")


class TestFailedReportRows(latency_tests._LatencyTestCase):
  """The hook row of a failed call's report."""

  def _one_call(self, privacy: str, text: str | None, **report: object) -> latency_tests._Conversation:
    c = self.conv(privacy)
    c.user(0, "Q1")
    c.pre(1_000, 0, n=1)
    c.post(1_300, 0, text, n=1, **report)
    c.stop(1_400)
    return c

  def test_only_a_report_that_gives_its_error_alone_writes_an_error_row(self) -> None:
    """Its error is the row's error_message, kept as any error message is.

    A reply that is cut short, or that says more, stays a reply. A report with
    an error and nothing else still writes no row.
    """
    for text, report, is_error in (
        (None, {"error": ERR}, None),
        ("stream reset", {"error": ERR}, True),
        ("Request failed: stream reset", {"error": ERR}, True),
        ("API Error: stream reset", {"error": ERR}, True),
        ("Here is the first part", {"error": ERR}, False),
        ("stream reset", {"error": ERR, "modelOutputTruncated": True}, False),
        ("Here it is.", {"error": "  "}, False),
        ("Here it is.", {}, False),
    ):
      for privacy in _MODES:
        with self.subTest(text=text, report=report, privacy=privacy):
          c = self._one_call(privacy, text, **report)
          if is_error is None:
            self.assertEqual((c.llm(), c.view()), ([], []))
            continue
          message = None
          if is_error:
            message = ERR if privacy == "full" else f"[REDACTED: {len(ERR)} bytes]"
          want = ("LLM_ERROR", "ERROR") if is_error else ("LLM_RESPONSE", "OK")
          self.assertEqual([r[:3] for r in _hook_rows(c)], [(*want, message)])
          self.assertEqual([t for t, _ in c.view()], [want[0][4:]])

  def test_thinking_is_no_reply(self) -> None:
    """A report with thinking and an error gives its error alone; its row keeps the thinking."""
    for privacy, thought in (("full", {"thinking": "Thinking it over."}), ("metadata_only", {"thinking_bytes": 17})):
      with self.subTest(privacy=privacy):
        c = self._one_call(privacy, None, error=ERR, modelThinking="Thinking it over.")
        self.assertEqual([r[:2] for r in _hook_rows(c)], [("LLM_ERROR", "ERROR")])
        row = next(r for r in c.rows if r["event_type"] == "LLM_ERROR")
        self.assertLessEqual(thought.items(), json.loads(str(row["content"])).items())

  def test_secret_in_an_error_is_redacted_and_never_saved(self) -> None:
    secret = "password=example_1 rejected"
    for privacy in _MODES:
      with self.subTest(privacy=privacy):
        c = self._one_call(privacy, secret, error=secret)
        self.assertEqual([r[:2] for r in _hook_rows(c)], [("LLM_ERROR", "ERROR")])
        self.assertNotIn("example_1", json.dumps(c.rows))
        if privacy == "full":
          self.assertEqual(_hook_rows(c)[0][2], "password=[REDACTED] rejected")
        for path in (c.root / "state").iterdir():
          if path.is_file():
            self.assertNotIn("example_1", path.read_text(encoding="utf-8"), path.name)

  def test_error_of_only_wrapping_characters_is_given_alone_by_a_blank_reply(self) -> None:
    """An error like "{}" is the error_message of the hook row, or of its echo.

    The echo has no time, as such an error cannot be compared: "[]" gives it too.
    A reply that says more stays a reply.
    """
    for text, report, is_error in (
        ("{}", {"error": "{}"}, True),
        ("[]", {"error": "{}"}, True),
        ("...", {"error": "..."}, True),
        (None, {"error": "{}", "modelThinking": "Hmm"}, True),
        ("x", {"error": "..."}, False),
        ("Request failed: {}", {"error": "{}"}, False),
    ):
      for privacy in _MODES:
        with self.subTest(text=text, report=report, privacy=privacy):
          c = self._one_call(privacy, text, **report)
          error = str(report["error"])
          message = None
          if is_error:
            message = error if privacy == "full" else f"[REDACTED: {len(error)} bytes]"
          want = ("LLM_ERROR", "ERROR") if is_error else ("LLM_RESPONSE", "OK")
          self.assertEqual([r[:3] for r in _hook_rows(c)], [(*want, message)])
          self.assertEqual([t for t, _ in c.view()], [want[0][4:]])
    for step in ("{}", "[]"):
      for privacy in _MODES:
        with self.subTest("an echo", step=step, privacy=privacy):
          c = self.conv(privacy)
          c.user(0, "Q1", at=900)
          c.pre(1_000, 0, n=1)
          c.reply(1, step, at=1_200)
          c.post(1_300, 0, n=1, stepIdx=1, error="{}")
          c.stop(1_400)
          row = _step_rows(c.rows)[1]
          message = "{}" if privacy == "full" else "[REDACTED: 2 bytes]"
          self.assertEqual((row["event_type"], row["status"], row["error_message"]), ("LLM_ERROR", "ERROR", message))
          self.assertEqual(c.view(), [("ERROR", None)])

  def test_reply_of_only_wrapping_characters_is_a_reply(self) -> None:
    """A report with an error and a reply like the empty JSON result "[]" or "{}" writes an `LLM_RESPONSE`.

    Only a blank reply, or a label without more, gives the error alone. Before,
    a reply of only such characters was taken for a blank one.
    """
    for text, is_error in (("[]", False), ("{}", False), ("{\n}", False), ("...", False), ("Error: []", True), ("[Error]", True)):
      for privacy in _MODES:
        with self.subTest(text=text, privacy=privacy):
          c = self._one_call(privacy, text, error=ERR)
          message = None
          if is_error:
            message = ERR if privacy == "full" else f"[REDACTED: {len(ERR)} bytes]"
          want = ("LLM_ERROR", "ERROR") if is_error else ("LLM_RESPONSE", "OK")
          self.assertEqual([r[:3] for r in _hook_rows(c)], [(*want, message)])
          self.assertEqual([t for t, _ in c.view()], [want[0][4:]])

  def test_empty_json_reply_and_a_later_failed_call_count_one_reply_and_one_error(self) -> None:
    """Call 0 replies "[]", call 1 fails, and the Stop that reads both steps fails with call 1's error.

    The step "[]" is call 0's reply, and the message of call 1's error is its
    error, whether call 0's report gives the reply or not, and call 1's has
    thinking or not. Before, the step "[]" said the Stop's error, so the view
    counted two errors and no reply, and Sample Queries 5 and 7 three errors.
    """
    for said in (True, False):
      for thought in ({}, {"modelThinking": "Hmm"}):
        for privacy in _MODES:
          with self.subTest(said=said, thought=thought, privacy=privacy):
            c = self.conv(privacy)
            c.user(0, "Q1")
            c.pre(1_000, 0, n=1)
            c.post(1_300, 0, "[]" if said else None, n=1)
            c.pre(1_500, 1, n=2)
            c.post(1_800, 1, None, n=2, error=ERR, **thought)
            c.reply(1, "[]")
            c.error(2, ERR)
            c.stop(2_000, error=ERR)
            self.assertEqual(_view_steps(c.rows), [("LLM_ERROR", 2), ("LLM_RESPONSE", 1)])
            (turn,) = latency_tests.sql_tests._eval_sample_query_rows(5, c.rows)
            (day,) = latency_tests.sql_tests._eval_sample_query_rows(7, c.rows)
            self.assertEqual((turn["llm_calls"], turn["error_rows"], day["error_rows"]), (1, 2, 2))


class TestAttemptOutcomes(latency_tests._LatencyTestCase):
  """An attempt only takes the event id of an attempt with its outcome."""

  def _check(self, cases: dict[str, tuple[Callable[..., None], dict[str, tuple[str, str, str]]]]) -> None:
    for name, (scenario, modes) in cases.items():
      for privacy, (turn, same, failed) in modes.items():
        for variant, first, again in (*_SAME, ("first fails", _FAILED, {})):
          with self.subTest(name, privacy=privacy, variant=variant):
            c = self.conv(privacy)
            scenario(c, first, again)
            self.assertEqual(_shape(c), (failed if variant == "first fails" else same, turn))

  def test_failed_attempt_and_retry_keep_separate_ids(self) -> None:
    """Whatever names them, and with or without a step after them, they are two rows, as when their replies differ.

    A PreInvocation of call 0 starts a new invocation, so the retry is in the
    second one. A step of the retry takes the place of its hook row.
    """
    for privacy in _MODES:
      for first, first_type in (("Here it is.", "LLM_RESPONSE"), ("API Error: stream reset", "LLM_ERROR"), ("Here", "LLM_RESPONSE")):
        for name, named in (("execution", {"executionId": "e1"}), ("step index", {"stepIdx": 1}), ("nothing", {})):
          for with_step in (False, True) if name == "step index" else (False,):
            with self.subTest(privacy=privacy, first=first, named=name, with_step=with_step):
              c = self.conv(privacy)
              on_pre = {"executionId": "e1"} if name == "execution" else {}
              c.user(0, "Q1")
              c.pre(1_000, 0, n=1, **on_pre)
              c.post(1_300, 0, first, n=1, error=ERR, **named)
              c.pre(1_700, 0, n=1, **on_pre)
              c.post(2_200, 0, "Here it is.", n=1, **named)
              if with_step:
                c.reply(1, "Here it is.", model=PRO)
              c.stop(2_300)
              self.assertEqual(_shape(c), ("1hA 2hB 2sC" if with_step else "1hA 2hB", "2"))
              self.assertEqual([r[0] for r in _hook_rows(c)], [first_type, "LLM_RESPONSE"])
              view = [r for r in latency_tests.sql_tests._eval_views_in_sqlite(c.rows)["dedup"] if r["event_type"] in ("LLM_RESPONSE", "LLM_ERROR")]
              view.sort(key=lambda r: str(r["timestamp"]))
              self.assertEqual([(r["event_type"], r["model"]) for r in view], [(first_type, PRO), ("LLM_RESPONSE", PRO)])

  def test_failed_attempt_and_retry_keep_separate_ids_after_a_lost_state(self) -> None:
    """Without the state of the attempt, the retry's row has the same key, and only its type sets it apart."""
    for privacy in _MODES:
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.post(1_300, 0, "API Error: stream reset", n=1, error=ERR)
        c.state_path().unlink()
        c.pre(1_700, 0, n=1)
        c.post(2_200, 0, "Here it is.", n=1)
        c.stop(2_300)
        self.assertEqual(_shape(c), ("1hA 1hB", "1"))
        self.assertEqual([r[0] for r in _hook_rows(c)], ["LLM_ERROR", "LLM_RESPONSE"])

  def test_retry_in_its_turn_after_a_failed_attempt_is_a_row_of_its_own(self) -> None:
    """With the same outcome, an attempt repeats the row of the one before it, as before."""
    turn = {m: ("1", "1sA 1hB 1hB", "1sA 1hB 1hC") for m in _MODES}
    late = {m: ("1", "1hA 1hA", "1hA 1hB") for m in _MODES}
    e1 = {"executionId": "e1"}
    self._check({
        "an execution": (lambda c, f, a: _retry_of_call_1(c, f, a, pre=e1, post=e1), turn),
        "a step index": (lambda c, f, a: _retry_of_call_1(c, f, a, post={"stepIdx": 3}), turn),
        "nothing": (_retry_of_call_1, turn),
        "after Stop": (_late_report_and_retry, late),
    })

  def test_late_report_after_stop_needs_the_outcome_of_the_row_it_repeats(self) -> None:
    """Only `full` can tell these reports by their text; metadata_only gives each a row, as before."""
    modes = {"full": ("1", "1hA 1hA", "1hA 1hB"), "metadata_only": ("1", "1hA 1hB", "1hA 1hB")}
    self._check({
        "a retry that names no call": (lambda c, f, a: _late_report_and_retry(c, f, a, retry_call=None), modes),
        "reports that name nothing": (_late_unnamed_reports, modes),
    })

  def test_repeated_report_with_another_outcome_starts_no_turn(self) -> None:
    """A report of a call of the turn before, with another outcome, starts no turn of its own.

    After the Stop, it is the call's retry, with a row of its own in that turn
    (see test_retry_after_stop_with_another_outcome_is_a_row_of_its_turn). In
    turn 2, and after the next prompt under full, it is still dropped, whatever
    its outcome, as when its reply differs: those matches also say which turn a
    report is of. With the same outcome and its step count, it comes again (see
    TestRedeliveredReports) and writes no row at all.
    """
    again = {m: ("1", "1hA 1hA", "1hA 1hB") for m in _MODES}
    nxt = {m: ("2", "1hA 1hA 2hB", "1hA 2hB") for m in _MODES}
    self._check({
        "after Stop": (_report_again_after_stop, again),
        "after the next prompt": (lambda c, f, a: _report_again_after_stop(c, f, a, next_prompt=True), {"full": ("1", "1hA", "1hA")}),
        "in the next turn": (_delayed_report_in_next_turn, {m: ("2", "1hA 2hB", "1hA 2hB") for m in _MODES}),
        "in the next turn, no step count": (lambda c, f, a: _delayed_report_in_next_turn(c, f, a, n=None), nxt),
    })

  def test_retry_after_stop_with_another_outcome_is_a_row_of_its_turn(self) -> None:
    """After the Stop, a report of the call with another outcome than its row is a row of its own in that turn.

    So it is when both reports name the step where the call starts, also with
    replies that differ; when their replies have one size, under metadata_only;
    and when the text of an error alone is the reply's. The view keeps both
    rows. As before, a report that nothing ties to the stopped turn starts a
    turn of its own: under full, a reply of another text, and under
    metadata_only one of another size, that names no step.
    """
    failed, long_reply = ("API Error: 503", {"error": "503"}), ("A much longer real reply after retry!", {})
    own, apart = ("1hA 1hB", "1"), ("1hA 2hB", "2*")
    cases = {
        "a step index": ((failed, long_reply), {"step": True}, {m: own for m in _MODES}),
        "a step index, no execution": ((failed, long_reply), {"step": True, "execution": False}, {m: own for m in _MODES}),
        "one size": (
            (("API Error: stream reset", _FAILED), ("Twenty-three byte reply", {})),
            {"inputTokens": 100},
            {"metadata_only": own, "full": apart},
        ),
        "the reply's text": ((("stream reset", _FAILED), ("stream reset", {})), {}, {m: own for m in _MODES}),
        "another size": ((failed, long_reply), {}, {m: apart for m in _MODES}),
    }
    for name, (pair, kwargs, shapes) in cases.items():
      for privacy, shape in shapes.items():
        for go_on in (False, True):
          for order, (first, again) in (("first fails", pair), ("second fails", pair[::-1])):
            with self.subTest(name, privacy=privacy, go_on=go_on, order=order):
              c = self.conv(privacy)
              _retry_after_stop(c, first, again, go_on=go_on, **kwargs)
              self.assertEqual(_shape(c), shape)
              kinds = ["ERROR", "RESPONSE"] if order == "first fails" else ["RESPONSE", "ERROR"]
              self.assertEqual([r[0] for r in _hook_rows(c)], [f"LLM_{k}" for k in kinds])
              self.assertEqual(c.view(), [(k, None) for k in kinds])

  def test_report_of_another_execution_after_stop_is_no_retry(self) -> None:
    """After the Stop, a report of the call from another execution writes no row, as before.

    So it is when both reports name the step where the call starts, and with
    either outcome first.
    """
    failed, long_reply = ("API Error: 503", {"error": "503"}), ("A much longer real reply after retry!", {})
    for privacy in _MODES:
      for go_on in (False, True):
        for order, (first, again) in (("first fails", (failed, long_reply)), ("second fails", (long_reply, failed))):
          with self.subTest(privacy=privacy, go_on=go_on, order=order):
            c = self.conv(privacy)
            _retry_after_stop(c, first, again, step=True, go_on=go_on, other_execution=True)
            kind = "ERROR" if order == "first fails" else "RESPONSE"
            self.assertEqual(_shape(c), ("1hA", "1"))
            self.assertEqual([r[0] for r in _hook_rows(c)], [f"LLM_{kind}"])
            self.assertEqual(c.view(), [(kind, None)])

  def test_retry_after_stop_of_a_dry_run_writes_no_live_row(self) -> None:
    """After the Stop of a dry run's turn, its retry writes no live row, nor does that report when it comes again.

    So it is after a SessionStart that ends the dry run, with either outcome
    first, for a reply cut off by an error, and without an execution. The state
    keeps the retry's row as a dry run's, so when the reports name an
    execution, a step of the retry that the next turn reads writes no row.
    """
    cases = {
        "an error, then a reply": ((TEXT, _FAILED), ("Here it is.", {}), {"step": True}),
        "a reply, then an error": (("Here it is.", {}), (TEXT, _FAILED), {"step": True}),
        "an error, then a part of a reply": ((TEXT, _FAILED), ("Here is the first part", _FAILED), {"step": True}),
        "the reply's text": (("stream reset", _FAILED), ("stream reset", {}), {}),
        "no execution": ((TEXT, _FAILED), ("Here it is.", {}), {"step": True, "execution": False}),
    }

    def turns(c: latency_tests._Conversation, since: int) -> list[str]:
      return [str(r["invocation_id"])[-1] for r in c.rows[since:] if r["event_type"] in ("LLM_RESPONSE", "LLM_ERROR")]

    for name, (first, again, kwargs) in cases.items():
      for privacy in _MODES:
        with self.subTest(name, privacy=privacy):
          c = self.conv(privacy)
          e1 = {"executionId": "e1"} if kwargs.get("execution", True) else {}
          at = {"stepIdx": 1} if kwargs.get("step") else {}
          c.env["BQAA_DRY_RUN"] = "true"
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1, **e1)
          c.post(1_300, 0, first[0], n=1, **at, **e1, **first[1])
          c.stop(1_400)
          del c.env["BQAA_DRY_RUN"]
          live = len(c.rows)
          c.fire("start", 1_500)
          self.assertFalse(c.state()["dry_run"])
          for ms in (2_000, 2_100):
            c.post(ms, 0, again[0], n=1, **at, **e1, **again[1])
          self.assertEqual(turns(c, live), [])
          self.assertEqual([fb.get("dr") for fb in c.state()["recent_fallbacks"]], [True, True])
          if e1:
            c.reply(1, again[0], 0)
            c.user(2, "Q2")
            c.pre(2_500, 0, n=3, user="Q2", executionId="e2")
            c.reply(3, "Second", 0)
            c.post(3_000, 0, "Second", n=3, executionId="e2")
            c.stop(3_100, 2)
            self.assertEqual(turns(c, live), ["2"])

  def test_retry_after_stop_and_its_late_step_count_as_one_reply(self) -> None:
    """After the Stop, the state keeps a retry's row, so a step of the retry that the next turn reads writes no row.

    The view and Query 3 count its reply once. Without an execution, the step
    writes its row, as before, and the view leaves out the retry's hook row for
    it. As before, no reply has a time: the reports of the failed call leave
    it and the next call untimed.
    """
    for execution, shape in ((True, "1hA 1hB 2sC"), (False, "1hA 1hB 1sC 2sD")):
      for privacy in _MODES:
        with self.subTest(execution=execution, privacy=privacy):
          c = self.conv(privacy)
          e2 = {"executionId": "e2"} if execution else {}
          _retry_after_stop(c, (TEXT, _FAILED), ("Recovered", {}), execution=execution, step=True)
          c.reply(1, "Recovered", 0)
          c.user(2, "Q2")
          c.pre(2_500, 0, n=3, user="Q2", **e2)
          c.reply(3, "Second", 0)
          c.post(3_000, 0, "Second", n=3, **e2)
          c.stop(3_100, 2)
          self.assertEqual(c.view(), [("ERROR", None), ("RESPONSE", None), ("RESPONSE", None)])
          self.assertEqual(c.query3(), [None, None])
          self.assertEqual(_shape(c), (shape, "2"))

  def test_report_after_stop_that_a_dry_run_writes_stays_a_dry_runs_row(self) -> None:
    """After a live turn's Stop, a report that a dry run writes is kept as a dry run's.

    So when it comes again after a SessionStart that ends the dry run, it writes
    no live row: a retry with another outcome, and a late report after a Stop
    with no steps, as before.
    """
    e1 = {"executionId": "e1"}
    for name in ("a retry", "a late report"):
      for privacy in _MODES:
        with self.subTest(name, privacy=privacy):
          c = self.conv(privacy)
          if name == "a retry":
            c.user(0, "Q1")
            c.pre(1_000, 0, n=1, **e1)
            c.post(1_300, 0, TEXT, n=1, stepIdx=1, **e1, **_FAILED)
            c.stop(1_400)
            text, report = "Here it is.", {"n": 1, "stepIdx": 1, **e1}
          else:
            c.pre(1_000, None, user="q1", executionId="exec-1")
            c.stop(1_100, executionId="exec-1", finalModelOutput="Done", modelName=PRO)
            text, report = "Done", {"executionId": "exec-1"}
          c.env["BQAA_DRY_RUN"] = "true"
          c.post(2_000, 0, text, **report)
          del c.env["BQAA_DRY_RUN"]
          c.fire("start", 2_050)
          self.assertFalse(c.state()["dry_run"])
          live = len(c.rows)
          c.post(2_100, 0, text, **report)
          self.assertEqual([r["event_type"] for r in c.rows[live:] if r["event_type"] in ("LLM_RESPONSE", "LLM_ERROR")], [])
          self.assertTrue(c.state()["recent_fallbacks"][-1].get("dr"))

  def test_three_attempts_with_three_outcomes_keep_three_ids(self) -> None:
    """An error alone, a reply cut off by an error, and a whole reply of one call are three rows, whatever names them."""
    e1 = {"executionId": "e1"}
    for privacy in _MODES:
      for name, pre, post in (("an execution", e1, e1), ("a step index", {}, {"stepIdx": 3}), ("nothing", {}, {})):
        with self.subTest(name, privacy=privacy):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(100, 0, n=1, **pre)
          c.reply(1, "Run", tool_calls=latency_tests._RUN)
          c.post(300, 0, "Run", n=1, **pre)
          c.tool(400, 900, 2)
          for ms, out, report in ((1_000, TEXT, _FAILED), (1_700, "Here it is.", _FAILED), (2_400, "Here it is.", {})):
            c.pre(ms, 1, n=3, **pre)
            c.post(ms + 300, 1, out, n=3, **post, **report)
          c.stop(3_000)
          self.assertEqual(_shape(c), ("1sA 1hB 1hC 1hD", "1"))
          self.assertEqual([r[0] for r in _hook_rows(c)], ["LLM_ERROR", "LLM_RESPONSE", "LLM_RESPONSE"])

  def test_failed_attempt_and_the_reply_of_its_retry_count_as_two_calls(self) -> None:
    """A failed attempt's hook row never pairs with the reply's step of its retry, so the view and Queries 3, 5 and 7 keep both.

    The first attempt writes no step, and its error alone is an LLM_ERROR. As
    before, when an error cuts its reply short, its hook row is a reply's, and
    the failed step of its retry takes its place (see TestKnownLimits). Only a
    retry after an error alone has a time.
    """
    cases = {
        "an error, then a reply": ((TEXT, "Here it is."), {}, [("RESPONSE", None), ("ERROR", None), ("RESPONSE", 500)], (2, 2, 1, 1)),
        "a part of a reply, then an error": (("Here is the first part", "Own."), {"error": "own"}, [("RESPONSE", None), ("ERROR", None)], (1, 1, 1, 1)),
    }
    for name, ((said, reply), failed, view, counts) in cases.items():
      for privacy in _MODES:
        with self.subTest(name, privacy=privacy):
          c = self.conv(privacy)
          _retry_of_another_type(c, said, reply, **failed)
          self.assertEqual(c.view(), view)
          (latency,) = latency_tests.sql_tests._eval_sample_query_rows(3, c.rows)
          (turn,) = latency_tests.sql_tests._eval_sample_query_rows(5, c.rows)
          (day,) = latency_tests.sql_tests._eval_sample_query_rows(7, c.rows)
          self.assertEqual((latency["requests"], turn["llm_calls"], turn["error_rows"], day["error_rows"]), counts)

  def test_stopped_turn_saved_without_its_reports_lends_its_id_only_with_its_outcome(self) -> None:
    """A stopped turn that names its last hook row, but not its reports, as an older version saved it."""
    for variant, first, same in (("both succeed", {}, True), ("first fails", _FAILED, False)):
      with self.subTest(variant=variant):
        c = self.conv()
        c.pre(1_000, None, user="q1")
        c.stop(1_100, modelName=PRO)
        c.post(1_300, None, "Answer 1", **first)
        doc = c.state()
        stopped = doc["last_stopped_turn"]
        self.assertTrue(stopped["emitted_fb"])
        self.assertEqual(stopped.get("er"), 1 if first else 0)
        self.assertNotIn(stopped["i"], [fb.get("i") for fb in doc.get("recent_fallbacks") or []])
        del stopped["unindexed_fbs"]
        c.state_path().write_text(json.dumps(doc), encoding="utf-8")
        c.post(1_500, None, "Answer 1")
        ids = [r[3] for r in _hook_rows(c)]
        self.assertEqual(len(ids), 2)
        self.assertEqual(ids[0] == ids[1], same)


class TestStateOfOutcomes(unittest.TestCase):
  """What the state keeps of an outcome, and of reply text once metadata_only."""

  def _saved(self, scenario: Callable[..., None]) -> dict[str, Any]:
    """Returns the state after `scenario`, in which every report fails."""
    with tempfile.TemporaryDirectory() as tmp:
      c = latency_tests._Conversation(Path(tmp) / "c")
      c.fire("start", 0)
      scenario(c, _FAILED, _FAILED)
      return c.state()

  def test_sanitizers_keep_only_an_outcome_of_0_1_or_2(self) -> None:
    after_stop = self._saved(_report_again_after_stop)
    unnamed = self._saved(_late_unnamed_reports)
    fb = after_stop["recent_fallbacks"][0]
    comp = next(e for e in after_stop["last_turn_completed_calls"] if "er" in e)
    stopped = unnamed["last_stopped_turn"]
    self.assertEqual((fb["er"], comp["er"], stopped["er"], stopped["unindexed_fbs"][0]["er"]), (1, 1, 1, 1))
    kinds = {
        "fallback": lambda er: state._sanitize_recent_fallbacks([{**fb, "er": er}])[0],
        "completed call": lambda er: state._sanitize_completed_turn_calls([{**comp, "er": er}])[0],
        "stopped turn": lambda er: state._sanitize_last_stopped_turn({**stopped, "er": er}),
        "its report": lambda er: state._sanitize_last_stopped_turn(
            {**stopped, "unindexed_fbs": [{**stopped["unindexed_fbs"][0], "er": er}]}
        )["unindexed_fbs"][0],
    }
    for kind, clean in kinds.items():
      for er in (0, 1, 2, True, False, -1, 3, "2", 2.0, None):
        with self.subTest(kind, er=er):
          kept = clean(er).get("er", "dropped")
          self.assertEqual(kept, er if er in (0, 1, 2) and not isinstance(er, (bool, float)) else "dropped")


class TestMetadataOnlyKeepsNoReplyDigest(latency_tests._LatencyTestCase):
  """What `full` hooks kept of reply text is not kept once the mode is metadata_only."""

  def _full_state(self, c: latency_tests._Conversation | None = None) -> dict[str, Any]:
    c = c or self.conv("full")
    _retry_of_call_1(c, {}, {}, pre={"executionId": "e1"}, post={"executionId": "e1"})
    doc = c.state()
    self.assertTrue(any("o" in fb for fb in doc["recent_fallbacks"]))
    self.assertTrue(any(not str(e.get("f")).startswith("bytes:") for e in doc["last_turn_completed_calls"]))
    self.assertEqual([e["c"] for e in doc["last_turn_completed_calls"]], [0, 1])
    self.assertEqual(doc["llm_timing"]["privacy_mode"], "full")
    return doc

  def _digests(self, doc: dict[str, Any]) -> set[str]:
    return {
        str(e[k])
        for key in ("recent_fallbacks", "last_turn_completed_calls")
        for e in doc.get(key) or []
        for k in ("f", "o")
        if e.get(k) and not str(e[k]).startswith("bytes:")
    }

  def _assert_scrubbed(self, before: dict[str, Any], after: dict[str, Any]) -> None:
    text = json.dumps(after)
    for digest in self._digests(before):
      self.assertNotIn(digest, text)
    self.assertNotIn("o", _keys(after.get("recent_fallbacks")))
    for key in ("recent_fallbacks", "last_turn_completed_calls"):
      self.assertEqual(
          [{k: e.get(k) for k in ("c", "i", "x", "p", "e", "er")} for e in before[key]],
          [{k: e.get(k) for k in ("c", "i", "x", "p", "e", "er")} for e in after[key]],
      )
    # Different calls keep different digests, so neither starts to match the other.
    self.assertEqual(len({e["f"] for e in after["last_turn_completed_calls"]}), 2)
    # Saved under `full`, the timing is cleared where it is (see
    # state._drop_reply_signatures). The next hook takes it for a lost state
    # and starts over, as it does from llm_timing.sanitize({}, "metadata_only").
    self.assertEqual(after["llm_timing"], {})
    self.assertNotIn("error_echoes", after)  # Nor the digests of errors.

  def test_switch_to_metadata_only_drops_reply_digests_and_keeps_ids(self) -> None:
    """A retry of a call that a `full` hook reported still repeats its row."""
    c = self.conv("full")
    e1 = {"executionId": "e1"}
    c.user(0, "Q1")
    c.pre(100, 0, n=1, **e1)
    c.reply(1, "Run", tool_calls=latency_tests._RUN)
    c.post(300, 0, "Run", n=1, **e1)
    c.tool(400, 900, 2)
    c.pre(1_000, 1, n=3, **e1)
    c.post(1_300, 1, "Here it is.", n=3, **e1)
    before = c.state()
    self.assertTrue(self._digests(before))
    c.privacy = "metadata_only"
    c.pre(1_700, 1, n=3, **e1)
    c.post(2_200, 1, "Here it is.", n=3, **e1)
    after = c.state()
    text = json.dumps(after)
    for digest in self._digests(before):
      self.assertNotIn(digest, text)
    self.assertEqual(after["privacy_mode"], "metadata_only")
    self.assertNotIn("text", _keys(after["llm_timing"]))
    self.assertEqual(_shape(c), ("1sA 1hB 1hB", "1*"))

  def test_scrub_on_load_save_and_rollback(self) -> None:
    before = self._full_state()
    before["error_echoes"] = [{"pe": "a" * 32, "pi": 3, "tx": "b" * 16, "ed": "c" * 16, "ci": 1}]
    scrubbed = json.loads(json.dumps(before))
    state._drop_text_for_privacy_mode(scrubbed, "metadata_only")
    self._assert_scrubbed(before, scrubbed)
    again = json.loads(json.dumps(scrubbed))
    state._drop_reply_digests(again)
    self.assertEqual(again, scrubbed)
    rolled = state._sanitize_rollback_bytes(json.dumps(before).encode("utf-8"), privacy_mode="metadata_only")
    self._assert_scrubbed(before, json.loads(rolled.decode("utf-8")))
    with tempfile.TemporaryDirectory() as tmp:
      written = state.commit_locked_state(tmp, "conv", json.loads(json.dumps(before)), privacy_mode="metadata_only")
      self._assert_scrubbed(before, json.loads(written.decode("utf-8")))

  def test_replay_checkpoint_keeps_no_reply_digest_once_the_mode_is_metadata_only(self) -> None:
    """A checkpoint of a workspace that is now metadata_only keeps the ids alone.

    Its reply digests become the digests of those ids that the state of such a
    workspace keeps, made before the invocation ids are cut to their numbers.
    Under full, the checkpoint keeps the digests.
    """
    for live in ("metadata_only", "full"):
      with self.subTest(live=live):
        c = self.conv("full")
        before = self._full_state(c)
        if live == "metadata_only":
          (c.root / "ws" / ".agents").mkdir()
          (c.root / "ws" / ".agents" / "bqaa.json").write_text(json.dumps({"privacy_mode": live}), encoding="utf-8")
        ckpt = state._build_replay_checkpoint(
            json.loads(json.dumps(before)), privacy_mode=live, owner_workspace_hash=before.get("workspace_root_hash"), env=c.env
        )
        self.assertEqual(ckpt["privacy_mode"], live)
        text = json.dumps(ckpt)
        digests = self._digests(before)
        self.assertTrue(digests)
        self.assertEqual({d for d in digests if d in text}, set() if live == "metadata_only" else digests)
        want = json.loads(json.dumps(before))
        if live == "metadata_only":
          state._drop_reply_digests(want)
        for key in ("recent_fallbacks", "last_turn_completed_calls"):
          self.assertEqual(
              [{k: e.get(k) for k in ("c", "x", "p", "e", "er", "f", "o")} for e in want[key]],
              [{k: e.get(k) for k in ("c", "x", "p", "e", "er", "f", "o")} for e in ckpt[key]],
          )
          self.assertNotIn("i", _keys(ckpt[key]))
          self.assertEqual([state._split_inv_num(e["i"]) for e in before[key]], [e["inv_n"] for e in ckpt[key]])
        self.assertEqual("o" in _keys(ckpt["recent_fallbacks"]), live == "full")
        # Different calls keep different digests, so neither starts to match the other.
        self.assertEqual(len({e["f"] for e in ckpt["last_turn_completed_calls"]}), 2)

  def test_scrub_leaves_markers_and_bytes_and_empties_timing_it_cannot_read(self) -> None:
    for marker in ({"new": True}, {"new": True, "gap": True}, {}):
      with self.subTest(marker=marker):
        doc = {"llm_timing": dict(marker), "recent_fallbacks": [{"c": 0, "f": "a" * 12}], "last_turn_completed_calls": [{"c": 0, "f": "bytes:4:0", "o": "bytes:4:0"}]}
        want = json.loads(json.dumps(doc))
        state._drop_reply_digests(doc)
        self.assertEqual(doc, want)
    doc = {"llm_timing": self._full_state()["llm_timing"]}
    with mock.patch.object(state.importlib, "import_module", side_effect=ImportError):
      state._drop_reply_digests(doc)
    self.assertEqual(doc["llm_timing"], {})


class TestEchoRows(latency_tests._LatencyTestCase):
  """A planner step that only says the error of its failed call is an error row."""

  def test_echo_is_an_error_row_that_keeps_its_event_id(self) -> None:
    """Its call counts once, as a failure, also next to an import of the transcript.

    An echo that its own report names has the time of its call. An import has no report, so there only an echo with its message is an
    error. The echo keeps the event id of a reply, and the view takes that id
    once, the failed copy first.
    """
    for name, (scenario, echo) in _ECHOES.items():
      for privacy in _MODES:
        with self.subTest(name, privacy=privacy):
          c = self.conv(privacy)
          scenario(c)
          full = privacy == "full"
          ms = 300 if name in _TIMED_ECHOES else None
          want = [("ERROR", "step", TEXT if full else len(TEXT), ms)]
          if name == "with its message":
            want.append(("ERROR", "step", ERR if full else len(ERR), None))
          self.assertEqual(c.llm(), want)
          self.assertEqual((c.view(), c.query3()), ([("ERROR", ms)], []))
          rows = _step_rows(c.rows)
          self.assertEqual(rows[echo]["error_message"], ERR if full else f"[REDACTED: {len(ERR)} bytes]")
          if name == "with its message":
            self.assertEqual(_attrs(rows[2])["error_of"], rows[echo]["event_id"])
          imported = _imported(c)
          copy = _step_rows(imported)[echo]
          self.assertEqual(copy["event_id"], rows[echo]["event_id"])
          self.assertEqual(copy["event_type"], "LLM_ERROR" if name == "with its message" else "LLM_RESPONSE")
          self.assertEqual(_view_steps(c.rows + imported), [("LLM_ERROR", echo)])

  def test_stop_that_fails_only_by_its_reason_makes_no_echo(self) -> None:
    """Without the text of an error there is nothing to compare a step with."""
    for reason in ("FAILED", "INTERNAL_ERROR", "ABORTED", "CANCELLED_ERROR"):
      for privacy in _MODES:
        for error in ({}, {"error": ERR}):
          with self.subTest(reason=reason, privacy=privacy, error=bool(error)):
            c = self.conv(privacy)
            c.user(0, "Q1")
            c.pre(1_000, 0, n=1)
            c.reply(1, TEXT)
            c.fire("stop", 1_400, executionNum=1, terminationReason=reason, fullyIdle=True, **error)
            kind = "ERROR" if error else "RESPONSE"
            self.assertEqual(c.llm(), [(kind, "step", TEXT if privacy == "full" else len(TEXT), None)])
            self.assertEqual((c.view(), c.query3()), ([(kind, None)], [] if error else [None]))

  def test_step_that_the_hook_times_is_never_made_an_error(self) -> None:
    """Not even by a plan that makes every planner step one.

    A real echo only has the time of a failed call, so a fake plan stands in for
    a wrong one.
    """

    def every_step(steps, emitted=(), *, keep=(), **_):
      return {
          s["step_index"]: {"error": "boom"}
          for s in steps
          if isinstance(s, dict) and s.get("type") == "PLANNER_RESPONSE" and s.get("step_index") not in keep
      }

    cases = (
        ("by its report", "full", [("RESPONSE", "step", "Hi", 300)]),
        ("by its report", "metadata_only", [("RESPONSE", "step", 2, 300)]),
        ("by the Stop", "full", [("RESPONSE", "hook", "Hi", None), ("RESPONSE", "step", "Hi", 300)]),
        # Untimed, the same step is made an error, so the fake plan is used.
        ("by the Stop", "metadata_only", [("RESPONSE", "hook", 2, None), ("ERROR", "step", 2, None)]),
    )
    for timed_by, privacy, want in cases:
      with self.subTest(timed_by=timed_by, privacy=privacy):
        c = self.conv(privacy)
        with mock.patch.object(llm_errors, "plan_errors", side_effect=every_step):
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          if timed_by == "by its report":
            c.reply(1, "Hi")
          c.post(1_300, 0, "Hi", n=1)
          if timed_by == "by the Stop":
            c.reply(1, "Hi")
          c.stop(1_400)
        self.assertEqual(c.llm(), want)

  def test_report_names_no_step_past_one_that_an_earlier_hook_wrote(self) -> None:
    """The step at the report's count was written before, so a later step is no echo of it."""
    for privacy in _MODES:
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.reply(1, "Run", tool_calls=latency_tests._RUN)
        c.tool(1_100, 1_200, 2)
        c.reply(3, TEXT)
        c.post(1_300, 0, n=1, error=ERR)
        c.stop(1_400)
        self.assertEqual({i: r["event_type"] for i, r in _step_rows(c.rows).items()}, {1: "LLM_RESPONSE", 3: "LLM_RESPONSE"})

  def test_echo_of_a_report_that_starts_its_turn_is_an_error_row(self) -> None:
    """The PreInvocation hook of the next turn's call never came, so the report's
    hook starts that turn; the report is then of that turn, as its rows are.
    """
    for named in ({"stepIdx": 3}, {}):
      for privacy in _MODES:
        with self.subTest(named=named, privacy=privacy):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          c.reply(1, "Done")
          c.post(1_300, 0, "Done", n=1)
          c.stop(1_400)
          c.user(2, "Q2")
          c.reply(3, TEXT)
          c.post(2_000, 0, n=3, error=ERR, lastUserInput="Q2", **named)
          c.stop(2_100, 2)
          self.assertEqual(_shape(c), ("1sA 2sB", "2"))
          row = _step_rows(c.rows)[3]
          message = ERR if privacy == "full" else f"[REDACTED: {len(ERR)} bytes]"
          self.assertEqual((row["event_type"], row["status"], row["error_message"]), ("LLM_ERROR", "ERROR", message))
          self.assertEqual(_view_steps(c.rows), [("LLM_ERROR", 3), ("LLM_RESPONSE", 1)])
          self.assertEqual(c.state()["llm_reports"][-1]["t"], llm_links._digest("conv:inv-2"))

  def test_late_echo_of_a_report_that_wrote_no_hook_row_is_an_error_row_under_full(self) -> None:
    """A failed report gives its error and nothing else, so it writes no hook row, and its echo is read after it.

    Under `full`, the state keeps a digest of the report's error, so the echo,
    at the report's step count or step index, becomes an `LLM_ERROR` with its
    own text as its error. Before, it stayed a reply. Under `metadata_only`
    nothing of the error is kept, so it stays a reply (see the README).
    """
    for named in ({}, {"stepIdx": 1}):
      for privacy in _MODES:
        with self.subTest(named=named, privacy=privacy):
          full = privacy == "full"
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          c.post(1_300, 0, None, n=1, error=ERR, **named)
          c.reply(1, TEXT)
          c.stop(1_400)
          self.assertEqual(_hook_rows(c), [])
          row = _step_rows(c.rows)[1]
          want = ("LLM_ERROR", "ERROR", TEXT) if full else ("LLM_RESPONSE", "OK", None)
          self.assertEqual((row["event_type"], row["status"], row["error_message"]), want)
          self.assertEqual([t for t, _ in c.view()], ["ERROR" if full else "RESPONSE"])

  def test_late_echo_of_a_failed_retry_is_an_error_row_under_full_at_the_step_of_another_attempt(self) -> None:
    """An attempt of call 0 writes a hook row; a retry that starts at the same step gives its error and nothing else, so it writes none. The echo is read after both.

    Under `full`, the first attempt claims the echo by its step count, but
    the echo has another reply or error than it, so the echo still becomes an
    `LLM_ERROR` by the retry's error. Before, the claim kept it a reply. When
    the retry is call 1, the first attempt's row and the echo count as two
    calls. When it is call 0 again, the view pairs the first attempt's row
    with the echo, as with any step of its call, so the call counts once, as
    failed (see the README). When the first attempt has the retry's error, the
    echo names its hook row, as before. Under `metadata_only` nothing of an
    error is kept, so the echo stays a reply.
    """
    partial = ("Partial", {"error": "err1"})
    limit = (None, {"error": "rate limit", "modelThinking": "Hmm"})
    same = (None, {"error": ERR, "modelThinking": "Hmm"})
    # The first attempt, the retry's call, and for each mode: whether the echo
    # names the first attempt's hook row, the view, and the calls and errors
    # of Query 5 and the errors of Query 7.
    cases = (
        ("a reply that an error cut short, then call 1", partial, 1, (False, [("LLM_ERROR", 1), ("LLM_RESPONSE", None)], (1, 1, 1)), (True, [("LLM_RESPONSE", 1)], (1, 0, 0))),
        ("another error alone, then call 1", limit, 1, (False, [("LLM_ERROR", None), ("LLM_ERROR", 1)], (0, 2, 2)), (False, [("LLM_ERROR", None), ("LLM_RESPONSE", 1)], (1, 1, 1))),
        ("a reply that an error cut short, then call 0 again", partial, 0, (False, [("LLM_ERROR", 1)], (0, 1, 1)), (True, [("LLM_RESPONSE", 1)], (1, 0, 0))),
        ("another error alone, then call 0 again", limit, 0, (False, [("LLM_ERROR", 1)], (0, 1, 1)), (False, [("LLM_ERROR", None), ("LLM_RESPONSE", 1)], (1, 1, 1))),
        ("the same error, then call 1", same, 1, (True, [("LLM_ERROR", 1)], (0, 1, 1)), (False, [("LLM_ERROR", None), ("LLM_RESPONSE", 1)], (1, 1, 1))),
    )
    for name, (text, failed), call, *modes in cases:
      for privacy, (named, view, counts) in zip(_MODES, modes):
        with self.subTest(name, privacy=privacy):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          c.post(1_300, 0, text, n=1, **failed)
          c.post(1_500, call, "", n=1, error=ERR)
          c.reply(1, TEXT)
          c.stop(1_700)
          (hook,) = _hook_rows(c)
          row = _step_rows(c.rows)[1]
          self.assertEqual(row["event_type"], "LLM_ERROR" if privacy == "full" else "LLM_RESPONSE")
          self.assertEqual(_attrs(row).get("fallback_event_id"), hook[3] if named else None)
          self.assertEqual(_view_steps(c.rows), view)
          (turn,) = latency_tests.sql_tests._eval_sample_query_rows(5, c.rows)
          (day,) = latency_tests.sql_tests._eval_sample_query_rows(7, c.rows)
          self.assertEqual((turn["llm_calls"], turn["error_rows"], day["error_rows"]), counts)

  def test_message_of_a_denied_tool_call_names_no_echo(self) -> None:
    """A denied tool call is no failed model call, though the step before says its error."""
    for privacy in _MODES:
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.reply(1, "Error: tool command denied")
        c.error(2, "tool command denied")
        c.stop(1_400)
        self.assertEqual({i: r["event_type"] for i, r in _step_rows(c.rows).items()}, {1: "LLM_RESPONSE"})

  def test_late_echo_ends_a_stopped_turn_as_a_late_reply_does(self) -> None:
    """A model call row read after a Stop means that the turn went on, and an echo is one.

    A message alone is not. Here a SessionStart hook reads the late steps.
    """
    late = {
        "a reply": (lambda c: c.reply(1, "Hi"), {1: "LLM_RESPONSE"}),
        "an echo and its message": (lambda c: (c.reply(1, TEXT), c.error(2, ERR)), {1: "LLM_ERROR", 2: "LLM_ERROR"}),
        "a message alone": (lambda c: c.error(1, ERR), {1: "LLM_ERROR"}),
    }
    for name, (write, want) in late.items():
      for privacy in _MODES:
        with self.subTest(name, privacy=privacy):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          c.post(1_300, 0, "Done", n=1)
          c.stop(1_400)
          self.assertTrue(c.state().get("last_stopped_turn"))
          write(c)
          c.fire("start", 2_000)
          self.assertEqual({i: r["event_type"] for i, r in _step_rows(c.rows).items()}, want)
          self.assertEqual(bool(c.state().get("last_stopped_turn")), name == "a message alone")


class TestEchoAndMessageInTwoBatches(latency_tests._LatencyTestCase):
  """An echo that one hook writes, and its ERROR_MESSAGE step that a later hook reads."""

  def _echo(self, c: latency_tests._Conversation, call: int | None = None) -> None:
    c.user(0, "Q1")
    c.pre(1_000, 0, n=1)
    c.reply(1, TEXT, call)
    c.post(1_300, 0, n=1, error=ERR)

  def test_full_hook_pairs_them_by_a_digest_of_the_error(self) -> None:
    """Only `full` keeps the echo, without its text, until its message is read."""
    for privacy in _MODES:
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        self._echo(c, 0)
        echo_id = _step_rows(c.rows)[1]["event_id"]
        saved = c.state().get("error_echoes")
        if privacy == "full":
          self.assertEqual(len(saved), 1)
          self.assertEqual(set(saved[0]), {"pe", "pi", "tx", "ed", "ci"})
          self.assertEqual((saved[0]["pe"], saved[0]["pi"], saved[0]["ci"]), (echo_id, 1, 0))
          self.assertNotIn(ERR, json.dumps(saved))
        else:
          self.assertIsNone(saved)
        c.error(2, ERR)
        c.stop(1_400)
        self.assertNotIn("error_echoes", c.state())
        rows = _step_rows(c.rows)
        self.assertEqual([rows[i]["event_type"] for i in (1, 2)], ["LLM_ERROR", "LLM_ERROR"])
        self.assertEqual(_attrs(rows[2]).get("error_of"), echo_id if privacy == "full" else None)
        self.assertEqual(c.view(), [("ERROR", 300), ("ERROR", None)][: 1 if privacy == "full" else 2])

  def test_echo_that_a_later_hook_reads_pairs_with_its_message(self) -> None:
    """The echo is written after its report, so the Stop hook makes it the report's error.

    The echo says the error after a label, so it keeps the digest of the
    report's error, which its message says; the failed call counts once, with
    its time.
    """
    for privacy in _MODES:
      with self.subTest(privacy=privacy):
        full = privacy == "full"
        c = self.conv(privacy)
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.post(1_300, 0, TEXT, n=1, error=ERR)
        c.reply(1, TEXT)
        c.stop(1_400)
        c.error(2, ERR)
        c.fire("start", 2_000)
        rows = _step_rows(c.rows)
        self.assertEqual([rows[i]["event_type"] for i in (1, 2)], ["LLM_ERROR" if full else "LLM_RESPONSE", "LLM_ERROR"])
        self.assertEqual(_attrs(rows[1]).get("fallback_event_id"), _hook_row_of_turn(c, 1)["event_id"] if full else None)
        self.assertEqual(_attrs(rows[2]).get("error_of"), rows[1]["event_id"] if full else None)
        self.assertEqual(c.view(), [("ERROR", 300)] if full else [("ERROR", None), ("RESPONSE", None), ("ERROR", None)])

  def test_echo_of_an_error_with_a_secret_is_never_kept(self) -> None:
    """Not even as a digest, so its message in a later batch names no echo."""
    secret = "password=example_1 rejected"
    c = self.conv("full")
    c.user(0, "Q1")
    c.pre(1_000, 0, n=1)
    c.reply(1, f"API Error: {secret}", 0)
    c.post(1_300, 0, n=1, error=secret)
    self.assertNotIn("error_echoes", c.state())
    c.error(2, secret, 0)
    c.stop(1_400)
    rows = _step_rows(c.rows)
    self.assertEqual([rows[i]["event_type"] for i in (1, 2)], ["LLM_ERROR", "LLM_ERROR"])
    self.assertIsNone(_attrs(rows[2]).get("error_of"))
    self.assertNotIn("example_1", json.dumps(c.rows))

  def test_state_keeps_only_whole_echoes_and_only_under_full(self) -> None:
    """An echo is digests, indexes and a call number; the state drops any other as it is read."""
    c = self.conv("full")
    self._echo(c, 0)
    echo = c.state()["error_echoes"][0]
    bare = {k: v for k, v in echo.items() if k != "ci"}
    clean = state._sanitize_error_echoes
    self.assertEqual(clean([echo]), [echo])
    self.assertEqual(clean([echo], privacy_mode="metadata_only"), [])
    self.assertEqual(clean({"0": echo}), [])
    broken = [
        "junk",
        None,
        *({**echo, "pi": pi} for pi in (-1, True, "1", None, 1.0)),
        *({**echo, k: v} for k in ("pe", "tx", "ed") for v in ("not hex", 12, "", "a" * 65)),
    ]
    for item in broken:
      with self.subTest(item=item):
        self.assertEqual(clean([item, echo]), [echo])
    for ci in (True, -1, "0", 1.0, None):
      with self.subTest(ci=ci):
        self.assertEqual(clean([{**echo, "ci": ci}]), [bare])
    self.assertEqual(state._MAX_ERROR_ECHOES, llm_errors.MAX_ECHOES)
    many = [{**echo, "pi": i} for i in range(llm_errors.MAX_ECHOES + 2)]
    self.assertEqual(clean(many), many[-llm_errors.MAX_ECHOES:])
    doc = c.state()
    doc["error_echoes"] = ["junk", {**echo, "ed": "x"}, {**echo, "pi": 2, "text": ERR}]
    c.state_path().write_text(json.dumps(doc), encoding="utf-8")
    loaded = state._read_state_file(c.state_path(), "conv", privacy_mode="full")
    self.assertEqual(loaded["error_echoes"], [{**echo, "pi": 2}])
    loaded = state._read_state_file(c.state_path(), "conv", privacy_mode="metadata_only")
    self.assertNotIn("error_echoes", loaded)

  def test_message_after_a_later_call_or_prompt_names_no_echo(self) -> None:
    """A call that starts between them, or the next prompt, sets them apart. The echo has the call's time."""
    for privacy in _MODES:
      full = privacy == "full"
      with self.subTest("a later call", privacy=privacy):
        c = self.conv(privacy)
        self._echo(c)
        c.pre(1_700, 1, n=2)
        c.error(2, ERR)
        c.stop(2_000)
        self.assertEqual(c.state()["pre_inv_step_baseline"], 2)
        self._assert_apart(c, 2)
      with self.subTest("the next prompt", privacy=privacy):
        c = self.conv(privacy)
        self._echo(c)
        c.stop(1_400)
        self.assertEqual("error_echoes" in c.state(), full)
        c.user(2, "Q2")
        c.pre(2_000, 0, n=3, user="Q2")
        self.assertNotIn("error_echoes", c.state())  # A later step was read.
        c.error(3, ERR)
        c.stop(2_400, 2)
        self._assert_apart(c, 3)

  def _assert_apart(self, c: latency_tests._Conversation, message: int) -> None:
    full = c.privacy == "full"
    self.assertEqual(c.llm(), [("ERROR", "step", TEXT if full else len(TEXT), 300), ("ERROR", "step", ERR if full else len(ERR), None)])
    self.assertIsNone(_attrs(_step_rows(c.rows)[message]).get("error_of"))
    self.assertEqual(c.view(), [("ERROR", 300), ("ERROR", None)])

  def test_echo_and_message_count_twice_when_a_call_starts_between(self) -> None:
    """Under `full`, call 1's `PreInvocation` has no `initialNumSteps`, so call 1 is taken to start after call 0's echo.

    So the echo's `ERROR_MESSAGE` step, read after that start, names no echo,
    and the failure counts twice, with or without a hook row (see the
    README). When call 1's step count puts its start after the message, the
    message names the echo, and the failure counts once.
    """
    for thinking in ({"modelThinking": "Hmm"}, {}):
      for n in (None, 3):
        with self.subTest(thinking=thinking, n=n):
          c = self.conv("full")
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          c.post(1_300, 0, None, n=1, error=ERR, **thinking)
          c.reply(1, TEXT)
          c.pre(1_700, 1, n=n)
          self.assertEqual(c.state()["pre_inv_step_baseline"], 2 if n is None else 3)
          c.error(2, ERR)
          c.reply(3, "Done.")
          c.post(2_000, 1, "Done.", n=n)
          c.stop(2_200)
          self.assertEqual(len(_hook_rows(c)), int(bool(thinking)))
          rows = _step_rows(c.rows)
          self.assertEqual(_attrs(rows[2]).get("error_of"), None if n is None else rows[1]["event_id"])
          self.assertIsNone(_attrs(rows[2]).get("fallback_event_id"))
          self.assertEqual(_view_steps(c.rows), [("LLM_ERROR", 1), *([("LLM_ERROR", 2)] if n is None else []), ("LLM_RESPONSE", 3)])

  def test_message_after_a_reply_names_nothing(self) -> None:
    """A step written as a reply stays one, and the message after it is an error of its own."""
    for privacy in _MODES:
      with self.subTest(privacy=privacy):
        full = privacy == "full"
        c = self.conv(privacy)
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.reply(1, TEXT)
        c.post(1_300, 0, TEXT, n=1)
        c.error(2, ERR)
        c.stop(1_400)
        self.assertEqual(c.llm(), [("RESPONSE", "step", TEXT if full else len(TEXT), 300), ("ERROR", "step", ERR if full else len(ERR), None)])
        self.assertIsNone(_attrs(_step_rows(c.rows)[2]).get("error_of"))
        self.assertEqual(c.view(), [("RESPONSE", 300), ("ERROR", None)])


# A report, and a step of its call that a later batch reads (see llm_links).


def _hook_row_of_turn(c: latency_tests._Conversation, turn: int) -> dict[str, Any]:
  """Returns the one hook LLM row of turn `turn`."""
  (row,) = [
      r
      for r in c.rows
      if r["event_type"] in ("LLM_RESPONSE", "LLM_ERROR")
      and _attrs(r).get("source") == "hook"
      and str(r["invocation_id"]).endswith(f":inv-{turn}")
  ]
  return row


def _late_step(c, *, named, text="Done", report=None, step=None, model=PRO):
  """A report of turn 1, and a step of its call that only the first hook of turn 2 reads."""
  c.user(0, "Q1")
  c.pre(1_000, None, n=named.get("n"))
  c.post(1_300, None, text, model=model, **named, **(report or {}))
  c.stop(1_400)
  if step is None:
    c.reply(1, text)
  else:
    step(c)
  c.user(2, "Q2")
  c.pre(2_000, 0, n=3, user="Q2")
  c.post(2_300, 0, "Second", n=3)
  c.reply(3, "Second", 0)
  c.stop(2_500, 2)


class TestStepsNameTheHookRowsOfTheirCalls(latency_tests._LatencyTestCase):
  """A later step of a reported call names the call's hook row, so the call counts once.

  The step's row names it in `attributes.fallback_event_id`, and the dedup view
  and the sample queries leave the hook row out.
  """

  def _check(self, c: latency_tests._Conversation, step: int, linked: bool, view: list[tuple[Any, Any]]) -> None:
    """Checks whether step `step` names the hook row of turn 1, and the view's rows.

    Evaluating the view also checks that the sample queries leave out only rows
    that it leaves out, and Query 3 times the replies that the view keeps.
    """
    hook = _hook_row_of_turn(c, 1)
    self.assertEqual(_attrs(_step_rows(c.rows)[step]).get("fallback_event_id"), hook["event_id"] if linked else None)
    self.assertEqual(c.view(), view)
    replies = [ms for kind, ms in view if kind == "RESPONSE"]
    self.assertEqual(c.query3(), sorted(replies, key=lambda ms: -1 if ms is None else ms))
    entry = c.state()["llm_reports"][0]
    self.assertEqual((entry.get("e"), entry.get("k")), (hook["event_id"], True if linked else None))

  def test_late_step_names_the_hook_row_by_where_its_call_starts(self) -> None:
    """In either mode, by the report's count of steps or by its step, also in a later turn."""
    cases = {
        "its count of steps": ({"n": 1}, [("RESPONSE", None), ("RESPONSE", 300)], [("RESPONSE", None)] * 2),
        "its step": ({"stepIdx": 1}, [("RESPONSE", None)] * 2, [("RESPONSE", None)] * 2),
    }
    for name, (named, full_view, metadata_view) in cases.items():
      for privacy in _MODES:
        with self.subTest(name, privacy=privacy):
          full = privacy == "full"
          c = self.conv(privacy)
          _late_step(c, named=named)
          self._check(c, 1, True, full_view if full else metadata_view)
          where = "n" if "n" in named else "p"
          self.assertEqual(set(c.state()["llm_reports"][0]), {"t", "tx", "er", where, "e", "md", "k", *(["o"] if full else [])})

  def test_late_step_names_the_hook_row_by_its_reply_only_under_full(self) -> None:
    """Only `full` keeps a digest of the reply. Here no step of the turn but the late one has it."""
    for privacy in _MODES:
      with self.subTest(privacy=privacy):
        full = privacy == "full"
        c = self.conv(privacy)
        _late_step(c, named={})
        self._check(c, 1, full, [("RESPONSE", None)] * (2 if full else 3))
        self.assertEqual("o" in c.state()["llm_reports"][0], full)

  def test_step_written_after_the_next_call_starts_names_no_hook_row_by_its_reply(self) -> None:
    """A step of that call can have the same reply, so only a step written before it names the row.

    The step written before is read by the next call's PreInvocation hook,
    before that hook marks the report.
    """
    for privacy in _MODES:
      for before in (True, False):
        with self.subTest(privacy=privacy, before=before):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0)
          c.post(1_300, 0, "Done")
          if before:
            c.reply(1, "Done")
          c.pre(1_600, 1)
          self.assertIs(c.state()["llm_reports"][0].get("nc"), True)
          if not before:
            c.reply(1, "Done")
          c.stop(2_000)
          # As before, the view pairs a hook row and a step of one call number.
          self._check(c, 1, before and privacy == "full", [("RESPONSE", None)] * (1 if before else 2))

  def test_message_of_a_failed_call_names_its_hook_row_until_the_next_call_starts(self) -> None:
    """Under `full`, by the digest of the report's error alone; the message only says that error."""
    for privacy in _MODES:
      for before in (True, False):
        with self.subTest(privacy=privacy, before=before):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, None)
          c.post(1_300, None, TEXT, error=ERR)
          if before:
            c.error(1, ERR)
          c.pre(1_600, 1, n=2)
          if not before:
            c.error(1, ERR)
          c.reply(3, "Second")
          c.post(1_900, 1, "Second", n=2)
          c.stop(2_000)
          linked = before and privacy == "full"
          self._check(c, 1, linked, [("ERROR", None)] * (1 if linked else 2) + [("RESPONSE", None)])

  def test_step_at_which_a_failed_call_starts_is_its_error_row_under_full(self) -> None:
    """A step that only says the report's error alone is that call's error, with the step's text.

    Under `metadata_only` nothing of the error is kept, so the step stays a reply.
    The view then keeps the hook row of the error too, also when the report
    names the step: a failed hook row never pairs with a reply's step. The step
    comes after the Stop and has no time, but proves the next call's.
    """
    cases = {"its count of steps": ({"n": 1}, 300), "its step": ({"stepIdx": 1}, None)}
    for name, (named, ms) in cases.items():
      for privacy in _MODES:
        with self.subTest(name, privacy=privacy):
          full = privacy == "full"
          c = self.conv(privacy)
          _late_step(c, named=named, text=TEXT, report={"error": ERR})
          step = _step_rows(c.rows)[1]
          self.assertEqual((step["event_type"], step["error_message"]), ("LLM_ERROR", TEXT) if full else ("LLM_RESPONSE", None))
          metadata_view = [("ERROR", None), ("RESPONSE", None), ("RESPONSE", None)]
          self._check(c, 1, full, [("ERROR", None), ("RESPONSE", ms)] if full else metadata_view)

  def test_message_at_which_a_failed_call_starts_names_its_hook_row(self) -> None:
    """And so does a planner step there with an error of its own."""
    steps = {"a message": lambda c: c.error(1, ERR), "a planner step": lambda c: c.reply(1, TEXT, error=ERR)}
    for name, step in steps.items():
      for privacy in _MODES:
        with self.subTest(name, privacy=privacy):
          c = self.conv(privacy)
          _late_step(c, named={"n": 1}, text=TEXT, report={"error": ERR}, step=step)
          self._check(c, 1, True, [("ERROR", None), ("RESPONSE", 300 if privacy == "full" else None)])

  def test_no_step_names_a_hook_row_without_proof(self) -> None:
    """Not a step of another model, and not a step of a rewritten transcript."""
    for privacy in _MODES:
      with self.subTest("another model", privacy=privacy):
        c = self.conv(privacy)
        _late_step(c, named={"n": 1}, model=latency_tests.FLASH)
        self._check(c, 1, False, [("RESPONSE", None)] * 3)
      for again in (False, True):
        with self.subTest("a rewritten transcript" if again else "the same transcript", privacy=privacy):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.reply(1, "An old reply that makes the file longer than the new one", tool_calls=latency_tests._RUN)
          c.pre(1_000, None, n=2)
          c.post(1_300, None, "Hi", n=2)
          if again:
            c.tx.write_text("", encoding="utf-8")
            c.user(0, "Q1")
          c.reply(2, "Hi")
          c.stop(1_400)
          self._check(c, 2, not again, [("RESPONSE", None)] * (3 if again else 2))
          self.assertEqual("n" in c.state()["llm_reports"][0], not again)

  def test_report_that_wrote_no_hook_row_is_named_by_no_step(self) -> None:
    """Its step was written before it, so a later step with its reply names nothing."""
    for privacy in _MODES:
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        c.user(0, "Q1")
        c.pre(1_000, None, n=1)
        c.reply(1, "Done")
        c.post(1_300, None, "Done", n=1)
        c.stop(1_400)
        c.user(2, "Q2")
        c.pre(2_000, None, n=3, user="Q2")
        c.reply(3, "Done")
        c.stop(2_500, 2)
        text = "Done" if privacy == "full" else 4
        self.assertEqual(c.llm(), [("RESPONSE", "step", text, 300), ("RESPONSE", "step", text, None)])
        self.assertNotIn("e", c.state()["llm_reports"][0])
        self.assertIsNone(_attrs(_step_rows(c.rows)[3]).get("fallback_event_id"))

  def test_late_step_of_one_of_two_attempts_names_the_hook_row_of_that_attempt(self) -> None:
    """Both attempts of call 1 report the step count of the step, which a hook of turn 2 reads.

    Under `full`, the digest of each attempt's reply tells which one the step
    is of, so the call's two attempts count as two calls, not three. Under
    `metadata_only` no digest is kept, so the step names neither.
    """
    for first in (("First try.", {}), ("Here is the first part", {"error": ERR})):
      for privacy in _MODES:
        with self.subTest(first=first, privacy=privacy):
          full = privacy == "full"
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(100, 0, n=1)
          c.reply(1, "Run", tool_calls=latency_tests._RUN)
          c.post(300, 0, "Run", n=1)
          c.tool(400, 900, 2)
          c.pre(1_000, 1, n=3)
          c.post(1_300, 1, first[0], n=3, **first[1])
          c.pre(1_700, 1, n=3)
          c.post(2_200, 1, "Here it is.", n=3)
          c.stop(2_300)
          c.reply(3, "Here it is.", 1)
          c.user(4, "Q2")
          c.pre(2_500, 0, n=5, user="Q2")
          c.reply(5, "Second", 0)
          c.post(3_000, 0, "Second", n=5)
          c.stop(3_100, 2)
          hooks = _hook_rows(c)
          self.assertEqual([h[:2] for h in hooks], [("LLM_RESPONSE", "OK")] * 2)
          self.assertEqual(_attrs(_step_rows(c.rows)[3]).get("fallback_event_id"), hooks[1][3] if full else None)
          calls = 4 if full else 5
          self.assertEqual((c.view(), c.query3()), ([("RESPONSE", None)] * calls, [None] * calls))
          self.assertEqual([e.get("k") for e in c.state()["llm_reports"]], [True, None, True if full else None, True])

  def test_step_of_the_next_call_at_the_same_start_names_no_hook_row(self) -> None:
    """Call 0 writes no step, so call 1 starts at the same count of steps.

    A tool hook reads call 1's step before call 1's report. The step names
    call 1, so it names no hook row of call 0, and the three calls count as three.
    """
    for first in ({"error": ERR}, {}):
      for privacy in _MODES:
        with self.subTest(first=first, privacy=privacy):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          c.post(1_300, 0, "Partial", n=1, **first)
          c.pre(1_400, 1, n=1)
          c.reply(1, "Running tool.", 1, tool_calls=latency_tests._RUN)
          c.tool(1_500, 1_600, 2)
          c.post(1_700, 1, "Running tool.", n=1)
          c.pre(1_800, 2, n=3)
          c.reply(3, "Done.", 2)
          c.post(2_000, 2, "Done.", n=3)
          c.stop(2_100)
          self.assertEqual([h[:2] for h in _hook_rows(c)], [("LLM_RESPONSE", "OK")])
          self.assertEqual({i: _attrs(r).get("fallback_event_id") for i, r in _step_rows(c.rows).items()}, {1: None, 3: None})
          self.assertEqual((c.view(), c.query3()), ([("RESPONSE", None)] * 3, [None] * 3))

  def test_step_of_a_retry_at_the_same_start_names_no_hook_row_of_the_first_attempt_under_full(self) -> None:
    """Call 0's first attempt writes no step, so its retry starts at the same count of steps.

    A tool hook reads the retry's step before the retry's report. Under
    `full`, the step has another reply than the first attempt's report, so it
    names no hook row, and the two attempts and call 1 count as three calls.
    Before, the step named the first attempt's hook row by its position alone,
    so they counted as two. Under `metadata_only`, when the step's reply is
    cut short, or when it is the same reply, the step still names it.
    """
    for first in ({"error": ERR}, {}):
      for privacy in _MODES:
        for retry, fields in (("Running tool.", {}), ("Running tool.", {"truncated_fields": ["content"]}), ("Partial", {})):
          with self.subTest(first=first, privacy=privacy, retry=retry, fields=fields):
            told = privacy == "full" and retry != "Partial" and not fields
            c = self.conv(privacy)
            c.user(0, "Q1")
            c.pre(1_000, 0, n=1)
            c.post(1_300, 0, "Partial", n=1, **first)
            c.pre(1_400, 0, n=1)
            c.reply(1, retry, 0, tool_calls=latency_tests._RUN, **fields)
            c.tool(1_500, 1_600, 2)
            c.post(1_700, 0, retry, n=1)
            c.pre(1_800, 1, n=3)
            c.reply(3, "Done.", 1)
            c.post(2_000, 1, "Done.", n=3)
            c.stop(2_100)
            hooks = _hook_rows(c)
            self.assertEqual([h[:2] for h in hooks], [("LLM_RESPONSE", "OK")])
            self.assertEqual({i: _attrs(r).get("fallback_event_id") for i, r in _step_rows(c.rows).items()}, {1: None if told else hooks[0][3], 3: None})
            calls = 3 if told else 2
            self.assertEqual((c.view(), c.query3()), ([("RESPONSE", None)] * calls, [None] * calls))
            self.assertEqual([e.get("k") for e in c.state()["llm_reports"]], [None if told else True, True, True])

  def test_step_of_a_later_call_that_only_the_hooks_name_names_no_hook_row(self) -> None:
    """Turn 1's call 0 writes no step, so turn 2's call 1 starts at the same count of steps.

    The step does not say its call, but the hooks of turn 2 confirm that it is
    call 1's, also when a tool hook reads it. So it names no hook row of call 0,
    nor is it that call's error, and the two calls count as two.
    """
    run = {"tool_calls": latency_tests._RUN}
    cases = (
        # Call 0's report, call 1's step, whether a tool hook reads the step,
        # and the type of call 0's hook row.
        ("the same error", ("API Error: timeout", {"error": "timeout"}), ("API Error: timeout", {}), False, "LLM_ERROR"),
        ("a reply", ("Partial", {}), ("Running tool.", run), False, "LLM_RESPONSE"),
        ("a reply that a tool hook reads", ("Partial", {}), ("Running tool.", run), True, "LLM_RESPONSE"),
    )
    for name, (said, failed), (text, fields), tool, kind in cases:
      for privacy in _MODES:
        with self.subTest(name, privacy=privacy):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          c.post(1_300, 0, said, n=1, **failed)
          c.stop(1_400)
          c.pre(2_000, 1, n=1)
          c.reply(1, text, **fields)
          if tool:
            c.tool(2_100, 2_200, 2)
          c.stop(2_500, 2)
          step = _step_rows(c.rows)[1]
          self.assertEqual((step["event_type"], _attrs(step).get("call_index"), _attrs(step).get("call_index_inferred")), ("LLM_RESPONSE", 1, False))
          self.assertIsNone(_attrs(step).get("fallback_event_id"))
          self.assertEqual([e.get("k") for e in c.state()["llm_reports"]], [None])
          self.assertEqual(_view_steps(c.rows), [(kind, None), ("LLM_RESPONSE", 1)])

  def test_failed_report_that_comes_again_in_its_turn_counts_once(self) -> None:
    """The same failed report of call 0 comes twice in its turn, and its step is read before, between or after the two.

    The hook gives the second the event id of the first one's hook row, so
    the step names that row wherever it is read, and the view and Sample
    Queries 5 and 7 count one error. Before, a message read between the two
    named no hook row, so they counted two. Under `metadata_only`, an echo
    that the `Stop` reads after both stays a reply (see the README). A second
    report with other thinking can be another attempt, so a message between
    the two names neither, as before.
    """
    for order in ("S12", "1S2", "12S"):
      for step in ("message", "echo"):
        for execution in ({}, {"executionId": "exec-1"}):
          for privacy in _MODES:
            with self.subTest(order=order, step=step, execution=execution, privacy=privacy):
              c = self.conv(privacy)
              c.user(0, "Q1")
              c.pre(1_000, 0, n=1, **execution)
              times = iter((1_300, 1_400))
              for event in order:
                if event != "S":
                  c.post(next(times), 0, None, n=1, error=ERR, modelThinking="Hmm", **execution)
                elif step == "message":
                  c.error(1, ERR)
                else:
                  c.reply(1, TEXT)
              c.stop(1_500)
              limit = privacy == "metadata_only" and step == "echo" and order == "12S"
              self.assertEqual(sorted(t for t, _ in c.view()), ["ERROR", "RESPONSE"] if limit else ["ERROR"])
              (turn,) = latency_tests.sql_tests._eval_sample_query_rows(5, c.rows)
              (day,) = latency_tests.sql_tests._eval_sample_query_rows(7, c.rows)
              self.assertEqual((turn["error_rows"], day["error_rows"]), (1, 1))
    for execution in ({}, {"executionId": "exec-1"}):
      for privacy in _MODES:
        with self.subTest("other thinking", execution=execution, privacy=privacy):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1, **execution)
          c.post(1_300, 0, None, n=1, error=ERR, modelThinking="Hmm", **execution)
          c.error(1, ERR)
          c.post(1_400, 0, None, n=1, error=ERR, modelThinking="Other", **execution)
          c.stop(1_500)
          self.assertEqual([t for t, _ in c.view()], ["ERROR", "ERROR"])

  def test_echo_and_message_of_a_report_without_its_position_count_once_under_full(self) -> None:
    """A failed report gives no call number, step index nor count, and its echo and the echo's message are read after it.

    Under `full`, the message is of the echo's failure, so the echo is the one
    step that says the report's error, and it names the report's hook row.
    Before, the message said the error too, so neither step named the hook
    row, and the failure counted twice, as it still does under
    `metadata_only` (see the README).
    """
    for privacy in _MODES:
      with self.subTest(privacy=privacy):
        full = privacy == "full"
        c = self.conv(privacy)
        c.user(0, "Q1")
        c.pre(1_000, None)
        c.post(1_300, None, None, error=ERR, modelThinking="Hmm")
        c.reply(1, TEXT)
        c.error(2, ERR)
        c.stop(1_500)
        (hook,) = _hook_rows(c)
        steps = _step_rows(c.rows)
        self.assertEqual(_attrs(steps[1]).get("fallback_event_id"), hook[3] if full else None)
        self.assertEqual(_attrs(steps[2]).get("error_of"), steps[1]["event_id"])
        self.assertEqual([t for t, _ in c.view()], ["ERROR"] * (1 if full else 2))

  def test_message_of_an_echo_of_an_earlier_hook_names_no_report_without_its_position(self) -> None:
    """Call 0 fails and its echo is an `LLM_ERROR`; call 1 fails with the same error, and its report gives no step index nor count.

    A later hook reads the echo's `ERROR_MESSAGE` step, which, under `full`,
    names the echo in `error_of`: it is of the echo's failure, so it names no
    hook row, and the two failures count as two. Before, it named call 1's
    hook row too, so the view left out both, and they counted as one. This
    holds when call 1's `PreInvocation` hook is lost or puts its start after
    the message. When that hook puts the start at the message, the message
    can be call 1's, so it names call 1's hook row and no echo, as before.
    Under `metadata_only` no echo is kept, so the message counts as well (see
    the README).
    """
    for pre, paired in ((None, True), ({"n": 3}, True), ({}, False)):
      for privacy in _MODES:
        with self.subTest(pre=pre, privacy=privacy):
          full = privacy == "full"
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          c.reply(1, TEXT)
          c.post(1_300, 0, TEXT, n=1, error=ERR)
          if pre is not None:
            c.pre(1_400, 1, **pre)
          c.post(1_500, 1, None, error=ERR, modelThinking="Hmm")
          c.error(2, ERR)
          c.stop(1_700)
          (hook,) = _hook_rows(c)
          steps = _step_rows(c.rows)
          self.assertEqual((hook[0], steps[1]["event_type"]), ("LLM_ERROR", "LLM_ERROR"))
          message = _attrs(steps[2])
          self.assertEqual(message.get("error_of"), steps[1]["event_id"] if full and paired else None)
          self.assertEqual(message.get("fallback_event_id"), hook[3] if full and not paired else None)
          view = [("LLM_ERROR", None), ("LLM_ERROR", 1), ("LLM_ERROR", 2)]
          if full:
            view.remove(("LLM_ERROR", 2) if paired else ("LLM_ERROR", None))
          self.assertEqual(_view_steps(c.rows), view)
          (turn,) = latency_tests.sql_tests._eval_sample_query_rows(5, c.rows)
          (day,) = latency_tests.sql_tests._eval_sample_query_rows(7, c.rows)
          self.assertEqual((turn["error_rows"], day["error_rows"]), (2, 2) if full else (3, 3))

  def test_late_echo_of_an_earlier_turn_names_no_report_of_the_next_without_its_position(self) -> None:
    """Turn 1's call fails at step 1 and writes no hook row; turn 2's call fails with the same error, and its report gives no step index nor count.

    Turn 2's `Stop` reads the echo at step 1 and its `ERROR_MESSAGE` step.
    The echo is of turn 1's failure, and its message of the echo's, so
    neither names turn 2's hook row, and the view and Sample Queries 5 and 7
    count two errors. Before, under `full`, the echo named that hook row, so
    the view left out the hook row and the message, and they counted one.
    The echo names no hook row without its message either. Under `full`,
    turn 2's own echo names it. Under `metadata_only` that echo names
    nothing, so without call numbers turn 2's failure counts twice, and an
    echo read without its message stays a reply (see the README).
    """
    for call in (None, 0):
      for steps in ("message", "echo alone", "turn 2's echo"):
        for privacy in _MODES:
          with self.subTest(call=call, steps=steps, privacy=privacy):
            full = privacy == "full"
            c = self.conv(privacy)
            c.user(0, "Q1")
            c.pre(1_000, call, n=1)
            c.post(1_300, call, None, n=1, stepIdx=1, error=ERR)
            c.stop(1_400)
            c.pre(2_000, call, n=4, user="Q2")
            c.post(2_300, call, None, error=ERR, modelThinking="Hmm")
            c.reply(1, TEXT)
            if steps != "echo alone":
              c.error(2, ERR)
            c.user(3, "Q2")
            if steps == "turn 2's echo":
              c.reply(4, TEXT)
              c.error(5, ERR)
            c.stop(2_500, 2)
            view = {
                "message": [("LLM_ERROR", None), ("LLM_ERROR", 1)],
                "echo alone": [("LLM_ERROR", None), ("LLM_ERROR" if full else "LLM_RESPONSE", 1)],
                "turn 2's echo": [*([] if full or call == 0 else [("LLM_ERROR", None)]), ("LLM_ERROR", 1), ("LLM_ERROR", 4)],
            }[steps]
            errors = sum(t == "LLM_ERROR" for t, _ in view)
            turns = latency_tests.sql_tests._eval_sample_query_rows(5, c.rows)
            days = latency_tests.sql_tests._eval_sample_query_rows(7, c.rows)
            found = sum(t == "LLM_ERROR" for t, _ in _view_steps(c.rows))
            self.assertEqual((found, sum(t["error_rows"] for t in turns), sum(d["error_rows"] for d in days)), (errors,) * 3)
            self.assertEqual(_view_steps(c.rows), view)
            (hook,) = _hook_rows(c)
            named = {i: _attrs(r).get("fallback_event_id") for i, r in _step_rows(c.rows).items()}
            rows = {"message": [1, 2], "echo alone": [1], "turn 2's echo": [1, 2, 4, 5]}[steps]
            self.assertEqual(named, {i: hook[3] if full and i == 4 else None for i in rows})

  def test_late_echo_without_a_position_names_no_report_of_a_call_that_starts_after_it(self) -> None:
    """Turn 1's call fails without a step index or count and writes no hook row; turn 2's call, which starts at step 4, fails with the same error without either.

    The echo at step 1 and its `ERROR_MESSAGE` step come before the start
    that turn 2's `PreInvocation` hook gave, so they are not of turn 2's
    call: neither names its hook row, and the view and Sample Queries 5 and
    7 count two errors. Before, under `full`, the echo named that hook row,
    so the view left out the hook row and the message, and they counted
    one. This holds when turn 3's hooks first read the steps too. Under
    `full`, turn 2's own echo, at its start, names the hook row. Under
    `metadata_only` that echo names nothing, so without call numbers turn
    2's failure counts twice, and an echo read without its message stays a
    reply (see the README).
    """
    for call in (None, 0):
      for steps in ("message", "echo alone", "turn 2's echo", "read by turn 3"):
        for privacy in _MODES:
          with self.subTest(call=call, steps=steps, privacy=privacy):
            full = privacy == "full"
            c = self.conv(privacy)
            c.user(0, "Q1")
            c.pre(1_000, call, n=1)
            c.post(1_300, call, None, error=ERR)
            c.stop(1_400)
            c.pre(2_000, call, n=4, user="Q2")
            c.post(2_300, call, None, error=ERR, modelThinking="Hmm")
            if steps == "read by turn 3":
              c.stop(2_500, 2)
            c.reply(1, TEXT)
            if steps != "echo alone":
              c.error(2, ERR)
            c.user(3, "Q2")
            if steps == "turn 2's echo":
              c.reply(4, TEXT)
              c.error(5, ERR)
            if steps == "read by turn 3":
              c.user(4, "Q3")
              c.pre(3_000, call, n=5, user="Q3")
              c.reply(5, "Done.")
              c.post(3_300, call, "Done.", n=5)
              c.stop(3_500, 3)
            else:
              c.stop(2_500, 2)
            view = {
                "message": [("LLM_ERROR", None), ("LLM_ERROR", 1)],
                "echo alone": [("LLM_ERROR", None), ("LLM_RESPONSE", 1)],
                "turn 2's echo": [*([] if full or call == 0 else [("LLM_ERROR", None)]), ("LLM_ERROR", 1), ("LLM_ERROR", 4)],
                "read by turn 3": [("LLM_ERROR", None), ("LLM_ERROR", 1), ("LLM_RESPONSE", 5)],
            }[steps]
            errors = sum(t == "LLM_ERROR" for t, _ in view)
            turns = latency_tests.sql_tests._eval_sample_query_rows(5, c.rows)
            days = latency_tests.sql_tests._eval_sample_query_rows(7, c.rows)
            found = sum(t == "LLM_ERROR" for t, _ in _view_steps(c.rows))
            self.assertEqual((found, sum(t["error_rows"] for t in turns), sum(d["error_rows"] for d in days)), (errors,) * 3)
            self.assertEqual(_view_steps(c.rows), view)
            (hook,) = _hook_rows(c)
            named = {i: _attrs(r).get("fallback_event_id") for i, r in _step_rows(c.rows).items()}
            rows = {"message": [1, 2], "echo alone": [1], "turn 2's echo": [1, 2, 4, 5], "read by turn 3": [1, 2, 5]}[steps]
            self.assertEqual(named, {i: hook[3] if full and i == 4 else None for i in rows})

  def test_late_echoes_of_two_earlier_failures_name_no_report_of_a_call_that_starts_after_them(self) -> None:
    """Turn 1 has two failed calls with the same error that write no hook rows, and only the first report gives where its call starts; turn 2's call, which starts at step 6, fails the same way without a step index or count.

    Both echoes and their messages come before turn 2's start, so none of
    them names turn 2's hook row, and three failures count as three. Before,
    under `full`, the first echo was the first call's, which left the second
    echo as the one step that says the error, so it named the hook row, and
    the three counted as two. Under `full`, turn 2's own echo, at its start,
    names the hook row; under `metadata_only` it names nothing, so without
    call numbers turn 2's failure counts twice.
    """
    for call in (None, 0):
      for own in (False, True):
        for privacy in _MODES:
          with self.subTest(call=call, own=own, privacy=privacy):
            full = privacy == "full"
            later = None if call is None else call + 1
            c = self.conv(privacy)
            c.user(0, "Q1")
            c.pre(1_000, call, n=1)
            c.post(1_300, call, None, n=1, stepIdx=1, error=ERR)
            c.pre(1_500, later, n=3)
            c.post(1_800, later, None, error=ERR)
            c.stop(1_900)
            c.pre(2_000, call, n=6, user="Q2")
            c.post(2_300, call, None, error=ERR, modelThinking="Hmm")
            c.reply(1, TEXT)
            c.error(2, ERR)
            c.reply(3, TEXT)
            c.error(4, ERR)
            c.user(5, "Q2")
            if own:
              c.reply(6, TEXT)
              c.error(7, ERR)
            c.stop(2_500, 2)
            hook_row = [] if own and (full or call == 0) else [("LLM_ERROR", None)]
            view = [*hook_row, ("LLM_ERROR", 1), ("LLM_ERROR", 3), *([("LLM_ERROR", 6)] if own else [])]
            turns = latency_tests.sql_tests._eval_sample_query_rows(5, c.rows)
            days = latency_tests.sql_tests._eval_sample_query_rows(7, c.rows)
            self.assertEqual((sum(t["error_rows"] for t in turns), sum(d["error_rows"] for d in days)), (len(view),) * 2)
            self.assertEqual(_view_steps(c.rows), view)
            (hook,) = _hook_rows(c)
            named = {i: _attrs(r).get("fallback_event_id") for i, r in _step_rows(c.rows).items()}
            self.assertEqual(named, {i: hook[3] if full and i == 6 else None for i in [1, 2, 3, 4, *([6, 7] if own else [])]})

  def test_late_echo_names_the_report_of_a_call_whose_start_is_unknown(self) -> None:
    """Turn 2's `PreInvocation` hook gives no `initialNumSteps` before any model step is written, so the hook knows no start for its call.

    Turn 1's failures write no hook rows, and turn 2's call fails with the
    same error without a step index or count. Under `full`, a late echo of
    turn 1, the one step that says the error, then names turn 2's hook row,
    so the view leaves out the hook row and that echo's message, and two
    failures count as one; with two failures in turn 1, the first echo is
    the first call's, so three count as two. When turn 2's own echo is read
    too, no step names the hook row, so turn 2's failure counts twice (see
    the README). Under `metadata_only` no step names such a report.
    """
    for failures in (1, 2):
      for own in (False, True):
        for privacy in _MODES:
          with self.subTest(failures=failures, own=own, privacy=privacy):
            full = privacy == "full"
            c = self.conv(privacy)
            c.user(0, "Q1")
            c.pre(1_000, None, n=1)
            if failures == 1:
              c.post(1_300, None, None, error=ERR)
            else:
              c.post(1_300, None, None, n=1, stepIdx=1, error=ERR)
              c.pre(1_500, None, n=3)
              c.post(1_800, None, None, error=ERR)
            c.stop(1_900)
            c.pre(2_000, None, user="Q2")
            self.assertEqual(c.state()["pre_inv_step_baseline"], 0)
            c.post(2_300, None, None, error=ERR, modelThinking="Hmm")
            echoes = list(range(1, 2 * failures, 2))
            for i in echoes:
              c.reply(i, TEXT)
              c.error(i + 1, ERR)
            c.user(2 * failures + 1, "Q2")
            if own:
              echoes.append(2 * failures + 2)
              c.reply(echoes[-1], TEXT)
              c.error(echoes[-1] + 1, ERR)
            c.stop(2_500, 2)
            late = echoes[-1] if full and not own else None  # The echo that names the hook row.
            view = [*([] if late else [("LLM_ERROR", None)]), *(("LLM_ERROR", i) for i in echoes)]
            turns = latency_tests.sql_tests._eval_sample_query_rows(5, c.rows)
            days = latency_tests.sql_tests._eval_sample_query_rows(7, c.rows)
            self.assertEqual((sum(t["error_rows"] for t in turns), sum(d["error_rows"] for d in days)), (len(view),) * 2)
            self.assertEqual(_view_steps(c.rows), view)
            (hook,) = _hook_rows(c)
            named = {i: _attrs(r).get("fallback_event_id") for i, r in _step_rows(c.rows).items()}
            self.assertEqual(named, {i: hook[3] if i == late else None for e in echoes for i in (e, e + 1)})

  def test_second_failure_of_a_call_that_alone_writes_a_step_counts_once(self) -> None:
    """Call 1 fails twice: the first failure writes a hook row, and only the second writes a step.

    The step is at the call's step count, so it names the first failure's
    hook row, and the two failures count as one error (see the README).
    """
    for privacy in _MODES:
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.reply(1, "Here it is.")
        c.post(1_300, 0, "Here it is.", n=1)
        c.pre(1_500, 1, n=2)
        c.post(1_800, 1, None, n=2, error=ERR, modelThinking="Hmm")
        c.pre(1_900, 1, n=2)
        c.post(2_100, 1, None, n=2, error=ERR)
        c.error(2, ERR)
        c.stop(2_200)
        (hook,) = _hook_rows(c)
        self.assertEqual(hook[0], "LLM_ERROR")
        self.assertEqual(_attrs(_step_rows(c.rows)[2]).get("fallback_event_id"), hook[3])
        self.assertEqual(_view_steps(c.rows), [("LLM_ERROR", 2), ("LLM_RESPONSE", 1)])

  def test_second_failure_with_another_error_counts_apart_under_full(self) -> None:
    """Call 1 fails twice with two errors: the first failure writes a hook row, and only the second writes a step.

    Under `full`, the step at the call's step count says another error than
    the first failure, so it names no hook row, and the two failures count
    as two. Under `metadata_only` no error is kept, so the step names the
    first failure's hook row, and they count as one (see the README).
    """
    for privacy in _MODES:
      with self.subTest(privacy=privacy):
        full = privacy == "full"
        c = self.conv(privacy)
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.reply(1, "Here it is.")
        c.post(1_300, 0, "Here it is.", n=1)
        c.pre(1_500, 1, n=2)
        c.post(1_800, 1, None, n=2, error="rate limit", modelThinking="Hmm")
        c.pre(1_900, 1, n=2)
        c.post(2_100, 1, None, n=2, error=ERR)
        c.error(2, ERR)
        c.stop(2_200)
        (hook,) = _hook_rows(c)
        self.assertEqual(_attrs(_step_rows(c.rows)[2]).get("fallback_event_id"), None if full else hook[3])
        self.assertEqual(_view_steps(c.rows), [*([("LLM_ERROR", None)] if full else []), ("LLM_ERROR", 2), ("LLM_RESPONSE", 1)])


_Q1 = {"lastUserInput": "Q1"}


def _again_in_next_turn(c, *, call=0, n=1, text="Done.", model=PRO, first=None, again=None, prompt="Q2", late=False):
  """A report of turn 1 that comes again while turn 2 runs, before turn 2's own.

  With `late`, the steps of turn 1 are only written once it came again. Returns
  the rows that the hook of the report that came again wrote.
  """
  c.user(0, "Q1")
  c.pre(1_000, call, n=1)
  if not late:
    c.reply(1, "Done.")
  c.post(1_300, call, "Done.", n=1, **(first or {}))
  c.stop(1_400)
  if not late:
    c.user(2, prompt)
  c.pre(2_000, call, n=3, user=prompt)
  rows = c.post(2_200, call, text, n=n, model=model, **(again or {}))
  if late:
    c.reply(1, "Done.")
    c.user(2, prompt)
  c.reply(3, "Here it is.")
  c.post(2_550, call, "Here it is.", n=3)
  c.stop(2_600, 2)
  return rows


class TestRedeliveredReports(latency_tests._LatencyTestCase):
  """A report that comes again in a later turn writes no second row (see llm_links).

  It has the call, model and outcome of a report that an earlier turn kept, and
  the same start, from before the turn's latest call, or, under `full` only and
  without a start, the same prompt, which is not the turn's, and reply.
  """

  def _check(self, c: latency_tests._Conversation, rows: list[dict[str, Any]], *, again: bool, text: str = "Done.") -> None:
    """Checks the rows when the report came again, or else that it wrote its hook row as before.

    One that came again leaves the running call its time. Another one does not.
    """
    def size(t: str) -> object:
      return t if c.privacy == "full" else len(t)

    hook = [] if again else [("RESPONSE", "hook", size(text), None)]
    self.assertEqual(c.llm(), [("RESPONSE", "step", size("Done."), 300), *hook, ("RESPONSE", "step", size("Here it is."), 550 if again else None)])
    self.assertEqual(len([r for r in rows if r["event_type"] in ("LLM_RESPONSE", "LLM_ERROR")]), 0 if again else 1)
    # Nor does the state keep it, so it claims no step against the first one.
    self.assertEqual(len(c.state()["llm_reports"]), 2 if again else 3)

  def test_report_that_comes_again_writes_no_row(self) -> None:
    """Also without a call number, when the view counted the call twice before."""
    for privacy in _MODES:
      for call in (0, None):
        for name, kwargs in (("the same report", {}), ("with the same prompt", {"first": _Q1, "again": _Q1})):
          with self.subTest(name, privacy=privacy, call=call):
            c = self.conv(privacy)
            self._check(c, _again_in_next_turn(c, call=call, **kwargs), again=True)
            self.assertEqual(c.view(), [("RESPONSE", 300), ("RESPONSE", 550)])

  def test_report_of_another_call_prompt_or_model_writes_its_row_as_before(self) -> None:
    for privacy in _MODES:
      for name, kwargs in (
          ("another prompt", {"first": _Q1, "again": {"lastUserInput": "Q0"}}),
          ("another model", {"model": latency_tests.FLASH}),
          ("another execution", {"again": {"executionId": "e9"}}),
          ("another execution number", {"again": {"executionNum": 2}}),
          ("no step count and no prompt", {"n": None}),
          ("no step count and this turn's prompt", {"n": None, "first": _Q1, "again": _Q1, "prompt": "Q1"}),
      ):
        with self.subTest(name, privacy=privacy):
          c = self.conv(privacy)
          self._check(c, _again_in_next_turn(c, **kwargs), again=False)

  def test_another_reply_tells_another_attempt_only_under_full(self) -> None:
    """Under `metadata_only` no digest of a reply is kept, so a second attempt of the call writes no row."""
    for privacy in _MODES:
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        self._check(c, _again_in_next_turn(c, text="Done!"), again=privacy == "metadata_only", text="Done!")

  def test_report_without_a_step_count_comes_again_by_its_prompt_and_reply_only_under_full(self) -> None:
    for privacy in _MODES:
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        self._check(c, _again_in_next_turn(c, n=None, first=_Q1, again=_Q1), again=privacy == "full")

  def test_late_step_names_the_hook_row_of_the_first_report(self) -> None:
    """The steps of turn 1 come after the report came again, and the call counts once.

    Under `metadata_only` nothing tells whether the step has the reply that was
    reported, so the call after it has no time.
    """
    for privacy in _MODES:
      for call in (0, None):
        with self.subTest(privacy=privacy, call=call):
          c = self.conv(privacy)
          rows = _again_in_next_turn(c, call=call, late=True)
          self.assertEqual([r for r in rows if r["event_type"] in ("LLM_RESPONSE", "LLM_ERROR")], [])
          hook = _hook_row_of_turn(c, 1)
          self.assertEqual(_attrs(_step_rows(c.rows)[1]).get("fallback_event_id"), hook["event_id"])
          self.assertEqual(c.view(), [("RESPONSE", None), ("RESPONSE", 550 if privacy == "full" else None)])

  def test_report_that_comes_again_after_the_next_turn_stopped_writes_no_row(self) -> None:
    """The hook took it for a report of the stopped turn: a retry of its own, or the one it never had.

    With one execution id for all reports, the report looks like a retry of the
    stopped turn's own. Before, it took the place of a turn that had no report,
    whose own late report then started another turn.
    """
    for privacy in _MODES:
      for name, x, reported, n, own, want in (
          ("after the turn's report", {"executionId": "e1"}, True, 1, False, "1sA 2hB"),
          ("in a turn without a report", {}, False, 1, False, "1sA"),
          ("before the turn's own late report", {}, False, 1, True, "1sA 2hB"),
          ("the turn's own late report", {}, False, 3, False, "1sA 2hB"),
      ):
        with self.subTest(name, privacy=privacy):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1, **x)
          c.reply(1, "Done.")
          c.post(1_300, 0, "Done.", n=1, **x)
          c.stop(1_400)
          c.user(2, "Q2")
          c.pre(2_000, 0, n=3, user="Q2", **x)
          if reported:
            c.post(2_300, 0, "Done.", n=3, **x)
          c.stop(2_400, 2)
          rows = c.post(2_500, 0, "Done.", n=n, **x)
          self.assertEqual(len([r for r in rows if r["event_type"] in ("LLM_RESPONSE", "LLM_ERROR")]), int(n == 3))
          if own:
            c.post(2_700, 0, "Bravo", n=3)
            self.assertEqual(c.llm()[-1], ("RESPONSE", "hook", "Bravo" if privacy == "full" else 5, None))
          self.assertEqual(_shape(c), (want, "2"))

  def test_failing_check_writes_the_row_as_before(self) -> None:
    """It costs only the entries of the reports that wrote no hook row, which each hook logs once."""
    for privacy in _MODES:
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        with mock.patch.object(llm_links, "is_redelivery", side_effect=RuntimeError("boom")):
          rows = _again_in_next_turn(c)
        size = (lambda t: t) if privacy == "full" else len
        hook = ("RESPONSE", "hook", size("Done."), None)
        self.assertEqual(c.llm(), [("RESPONSE", "step", size("Done."), 300), hook, ("RESPONSE", "step", size("Here it is."), None)])
        written = [r["event_id"] for r in rows if r["event_type"] in ("LLM_RESPONSE", "LLM_ERROR")]
        self.assertEqual(len(written), 1)
        self.assertEqual([e.get("e") for e in c.state()["llm_reports"]], written)
        self.assertEqual(_errors_log(c).count("LLM row plan skipped (RuntimeError)"), 3)


def _report_of_turn_1_in_turn_2(c, text, *, stop=True, **report):
  """Turn 1's report, of a call with no step, then the same report while turn 2 runs.

  The steps of turn 2 come later. Returns the rows of the hook of the report
  that came again.
  """
  c.pre(1_000, 0, executionId="e1")
  c.post(1_300, 0, text, executionId="e1", **report)
  if stop:
    c.stop(1_400)
  c.pre(2_000, 0, user="Q2", executionId="e2")
  return c.post(2_100, 0, text, executionId="e1", **report)


def _turn_2_stopped_on_another_transcript(c, *, reported):
  """Turn 1 on the first transcript, then turn 2 on a second one, which stops.

  With `reported`, turn 1's call had its report. Returns the first transcript.
  """
  first = c.tx
  c.user(0, "Q1")
  c.reply(1, "Ans1")
  c.pre(100, 0, n=1 if reported else None, executionId="ex-1")
  if reported:
    c.post(150, 0, "Ans1", n=1, executionId="ex-1")
  c.stop(200)
  c.tx = c.root / "tx2.jsonl"
  c.user(0, "Q2")
  c.pre(300, 0, user="Q2", executionId="ex-2")
  c.stop(350, 2)
  return first


def _turn_3_on_another_transcript(c, *, reported):
  """As `_turn_2_stopped_on_another_transcript`, then turn 3 runs on the second transcript."""
  first = _turn_2_stopped_on_another_transcript(c, reported=reported)
  c.pre(400, 0, n=1, user="Q3", executionId="ex-3")
  return first


def _written_again(path: Path) -> None:
  """Writes the file again in its place: a new file, with the same bytes."""
  new = path.with_name(path.name + ".new")
  new.write_bytes(path.read_bytes())
  new.replace(path)


def _late_report_of_the_last_call(c, last, *, step, ms):
  """The report of turn 1's last call (see `_turn_1_with_later_calls`), after the call's step if `step`.

  Returns the reply that the state keeps then, and its size.
  """
  if step:
    c.reply(last, "Secret")
  c.post(ms, 1, "Secret", n=last, executionId="e1")
  st = c.state()
  return st["last_assistant_text"], st["last_assistant_text_bytes"]


def _turn_1_with_later_calls(c, calls, *, reported, **tokens):
  """Turn 1 up to its Stop, under execution id e1. Its first call writes its step and runs a tool.

  Its later calls write no step, and the middle one of three runs a tool too.
  Each call is reported, but the last one only if `reported`, with the token
  usage in `tokens`. Returns the last call's step count.
  """
  e1 = {"executionId": "e1"}
  c.user(0, "Q1")
  c.pre(1_000, 0, n=1, **e1)
  c.reply(1, "Run", tool_calls=latency_tests._RUN)
  c.post(1_100, 0, "Run", n=1, **e1)
  c.tool(1_200, 1_300, 2)
  if calls == 3:
    c.pre(1_400, 1, n=3, **e1)
    c.post(1_450, 1, "Run2", n=3, **e1)
    c.tool(1_460, 1_470, 4)
  last = 2 * calls - 1
  c.pre(1_480, calls - 1, n=last, **e1)
  if reported:
    c.post(1_490, calls - 1, "Secret", n=last, **e1, **tokens)
  c.stop(1_500, **e1)
  return last


class TestReportsOfOtherTurns(latency_tests._LatencyTestCase):
  """A report that joins an earlier turn keeps that turn's entry. One that writes no row as a repeat keeps none while a later turn runs, nor after a Stop when it names another execution than the stopped turn's. Else its entry takes no step (see llm_links)."""

  def test_report_of_turn_1_in_turn_2_keeps_the_entry_of_turn_1(self) -> None:
    """Its hook row is turn 1's, and so is its entry, with or without a Stop between.

    So a step of turn 2 with the same reply, or that says the same error, names
    no hook row, and the view keeps both calls.
    """
    turn_1 = llm_links._digest("conv:inv-1")
    for privacy in _MODES:
      for name, text, report, kind in (
          ("a reply", "Done.", {}, "LLM_RESPONSE"),
          ("an error alone", "API Error: quota", {"error": "quota", "lastUserInput": "Q1"}, "LLM_ERROR"),
      ):
        for stop in (True, False):
          with self.subTest(name, privacy=privacy, stop=stop):
            c = self.conv(privacy)
            rows = _report_of_turn_1_in_turn_2(c, text, stop=stop, **report)
            self.assertEqual([r["invocation_id"] for r in rows if r["event_type"] in ("LLM_RESPONSE", "LLM_ERROR")], ["conv:inv-1"])
            self.assertEqual([e["t"] for e in c.state()["llm_reports"]], [turn_1])
            c.user(0, "Q2")
            if kind == "LLM_ERROR":
              c.error(1, "quota")
            else:
              c.reply(1, "Done.")
            step = _step_rows(c.stop(2_500, 2))[1]
            self.assertNotIn("fallback_event_id", _attrs(step))
            self.assertEqual(_view_steps(c.rows), [(kind, None), (kind, 1)])

  def test_report_that_joined_turn_1_and_comes_again_writes_no_row(self) -> None:
    """Its entry stays turn 1's, so once a later call of turn 2 starts, the report is known when it comes again."""
    turn_1 = llm_links._digest("conv:inv-1")
    report = {"n": 1, "lastUserInput": "Q1"}
    for privacy in _MODES:
      for stop in (True, False):
        with self.subTest(privacy=privacy, stop=stop):
          c = self.conv(privacy)
          _report_of_turn_1_in_turn_2(c, "Done.", stop=stop, **report)
          c.user(0, "Q2")
          c.reply(1, "Run", tool_calls=latency_tests._RUN)
          c.step(2, "RUN_COMMAND", content="ok")
          c.pre(2_200, 1, n=3, user="Q2", executionId="e2")
          rows = c.post(2_300, 0, "Done.", executionId="e1", **report)
          self.assertEqual([r for r in rows if r["event_type"] in ("LLM_RESPONSE", "LLM_ERROR")], [])
          self.assertEqual([e["t"] for e in c.state()["llm_reports"]], [turn_1])

  def test_report_that_writes_no_row_as_a_repeat_keeps_no_entry(self) -> None:
    """A failed report of turn 1's call while turn 3 runs on another transcript.

    Whether it names turn 1's transcript, this one, or this one written again
    in its place, the hook writes no row for it. Before, it kept an entry of
    turn 3 in this transcript, which under `full` could turn the reply of
    turn 3 at the report's step into an error.
    """
    for privacy in _MODES:
      for named in ("first", "this", "rewritten"):
        for reported in (False, True):
          with self.subTest(privacy=privacy, named=named, reported=reported):
            c = self.conv(privacy)
            first = _turn_3_on_another_transcript(c, reported=reported)
            kept = c.state().get("llm_reports")
            if named == "rewritten":
              _written_again(c.tx)
            where = {"transcriptPath": str(first)} if named == "first" else {}
            rows = c.post(450, 0, "API Error: boom", n=1, stepIdx=1, executionId="ex-1", lastUserInput="Q1", error="boom", **where)
            self.assertEqual([r for r in rows if r["event_type"] in ("LLM_RESPONSE", "LLM_ERROR")], [])
            self.assertEqual(c.state().get("llm_reports"), kept)
            c.reply(1, "Result: boom")
            step = _step_rows(c.stop(500, 3))[1]
            self.assertEqual((step["event_type"], step["status"]), ("LLM_RESPONSE", "OK"))

  def test_report_after_a_stop_that_writes_no_row_as_a_repeat_takes_no_step(self) -> None:
    """The same failed report, after turn 2's Stop, without a prompt.

    The hook writes no row for it, and it names another execution than turn
    2's, so it keeps no entry, whichever transcript it names. Before, an entry
    of it took step 1 here, so under `full` the reply of turn 3 at that step
    became an error.
    """
    for privacy in _MODES:
      for stale in (True, False):
        for reported in (False, True):
          with self.subTest(privacy=privacy, stale=stale, reported=reported):
            c = self.conv(privacy)
            first = _turn_2_stopped_on_another_transcript(c, reported=reported)
            kept = c.state().get("llm_reports")
            where = {"transcriptPath": str(first)} if stale else {}
            rows = c.post(380, 0, "API Error: boom", n=1, stepIdx=1, executionId="ex-1", error="boom", **where)
            self.assertEqual([r for r in rows if r["event_type"] in ("LLM_RESPONSE", "LLM_ERROR")], [])
            self.assertEqual(c.state().get("llm_reports"), kept)
            c.pre(400, 0, n=1, user="Q3", executionId="ex-3")
            c.reply(1, "Result: boom")
            step = _step_rows(c.stop(500, 3))[1]
            self.assertEqual((step["event_type"], step["status"]), ("LLM_RESPONSE", "OK"))

  def test_late_report_after_a_stop_puts_no_call_start_in_the_next_turn(self) -> None:
    """Turn 1's call is at step 2, and its failed report comes after turn 2's Stop.

    Turn 2 ran on another transcript, or on the first one written again in its
    place, which the report names. It names turn 1's execution, which the state
    knows, so it keeps no entry, also when turn 2 has no execution id. Turn 3
    there has the rows it has without it: an echo at step 1 that the message at
    step 2 names, or an echo at step 2, after a system message, that turn 3's
    report makes an error. Before, its entry put a call start at step 2, so the
    message counted a second failed call, or the echo stayed a reply.
    """
    llm = ("LLM_RESPONSE", "LLM_ERROR")
    for privacy in _MODES:
      for rewritten, message, turn_2_ex in ((False, True, "ex-2"), (False, False, "ex-2"), (True, True, "ex-2"), (False, True, None)):
        with self.subTest(privacy=privacy, rewritten=rewritten, message=message, turn_2_ex=turn_2_ex):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.step(1, "RUN_COMMAND", content="ok")
          c.reply(2, "Ans1")
          c.pre(100, 0, n=2, executionId="ex-1")
          c.post(150, 0, "Ans1", n=2, executionId="ex-1")
          c.stop(200)
          if rewritten:
            c.tx.unlink()
          else:
            c.tx = c.root / "tx2.jsonl"
          c.user(0, "Q2")
          c.pre(300, 0, user="Q2", **({"executionId": turn_2_ex} if turn_2_ex else {}))
          c.stop(350, 2)
          kept = c.state().get("llm_reports")
          rows = c.post(380, 0, "API Error: boom", n=2, stepIdx=2, executionId="ex-1", error="boom")
          self.assertEqual([r for r in rows if r["event_type"] in llm], [])
          self.assertEqual(c.state().get("llm_reports"), kept)
          c.pre(400, 0, n=1, user="Q3", executionId="ex-3")
          if message:
            c.reply(1, "API Error: timeout")
            c.error(2, "timeout")
            steps = _step_rows(c.stop(500, 3))
            self.assertEqual(steps[1]["event_type"], "LLM_ERROR")
            self.assertEqual(_attrs(steps[2])["error_of"], steps[1]["event_id"])
            self.assertEqual(_view_steps(c.rows), [("LLM_ERROR", 1), ("LLM_RESPONSE", 2)])
          else:
            c.step(1, "SYSTEM_MESSAGE", content="note")
            c.reply(2, "API Error: timeout")
            rows = c.post(450, 0, "API Error: timeout", n=1, executionId="ex-3", error="timeout") + c.stop(500, 3)
            self.assertEqual([(r["event_type"], _attrs(r).get("step_index")) for r in rows if r["event_type"] in llm], [("LLM_ERROR", 2)])

  def test_report_after_a_stop_that_writes_no_row_is_known_when_it_comes_again(self) -> None:
    """Turn 1's Stop wrote the step of its call, so the report after it writes no row, but keeps an entry.

    So when the report comes again while turn 2 runs, the hook writes no second
    row for the call. That holds when neither the turn nor the report has an
    execution id, when only the turn has one, and when both have the same; and
    under `full`, which knows the step by its reply, when only the report has
    one: nothing ties that execution to another turn.
    """
    turn_1 = llm_links._digest("conv:inv-1")
    for privacy in _MODES:
      only_report = ((None, "e1"),) if privacy == "full" else ()
      for turn_ex, report_ex in ((None, None), ("e1", None), ("e1", "e1"), *only_report):
        with self.subTest(privacy=privacy, turn_ex=turn_ex, report_ex=report_ex):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1, **({"executionId": turn_ex} if turn_ex else {}))
          c.reply(1, "A1")
          c.stop(1_500)
          llm = ("LLM_RESPONSE", "LLM_ERROR")
          report = {"n": 1, **_Q1, **({"executionId": report_ex} if report_ex else {})}
          self.assertEqual([r for r in c.post(1_600, 0, "A1", **report) if r["event_type"] in llm], [])
          self.assertEqual([e["t"] for e in c.state()["llm_reports"]], [turn_1])
          c.user(2, "Q2")
          c.pre(2_000, 0, n=3, user="Q2", executionId="e2")
          self.assertEqual([r for r in c.post(2_100, 0, "A1", **report) if r["event_type"] in llm], [])
          self.assertEqual(_view_steps(c.rows), [("LLM_RESPONSE", 1)])

  def test_report_of_turn_1_that_its_dry_run_holds_keeps_no_entry(self) -> None:
    """After a SessionStart that ends the dry run, it writes no live row, and keeps no entry of turn 2."""
    for privacy in _MODES:
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        c.env["BQAA_DRY_RUN"] = "true"
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1, executionId="e1")
        c.post(1_300, 0, "Done.", n=1, executionId="e1", lastUserInput="Q1")
        c.stop(1_400)
        del c.env["BQAA_DRY_RUN"]
        c.fire("start", 1_500)
        kept = c.state()["llm_reports"]
        c.pre(2_000, 0, user="Q2", executionId="e2")
        rows = c.post(2_100, 0, "Done.", n=1, executionId="e1", lastUserInput="Q1")
        self.assertEqual([r for r in rows if r["event_type"] in ("LLM_RESPONSE", "LLM_ERROR")], [])
        self.assertEqual(c.state()["llm_reports"], kept)

  def test_report_of_a_dry_run_that_comes_again_once_live_writes_no_row(self) -> None:
    """Turn 1's failed call writes no step, and its report, without a step or an execution id, comes again once live.

    It comes after the SessionStart that ends the dry run, and before a prompt
    or a call, with the same start, thinking and error. So it is the report
    of the dry run's hook row once more: it writes no row, keeps no entry,
    and turn 1 stays stopped. A live turn 2 then writes its own rows. Before,
    the report started turn 2 and wrote a live error row there, with its error
    under `full`. After a prompt, a call or a replaced transcript, or with
    another start, other thinking or other token usage, it writes its row in
    turn 2, as before, and
    so it does, as a dry run's row, while the dry run goes on. Under
    `metadata_only` no digest of the error is kept, so another error counts as
    the same one.
    """
    err, think = "Internal project Apollo rejected the job", "Weighing the Apollo budget"
    usage = {"inputTokens": 100, "outputTokens": 7}
    kinds = ("LLM_RESPONSE", "LLM_ERROR", "AGENT_RESPONSE")
    cases = (
        # What comes before the report comes again, the fields that it has
        # more in turn 1 and those that differ then, and whether it writes a
        # row under `full` and `metadata_only`.
        ("nothing", None, {}, {}, (False, False)),
        ("no SessionStart", "dry", {}, {}, (True, True)),
        ("a prompt", lambda c: c.user(1, "Q2"), {}, {}, (True, True)),
        ("a call", lambda c: c.pre(1_350, 0, n=1), {}, {}, (True, True)),
        ("a replaced transcript", lambda c: c.tx.write_text("", encoding="utf-8"), {}, {}, (True, True)),
        ("another start", None, {}, {"n": 2}, (True, True)),
        ("other thinking", None, {}, {"modelThinking": "Other thought"}, (True, True)),
        ("another error", None, {}, {"error": "Other failure"}, (True, False)),
        ("the same token usage", None, usage, {}, (False, False)),
        ("other token usage", None, usage, {"inputTokens": 101}, (True, True)),
    )
    for name, between, first, again, writes in cases:
      for privacy, written in zip(_MODES, writes):
        for pre in (True, False):
          with self.subTest(name, privacy=privacy, pre=pre):
            c = self.conv(privacy)
            c.env["BQAA_DRY_RUN"] = "true"
            c.user(0, "Q1")
            if pre:
              c.pre(1_000, 0, n=1)
            report = {"n": 1, "modelThinking": think, "error": err, **first}
            c.post(1_100, 0, None, **report)
            c.stop(1_200)
            del c.env["BQAA_DRY_RUN"]
            if between != "dry":
              c.fire("start", 1_300)
            if callable(between):
              between(c)
            kept = c.state()["llm_reports"]
            rows = c.post(1_400, 0, None, **{**report, **again})
            self.assertEqual([(r["invocation_id"], r["event_type"]) for r in rows if r["event_type"] in kinds], [("conv:inv-2", "LLM_ERROR")] if written else [])
            if written:
              self.assertEqual(bool(c.state().get("dry_run")), between == "dry")
              continue
            st = c.state()
            self.assertEqual((st["turn_active"], st["invocation_id"], st["llm_reports"]), (False, "conv:inv-1", kept))
            live = len(c.rows)
            c.user(1, "Q2")
            c.pre(2_000, 0, n=2, user="Q2")
            c.reply(2, "Second", 0)
            c.post(2_100, 0, "Second", n=2)
            c.stop(2_200, 2)
            got = [(r["invocation_id"], r["event_type"], _attrs(r).get("source")) for r in c.rows[live:] if r["event_type"] in kinds]
            self.assertEqual(got, [("conv:inv-2", "LLM_RESPONSE", "MODEL"), ("conv:inv-2", "AGENT_RESPONSE", None)])

  def test_report_of_a_dry_run_turn_with_another_outcome_writes_no_live_row(self) -> None:
    """Turn 1's report comes again once live, with another outcome than in the dry run.

    An execution id, a step index or nothing ties it to turn 1, also when the
    report has no step count. Whether it comes after turn 2's Stop, while turn
    2 runs, or in a turn 2 that writes no reply, it writes no live row and
    keeps no entry, and turn 2's answer is not its reply. Before, the other
    outcome made it a call of turn 2. When turn 1 ran live, the report writes a
    row of its own, as before.
    """
    err = "stream reset"
    echo = f"API Error: {err}"
    x = ({"executionId": "e1"}, {"executionId": "e1"}, {"executionId": "e2"})
    cases = (
        # How the report is tied to turn 1 (ids of turn 1's PreInvocation and
        # report, and of turn 2's hooks), when it comes again, and its text
        # and fields in turn 1 and then. The report's step count is 1 unless
        # it has none (n=None).
        ("an execution id", x, "after Stop", ("Done.", {}), ("Done.", {"error": err}), (True, False)),
        ("an execution id, without a step count", (x[0], {**x[1], "n": None}, x[2]), "after Stop", ("Done.", {}), ("Done.", {"error": err}), (True, False)),
        ("a step index", ({}, {"stepIdx": 1}, {}), "in turn 2", (echo, {"error": err}), (echo, {}), (True,)),
        ("nothing", ({}, {}, {}), "in turn 2", (echo, {"error": err}), ("Here it is.", {}), (True,)),
        ("nothing", ({}, {}, {}), "in turn 2 without a reply", (err, {}), (err, {"error": err}), (True,)),
    )
    kinds = ("LLM_RESPONSE", "LLM_ERROR", "AGENT_RESPONSE")
    for privacy in _MODES:
      for name, (pre, report, named), when, (text_1, fields_1), (text_2, fields_2), dry_runs in cases:
        for dry_run in dry_runs:
          with self.subTest(name, privacy=privacy, when=when, dry_run=dry_run):
            c = self.conv(privacy)
            if dry_run:
              c.env["BQAA_DRY_RUN"] = "true"
            c.user(0, "Q1")
            c.pre(1_000, 0, n=1, **pre)
            c.post(1_300, 0, text_1, **{"n": 1, **report}, **fields_1)
            c.stop(1_400)
            c.env.pop("BQAA_DRY_RUN", None)
            c.fire("start", 1_500)
            first = [r["event_id"] for r in c.rows if r["event_type"] in kinds]
            live = len(c.rows)
            c.user(2, "Q2")
            c.pre(2_000, 0, n=3, user="Q2", **named)
            if when != "after Stop":
              kept = c.state()["llm_reports"]
              c.post(2_100, 0, text_2, **{"n": 1, **report}, **fields_2)
              self.assertEqual(c.state()["llm_reports"], kept)
            if when != "in turn 2 without a reply":
              c.reply(3, "Second", 0)
              c.post(2_400, 0, "Second", n=3, **named)
            c.stop(2_500, 2)
            if when == "after Stop":
              kept = c.state()["llm_reports"]
              c.post(3_000, 0, text_2, **{"n": 1, **report}, **fields_2)
              self.assertEqual(c.state()["llm_reports"] == kept, dry_run)
            rows = [r for r in c.rows[live:] if r["event_type"] in kinds]
            got = [(r["invocation_id"], r["event_type"], _attrs(r).get("source")) for r in rows]
            turn_2 = [] if "without" in when else [("conv:inv-2", "LLM_RESPONSE", "MODEL"), ("conv:inv-2", "AGENT_RESPONSE", None)]
            if dry_run:
              self.assertEqual(got, turn_2)
            else:
              self.assertEqual([g[1:] for g in got], [g[1:] for g in turn_2] + [("LLM_RESPONSE", "hook")])
              self.assertNotIn(rows[-1]["event_id"], first)

  def test_late_report_that_a_dry_run_holds_keeps_its_mark_once_live(self) -> None:
    """A report of a dry run's turn that comes after its Stop, once the hook is live, writes no live row.

    The turn wrote no model step, or the report has the reply of the turn's
    step (which only `full` keeps a digest of) or its execution id, or it is a
    retry of the turn's report with another outcome. Its entry keeps the dry
    run's mark, also when it writes no row, as an error without a text, so
    when the report comes again in turn 2 with another outcome, it writes no
    live row either, and turn 2's answer is not its reply. Before, the entry
    lost the mark.
    """
    kinds = ("LLM_RESPONSE", "LLM_ERROR", "AGENT_RESPONSE")
    reply, cut, error = ("Done.", {}), ("Done.", {"error": "boom"}), (None, {"error": "boom"})
    cases = (
        # Whether turn 1 wrote its step and its report, the ids of its hooks,
        # the late report and the one that comes again, and the modes.
        ("no model step", False, False, {}, reply, cut, _MODES),
        ("no model step, an error without a text", False, False, {}, error, reply, _MODES),
        ("a step with its reply", True, False, {}, reply, cut, ("full",)),
        ("a step and its execution id", True, False, {"executionId": "e1"}, reply, cut, _MODES),
        ("a retry with another outcome", True, True, {}, cut, reply, _MODES),
    )
    for name, step, reported, ids, (late_text, late), (again_text, again), modes in cases:
      for privacy in modes:
        with self.subTest(name, privacy=privacy):
          c = self.conv(privacy)
          c.env["BQAA_DRY_RUN"] = "true"
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1, **ids)
          if step:
            c.reply(1, "Done.")
          if reported:
            c.post(1_300, 0, "Done.", n=1, **ids)
          c.stop(1_400)
          del c.env["BQAA_DRY_RUN"]
          c.fire("start", 1_500)
          live = len(c.rows)
          c.post(1_600, 0, late_text, n=1, **ids, **late)
          self.assertEqual({e.get("dr") for e in c.state()["llm_reports"]}, {True})
          c.user(2, "Q2")
          c.pre(2_000, 0, n=3, user="Q2", **({"executionId": "e2"} if ids else {}))
          c.post(2_100, 0, again_text, n=1, **ids, **again)
          c.stop(2_500, 2)
          self.assertEqual([r["event_type"] for r in c.rows[live:] if r["event_type"] in kinds], [])

  def test_late_report_of_the_last_call_of_a_dry_run_turn_writes_no_live_row(self) -> None:
    """Turn 1's call 1 starts and its turn stops before the call's report, which comes once the hook is live.

    The report's execution id ties it to turn 1, whose dry run holds for it,
    so it writes no row and its entries keep the dry run's mark. Turn 2 then
    writes only its own rows. Before, the report wrote a live row.
    """
    e1 = {"executionId": "e1"}
    kinds = ("LLM_RESPONSE", "LLM_ERROR", "AGENT_RESPONSE")
    for privacy in _MODES:
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        c.env["BQAA_DRY_RUN"] = "true"
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1, **e1)
        c.reply(1, "Run", tool_calls=latency_tests._RUN)
        c.post(1_100, 0, "Run", n=1, **e1)
        c.tool(1_200, 1_300, 2)
        c.pre(1_400, 1, n=3, **e1)
        c.stop(1_500)
        del c.env["BQAA_DRY_RUN"]
        c.fire("start", 1_600)
        live = len(c.rows)
        self.assertEqual(c.post(1_700, 1, "Secret", n=3, **e1), [])
        st = c.state()
        self.assertEqual([st[k][-1].get("dr") for k in ("llm_reports", "recent_fallbacks", "last_turn_completed_calls")], [True] * 3)
        c.user(4, "Q2")
        c.pre(2_000, 0, n=5, user="Q2", executionId="e2")
        c.reply(5, "Second")
        c.post(2_100, 0, "Second", n=5, executionId="e2")
        c.stop(2_200, 2)
        got = [(r["invocation_id"], r["event_type"], _attrs(r).get("source")) for r in c.rows[live:] if r["event_type"] in kinds]
        self.assertEqual(got, [("conv:inv-2", "LLM_RESPONSE", "MODEL"), ("conv:inv-2", "AGENT_RESPONSE", None)])

  def test_late_report_that_a_dry_run_holds_keeps_no_reply_for_a_later_stop(self) -> None:
    """Turn 1's dry run holds for the late report of its last call, so the report keeps no reply.

    So a later Stop without a PreInvocation before it writes no live answer
    with that reply: turn 1's Stop that comes again, or turn 2's Stop when the
    user cancels turn 2 or after a tool. That holds whether the report comes
    before or after the SessionStart that ends the dry run, and also when the
    hook reads the call's step with the report. While the dry run goes on,
    the report keeps no reply either. Before, a report that came while the
    dry run went on kept its reply, which such a Stop wrote live once a
    SessionStart had ended the dry run. When turn 1 ran live, the report
    keeps its reply, as before.
    """
    held = ("turn 1's Stop again", "turn 2 cancelled", "turn 2 with a tool")
    for privacy in _MODES:
      for step in (False, True):
        for then in (*held, "a live turn 1", "a dry run that goes on"):
          for early in (False, True):
            with self.subTest(then, privacy=privacy, step=step, early=early):
              c = self.conv(privacy)
              if then != "a live turn 1":
                c.env["BQAA_DRY_RUN"] = "true"
              last = _turn_1_with_later_calls(c, 2, reported=False)
              if early:
                kept = _late_report_of_the_last_call(c, last, step=step, ms=1_550)
              if then != "a dry run that goes on":
                c.env.pop("BQAA_DRY_RUN", None)
              c.fire("start", 1_600)
              if not early:
                kept = _late_report_of_the_last_call(c, last, step=step, ms=1_700)
              live_reply = ("Secret" if privacy == "full" else "", 6)
              self.assertEqual(kept, live_reply if then == "a live turn 1" else ("", 0))
              live = len(c.rows)
              if then == "turn 1's Stop again":
                c.stop(1_800, executionId="e1")
              elif then in held:
                c.user(last + 1, "Q2")
                if then == "turn 2 cancelled":
                  c.fire("stop", 2_000, executionNum=2, terminationReason="USER_CANCELED", fullyIdle=True, executionId="e2")
                else:
                  c.tool(1_900, 1_950, last + 2)
                  c.stop(2_000, 2, executionId="e2")
              self.assertEqual([r for r in c.rows[live:] if r["event_type"] == "AGENT_RESPONSE"], [])

  def test_session_start_that_ends_a_dry_run_drops_the_reply_that_it_kept(self) -> None:
    """After turn 1's Stop, while the dry run goes on, a SessionStart reads a later reply of turn 1 and keeps it.

    The SessionStart that ends the dry run drops that reply, so turn 1's Stop
    that comes again writes no live answer with it. Before, that Stop wrote
    the reply live.
    """
    e1 = {"executionId": "e1"}
    for privacy in _MODES:
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        c.env["BQAA_DRY_RUN"] = "true"
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1, **e1)
        c.reply(1, "Done.")
        c.post(1_100, 0, "Done.", n=1, **e1)
        c.stop(1_200, **e1)
        c.reply(2, "Secret")
        c.fire("start", 1_300)
        self.assertEqual(c.state()["last_assistant_text_bytes"], 6)
        del c.env["BQAA_DRY_RUN"]
        c.fire("start", 1_400)
        st = c.state()
        self.assertEqual((st["dry_run"], st["last_assistant_text"], st["last_assistant_text_bytes"]), (False, "", 0))
        live = len(c.rows)
        c.stop(1_500, **e1)
        self.assertEqual([r for r in c.rows[live:] if r["event_type"] == "AGENT_RESPONSE"], [])

  def test_retry_after_the_stop_of_a_later_call_of_a_dry_run_turn_writes_no_live_row(self) -> None:
    """Turn 1's later call, which has no step, comes again with another outcome once the hook is live.

    The retry names turn 1's execution id and has the reply and token usage of
    the call's report, so it is a retry of that call in turn 1, though the
    call started after turn 1's last model step. Whether turn 1 reported the
    call before its Stop or after it, turn 1's dry run holds for the retry: it
    writes no row, its entry keeps the dry run's mark, and turn 1 stays
    stopped. Turn 2 then writes only its own rows. Before, the retry started a
    turn and wrote a live row there. When turn 1 ran live, the retry writes a
    row of its own in turn 1. A retry that gives no call number ties to no
    hook row, and stays in turn 1 as before: it writes no row after the dry
    run, and a row of its own after a live turn 1. With a sign of turn 2 (its
    execution id, prompt or execution number, or its prompt in the
    transcript), the retry starts turn 2 and writes its row there, as before.
    """
    kinds = ("LLM_RESPONSE", "LLM_ERROR", "AGENT_RESPONSE")
    usage = {"inputTokens": 100, "outputTokens": 7}
    # Turn 1's calls, whether it reported the last one before its Stop, the
    # call that the retry is of, and the token usage of that call's reports.
    cases = ((2, True, 1, {}), (2, False, 1, {}), (3, True, 1, {}), (3, True, 2, {}), (3, False, 2, {}), (2, True, 1, usage), (2, False, 1, usage))
    for privacy in _MODES:
      for calls, reported, call, tokens in cases:
        for dry_run in (True, False):
          with self.subTest(privacy=privacy, calls=calls, reported=reported, call=call, tokens=bool(tokens), dry_run=dry_run):
            c = self.conv(privacy)
            if dry_run:
              c.env["BQAA_DRY_RUN"] = "true"
            last = _turn_1_with_later_calls(c, calls, reported=reported, **tokens)
            c.env.pop("BQAA_DRY_RUN", None)
            c.fire("start", 1_600)
            if not reported:
              c.post(1_700, calls - 1, "Secret", n=last, executionId="e1", **tokens)
            live = len(c.rows)
            c.post(1_800, call, "Secret" if call == calls - 1 else "Run2", n=2 * call + 1, error="boom", executionId="e1", **tokens)
            st = c.state()
            self.assertEqual((st["turn_active"], st["invocation_id"]), (False, "conv:inv-1"))
            self.assertEqual({e.get("dr") for e in st["llm_reports"]}, {True} if dry_run else {None})
            c.user(last + 1, "Q2")
            c.pre(2_000, 0, n=last + 2, user="Q2", executionId="e2")
            c.reply(last + 2, "Second")
            c.post(2_100, 0, "Second", n=last + 2, executionId="e2")
            c.stop(2_200, 2, executionId="e2")
            got = [(r["invocation_id"], r["event_type"], _attrs(r).get("source")) for r in c.rows[live:] if r["event_type"] in kinds]
            retry = [] if dry_run else [("conv:inv-1", "LLM_RESPONSE", "hook")]
            self.assertEqual(got, retry + [("conv:inv-2", "LLM_RESPONSE", "MODEL"), ("conv:inv-2", "AGENT_RESPONSE", None)])
      for dry_run in (True, False):
        with self.subTest("a retry without a call number", privacy=privacy, dry_run=dry_run):
          c = self.conv(privacy)
          if dry_run:
            c.env["BQAA_DRY_RUN"] = "true"
          last = _turn_1_with_later_calls(c, 2, reported=True)
          c.env.pop("BQAA_DRY_RUN", None)
          c.fire("start", 1_600)
          rows = c.post(1_800, None, "Secret", n=last, error="boom", executionId="e1")
          st = c.state()
          self.assertEqual((st["turn_active"], st["invocation_id"]), (False, "conv:inv-1"))
          retry = [] if dry_run else [("conv:inv-1", "LLM_RESPONSE")]
          self.assertEqual([(r["invocation_id"], r["event_type"]) for r in rows if r["event_type"] in kinds], retry)
      for sign in ({"executionId": "e2"}, {"lastUserInput": "Q2"}, {"executionNum": 2}, {}):
        with self.subTest("a sign of turn 2", privacy=privacy, sign=sign):
          c = self.conv(privacy)
          c.env["BQAA_DRY_RUN"] = "true"
          last = _turn_1_with_later_calls(c, 2, reported=True)
          del c.env["BQAA_DRY_RUN"]
          c.fire("start", 1_600)
          if not sign:
            c.user(last + 1, "Q2")
          rows = c.post(1_800, 1, "Secret", n=last, error="boom", **{"executionId": "e1", **sign})
          self.assertEqual([(r["invocation_id"], r["event_type"]) for r in rows if r["event_type"] in kinds], [("conv:inv-2", "LLM_RESPONSE")])

  def test_report_past_the_step_that_turn_1_read_of_its_call_starts_turn_2(self) -> None:
    """Turn 1's only call writes its step, which the hook reads at turn 1's Stop or at a SessionStart after it.

    A report of that call number under turn 1's execution id, but with a later
    step count and another outcome, is no retry of the call, so it starts turn
    2, which writes its rows. That holds whether the report names its step or
    not, and whether turn 1 ran live or as a dry run. Before, such a report
    could join turn 1, which then took turn 2's rows, and the report's own row
    could be left out.
    """
    e1 = {"executionId": "e1"}
    kinds = ("LLM_RESPONSE", "LLM_ERROR", "AGENT_RESPONSE")
    for privacy in _MODES:
      for dry_run in (False, True):
        for named in ({"stepIdx": 5}, {}):
          for read_by in ("Stop", "SessionStart"):
            with self.subTest(privacy=privacy, dry_run=dry_run, named=named, read_by=read_by):
              c = self.conv(privacy)
              if dry_run:
                c.env["BQAA_DRY_RUN"] = "true"
              c.user(0, "Q1")
              c.pre(1_000, 0, n=1, **e1)
              c.post(1_100, 0, "Done", n=1, **e1)
              if read_by == "Stop":
                c.reply(1, "Done")
              c.stop(1_200, **e1)
              if read_by == "SessionStart":
                c.reply(1, "Done")
              if dry_run or read_by == "SessionStart":
                c.env.pop("BQAA_DRY_RUN", None)
                c.fire("start", 1_300)
              live = len(c.rows)
              c.post(1_400, 0, "Done", n=5, error="boom", **named, **e1)
              st = c.state()
              self.assertEqual((st["turn_active"], st["invocation_id"]), (True, "conv:inv-2"))
              c.user(4, "Q2")
              c.reply(5, "Done", error="boom")
              c.stop(1_600, **e1)
              got = [(r["invocation_id"], r["event_type"], _attrs(r).get("source"), _attrs(r).get("step_index")) for r in c.rows[live:] if r["event_type"] in kinds]
              self.assertEqual(got, [("conv:inv-2", "LLM_RESPONSE", "hook", named.get("stepIdx")), ("conv:inv-2", "LLM_ERROR", "MODEL", 5), ("conv:inv-2", "AGENT_RESPONSE", None, None)])

  def test_late_report_at_a_step_that_an_earlier_turn_wrote_writes_no_row(self) -> None:
    """Turn 1's call fails and writes its step, and the call's report, which names that step, comes after turn 2's Stop.

    Turn 1's Stop wrote the step's row, which is the call's row, so the report
    writes no row. That holds whether turn 1 ran live or as a dry run, and
    whether its call had a PreInvocation hook. Before, the report wrote a live
    error row in turn 2, with its error under `full`.
    """
    secret = "Internal project Apollo rejected the job"
    kinds = ("LLM_RESPONSE", "LLM_ERROR", "AGENT_RESPONSE")
    for privacy in _MODES:
      for dry_run in (True, False):
        for pre in (True, False):
          with self.subTest(privacy=privacy, dry_run=dry_run, pre=pre):
            c = self.conv(privacy)
            if dry_run:
              c.env["BQAA_DRY_RUN"] = "true"
            c.user(0, "Q1")
            if pre:
              c.pre(1_000, 0, n=1)
            c.reply(1, f"API Error: {secret}")
            c.stop(1_200)
            c.env.pop("BQAA_DRY_RUN", None)
            c.fire("start", 1_300)
            c.user(2, "Q2")
            c.pre(2_000, 0, n=3, user="Q2")
            c.post(2_100, 0, "A live reply", n=3)
            c.stop(2_200, 2)
            view = c.view()
            rows = c.post(2_300, 0, f"API Error: {secret}", n=1, stepIdx=1, error=secret)
            self.assertEqual([r for r in rows if r["event_type"] in kinds], [])
            st = c.state()
            self.assertEqual((st["turn_active"], st["invocation_id"]), (False, "conv:inv-2"))
            self.assertEqual((len(view), c.view()), (2, view))

  def test_report_of_a_dry_run_turn_without_a_step_count_comes_again_by_its_prompt(self) -> None:
    """Under either mode, whatever its outcome or reply, once the hook is live.

    Turn 1's report has no step count, and comes again with turn 1's prompt
    while turn 2, with another prompt, runs. When turn 1 ran as a dry run, it
    writes no live row, and turn 2's answer is not its reply. When turn 1 ran
    live, it writes its row unless, under `full`, it has the same reply, as
    before.
    """
    boom = ("API Error: boom", {"error": "boom"})
    cases = (
        # Turn 1's report, the one that comes again, and the type of its row.
        ("an error alone, then a reply", boom, ("API Error: boom", {}), "LLM_RESPONSE"),
        ("a reply, then an error alone", ("Secret one", {}), boom, "LLM_ERROR"),
        ("another reply", ("Secret one", {}), ("Secret two", {}), "LLM_RESPONSE"),
        ("the same reply", ("Secret one", {}), ("Secret one", {}), "LLM_RESPONSE"),
    )
    kinds = ("LLM_RESPONSE", "LLM_ERROR", "AGENT_RESPONSE")
    for name, (text_1, fields_1), (text_2, fields_2), kind in cases:
      for privacy in _MODES:
        for dry_run in (True, False):
          with self.subTest(name, privacy=privacy, dry_run=dry_run):
            c = self.conv(privacy)
            if dry_run:
              c.env["BQAA_DRY_RUN"] = "true"
            c.user(0, "Q1")
            c.pre(1_000, 0, n=1)
            c.post(1_300, 0, text_1, **_Q1, **fields_1)
            c.stop(1_400)
            c.env.pop("BQAA_DRY_RUN", None)
            c.fire("start", 1_500)
            live = len(c.rows)
            c.user(2, "Q2")
            c.pre(2_000, 0, n=3, user="Q2")
            c.post(2_100, 0, text_2, **_Q1, **fields_2)
            c.stop(2_500, 2)
            got = [(r["event_type"], _attrs(r).get("source")) for r in c.rows[live:] if r["event_type"] in kinds]
            again = dry_run or (privacy == "full" and (text_1, fields_1) == (text_2, fields_2))
            self.assertEqual(got, [] if again else [(kind, "hook"), ("AGENT_RESPONSE", None)])


class TestStateOfReports(unittest.TestCase):
  """What the state keeps of the reports that later steps name (see llm_links)."""

  _ENTRY = {"t": "a" * 16, "tx": "b" * 16, "er": 0, "n": 3, "p": 4, "c": 1, "e": "c" * 32, "md": "d" * 16, "id": "1" * 16, "ud": "2" * 24, "o": "e" * 16, "k": True, "nc": True, "dr": True}
  _ERROR = {"t": "a" * 16, "tx": "b" * 16, "er": 2, "b": 5, "e": "f" * 32, "ed": "9" * 16}

  @staticmethod
  def _without(entry: dict[str, Any], *keys: str) -> dict[str, Any]:
    return {k: v for k, v in entry.items() if k not in keys}

  def test_sanitizer_keeps_only_whole_entries_and_their_known_fields(self) -> None:
    clean = state._sanitize_llm_reports
    entry, error = self._ENTRY, self._ERROR
    self.assertEqual(clean([entry, error]), [entry, error])
    self.assertEqual(clean([entry, error], privacy_mode="metadata_only"), [self._without(entry, "o"), self._without(error, "ed")])
    self.assertEqual(clean([{**entry, "text": "Done", "model": PRO}]), [entry])
    for raw in (None, "junk", {"0": entry}):
      with self.subTest(raw=raw):
        self.assertEqual(clean(raw), [])
    broken = [
        "junk",
        None,
        self._without(entry, "er"),
        *({**entry, "er": er} for er in (True, -1, 3, "0", 0.0, None)),
        *({**entry, k: v} for k in ("t", "tx") for v in ("not hex", 12, "", "a" * 65, None)),
    ]
    for item in broken:
      with self.subTest(item=item):
        self.assertEqual(clean([item, entry]), [entry])
    fields = [
        *((k, v) for k in ("n", "p", "c") for v in (-1, True, "3", 3.0, None)),
        *((k, v) for k in ("e", "md", "id", "ud", "o", "ed") for v in ("not hex", 12, "", "a" * 65)),
        *((k, v) for k in ("k", "nc", "dr") for v in (False, 1, "yes", None)),
    ]
    for key, bad in fields:
      with self.subTest(key=key, bad=bad):
        self.assertEqual(clean([{**entry, key: bad}]), [self._without(entry, key)])
    for bad in (-1, True, "3", 3.0, None):
      with self.subTest(key="b", bad=bad):
        self.assertEqual(clean([{**error, "b": bad}]), [self._without(error, "b")])
    self.assertEqual(state._MAX_LLM_REPORTS, llm_links.MAX_REPORTS)
    many = [{**entry, "n": i} for i in range(llm_links.MAX_REPORTS + 2)]
    self.assertEqual(clean(many), many[-llm_links.MAX_REPORTS:])

  def test_load_keeps_the_entries_that_the_mode_allows(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      c = latency_tests._Conversation(Path(tmp) / "c")
      c.fire("start", 0)
      doc = c.state()
      for reports, full, metadata_only in (
          (["junk", self._ENTRY, {**self._ERROR, "er": 5}], [self._ENTRY], [self._without(self._ENTRY, "o")]),
          (["junk"], None, None),
      ):
        with self.subTest(reports=reports):
          c.state_path().write_text(json.dumps({**doc, "llm_reports": reports}), encoding="utf-8")
          for privacy, want in (("full", full), ("metadata_only", metadata_only)):
            self.assertEqual(state._read_state_file(c.state_path(), "conv", privacy_mode=privacy).get("llm_reports"), want)
      # A state that metadata_only saved keeps no digest of a reply when full loads it.
      c.state_path().write_text(json.dumps({**doc, "privacy_mode": "metadata_only", "llm_reports": [self._ENTRY]}), encoding="utf-8")
      loaded = state._read_state_file(c.state_path(), "conv", privacy_mode="full")
      self.assertEqual(loaded.get("llm_reports"), [self._without(self._ENTRY, "o")])

  def test_metadata_only_drops_only_the_digests_of_replies_and_errors(self) -> None:
    """The ids, positions and marks stay, so a step can still name a hook row by its position."""
    want = [self._without(self._ENTRY, "o"), self._without(self._ERROR, "ed")]
    scrubs = {
        "full": (lambda doc: state._drop_text_for_privacy_mode(doc, "full"), [self._ENTRY, self._ERROR]),
        "metadata_only": (lambda doc: state._drop_text_for_privacy_mode(doc, "metadata_only"), want),
        "reply digests": (state._drop_reply_digests, want),
    }
    for name, (scrub, kept) in scrubs.items():
      with self.subTest(name):
        doc = {"llm_reports": [dict(self._ENTRY), dict(self._ERROR)]}
        scrub(doc)
        self.assertEqual(doc["llm_reports"], kept)
    raw = json.dumps({"llm_reports": [self._ENTRY, self._ERROR]}).encode("utf-8")
    rolled = state._sanitize_rollback_bytes(raw, privacy_mode="metadata_only")
    self.assertEqual(json.loads(rolled.decode("utf-8"))["llm_reports"], want)

  def test_save_forgets_where_calls_start_once_step_indexes_may_change(self) -> None:
    for flag in (None, "turn_transcript_rotated", "_active_cursor_reset"):
      for privacy in _MODES:
        with self.subTest(flag=flag, privacy=privacy):
          doc: dict[str, Any] = {"llm_reports": [dict(self._ENTRY), dict(self._ERROR)]}
          if flag:
            doc[flag] = True
          with tempfile.TemporaryDirectory() as tmp:
            written = json.loads(state.commit_locked_state(tmp, "conv", doc, privacy_mode=privacy).decode("utf-8"))
          entry, error = dict(self._ENTRY), dict(self._ERROR)
          if flag:
            entry, error = self._without(entry, "n", "p"), self._without(error, "b")
          if privacy == "metadata_only":
            entry, error = self._without(entry, "o"), self._without(error, "ed")
          self.assertEqual(written["llm_reports"], [entry, error])


class TestPlannerCalls(unittest.TestCase):
  """`transcript.planner_calls` gives each step the call that its row confirms.

  That is the `call_index` that `steps_to_rows`, given the same arguments,
  gives the row of a planner step, unless the row only infers it. The hook
  gives these calls to its plan (see llm_links).
  """

  @staticmethod
  def _step(idx: Any, kind: str = "PLANNER_RESPONSE", **fields: Any) -> dict[str, Any]:
    return {"step_index": idx, "type": kind, "status": "DONE", "content": "Done.", **fields}

  def test_calls_are_those_that_the_rows_confirm(self) -> None:
    """Steps that the batch skips, and other steps, get none, and the arguments do not change."""
    s = self._step
    cases = (
        # The steps, the arguments, and (step index, call) of each step whose
        # row confirms its call.
        ("own numbers", [s(1, call_index=3), s(2, call_index=0)], {}, [(1, 3), (2, 0)]),
        ("an own number before the list", [s(1, call_index=5), s(2)], {"planner_call_indices": [7], "planner_call_inferred": [False]}, [(1, 5), (2, 7)]),
        ("the list in order, with a guess", [s(1), s(2), s(3)], {"planner_call_indices": [1, 2, 3], "planner_call_inferred": [False, True, False]}, [(1, 1), (3, 3)]),
        ("fewer flags than numbers", [s(1), s(2)], {"planner_call_indices": [1, 2], "planner_call_inferred": [True]}, [(2, 2)]),
        ("an empty list", [s(1)], {"planner_call_indices": [], "hook_context": {"invocationNum": 4}}, []),
        ("numbers that are no call", [s(1), s(2), s(3), s(4)], {"planner_call_indices": [None, -1, True, 2]}, [(4, 2)]),
        ("a step written before", [s(1), s(2)], {"emitted_steps": {1}, "planner_call_indices": [1, 2]}, [(2, 1)]),
        ("one step twice", [s(1), s(1)], {"emitted_steps": set(), "planner_call_indices": [1, 2]}, [(1, 1)]),
        ("one step twice, without written steps", [s(1), s(1)], {"planner_call_indices": [1, 2]}, [(1, 1), (1, 2)]),
        ("the hook's call", [s(1), s(2, call_index=0)], {"hook_context": {"invocationNum": 4}}, [(1, 4), (2, 0)]),
        (
            "steps of other types",
            [
                s(0, "USER_INPUT"), s(0),
                s(2, "RUN_COMMAND"), s(2),
                s(3, "ERROR_MESSAGE", error=ERR), s(3),
                s(4, "CHECKPOINT"), s(4),
                "junk", None, s(5),
            ],
            {"emitted_steps": set(), "planner_call_indices": [1, 2, 3]},
            [(4, 1), (5, 2)],
        ),
    )
    for name, steps, kwargs, want in cases:
      with self.subTest(name):
        before = copy.deepcopy(kwargs)
        calls = transcript.planner_calls(steps, **kwargs)
        self.assertEqual(kwargs, before)
        self.assertEqual(len(calls), len(steps))
        self.assertEqual([(step["step_index"], call) for step, call in zip(steps, calls) if call is not None], want)
        rows = transcript.steps_to_rows(copy.deepcopy(steps), _cfg("full"), "conv", step_overrides={}, **copy.deepcopy(kwargs))
        confirmed = [
            (a["step_index"], a["call_index"])
            for a in map(_attrs, rows)
            if a.get("step_type") == "PLANNER_RESPONSE" and "call_index" in a and not a["call_index_inferred"]
        ]
        self.assertEqual(confirmed, want)


class TestImportedRows(unittest.TestCase):
  """An import has no report, so it makes only an echo with its message an error."""

  def _rows(self, privacy: str, **kwargs: Any) -> list[dict[str, Any]]:
    steps = [
        {"step_index": 0, "type": "USER_INPUT", "content": "Q1"},
        {"step_index": 1, "type": "PLANNER_RESPONSE", "content": TEXT},
        {"step_index": 2, "type": "ERROR_MESSAGE", "error": ERR},
        {"step_index": 3, "type": "PLANNER_RESPONSE", "content": TEXT},
    ]
    for s in steps:
      s["created_at"] = f"2026-12-02T10:00:0{s['step_index']}.000000Z"
    return transcript.steps_to_rows(steps, _cfg(privacy), "conv", writer_mode="import", **kwargs)

  @staticmethod
  def _projection(rows: list[dict[str, Any]]) -> list[tuple[Any, ...]]:
    return [
        (r["event_type"], r["event_id"], r["status"], r["error_message"], r["content"], _attrs(r).get("error_of"))
        for r in rows
    ]

  def test_echo_with_its_message_is_an_error_that_the_message_names(self) -> None:
    """Each row keeps the event id that it has without a plan."""
    for privacy in _MODES:
      with self.subTest(privacy=privacy):
        rows = _step_rows(self._rows(privacy))
        self.assertEqual([rows[i]["event_type"] for i in (1, 2, 3)], ["LLM_ERROR", "LLM_ERROR", "LLM_RESPONSE"])
        self.assertEqual(_attrs(rows[2])["error_of"], rows[1]["event_id"])
        plain = _step_rows(self._rows(privacy, step_overrides={}))
        self.assertEqual([plain[i]["event_type"] for i in (1, 2, 3)], ["LLM_RESPONSE", "LLM_ERROR", "LLM_RESPONSE"])
        self.assertEqual({i: r["event_id"] for i, r in rows.items()}, {i: r["event_id"] for i, r in plain.items()})

  def test_plan_skips_the_steps_written_before(self) -> None:
    """A message that was written before is no proof that the step before it is an echo."""
    for privacy in _MODES:
      with self.subTest(privacy=privacy):
        rows = _step_rows(self._rows(privacy, emitted_steps={2}))
        self.assertEqual({i: r["event_type"] for i, r in rows.items()}, {1: "LLM_RESPONSE", 3: "LLM_RESPONSE"})

  def test_failing_or_missing_plan_writes_the_rows_of_before(self) -> None:
    faults = {
        "it raises": lambda: mock.patch.object(llm_errors, "plan_errors", side_effect=RuntimeError("boom")),
        "it is missing": lambda: mock.patch.dict(sys.modules, {"llm_errors": None}),
    }
    for privacy in _MODES:
      want = self._projection(self._rows(privacy, step_overrides={}))
      for name, fault in faults.items():
        with self.subTest(name, privacy=privacy):
          with fault():
            got = self._projection(self._rows(privacy))
          self.assertEqual(got, want)

  def test_plan_makes_only_a_planner_step_without_an_error_of_its_own_an_error(self) -> None:
    """And only an `ERROR_MESSAGE` step that is no denied tool call names an echo."""
    steps = [
        {"step_index": 1, "type": "PLANNER_RESPONSE", "content": "Own.", "status": "ERROR", "error": "own"},
        {"step_index": 2, "type": "PLANNER_RESPONSE", "content": "Hi"},
        {"step_index": 3, "type": "ERROR_MESSAGE", "error": ERR},
        {"step_index": 4, "type": "ERROR_MESSAGE", "error": ERR, "tool_calls": [{"name": "run_command"}]},
        {"step_index": 5, "type": "ERROR_MESSAGE", "error": ERR},
        {"step_index": 6, "type": "PLANNER_RESPONSE", "content": TEXT},
    ]
    plan = {
        1: {"error": "boom"},  # It keeps its own error.
        2: {"error": "  "},  # A blank error is none.
        3: {"echo": 2},  # Step 2 is no error, so there is nothing to name.
        4: {"error_of": "ab" * 16},  # A denied tool call names nothing.
        5: {"error_of": "cd" * 16},
        6: {"error": ERR},
    }
    rows = transcript.steps_to_rows(steps, _cfg("full"), "conv", writer_mode="import", step_overrides=plan)
    got = {
        _attrs(r)["step_index"]: (r["event_type"], r["error_message"], _attrs(r).get("error_of"))
        for r in rows
    }
    self.assertEqual(
        {i: got[i] for i in (1, 2, 3, 5, 6)},
        {
            1: ("LLM_ERROR", "own", None),
            2: ("LLM_RESPONSE", None, None),
            3: ("LLM_ERROR", ERR, None),
            5: ("LLM_ERROR", ERR, "cd" * 16),
            6: ("LLM_ERROR", ERR, None),
        },
    )
    self.assertIsNone(got[4][2])


# When the call of a step started, and 310 ms later, when it ended.
_START = "2026-12-02T10:00:00.500Z"
_TIMES = {"started_at": _START, "completed_at": "2026-12-02T10:00:00.810Z"}


def _apart(end: str, start: str = "2026-12-02T10:00:00.500000Z") -> dict[str, str]:
  """The fields of a step whose call started at `start` and ended at `end`."""
  return {"started_at": start, "completed_at": end}


def _times(rows: list[dict[str, Any]]) -> list[tuple[str, Any]]:
  """(type, total) of each LLM row of the dedup view of `rows`."""
  dedup = latency_tests.sql_tests._eval_views_in_sqlite(rows)["dedup"]
  return [(r["event_type"], r["total_latency_ms"]) for r in dedup if r["event_type"] in ("LLM_RESPONSE", "LLM_ERROR")]


class TestImportedLatency(latency_tests._LatencyTestCase):
  """An import has no hooks, so a reply's row there takes only the time that its step gives."""

  # A reply, an error of its own, an echo, a tool, an error message, and a reply cut short.
  _STEPS = (
      {"step_index": 0, "type": "USER_INPUT", "content": "Q1"},
      {"step_index": 1, "type": "PLANNER_RESPONSE", "content": "Hi", "duration_ms": 880},
      {"step_index": 2, "type": "PLANNER_RESPONSE", "content": "Own.", "status": "ERROR", "error": "own", "duration_ms": 700},
      {"step_index": 3, "type": "PLANNER_RESPONSE", "content": TEXT, "duration_ms": 600},
      {"step_index": 4, "type": "RUN_COMMAND", "content": "ok", "duration_ms": 500},
      {"step_index": 5, "type": "ERROR_MESSAGE", "error": ERR, "duration_ms": 400},
      {"step_index": 6, "type": "PLANNER_RESPONSE", "content": "Long", "truncated_fields": ["content"], "duration_ms": 300},
  )

  def _rows(self, privacy: str, mode: str = "import") -> list[dict[str, Any]]:
    steps = [{**s, "created_at": f"2026-12-02T10:00:0{s['step_index']}.000000Z"} for s in self._STEPS]
    return transcript.steps_to_rows(steps, _cfg(privacy), "conv", writer_mode=mode, step_overrides={3: {"error": ERR}})

  def _check(self, cases: list[tuple[str, dict[str, Any], Any]]) -> None:
    """Checks the time of each step, and of the row that an import writes of it."""
    for name, fields, want in cases:
      with self.subTest(name, fields=fields):
        self.assertEqual(transcript._import_latency_ms(fields), want)
        steps = [
            {"step_index": 0, "type": "USER_INPUT", "content": "Q1"},
            {"step_index": 1, "type": "PLANNER_RESPONSE", "content": "Hi", **fields},
        ]
        rows = transcript.steps_to_rows(steps, _cfg("full"), "conv", writer_mode="import")
        (row,) = [r for r in rows if r["event_type"] == "LLM_RESPONSE"]
        self.assertEqual(json.loads(str(row["latency_ms"])) if row["latency_ms"] else None, want)

  def test_total_comes_from_the_first_field_that_the_step_gives(self) -> None:
    """`latency_ms.total_ms` (or a number as `latency_ms`), `duration_ms`, then `completed_at` minus `started_at`."""
    self._check([
        ("a total in latency_ms", {"latency_ms": {"total_ms": 880}}, {"total_ms": 880}),
        ("a number as latency_ms", {"latency_ms": 880}, {"total_ms": 880}),
        ("duration_ms", {"duration_ms": 880}, {"total_ms": 880}),
        ("completed_at minus started_at", _TIMES, {"total_ms": 310}),
        ("latency_ms first", {"latency_ms": {"total_ms": 880}, "duration_ms": 999, **_TIMES}, {"total_ms": 880}),
        ("duration_ms before the times", {"duration_ms": 999, **_TIMES}, {"total_ms": 999}),
        ("a null is no field", {"latency_ms": None, "duration_ms": None, **_TIMES}, {"total_ms": 310}),
        ("a null total is no field", {"latency_ms": {"total_ms": None}, "duration_ms": 880}, {"total_ms": 880}),
        ("an empty latency_ms has no total", {"latency_ms": {}, "duration_ms": 880}, {"total_ms": 880}),
        ("a fraction rounds", {"duration_ms": 880.6}, {"total_ms": 881}),
        ("times in other zones", _apart("2026-12-02T10:00:00.810Z", "2026-12-02T11:00:00.500+01:00"), {"total_ms": 310}),
        ("a time of 0", {"duration_ms": 0}, {"total_ms": 0}),
        ("a total of 0", {"latency_ms": {"total_ms": 0}}, {"total_ms": 0}),
        ("an hour", {"duration_ms": 3_600_000}, {"total_ms": 3_600_000}),
        ("an hour once rounded", {"duration_ms": 3_600_000.4}, {"total_ms": 3_600_000}),
        ("an hour apart", _apart("2026-12-02T11:00:00.500Z"), {"total_ms": 3_600_000}),
        ("1 ms apart", _apart("2026-12-02T10:00:00.501Z"), {"total_ms": 1}),
        ("1.4 ms apart", _apart("2026-12-02T10:00:00.501400Z"), {"total_ms": 1}),
    ])

  def test_step_without_a_good_first_field_gives_no_time(self) -> None:
    """A field after a bad one is not read, and `created_at`, when the step was written, never counts."""
    self._check([
        ("no field", {}, None),
        ("created_at is no start", {"created_at": _START, "completed_at": "2026-12-02T10:00:00.810Z"}, None),
        ("only started_at", {"started_at": _START}, None),
        ("only completed_at", {"completed_at": _START}, None),
        ("equal times", _apart(_START), None),
        ("0.4 ms apart", _apart("2026-12-02T10:00:00.500400Z"), None),
        ("0.6 ms apart", _apart("2026-12-02T10:00:00.500600Z"), None),
        ("0.999 ms apart", _apart("2026-12-02T10:00:00.500999Z"), None),
        ("times backward", _apart("2026-12-02T10:00:00.190Z"), None),
        ("over an hour apart", _apart("2026-12-02T11:00:00.501Z"), None),
        ("a time that is none", _apart("2026-12-02T10:00:00.810Z", "soon"), None),
        ("a blank time", _apart("2026-12-02T10:00:00.810Z", " "), None),
        ("times that are no text", {"started_at": 1, "completed_at": 2}, None),
        ("below 0", {"duration_ms": -1}, None),
        ("below 0 before it rounds", {"duration_ms": -0.4}, None),
        ("over an hour", {"duration_ms": 3_600_001}, None),
        ("over an hour once rounded", {"duration_ms": 3_600_000.6}, None),
        ("a huge number", {"duration_ms": 10**30}, None),
        ("a huge fraction", {"latency_ms": 1e30}, None),
        ("infinity", {"duration_ms": float("inf")}, None),
        ("minus infinity", {"duration_ms": float("-inf")}, None),
        ("not a number", {"latency_ms": {"total_ms": float("nan")}}, None),
        ("a bool", {"duration_ms": True}, None),
        ("a bool as latency_ms", {"latency_ms": False}, None),
        ("text", {"duration_ms": "880"}, None),
        ("a list", {"latency_ms": [880]}, None),
        ("a bad total hides duration_ms", {"latency_ms": {"total_ms": -1}, "duration_ms": 880}, None),
        ("a bad latency_ms hides duration_ms", {"latency_ms": "880", "duration_ms": 880}, None),
        ("a bad duration_ms hides the times", {"duration_ms": "880", **_TIMES}, None),
    ])

  def test_time_to_the_first_token_comes_only_from_latency_ms_and_within_the_total(self) -> None:
    """By the first of its names that `latency_ms` gives; if that is no good, the step gives no time."""
    both = {"total_ms": 500, "time_to_first_token_ms": 120}
    self._check([
        ("its own name", {"latency_ms": {"total_ms": 500, "time_to_first_token_ms": 120}}, both),
        ("ttft_ms", {"latency_ms": {"total_ms": 500, "ttft_ms": 120}}, both),
        ("first_token_ms", {"latency_ms": {"total_ms": 500, "first_token_ms": 120}}, both),
        (
            "its own name first",
            {"latency_ms": {"total_ms": 500, "first_token_ms": 300, "ttft_ms": 200, "time_to_first_token_ms": 120}},
            both,
        ),
        ("ttft_ms before first_token_ms", {"latency_ms": {"total_ms": 500, "first_token_ms": 300, "ttft_ms": 120}}, both),
        ("a null is no name", {"latency_ms": {"total_ms": 500, "time_to_first_token_ms": None, "ttft_ms": 120}}, both),
        ("a fraction rounds", {"latency_ms": {"total_ms": 500, "ttft_ms": 119.6}}, both),
        ("as long as the total", {"latency_ms": {"total_ms": 500, "ttft_ms": 500}}, {"total_ms": 500, "time_to_first_token_ms": 500}),
        ("as long once rounded", {"latency_ms": {"total_ms": 500, "ttft_ms": 500.4}}, {"total_ms": 500, "time_to_first_token_ms": 500}),
        ("0", {"latency_ms": {"total_ms": 500, "ttft_ms": 0}}, {"total_ms": 500, "time_to_first_token_ms": 0}),
        ("with the total of duration_ms", {"latency_ms": {"ttft_ms": 40}, "duration_ms": 250}, {"total_ms": 250, "time_to_first_token_ms": 40}),
        ("with the total of the times", {"latency_ms": {"ttft_ms": 40}, **_TIMES}, {"total_ms": 310, "time_to_first_token_ms": 40}),
        ("names outside latency_ms", {"duration_ms": 250, "ttft_ms": 40, "time_to_first_token_ms": 40}, {"total_ms": 250}),
        ("other fields of latency_ms", {"latency_ms": {"total_ms": 500, "queue_ms": 7}}, {"total_ms": 500}),
        ("over the total", {"latency_ms": {"total_ms": 500, "ttft_ms": 501}}, None),
        ("over the total once rounded", {"latency_ms": {"total_ms": 500, "ttft_ms": 500.6}}, None),
        ("below 0", {"latency_ms": {"total_ms": 500, "ttft_ms": -1}}, None),
        ("text", {"latency_ms": {"total_ms": 500, "ttft_ms": "40"}}, None),
        ("a bool", {"latency_ms": {"total_ms": 500, "ttft_ms": True}}, None),
        ("not a number", {"latency_ms": {"total_ms": 500, "ttft_ms": float("nan")}}, None),
        ("a bad first name hides the next", {"latency_ms": {"total_ms": 500, "time_to_first_token_ms": "x", "ttft_ms": 40}}, None),
        ("no total", {"latency_ms": {"ttft_ms": 40}}, None),
    ])

  def test_only_the_reply_rows_of_an_import_take_a_time(self) -> None:
    """Not error, echo, or tool rows, nor rows that the hooks write; a reply cut short keeps its step's time."""
    kinds = {
        0: "USER_MESSAGE_RECEIVED",
        1: "LLM_RESPONSE",
        2: "LLM_ERROR",
        3: "LLM_ERROR",
        4: "TOOL_COMPLETED",
        5: "LLM_ERROR",
        6: "LLM_RESPONSE",
    }
    for privacy in _MODES:
      for mode, want in (("import", {1: 880, 6: 300}), ("hook+transcript", {}), ("init-smoke", {})):
        with self.subTest(privacy=privacy, mode=mode):
          rows = self._rows(privacy, mode)
          self.assertEqual({_attrs(r)["step_index"]: r["event_type"] for r in rows}, kinds)
          self.assertEqual(
              {_attrs(r)["step_index"]: json.loads(str(r["latency_ms"]))["total_ms"] for r in rows if r["latency_ms"]},
              want,
          )
          self.assertEqual([_attrs(r)["step_index"] for r in rows if r["is_truncated"]], [6])

  def test_failing_time_costs_only_the_time(self) -> None:
    for privacy in _MODES:
      with self.subTest(privacy=privacy):
        want = self._rows(privacy)
        self.assertEqual(sum(1 for r in want if r["latency_ms"]), 2)
        with mock.patch.object(transcript, "_import_latency_ms", side_effect=RuntimeError("boom")):
          got = self._rows(privacy)
        self.assertEqual(got, [{**r, "latency_ms": None} for r in want])

  def test_row_without_room_for_its_time_keeps_its_other_fields(self) -> None:
    """As with the hooks' times, a row near `max_row_bytes` takes its time only if the time fits, so nothing else is cut for it."""
    at = "2026-12-02T10:00:01.000000Z"
    steps = [
        {"step_index": 0, "type": "USER_INPUT", "content": "Q1", "created_at": at},
        {"step_index": 1, "type": "PLANNER_RESPONSE", "content": "Hi", "call_index": 0, "duration_ms": 880, "created_at": at},
    ]
    for privacy in _MODES:
      with self.subTest(privacy=privacy):

        def reply(max_row_bytes: int) -> dict[str, Any]:
          cfg = _cfg(privacy)
          cfg.max_row_bytes = max_row_bytes
          rows = transcript.steps_to_rows([dict(s) for s in steps], cfg, "conv", writer_mode="import")
          (row,) = [r for r in rows if r["event_type"] == "LLM_RESPONSE"]
          return row

        timed = reply(512 * 1024)
        self.assertEqual(json.loads(str(timed["latency_ms"])), {"total_ms": 880})
        size = len(json.dumps(timed, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        self.assertEqual(reply(size), timed)
        untimed = reply(size - 1)
        self.assertEqual(untimed, {**timed, "latency_ms": None})
        self.assertEqual((_attrs(untimed)["step_index"], _attrs(untimed)["call_index"]), (1, 0))

  def test_bound_is_that_of_the_hooks(self) -> None:
    self.assertEqual(transcript._MAX_CALL_MS, llm_timing._MAX_CALL_MS)

  def test_other_keys_of_latency_ms_are_left_out(self) -> None:
    """A row keeps only the total and the time to the first token, however many other keys the step gives."""
    given = {f"key_{i}": i for i in range(1_000)}
    given.update(total_ms=100, time_to_first_token_ms=35)
    want = {"total_ms": 100, "time_to_first_token_ms": 35}
    self.assertEqual(transcript._import_latency_ms({"latency_ms": given}), want)
    for privacy in _MODES:
      with self.subTest(privacy=privacy):
        steps = [
            {"step_index": 0, "type": "USER_INPUT", "content": "Q1"},
            {"step_index": 1, "type": "PLANNER_RESPONSE", "content": "Hi", "latency_ms": given},
        ]
        rows = transcript.steps_to_rows(steps, _cfg(privacy), "conv", writer_mode="import")
        (row,) = [r for r in rows if r["event_type"] == "LLM_RESPONSE"]
        self.assertEqual(json.loads(str(row["latency_ms"])), want)

  def test_dedup_keeps_the_time_that_the_hooks_give_or_leave_out(self) -> None:
    """An import of a live transcript writes its rows again; the time of an import copy counts only alone."""
    for n, live in ((1, 4_500), (None, None)):
      for privacy in _MODES:
        with self.subTest(n=n, privacy=privacy):
          c = self.conv(privacy)
          c.user(0, "Q1", at=0)
          c.pre(1_000, 0, n=n)
          c.reply(1, "Hi", at=1_200, model=PRO, duration_ms=9_999)
          c.post(5_500, 0, "Hi", n=n)
          c.stop(6_000)
          imported = _imported(c)
          self.assertEqual(_times(imported), [("LLM_RESPONSE", 9_999)])
          self.assertEqual(latency_tests.sql_tests._eval_sample_query3(imported), [9_999])
          self.assertEqual(_times(c.rows), [("LLM_RESPONSE", live)])
          self.assertEqual(_times(c.rows + imported), [("LLM_RESPONSE", live)])
          self.assertEqual(latency_tests.sql_tests._eval_sample_query3(imported + c.rows), [live])


class TestRowPlanFaults(latency_tests._LatencyTestCase):
  """If the error refinements fail, a hook writes the rows and state of before."""

  def _turn(self, c: latency_tests._Conversation) -> None:
    c.user(0, "Q1")
    c.pre(1_000, 0, n=1, executionId="e1")
    c.post(1_300, 0, "API Error: stream reset", n=1, executionId="e1", error=ERR)
    c.stop(1_400)

  def _check_timing_without_failure(self, got: dict[str, Any], healthy: dict[str, Any]) -> None:
    """Checks that the fault left out only that the last call failed, so that call has no time."""
    of_failure = {"odd", "failed", "error", "unsaved", "echo", "ms"}

    def rest(timing: dict[str, Any]) -> dict[str, Any]:
      return {**timing, "calls": [{k: v for k, v in call.items() if k not in of_failure} for call in timing["calls"]]}

    self.assertEqual(rest(got), rest(healthy))
    self.assertEqual([call.get("failed") for call in healthy["calls"]][-1], True)
    self.assertEqual((got["calls"][-1]["odd"], *(got["calls"][-1].get(k) for k in ("failed", "ms"))), (True, None, None))

  def test_failing_or_missing_module_costs_only_the_refinements(self) -> None:
    faults = {
        "it raises": lambda: mock.patch.object(llm_errors, "report_facts", side_effect=RuntimeError("boom")),
        "it is missing": lambda: mock.patch.dict(sys.modules, {"llm_errors": None}),
    }
    for privacy in _MODES:
      plain = self.conv(privacy)
      self._turn(plain)
      self.assertEqual([r[0] for r in _hook_rows(plain)], ["LLM_ERROR"])
      for name, fault in faults.items():
        with self.subTest(name, privacy=privacy):
          c = self.conv(privacy)
          with fault():
            self._turn(c)
          self.assertEqual([r[:3] for r in _hook_rows(c)], [("LLM_RESPONSE", "OK", None)])
          self.assertNotIn("er", _keys(c.state()))
          log = _errors_log(c)
          # Only the report's hook reads the report, but each of the three hooks
          # that write rows plans them, and notices a missing module once.
          self.assertEqual(log.count("LLM row plan skipped ("), {"it raises": 1, "it is missing": 3}[name], log)
          self.assertNotIn(ERR, log)
          self._check_timing_without_failure(c.state()["llm_timing"], plain.state()["llm_timing"])

  def _echo_turn(self, c: latency_tests._Conversation) -> None:
    """An echo named by its report, and its message, which the Stop reads."""
    c.user(0, "Q1")
    c.pre(1_000, 0, n=1, executionId="e1")
    c.reply(1, TEXT, 0)
    c.post(1_300, 0, n=1, executionId="e1", error=ERR)
    c.error(2, ERR, 0)
    c.stop(1_400)

  def test_failing_plan_of_echoes_costs_only_the_echoes(self) -> None:
    """An echo the plan cannot make stays a reply, which has no time; one it cannot keep names no message."""
    faults = {
        "its plan raises": lambda: mock.patch.object(llm_errors, "plan_errors", side_effect=RuntimeError("boom")),
        "its planner is missing": lambda: mock.patch.dict(sys.modules, {"llm_links": None}),
        "its rules are missing": lambda: mock.patch.dict(sys.modules, {"llm_errors": None}),
        "keeping it raises": lambda: mock.patch.object(llm_errors, "remember_echoes", side_effect=RuntimeError("boom")),
    }
    for privacy in _MODES:
      full = privacy == "full"
      healthy = self.conv(privacy)
      self._echo_turn(healthy)
      rows = _step_rows(healthy.rows)
      self.assertEqual([rows[i]["event_type"] for i in (1, 2)], ["LLM_ERROR", "LLM_ERROR"])
      self.assertEqual(_attrs(rows[2]).get("error_of"), rows[1]["event_id"] if full else None)
      self.assertEqual(_errors_log(healthy), "")
      # (type of the echo's row, lines logged); only `full` keeps echoes. A hook
      # logs once, also when both the facts of its report and its plan fail.
      want = {
          "its plan raises": ("LLM_RESPONSE", 3),
          "its planner is missing": ("LLM_RESPONSE", 3),
          "its rules are missing": ("LLM_RESPONSE", 3),
          "keeping it raises": ("LLM_ERROR", 3 if full else 0),
      }
      for name, fault in faults.items():
        with self.subTest(name, privacy=privacy):
          c = self.conv(privacy)
          with fault():
            self._echo_turn(c)
          rows = _step_rows(c.rows)
          self.assertEqual([rows[i]["event_type"] for i in (1, 2)], [want[name][0], "LLM_ERROR"])
          self.assertEqual([latency_tests._total_ms(rows[i]) for i in (1, 2)], [300 if name == "keeping it raises" else None, None])
          self.assertIsNone(_attrs(rows[2]).get("error_of"))
          self.assertNotIn("error_echoes", c.state())
          log = _errors_log(c)
          self.assertEqual(log.count("LLM row plan skipped ("), want[name][1], log)
          self.assertNotIn(ERR, log)
          timing = healthy.state()["llm_timing"]
          if name == "its rules are missing":
            self._check_timing_without_failure(c.state()["llm_timing"], timing)
          else:
            self.assertEqual(c.state()["llm_timing"], timing)

  def test_hook_converts_steps_in_one_place_with_its_plan(self) -> None:
    """So no batch of steps is written without the plan of its errors."""
    tree = ast.parse(Path(hook_entrypoint.__file__).read_text(encoding="utf-8"))
    found: list[tuple[str | None, bool, list[str]]] = []

    def visit(node: ast.AST, func: str | None, parent: ast.AST | None) -> None:
      if isinstance(node, ast.Attribute) and node.attr == "steps_to_rows":
        call = isinstance(parent, ast.Call) and parent.func is node
        found.append((func, call, sorted(k.arg for k in parent.keywords if k.arg) if call else []))
      if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        func = node.name
      for child in ast.iter_child_nodes(node):
        visit(child, func, node)

    visit(tree, None, None)
    self.assertEqual([(func, call) for func, call, _ in found], [("_rows_for", True)])
    self.assertIn("step_overrides", found[0][2])


# Retries of a call, and error messages of an earlier turn that come late.

_OTHER = "other-model"
_EXEC_1 = {"executionId": "exec-1", "executionNum": 1}
_LIMIT = "rate limit exceeded"
_REPLY = ("RESPONSE", None)
_ERROR = ("ERROR", None)


def _hook(text: Any, kind: str = "RESPONSE") -> tuple[Any, ...]:
  """The (type, writer, text, ms) of a hook row, which has no time here."""
  return (kind, "hook", text, None)


def _step(text: Any, ms: Any = None, kind: str = "RESPONSE") -> tuple[Any, ...]:
  """The (type, writer, text, ms) of a step's row."""
  return (kind, "step", text, ms)


def _failed(text: Any) -> tuple[Any, ...]:
  """The (type, writer, text, ms) of a step's error row."""
  return ("ERROR", "step", text, None)


def _sizes(rows: list[tuple[Any, ...]]) -> list[tuple[Any, ...]]:
  """The rows as metadata_only writes them: each text is its size in bytes."""
  return [(kind, writer, len(text.encode("utf-8")) if isinstance(text, str) else 0, ms) for kind, writer, text, ms in rows]


def _untimed(rows: list[tuple[Any, ...]], view: list[tuple[Any, Any]]) -> tuple[list[tuple[Any, ...]], list[tuple[Any, Any]]]:
  """The rows and the view under metadata_only when it gives no times."""
  return [(*row[:3], None) for row in _sizes(rows)], [(kind, None) for kind, _ in view]


_PLANNED = ("RESPONSE", 200)  # The view of the reply of `_plan`.


def _plan(c, **pre):
  """Turn 1's first call, whose reply "Plan" takes 200 ms."""
  c.user(0, "Q1")
  c.pre(1_000, 0, n=1, **pre)
  c.reply(1, "Plan", model=PRO)
  c.post(1_200, 0, "Plan", n=1, **pre)


def _retry_behind_its_report(c, text, written_first):
  """Call 1 is reported, then its retry starts at the same first step and is reported with a time before its start."""
  _plan(c)
  c.pre(2_000, 1, n=2)
  c.post(2_300, 1, text, n=2)
  c.pre(2_500, 1, n=2)
  if written_first:
    c.reply(2, text, model=PRO)
  c.post(2_400, 1, text, n=2)
  if not written_first:
    c.reply(2, text, model=PRO)
  c.stop(2_700)


def _retry_after_an_unwritten_reply(c, call):
  """`call` is reported, then retried at the same first step; only the retry's reply is written."""
  if call:
    _plan(c)
    c.pre(2_000, 1, n=2)
  else:
    c.user(0, "Q1")
    c.pre(2_000, 0, n=1)
  c.post(2_300, call, "Alpha", n=call + 1)
  c.pre(2_500, call, n=call + 1)
  c.reply(call + 1, "BravoZ", model=PRO)
  c.post(2_400, call, "BravoZ", n=call + 1)
  c.stop(3_000)


def _retry_on_another_model(c, report_at):
  """Call 1 runs on another model and is reported; its retry is reported at `report_at`, and both steps come after."""
  _plan(c)
  c.pre(2_000, 1, n=2, model=_OTHER)
  c.post(2_300, 1, "Same", n=2, model=_OTHER)
  c.pre(2_500, 1, n=3)
  c.reply(2, "Same", call=1, model=_OTHER)
  c.reply(3, "Same", call=1, model=PRO)
  c.post(report_at, 1, "Same", n=3)
  c.stop(3_000)


def _report_again_in_the_next_turn(c):
  """Turn 1's call is reported twice and never written; its report comes a third time in turn 2."""
  c.user(0, "T1")
  c.pre(1_000, 0, n=1, user="T1", executionId="exec-r1")
  c.post(1_400, 0, "Reply 1", n=1, executionId="exec-r1")
  c.post(1_900, 0, "Reply 1", n=1, executionId="exec-r1")
  c.stop(2_000)
  c.user(1, "T2")
  c.pre(5_000, 0, n=2, user="T2", executionId="exec-r2")
  c.post(5_200, 0, "Reply 1", n=1, executionId="exec-r1")
  c.reply(2, "Reply 2", model=PRO)
  c.post(5_600, 0, "Reply 2", n=2, executionId="exec-r2")
  c.stop(5_700, 2)


def _retry_after_a_lost_report(c, retries, first_model=PRO, first=_EXEC_1):
  """Call 1 starts with `first`, and again for each of `retries` (ms, model, fields); only the last is reported."""
  _plan(c, **_EXEC_1)
  c.pre(2_000, 1, n=2, model=first_model, **first)
  last_ms, last_model, last = 2_000, first_model, first
  for ms, model, fields in retries:
    c.pre(ms, 1, n=2, model=model, **fields)
    last_ms, last_model, last = ms, model, fields
  c.post(last_ms + 200, 1, "Answer", n=2, model=last_model or PRO, **last)
  c.reply(2, "Answer", model=last_model or PRO)
  c.stop(last_ms + 300, executionId="exec-1")


def _call_started_again(c):
  """Call 0 is reported twice, then starts again at the same first step."""
  c.user(0, "Retry call")
  c.pre(1_000, 0, n=1, user="Retry call")
  c.post(1_300, 0, "First attempt", n=1)
  c.post(1_800, 0, "First attempt", n=1)
  c.pre(5_000, 0, n=1, user="Retry call")
  c.reply(1, "Second attempt", model=PRO)
  c.post(5_900, 0, "Second attempt", n=1)
  c.stop(6_000)


def _three_attempts(c):
  """Three attempts of call 0; the steps of all three are written before the third report."""
  c.user(0, "N3")
  for k, (pre, post) in enumerate(((1_000, 1_300), (2_000, 2_500), (3_000, 3_900))):
    c.pre(pre, 0, n=k + 1, user="N3")
    if k == 2:
      for i in (1, 2, 3):
        c.reply(i, "SameOut", call=0, model=PRO)
    c.post(post, 0, "SameOut", n=k + 1)
  c.stop(4_000)


def _attempts_read_by_a_tool_hook(c):
  """Two attempts of call 0; a PostToolUse hook reads their steps, and a tool step between them."""
  c.user(0, "StagIdx")
  c.pre(1_000, 0, n=1, user="StagIdx")
  c.post(1_300, 0, "SameOut", n=1)
  c.pre(2_000, 0, n=3, user="StagIdx")
  c.post(2_500, 0, "SameOut", n=3)
  c.reply(1, "SameOut", call=0, model=PRO)
  c.step(2, "VIEW_FILE", content="ok")
  c.fire("posttool", 2_600, stepIdx=2, toolCall={"name": "read_file", "id": "tc-si", "args": {}})
  c.reply(3, "SameOut", call=0, model=PRO)
  c.stop(2_700)


def _failed_step(c, index, call=None, error=_LIMIT):
  """A planner step of a failed call."""
  c.step(index, "PLANNER_RESPONSE", status="ERROR", model=PRO, content="", error=error, **({} if call is None else {"call_index": call}))


def _retry_after_a_failed_step(c, error, reply):
  """Call 1 fails with `error` and its retry says `reply`."""
  c.user(0, "Q")
  c.pre(500, 0, n=1, user="Q")
  c.reply(1, "Step0", call=0, model=PRO)
  c.post(700, 0, "Step0", n=1)
  c.pre(1_000, 1, n=2, user="Q")
  c.post(1_300, 1, "", n=2)
  c.pre(2_000, 1, n=3, user="Q")
  _failed_step(c, 2, 1, error)
  c.post(2_600, 1, reply, n=3)
  c.reply(3, reply, call=1, model=PRO)
  c.stop(2_700)


def _error_reply_then_retry(c):
  """Call 0's report says its error; call 1 starts before the failed step is written."""
  c.user(0, "Q")
  c.pre(1_000, 0, n=1, user="Q")
  c.post(1_300, 0, "Error: rate limit exceeded", n=1)
  c.pre(2_000, 1, n=2, user="Q")
  _failed_step(c, 1, 0)
  c.reply(2, "Retried OK", call=1, model=PRO)
  c.post(2_600, 1, "Retried OK", n=2)
  c.stop(2_700)


def _error_reply_then_stop(c):
  """Call 0's report says its error; the failed step is written before the Stop."""
  c.user(0, "Q")
  c.pre(1_000, 0, n=1, user="Q")
  c.post(1_300, 0, "Error: rate limit exceeded", n=1)
  _failed_step(c, 1, 0)
  c.stop(1_400)


def _error_step_before_its_report(c):
  """The failed step is written before the report that says its error."""
  c.user(0, "Q")
  c.pre(1_000, None, n=1, user="Q")
  _failed_step(c, 1)
  c.post(1_300, None, "Error: rate limit exceeded", n=1)
  c.stop(1_400)


def _error_reply_then_retry_of_the_call(c, call, **report):
  """The report of `call` says its error, with the fields of `report`; the call is retried."""
  c.user(0, "Q")
  c.pre(1_000, call, n=1, user="Q")
  c.post(1_300, call, "Error: rate limit exceeded", n=1, **report)
  c.pre(2_000, call, n=2, user="Q")
  _failed_step(c, 1, call)
  c.post(2_600, call, "Error: rate limit exceeded (retry)", n=2)
  c.reply(2, "Error: rate limit exceeded (retry)", call=call, model=PRO)
  c.stop(2_700)


def _report_twice(c, call):
  """The report of `call` comes twice before its step is written."""
  c.user(0, "Hello")
  c.pre(1_000, call, n=1, user="Hello")
  c.post(1_250, call, "Reply text", n=1)
  c.post(1_260, call, "Reply text", n=1)
  c.reply(1, "Reply text", model=PRO)
  c.stop(1_300)


def _report_after_the_stop(c):
  """Turn 1's report comes after its Stop; turn 2 has a call of its own."""
  c.user(0, "Q1")
  c.pre(1_000, None, n=1)
  c.stop(1_400)
  c.post(1_450, None, "Post-stop answer", n=1, lastUserInput="Q1")
  c.reply(1, "Post-stop answer", model=PRO)
  c.user(2, "Q2")
  c.pre(2_000, None, n=3, user="Q2")
  c.reply(3, "Turn 2", model=PRO)
  c.post(2_300, None, "Turn 2", n=3)
  c.stop(2_400, 2)


def _first_call_started_again(c, execution, prompt):
  """Call 0 starts again with no new prompt step, and its step is written before its report."""
  c.user(0, "Q1")
  c.pre(1_000, 0, n=1, executionId="exec-1")
  c.pre(20_000, 0, n=1, user=prompt, executionId=execution)
  c.reply(1, "Answer", model=PRO)
  c.post(20_400, 0, "Answer", n=1, executionId=execution)
  c.stop(20_500)


def _lost_report_and_retry_start(c):
  """Call 1's first attempt writes no step, and its report and the start of its retry are lost."""
  _plan(c)
  c.pre(2_000, 1, n=2)
  c.reply(2, "Answer", model=PRO)
  c.post(2_900, 1, "Answer", n=2)
  c.stop(3_000)


def _start_at_the_step_before(c, held):
  """`held` calls start and none writes a step; then a start names the first step of the last of them."""
  c.user(0, "Q1")
  for k in range(held):
    c.pre(1_000 + 10 * k, k, n=k + 1)
  c.pre(2_000, held - 1, n=held)
  for k in range(1, held):
    c.reply(k, f"R{k}", at=1_000 + 10 * k, model=PRO)
  c.reply(held, "Retry", at=2_500, model=PRO)
  c.post(3_000, held - 1, "Retry", n=held)
  c.pre(4_000, held, n=held + 1)
  c.reply(held + 1, "Next", at=4_500, model=PRO)
  c.post(5_000, held, "Next", n=held + 1)
  c.stop(6_000)


def _continue(c, ms):
  """A Stop after which the turn goes on."""
  c.fire("stop", ms, executionNum=1, terminationReason="COMPLETED", fullyIdle=False, continuationActive=True)


def _say(c, ms, call, out, n, execution):
  """A report whose `out` is the reply's text, or a dict of its fields."""
  if isinstance(out, dict):
    c.post(ms, call, n=n, executionId=execution, **out)
  else:
    c.post(ms, call, out, n=n, executionId=execution)


def _turn_1(c, outs):
  """Turn 1: a call for each of `outs` (300, 500 and 700 ms), and no step before it goes on."""
  c.user(0, "Q1")
  start = 1_000
  for k, (out, ms) in enumerate(zip(outs, (300, 500, 700))):
    c.pre(start, k, n=k + 1, executionId="exec-1")
    _say(c, start + ms, k, out, k + 1, "exec-1")
    start += ms + 100
  _continue(c, 3_000)


def _message(c, index, text, call=None, field="error"):
  """An ERROR_MESSAGE step whose `field` says `text`."""
  c.step(index, "ERROR_MESSAGE", status="ERROR", **{field: text}, **({} if call is None else {"call_index": call}))


def _late_message(c, read_by, late, out1="Error: boom"):
  """Turn 1's call 1 fails with `out1`; its message comes early, or `late`, before the hook named by `read_by`."""
  alone = read_by == "call 0"
  _turn_1(c, ["T1 call0", out1])
  c.reply(1, "T1 call0", model=PRO)
  if not late:
    _message(c, 2, "boom", 1, "content")
  c.pre(5_000, 0, n=3, executionId="exec-2")
  if alone and late:
    _message(c, 2, "boom", 1, "content")
  _say(c, 5_600, 0, "" if alone else "T2 call0", 3, "exec-2")
  c.pre(5_700, 1, n=4, executionId="exec-2")
  if read_by == "call 1":
    if late:
      _message(c, 2, "boom", 1, "content")
    c.reply(3, "T2 call0", model=PRO, tool_calls=latency_tests._RUN)
  _say(c, 6_100, 1, "T2 call1", 4, "exec-2")
  if read_by == "stop":
    if late:
      _message(c, 2, "boom", 1, "content")
    c.reply(3, "T2 call0", model=PRO, tool_calls=latency_tests._RUN)
  elif alone:
    c.reply(3, "", model=PRO, tool_calls=latency_tests._RUN)
  c.reply(4, "T2 call1", model=PRO)
  c.stop(6_200, 2)


def _late_message_read_alone(c, out1, call):
  """Turn 1's call 1 fails with `out1`; its message, of `call`, is read alone by turn 2's second start."""
  _turn_1(c, ["T1 call0", out1])
  c.reply(1, "T1 call0", model=PRO)
  c.pre(5_000, 0, n=3, executionId="exec-2")
  _message(c, 2, "boom", call, "content")
  _say(c, 5_600, 0, "", 3, "exec-2")
  c.pre(5_700, 1, n=4, executionId="exec-2")
  _say(c, 6_100, 1, "T2 call1", 4, "exec-2")
  c.reply(3, "", model=PRO, tool_calls=latency_tests._RUN)
  c.reply(4, "T2 call1", model=PRO)
  c.stop(6_200, 2)


def _late_denial(c, late):
  """Turn 1's call 1 asks for a tool that is denied; its steps come early, or `late`, in turn 2."""
  _turn_1(c, ["T1 call0", "T1 call1"])
  c.reply(1, "T1 call0", model=PRO)

  def steps():
    c.reply(2, "T1 call1", model=PRO, tool_calls=latency_tests._RUN)
    _message(c, 3, "Tool bash was denied by the user", 1, "content")

  if not late:
    steps()
  c.pre(5_000, 0, n=4, executionId="exec-2")
  _say(c, 5_600, 0, "T2 call0", 4, "exec-2")
  c.pre(5_700, 1, n=5, executionId="exec-2")
  if late:
    steps()
  c.reply(4, "T2 call0", model=PRO, tool_calls=latency_tests._RUN)
  _say(c, 6_100, 1, "T2 call1", 5, "exec-2")
  c.reply(5, "T2 call1", model=PRO)
  c.stop(6_200, 2)


def _failures_in_both_turns(c, failed, t1_error, t2_error, by_reply):
  """Turn 1's call `failed` and turn 2's call 0 fail; every step is read at turn 2's Stop."""
  c.user(0, "Q1")
  for k, (start, ms) in enumerate(((1_000, 300), (1_400, 500))):
    out = f"T1 call{k}"
    if k == failed:
      out = f"Error: {t1_error}" if by_reply else {"error": t1_error}
    c.pre(start, k, n=k + 1, executionId="exec-1")
    _say(c, start + ms, k, out, k + 1, "exec-1")
  _continue(c, 2_100)
  c.pre(3_000, 0, n=3, executionId="exec-2")
  _say(c, 3_250, 0, f"Error: {t2_error}" if by_reply else {"error": t2_error}, 3, "exec-2")
  c.pre(3_400, 1, n=4, executionId="exec-2")
  _say(c, 3_850, 1, "T2 ok", 4, "exec-2")
  for k in (0, 1):
    if k == failed:
      _message(c, k + 1, t1_error, k)
    else:
      c.reply(k + 1, f"T1 call{k}", model=PRO)
  _message(c, 3, t2_error, 0)
  c.reply(4, "T2 ok", model=PRO)
  c.stop(3_900, 2)


def _late_message_of_a_failed_report(c, t2_ms, t2_out, same_batch, call):
  """Turn 1's call 0 fails; its message, of `call`, comes in turn 2, whose call 0 says `t2_out`."""
  failed = isinstance(t2_out, dict) or t2_out.startswith("Error")
  c.user(0, "Q1")
  c.pre(1_000, 0, n=1, executionId="exec-1")
  _say(c, 1_300, 0, {"error": "rate limit"}, 1, "exec-1")
  c.pre(1_400, 1, n=2, executionId="exec-1")
  _say(c, 1_900, 1, "T1 call1", 2, "exec-1")
  _continue(c, 2_100)
  c.pre(3_000, 0, n=3, executionId="exec-2")
  _say(c, 3_000 + t2_ms, 0, t2_out, 3, "exec-2")
  _message(c, 1, "rate limit", call)
  c.reply(2, "T1 call1", model=PRO)
  if same_batch:
    c.reply(3, "T2 call0", model=PRO)
  start = 3_100 + t2_ms
  c.pre(start, 1, n=4, executionId="exec-2")
  if failed:
    _message(c, 3, "rate limit", call)
  elif not same_batch:
    c.reply(3, "T2 call0", model=PRO)
  _say(c, start + 450, 1, "T2 call1", 4, "exec-2")
  c.reply(4, "T2 call1", model=PRO)
  c.stop(start + 500, 2)


def _late_messages_of_failed_reports(c, errors):
  """Turn 1's first two calls fail with `errors`; only a "boom" has a message, read in turn 2."""
  c.user(0, "Q1")
  boom = [e for e in errors if e == "boom"]
  ns = (1, 2) if len(boom) == 2 else (1, 1)
  for k, (start, ms, error) in enumerate(zip((1_000, 1_400), (300, 500), errors)):
    c.pre(start, k, n=ns[k], executionId="exec-1")
    _say(c, start + ms, k, {"error": error}, ns[k], "exec-1")
  late = len(boom) + 1
  c.pre(2_000, 2, n=late, executionId="exec-1")
  _say(c, 2_600, 2, "T1 call2", late, "exec-1")
  _continue(c, 2_700)
  c.pre(3_000, 0, n=late + 1, executionId="exec-2")
  for i, error in enumerate(boom, start=1):
    _message(c, i, error)
  c.reply(late, "T1 call2", model=PRO)
  c.reply(late + 1, "", model=PRO, tool_calls=latency_tests._RUN)
  _say(c, 3_400, 0, "", late + 1, "exec-2")
  c.stop(3_500, 2)


def _two_failed_calls(c):
  """Turn 1: calls 0 and 1 fail, and no step comes before it goes on."""
  c.user(0, "Q1")
  for k, (start, ms, error) in enumerate(((1_000, 300, "rate limit"), (1_400, 500, "timeout"))):
    c.pre(start, k, n=k + 1, executionId="exec-1")
    _say(c, start + ms, k, {"error": error}, k + 1, "exec-1")
  _continue(c, 2_000)


def _turn_2_fails_again(c, indexed):
  """Turn 2's call 0 fails as turn 1's did; the messages name their calls when `indexed`."""
  _two_failed_calls(c)
  c.pre(3_000, 0, n=3, executionId="exec-2")
  _say(c, 3_600, 0, {"error": "rate limit"}, 3, "exec-2")
  for i, error in enumerate(("rate limit", "timeout"), start=1):
    _message(c, i, error, i - 1 if indexed else None)
  c.pre(3_700, 1, n=4, executionId="exec-2")
  _message(c, 3, "rate limit", 0 if indexed else None)
  _say(c, 4_150, 1, "T2 ok", 4, "exec-2")
  c.reply(4, "T2 ok", model=PRO)
  c.stop(4_200, 2)


def _turn_2_error_reply(c, indexed):
  """Turn 2's call 0 fails with an echo of turn 1's first error; the messages name their calls when `indexed`."""
  _two_failed_calls(c)
  c.pre(3_000, 0, n=3, executionId="exec-2")
  _say(c, 3_400, 0, {"modelOutput": "Error: rate limit", "error": "rate limit"}, 3, "exec-2")
  for i, error in enumerate(("rate limit", "timeout"), start=1):
    _message(c, i, error, i - 1 if indexed else None)
  c.reply(3, "Error: rate limit", model=PRO)
  c.pre(3_500, 1, n=4, executionId="exec-2")
  _say(c, 3_950, 1, "T2 ok", 4, "exec-2")
  c.reply(4, "T2 ok", model=PRO)
  c.stop(4_000, 2)


class _RowsTestCase(latency_tests._LatencyTestCase):

  def _check_rows(
      self,
      run: Callable[..., None],
      rows: list[tuple[Any, ...]],
      view: list[tuple[Any, Any]],
      *,
      metadata_only: tuple[list[tuple[Any, ...]], list[tuple[Any, Any]]] | None = None,
  ) -> None:
    """Checks the LLM rows and the dedup view of the turns that `run` makes.

    Under metadata_only they are the sizes of `rows` and the same view, unless
    `metadata_only` gives them.
    """
    for privacy in _MODES:
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        run(c)
        want = (rows, view) if privacy == "full" else metadata_only or (_sizes(rows), view)
        self.assertEqual((c.llm(), c.view()), want)


class TestRetriedCallRows(_RowsTestCase):
  """Retries of a call. A reply has a time only when the hooks show which attempt it is of; each test says why one has none."""

  def test_retry_at_the_first_step_of_its_attempt_leaves_the_reply_untimed(self) -> None:
    """The retry starts at the first step of the attempt before it, so no reply can be told to be either's; a report without a text writes no row; the reply counts once."""
    for text, written_first, hooks in (
        ("", True, []),
        ("", False, []),
        ("Same", True, [_hook("Same")]),
        ("Same", False, [_hook("Same"), _hook("Same")]),
    ):
      with self.subTest(text=text, written_first=written_first):
        self._check_rows(
            functools.partial(_retry_behind_its_report, text=text, written_first=written_first),
            [_step("Plan", 200), *hooks, _step(text or None)],
            [_PLANNED, _REPLY],
        )

  def test_retry_after_a_reply_that_is_never_written_leaves_the_reply_untimed(self) -> None:
    """The retry starts at the first step of the attempt before it, as above; a retry of a turn's first call starts another invocation, so the attempt's row counts too, as before."""
    for call, before, view in ((1, [_step("Plan", 200)], [_PLANNED, _REPLY]), (0, [], [_REPLY, _REPLY])):
      with self.subTest(call=call):
        self._check_rows(
            functools.partial(_retry_after_an_unwritten_reply, call=call),
            [*before, _hook("Alpha"), _step("BravoZ")],
            view,
        )

  def test_retry_on_another_model_is_timed_only_by_a_report_after_its_start_and_only_under_full(self) -> None:
    """Step 2 is written after its report, and the retry's start closes its call; a report dated before its start gives no time; under metadata_only no reply is kept, so step 2 cannot be shown to be the attempt's and the part before the retry is not ordinary."""
    untimed = [_step("Plan", 200), _hook("Same"), _step("Same"), _step("Same")]
    for report_at, ms in ((2_400, None), (2_600, 100)):
      with self.subTest(report_at=report_at):
        self._check_rows(
            functools.partial(_retry_on_another_model, report_at=report_at),
            [*untimed[:3], _step("Same", ms)],
            [_PLANNED, _REPLY, ("RESPONSE", ms)],
            metadata_only=(_sizes(untimed), [_PLANNED, _REPLY, _REPLY]),
        )

  def test_report_that_comes_again_in_the_next_turn_leaves_both_replies_untimed(self) -> None:
    """Turn 1's reply is reported twice and never written, so the part before turn 2's reply is not ordinary; the two reports write hook rows with one event id; the third, in turn 2, writes no row and costs no time."""
    self._check_rows(_report_again_in_the_next_turn, [_hook("Reply 1"), _hook("Reply 1"), _step("Reply 2")], [_REPLY, _REPLY])

  def test_retry_after_a_lost_report_leaves_the_reply_untimed(self) -> None:
    """Each retry starts while the attempt before it runs, at the same first step."""
    for name, retries, first in (
        ("on another model", [(2_500, _OTHER, _EXEC_1)], {}),
        ("on the same model 40 s later", [(42_000, PRO, _EXEC_1)], {}),
        ("with another execution number", [(2_500, PRO, {**_EXEC_1, "executionNum": 2})], {}),
        ("with another execution", [(2_500, PRO, {**_EXEC_1, "executionId": "exec-2"})], {}),
        ("58 minutes later", [(2_000 + 58 * 60_000, PRO, _EXEC_1)], {}),
        ("the same start again", [(2_150, PRO, _EXEC_1)], {}),
        ("again without its fields", [(2_150, None, {})], {}),
        ("again 15 s later", [(17_000, PRO, _EXEC_1)], {}),
        ("again just over 15 s later", [(17_001, PRO, _EXEC_1)], {}),
        ("after a first start without its fields", [(2_100, PRO, _EXEC_1), (2_500, _OTHER, _EXEC_1)], {"first_model": None, "first": {}}),
        ("after the same start without its fields", [(2_150, None, {}), (2_500, _OTHER, _EXEC_1)], {}),
    ):
      with self.subTest(name):
        self._check_rows(
            functools.partial(_retry_after_a_lost_report, retries=retries, **first),
            [_step("Plan", 200), _hook("Answer"), _step("Answer")],
            [_PLANNED, _REPLY],
        )

  def test_call_that_starts_again_at_its_first_step_leaves_the_reply_untimed(self) -> None:
    """The second start names the same first step; the two reports share one event id, so each attempt counts once."""
    self._check_rows(_call_started_again, [_hook("First attempt"), _hook("First attempt"), _step("Second attempt")], [_REPLY, _REPLY])

  def test_third_attempt_is_timed_only_under_full(self) -> None:
    """Steps 1 and 2 are written after their reports, and the next start closes their calls; under metadata_only no reply is kept, so the part before the third is not ordinary."""
    untimed = [_hook("SameOut"), _hook("SameOut"), _step("SameOut"), _step("SameOut"), _step("SameOut")]
    self._check_rows(
        _three_attempts,
        [*untimed[:4], _step("SameOut", 900)],
        [_REPLY, _REPLY, ("RESPONSE", 900)],
        metadata_only=(_sizes(untimed), [_REPLY, _REPLY, _REPLY]),
    )

  def test_attempts_whose_steps_a_tool_hook_reads_leave_the_replies_untimed(self) -> None:
    """Step 1 is written after its report, as above; the PostToolUse hook after the second report closes that call, and the tool step had no PreToolUse hook, so the part before step 3 is not ordinary."""
    self._check_rows(
        _attempts_read_by_a_tool_hook,
        [_hook("SameOut"), _hook("SameOut"), _step("SameOut"), _step("SameOut")],
        [_REPLY, _REPLY],
    )

  def test_retry_after_a_failed_step_is_a_reply_without_a_time(self) -> None:
    """The retry follows its call's failed step, which has no time as no report gives an error; a reply that holds the error, or that the error holds, stays a reply."""
    for error, reply in (("TOKEN_LIMIT_EXCEEDED", "OK"), ("timeout", "Fixed the timeout issue in client.py.")):
      with self.subTest(error=error):
        self._check_rows(
            functools.partial(_retry_after_a_failed_step, error=error, reply=reply),
            [_step("Step0", 200), _failed(None), _step(reply)],
            [("RESPONSE", 200), _ERROR, _REPLY],
        )

  def test_error_reply_and_its_failed_step_count_once_without_a_time(self) -> None:
    """The report says the error only in its reply, so the failed step has no time; the next call follows a part that is not ordinary; the report and the failed step count once."""
    said = _hook("Error: rate limit exceeded")
    for run, rows, view in (
        (_error_reply_then_retry, [said, _failed(None), _step("Retried OK")], [_ERROR, _REPLY]),
        (_error_reply_then_stop, [said, _failed(None)], [_ERROR]),
        (_error_step_before_its_report, [_failed(None)], [_ERROR]),
    ):
      with self.subTest(run.__name__):
        self._check_rows(run, rows, view)

  def test_retry_after_an_error_reply_counts_the_failure_once_only_with_its_error(self) -> None:
    """The retry follows the failed step; a report that says the error only in its text stays a reply row and the failure counts twice, as before; with its error field it counts once, and under `full` the retry has its time."""
    said, again = "Error: rate limit exceeded", "Error: rate limit exceeded (retry)"
    for call in (None, 0):
      for report, kind, ms, view in (
          ({}, "RESPONSE", None, [_REPLY, _ERROR, _REPLY]),
          ({"error": _LIMIT}, "ERROR", 600, [_ERROR, ("RESPONSE", 600)]),
      ):
        with self.subTest(call=call, report=report):
          rows = [_hook(said, kind), _failed(None), *([_hook(again)] if call is None else []), _step(again, ms)]
          self._check_rows(
              functools.partial(_error_reply_then_retry_of_the_call, call=call, **report),
              rows,
              view,
              metadata_only=_untimed(rows, view),
          )

  def test_call_reported_twice_counts_once_only_with_its_number(self) -> None:
    """A second report spoils its call; with a call number both reports share one event id, which the step names; without one the reply counts three times, as before."""
    for call, view in ((0, [_REPLY]), (None, [_REPLY, _REPLY, _REPLY])):
      with self.subTest(call=call):
        self._check_rows(
            functools.partial(_report_twice, call=call),
            [_hook("Reply text"), _hook("Reply text"), _step("Reply text")],
            view,
        )

  def test_report_after_the_stop_leaves_both_turns_untimed(self) -> None:
    """Turn 1 ends while its call runs; turn 2 follows a part that is not ordinary."""
    self._check_rows(_report_after_the_stop, [_hook("Post-stop answer"), _step("Post-stop answer"), _step("Turn 2")], [_REPLY, _REPLY])

  def test_first_call_that_starts_again_leaves_the_reply_untimed(self) -> None:
    """The second start comes while the first runs, at the same first step."""
    for execution, prompt in (("exec-1", "Q1"), ("exec-2", "Q1"), ("exec-1", None)):
      with self.subTest(execution=execution, prompt=prompt):
        self._check_rows(
            functools.partial(_first_call_started_again, execution=execution, prompt=prompt),
            [_step("Answer")],
            [_REPLY],
        )

  def test_start_at_the_first_step_of_the_call_before_leaves_the_next_reply_untimed(self) -> None:
    """Such a start makes each held call odd, so the next call follows a part that is not ordinary; also with 15 calls held, when the state keeps no more."""
    for held in (1, 15):
      with self.subTest(held=held):
        self._check_rows(
            functools.partial(_start_at_the_step_before, held=held),
            [*(_step(f"R{k}") for k in range(1, held)), _step("Retry"), _step("Next")],
            [_REPLY] * (held + 1),
        )

  def test_lost_report_and_retry_start_time_the_retry_from_the_first_start(self) -> None:
    """A known limit: nothing that is read shows the retry, so its reply gets the time of both attempts, in both modes."""
    self._check_rows(_lost_report_and_retry_start, [_step("Plan", 200), _step("Answer", 900)], [_PLANNED, ("RESPONSE", 900)])


class TestLateErrorMessagesOfAnEarlierTurn(_RowsTestCase):
  """An error message that no report gave makes its call's part not ordinary, so every later reply needs the time that its step was made, which these steps do not give; a turn that ends before its reply is read leaves it no time.

  Under `full`, the message of a failure whose report gave its error is the step
  of that call, so the replies after it can have a time. Under `metadata_only`
  nothing tells whose message it is once it comes late. Each test says what else
  applies.
  """

  def test_view_is_the_same_whenever_the_message_is_read(self) -> None:
    """Turn 2's first reply asks for a tool that gets no step; turn 1's late step of call 0 writes no row and its hook row counts the call, as before; a failure said only in a text counts twice, with its error field once."""
    boom, t2 = _failed("boom"), [_step("T2 call0"), _step("T2 call1")]
    t1 = [_hook("T1 call0"), _hook("Error: boom")]
    early = [*t1, boom, _hook("T2 call0"), *t2]
    alone = [*t1, boom, _step(None), _step("T2 call1")]
    for read_by, late, rows in (
        ("call 1", True, [*t1, _hook("T2 call0"), boom, *t2]),
        ("call 1", False, early),
        ("stop", True, [*t1, _hook("T2 call0"), _hook("T2 call1"), boom, *t2]),
        ("stop", False, early),
        ("call 0", True, alone),
        ("call 0", False, alone),
    ):
      with self.subTest(read_by=read_by, late=late):
        self._check_rows(
            functools.partial(_late_message, read_by=read_by, late=late),
            rows,
            [_REPLY, _REPLY, _ERROR, _REPLY, _REPLY],
        )
    t1 = [_hook("T1 call0"), _hook("Error: boom", "ERROR")]
    for late, rows in ((True, [*t1, _hook("T2 call0"), boom, *t2]), (False, [*t1, boom, _hook("T2 call0"), *t2])):
      with self.subTest("with its error field", late=late):
        self._check_rows(
            functools.partial(_late_message, read_by="call 1", late=late, out1={"modelOutput": "Error: boom", "error": "boom"}),
            rows,
            [_REPLY, _ERROR, _REPLY, _REPLY],
        )

  def test_message_read_alone_or_of_a_denied_tool(self) -> None:
    """Turn 2's first reply asks for a tool that gets no step; a failure said only in a text counts twice, as before, and one reported without a text once; the message of a denied tool is no LLM row."""
    boom = _failed("boom")
    for out1, call, rows, view in (
        (
            "Error: boom",
            None,
            [_hook("T1 call0"), _hook("Error: boom"), boom, _hook("T2 call1"), _step(None), _step("T2 call1")],
            [_REPLY, _REPLY, _ERROR, _REPLY, _REPLY],
        ),
        ("", 1, [_hook("T1 call0"), boom, _step(None), _step("T2 call1")], [_REPLY, _ERROR, _REPLY, _REPLY]),
    ):
      with self.subTest(out1=out1, call=call):
        self._check_rows(functools.partial(_late_message_read_alone, out1=out1, call=call), rows, view)
    t1, t2 = [_hook("T1 call0"), _hook("T1 call1")], [_hook("T2 call1"), _step("T2 call1")]
    for late, rows in (
        (True, [*t1, _hook("T2 call0"), _step("T1 call1"), _step("T2 call0"), *t2]),
        (False, [*t1, _step("T1 call1"), _hook("T2 call0"), _step("T2 call0"), *t2]),
    ):
      with self.subTest("a denied tool", late=late):
        self._check_rows(functools.partial(_late_denial, late=late), rows, [_REPLY, _REPLY, _REPLY, _REPLY])

  def test_failures_in_both_turns(self) -> None:
    """T2 ok follows turn 2's failed first call, and has a time under `full` if both reports gave their error; failures said only in a text count twice, as before."""
    for failed, t1_error, t2_error, by_reply, rows, view in (
        (
            0,
            "T1 timeout",
            "T2 boom",
            False,
            [_hook("T1 call1"), _hook("T2 ok"), _failed("T1 timeout"), _step("T1 call1"), _failed("T2 boom"), _step("T2 ok", 450)],
            [_ERROR, _REPLY, _ERROR, ("RESPONSE", 450)],
        ),
        (
            1,
            "boom",
            "boom",
            False,
            [_hook("T1 call0"), _hook("T2 ok"), _step("T1 call0"), _failed("boom"), _failed("boom"), _step("T2 ok", 450)],
            [_REPLY, _ERROR, _ERROR, ("RESPONSE", 450)],
        ),
        (
            0,
            "boom",
            "boom",
            False,
            [_hook("T1 call1"), _hook("T2 ok"), _failed("boom"), _step("T1 call1"), _failed("boom"), _step("T2 ok", 450)],
            [_ERROR, _REPLY, _ERROR, ("RESPONSE", 450)],
        ),
        (
            1,
            "boom",
            "boom",
            True,
            [
                _hook("T1 call0"),
                _hook("Error: boom"),
                _hook("Error: boom"),
                _hook("T2 ok"),
                _step("T1 call0"),
                _failed("boom"),
                _failed("boom"),
                _step("T2 ok"),
            ],
            [_REPLY, _REPLY, _REPLY, _ERROR, _ERROR, _REPLY],
        ),
    ):
      with self.subTest(failed=failed, t1_error=t1_error, t2_error=t2_error, by_reply=by_reply):
        self._check_rows(
            functools.partial(_failures_in_both_turns, failed=failed, t1_error=t1_error, t2_error=t2_error, by_reply=by_reply),
            rows,
            view,
            metadata_only=_untimed(rows, view),
        )

  def test_late_message_of_a_failed_report(self) -> None:
    """When turn 2's call 0 is replied later, the next start closes it before its step is read; T2 call1 has a time under `full` unless it follows a failure said only in a text, which counts twice, as before; so with or without call numbers."""
    t1, t2 = [_failed("rate limit"), _step("T1 call1")], [_hook("T2 call1"), _step("T2 call1", 450)]
    timed = ("RESPONSE", 450)
    replied = ([_hook("T1 call1"), _hook("T2 call0"), *t1, _step("T2 call0"), *t2], [_ERROR, _REPLY, _REPLY, timed])
    for name, t2_ms, t2_out, same_batch, (rows, view) in (
        ("replied later", 200, "T2 call0", False, replied),
        ("replied with the late steps", 200, "T2 call0", True, replied),
        (
            "failed without a reply",
            600,
            {"error": "rate limit"},
            False,
            ([_hook("T1 call1"), *t1, _failed("rate limit"), *t2], [_ERROR, _REPLY, _ERROR, timed]),
        ),
        (
            "failed with an error reply",
            600,
            "Error: rate limit",
            False,
            (
                [_hook("T1 call1"), _hook("Error: rate limit"), *t1, _failed("rate limit"), _hook("T2 call1"), _step("T2 call1")],
                [_REPLY, _ERROR, _REPLY, _ERROR, _REPLY],
            ),
        ),
    ):
      for call in (0, None):
        with self.subTest(name, call=call):
          self._check_rows(
              functools.partial(_late_message_of_a_failed_report, t2_ms=t2_ms, t2_out=t2_out, same_batch=same_batch, call=call),
              rows,
              view,
              metadata_only=_untimed(rows, view),
          )

  def test_late_messages_of_failed_reports(self) -> None:
    """T1 call2's step is read after its turn's Stop; turn 2's report gives no text and its reply asks for a tool; a failure without a step writes no row and is not counted, as before."""
    for errors, rows, view in (
        (
            ("boom", "boom"),
            [_hook("T1 call2"), _failed("boom"), _failed("boom"), _step("T1 call2"), _step(None)],
            [_ERROR, _ERROR, _REPLY, _REPLY],
        ),
        (("rate limit", "boom"), [_hook("T1 call2"), _failed("boom"), _step("T1 call2"), _step(None)], [_ERROR, _REPLY, _REPLY]),
    ):
      with self.subTest(errors=errors):
        self._check_rows(functools.partial(_late_messages_of_failed_reports, errors=errors), rows, view)

  def test_failure_again_in_the_next_turn(self) -> None:
    """T2 ok follows a failed call, whose message says its error under `full`."""
    for indexed in (False, True):
      with self.subTest(indexed=indexed):
        rows = [_failed("rate limit"), _failed("timeout"), _failed("rate limit"), *([] if indexed else [_hook("T2 ok")]), _step("T2 ok", 450)]
        view = [_ERROR, _ERROR, _ERROR, ("RESPONSE", 450)]
        self._check_rows(functools.partial(_turn_2_fails_again, indexed=indexed), rows, view, metadata_only=_untimed(rows, view))

  def test_echo_in_the_next_turn(self) -> None:
    """T2 ok follows a failed call; under metadata_only no digest of an error is kept, so the echo stays a reply, and the view keeps both it and the report's error row."""
    for indexed in (False, True):
      with self.subTest(indexed=indexed):
        self._check_rows(
            functools.partial(_turn_2_error_reply, indexed=indexed),
            [
                _hook("Error: rate limit", "ERROR"),
                _failed("rate limit"),
                _failed("timeout"),
                _failed("Error: rate limit"),
                *([] if indexed else [_hook("T2 ok")]),
                _step("T2 ok", 450),
            ],
            [_ERROR, _ERROR, _ERROR, ("RESPONSE", 450)],
            metadata_only=(
                [
                    ("ERROR", "hook", 17, None),
                    ("ERROR", "step", 10, None),
                    ("ERROR", "step", 7, None),
                    ("RESPONSE", "step", 17, None),
                    *([] if indexed else [("RESPONSE", "hook", 5, None)]),
                    ("RESPONSE", "step", 5, None),
                ],
                [_ERROR, _ERROR, _ERROR, _REPLY, _REPLY],
            ),
        )


class TestKnownLimits(unittest.TestCase):
  """The README's known limits of model call rows."""

  def test_each_names_tests_that_exist(self) -> None:
    readme = (Path(_TESTS_DIR).parent / "README.md").read_text(encoding="utf-8")
    start = readme.index("- **Known limits of model call rows**")
    items = readme[start : readme.index("\n- **", start)].split("\n  - ")[1:]
    self.assertEqual(len(items), 16)
    defined: set[str] = set()
    for path in Path(_TESTS_DIR).glob("test_*.py"):
      defined |= set(re.findall(r"^ *def (test_\w+)\(", path.read_text(encoding="utf-8"), re.M))
    for item in items:
      with self.subTest(item=item[:50]):
        named = set(re.findall(r"`(test_\w+)`", item))
        self.assertTrue(named)
        self.assertLessEqual(named, defined)


if __name__ == "__main__":
  unittest.main()
