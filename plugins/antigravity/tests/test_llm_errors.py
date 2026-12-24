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

"""Tests for `llm_errors` and `llm_links`.

`llm_errors` says which LLM rows of failed calls are errors, and `llm_links`
plans with it the rows of a batch of transcript steps.
"""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
import random
import sys
from typing import Any
import unittest

_SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
  sys.path.insert(0, str(_SCRIPTS_DIR))

import llm_errors  # noqa: E402
import llm_links  # noqa: E402
import llm_timing  # noqa: E402
import schema  # noqa: E402
import transcript  # noqa: E402

_ERROR_ROW = {"event_type": "LLM_ERROR", "status": "ERROR"}
_REPLY_ROW = {"event_type": "LLM_RESPONSE", "status": "OK"}
_ECHO = "API Error: boom"
_TX = "a" * 16
_DENIED = transcript._is_denied_tool_error


def _user(i: int) -> dict[str, Any]:
  return {"step_index": i, "type": "USER_INPUT", "content": "Q1"}


def _reply(i: int, text: str, **fields: Any) -> dict[str, Any]:
  return {"step_index": i, "type": "PLANNER_RESPONSE", "content": text, **fields}


def _message(i: int, error: str, **fields: Any) -> dict[str, Any]:
  return {"step_index": i, "type": "ERROR_MESSAGE", "error": error, **fields}


def _quiet(i: int, kind: str = "CHECKPOINT") -> dict[str, Any]:
  return {"step_index": i, "type": kind}


def _tool(i: int) -> dict[str, Any]:
  return {"step_index": i, "type": "RUN_COMMAND", "content": "ok"}


def _failed(*, n: int | None = None, p: int | None = None, output: str | None = None, err: str = "boom") -> dict[str, Any]:
  """Returns the facts of a failed report."""
  named = {"initialNumSteps": n, "stepIdx": p, "modelOutput": output}
  return llm_errors.report_facts({"error": err, **{k: v for k, v in named.items() if v is not None}}, inv="inv-1")


def _stop(err: str = "boom") -> dict[str, Any]:
  return llm_errors.stop_facts({"error": err}, inv="inv-1")


def _plan(steps: list[Any], emitted: Any = (), **kwargs: Any) -> dict[int, dict[str, Any]]:
  return llm_errors.plan_errors(steps, emitted, denied=_DENIED, **kwargs)


def _redact(text: str) -> str:
  """Redacts the one secret of these tests."""
  return text.replace("hunter2", "[REDACTED]")


def _digest(text: str) -> str | None:
  return llm_errors.error_digest(text, _redact)


def _event_id(i: int) -> str:
  return schema.deterministic_event_id("conv", "LLM_RESPONSE", i, "planner")


def _echo(pi: int = 1, error: str = "boom", **fields: Any) -> dict[str, Any]:
  """Returns an echo as `remember_echoes` keeps it."""
  return {"pe": _event_id(pi), "pi": pi, "tx": _TX, "ed": _digest(error), **fields}


class TestGivesErrorAlone(unittest.TestCase):

  def test_reply_that_is_its_error_or_a_label_and_its_error(self) -> None:
    for reply, error, want in (
        ("Internal server error: connection reset", "Internal server error: connection reset", True),
        ("Request failed: HTTP error 503: Service Unavailable", "HTTP error 503: Service Unavailable", True),
        ("Internal error: quota exceeded", "Internal error: quota exceeded", True),
        ("API Error: stream reset", "stream reset", True),
        ("Partial", "boom", False),
        ("see error: boom below", "boom", False),
        ("x\ny: boom", "boom", False),
        ("[Error] boom.", "boom", True),
    ):
      with self.subTest(reply=reply, error=error):
        self.assertIs(llm_errors.gives_error_alone(reply, error), want)

  def test_blank_error_is_never_given(self) -> None:
    for reply in ("", "boom", "Error:"):
      for error in ("", " \n", "\t"):
        with self.subTest(reply=reply, error=error):
          self.assertFalse(llm_errors.gives_error_alone(reply, error))

  def test_blank_reply_or_a_bare_error_lead_gives_the_error_alone(self) -> None:
    for reply in ("", "  \n", "Error:", "API error (503):", "`Error`"):
      with self.subTest(reply=reply):
        self.assertTrue(llm_errors.gives_error_alone(reply, "boom"))

  def test_case_and_wrapping_characters_are_ignored(self) -> None:
    for reply, error in (
        ("API ERROR: STREAM RESET", "stream reset"),
        ("boom", "BOOM"),
        ("boom.", "boom"),
        ("Error: boom...", "boom"),
        ('"boom"', "boom"),
        ("`Error (503): boom`", "boom"),
        ("boom", "Error: boom"),
        ("API Error: stream reset", "Error: stream reset"),
    ):
      with self.subTest(reply=reply, error=error):
        self.assertTrue(llm_errors.gives_error_alone(reply, error))

  def test_a_reply_with_more_than_the_error_is_a_reply(self) -> None:
    for reply, error in (
        ("boom!", "boom"),
        ("Error: something else", "boom"),
        ("error handling is hard", "boom"),
        ("Errorboom", "boom"),
        ("Done.\nRequest failed: boom", "boom"),
        ("Done. boom", "boom"),
    ):
      with self.subTest(reply=reply, error=error):
        self.assertFalse(llm_errors.gives_error_alone(reply, error))

  def test_any_one_line_label_ending_in_a_colon(self) -> None:
    self.assertTrue(llm_errors.gives_error_alone("Upstream said: boom", "boom"))
    self.assertFalse(llm_errors.gives_error_alone("Upstream said boom", "boom"))
    self.assertFalse(llm_errors.gives_error_alone("Upstream\rsaid: boom", "boom"))


class TestOutcome(unittest.TestCase):

  def test_outcomes(self) -> None:
    for reply, error, cut, want in (
        ("Hi", "", False, llm_errors.NO_ERROR),
        ("", "  ", False, llm_errors.NO_ERROR),
        ("", "boom", False, llm_errors.ERROR_ALONE),
        ("boom", "boom", False, llm_errors.ERROR_ALONE),
        ("Partial", "boom", False, llm_errors.ERROR_WITH_REPLY),
        # A reply that was cut short can have lost a real reply.
        ("boom", "boom", True, llm_errors.ERROR_WITH_REPLY),
        ("", "boom", True, llm_errors.ERROR_WITH_REPLY),
        # An error that only has wrapping characters is no text to compare with.
        ("x", "...", False, llm_errors.ERROR_WITH_REPLY),
    ):
      with self.subTest(reply=reply, error=error, cut=cut):
        self.assertEqual(llm_errors.outcome(reply, error, cut=cut), want)

  def test_hook_row_of_each_outcome(self) -> None:
    self.assertEqual(
        llm_errors.hook_row_kwargs(llm_errors.ERROR_ALONE, "boom"),
        {**_ERROR_ROW, "error_message": "boom"},
    )
    for er in (llm_errors.NO_ERROR, llm_errors.ERROR_WITH_REPLY, None):
      with self.subTest(er=er):
        self.assertEqual(llm_errors.hook_row_kwargs(er, "boom"), _REPLY_ROW)


class TestReportFacts(unittest.TestCase):

  def test_facts_of_a_report(self) -> None:
    for payload, cut, er, row in (
        ({"modelOutput": "Hi"}, False, 0, _REPLY_ROW),
        ({"modelOutput": "Hi", "error": None}, False, 0, _REPLY_ROW),
        ({"error": "boom"}, False, 2, {**_ERROR_ROW, "error_message": "boom"}),
        # Thinking is never a reply.
        ({"modelThinking": "Hmm", "error": "boom"}, False, 2, {**_ERROR_ROW, "error_message": "boom"}),
        ({"modelOutput": "Partial", "error": "boom"}, False, 1, _REPLY_ROW),
        ({"modelOutput": "boom", "error": "boom"}, True, 1, _REPLY_ROW),
    ):
      with self.subTest(payload=payload, cut=cut):
        self.assertEqual(
            llm_errors.report_facts(payload, inv="inv-1", cut=cut),
            {"inv": "inv-1", "err": str(payload.get("error") or ""), "er": er, "row": row},
        )

  def test_error_that_is_no_string(self) -> None:
    facts = llm_errors.report_facts({"error": {"code": 503}}, inv="i")
    self.assertEqual((facts["err"], facts["er"]), ("{'code': 503}", llm_errors.ERROR_ALONE))

  def test_step_count_and_index_are_kept_only_when_valid(self) -> None:
    facts = llm_errors.report_facts({"error": "boom", "initialNumSteps": 0, "stepIdx": 4}, inv="i")
    self.assertEqual((facts["n"], facts["p"]), (0, 4))
    for bad in (-1, True, "3", 2.5, None):
      with self.subTest(bad=bad):
        facts = llm_errors.report_facts({"error": "boom", "initialNumSteps": bad, "stepIdx": bad}, inv="i")
        self.assertFalse({"n", "p"} & set(facts))

  def test_facts_of_a_stop(self) -> None:
    """A Stop that fails only by its reason has no error text, so it makes no step an error."""
    payload = {"error": "boom", "terminationReason": "FAILED", "finalModelOutput": "x"}
    self.assertEqual(llm_errors.stop_facts(payload, inv="i"), {"inv": "i", "err": "boom", "stop": True})
    for reason in ("FAILED", "INTERNAL_ERROR", "ABORTED", "CANCELLED_ERROR"):
      with self.subTest(reason=reason):
        facts = llm_errors.stop_facts({"terminationReason": reason}, inv="i")
        self.assertEqual(facts["err"], "")
        self.assertEqual(_plan([_user(0), _reply(1, _ECHO)], report=facts), {})


class TestSameOutcome(unittest.TestCase):

  def test_entry_is_only_the_attempt_of_a_report_with_its_outcome(self) -> None:
    for er, entry, want in (
        (2, {"er": 2}, True),
        (0, {"er": 0}, True),
        (2, {"er": 0}, False),
        (0, {"er": 1}, False),
        (1, {"er": 2}, False),
        # Saved by an older version, which kept no outcome.
        (2, {}, True),
        (0, {"e": "ab"}, True),
        # The outcome of the report is not known.
        (None, {"er": 2}, True),
        (2, "not an entry", True),
    ):
      with self.subTest(er=er, entry=entry):
        self.assertIs(llm_errors.same_outcome(er, entry), want)


class TestFirstAt(unittest.TestCase):
  """The first step of a call that starts at a known step count."""

  def test_first_step_that_becomes_a_row_at_or_after_the_count(self) -> None:
    steps = [_user(0), _quiet(1), _quiet(2, "EPHEMERAL_MESSAGE"), {"step_index": 3}, _quiet(4, "SYSTEM_MESSAGE"), "junk", _reply(5, "x")]
    for n, want in ((0, 0), (1, 5), (5, 5), (6, None)):
      with self.subTest(n=n):
        self.assertEqual(llm_errors.first_at(n, steps), want)

  def test_step_that_may_lie_between_leaves_it_open(self) -> None:
    steps = [_user(0), _reply(3, "x")]
    for name, kwargs, want in (
        ("nothing between", {}, 3),
        ("written before, at the count", {"emitted": {1}}, None),
        ("written before, between", {"emitted": {2}}, None),
        ("written before, the step itself", {"emitted": {3}}, 3),
        ("written before, before the count", {"emitted": {0}}, 3),
        ("another call starts at the step", {"starts": {3}}, None),
        ("another call starts between", {"starts": {2}}, None),
        ("the call starts at the count", {"starts": {1}}, 3),
        ("no index", {"emitted": {True, "1", -1, None}, "starts": {True, "2", -2}}, 3),
    ):
      with self.subTest(name):
        self.assertEqual(llm_errors.first_at(1, steps, **kwargs), want)

  def test_step_without_an_index_leaves_it_open_unless_it_never_becomes_a_row(self) -> None:
    self.assertIsNone(llm_errors.first_at(1, [_user(0), {"type": "PLANNER_RESPONSE", "content": "x"}, _reply(3, "y")]))
    self.assertEqual(llm_errors.first_at(1, [_user(0), {"type": "CHECKPOINT"}, {"content": "x"}, _reply(3, "y")]), 3)


class TestPlanErrors(unittest.TestCase):
  """Which steps of a batch are echoes, and which messages repeat them."""

  def test_step_of_the_hooks_own_failed_report(self) -> None:
    echo = [_user(0), _reply(1, _ECHO)]
    for name, steps, kwargs, want in (
        ("its step index", echo, {"report": _failed(p=1)}, 1),
        ("its step count", echo, {"report": _failed(n=1)}, 1),
        ("its own start among the known ones", echo, {"report": _failed(n=1), "starts": {1}}, 1),
        ("past quiet and typeless steps", [_user(0), _quiet(1), _quiet(2, "EPHEMERAL_MESSAGE"), {"step_index": 3}, _reply(4, _ECHO)], {"report": _failed(n=1)}, 4),
        ("its step index over its count", [_user(0), _reply(1, _ECHO), _tool(2), _reply(3, _ECHO)], {"report": _failed(n=1, p=3)}, 3),
        ("a label", [_user(0), _reply(1, "Request failed: boom")], {"report": _failed(n=1)}, 1),
        ("a report that gives its error as its reply", echo, {"report": _failed(n=1, output="boom")}, 1),
    ):
      with self.subTest(name):
        self.assertEqual(_plan(steps, **kwargs), {want: {"error": "boom"}})

  def test_no_step_is_the_reports_without_proof(self) -> None:
    echo = [_user(0), _reply(1, _ECHO)]
    for name, steps, kwargs in (
        ("a report with a reply", echo, {"report": _failed(n=1, output="Partial")}),
        ("a report cut short", echo, {"report": llm_errors.report_facts({"error": "boom", "initialNumSteps": 1}, inv="i", cut=True)}),
        ("a report without an error", echo, {"report": llm_errors.report_facts({"initialNumSteps": 1}, inv="i")}),
        ("a renumbered transcript", echo, {"report": _failed(n=1), "renumbered": True}),
        ("a step that may be timed", echo, {"report": _failed(n=1), "keep": {1}}),
        ("a step written before", echo, {"report": _failed(n=1), "emitted": {1}}),
        ("a step past one written before", [_user(0), _reply(2, _ECHO)], {"report": _failed(n=1), "emitted": {1}}),
        ("a step of a later call", [_user(0), _reply(2, _ECHO)], {"report": _failed(n=1), "starts": {1, 2}}),
        ("no step at its count", [_user(0)], {"report": _failed(n=1)}),
        ("no step index or count", echo, {"report": _failed()}),
    ):
      with self.subTest(name):
        self.assertEqual(_plan(steps, **kwargs), {})

  def test_step_that_says_more_or_cannot_be_an_echo_stays(self) -> None:
    for name, step in (
        ("says more", _reply(1, "Here is the answer.")),
        ("asks for tools", _reply(1, _ECHO, tool_calls=[{"name": "run_command"}])),
        ("was cut short", _reply(1, _ECHO, truncated_fields=["content"])),
        ("has an error of its own", _reply(1, _ECHO, error="boom")),
        ("failed", _reply(1, _ECHO, status="ERROR")),
        ("is invalid", _reply(1, _ECHO, status="INVALID")),
        ("is blank", _reply(1, "  ")),
        ("is a message", _message(1, "boom")),
        ("is a tool", _tool(1)),
    ):
      for report in (_failed(n=1), _stop()):
        with self.subTest(name, stop="stop" in report):
          self.assertEqual(_plan([_user(0), step], report=report), {})

  def test_last_reply_of_a_failed_stop(self) -> None:
    for name, steps, want in (
        ("the last step", [_user(0), _reply(1, _ECHO)], {1: {"error": "boom"}}),
        ("before a quiet step", [_user(0), _reply(1, _ECHO), _quiet(2)], {1: {"error": "boom"}}),
        ("before its message", [_user(0), _reply(1, _ECHO), _message(2, "boom")], {1: {"error": "boom"}, 2: {"echo": 1}}),
        ("before a message of another error", [_user(0), _reply(1, _ECHO), _message(2, "Agent stopped.")], {1: {"error": "boom"}}),
        ("before a later reply", [_user(0), _reply(1, _ECHO), _reply(2, "Here is the answer.")], {}),
        ("before a tool", [_user(0), _reply(1, _ECHO), _tool(2)], {}),
    ):
      with self.subTest(name):
        self.assertEqual(_plan(steps, report=_stop()), want)
    self.assertEqual(_plan([_user(0), _reply(1, _ECHO)], report=_stop("")), {})

  def test_step_before_the_message_of_its_error(self) -> None:
    def steps(echo: dict[str, Any] | None = None, message: dict[str, Any] | None = None) -> list[Any]:
      return [_user(0), echo or _reply(1, "Boom.", call_index=0), message or _message(2, "Boom.")]

    pair = {1: {"error": "Boom."}, 2: {"echo": 1}}
    for name, batch, kwargs, want in (
        ("a message without a call number", steps(), {}, pair),
        ("the same call number", steps(message=_message(2, "Boom.", call_index=0)), {}, pair),
        ("a message in its content", steps(message={"step_index": 2, "type": "ERROR_MESSAGE", "content": "Boom."}), {}, pair),
        ("past a quiet step", [_user(0), _reply(1, "Boom."), _quiet(2), _message(3, "Boom.")], {}, {1: {"error": "Boom."}, 3: {"echo": 1}}),
        ("a call that starts at the echo", steps(), {"starts": {1}}, pair),
        ("another call's number", steps(message=_message(2, "Boom.", call_index=1)), {}, {}),
        ("a call that starts at the message", steps(), {"starts": {2}}, {}),
        ("the message was written before", steps(), {"emitted": {2}}, {}),
        ("the echo was written before", steps(), {"emitted": {1}}, {}),
        ("the echo may be timed", steps(), {"keep": {1}}, {}),
        ("a denied tool", steps(_reply(1, "Error: tool command denied"), _message(2, "tool command denied")), {}, {}),
        ("a blank message", steps(message=_message(2, " ")), {}, {}),
        ("a tool between", [_user(0), _reply(1, "Boom."), _tool(2), _message(3, "Boom.")], {}, {}),
        ("a reply", steps(_reply(1, "Here is the answer.")), {}, {}),
    ):
      with self.subTest(name):
        self.assertEqual(_plan(batch, **kwargs), want)

  def test_message_of_another_error_names_no_echo(self) -> None:
    steps = [_user(0), _reply(1, _ECHO), _message(2, "bang")]
    self.assertEqual(_plan(steps, report=_failed(n=1)), {1: {"error": "boom"}})
    # The echo can say the message's error after a label.
    steps = [_user(0), _reply(1, _ECHO), _message(2, "boom")]
    self.assertEqual(_plan(steps, report=_failed(n=1, err=_ECHO)), {1: {"error": _ECHO}, 2: {"echo": 1}})

  def test_two_failed_calls_in_one_batch(self) -> None:
    steps = [_user(0), _reply(1, _ECHO, call_index=0), _message(2, "boom"), _reply(3, "API Error: bang", call_index=1), _message(4, "bang")]
    self.assertEqual(_plan(steps), {1: {"error": "boom"}, 2: {"echo": 1}, 3: {"error": "bang"}, 4: {"echo": 3}})

  def test_random_batches(self) -> None:
    """An echo is a planner step that may be one; a message names an echo just before it."""
    rng = random.Random(253)
    texts = (_ECHO, "boom", "Boom.", "bang", "Here is the answer.", "Request failed: boom", "", "tool command denied")
    kinds = ("USER_INPUT", "PLANNER_RESPONSE", "PLANNER_RESPONSE", "ERROR_MESSAGE", "ERROR_MESSAGE", "RUN_COMMAND", "CHECKPOINT", "SYSTEM_MESSAGE", "")

    def step(i: int) -> dict[str, Any]:
      kind = rng.choice(kinds)
      out: dict[str, Any] = {"type": kind} if kind else {}
      if rng.random() < 0.95:
        out["step_index"] = i
      out["error" if kind == "ERROR_MESSAGE" and rng.random() < 0.8 else "content"] = rng.choice(texts)
      if rng.random() < 0.3:
        out["call_index"] = rng.choice((0, 1, True, -1, "0"))
      if kind == "PLANNER_RESPONSE" and rng.random() < 0.1:
        out[rng.choice(("tool_calls", "truncated_fields", "error", "status"))] = rng.choice((["x"], "boom", "ERROR"))
      return out

    def sample() -> set[int]:
      return set(rng.sample(range(8), rng.randint(0, 2)))

    reports = (None, _stop(), _stop(""), _failed(output="Partial"), *(_failed(n=i) for i in range(8)), *(_failed(p=i) for i in range(8)))
    echoes = pairs = 0
    for _ in range(2_000):
      steps = [step(i) for i in range(rng.randint(0, 7))]
      emitted, keep, starts = sample(), sample(), sample()
      report = rng.choice(reports)
      renumbered = rng.random() < 0.1
      got = _plan(steps, emitted, report=report, starts=starts, keep=keep, renumbered=renumbered)
      self.assertEqual(_plan(steps, emitted, report=report, starts=starts, keep=keep, renumbered=renumbered), got)
      live = [s for s in steps if str(s.get("type") or "") not in ("", *llm_errors.QUIET_STEPS)]
      at = {s["step_index"]: k for k, s in enumerate(live) if "step_index" in s}
      for i, plan in got.items():
        with self.subTest(steps=steps, emitted=emitted, keep=keep, starts=starts, report=report, i=i):
          self.assertIs(type(i), int)
          self.assertNotIn(i, emitted)
          self.assertEqual(len(plan), 1)
          s = live[at[i]]
          if "error" in plan:
            echoes += 1
            self.assertNotIn(i, keep)
            self.assertEqual(s["type"], "PLANNER_RESPONSE")
            self.assertFalse({"tool_calls", "truncated_fields", "error"} & set(s))
            self.assertNotIn(s.get("status"), ("ERROR", "INVALID"))
            self.assertTrue(str(s.get("content") or "").strip())
            self.assertTrue(llm_errors.gives_error_alone(s["content"], plan["error"]))
          else:
            pairs += 1
            self.assertEqual(s["type"], "ERROR_MESSAGE")
            self.assertFalse(_DENIED(s))
            self.assertIn("error", got[plan["echo"]])
            self.assertEqual(at[plan["echo"]], at[i] - 1)
    self.assertGreater(echoes, 40)
    self.assertGreater(pairs, 10)


class TestEchoesOfEarlierBatches(unittest.TestCase):
  """A message of a later batch names an echo that a `full` hook kept."""

  def test_digest_of_an_error(self) -> None:
    self.assertEqual(_digest("boom"), hashlib.sha256(b"boom").hexdigest()[:16])
    self.assertEqual(_digest("`Boom.`"), _digest("boom"))
    self.assertNotEqual(_digest("bang"), _digest("boom"))
    for text in ("", "  \n", "...", "hunter2", "login with hunter2 failed"):
      with self.subTest(text=text):
        self.assertIsNone(_digest(text))

  def _pair(self, echoes: list[Any], steps: list[Any], emitted: Any = (0, 1), *, tx: str = _TX, **kwargs: Any) -> dict[int, Any]:
    return llm_errors.plan_error_of(echoes, steps, emitted, tx=tx, denied=_DENIED, redact=_redact, **kwargs)

  def test_first_step_after_the_echo_that_says_its_error(self) -> None:
    for name, echo, steps, want in (
        ("a message", _echo(), [_message(2, "boom")], 2),
        ("past a quiet step", _echo(), [_quiet(2), _message(3, "Boom.")], 3),
        ("the same call number", _echo(ci=0), [_message(2, "boom", call_index=0)], 2),
        ("a message without a call number", _echo(ci=0), [_message(2, "boom")], 2),
        ("an echo without a call number", _echo(), [_message(2, "boom", call_index=3)], 2),
    ):
      with self.subTest(name):
        self.assertEqual(self._pair([echo], steps), {want: {"error_of": _event_id(1)}})

  def test_no_pair_without_proof(self) -> None:
    secret = {**_echo(), "ed": hashlib.sha256(b"hunter2").hexdigest()[:16]}
    for name, echoes, steps, kwargs in (
        ("another transcript", [{**_echo(), "tx": "b" * 16}], [_message(2, "boom")], {}),
        ("no transcript", [_echo()], [_message(2, "boom")], {"tx": ""}),
        ("another error", [_echo()], [_message(2, "bang")], {}),
        ("a secret", [secret], [_message(2, "hunter2")], {}),
        ("another call number", [_echo(ci=0)], [_message(2, "boom", call_index=1)], {}),
        ("a reply first", [_echo()], [_reply(2, "boom"), _message(3, "boom")], {}),
        ("a step between written before", [_echo()], [_message(3, "boom")], {"emitted": (0, 1, 2)}),
        ("the message written before", [_echo()], [_message(2, "boom")], {"emitted": (0, 1, 2)}),
        ("a call that starts at the message", [_echo()], [_message(2, "boom")], {"starts": {2}}),
        ("a denied tool", [_echo(error="tool command denied")], [_message(2, "tool command denied")], {}),
        ("a step without an index", [_echo()], [{"type": "ERROR_MESSAGE", "error": "boom"}], {}),
        ("no digest", [{k: v for k, v in _echo().items() if k != "ed"}], [_message(2, "boom")], {}),
        ("broken entries", ["junk", None, {"pi": "1", "tx": _TX}, {**_echo(), "pi": True}, {**_echo(), "pi": -1}], [_message(2, "boom")], {}),
    ):
      with self.subTest(name):
        self.assertEqual(self._pair(echoes, steps, **kwargs), {})

  def test_message_names_one_echo(self) -> None:
    first, second = _echo(), {**_echo(), "pe": "b" * 32}
    self.assertEqual(self._pair([first, second], [_message(2, "boom")]), {2: {"error_of": _event_id(1)}})

  def _remember(self, echoes: list[Any], steps: list[Any], overrides: dict[int, Any], *, written: Any = None, tx: str = _TX) -> list[dict[str, Any]]:
    written = {_event_id(i) for i in overrides} if written is None else written
    return llm_errors.remember_echoes(echoes, steps, overrides, written, tx=tx, event_id=_event_id, redact=_redact)

  def test_last_step_of_a_batch_is_kept_if_it_is_an_echo(self) -> None:
    error = {1: {"error": "boom"}}
    for name, steps, overrides, kwargs, want in (
        ("with its call number", [_user(0), _reply(1, _ECHO, call_index=0)], error, {}, [_echo(ci=0)]),
        ("before a quiet step", [_user(0), _reply(1, _ECHO), _quiet(2)], error, {}, [_echo()]),
        ("without a call number", [_user(0), _reply(1, _ECHO, call_index=True)], error, {}, [_echo()]),
        ("not written", [_user(0), _reply(1, _ECHO)], error, {"written": set()}, []),
        ("before a tool", [_user(0), _reply(1, _ECHO), _tool(2)], error, {}, []),
        ("no echo", [_user(0), _reply(1, _ECHO)], {}, {}, []),
        ("a message", [_user(0), _reply(1, _ECHO), _message(2, "boom")], {**error, 2: {"echo": 1}}, {}, []),
        ("a secret", [_user(0), _reply(1, "API Error: hunter2")], {1: {"error": "hunter2"}}, {}, []),
        ("no transcript", [_user(0), _reply(1, _ECHO)], error, {"tx": ""}, []),
    ):
      with self.subTest(name):
        self.assertEqual(self._remember([], steps, overrides, **kwargs), want)

  def test_echo_is_kept_until_its_message_or_a_later_step_is_read(self) -> None:
    echo = _echo()
    for name, steps, kwargs, want in (
        ("nothing read", [], {}, [echo]),
        ("a quiet step", [_quiet(2)], {}, [echo]),
        ("the echo again", [_reply(1, _ECHO)], {}, [echo]),
        ("its message", [_message(2, "boom")], {}, []),
        ("a later step", [_tool(2)], {}, []),
        ("another transcript", [], {"tx": "b" * 16}, []),
    ):
      with self.subTest(name):
        self.assertEqual(self._remember([echo], steps, {}, **kwargs), want)
    junk = ["junk", None, {"pi": "1", "tx": _TX}, {**echo, "pi": None}]
    self.assertEqual(self._remember([*junk, echo], [], {}), [echo])

  def test_echo_of_the_same_step_replaces_the_old_one_and_only_a_few_are_kept(self) -> None:
    old = {**_echo(), "pe": "b" * 32}
    self.assertEqual(self._remember([old], [_reply(1, _ECHO)], {1: {"error": "boom"}}), [_echo()])
    many = [{**_echo(), "pe": f"{i:032x}"} for i in range(llm_errors.MAX_ECHOES + 2)]
    self.assertEqual(self._remember(many, [], {}), many[-llm_errors.MAX_ECHOES:])


class TestPlanRows(unittest.TestCase):
  """The plan of a hook's batch, made with `llm_errors`."""

  def _plan(self, steps: list[Any], st: dict[str, Any] | None = None, *, report: Any = None, own: bool = True, keep: Any = (), emitted: Any = None, privacy_mode: str = "full") -> llm_links.Plan:
    st = {"transcript_path_hash": "a" * 64} if st is None else st
    return llm_links.plan_rows(
        steps, st, llm_errors, report=report, own=own, keep=set(keep), emitted=emitted, privacy_mode=privacy_mode,
        denied=_DENIED, redact=_redact, event_id=_event_id,
    )

  def test_report_makes_a_step_an_error_only_in_its_own_turn(self) -> None:
    steps = [_user(0), _reply(1, _ECHO)]
    self.assertEqual(self._plan(steps, report=_failed(n=1)).overrides, {1: {"error": "boom"}})
    self.assertEqual(self._plan(steps, report=_failed(n=1), own=False).overrides, {})
    self.assertEqual(self._plan(steps, report=_failed(n=1), keep={1}).overrides, {})
    self.assertEqual(self._plan(steps, report=_stop()).overrides, {1: {"error": "boom"}})

  def test_known_call_starts_part_an_echo_from_a_message(self) -> None:
    """The report's step count and that of the hook's latest call are known in any batch."""
    steps = [_user(0), _reply(1, "Boom."), _message(2, "Boom.")]
    pair = {1: {"error": "Boom."}, 2: {"echo": 1}}
    tx = {"transcript_path_hash": "a" * 64}
    for name, st, report, want in (
        ("none", tx, None, pair),
        ("a report's", tx, llm_errors.report_facts({"modelOutput": "Hi", "initialNumSteps": 2}, inv="i"), {}),
        ("a report's, in another turn", tx, llm_errors.report_facts({"initialNumSteps": 2}, inv="i"), {}),
        ("the latest call's", {**tx, "pre_inv_step_baseline": 2}, None, {}),
        ("the latest call's, at the echo", {**tx, "pre_inv_step_baseline": 1}, None, pair),
        ("no start", {**tx, "pre_inv_step_baseline": True}, None, pair),
    ):
      with self.subTest(name):
        own = name != "a report's, in another turn"
        self.assertEqual(self._plan(steps, st, report=report, own=own).overrides, want)

  def test_renumbered_transcript_makes_no_report_step_an_error_and_keeps_no_echo(self) -> None:
    for flag in ("turn_transcript_rotated", "_active_cursor_reset"):
      with self.subTest(flag=flag):
        st = {"transcript_path_hash": "a" * 64, flag: True, "error_echoes": [_echo()]}
        plan = self._plan([_message(2, "boom")], st, emitted={0, 1})
        self.assertEqual(plan.overrides, {})
        plan = self._plan([_user(3), _reply(4, _ECHO)], st, report=_failed(n=4))
        self.assertEqual(plan.overrides, {})
        self.assertEqual(plan.commit(st, [{"event_id": _event_id(4)}]), set())
        self.assertNotIn("error_echoes", st)

  def test_full_hook_pairs_a_message_of_a_later_batch_with_its_echo(self) -> None:
    for privacy_mode, st, paired in (
        ("full", {"transcript_path_hash": "a" * 64}, True),
        ("metadata_only", {"transcript_path_hash": "a" * 64}, False),
        ("full", {}, False),
    ):
      with self.subTest(privacy_mode=privacy_mode, st=st):
        plan = self._plan([_user(0), _reply(1, _ECHO, call_index=0)], st, report=_failed(n=1), privacy_mode=privacy_mode)
        self.assertEqual(plan.overrides, {1: {"error": "boom"}})
        self.assertEqual(plan.commit(st, [{"event_id": _event_id(0)}, {"event_id": _event_id(1)}]), {_event_id(1)})
        self.assertEqual(st.get("error_echoes"), [_echo(ci=0)] if paired else None)
        later = self._plan([_message(2, "Boom.", call_index=0)], st, emitted={0, 1}, privacy_mode=privacy_mode)
        self.assertEqual(later.overrides, {2: {"error_of": _event_id(1)}} if paired else {})
        self.assertEqual(later.commit(st, [{"event_id": "c" * 32}]), set())
        self.assertNotIn("error_echoes", st)

  def test_metadata_only_hook_reads_no_echo(self) -> None:
    st = {"transcript_path_hash": "a" * 64, "error_echoes": [_echo()]}
    plan = self._plan([_message(2, "boom")], st, emitted={0, 1}, privacy_mode="metadata_only")
    self.assertEqual(plan.overrides, {})
    plan.commit(st, [])
    self.assertNotIn("error_echoes", st)

  def test_commit_returns_only_the_ids_of_written_error_rows(self) -> None:
    steps = [_user(0), _reply(1, "Boom."), _message(2, "Boom."), _reply(3, _ECHO)]
    plan = self._plan(steps, report=_stop())
    self.assertEqual(plan.overrides, {1: {"error": "Boom."}, 2: {"echo": 1}, 3: {"error": "boom"}})
    st: dict[str, Any] = {}
    self.assertEqual(plan.commit(st, ["junk", {"event_id": None}, {"event_id": _event_id(1)}, {"event_id": _event_id(2)}]), {_event_id(1)})
    self.assertEqual(plan.commit(st, []), set())


class TestModuleImports(unittest.TestCase):
  """The new modules stay pure, and timing does not depend on them."""

  @staticmethod
  def _imports(name: str) -> set[str]:
    tree = ast.parse((_SCRIPTS_DIR / f"{name}.py").read_text(encoding="utf-8"))
    out: set[str] = set()
    for node in ast.walk(tree):
      if isinstance(node, ast.Import):
        out.update(alias.name.split(".")[0] for alias in node.names)
      elif isinstance(node, ast.ImportFrom):
        out.add("." if node.level else str(node.module).split(".")[0])
      elif isinstance(node, ast.Call):
        func = node.func
        called = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        if called in ("import_module", "__import__"):
          out.add("<dynamic>")
    return out

  def test_llm_errors_imports_only_the_standard_library(self) -> None:
    self.assertLessEqual(self._imports("llm_errors"), {"__future__", "hashlib", "re", "typing"})

  def test_llm_links_imports_only_the_standard_library(self) -> None:
    """The hook passes it `llm_errors`, so a broken `llm_errors` only costs the plan."""
    self.assertLessEqual(self._imports("llm_links"), {"__future__", "typing"})

  def test_timing_and_errors_do_not_import_each_other(self) -> None:
    self.assertFalse({"llm_errors", "llm_links", ".", "<dynamic>"} & self._imports("llm_timing"))
    self.assertNotIn("llm_timing", self._imports("llm_errors"))

  def test_quiet_steps_are_those_of_timing(self) -> None:
    self.assertEqual(set(llm_errors.QUIET_STEPS), set(llm_timing._QUIET_STEPS))


if __name__ == "__main__":
  unittest.main()
