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
import json
from pathlib import Path
import random
import sys
import time
import tracemalloc
from typing import Any
import unittest
from unittest import mock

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
_MODES = ("full", "metadata_only")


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


def _failed(*, n: int | None = None, p: int | None = None, c: int | None = None, output: str | None = None, err: str = "boom") -> dict[str, Any]:
  """Returns the facts of a failed report, of call `c`."""
  named = {"initialNumSteps": n, "stepIdx": p, "invocationNum": c, "modelOutput": output}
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


def _sha(text: str) -> str:
  return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


_HOOK_ROW, _OTHER_HOOK_ROW = "e" * 32, "d" * 32


def _saved(*, er: int = 0, e: str | None = _HOOK_ROW, inv: str = "inv-1", **fields: Any) -> dict[str, Any]:
  """Returns a report as `remember_report` keeps it, with the event id `e` of its hook row."""
  entry = {"t": _sha(inv), "tx": _TX, "er": er, **fields}
  return entry if e is None else {**entry, "e": e}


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

  def test_error_of_only_wrapping_characters_is_given_by_a_blank_reply(self) -> None:
    """An error like "{}" is not blank, but it has no text that a reply could say."""
    for reply, error, want in (
        ("", "{}", True),
        ("{}", "{}", True),
        ("", "[]", True),
        ("  ", "...", True),
        ("[]", "{}", True),
        ("Error: {}", "{}", True),
        ("x", "...", False),
        ("{x}", "{}", False),
        ("Request failed: {}", "{}", False),
    ):
      with self.subTest(reply=reply, error=error):
        self.assertIs(llm_errors.gives_error_alone(reply, error), want)

  def test_reply_of_only_wrapping_characters_is_no_blank_reply(self) -> None:
    """Such as the empty JSON result "[]" or "{}": it gives only an error of such characters.

    Before, it gave any error alone. A blank reply or a bare error lead still does.
    """
    for reply in ("[]", "{}", "[ ]", "{\n}", '""', "``", "...", "**", "()", "<>", "```\n```"):
      with self.subTest(reply=reply):
        self.assertFalse(llm_errors.gives_error_alone(reply, "stream reset"))
        self.assertTrue(llm_errors.gives_error_alone(reply, "{}"))
    for reply in ("", " \n", "Error:", "[Error]", "Error: []"):
      with self.subTest(reply=reply):
        self.assertTrue(llm_errors.gives_error_alone(reply, "stream reset"))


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
        # An error of only wrapping characters is not blank. A reply that is
        # blank without them gives it alone; any other reply says more.
        ("", "{}", False, llm_errors.ERROR_ALONE),
        ("{}", "{}", False, llm_errors.ERROR_ALONE),
        ("", "[]", False, llm_errors.ERROR_ALONE),
        ("", "...", False, llm_errors.ERROR_ALONE),
        ("{}", "{}", True, llm_errors.ERROR_WITH_REPLY),
        ("x", "...", False, llm_errors.ERROR_WITH_REPLY),
        # A reply of only such characters, like the empty JSON result, is a
        # reply, unless the error too is only such characters.
        ("[]", "boom", False, llm_errors.ERROR_WITH_REPLY),
        ("{}", "boom", False, llm_errors.ERROR_WITH_REPLY),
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
        # An error of only wrapping characters, given alone.
        ({"error": "{}"}, False, 2, {**_ERROR_ROW, "error_message": "{}"}),
        ({"modelOutput": "{}", "error": "{}"}, False, 2, {**_ERROR_ROW, "error_message": "{}"}),
    ):
      with self.subTest(payload=payload, cut=cut):
        self.assertEqual(
            llm_errors.report_facts(payload, inv="inv-1", cut=cut),
            {"inv": "inv-1", "err": str(payload.get("error") or ""), "er": er, "row": row},
        )

  def test_error_that_is_no_string(self) -> None:
    facts = llm_errors.report_facts({"error": {"code": 503}}, inv="i")
    self.assertEqual((facts["err"], facts["er"]), ("{'code': 503}", llm_errors.ERROR_ALONE))

  def test_step_count_index_and_call_number_are_kept_only_when_valid(self) -> None:
    facts = llm_errors.report_facts({"error": "boom", "initialNumSteps": 0, "stepIdx": 4, "invocationNum": 2}, inv="i")
    self.assertEqual((facts["n"], facts["p"], facts["c"]), (0, 4, 2))
    for bad in (-1, True, "3", 2.5, None):
      with self.subTest(bad=bad):
        facts = llm_errors.report_facts({"error": "boom", "initialNumSteps": bad, "stepIdx": bad, "invocationNum": bad}, inv="i")
        self.assertFalse({"n", "p", "c"} & set(facts))

  def test_digest_of_the_reply_or_the_error_alone_needs_the_redaction(self) -> None:
    """Never of a reply that was cut short, nor of a text with a secret."""
    done = _sha("Done.")
    for payload, cut, want in (
        ({"modelOutput": " Done.\n"}, False, {"o": done}),
        ({"modelOutput": "Done.", "error": "boom"}, False, {"o": done}),
        ({"modelOutput": "Done."}, True, {}),
        ({"modelOutput": "boom", "error": "boom"}, True, {}),
        ({"modelOutput": "Done [TRUNCATED]"}, False, {}),
        ({"modelOutput": "the key is hunter2"}, False, {}),
        ({}, False, {}),
        ({"error": "Boom."}, False, {"ed": _sha("boom")}),
        ({"modelOutput": _ECHO, "error": "boom"}, False, {"ed": _sha("boom")}),
        ({"error": "login with hunter2 failed"}, False, {}),
        # An error of only wrapping characters has no text to hash.
        ({"error": "{}"}, False, {}),
    ):
      with self.subTest(payload=payload, cut=cut):
        facts = llm_errors.report_facts(payload, inv="i", cut=cut, redact=_redact)
        self.assertEqual({k: v for k, v in facts.items() if k in ("o", "ed")}, want)
        without = llm_errors.report_facts(payload, inv="i", cut=cut)
        self.assertEqual({k: v for k, v in facts.items() if k not in ("o", "ed")}, without)

  def test_digests_of_the_call_the_prompt_and_the_model(self) -> None:
    """They tell a report that comes again in a later turn (see `llm_links`)."""
    for payload, want in (
        ({}, None),
        ({"invocationNum": -1, "executionNum": True, "executionId": ""}, None),
        ({"invocationNum": "0", "executionNum": 2.0, "executionId": None}, None),
        ({"invocationNum": 0}, _sha("0\nNone\n")),
        ({"executionNum": 0}, _sha("None\n0\n")),
        ({"executionId": "e1"}, _sha("None\nNone\ne1")),
        ({"invocationNum": 1, "executionNum": 2, "executionId": "e\n1"}, _sha("1\n2\ne\n1")),
    ):
      with self.subTest(payload=payload):
        self.assertEqual(llm_errors.report_facts({"modelOutput": "Hi", **payload}, inv="i").get("id"), want)
    calls = ({"invocationNum": 1}, {"executionNum": 1}, {"executionId": "1"}, {"invocationNum": 1, "executionNum": 1})
    self.assertEqual(len({llm_errors.report_facts(call, inv="i")["id"] for call in calls}), len(calls))
    facts = llm_errors.report_facts({}, inv="i", ud="f" * 24, model="pro")
    self.assertEqual((facts["ud"], facts["md"]), ("f" * 24, _sha("pro")))
    for model in ("", "(unknown)"):
      with self.subTest(model=model):
        self.assertFalse({"id", "ud", "md"} & set(llm_errors.report_facts({}, inv="i", model=model)))

  def test_facts_of_a_stop(self) -> None:
    """A Stop that fails only by its reason has no error text, so it makes no step an error."""
    payload = {"error": "boom", "terminationReason": "FAILED", "finalModelOutput": "x"}
    self.assertEqual(llm_errors.stop_facts(payload, inv="i"), {"inv": "i", "err": "boom", "stop": True})
    for reason in ("FAILED", "INTERNAL_ERROR", "ABORTED", "CANCELLED_ERROR"):
      with self.subTest(reason=reason):
        facts = llm_errors.stop_facts({"terminationReason": reason}, inv="i")
        self.assertEqual(facts["err"], "")
        self.assertEqual(_plan([_user(0), _reply(1, _ECHO)], report=facts), {})


class TestDigestsOfRepliesAndErrors(unittest.TestCase):
  """What a `full` hook keeps of a report to know the step of its call later."""

  def test_digest_of_a_reply(self) -> None:
    """Only the space around a reply is ignored."""
    self.assertEqual(llm_errors.reply_digest("  Done.\n", _redact), _sha("Done."))
    for text in ("done.", "Done", "`Done.`"):
      with self.subTest(text=text):
        self.assertNotEqual(llm_errors.reply_digest(text, _redact), _sha("Done."))
    for text in ("", " \n", "Done [TRUNCATED]", "Done.[TRUNCATED]  ", "the key is hunter2"):
      with self.subTest(text=text):
        self.assertIsNone(llm_errors.reply_digest(text, _redact))

  def test_text_that_says_an_error_alone(self) -> None:
    """The error itself, or after an error lead, or after a label on the first line."""
    for text, error in (
        ("boom", "boom"),
        ("`Boom.`", "boom"),
        ("API Error: boom", "boom"),
        ("Error (503): boom", "boom"),
        ("Error 503 boom", "boom"),
        ("[Error] boom", "boom"),
        ("Request failed: boom", "boom"),
        ("Request failed: HTTP error 503: Service Unavailable", "HTTP error 503: Service Unavailable"),
        ("Error: boom", "Error: boom"),
        ("boom\nat line 2", "boom\nat line 2"),
    ):
      with self.subTest(text=text, error=error):
        self.assertTrue(llm_errors.says_error(text, _digest(error), _redact))

  def test_text_that_says_more_or_another_error_says_none(self) -> None:
    ed = _digest("boom")
    for text in ("bang", "boom!", "see error: boom below", "x\ny: boom", "Request failed: boom\nmore", "Done. boom", "API Error:", "Request failed:", "", "  "):
      with self.subTest(text=text):
        self.assertFalse(llm_errors.says_error(text, ed, _redact))
    # A lead that is part of the error is not dropped from it, and a step
    # with another lead does not say it either.
    self.assertFalse(llm_errors.says_error("boom", _digest("API Error: boom"), _redact))
    self.assertFalse(llm_errors.says_error("API Error: boom", _digest("Error: boom"), _redact))

  def test_no_digest_or_a_secret_says_none(self) -> None:
    for ed in (None, "", 5, ["x"]):
      with self.subTest(ed=ed):
        self.assertFalse(llm_errors.says_error("boom", ed, _redact))
    self.assertFalse(llm_errors.says_error("hunter2", _sha("hunter2"), _redact))
    # A text that leaves nothing after its lead says no blank error.
    self.assertFalse(llm_errors.says_error("Error:", _sha(""), _redact))
    # Nor does a blank text, even the error of a report that is blank but for
    # the quotes around it.
    self.assertFalse(llm_errors.says_error("\u2003", _digest('"\u2003"'), _redact))

  def test_text_that_cannot_be_encoded_is_still_compared(self) -> None:
    self.assertFalse(llm_errors.says_error("boom \ud800", _digest("boom"), _redact))
    self.assertIsInstance(llm_errors.reply_digest("Done \ud800", _redact), str)
    self.assertIsInstance(_digest("boom \ud800"), str)

  def test_label_is_looked_for_only_near_the_start_of_the_first_line(self) -> None:
    """So a text of one line with many ":" is hashed only a few times."""
    ed = _digest("boom")
    self.assertTrue(llm_errors.says_error("x" * 150 + ": boom", ed, _redact))
    self.assertFalse(llm_errors.says_error("x" * 300 + ": boom", ed, _redact))
    many = ": ".join(f"key{i}" for i in range(1_000))
    for name, text, want in (("another error", many, False), ("its error after a label", "Request failed: boom", True)):
      with self.subTest(name):
        with mock.patch.object(llm_errors, "_digest", side_effect=llm_errors._digest) as digest:
          self.assertIs(llm_errors.says_error(text, ed, _redact), want)
        self.assertLessEqual(digest.call_count, 2 + llm_errors._LABEL_CHARS)

  def test_long_text_of_one_line_takes_little_time_and_memory(self) -> None:
    """Such as a reply of one long line of JSON, with a ":" in each of its items."""
    text = json.dumps({f"key{i}": "value" for i in range(20_000)})
    self.assertGreater(len(text), 350_000)
    cases = ((text, _digest(text), True), ("Request failed: " + text, _digest(text), True), (text, _digest("boom"), False))
    tracemalloc.start()
    try:
      start = time.perf_counter()
      found = [llm_errors.says_error(line, ed, _redact) for line, ed, _ in cases]
      took = time.perf_counter() - start
      peak = tracemalloc.get_traced_memory()[1]
    finally:
      tracemalloc.stop()
    self.assertEqual(found, [want for _, _, want in cases])
    self.assertLess(took, 1.5)
    self.assertLess(peak, 32 * 2**20)


class TestSaysFailure(unittest.TestCase):
  """A step of a failed call has a latency only if it says the call's error and nothing else."""

  def _says(self, step: dict[str, Any], err: str = "", ed: str | None = None) -> bool:
    return llm_errors.says_failure(step, err, ed, denied=_DENIED, redact=_redact)

  def test_step_that_says_only_the_error(self) -> None:
    failed = {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "ERROR"}
    for name, step, want in (
        ("an echo", _reply(1, _ECHO), True),
        ("the error as the text", _reply(1, "boom"), True),
        ("a message", _message(1, "boom"), True),
        ("a message in the content", {"step_index": 1, "type": "ERROR_MESSAGE", "content": _ECHO}, True),
        ("an error of its own", {**failed, "error": "boom"}, True),
        ("an echo with an error of its own", {**failed, "content": _ECHO, "error": "boom"}, True),
        ("a reply", _reply(1, "Done."), False),
        ("a reply with the error in it", _reply(1, "Done.\nboom"), False),
        ("a reply with an error of its own", {**failed, "content": "Partial", "error": "boom"}, False),
        ("another error", _message(1, "bang"), False),
        ("an echo with another error of its own", {**failed, "content": _ECHO, "error": "bang"}, False),
        ("no text", _reply(1, " \n"), False),
        ("a failed step without a text", failed, False),
        ("a cut step", _reply(1, _ECHO, truncated_fields=["content"]), False),
        ("a cut message", _message(1, "boom", truncated_fields=["error"]), False),
        ("a bare error lead", _reply(1, "API Error:"), False),
        ("a bare error lead with an error of its own", {**failed, "content": "Error:", "error": "boom"}, False),
        ("only brackets", _reply(1, "[]"), False),
        ("another step", {**_tool(1), "error": "boom"}, False),
    ):
      for given in ({"err": "boom"}, {"ed": _digest("boom")}):
        with self.subTest(name, given=given):
          self.assertIs(self._says(step, **given), want)

  def test_denied_tool_is_no_failure_of_a_call(self) -> None:
    denied = "tool call denied by hook: Denied by policy"
    self.assertFalse(self._says(_message(1, denied), denied))
    self.assertFalse(self._says(_message(1, denied), ed=_digest(denied)))
    self.assertTrue(self._says(_reply(1, denied), denied))

  def test_text_with_a_secret_says_nothing(self) -> None:
    for step in (_reply(1, "hunter2"), _message(1, "API Error: hunter2")):
      with self.subTest(step=step):
        self.assertFalse(self._says(step, "hunter2"))
        self.assertFalse(self._says(step, ed=_sha("hunter2")))

  def test_text_that_was_cut_short_says_nothing(self) -> None:
    """Two errors that start alike can be cut to the same text."""
    for cut in ("boom [TRUNCATED]", "boom...[TRUNCATED]", "boom [truncated].\n", '{"error": "boom [TRUNCATED]"}'):
      with self.subTest(cut=cut):
        for step in (_reply(1, cut), _message(1, cut), _message(1, f"API Error: {cut}")):
          self.assertFalse(self._says(step, cut))
          self.assertFalse(self._says(step, ed=llm_errors.error_digest(cut, _redact)))
        self.assertFalse(self._says(_message(1, "boom"), cut))
    self.assertTrue(self._says(_message(1, "[TRUNCATED] boom"), "[TRUNCATED] boom"))

  def test_error_that_was_cut_short_is_not_whole(self) -> None:
    for payload, cut, want in (
        ({"error": "boom"}, False, "boom"),
        ({"error": "boom"}, True, ""),
        ({"error": "boom", "errorTruncated": True}, False, ""),
        ({"error": "boom", "errorTruncated": False}, False, "boom"),
        ({"error": "boom [TRUNCATED]"}, False, ""),
        ({"error": None}, False, ""),
        ({}, False, ""),
    ):
      with self.subTest(payload=payload, cut=cut):
        self.assertEqual(llm_errors.whole_error(payload, cut=cut), want)

  def test_error_of_this_hook_counts_before_the_saved_one(self) -> None:
    self.assertTrue(self._says(_reply(1, _ECHO), "boom", _digest("bang")))
    self.assertFalse(self._says(_reply(1, _ECHO), "bang", _digest("boom")))
    self.assertTrue(self._says(_reply(1, _ECHO), " ", _digest("boom")))
    self.assertFalse(self._says(_reply(1, _ECHO)))


class TestRowKind(unittest.TestCase):
  """The LLM row that a step becomes, which must be of the kind of a report."""

  def test_kind_of_each_step(self) -> None:
    for name, step, planned, want in (
        ("a reply", _reply(1, "Hi"), None, "reply"),
        ("a reply that asks for tools", _reply(1, "Run", tool_calls=[{"name": "run_command"}]), None, "reply"),
        ("an echo", _reply(1, _ECHO), {"error": "boom"}, "error"),
        ("a blank plan", _reply(1, _ECHO), {"error": " "}, "reply"),
        ("a link alone", _reply(1, "Hi"), {"fallback_event_id": _HOOK_ROW}, "reply"),
        ("an error of its own", _reply(1, "Hi", error="boom"), None, "error"),
        ("failed", _reply(1, "Hi", status="error"), None, "error"),
        ("invalid", _reply(1, "Hi", status="INVALID"), None, "error"),
        ("in lower case", {"step_index": 1, "type": "planner_response", "content": "Hi"}, None, "reply"),
        ("a message", _message(1, "boom"), None, "error"),
        ("a denied tool", _message(1, "tool command denied"), None, None),
        ("a tool", _tool(1), None, None),
        ("a prompt", _user(0), None, None),
        ("no type", {"step_index": 1, "content": "Hi"}, None, None),
    ):
      with self.subTest(name):
        self.assertEqual(llm_errors.row_kind(step, planned, _DENIED), want)

  def test_steps_that_become_rows_by_their_index(self) -> None:
    steps = [_user(0), _quiet(1), {"step_index": 2}, {"type": "PLANNER_RESPONSE", "content": "x"}, "junk", _reply(3, "x"), _reply(True, "y"), _reply(-1, "z")]
    self.assertEqual(llm_errors.steps_by_index(steps), {0: steps[0], 3: steps[5]})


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
        ("a step of its call", [_user(0), _reply(1, _ECHO, call_index=1)], {"report": _failed(n=1, c=1)}, 1),
        ("a step without a call number", echo, {"report": _failed(n=1, c=0)}, 1),
    ):
      with self.subTest(name):
        self.assertEqual(_plan(steps, **kwargs), {want: {"error": "boom"}})

  def test_step_that_says_an_error_of_only_wrapping_characters(self) -> None:
    """A step like "{}" says nothing but the error "{}"; a step that says more stays."""
    for name, step, want in (
        ("the error", _reply(1, "{}"), {1: {"error": "{}"}}),
        ("other such characters", _reply(1, "[]"), {1: {"error": "{}"}}),
        ("more", _reply(1, "Here is {}"), {}),
    ):
      for report in (_failed(n=1, err="{}"), _stop("{}")):
        with self.subTest(name, stop="stop" in report):
          self.assertEqual(_plan([_user(0), step], report=report), want)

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
        # Two calls can start at one step.
        ("a step of another call", [_user(0), _reply(1, _ECHO, call_index=1)], {"report": _failed(n=1, c=0)}),
        ("a step of another call at its step index", [_user(0), _reply(1, _ECHO, call_index=1)], {"report": _failed(p=1, c=0)}),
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
        ("is the empty JSON result", _reply(1, "[]")),
        ("is only wrapping characters", _reply(1, "{ }")),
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
        ("the empty JSON result", steps(_reply(1, "[]")), {}, {}),
    ):
      with self.subTest(name):
        self.assertEqual(_plan(batch, **kwargs), want)

  def test_message_of_another_error_names_no_echo(self) -> None:
    steps = [_user(0), _reply(1, _ECHO), _message(2, "bang")]
    self.assertEqual(_plan(steps, report=_failed(n=1)), {1: {"error": "boom"}})
    # The echo can say the message's error after a label.
    steps = [_user(0), _reply(1, _ECHO), _message(2, "boom")]
    self.assertEqual(_plan(steps, report=_failed(n=1, err=_ECHO)), {1: {"error": _ECHO}, 2: {"echo": 1}})

  def test_step_at_which_the_call_of_an_earlier_failed_report_starts(self) -> None:
    """With the digest of the report's error; the step's own text is its error, and the report's digest stays the step's."""
    ed = _digest("boom")
    for name, steps, kwargs, want in (
        ("an echo", [_reply(1, _ECHO)], {}, {1: {"error": _ECHO, "ed": ed}}),
        ("the error alone", [_reply(1, " Boom. ")], {}, {1: {"error": "Boom.", "ed": ed}}),
        ("a label", [_reply(1, "Request failed: boom")], {}, {1: {"error": "Request failed: boom", "ed": ed}}),
        ("the hook's own report first", [_reply(1, _ECHO)], {"report": _failed(n=1)}, {1: {"error": "boom"}}),
        ("a bare lead", [_reply(1, "API Error:")], {}, {}),
        ("another error", [_reply(1, "API Error: bang")], {}, {}),
        ("a secret", [_reply(1, "API Error: hunter2")], {"earlier": {1: _sha("hunter2")}}, {}),
        ("written before", [_reply(1, _ECHO)], {"emitted": {1}}, {}),
        ("may be timed", [_reply(1, _ECHO)], {"keep": {1}}, {}),
        ("renumbered", [_reply(1, _ECHO)], {"renumbered": True}, {}),
        ("no redaction", [_reply(1, _ECHO)], {"redact": None}, {}),
        ("asks for tools", [_reply(1, _ECHO, tool_calls=[{"name": "run_command"}])], {}, {}),
        ("a message", [_message(1, "boom")], {}, {}),
        ("no step there", [_reply(2, _ECHO)], {}, {}),
        ("no index", [_reply(1, _ECHO)], {"earlier": {True: ed, "1": ed, -1: ed}}, {}),
        ("no digest", [_reply(1, _ECHO)], {"earlier": {1: None}}, {}),
    ):
      with self.subTest(name):
        self.assertEqual(_plan([_user(0), *steps], **{"earlier": {1: ed}, "redact": _redact, **kwargs}), want)

  def test_message_after_the_step_of_an_earlier_failed_report_names_it(self) -> None:
    steps = [_user(0), _reply(1, _ECHO), _message(2, "boom")]
    self.assertEqual(_plan(steps, earlier={1: _digest("boom")}, redact=_redact), {1: {"error": _ECHO, "ed": _digest("boom")}, 2: {"echo": 1}})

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

  def _plan(self, steps: list[Any], st: dict[str, Any] | None = None, *, report: Any = None, inv: str | None = "inv-1", keep: Any = (), emitted: Any = None, privacy_mode: str = "full", model: str | None = None) -> llm_links.Plan:
    st = {"transcript_path_hash": "a" * 64} if st is None else st
    return llm_links.plan_rows(
        steps, st, llm_errors, report=report, inv=inv, keep=set(keep), emitted=emitted, privacy_mode=privacy_mode,
        denied=_DENIED, redact=_redact, event_id=_event_id, model=model,
    )

  def test_report_makes_a_step_an_error_only_in_its_own_turn(self) -> None:
    steps = [_user(0), _reply(1, _ECHO)]
    self.assertEqual(self._plan(steps, report=_failed(n=1)).overrides, {1: {"error": "boom"}})
    self.assertEqual(self._plan(steps, report=_failed(n=1), inv="inv-2").overrides, {})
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
        inv = "inv-2" if name == "a report's, in another turn" else "i"
        self.assertEqual(self._plan(steps, st, report=report, inv=inv).overrides, want)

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

  def _links(self, steps: list[Any], reports: list[Any], st: dict[str, Any] | None = None, **kwargs: Any) -> dict[int, str]:
    """Returns the hook row that each step of a batch names, by step index."""
    st = {"transcript_path_hash": "a" * 64, **(st or {}), "llm_reports": reports}
    kwargs.setdefault("emitted", {0})
    plan = self._plan(steps, st, **kwargs)
    return {i: o["fallback_event_id"] for i, o in plan.overrides.items() if "fallback_event_id" in o}

  def test_step_at_which_the_call_of_an_earlier_report_starts_names_its_hook_row(self) -> None:
    run = _reply(1, "Run", tool_calls=[{"name": "run_command"}])
    for name, steps, reports, st, want in (
        ("its step index", [_reply(1, "Done.")], [_saved(p=1)], {}, {1: _HOOK_ROW}),
        ("its step count", [_reply(1, "Done.")], [_saved(n=1)], {}, {1: _HOOK_ROW}),
        ("past quiet steps", [_quiet(1), _reply(2, "Done.")], [_saved(n=1)], {}, {2: _HOOK_ROW}),
        ("its step index over its count", [run, _tool(2), _reply(3, "Done.")], [_saved(n=1, p=3)], {}, {3: _HOOK_ROW}),
        ("two calls", [run, _tool(2), _reply(3, "Done.")], [_saved(n=1), _saved(n=3, e=_OTHER_HOOK_ROW)], {}, {1: _HOOK_ROW, 3: _OTHER_HOOK_ROW}),
        ("an error alone at its message", [_message(1, "boom")], [_saved(n=1, er=2)], {}, {1: _HOOK_ROW}),
        ("an error with a reply", [_reply(1, "Partial")], [_saved(n=1, er=1)], {}, {1: _HOOK_ROW}),
        ("its step count, after another call of its turn started", [_reply(1, "Done.")], [_saved(n=1, nc=True)], {}, {1: _HOOK_ROW}),
    ):
      with self.subTest(name):
        self.assertEqual(self._links(steps, reports, st), want)

  def test_step_that_two_reports_can_claim_names_neither(self) -> None:
    done = [_reply(1, "Done.")]
    for name, reports, report in (
        ("two earlier reports", [_saved(n=1), _saved(p=1, e=_OTHER_HOOK_ROW)], None),
        ("one without a hook row", [_saved(n=1, e=None), _saved(p=1, e=_OTHER_HOOK_ROW)], None),
        ("the hook's own report", [_saved(n=1)], llm_errors.report_facts({"modelOutput": "Done.", "initialNumSteps": 1}, inv="inv-1")),
        ("a report of another turn", [_saved(n=1)], llm_errors.report_facts({"stepIdx": 1}, inv="inv-0")),
    ):
      with self.subTest(name):
        self.assertEqual(self._links(done, reports, report=report), {})
    # A Stop claims no step.
    self.assertEqual(self._links(done, [_saved(n=1)], report=_stop()), {1: _HOOK_ROW})

  def test_hooks_own_report_once_more_is_no_other_report(self) -> None:
    """The hook gives its report the event id of an entry's hook row (`e`) when it is that entry's report once more.

    Then the step that the two claim names that hook row, if the two have the
    same turn and facts. Before, the step named neither, so a failed report
    that came twice, with its step read between the two, counted twice.
    """
    failed = _saved(n=1, er=2, ed=_digest("boom"))

    def once_more(**payload: Any) -> dict[str, Any]:
      facts = llm_errors.report_facts({"initialNumSteps": 1, **payload}, inv="inv-1", redact=_redact)
      return {**facts, "e": _HOOK_ROW}

    boom = once_more(error="boom")
    for name, steps, entry, report, kwargs, linked in (
        ("its message", [_message(1, "boom")], failed, boom, {}, True),
        ("its echo", [_reply(1, _ECHO)], failed, boom, {}, True),
        ("its reply", [_reply(1, "Done.")], _saved(n=1, o=_sha("Done.")), once_more(modelOutput="Done."), {}, True),
        ("metadata_only", [_message(1, "boom")], _saved(n=1, er=2), boom, {"privacy_mode": "metadata_only"}, True),
        ("no hook row named", [_message(1, "boom")], failed, {k: v for k, v in boom.items() if k != "e"}, {}, False),
        ("another hook row", [_message(1, "boom")], failed, {**boom, "e": _OTHER_HOOK_ROW}, {}, False),
        ("an entry of another turn", [_message(1, "boom")], {**failed, "t": _sha("inv-0")}, boom, {}, False),
        ("another call number", [_message(1, "boom")], {**failed, "c": 0}, boom, {}, False),
        ("another call", [_message(1, "boom")], {**failed, "id": _sha("exec-1")}, boom, {}, False),
        ("another model", [_message(1, "boom")], {**failed, "md": _sha("pro")}, boom, {}, False),
        ("another prompt", [_message(1, "boom")], {**failed, "ud": _sha("Q0")}, boom, {}, False),
        ("another step count", [_message(1, "boom")], {**failed, "n": 0, "p": 1}, once_more(error="boom", stepIdx=1), {}, False),
        ("another step index", [_message(1, "boom")], {**failed, "p": 1}, boom, {}, False),
        ("another outcome", [_reply(1, "Done.")], _saved(n=1), boom, {"privacy_mode": "metadata_only"}, False),
        # A text that redaction changes has no digest.
        ("another reply", [_reply(1, "Done.")], _saved(n=1, o=_sha("Done.")), once_more(modelOutput="the key is hunter2"), {}, False),
        ("another error", [_message(1, "boom")], failed, once_more(error="hunter2 failed"), {}, False),
    ):
      with self.subTest(name):
        self.assertEqual(self._links(steps, [entry], report=report, **kwargs), {1: _HOOK_ROW} if linked else {})

  def test_no_step_names_a_report_without_proof(self) -> None:
    for name, steps, reports, kwargs in (
        ("taken", [_reply(1, "Done.")], [_saved(n=1, k=True)], {}),
        ("another transcript", [_reply(1, "Done.")], [_saved(n=1, tx="b" * 16)], {}),
        ("no transcript", [_reply(1, "Done.")], [_saved(n=1)], {"st": {"transcript_path_hash": ""}}),
        ("a replaced transcript", [_reply(1, "Done.")], [_saved(n=1)], {"st": {"turn_transcript_rotated": True}}),
        ("a reset cursor", [_reply(1, "Done.")], [_saved(n=1)], {"st": {"_active_cursor_reset": True}}),
        ("written before", [_reply(1, "Done.")], [_saved(p=1)], {"emitted": {0, 1}}),
        ("past a step written before", [_reply(2, "Done.")], [_saved(n=1)], {"emitted": {0, 1}}),
        ("a later call starts at the step", [_reply(2, "Done.")], [_saved(n=1)], {"st": {"pre_inv_step_baseline": 2}}),
        ("a later report's call starts before the step", [_reply(3, "Done.")], [_saved(n=1), _saved(n=2, e=_OTHER_HOOK_ROW, k=True)], {}),
        ("no hook row", [_reply(1, "Done.")], [_saved(n=1, e=None)], {}),
        ("an error alone at a reply", [_reply(1, "Done.")], [_saved(n=1, er=2)], {}),
        ("a reply at a message", [_message(1, "boom")], [_saved(n=1)], {}),
        ("a reply at a step with an error of its own", [_reply(1, "x", error="boom")], [_saved(n=1)], {}),
        ("a denied tool", [_message(1, "tool command denied")], [_saved(n=1, er=2)], {}),
        ("a tool", [_tool(1)], [_saved(n=1)], {}),
        ("a prompt", [_user(1)], [_saved(n=1)], {}),
    ):
      with self.subTest(name):
        st = kwargs.pop("st", None)
        self.assertEqual(self._links(steps, reports, st, **kwargs), {})

  def test_step_and_hook_row_must_not_name_different_models(self) -> None:
    pro = _saved(n=1, md=_sha("pro"))
    for name, step, reports, model, linked in (
        ("the same model", _reply(1, "Done.", model="pro"), [pro], None, True),
        ("another model", _reply(1, "Done.", model="flash"), [pro], None, False),
        ("another model of the hook", _reply(1, "Done."), [pro], "flash", False),
        ("the model of the hook", _reply(1, "Done."), [pro], "pro", True),
        ("the step's model first", _reply(1, "Done.", model="pro"), [pro], "flash", True),
        ("no model", _reply(1, "Done."), [pro], None, True),
        ("an unknown model", _reply(1, "Done.", model="(unknown)"), [pro], None, True),
        ("a hook row without a model", _reply(1, "Done.", model="flash"), [_saved(n=1)], None, True),
        ("a message names none", _message(1, "boom"), [_saved(n=1, er=2, md=_sha("pro"))], "flash", True),
    ):
      with self.subTest(name):
        self.assertEqual(self._links([step], reports, model=model), {1: _HOOK_ROW} if linked else {})

  def test_step_that_names_another_call_is_of_no_report_of_another_call(self) -> None:
    """Two calls can start at one step, so the step's call number (`call_index`) must not be another than the report's (`c`)."""
    failed = _saved(n=1, er=2, ed=_digest("boom"), c=0)
    link = {1: {"fallback_event_id": _HOOK_ROW}}
    for name, step, reports, want in (
        ("by its step count", _reply(1, "Done.", call_index=1), [_saved(n=1, c=0)], {}),
        ("by its step index", _reply(1, "Done.", call_index=1), [_saved(p=1, c=0)], {}),
        ("by its reply", _reply(1, "Done.", call_index=1), [_saved(o=_sha("Done."), c=0)], {}),
        ("by its error", _reply(1, _ECHO, call_index=1), [failed], {}),
        ("a message", _message(1, "boom", call_index=1), [failed], {}),
        ("the report of its call", _reply(1, "Done.", call_index=1), [_saved(n=1, c=0), _saved(n=1, c=1, e=_OTHER_HOOK_ROW)], {1: {"fallback_event_id": _OTHER_HOOK_ROW}}),
        ("the same call", _reply(1, "Done.", call_index=0), [_saved(n=1, c=0)], link),
        ("the same call, by its reply", _reply(1, "Done.", call_index=0), [_saved(o=_sha("Done."), c=0)], link),
        ("the same call, by its error", _reply(1, _ECHO, call_index=0), [failed], {1: {"error": _ECHO, "ed": _digest("boom"), "fallback_event_id": _HOOK_ROW}}),
        ("a step without a call number", _reply(1, "Done."), [_saved(n=1, c=0)], link),
        ("a report without a call number", _reply(1, "Done.", call_index=1), [_saved(n=1)], link),
        ("a call number that is no index", _reply(1, "Done.", call_index=1), [_saved(n=1, c=True)], link),
    ):
      with self.subTest(name):
        st = {"transcript_path_hash": "a" * 64, "llm_reports": reports}
        self.assertEqual(self._plan([step], st, emitted={0}).overrides, want)

  def test_full_hook_makes_the_step_of_an_earlier_failed_report_an_error(self) -> None:
    failed = _saved(n=1, er=2, ed=_digest("boom"))
    st = {"transcript_path_hash": "a" * 64, "llm_reports": [failed]}
    plan = self._plan([_reply(1, _ECHO)], st, emitted={0})
    self.assertEqual(plan.overrides, {1: {"error": _ECHO, "ed": _digest("boom"), "fallback_event_id": _HOOK_ROW}})
    for name, report, kwargs, link in (
        ("metadata_only", failed, {"privacy_mode": "metadata_only"}, {}),
        ("no digest", _saved(n=1, er=2), {}, {}),
        ("another error", _saved(n=1, er=2, ed=_digest("bang")), {}, {}),
        ("a report with a reply", _saved(n=1, er=1, ed=_digest("boom")), {}, {1: {"fallback_event_id": _HOOK_ROW}}),
        ("contested", failed, {"report": llm_errors.report_facts({"modelOutput": "x", "initialNumSteps": 1}, inv="inv-1")}, {}),
    ):
      with self.subTest(name):
        st = {"transcript_path_hash": "a" * 64, "llm_reports": [report]}
        self.assertEqual(self._plan([_reply(1, _ECHO)], st, emitted={0}, **kwargs).overrides, link)

  def test_echo_of_an_earlier_report_keeps_the_digest_of_its_error(self) -> None:
    """The echo says the error after a label, so it keeps the report's digest, which its message says."""
    st = {"transcript_path_hash": "a" * 64, "llm_reports": [_saved(n=1, er=2, ed=_digest("boom"))]}
    plan = self._plan([_reply(1, _ECHO)], st, emitted={0})
    self.assertEqual(plan.overrides, {1: {"error": _ECHO, "ed": _digest("boom"), "fallback_event_id": _HOOK_ROW}})
    plan.commit(st, [{"event_id": _event_id(1), "attributes": {"fallback_event_id": _HOOK_ROW}}])
    self.assertEqual(st["error_echoes"], [_echo()])
    later = self._plan([_message(2, "boom")], st, emitted={0, 1})
    self.assertEqual(later.overrides, {2: {"error_of": _event_id(1)}})

  def test_full_hook_makes_the_step_of_an_earlier_failed_report_without_a_hook_row_an_error(self) -> None:
    """A report that gives its error and nothing else writes no hook row, so its entry claims no step.

    Under `full`, the step at which its call starts still becomes an error
    when no report claims the step and the step says the report's error, of
    the later report if two do. Its own text is then its error. Before, the
    step stayed a reply when a later hook read it.
    """
    failed = _saved(n=1, er=2, ed=_digest("boom"), e=None, k=True)
    bang = {**failed, "ed": _digest("bang")}
    error = {1: {"error": _ECHO, "ed": _digest("boom")}}
    for name, reports, kwargs, want in (
        ("its step count", [failed], {}, error),
        ("its step index", [_saved(p=1, er=2, ed=_digest("boom"), e=None, k=True)], {}, error),
        ("of an earlier turn", [{**failed, "t": _sha("inv-0")}], {}, error),
        ("the one whose error the step says", [failed, bang], {}, error),
        ("the later of two whose errors the step says", [{**failed, "ed": _digest(_ECHO)}, failed], {}, error),
        ("metadata_only", [failed], {"privacy_mode": "metadata_only"}, {}),
        ("another error", [bang], {}, {}),
        ("no digest", [_saved(n=1, er=2, e=None, k=True)], {}, {}),
        ("an error with a reply", [{**failed, "er": 1}], {}, {}),
        ("another transcript", [{**failed, "tx": "b" * 16}], {}, {}),
        ("written before", [failed], {"emitted": {0, 1}}, {}),
        ("a step that another report claims", [failed, _saved(p=1)], {}, {1: {"fallback_event_id": _HOOK_ROW}}),
        ("a report with a hook row", [{**failed, "e": _HOOK_ROW}], {}, {}),
    ):
      with self.subTest(name):
        st = {"transcript_path_hash": "a" * 64, "llm_reports": reports}
        self.assertEqual(self._plan([_reply(1, _ECHO)], st, **{"emitted": {0}, **kwargs}).overrides, want)

  def test_full_hook_makes_the_step_of_a_report_without_a_hook_row_an_error_when_each_claim_has_another_reply_or_error(self) -> None:
    """An earlier attempt of the call wrote a hook row and claims the step that the call starts at, and a later attempt failed and wrote none.

    Under `full`, when the step, not cut short, has another reply or error
    than each report that claims it (`other`), and says the later attempt's
    error, it still becomes an error by that attempt's digest. Before, any
    claim kept it a reply, though the step named no hook row. A claim that the
    step does not disprove, and one of the hook's own report, still keep it.
    """
    retry = _saved(n=1, er=2, ed=_digest("boom"), e=None, k=True)
    partial = _saved(n=1, er=1, o=_sha("Partial"))
    limit = _saved(n=1, er=2, ed=_digest("rate limit"))
    echo = [_reply(1, _ECHO)]
    error = {1: {"error": _ECHO, "ed": _digest("boom")}}
    named = {1: {"fallback_event_id": _HOOK_ROW}}
    own = llm_errors.report_facts({"modelOutput": "x", "initialNumSteps": 1}, inv="inv-1", redact=_redact)
    for name, steps, reports, kwargs, want in (
        ("a reply that an error cut short", echo, [partial, retry], {}, error),
        ("another error alone", echo, [limit, retry], {}, error),
        ("another error alone, of the same call", echo, [{**limit, "c": 0}, {**retry, "c": 0}], {}, error),
        ("another error alone, of another call", echo, [{**limit, "c": 0}, {**retry, "c": 1}], {}, error),
        ("a reply", echo, [_saved(n=1, o=_sha("Done.")), retry], {}, error),
        ("the later attempt first", echo, [retry, partial], {}, error),
        ("two claims", echo, [partial, _saved(p=1, er=2, ed=_digest("rate limit"), e=_OTHER_HOOK_ROW), retry], {}, error),
        ("the same error", echo, [_saved(n=1, er=2, ed=_digest("boom")), retry], {}, {1: {**error[1], "fallback_event_id": _HOOK_ROW}}),
        ("the same reply", echo, [_saved(n=1, o=_sha(_ECHO)), retry], {}, named),
        ("a claim without a digest", echo, [_saved(n=1), retry], {}, named),
        ("one of two claims without a digest", echo, [partial, _saved(p=1, e=_OTHER_HOOK_ROW), retry], {}, {}),
        ("a step cut short", [_reply(1, _ECHO, truncated_fields=["content"])], [partial, retry], {}, named),
        ("the hook's own report", echo, [partial, retry], {"report": own}, {}),
        ("another error than the later attempt's", echo, [partial, {**retry, "ed": _digest("bang")}], {}, {}),
        ("metadata_only", echo, [partial, retry], {"privacy_mode": "metadata_only"}, named),
    ):
      with self.subTest(name):
        st = {"transcript_path_hash": "a" * 64, "llm_reports": reports}
        self.assertEqual(self._plan(steps, st, **{"emitted": {0}, **kwargs}).overrides, want)

  def test_full_hook_tells_by_their_digests_which_of_two_reports_a_step_is_of(self) -> None:
    """Two attempts of a call can report the step that the call starts at.

    Under `full`, when each has a digest of its reply or its error alone, the
    step is of the one whose reply it has or whose error it says, if just one.
    """
    failed = _saved(n=1, er=2, ed=_digest("boom"))
    done = _saved(n=1, o=_sha("Done."), e=_OTHER_HOOK_ROW)
    partial = _saved(n=1, er=1, o=_sha("Partial"))
    retry = {1: {"fallback_event_id": _OTHER_HOOK_ROW}}

    def own(reply: str) -> dict[str, Any]:
      return llm_errors.report_facts({"modelOutput": reply, "initialNumSteps": 1}, inv="inv-1", redact=_redact)

    for name, steps, reports, kwargs, want in (
        ("the retry's reply", [_reply(1, "Done.")], [failed, done], {}, retry),
        ("the other order", [_reply(1, "Done.")], [done, failed], {}, retry),
        ("the echo of the failed attempt", [_reply(1, _ECHO)], [failed, done], {}, {1: {"error": _ECHO, "ed": _digest("boom"), "fallback_event_id": _HOOK_ROW}}),
        ("the reply of an error with a reply", [_reply(1, "Partial")], [partial, done], {}, {1: {"fallback_event_id": _HOOK_ROW}}),
        ("not the hook's own report", [_reply(1, "Done.")], [done], {"report": own("Other.")}, retry),
        ("the hook's own report", [_reply(1, "Done.")], [failed], {"report": own("Done.")}, {}),
        ("the hook's own report has the same reply", [_reply(1, "Done.")], [done], {"report": own("Done.")}, {}),
        ("metadata_only", [_reply(1, "Done.")], [failed, done], {"privacy_mode": "metadata_only"}, {}),
        ("a report without a digest", [_reply(1, "Done.")], [_saved(n=1, er=2), done], {}, {}),
        ("both", [_reply(1, "Done.")], [_saved(n=1, o=_sha("Done.")), done], {}, {}),
        ("neither", [_reply(1, "Other.")], [failed, done], {}, {}),
        ("a step cut short", [_reply(1, "Done.", truncated_fields=["content"])], [failed, done], {}, {}),
        # Its whole error can be the other's.
        ("a message cut short", [_message(1, "boom", truncated_fields=["error"])], [failed, _saved(n=1, er=2, ed=_digest("boom: quota"), e=_OTHER_HOOK_ROW)], {}, {}),
        ("one of another model", [_reply(1, "Done.", model="flash")], [failed, {**done, "md": _sha("pro")}], {}, {}),
    ):
      with self.subTest(name):
        st = {"transcript_path_hash": "a" * 64, "llm_reports": reports}
        self.assertEqual(self._plan(steps, st, emitted={0}, **kwargs).overrides, want)

  def test_full_hook_names_no_report_whose_reply_or_error_the_step_has_not(self) -> None:
    """A retry that starts at the step of a report can write the step before its own report comes.

    Under `full`, the one report that claims the step is not named when the
    step, not cut short, and the report each have a digest, and the step has
    another reply or does not say the error alone. Before, the step named it
    by its position alone. Under `metadata_only`, and without a digest of
    either, the position still names it.
    """
    partial = _saved(n=1, er=1, o=_sha("Partial"))
    done = _saved(p=1, o=_sha("Done."))
    failed = _saved(n=1, er=2, ed=_digest("boom"))
    run = [{"name": "run_command"}]
    for name, steps, reports, kwargs, linked in (
        ("another reply, of an error with a reply", [_reply(1, "Running tool.", tool_calls=run)], [partial], {}, False),
        ("another reply, by its step index", [_reply(1, "Running tool.")], [done], {}, False),
        ("another error", [_message(1, "Quota exceeded")], [failed], {}, False),
        ("another error, as the content of its message", [{"step_index": 1, "type": "ERROR_MESSAGE", "content": "Quota exceeded"}], [failed], {}, False),
        ("the same reply", [_reply(1, "  Partial\n")], [partial], {}, True),
        ("the same reply, by its step index", [_reply(1, "Done.")], [done], {}, True),
        ("the same error, after a label", [_message(1, "Request failed: boom")], [failed], {}, True),
        ("metadata_only", [_reply(1, "Running tool.", tool_calls=run)], [partial], {"privacy_mode": "metadata_only"}, True),
        ("metadata_only, another error", [_message(1, "Quota exceeded")], [failed], {"privacy_mode": "metadata_only"}, True),
        ("a step cut short", [_reply(1, "Running tool.", truncated_fields=["content"])], [partial], {}, True),
        ("a message cut short", [_message(1, "Quota exceeded", truncated_fields=["error"])], [failed], {}, True),
        ("a step without text", [_reply(1, "", tool_calls=run)], [partial], {}, True),
        ("a step with a secret", [_reply(1, "the key is hunter2")], [partial], {}, True),
        ("a step that says it was cut short", [_reply(1, "Running [TRUNCATED]")], [partial], {}, True),
        ("a message with a secret", [_message(1, "hunter2 failed")], [failed], {}, True),
        ("a message of only wrapping characters", [_message(1, "{}")], [failed], {}, True),
        ("a report without a digest", [_reply(1, "Running tool.")], [_saved(n=1, er=1)], {}, True),
        ("an error alone without a digest", [_message(1, "Quota exceeded")], [_saved(n=1, er=2)], {}, True),
    ):
      with self.subTest(name):
        self.assertEqual(self._links(steps, reports, **kwargs), {1: _HOOK_ROW} if linked else {})

  def test_full_hook_names_the_report_of_its_turn_by_its_reply_or_its_error(self) -> None:
    """For a report without its step index or count, the one step left that matches."""
    done = _saved(o=_sha("Done."))
    failed = _saved(er=2, ed=_digest("boom"))
    for name, steps, reports, kwargs, want in (
        ("its reply", [_reply(3, "  Done.\n")], [done], {}, {3: _HOOK_ROW}),
        ("its error", [_message(3, "boom")], [failed], {}, {3: _HOOK_ROW}),
        ("its error after a label", [_message(3, "Request failed: boom")], [failed], {}, {3: _HOOK_ROW}),
        ("its error, as the content of its message", [{"step_index": 3, "type": "ERROR_MESSAGE", "content": "boom"}], [failed], {}, {3: _HOOK_ROW}),
        ("its error, of the step's model", [_message(3, "boom")], [{**failed, "md": _sha("pro")}], {"model": "flash"}, {3: _HOOK_ROW}),
        ("an echo of its error", [_reply(3, _ECHO)], [failed], {}, {}),
        ("metadata_only", [_reply(3, "Done.")], [done], {"privacy_mode": "metadata_only"}, {}),
        ("another turn", [_reply(3, "Done.")], [done], {"inv": "inv-2"}, {}),
        ("no turn", [_reply(3, "Done.")], [done], {"inv": None}, {}),
        ("another reply", [_reply(3, "Done!")], [done], {}, {}),
        # A reply with a secret has no digest, so one with the same secret is no proof.
        ("a reply with a secret", [_reply(3, "the key is hunter2")], [_saved()], {}, {}),
        ("a reply cut short", [_reply(3, "Done.", truncated_fields=["content"])], [done], {}, {}),
        ("another model", [_reply(3, "Done.", model="flash")], [{**done, "md": _sha("pro")}], {}, {}),
        ("two steps", [_reply(3, "Done."), _reply(4, "Done.")], [done], {}, {}),
        ("two reports", [_reply(3, "Done.")], [done, {**done, "e": _OTHER_HOOK_ROW}], {}, {}),
        ("a report with a step count", [_reply(3, "Done.")], [{**done, "n": 1}], {"emitted": {0, 1}}, {}),
        ("a report with a step index", [_reply(3, "Done.")], [{**done, "p": 1}], {"emitted": {0, 1}}, {}),
        ("a step that another report claims", [_reply(3, "Done.")], [done, _saved(p=3, er=2, e=_OTHER_HOOK_ROW)], {}, {}),
        ("written before", [_reply(3, "Done.")], [done], {"emitted": {0, 3}}, {}),
        ("taken", [_reply(3, "Done.")], [{**done, "k": True}], {}, {}),
        ("no hook row", [_reply(3, "Done.")], [{k: v for k, v in done.items() if k != "e"}], {}, {}),
        ("after another call of its turn started", [_reply(3, "Done.")], [{**done, "nc": True}], {}, {}),
        ("its error, after another call of its turn started", [_message(3, "boom")], [{**failed, "nc": True}], {}, {}),
        ("a mark that is not True", [_reply(3, "Done.")], [{**done, "nc": "yes"}], {}, {3: _HOOK_ROW}),
    ):
      with self.subTest(name):
        self.assertEqual(self._links(steps, reports, **kwargs), want)
    # The other steps of the batch can still name it, by position.
    self.assertEqual(self._links([_reply(3, "Done."), _reply(4, "Done.")], [done, _saved(p=4, e=_OTHER_HOOK_ROW)]), {3: _HOOK_ROW, 4: _OTHER_HOOK_ROW})

  def test_full_hook_names_the_report_of_its_turn_by_its_echo_and_not_by_the_echos_message(self) -> None:
    """An `ERROR_MESSAGE` step that repeats an echo of the batch is of the echo's failure.

    So for a report without its step index or count, the echo is the one step
    left that says its error, and it names the report's hook row. Before, the
    message said the error too, so neither step named the hook row, and the
    failure counted twice. A message that repeats no echo still names it.
    """
    failed = _saved(er=2, ed=_digest("boom"))
    for name, steps, kwargs, want in (
        ("an echo and its message", [_reply(1, _ECHO), _message(2, "boom")], {}, {1: _HOOK_ROW}),
        ("a message after a tool", [_reply(1, _ECHO), _tool(2), _message(3, "boom")], {}, {3: _HOOK_ROW}),
        ("metadata_only", [_reply(1, _ECHO), _message(2, "boom")], {"privacy_mode": "metadata_only"}, {}),
    ):
      with self.subTest(name):
        self.assertEqual(self._links(steps, [failed], **kwargs), want)

  def test_full_hook_names_no_report_of_its_turn_by_the_message_of_an_echo_of_an_earlier_batch(self) -> None:
    """An `ERROR_MESSAGE` step that names an echo of an earlier batch in `error_of` is of the echo's failure too.

    So it never names the hook row of a report without its step index or count
    that has the same error. Before, it named both, so the view left out the
    message and that hook row, and two failures counted as one. A message that
    names no echo still names the hook row.
    """
    failed = _saved(er=2, ed=_digest("boom"))
    error_of = {2: {"error_of": _event_id(1)}}
    named = {2: {"fallback_event_id": _HOOK_ROW}}
    for name, echoes, steps, kwargs, want in (
        ("the message of an echo", [_echo()], [_message(2, "boom")], {}, error_of),
        ("of the same call", [_echo(ci=0)], [_message(2, "boom", call_index=0)], {}, error_of),
        ("no echo", [], [_message(2, "boom")], {}, named),
        ("an echo of another error", [_echo(error="bang")], [_message(2, "boom")], {}, named),
        ("an echo of another transcript", [{**_echo(), "tx": "b" * 16}], [_message(2, "boom")], {}, named),
        ("a message after a tool", [_echo()], [_tool(2), _message(3, "boom")], {}, {3: {"fallback_event_id": _HOOK_ROW}}),
        ("metadata_only", [_echo()], [_message(2, "boom")], {"privacy_mode": "metadata_only"}, {}),
    ):
      with self.subTest(name):
        st = {"transcript_path_hash": "a" * 64, "llm_reports": [failed], **({"error_echoes": echoes} if echoes else {})}
        self.assertEqual(self._plan(steps, st, emitted={0, 1}, **kwargs).overrides, want)

  def test_full_hook_names_no_report_of_its_turn_by_the_step_of_an_earlier_report_without_a_hook_row(self) -> None:
    """A failed report of an earlier turn wrote no hook row, and the echo at which its call starts says its error.

    The echo is of that report's failure, and its message of the echo's, so
    neither names the hook row of a report of this turn without its step
    index or count that has the same error. Before, the echo named that hook
    row, so the view left out the hook row and the message, and two failures
    counted as one. A later step that says the error still names the hook
    row, and so does the echo when the earlier report has another error. A
    message alone at that start is of the earlier failure too, so it names
    the hook row only when that report is not kept.
    """
    boom = _digest("boom")
    earlier = _saved(p=1, er=2, ed=boom, e=None, k=True, inv="inv-0")
    failed = _saved(er=2, ed=boom)
    echo, message = _reply(1, _ECHO), _message(2, "boom")
    error, paired, named = {"error": _ECHO, "ed": boom}, {2: {"echo": 1}}, {"fallback_event_id": _HOOK_ROW}
    for name, steps, reports, kwargs, want in (
        ("an echo and its message", [echo, message], [earlier], {}, {1: error, **paired}),
        ("an echo alone", [echo], [earlier], {}, {1: error}),
        ("by its step count", [echo, message], [_saved(n=1, er=2, ed=boom, e=None, k=True, inv="inv-0")], {}, {1: error, **paired}),
        ("of this turn", [echo, message], [_saved(p=1, er=2, ed=boom, e=None, k=True)], {}, {1: error, **paired}),
        ("a later step that says the error", [echo, message, _user(3), _message(4, "boom")], [earlier], {}, {1: error, **paired, 4: named}),
        ("no earlier report", [echo, message], [], {}, {1: {"error": "boom", **named}, **paired}),
        ("an earlier report with a hook row", [echo, message], [_saved(p=1, er=2, ed=boom, e=_OTHER_HOOK_ROW, inv="inv-0")], {}, {1: {**error, "fallback_event_id": _OTHER_HOOK_ROW}, **paired}),
        ("an earlier report of another error", [echo, message], [{**earlier, "ed": _digest("bang")}], {}, {1: {"error": "boom", **named}, **paired}),
        ("metadata_only", [echo, message], [earlier], {"privacy_mode": "metadata_only"}, {1: {"error": "boom"}, **paired}),
        ("a message alone at that start", [_message(1, "boom")], [earlier], {}, {}),
        ("a message alone, no earlier report", [_message(1, "boom")], [], {}, {1: named}),
    ):
      with self.subTest(name):
        st = {"transcript_path_hash": "a" * 64, "llm_reports": [*reports, failed]}
        self.assertEqual(self._plan(steps, st, emitted={0}, **kwargs).overrides, want)

  def test_full_hook_names_no_report_of_its_turn_by_a_step_before_the_start_of_its_call(self) -> None:
    """A report of this turn without its step index or count wrote a hook row, and the hook knew where its call starts (`b`).

    A late echo of an earlier failure before that start says the report's
    error, but it is not of the report's call, so neither it nor its message
    names the hook row, also when the earlier report gave neither position
    or is not kept. Before, the echo named it, so the view left out the hook
    row and the message, and two failures counted as one. The same holds for
    a reply. The report's own echo or reply, at the start, still names it,
    and so does the late echo when no start is known or the start is at the
    echo (see the README). Under `metadata_only` no step names such a report.
    """
    boom = _digest("boom")
    earlier = _saved(er=2, ed=boom, e=None, k=True, inv="inv-0")
    first = _saved(p=1, er=2, ed=boom, e=None, k=True, inv="inv-0")

    def failed(**fields: Any) -> dict[str, Any]:
      return _saved(er=2, ed=boom, **fields)

    late = [_reply(1, _ECHO), _message(2, "boom"), _user(3)]
    own = [*late, _reply(4, _ECHO), _message(5, "boom")]
    two = [_reply(1, _ECHO), _message(2, "boom"), _reply(3, _ECHO), _message(4, "boom"), _user(5)]
    done = _saved(o=_sha("Done."), b=3)
    for name, steps, reports, kwargs, want in (
        ("an echo and its message", late, [earlier, failed(b=4)], {}, {}),
        ("no earlier report", late, [failed(b=4)], {}, {}),
        ("its own echo", own, [earlier, failed(b=4)], {}, {4: _HOOK_ROW}),
        ("a start right after an echo", own, [earlier, failed(b=5)], {}, {}),
        ("two earlier failures", two, [first, earlier, failed(b=6)], {}, {}),
        ("a reply before the start", [_reply(1, "Done."), _user(2)], [done], {}, {}),
        ("its own reply", [_reply(1, "Done."), _user(2), _reply(3, "Done.")], [done], {}, {3: _HOOK_ROW}),
        ("no start", late, [earlier, failed()], {}, {1: _HOOK_ROW}),
        ("a start at the echo", late, [earlier, failed(b=1)], {}, {1: _HOOK_ROW}),
        ("a start that is no step index", late, [earlier, failed(b="4")], {}, {1: _HOOK_ROW}),
        ("two earlier failures, no start", two, [first, earlier, failed()], {}, {3: _HOOK_ROW}),
        ("metadata_only", own, [earlier, failed(b=4)], {"privacy_mode": "metadata_only"}, {}),
    ):
      with self.subTest(name):
        self.assertEqual(self._links(steps, reports, **kwargs), want)

  def test_many_steps_and_reports_that_match_by_digest_take_little_time(self) -> None:
    """500 steps that each have the reply, or say the error, of each of 16 reports of the turn.

    So no step and no report is in just one pair, and no step names a hook
    row. Each pair is counted once. Before, each pair counted all the pairs
    again, which took seconds. One step with the reply of one report among
    them still names it.
    """
    for name, step, facts in (
        ("replies", lambda i: _reply(i, "Done."), {"o": _sha("Done.")}),
        ("errors", lambda i: _message(i, "boom"), {"er": 2, "ed": _digest("boom")}),
    ):
      with self.subTest(name):
        reports = [_saved(e=f"{j:032x}", **facts) for j in range(16)]
        steps = [step(i) for i in range(1, 501)]
        start = time.perf_counter()
        self.assertEqual(self._links(steps, reports), {})
        self.assertLess(time.perf_counter() - start, 0.5)
        self.assertEqual(self._links([*steps, _reply(501, "Other.")], [*reports, _saved(o=_sha("Other."), e=_OTHER_HOOK_ROW)]), {501: _OTHER_HOOK_ROW})

  def test_call_start_of_an_earlier_report_parts_an_echo_from_a_message(self) -> None:
    steps = [_user(0), _reply(1, "Boom."), _message(2, "Boom.")]
    pair = {1: {"error": "Boom."}, 2: {"echo": 1}}
    for name, reports, want in (
        ("none", [], pair),
        ("at the message", [_saved(n=2, k=True)], {}),
        ("at the echo", [_saved(n=1, k=True)], pair),
        ("of another transcript", [_saved(n=2, k=True, tx="b" * 16)], pair),
    ):
      with self.subTest(name):
        st = {"transcript_path_hash": "a" * 64, "llm_reports": reports}
        self.assertEqual(self._plan(steps, st, emitted=set()).overrides, want)

  def test_commit_takes_a_report_once_a_written_row_names_its_hook_row(self) -> None:
    for attributes in (json.dumps({"fallback_event_id": _HOOK_ROW}), {"fallback_event_id": _HOOK_ROW}):
      with self.subTest(attributes=type(attributes).__name__):
        st = {"transcript_path_hash": "a" * 64, "llm_reports": [_saved(n=1), _saved(n=5, e=_OTHER_HOOK_ROW)]}
        plan = self._plan([_reply(1, "Done.")], st, emitted={0})
        self.assertEqual(plan.overrides, {1: {"fallback_event_id": _HOOK_ROW}})
        plan.commit(st, ["junk", {"event_id": _event_id(1), "attributes": "{not json"}, {"event_id": _event_id(1), "attributes": "{}"}])
        self.assertEqual([e.get("k") for e in st["llm_reports"]], [None, None])
        plan.commit(st, [{"event_id": _event_id(1), "attributes": attributes}])
        self.assertEqual([e.get("k") for e in st["llm_reports"]], [True, None])
        self.assertEqual(self._plan([_reply(1, "Done.")], st, emitted={0}).overrides, {})

  def test_commit_takes_a_failed_report_once_its_step_is_written_as_an_error(self) -> None:
    failed = _saved(n=1, er=2, ed=_digest("boom"), e=None)
    for rows, taken in (([], None), ([{"event_id": _event_id(1)}], True)):
      with self.subTest(taken=taken):
        st = {"transcript_path_hash": "a" * 64, "llm_reports": [dict(failed)]}
        plan = self._plan([_reply(1, _ECHO)], st, emitted={0})
        self.assertEqual(plan.overrides, {1: {"error": _ECHO, "ed": _digest("boom")}})
        self.assertEqual(plan.commit(st, rows), {_event_id(1)} if rows else set())
        self.assertEqual(st["llm_reports"][0].get("k"), taken)

  def test_commit_takes_only_the_report_that_it_planned_with(self) -> None:
    """Reports saved in between move the others, which are then not taken."""
    st = {"transcript_path_hash": "a" * 64, "llm_reports": [_saved(n=1)]}
    plan = self._plan([_reply(1, "Done.")], st, emitted={0})
    st["llm_reports"].insert(0, _saved(n=9, e=_OTHER_HOOK_ROW, inv="inv-0"))
    plan.commit(st, [{"event_id": _event_id(1), "attributes": {"fallback_event_id": _HOOK_ROW}}])
    self.assertEqual([e.get("k") for e in st["llm_reports"]], [None, None])

  def test_commit_forgets_where_calls_start_once_the_transcript_is_renumbered(self) -> None:
    for flag in ("turn_transcript_rotated", "_active_cursor_reset"):
      with self.subTest(flag=flag):
        st = {"transcript_path_hash": "a" * 64, flag: True, "llm_reports": [_saved(n=1, p=2, c=0), _saved(b=3, e=_OTHER_HOOK_ROW), "junk"]}
        plan = self._plan([_reply(2, "Done.")], st, emitted={0})
        self.assertEqual(plan.overrides, {})
        plan.commit(st, [])
        self.assertEqual(st["llm_reports"], [_saved(c=0), _saved(e=_OTHER_HOOK_ROW), "junk"])

  def test_commit_returns_only_the_ids_of_written_error_rows(self) -> None:
    steps = [_user(0), _reply(1, "Boom."), _message(2, "Boom."), _reply(3, _ECHO)]
    plan = self._plan(steps, report=_stop())
    self.assertEqual(plan.overrides, {1: {"error": "Boom."}, 2: {"echo": 1}, 3: {"error": "boom"}})
    st: dict[str, Any] = {}
    self.assertEqual(plan.commit(st, ["junk", {"event_id": None}, {"event_id": _event_id(1)}, {"event_id": _event_id(2)}]), {_event_id(1)})
    self.assertEqual(plan.commit(st, []), set())


class TestRememberReport(unittest.TestCase):
  """What a PostInvocation hook keeps of its report for the steps of later batches."""

  @staticmethod
  def _hook_row(event_id: Any = _HOOK_ROW, *, event_type: str = "LLM_RESPONSE", **attrs: Any) -> dict[str, Any]:
    return {"event_type": event_type, "event_id": event_id, "attributes": json.dumps({"source": "hook", "model": "pro", **attrs})}

  def _remember(self, report: Any, rows: list[Any], st: dict[str, Any] | None = None, *, privacy_mode: str = "full", **kwargs: Any) -> Any:
    st = {"transcript_path_hash": "a" * 64} if st is None else st
    llm_links.remember_report(st, report, rows, privacy_mode=privacy_mode, **kwargs)
    return st.get("llm_reports")

  def test_entry_of_a_report(self) -> None:
    done = llm_errors.report_facts({"modelOutput": "Done.", "initialNumSteps": 1, "stepIdx": 2}, inv="inv-1", redact=_redact, model="pro")
    failed = llm_errors.report_facts({"error": "boom"}, inv="inv-1", redact=_redact, model="pro")
    error_row = self._hook_row(event_type="LLM_ERROR")
    for privacy_mode, kept in (("full", {"o", "ed"}), ("metadata_only", set())):
      with self.subTest(privacy_mode=privacy_mode):
        want = _saved(n=1, p=2, md=_sha("pro"), o=_sha("Done."))
        self.assertEqual(self._remember(done, [self._hook_row()], privacy_mode=privacy_mode), [{k: v for k, v in want.items() if k in kept or k not in ("o", "ed")}])
        want = _saved(er=2, md=_sha("pro"), ed=_digest("boom"))
        self.assertEqual(self._remember(failed, [error_row], privacy_mode=privacy_mode), [{k: v for k, v in want.items() if k in kept or k not in ("o", "ed")}])

  def test_hook_row_is_kept_only_when_the_report_wrote_one(self) -> None:
    """The model is the report's: the row's is not kept."""
    report = llm_errors.report_facts({"modelOutput": "Done."}, inv="inv-1")
    step_row = {"event_type": "LLM_RESPONSE", "event_id": "f" * 32, "attributes": json.dumps({"source": "hook", "step_type": "PLANNER_RESPONSE"})}
    for name, rows, want in (
        ("one", [self._hook_row()], {"e": _HOOK_ROW}),
        ("one, with its attributes as a dict", [{**self._hook_row(), "attributes": {"source": "hook", "model": "pro"}}], {"e": _HOOK_ROW}),
        ("one and a step's", [step_row, self._hook_row()], {"e": _HOOK_ROW}),
        ("one and a row of another source", [{**step_row, "attributes": json.dumps({"source": "MODEL"})}, self._hook_row()], {"e": _HOOK_ROW}),
        ("one without a model", [self._hook_row(model=None)], {"e": _HOOK_ROW}),
        ("one of an unknown model", [self._hook_row(model="(unknown)")], {"e": _HOOK_ROW}),
        ("none", [], {}),
        ("two", [self._hook_row(), self._hook_row(_OTHER_HOOK_ROW)], {}),
        ("one without an id", [self._hook_row(None)], {}),
        ("rows of other kinds", ["junk", None, self._hook_row(event_type="AGENT_RESPONSE"), {"event_type": "LLM_RESPONSE", "attributes": "{not json"}], {}),
    ):
      with self.subTest(name):
        entry = self._remember(report, rows)[0]
        self.assertEqual({k: v for k, v in entry.items() if k in ("e", "md")}, want)

  def test_entry_keeps_the_digests_of_the_call_the_prompt_and_the_model(self) -> None:
    """In both modes, and also without a hook row; a value that is no digest is not kept."""
    report = llm_errors.report_facts({"modelOutput": "Done.", "invocationNum": 0, "executionId": "e1"}, inv="inv-1", redact=_redact, ud="f" * 24, model="flash")
    digests = {"id": _sha("0\nNone\ne1"), "ud": "f" * 24, "md": _sha("flash")}
    for privacy_mode in _MODES:
      for rows in ([self._hook_row()], []):
        with self.subTest(privacy_mode=privacy_mode, rows=len(rows)):
          entry = self._remember(report, rows, privacy_mode=privacy_mode)[0]
          self.assertEqual({k: entry.get(k) for k in digests}, digests)
          self.assertEqual("o" in entry, privacy_mode == "full")
    entry = self._remember({**report, "id": 5, "ud": "", "md": None}, [self._hook_row()])[0]
    self.assertFalse({"id", "ud", "md"} & set(entry))

  def test_report_that_comes_again_is_kept_only_with_a_hook_row(self) -> None:
    """Without one, the entry of the first one tells when it comes again."""

    def facts(inv: str, **payload: Any) -> dict[str, Any]:
      return llm_errors.report_facts({"modelOutput": "Done.", "initialNumSteps": 1, "invocationNum": 0, **payload}, inv=inv, redact=_redact, model="pro")

    for privacy_mode in _MODES:
      for name, again, rows, kept in (
          ("again, without a row", facts("inv-2"), [], False),
          ("again, with a row", facts("inv-2"), [self._hook_row(_OTHER_HOOK_ROW)], True),
          ("another call, without a row", facts("inv-2", invocationNum=1), [], True),
      ):
        with self.subTest(name, privacy_mode=privacy_mode):
          st = {"transcript_path_hash": "a" * 64, "pre_inv_step_baseline": 3}
          first = [dict(e) for e in self._remember(facts("inv-1"), [self._hook_row()], st, privacy_mode=privacy_mode)]
          after = self._remember(again, rows, st, privacy_mode=privacy_mode)
          self.assertEqual(after[:1], first)
          self.assertEqual(len(after), 2 if kept else 1)

  def test_turn_of_the_entry_is_that_of_its_hook_row(self) -> None:
    """A report that joins an earlier turn writes that turn's hook row. Without one such row, the turn is the report's."""
    report = llm_errors.report_facts({"modelOutput": "Done."}, inv="inv-2")
    of_turn_1 = {**self._hook_row(), "invocation_id": "inv-1"}
    for name, rows, inv in (
        ("a row of turn 1", [of_turn_1], "inv-1"),
        ("a row of turn 1 and a step's", [{**of_turn_1, "attributes": json.dumps({"source": "hook", "step_type": "PLANNER_RESPONSE"}), "invocation_id": "inv-3"}, of_turn_1], "inv-1"),
        ("a row without a turn", [self._hook_row()], "inv-2"),
        ("a row with an empty turn", [{**of_turn_1, "invocation_id": ""}], "inv-2"),
        ("two rows", [of_turn_1, {**of_turn_1, "event_id": _OTHER_HOOK_ROW}], "inv-2"),
    ):
      with self.subTest(name):
        self.assertEqual([e["t"] for e in self._remember(report, rows)], [_sha(inv)])

  def test_entry_without_a_hook_row_is_taken(self) -> None:
    """No step can name such a report: its entry only tells when it comes again."""
    report = llm_errors.report_facts({"modelOutput": "Done."}, inv="inv-1")
    for name, rows, taken in (
        ("one", [self._hook_row()], None),
        ("none", [], True),
        ("two", [self._hook_row(), self._hook_row(_OTHER_HOOK_ROW)], True),
        ("one without an id", [self._hook_row(None)], True),
    ):
      with self.subTest(name):
        self.assertEqual(self._remember(report, rows)[0].get("k"), taken)

  def test_report_of_another_transcript_is_not_kept(self) -> None:
    """The hook passes the hash of the report's path, of which the state keeps the first 16 digits. Without one, as before."""
    report = llm_errors.report_facts({"modelOutput": "Done."}, inv="inv-1")
    for name, path_hash, want in (
        ("the hook's", "a" * 24, [_saved()]),
        ("the hook's, whole", "a" * 64, [_saved()]),
        ("none", "", [_saved()]),
        ("another", "b" * 24, None),
        ("the same first 16 digits", "a" * 16 + "b" * 8, [_saved()]),
    ):
      with self.subTest(name):
        self.assertEqual(self._remember(report, [self._hook_row()], transcript=path_hash), want)
    st = {"transcript_path_hash": "a" * 64, "llm_reports": [_saved(e=_OTHER_HOOK_ROW)]}
    self.assertEqual(self._remember(report, [self._hook_row(_OTHER_HOOK_ROW)], st, transcript="b" * 24), [_saved(e=_OTHER_HOOK_ROW)])

  def test_reports_that_are_not_kept(self) -> None:
    good = llm_errors.report_facts({"modelOutput": "Done."}, inv="inv-1")
    for name, report, st in (
        ("none", None, None),
        ("junk", "junk", None),
        ("a Stop", _stop(), None),
        ("an outcome that is a bool", {**good, "er": True}, None),
        ("an unknown outcome", {**good, "er": 3}, None),
        ("no outcome", {k: v for k, v in good.items() if k != "er"}, None),
        ("no transcript", good, {}),
    ):
      with self.subTest(name):
        self.assertIsNone(self._remember(report, [self._hook_row()], st))

  def test_report_of_the_same_hook_row_replaces_its_entry_and_stays_taken(self) -> None:
    report = llm_errors.report_facts({"modelOutput": "Done.", "initialNumSteps": 3}, inv="inv-1", model="pro")
    st = {"transcript_path_hash": "a" * 64, "llm_reports": [_saved(n=1, k=True), _saved(n=2, e=_OTHER_HOOK_ROW), "junk"]}
    self.assertEqual(self._remember(report, [self._hook_row()], st), [_saved(n=2, e=_OTHER_HOOK_ROW), _saved(n=3, md=_sha("pro"), k=True)])
    report = llm_errors.report_facts({"modelOutput": "Done.", "initialNumSteps": 4}, inv="inv-1", model="pro")
    self.assertEqual(self._remember(report, [self._hook_row(_OTHER_HOOK_ROW)], st)[-1], _saved(n=4, e=_OTHER_HOOK_ROW, md=_sha("pro")))

  def test_report_of_the_same_hook_row_stays_marked(self) -> None:
    report = llm_errors.report_facts({"modelOutput": "Done."}, inv="inv-1", model="pro")
    st = {"transcript_path_hash": "a" * 64, "llm_reports": [_saved(nc=True), _saved(e=_OTHER_HOOK_ROW)]}
    self.assertEqual(self._remember(report, [self._hook_row()], st), [_saved(e=_OTHER_HOOK_ROW), _saved(md=_sha("pro"), nc=True)])
    self.assertEqual(self._remember(report, [self._hook_row(_OTHER_HOOK_ROW)], st)[-1], _saved(e=_OTHER_HOOK_ROW, md=_sha("pro")))

  def test_another_call_of_the_turn_marks_its_reports(self) -> None:
    """From then on, they take no step by digest."""
    st = {"llm_reports": [_saved(), _saved(inv="inv-0", e=_OTHER_HOOK_ROW), "junk", _saved(n=1, k=True)]}
    llm_links.call_started(st, "inv-1")
    self.assertEqual(st["llm_reports"], [_saved(nc=True), _saved(inv="inv-0", e=_OTHER_HOOK_ROW), "junk", _saved(n=1, k=True, nc=True)])
    for name, inv, reports in (("no turn", None, [_saved(inv="")]), ("no reports", "inv-1", None), ("junk", "inv-1", "junk")):
      with self.subTest(name):
        st = {} if reports is None else {"llm_reports": reports}
        llm_links.call_started(st, inv)
        self.assertEqual(st, {} if reports is None else {"llm_reports": [_saved(inv="")] if inv is None else "junk"})

  def test_only_the_latest_reports_are_kept(self) -> None:
    old = [_saved(n=i, e=f"{i:032x}") for i in range(llm_links.MAX_REPORTS + 3)]
    report = llm_errors.report_facts({"modelOutput": "Done."}, inv="inv-1")
    kept = self._remember(report, [], {"transcript_path_hash": "a" * 64, "llm_reports": old})
    self.assertEqual(kept, [*old[-(llm_links.MAX_REPORTS - 1):], _saved(e=None, k=True)])

  def test_entry_keeps_the_call_number_of_the_report(self) -> None:
    """Also once the transcript is renumbered: a call number holds when step indexes do not."""
    payload = {"modelOutput": "Done.", "initialNumSteps": 3, "stepIdx": 4}
    for name, call, flags, want in (
        ("call 1", 1, {}, {"n": 3, "p": 4, "c": 1}),
        ("call 0", 0, {}, {"n": 3, "p": 4, "c": 0}),
        ("a renumbered transcript", 1, {"turn_transcript_rotated": True}, {"c": 1}),
        ("no call number", None, {}, {"n": 3, "p": 4}),
    ):
      with self.subTest(name):
        report = llm_errors.report_facts({**payload, **({} if call is None else {"invocationNum": call})}, inv="inv-1")
        entry = self._remember(report, [self._hook_row()], {"transcript_path_hash": "a" * 64, **flags})[-1]
        self.assertEqual({k: v for k, v in entry.items() if k in ("n", "p", "c")}, want)
    for bad in (True, "1", -1, 1.0):
      with self.subTest(bad=bad):
        self.assertNotIn("c", self._remember({**report, "c": bad}, [self._hook_row()])[-1])

  def test_renumbered_transcript_keeps_no_step_positions(self) -> None:
    report = llm_errors.report_facts({"modelOutput": "Done.", "initialNumSteps": 3, "stepIdx": 4}, inv="inv-1", model="pro")
    for flag in ("turn_transcript_rotated", "_active_cursor_reset"):
      with self.subTest(flag=flag):
        st = {"transcript_path_hash": "a" * 64, flag: True, "llm_reports": [_saved(n=1, p=2, e=_OTHER_HOOK_ROW), _saved(b=3, e="c" * 32)]}
        self.assertEqual(self._remember(report, [self._hook_row()], st), [_saved(e=_OTHER_HOOK_ROW), _saved(e="c" * 32), _saved(md=_sha("pro"))])

  def test_entry_of_a_report_without_its_position_keeps_the_start_of_the_latest_call(self) -> None:
    """In both modes, only with a hook row and while step indexes hold: no step before that start is the report's (`b`)."""
    failed, done = {"error": "boom"}, {"modelOutput": "Done."}
    error_row, reply_row = [self._hook_row(event_type="LLM_ERROR")], [self._hook_row()]
    for privacy_mode in _MODES:
      for name, payload, rows, flags, want in (
          ("an error alone", failed, error_row, {"pre_inv_step_baseline": 4}, 4),
          ("a reply", done, reply_row, {"pre_inv_step_baseline": 4}, 4),
          ("no hook row", failed, [], {"pre_inv_step_baseline": 4}, None),
          ("a step count", {**failed, "initialNumSteps": 3}, error_row, {"pre_inv_step_baseline": 4}, None),
          ("a step index", {**failed, "stepIdx": 5}, error_row, {"pre_inv_step_baseline": 4}, None),
          ("a start at 0", failed, error_row, {"pre_inv_step_baseline": 0}, None),
          ("no start", failed, error_row, {}, None),
          ("a start that is no step index", failed, error_row, {"pre_inv_step_baseline": True}, None),
          ("turn_transcript_rotated", failed, error_row, {"pre_inv_step_baseline": 4, "turn_transcript_rotated": True}, None),
          ("_active_cursor_reset", failed, error_row, {"pre_inv_step_baseline": 4, "_active_cursor_reset": True}, None),
      ):
        with self.subTest(name, privacy_mode=privacy_mode):
          report = llm_errors.report_facts(payload, inv="inv-1", redact=_redact)
          entry = self._remember(report, rows, {"transcript_path_hash": "a" * 64, **flags}, privacy_mode=privacy_mode)[-1]
          self.assertEqual(entry.get("b"), want)


class TestRedelivery(unittest.TestCase):
  """A report that comes again in a later turn, whose hook then writes no row."""

  _U1, _U2 = "1" * 24, "2" * 24
  _ALONE = {"modelOutput": None, "error": "boom"}

  @staticmethod
  def _facts(inv: str = "inv-2", *, n: int | None = 1, ud: str = "", model: str = "pro", **payload: Any) -> dict[str, Any]:
    fields = {"modelOutput": "Done.", "invocationNum": 0, "executionId": "e1", "initialNumSteps": n, **payload}
    return llm_errors.report_facts({k: v for k, v in fields.items() if v is not None}, inv=inv, redact=_redact, ud=ud, model=model)

  def _state(self, first: Any = None, *, privacy_mode: str = "full", **st: Any) -> dict[str, Any]:
    """Returns the state once the hook of turn 1 kept `first` with its hook row, while turn 2 runs."""
    state: dict[str, Any] = {"transcript_path_hash": "a" * 64}
    first = self._facts("inv-1") if first is None else first
    llm_links.remember_report(state, first, [TestRememberReport._hook_row()], privacy_mode=privacy_mode)
    return {**state, "pre_inv_step_baseline": 3, **st}

  def _again(self, again: Any = None, first: Any = None, *, privacy_mode: str = "full", **st: Any) -> bool:
    state = self._state(first, privacy_mode=privacy_mode, **st)
    return llm_links.is_redelivery(state, self._facts() if again is None else again, privacy_mode=privacy_mode)

  def test_same_call_at_the_same_start_from_before_this_turn(self) -> None:
    """Fields that neither has are the same, and a prompt that only one has does not count.

    Replies that redaction changes have no digest, so two different ones are the same too.
    """
    u1 = self._U1
    for name, again, first in (
        ("the same report", None, None),
        ("no ids", self._facts(invocationNum=None, executionId=None), self._facts("inv-1", invocationNum=None, executionId=None)),
        ("no model", self._facts(model=""), self._facts("inv-1", model="")),
        ("the same prompt", self._facts(ud=u1), self._facts("inv-1", ud=u1)),
        ("a prompt only again", self._facts(ud=u1), None),
        ("a prompt only in the first", None, self._facts("inv-1", ud=u1)),
        ("the same error alone", self._facts(**self._ALONE), self._facts("inv-1", **self._ALONE)),
        ("replies with a secret", self._facts(modelOutput="the key is hunter2"), self._facts("inv-1", modelOutput="the key is hunter2")),
        ("two replies with secrets", self._facts(modelOutput="hunter2 is the key"), self._facts("inv-1", modelOutput="the key is hunter2")),
    ):
      for privacy_mode in _MODES:
        with self.subTest(name, privacy_mode=privacy_mode):
          self.assertTrue(self._again(again, first, privacy_mode=privacy_mode))
    state = self._state()
    state["llm_reports"] = ["junk", None, 3, *state["llm_reports"]]
    self.assertTrue(llm_links.is_redelivery(state, self._facts(), privacy_mode="full"))

  def test_another_call_model_outcome_start_or_prompt_is_none(self) -> None:
    for name, again, first, st in (
        ("another invocation", self._facts(invocationNum=1), None, {}),
        ("another execution", self._facts(executionId="e2"), None, {}),
        ("ids only in the first", self._facts(invocationNum=None, executionId=None), None, {}),
        ("ids only again", None, self._facts("inv-1", invocationNum=None, executionId=None), {}),
        ("another model", self._facts(model="flash"), None, {}),
        ("a model only in the first", self._facts(model=""), None, {}),
        ("a model only again", None, self._facts("inv-1", model=""), {}),
        ("another outcome", self._facts(error="boom"), None, {}),
        ("another start", self._facts(n=2), None, {}),
        ("a first without a start", None, self._facts("inv-1", n=None), {}),
        ("another prompt", self._facts(ud=self._U2), self._facts("inv-1", ud=self._U1), {}),
        ("the same turn", self._facts("inv-1"), None, {}),
        ("a start of this turn", None, None, {"pre_inv_step_baseline": 1}),
        ("no start of this turn", None, None, {"pre_inv_step_baseline": None}),
        ("a start of this turn that is no index", None, None, {"pre_inv_step_baseline": "3"}),
        ("a replaced transcript", None, None, {"turn_transcript_rotated": True}),
        ("a reset cursor", None, None, {"_active_cursor_reset": True}),
        ("another transcript", None, None, {"transcript_path_hash": "b" * 64}),
        ("no transcript", None, None, {"transcript_path_hash": ""}),
        ("no reports", None, None, {"llm_reports": "junk"}),
        ("no reports at all", None, None, {"llm_reports": None}),
    ):
      for privacy_mode in _MODES:
        with self.subTest(name, privacy_mode=privacy_mode):
          self.assertFalse(self._again(again, first, privacy_mode=privacy_mode, **st))
    for report in (None, "junk", _stop()):
      with self.subTest(report=report):
        self.assertFalse(llm_links.is_redelivery(self._state(), report, privacy_mode="full"))

  def test_under_full_the_reply_or_the_error_alone_must_be_the_same(self) -> None:
    """Under `metadata_only` no digest of either is kept, so two attempts of a call look the same."""
    alone = self._ALONE
    for name, again, first in (
        ("another reply", self._facts(modelOutput="Done!"), None),
        ("a reply with a secret", self._facts(modelOutput="the key is hunter2"), None),
        ("a first reply with a secret", None, self._facts("inv-1", modelOutput="the key is hunter2")),
        ("another error alone", self._facts(**{**alone, "error": "bang"}), self._facts("inv-1", **alone)),
        ("an error alone with a secret", self._facts(**{**alone, "error": "hunter2 failed"}), self._facts("inv-1", **alone)),
    ):
      for privacy_mode in _MODES:
        with self.subTest(name, privacy_mode=privacy_mode):
          self.assertEqual(self._again(again, first, privacy_mode=privacy_mode), privacy_mode == "metadata_only")

  def test_report_without_a_start_only_under_full_by_its_prompt_and_reply(self) -> None:
    """The prompt must be known and not this turn's, and the reply must have a digest."""
    u1, u2 = self._U1, self._U2
    for name, again, first, st, want in (
        ("its prompt and reply", self._facts(n=None, ud=u1), self._facts("inv-1", n=None, ud=u1), {}, True),
        ("a first with a start", self._facts(n=None, ud=u1), self._facts("inv-1", ud=u1), {}, True),
        ("this turn's prompt", self._facts(n=None, ud=u2), self._facts("inv-1", n=None, ud=u2), {}, False),
        ("no prompt of this turn", self._facts(n=None, ud=u1), self._facts("inv-1", n=None, ud=u1), {"turn_user_hash": ""}, False),
        ("no prompt", self._facts(n=None), self._facts("inv-1", n=None), {}, False),
        ("another prompt", self._facts(n=None, ud=u1), self._facts("inv-1", n=None, ud="3" * 24), {}, False),
        ("a first without a prompt", self._facts(n=None, ud=u1), self._facts("inv-1", n=None), {}, False),
        ("another reply", self._facts(n=None, ud=u1, modelOutput="Done!"), self._facts("inv-1", n=None, ud=u1), {}, False),
        ("replies with a secret", self._facts(n=None, ud=u1, modelOutput="the key is hunter2"), self._facts("inv-1", n=None, ud=u1, modelOutput="the key is hunter2"), {}, False),
        ("an error alone", self._facts(n=None, ud=u1, **self._ALONE), self._facts("inv-1", n=None, ud=u1, **self._ALONE), {}, False),
        ("another model", self._facts(n=None, ud=u1, model="flash"), self._facts("inv-1", n=None, ud=u1), {}, False),
        ("the same turn", self._facts("inv-1", n=None, ud=u1), self._facts("inv-1", n=None, ud=u1), {}, False),
        ("a start of this turn", self._facts(ud=u1), self._facts("inv-1", ud=u1), {"pre_inv_step_baseline": 1}, False),
    ):
      for privacy_mode in _MODES:
        with self.subTest(name, privacy_mode=privacy_mode):
          got = self._again(again, first, privacy_mode=privacy_mode, **{"turn_user_hash": u2, **st})
          self.assertEqual(got, want and privacy_mode == "full")

  def test_entry_of_a_dry_run_needs_no_outcome_once_live(self) -> None:
    """Nor the same reply or error alone: a call of that turn keeps its text out of live rows.

    Its ids, model, start and prompt still count. A report without a start
    still needs a known prompt of this turn and another one of its own, and
    then counts under either mode. While the hook runs dry, the entry counts
    as any other.
    """
    u1, u2 = self._U1, self._U2
    for name, again, first, live, *ours in (
        ("the same report", None, None, True),
        ("another outcome", self._facts(error="boom"), None, True),
        ("an error alone", self._facts(**self._ALONE), None, True),
        ("another reply", self._facts(modelOutput="Done!"), None, True),
        ("another execution", self._facts(executionId="e2"), None, False),
        ("another model", self._facts(model="flash"), None, False),
        ("another start", self._facts(n=2), None, False),
        ("another prompt", self._facts(error="boom", ud=u2), self._facts("inv-1", ud=u1), False),
        ("the same turn", self._facts("inv-1", error="boom"), None, False),
        ("no start, the same report", self._facts(n=None, ud=u1), self._facts("inv-1", n=None, ud=u1), True),
        ("no start, another outcome", self._facts(n=None, ud=u1, error="boom"), self._facts("inv-1", n=None, ud=u1), True),
        ("no start, another reply", self._facts(n=None, ud=u1, modelOutput="Done!"), self._facts("inv-1", n=None, ud=u1), True),
        ("no start, an error alone", self._facts(n=None, ud=u1, **self._ALONE), self._facts("inv-1", n=None, ud=u1), True),
        ("no start, this turn's prompt", self._facts(n=None, ud=u2, error="boom"), self._facts("inv-1", n=None, ud=u2), False),
        ("no start, no prompt", self._facts(n=None, error="boom"), self._facts("inv-1", n=None), False),
        ("no start, another prompt", self._facts(n=None, ud=u1, error="boom"), self._facts("inv-1", n=None, ud="3" * 24), False),
        ("no start, no prompt of this turn", self._facts(n=None, ud=u1, error="boom"), self._facts("inv-1", n=None, ud=u1), False, ""),
    ):
      for privacy_mode in _MODES:
        with self.subTest(name, privacy_mode=privacy_mode):
          again = self._facts() if again is None else again
          held, plain = ({"transcript_path_hash": "a" * 64} for _ in range(2))
          for st, dry_run in ((held, True), (plain, False)):
            llm_links.remember_report(st, self._facts("inv-1") if first is None else first, [TestRememberReport._hook_row()], privacy_mode=privacy_mode, dry_run=dry_run)
            st.update(pre_inv_step_baseline=3, turn_user_hash=ours[0] if ours else u2)
          self.assertEqual(held["llm_reports"], [{**plain["llm_reports"][0], "dr": True}])
          self.assertEqual(llm_links.is_redelivery(held, again, privacy_mode=privacy_mode), live)
          self.assertEqual(llm_links.is_redelivery(held, again, privacy_mode=privacy_mode, dry_run=True), llm_links.is_redelivery(plain, again, privacy_mode=privacy_mode))


class TestReplay(unittest.TestCase):
  """A report that is the one of a dry run's hook row once more, whose hook then writes no live row."""

  def _replay(self, again: Any = None, first: Any = None, *, privacy_mode: str = "full", dry_run: bool = True, event_id: str = _HOOK_ROW, **st: Any) -> bool:
    """Whether `again` is the report of the hook row that a hook of turn 1 kept `first` with, of a dry run if `dry_run`."""
    state: dict[str, Any] = {"transcript_path_hash": "a" * 64}
    first = TestRedelivery._facts("inv-1") if first is None else first
    llm_links.remember_report(state, first, [TestRememberReport._hook_row()], privacy_mode=privacy_mode, dry_run=dry_run)
    state.update(st)
    again = TestRedelivery._facts("inv-1") if again is None else again
    return llm_links.is_replay(state, again, event_id, privacy_mode=privacy_mode)

  def test_same_report_of_the_hook_row_of_a_dry_run(self) -> None:
    """Its turn, transcript, call, start, step, prompt, model and outcome, and under `full` its reply or error alone.

    Under `metadata_only` no digest of either is kept, so another reply or
    error alone counts too. A field that only one of them has counts as
    different.
    """
    facts, alone, u1 = TestRedelivery._facts, TestRedelivery._ALONE, TestRedelivery._U1
    for name, again, first, kwargs, want in (
        ("the same report", None, None, {}, (True, True)),
        ("the same error alone", facts("inv-1", **alone), facts("inv-1", **alone), {}, (True, True)),
        ("the same step and prompt", facts("inv-1", stepIdx=2, ud=u1), facts("inv-1", stepIdx=2, ud=u1), {}, (True, True)),
        ("no ids, no start and no model", facts("inv-1", n=None, invocationNum=None, executionId=None, model=""), facts("inv-1", n=None, invocationNum=None, executionId=None, model=""), {}, (True, True)),
        ("another reply", facts("inv-1", modelOutput="Done!"), None, {}, (False, True)),
        ("another error alone", facts("inv-1", **{**alone, "error": "bang"}), facts("inv-1", **alone), {}, (False, True)),
        ("another outcome", facts("inv-1", error="boom"), None, {}, (False, False)),
        ("another turn", facts("inv-2"), None, {}, (False, False)),
        ("another call", facts("inv-1", invocationNum=1), None, {}, (False, False)),
        ("another execution", facts("inv-1", executionId="e2"), None, {}, (False, False)),
        ("another start", facts("inv-1", n=2), None, {}, (False, False)),
        ("a start only in the first", facts("inv-1", n=None), None, {}, (False, False)),
        ("a step only again", facts("inv-1", stepIdx=2), None, {}, (False, False)),
        ("another model", facts("inv-1", model="flash"), None, {}, (False, False)),
        ("a prompt only again", facts("inv-1", ud=u1), None, {}, (False, False)),
        ("not of a dry run", None, None, {"dry_run": False}, (False, False)),
        ("another hook row", None, None, {"event_id": _OTHER_HOOK_ROW}, (False, False)),
        ("no hook row", None, None, {"event_id": ""}, (False, False)),
        ("another transcript", None, None, {"transcript_path_hash": "b" * 64}, (False, False)),
        ("no transcript", None, None, {"transcript_path_hash": ""}, (False, False)),
        ("no reports", None, None, {"llm_reports": "junk"}, (False, False)),
    ):
      for privacy_mode, replay in zip(_MODES, want):
        with self.subTest(name, privacy_mode=privacy_mode):
          self.assertEqual(self._replay(again, first, privacy_mode=privacy_mode, **kwargs), replay)
    state: dict[str, Any] = {"transcript_path_hash": "a" * 64}
    llm_links.remember_report(state, TestRedelivery._facts("inv-1"), [TestRememberReport._hook_row()], privacy_mode="full", dry_run=True)
    state["llm_reports"] = ["junk", None, 3, *state["llm_reports"]]
    self.assertTrue(llm_links.is_replay(state, TestRedelivery._facts("inv-1"), _HOOK_ROW, privacy_mode="full"))
    for report in (None, "junk", llm_errors.stop_facts({"error": "boom"}, inv="inv-1")):
      with self.subTest(report=report):
        self.assertFalse(llm_links.is_replay(state, report, _HOOK_ROW, privacy_mode="full"))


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
    self.assertLessEqual(self._imports("llm_links"), {"__future__", "hashlib", "json", "typing"})

  def test_timing_and_errors_do_not_import_each_other(self) -> None:
    self.assertFalse({"llm_errors", "llm_links", ".", "<dynamic>"} & self._imports("llm_timing"))
    self.assertNotIn("llm_timing", self._imports("llm_errors"))

  def test_quiet_steps_are_those_of_timing(self) -> None:
    self.assertEqual(set(llm_errors.QUIET_STEPS), set(llm_timing._QUIET_STEPS))


if __name__ == "__main__":
  unittest.main()
