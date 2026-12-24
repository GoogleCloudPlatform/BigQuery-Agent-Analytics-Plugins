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

"""Tests for `llm_errors`, which says which LLM rows of failed calls are errors."""

from __future__ import annotations

import ast
from pathlib import Path
import sys
import unittest

_SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
  sys.path.insert(0, str(_SCRIPTS_DIR))

import llm_errors  # noqa: E402

_ERROR_ROW = {"event_type": "LLM_ERROR", "status": "ERROR"}
_REPLY_ROW = {"event_type": "LLM_RESPONSE", "status": "OK"}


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


class TestModuleImports(unittest.TestCase):
  """The new module stays pure, and timing does not depend on it."""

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
    self.assertLessEqual(self._imports("llm_errors"), {"__future__", "re", "typing"})

  def test_timing_and_errors_do_not_import_each_other(self) -> None:
    self.assertFalse({"llm_errors", "llm_links", ".", "<dynamic>"} & self._imports("llm_timing"))
    self.assertNotIn("llm_timing", self._imports("llm_errors"))


if __name__ == "__main__":
  unittest.main()
