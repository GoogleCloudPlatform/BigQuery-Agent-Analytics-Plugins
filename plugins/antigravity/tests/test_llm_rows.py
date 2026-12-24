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
"""

from __future__ import annotations

import ast
import json
from pathlib import Path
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
  view = latency_tests.sql_tests._eval_views_in_sqlite(rows)["dedup"]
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
    """A report that repeats a call of the turn before is still dropped, whatever its outcome.

    Those matches also say which turn a report is of, so without them the report
    would start a turn of its own. A report of turn 1 that comes in turn 2 is
    dropped, as when its reply differs. With the same outcome and its step
    count, it comes again (see TestRedeliveredReports) and writes no row at all.
    """
    again = {m: ("1", "1hA 1hA", "1hA") for m in _MODES}
    nxt = {m: ("2", "1hA 1hA 2hB", "1hA 2hB") for m in _MODES}
    self._check({
        "after Stop": (_report_again_after_stop, again),
        "after the next prompt": (lambda c, f, a: _report_again_after_stop(c, f, a, next_prompt=True), {"full": ("1", "1hA", "1hA")}),
        "in the next turn": (_delayed_report_in_next_turn, {m: ("2", "1hA 2hB", "1hA 2hB") for m in _MODES}),
        "in the next turn, no step count": (lambda c, f, a: _delayed_report_in_next_turn(c, f, a, n=None), nxt),
    })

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

  def _full_state(self) -> dict[str, Any]:
    c = self.conv("full")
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
    self.assertEqual(after["llm_timing"], llm_timing.sanitize({}, "metadata_only"))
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

    An import has no report, so there only an echo with its message is an
    error. The echo keeps the event id of a reply, and the view takes that id
    once, the failed copy first.
    """
    for name, (scenario, echo) in _ECHOES.items():
      for privacy in _MODES:
        with self.subTest(name, privacy=privacy):
          c = self.conv(privacy)
          scenario(c)
          full = privacy == "full"
          want = [("ERROR", "step", TEXT if full else len(TEXT), None)]
          if name == "with its message":
            want.append(("ERROR", "step", ERR if full else len(ERR), None))
          self.assertEqual(c.llm(), want)
          self.assertEqual((c.view(), c.query3()), ([("ERROR", None)], []))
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

    A real echo is never timed, so a fake plan stands in for a wrong one.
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
        self.assertEqual(c.view(), [("ERROR", None)] * (1 if privacy == "full" else 2))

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
    """A call that starts between them, or the next prompt, sets them apart."""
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
    self.assertEqual(c.llm(), [("ERROR", "step", TEXT if full else len(TEXT), None), ("ERROR", "step", ERR if full else len(ERR), None)])
    self.assertIsNone(_attrs(_step_rows(c.rows)[message]).get("error_of"))
    self.assertEqual(c.view(), [("ERROR", None), ("ERROR", None)])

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
    """
    cases = {
        "its count of steps": ({"n": 1}, [("ERROR", None), ("RESPONSE", None), ("RESPONSE", None)]),
        # As before, the view drops the hook row of the step's index.
        "its step": ({"stepIdx": 1}, [("RESPONSE", None), ("RESPONSE", None)]),
    }
    for name, (named, metadata_view) in cases.items():
      for privacy in _MODES:
        with self.subTest(name, privacy=privacy):
          full = privacy == "full"
          c = self.conv(privacy)
          _late_step(c, named=named, text=TEXT, report={"error": ERR})
          step = _step_rows(c.rows)[1]
          self.assertEqual((step["event_type"], step["error_message"]), ("LLM_ERROR", TEXT) if full else ("LLM_RESPONSE", None))
          self._check(c, 1, full, [("ERROR", None), ("RESPONSE", None)] if full else metadata_view)

  def test_message_at_which_a_failed_call_starts_names_its_hook_row(self) -> None:
    """And so does a planner step there with an error of its own."""
    steps = {"a message": lambda c: c.error(1, ERR), "a planner step": lambda c: c.reply(1, TEXT, error=ERR)}
    for name, step in steps.items():
      for privacy in _MODES:
        with self.subTest(name, privacy=privacy):
          c = self.conv(privacy)
          _late_step(c, named={"n": 1}, text=TEXT, report={"error": ERR}, step=step)
          self._check(c, 1, True, [("ERROR", None), ("RESPONSE", None)])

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
    """Checks the rows when the report came again, or else that it wrote its hook row as before."""
    def size(t: str) -> object:
      return t if c.privacy == "full" else len(t)

    hook = [] if again else [("RESPONSE", "hook", size(text), None)]
    self.assertEqual(c.llm(), [("RESPONSE", "step", size("Done."), 300), *hook, ("RESPONSE", "step", size("Here it is."), None)])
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
            self.assertEqual(c.view(), [("RESPONSE", 300), ("RESPONSE", None)])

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
    """The steps of turn 1 come after the report came again, and the call counts once."""
    for privacy in _MODES:
      for call in (0, None):
        with self.subTest(privacy=privacy, call=call):
          c = self.conv(privacy)
          rows = _again_in_next_turn(c, call=call, late=True)
          self.assertEqual([r for r in rows if r["event_type"] in ("LLM_RESPONSE", "LLM_ERROR")], [])
          hook = _hook_row_of_turn(c, 1)
          self.assertEqual(_attrs(_step_rows(c.rows)[1]).get("fallback_event_id"), hook["event_id"])
          self.assertEqual(c.view(), [("RESPONSE", None)] * 2)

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


class TestStateOfReports(unittest.TestCase):
  """What the state keeps of the reports that later steps name (see llm_links)."""

  _ENTRY = {"t": "a" * 16, "tx": "b" * 16, "er": 0, "n": 3, "p": 4, "e": "c" * 32, "md": "d" * 16, "id": "1" * 16, "ud": "2" * 24, "o": "e" * 16, "k": True, "nc": True}
  _ERROR = {"t": "a" * 16, "tx": "b" * 16, "er": 2, "e": "f" * 32, "ed": "9" * 16}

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
        *((k, v) for k in ("n", "p") for v in (-1, True, "3", 3.0, None)),
        *((k, v) for k in ("e", "md", "id", "ud", "o", "ed") for v in ("not hex", 12, "", "a" * 65)),
        *((k, v) for k in ("k", "nc") for v in (False, 1, "yes", None)),
    ]
    for key, bad in fields:
      with self.subTest(key=key, bad=bad):
        self.assertEqual(clean([{**entry, key: bad}]), [self._without(entry, key)])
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
            entry = self._without(entry, "n", "p")
          if privacy == "metadata_only":
            entry, error = self._without(entry, "o"), self._without(error, "ed")
          self.assertEqual(written["llm_reports"], [entry, error])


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
        ("0.6 ms apart", _apart("2026-12-02T10:00:00.500600Z"), {"total_ms": 1}),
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

  def test_bound_is_that_of_the_hooks(self) -> None:
    self.assertEqual(transcript._MAX_CALL_MS, llm_timing._MAX_CALL_MS)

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
          self.assertEqual(c.state()["llm_timing"], plain.state()["llm_timing"])

  def _echo_turn(self, c: latency_tests._Conversation) -> None:
    """An echo named by its report, and its message, which the Stop reads."""
    c.user(0, "Q1")
    c.pre(1_000, 0, n=1, executionId="e1")
    c.reply(1, TEXT, 0)
    c.post(1_300, 0, n=1, executionId="e1", error=ERR)
    c.error(2, ERR, 0)
    c.stop(1_400)

  def test_failing_plan_of_echoes_costs_only_the_echoes(self) -> None:
    """An echo the plan cannot make stays a reply; one it cannot keep names no message."""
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
          self.assertIsNone(_attrs(rows[2]).get("error_of"))
          self.assertNotIn("error_echoes", c.state())
          log = _errors_log(c)
          self.assertEqual(log.count("LLM row plan skipped ("), want[name][1], log)
          self.assertNotIn(ERR, log)
          self.assertEqual(c.state()["llm_timing"], healthy.state()["llm_timing"])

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


if __name__ == "__main__":
  unittest.main()
