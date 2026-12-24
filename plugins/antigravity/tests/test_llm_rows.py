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

"""Tests for the hook rows of failed model calls, and for what their state keeps.

A report that gives its error alone writes an `LLM_ERROR` hook row. A failed
attempt and its retry never share a row. Once the privacy mode is metadata_only,
no digest of a reply's text is kept.
"""

from __future__ import annotations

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

import llm_errors  # noqa: E402
import llm_timing  # noqa: E402
import state  # noqa: E402

PRO = latency_tests.PRO
ERR = "stream reset"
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
    dropped, as when its reply differs.
    """
    again = {m: ("1", "1hA 1hA", "1hA") for m in _MODES}
    nxt = {m: ("2", "1hA 1hA 2hB", "1hA 2hB") for m in _MODES}
    self._check({
        "after Stop": (_report_again_after_stop, again),
        "after the next prompt": (lambda c, f, a: _report_again_after_stop(c, f, a, next_prompt=True), {"full": ("1", "1hA", "1hA")}),
        "in the next turn": (_delayed_report_in_next_turn, nxt),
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
          log = (c.root / "state" / "errors.log").read_text(encoding="utf-8")
          self.assertEqual(log.count("LLM row plan skipped ("), 1, log)
          self.assertNotIn(ERR, log)
          self.assertEqual(c.state()["llm_timing"], plain.state()["llm_timing"])


if __name__ == "__main__":
  unittest.main()
