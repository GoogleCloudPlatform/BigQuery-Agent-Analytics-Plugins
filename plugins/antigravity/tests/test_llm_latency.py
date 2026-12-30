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

"""Tests for `latency_ms.total_ms` of model calls.

A call's time goes from its PreInvocation to its PostInvocation hook. Only step
indexes (`initialNumSteps`, which live hooks always give) tell whose a reply is,
so many tests run a sequence with and without them. The tests give each
conversation's `LLM_RESPONSE` and `LLM_ERROR` rows in full, so they also fail
when a reply is lost, written twice, or relabelled.
"""

from __future__ import annotations

from datetime import datetime, timezone
import errno
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time
from typing import Callable
import unittest
from unittest import mock

_TESTS_DIR = str(Path(__file__).resolve().parent)
_SCRIPTS_DIR = str(Path(__file__).resolve().parents[1] / "scripts")
for _dir in (_TESTS_DIR, _SCRIPTS_DIR):
  if _dir not in sys.path:
    sys.path.insert(0, _dir)

import config  # noqa: E402
import hook_entrypoint  # noqa: E402
import llm_links  # noqa: E402
import llm_timing  # noqa: E402
import schema  # noqa: E402
import state  # noqa: E402
import test_sql_views_and_pricing as sql_tests  # noqa: E402
import transcript  # noqa: E402

PRO, FLASH = "gemini-2.5-pro", "gemini-2.5-flash"
_HOOKS = {
    "start": "SessionStart",
    "pre": "PreInvocation",
    "post": "PostInvocation",
    "pretool": "PreToolUse",
    "posttool": "PostToolUse",
    "stop": "Stop",
}
_RUN = [{"name": "run_command", "args": {}}]


class _Conversation:
  """One conversation: its transcript, its hooks, and the rows they wrote."""

  def __init__(self, root: Path, privacy: str = "full") -> None:
    self.root = root
    for name in ("ws", "home", "tmp"):
      (root / name).mkdir(parents=True)
    self.tx = root / "transcript.jsonl"
    self.tx.write_text("", encoding="utf-8")
    self.privacy = privacy
    self.env = {
        "HOME": str(root / "home"),
        "TMPDIR": str(root / "tmp"),
        "USER": "dev",
        "BQAA_TRACE_ENABLED": "true",
        "BQAA_PROJECT_ID": "gcp-lat",
        "BQAA_DATASET": "agent_analytics",
        "BQAA_AGY_PROJECT": "lat-proj",
        "BQAA_STATE_DIR": str(root / "state"),
        "BQAA_SPOOL_DIR": str(root / "spool"),
        "BQAA_PRIVACY_MODE": privacy,
        "BQAA_NO_SPAWN_DRAINER": "1",
    }
    self.rows: list[dict[str, object]] = []

  def fire(self, hook: str, ms: int, **payload: object) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    with mock.patch.object(hook_entrypoint, "_now_ms", return_value=1_760_000_000_000 + ms):
      hook_entrypoint.handle_hook(
          _HOOKS[hook],
          {
              "conversationId": "conv",
              "workspacePaths": [str(self.root / "ws")],
              "transcriptPath": str(self.tx),
              **payload,
          },
          env={**self.env, "BQAA_PRIVACY_MODE": self.privacy},
          enqueue_fn=lambda _c, r: out.extend(r),
          drainer_fn=lambda _c: False,
      )
    self.rows += out
    return out

  def pre(self, ms: int, call: int | None = None, *, model: str | None = PRO, user: str | None = "Q1", n: int | None = None, **payload: object) -> list[dict[str, object]]:
    return self.fire("pre", ms, **self._named(call, model, n), **({"lastUserInput": user} if user else {}), **payload)

  def post(self, ms: int, call: int | None = None, text: str | None = None, *, model: str | None = PRO, n: int | None = None, **payload: object) -> list[dict[str, object]]:
    return self.fire("post", ms, **self._named(call, model, n), **({"modelOutput": text} if text is not None else {}), **payload)

  @staticmethod
  def _named(call: int | None, model: str | None, n: int | None) -> dict[str, object]:
    named = {"invocationNum": call, "modelName": model, "initialNumSteps": n}
    return {k: v for k, v in named.items() if v is not None}

  def tool(self, ms: int, end_ms: int, index: int | None = None, *, step: bool = True) -> None:
    named: dict[str, object] = {} if index is None else {"stepIdx": index}
    call = {"id": f"tool-{ms}", "name": "run_command", "args": {}}
    self.fire("pretool", ms, toolCall=call, **named)
    if step and index is not None:
      self.step(index, "RUN_COMMAND", content="ok")
    self.fire("posttool", end_ms, toolCall=call, result="ok", **named)

  def stop(self, ms: int, num: int = 1, **payload: object) -> list[dict[str, object]]:
    return self.fire("stop", ms, executionNum=num, terminationReason="COMPLETED", fullyIdle=True, **payload)

  def step(self, index: int, kind: str, *, at: int | None = None, **fields: object) -> None:
    """Writes a step, made `at` that time if it is given."""
    if at is not None:
      fields["created_at"] = schema.iso_timestamp(datetime.fromtimestamp(1_760_000_000 + at / 1_000, tz=timezone.utc))
    with self.tx.open("a", encoding="utf-8") as fh:
      fh.write(json.dumps({"step_index": index, "type": kind, "status": "DONE", **fields}) + "\n")

  def user(self, index: int, text: str, **fields: object) -> None:
    self.step(index, "USER_INPUT", content=text, **fields)

  def reply(self, index: int, text: str, call: int | None = None, **fields: object) -> None:
    self.step(index, "PLANNER_RESPONSE", content=text, **({} if call is None else {"call_index": call}), **fields)

  def error(self, index: int, text: str, call: int | None = None) -> None:
    self.step(index, "ERROR_MESSAGE", error=text, **({} if call is None else {"call_index": call}))

  def llm(self) -> list[tuple[str, str, object, object]]:
    """Returns (type, writer, text or its size, ms) of each model call row."""
    out: list[tuple[str, str, object, object]] = []
    for row in self.rows:
      if row["event_type"] not in ("LLM_RESPONSE", "LLM_ERROR"):
        continue
      content = json.loads(str(row["content"])) if row["content"] else {}
      text = content.get("content") or content.get("error") or content.get("thinking")
      if self.privacy == "metadata_only":
        text = next((content[k] for k in ("content_bytes", "error_bytes") if content.get(k)), 0)
      writer = "hook" if json.loads(str(row["attributes"])).get("source") == "hook" else "step"
      out.append((str(row["event_type"])[4:], writer, text, _total_ms(row)))
    return out

  def answers(self) -> list[object]:
    return [json.loads(str(r["content"])).get("response") for r in self.rows if r["event_type"] == "AGENT_RESPONSE"]

  def view(self) -> list[tuple[object, object]]:
    """Returns (type, ms) of the dedup view's model call rows, by step and time."""
    rows = [r for r in sql_tests._eval_dedup_in_sqlite(self.rows) if r["event_type"] in ("LLM_RESPONSE", "LLM_ERROR")]
    rows.sort(key=lambda r: (str(r["timestamp"]), r["step_index"] or 0))
    return [(str(r["event_type"])[4:], r["total_latency_ms"]) for r in rows]

  def query3(self) -> list[object]:
    return sql_tests._eval_sample_query3(self.rows)

  def state_path(self) -> Path:
    return self.root / "state" / f"{state._state_prefix('conv')}.json"

  def state(self) -> dict[str, object]:
    return json.loads(self.state_path().read_text(encoding="utf-8"))


def _total_ms(row: dict[str, object]) -> object:
  return json.loads(str(row["latency_ms"])).get("total_ms") if row["latency_ms"] else None


class _LatencyTestCase(unittest.TestCase):

  def setUp(self) -> None:
    tmp = tempfile.TemporaryDirectory()
    self.addCleanup(tmp.cleanup)
    self.root = Path(tmp.name)
    self._count = 0
    for patcher in (
        mock.patch.object(os, "fsync", lambda _fd: None),
        mock.patch.object(state, "_fsync_dir", lambda _path: None),
    ):
      patcher.start()
      self.addCleanup(patcher.stop)

  def conv(self, privacy: str = "full", *, start: bool = True) -> _Conversation:
    """Returns a new conversation, begun by its SessionStart hook. Live, that hook comes once the first prompt is written."""
    self._count += 1
    c = _Conversation(self.root / f"conv-{self._count}", privacy)
    if start:
      c.fire("start", 0)
      c.rows.clear()
    return c


class TestLlmResponseLatency(_LatencyTestCase):
  """Which model call rows have a latency, and which one."""

  def test_single_turn_fast_flush_populates_llm_response_latency_ms(self) -> None:
    for call, n, want in ((0, 1, 420), (None, 1, 420), (0, None, None), (None, None, None)):
      with self.subTest(call=call, n=n):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(10_000, call, n=n)
        c.reply(1, "Hi there!", model=PRO, input_tokens=100, output_tokens=25)
        c.post(10_420, call, "Hi there!", n=n)
        rows = c.stop(10_500)
        self.assertEqual(c.llm(), [("RESPONSE", "step", "Hi there!", want)])
        self.assertEqual([_total_ms(r) for r in rows if r["event_type"] == "INVOCATION_COMPLETED"], [500])
        self.assertEqual((c.view(), c.query3()), ([("RESPONSE", want)], [want]))

  def test_multi_call_and_multi_turn_distinct_per_call_latencies(self) -> None:
    """A reply that asks for a tool has none. A first call without `initialNumSteps` leaves open where its steps begin, which costs the calls after it, too."""
    for n, want in ((1, [None, 600, 250]), (None, [None, None, None])):
      with self.subTest(n=n):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, 0, n=n, executionId="e1")
        c.reply(1, "Running tool.", tool_calls=_RUN)
        c.post(1_350, 0, "Running tool.", n=n, executionId="e1")
        c.tool(1_400, 2_400, 2)
        c.pre(2_500, 1, n=3, executionId="e1")
        c.reply(3, "Done.")
        c.post(3_100, 1, "Done.", n=3, executionId="e1")
        c.stop(3_150)
        c.user(4, "Q2")
        c.pre(10_000, 0, user="Q2", n=5, executionId="e2")
        c.reply(5, "Second answer.")
        c.post(10_250, 0, "Second answer.", n=5, executionId="e2")
        c.stop(10_300, 2)
        self.assertEqual(c.llm(), [
            ("RESPONSE", "step", "Running tool.", want[0]),
            ("RESPONSE", "step", "Done.", want[1]),
            ("RESPONSE", "step", "Second answer.", want[2]),
        ])
        self.assertEqual(c.view(), [("RESPONSE", ms) for ms in want])

  def test_late_transcript_step_has_the_latency_and_its_hook_row_never(self) -> None:
    """One raw row per call has the time, and it is the one that the dedup view keeps.

    Under metadata_only nothing but the size of a reported text may be saved, and
    that does not tell whether a later step has the same text. A later step names
    the hook row of its call when the report's `initialNumSteps` or, under full,
    its text shows that it is the call's step.
    """
    for privacy, text in (("full", "Late answer."), ("metadata_only", 12)):
      for named in (True, False):
        for at_next_turn in (False, True):
          for reported in (True, False):
            with self.subTest(privacy=privacy, named=named, at_next_turn=at_next_turn, reported=reported):
              c = self.conv(privacy)
              c.user(0, "Q1")
              c.pre(2_000, 0, n=1 if named else None)
              c.post(2_750, 0, "Late answer." if reported else None, n=1 if named else None)
              if at_next_turn:
                c.stop(2_800)
              # Without tools, main takes a step that comes after the Stop for the hook row's.
              c.reply(1, "Late answer.", **({"tool_calls": _RUN} if at_next_turn else {}))
              if at_next_turn:
                c.user(2, "Q2")
                c.pre(9_000, 0, user="Q2", n=3 if named else None)
              else:
                c.stop(5_000)
              want = 750 if named and not at_next_turn and (privacy == "full" or not reported) else None
              hook = [("RESPONSE", "hook", text, None)] if reported else []
              self.assertEqual(c.llm(), [*hook, ("RESPONSE", "step", text, want)])
              linked = reported and (named or privacy == "full")
              llm_rows = [r for r in c.rows if r["event_type"] == "LLM_RESPONSE"]
              self.assertEqual(
                  [json.loads(str(r["attributes"])).get("fallback_event_id") for r in llm_rows],
                  [None, llm_rows[0]["event_id"]] if linked else [None] * len(llm_rows),
              )
              # A step that comes after the Stop takes the hook row's place only by that link.
              self.assertEqual(c.view(), [("RESPONSE", None)] * (1 + len(hook) - linked) if at_next_turn else [("RESPONSE", want)])
              # Sample Query 3 leaves out the hook row where the view does.
              self.assertEqual(c.query3(), [None, want] if reported and at_next_turn and not linked else [want])

  def test_report_without_text_times_the_step_that_its_call_starts_at(self) -> None:
    """External builds report no text; `initialNumSteps` then names the call's step, for its report or for the Stop."""
    for privacy in ("full", "metadata_only"):
      for late in (False, True):
        with self.subTest(privacy=privacy, late=late):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          if not late:
            c.reply(1, "Run", tool_calls=_RUN)
          c.post(1_300, 0, n=1)
          c.fire("pretool", 1_400, toolCall={"id": "t", "name": "run_command", "args": {}}, stepIdx=2)
          if late:
            c.reply(1, "Run", tool_calls=_RUN)
          c.step(2, "RUN_COMMAND", content="ok")
          c.fire("posttool", 2_000, toolCall={"id": "t", "name": "run_command"}, result="ok", stepIdx=2)
          c.pre(2_100, 1, n=3)
          if not late:
            c.reply(3, "Passed")
          c.post(2_600, 1, n=3)
          if late:
            c.reply(3, "Passed")
          c.stop(2_700)
          self.assertEqual([(kind, writer, ms) for kind, writer, _, ms in c.llm()], [("RESPONSE", "step", None), ("RESPONSE", "step", 500)])
          self.assertEqual((c.view(), c.query3()), ([("RESPONSE", None), ("RESPONSE", 500)], [None, 500]))

  def _live_step(self, c: _Conversation, index: int, kind: str, second: int, text: str, **fields: object) -> None:
    """Writes a step as CLI 1.6.5 does, with its time in whole seconds."""
    c.step(index, kind, content=text, created_at=f"2025-10-09T08:53:{20 + second:02}Z", **fields)

  def test_report_without_reply_fields_times_the_reply_that_was_written_before_it(self) -> None:
    """CLI 1.6.5: the report has the fields of its PreInvocation and no others, and the reply's step is there before it."""
    for privacy, text in (("full", "Hi there!"), ("metadata_only", 9)):
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        self._live_step(c, 0, "USER_INPUT", 0, "Q1")
        c.pre(929, 0, n=1)
        self._live_step(c, 1, "PLANNER_RESPONSE", 0, "Hi there!", model=PRO, input_tokens=100, output_tokens=25)
        c.post(4_321, 0, n=1, lastUserInput="Q1")
        c.stop(4_753, 0, error="")
        self.assertEqual(c.llm(), [("RESPONSE", "step", text, 3_392)])
        self.assertEqual((c.view(), c.query3()), ([("RESPONSE", 3_392)], [3_392]))

  def test_reports_without_reply_fields_time_the_last_reply_of_each_turn(self) -> None:
    """Each time is of the call whose part the reply is in. A call's report comes after its tools, so that call has none."""
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        self._live_step(c, 0, "USER_INPUT", 0, "Q1")
        c.pre(1_100, 0, n=1)
        self._live_step(c, 1, "PLANNER_RESPONSE", 1, "Run", model=PRO, tool_calls=_RUN * 2)
        calls = {i: {"toolCall": {"id": f"t{i}", "name": "run_command", "args": {}}, "stepIdx": i} for i in (2, 3)}
        for i, call in calls.items():
          c.fire("pretool", 1_450 + i, **call)
        for i, call in calls.items():
          c.fire("posttool", 2_000 + i, **call)
          self._live_step(c, i, "GENERIC", 1, "ok")
        c.post(2_050, 0, n=1, lastUserInput="Q1")
        c.pre(2_100, 1, n=4)
        self._live_step(c, 4, "PLANNER_RESPONSE", 2, "Passed", model=PRO)
        c.post(3_600, 1, n=4, lastUserInput="Q1")
        c.stop(3_700, 0, error="")
        self._live_step(c, 5, "USER_INPUT", 9, "Q2")
        self._live_step(c, 6, "SYSTEM_MESSAGE", 9, "Note")
        c.pre(9_100, 0, user="Q2", n=7)
        self._live_step(c, 7, "PLANNER_RESPONSE", 9, "Second", model=PRO)
        c.post(9_350, 0, n=7, lastUserInput="Q2")
        c.stop(9_400, 0, error="")
        self.assertEqual([(kind, writer, ms) for kind, writer, _, ms in c.llm()], [("RESPONSE", "step", ms) for ms in (None, 1_500, 250)])
        self.assertEqual(c.view(), [("RESPONSE", ms) for ms in (None, 1_500, 250)])
        self.assertCountEqual(c.query3(), [None, 1_500, 250])

  def test_step_index_of_the_report_can_only_rule_a_step_out(self) -> None:
    for n, named, want in ((1, 1, 300), (1, 2, None), (None, 1, None)):
      with self.subTest(n=n, named=named):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, 0, n=n)
        c.post(1_300, 0, n=n, stepIdx=named)
        c.reply(1, "Hi")
        c.stop(1_400)
        self.assertEqual(c.llm(), [("RESPONSE", "step", "Hi", want)])

  def test_backward_or_stale_call_start_never_fabricates_latency(self) -> None:
    for name, end, want in (
        ("backward", 9_999, None),
        ("same millisecond", 10_000, 0),
        ("at the cap", 10_000 + 3_600_000, 3_600_000),
        ("past the cap", 10_000 + 3_600_001, None),
    ):
      for late in (False, True):
        with self.subTest(case=name, late=late):
          c = self.conv()
          c.user(0, "Q1")
          c.pre(10_000, 0, n=1)
          if not late:
            c.reply(1, "Hi", duration_ms=1_234)
          c.post(end, 0, "Hi", n=1)
          if late:
            c.reply(1, "Hi", duration_ms=1_234)
            c.stop(end + 100)
          self.assertEqual(c.llm(), [*([("RESPONSE", "hook", "Hi", None)] if late else []), ("RESPONSE", "step", "Hi", want)])

  def test_time_that_spans_a_tool_is_no_latency(self) -> None:
    """In the live order a call's report can come after its tools.

    When the first call's steps never come, the transcript misses a part of the
    turn, and the second call has no latency either.
    """
    for call, late, missing in ((0, False, False), (0, True, False), (0, True, True), (None, False, False), (None, True, False), (None, True, True)):
      with self.subTest(call=call, late=late, missing=missing):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, call, n=1)
        if not late:
          c.reply(1, "Run", tool_calls=_RUN)
        c.tool(1_200, 2_000, 2, step=not late)
        c.post(2_050, call, "Run", n=1)
        c.pre(2_100, None if call is None else 1, n=3)
        if late and not missing:
          c.reply(1, "Run", tool_calls=_RUN)
          c.step(2, "RUN_COMMAND", content="ok")
        c.reply(3, "Passed")
        c.post(2_600, None if call is None else 1, "Passed", n=3)
        c.stop(2_700)
        first = [("RESPONSE", "hook", "Run", None)] if late else []
        first += [] if missing else [("RESPONSE", "step", "Run", None)]
        self.assertEqual(c.llm(), [*first, ("RESPONSE", "step", "Passed", None if missing else 500)])

  def test_import_rows_take_only_the_latency_their_steps_give(self) -> None:
    """An import has no hooks to time a call, while the hooks never take a time from a step."""
    cfg = config.ResolvedConfig(enabled=True, agy_project="p", gcp_project="g", dataset="d", user_id="u")
    steps = [
        {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Q1"},
        {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "content": "Hi", "duration_ms": 880},
    ]
    for mode, want in (("import", {"total_ms": 880}), ("hook+transcript", None)):
      with self.subTest(mode=mode):
        rows = transcript.steps_to_rows(steps, cfg, "conv", writer_mode=mode)
        got = [r["latency_ms"] for r in rows if r["event_type"] == "LLM_RESPONSE"]
        self.assertEqual([json.loads(str(v)) if v else None for v in got], [want])


class TestLatencyOfRetriedAndRepeatedCalls(_LatencyTestCase):
  """Sequences where it is easy to lose a reply, write it twice, or give it another call's time."""

  def test_failed_call_that_only_reports_its_error_times_its_echo(self) -> None:
    """The step that only repeats the error is the failed call's: an error row, which has the call's time."""
    err = "stream reset"
    for privacy, text, message in (("full", f"API Error: {err}", err), ("metadata_only", 23, f"[REDACTED: {len(err)} bytes]")):
      for call_index in (0, None):
        for at_report in (True, False):
          with self.subTest(privacy=privacy, call_index=call_index, at_report=at_report):
            c = self.conv(privacy)
            c.user(0, "Q1")
            c.pre(1_000, 0, n=1)
            if at_report:
              c.reply(1, f"API Error: {err}", call_index)
            c.post(1_300, 0, n=1, error=err)
            if not at_report:
              c.reply(1, f"API Error: {err}", call_index)
            c.stop(1_500, error=err)
            self.assertEqual(c.llm(), [("ERROR", "step", text, 300)])
            self.assertEqual([r["error_message"] for r in c.rows if r["event_type"] == "LLM_ERROR"], [message])
            self.assertEqual((c.view(), c.query3()), ([("ERROR", 300)], []))

  def test_retry_of_a_failed_call_has_one_row_with_its_own_latency(self) -> None:
    """The step counts part the two attempts. Without them, neither step is certain."""
    for output in (None, "API Error: boom"):
      for first, failed, again in ((1, 3, 4), (None, None, None)):
        with self.subTest(output=output, named=first is not None):
          c = self.conv()
          c.user(0, "Q1")
          c.pre(100, 0, n=first)
          c.reply(1, "Run", tool_calls=_RUN)
          c.post(300, 0, "Run", n=first)
          c.tool(400, 900, 2)
          c.pre(1_000, 1, n=failed)
          c.error(3, "boom")
          c.post(1_300, 1, output, n=failed, error="boom")
          c.pre(1_700, 1, n=again)
          c.reply(4, "Success")
          c.post(2_200, 1, "Success", n=again)
          c.stop(2_300)
          failure, success = (300, 500) if first else (None, None)
          self.assertEqual(c.llm(), [
              ("RESPONSE", "step", "Run", None),
              ("ERROR", "step", "boom", failure),
              ("RESPONSE", "step", "Success", success),
          ])
          self.assertEqual((c.view(), c.query3()), ([("RESPONSE", None), ("ERROR", failure), ("RESPONSE", success)], [None, success]))
          self.assertEqual(c.answers(), ["Success"])

  def test_late_reply_of_the_first_attempt_is_kept_when_the_retry_gives_none(self) -> None:
    for call in (0, None):
      for last in ({}, {"error": "stream reset"}):
        with self.subTest(call=call, last=last):
          c = self.conv()
          c.pre(1_000, call)
          c.pre(2_500, call, model=FLASH)
          c.post(2_700, call, "Here is your answer")
          c.post(3_000, call, model=FLASH, **last)
          c.stop(3_100)
          self.assertEqual(c.llm(), [("RESPONSE", "hook", "Here is your answer", None)])
          self.assertEqual(c.answers(), ["Here is your answer"])

  def test_replies_of_two_attempts_with_a_tool_between_are_both_kept_without_a_latency(self) -> None:
    for call in (0, None):
      with self.subTest(call=call):
        c = self.conv()
        c.pre(1_000, call)
        c.pre(2_500, call, model=FLASH)
        c.post(2_700, call, "Run tests", stepIdx=1)
        c.tool(2_800, 3_800, 2, step=False)
        c.post(4_550, call, "Tests passed", model=FLASH, stepIdx=3)
        c.stop(4_600)
        self.assertEqual(c.llm(), [("RESPONSE", "hook", "Run tests", None), ("RESPONSE", "hook", "Tests passed", None)])

  def test_report_that_comes_again_takes_no_other_calls_latency(self) -> None:
    """With the step count of its first turn, it writes no row, and the running call keeps its own time.

    Without one it can be a report of the running call, which then has no time.
    """
    for call in (0, None):
      for model in (PRO, FLASH):
        for turns_later in (1, 2):
          for again in (None, 1):
            with self.subTest(call=call, model=model, turns_later=turns_later, again=again):
              c = self.conv()
              c.user(0, "Q1")
              c.pre(1_000, call, n=1)
              c.reply(1, "Done.")
              c.post(1_300, call, "Done.", n=1)
              c.stop(1_400)
              want: list[tuple[str, str, object, object]] = [("RESPONSE", "step", "Done.", 300)]
              n = 3
              if turns_later == 2:
                c.user(2, "Q2")
                c.pre(1_500, call, user="Q2", n=3)
                c.reply(3, "Second.")
                c.post(1_650, call, "Second.", n=3)
                c.stop(1_700, 2)
                want.append(("RESPONSE", "step", "Second.", 150))
                n = 5
              c.user(n - 1, "Q3")
              c.pre(2_000, call, user="Q3", model=model, n=n)
              c.post(2_200, call, "Done.", n=again)
              c.reply(n, "Here it is.")
              c.post(2_550, call, "Here it is.", model=model, n=n)
              c.stop(2_600, 3)
              hook = [("RESPONSE", "hook", "Done.", None)] if again is None else []
              want += [*hook, ("RESPONSE", "step", "Here it is.", None if again is None else 550)]
              self.assertEqual(c.llm(), want)

          with self.subTest(call=call, model=model, turns_later=turns_later, steps=False):
            c = self.conv()
            c.pre(1_000, call)
            c.post(1_300, call, "Done.")
            c.stop(1_400)
            texts = ["Done.", "Done.", "Here it is."]
            if turns_later == 2:
              c.pre(1_500, call, user="Q2")
              c.post(1_650, call, "Second.")
              c.stop(1_700, 2)
              texts.insert(1, "Second.")
            c.pre(2_000, call, user="Q3", model=model)
            c.post(2_200, call, "Done.")
            c.post(2_550, call, "Here it is.", model=model)
            c.stop(2_600, 3)
            self.assertEqual(c.llm(), [("RESPONSE", "hook", text, None) for text in texts])

  def test_report_that_comes_again_without_a_model_leaves_the_running_call_its_time(self) -> None:
    """A report of the running call that names no model, after others did, costs its time. This one is not the call's."""
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.reply(1, "Done.")
        # Without the model of its start, the call has no time, nor has the next one.
        c.post(1_300, 0, "Done.", n=1, model=None)
        c.stop(1_400)
        c.user(2, "Q2")
        c.pre(1_500, 0, user="Q2", n=3)
        c.reply(3, "Second.")
        c.post(1_650, 0, "Second.", n=3)
        c.stop(1_700, 2)
        c.user(4, "Q3")
        c.pre(2_000, 0, user="Q3", n=5)
        c.post(2_200, 0, "Done.", n=1, model=None)
        c.reply(5, "Here it is.", at=2_300)
        c.post(2_550, 0, "Here it is.", n=5)
        c.stop(2_600, 3)
        self.assertEqual([(writer, ms) for _, writer, _, ms in c.llm()], [("step", None), ("step", None), ("step", 550)])

  def test_report_without_reply_fields_that_comes_again_times_no_reply_it_reads(self) -> None:
    """Such a report only speaks for the call that it is of, whose part it comes after."""
    for privacy in ("full", "metadata_only"):
      for again, want in ((False, 550), (True, None)):
        with self.subTest(privacy=privacy, again=again):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          c.reply(1, "Done.")
          c.post(1_300, 0, n=1)
          c.stop(1_400)
          c.user(2, "Q2")
          c.pre(2_000, 0, user="Q2", n=3)
          c.post(2_550, 0, n=3)
          c.reply(3, "Here it is.")
          if again:
            c.post(2_600, 0, n=1)
          c.stop(2_700, 2)
          self.assertEqual([(writer, ms) for _, writer, _, ms in c.llm()], [("step", 300), ("step", want)])

  def test_failed_call_whose_report_has_text_keeps_its_rows(self) -> None:
    """A report that gives only its error, maybe after a label, writes an error row, and so does a step that only repeats it.

    A message that repeats the error of such a step names the step's row, so the
    view counts the failure once. The call's first step has the time, if the hooks
    name its index and it says the error alone. A call with a part of a reply has
    none.
    """
    inner = "Internal server error: connection reset"
    http = "HTTP error 503: Service Unavailable"
    for name, output, err, steps, want, view in (
        ("the error alone", inner, inner, [("reply", inner)], [("ERROR", "hook", inner), ("ERROR", "step", inner)], [("ERROR", None)]),
        ("a label", f"Request failed: {http}", http, [("error", http)], [("ERROR", "hook", f"Request failed: {http}"), ("ERROR", "step", http)], None),
        ("a partial reply", "Partial", "boom", [("reply", "Partial"), ("error", "boom")], [("RESPONSE", "hook", "Partial"), ("RESPONSE", "step", "Partial"), ("ERROR", "step", "boom")], [("RESPONSE", None), ("ERROR", None)]),
        ("an API error", "API Error: boom", "boom", [("reply", "API Error: boom"), ("error", "boom")], [("ERROR", "hook", "API Error: boom"), ("ERROR", "step", "API Error: boom"), ("ERROR", "step", "boom")], [("ERROR", None)]),
    ):
      for n in (None, 1):
        with self.subTest(case=name, n=n):
          c = self.conv()
          c.user(0, "Q1")
          c.pre(1_000, 0, n=n)
          c.post(1_300, 0, output, n=n, error=err)
          for i, (kind, text) in enumerate(steps, 1):
            getattr(c, kind)(i, text, 0)
          c.stop(1_500, error=err)
          ms = 300 if n and name != "a partial reply" else None
          first = next(i for i, row in enumerate(want) if row[1] == "step")
          self.assertEqual(c.llm(), [(*row, ms if i == first else None) for i, row in enumerate(want)])
          steps_by_index = {json.loads(str(r["attributes"])).get("step_index"): r for r in c.rows if r["event_type"] == "LLM_ERROR"}
          error_of = json.loads(str(steps_by_index[2]["attributes"])).get("error_of") if 2 in steps_by_index else None
          self.assertEqual(error_of, steps_by_index[1]["event_id"] if name == "an API error" else None)
          if view is not None:
            self.assertEqual(c.view(), [(view[0][0], ms), *view[1:]])

  def test_failed_calls_with_steps_in_one_batch_time_at_most_the_last_call(self) -> None:
    """Each echo is an error row, and the message after it names it, so the view counts each failure once.

    The first call was over once the second one began, so its late step has no
    time. The second one's has, if the step counts tell where its part begins.
    """
    for first, second, want in ((1, 3, 700), (None, None, None), (1, 1, None)):
      with self.subTest(first=first, second=second):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, 0, n=first)
        c.post(1_300, 0, n=first, error="boom")
        c.pre(2_000, 1, n=second)
        c.post(2_700, 1, n=second, error="bang")
        c.reply(1, "API Error: boom", 0)
        c.error(2, "boom")
        c.reply(3, "API Error: bang", 1)
        c.error(4, "bang")
        c.stop(2_900, error="bang")
        self.assertEqual(c.llm(), [
            ("ERROR", "step", "API Error: boom", None),
            ("ERROR", "step", "boom", None),
            ("ERROR", "step", "API Error: bang", want),
            ("ERROR", "step", "bang", None),
        ])
        ids = [r["event_id"] for r in c.rows if r["event_type"] == "LLM_ERROR"]
        error_of = [json.loads(str(r["attributes"])).get("error_of") for r in c.rows if r["event_type"] == "LLM_ERROR"]
        self.assertEqual(error_of, [None, ids[0], None, ids[2]])
        self.assertEqual(c.view(), [("ERROR", None), ("ERROR", want)])

  def test_reply_whose_step_came_before_its_late_report_has_one_row(self) -> None:
    for next_call in (False, True):
      with self.subTest(next_call=next_call):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, 0)
        c.reply(1, "From the first")
        c.pre(2_500, 0, model=FLASH)
        c.post(2_700, 0, "From the first")
        want: list[tuple[str, str, object, object]] = [("RESPONSE", "step", "From the first", None)]
        if next_call:
          # The retry may have written this step, so it has no latency.
          c.pre(3_000, 1, model=FLASH)
          c.reply(2, "Next")
          c.post(3_300, 1, "Next", model=FLASH)
          want.append(("RESPONSE", "step", "Next", None))
        c.stop(3_500)
        self.assertEqual(c.llm(), want)

  def test_same_error_in_two_turns_counts_once_per_turn(self) -> None:
    """Each has the time of its own call, if the hooks name the first step of both."""
    for second in (0, None):
      for named in (False, True):
        with self.subTest(second=second, named=named):
          c = self.conv()
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1 if named else None)
          c.post(1_300, 0, n=1 if named else None, error="boom")
          c.error(1, "boom")
          c.stop(1_400, error="boom")
          c.user(2, "Q2")
          c.pre(5_000, second, user="Q2", n=3 if named else None)
          c.post(5_700, second, n=3 if named else None, error="boom")
          c.error(3, "boom")
          c.stop(5_900, 2, error="boom")
          self.assertEqual(c.llm(), [("ERROR", "step", "boom", ms if named else None) for ms in (300, 700)])

  def test_replies_after_a_failed_call_are_timed_if_the_step_counts_part_them(self) -> None:
    """The failed call's step is known to be its own, so the calls after it are as certain as others.

    A `created_at` before the call still rules its reply out. Without step counts,
    a reply can be any call's. So can the first one under metadata_only, where the
    state may not keep what the late step of the failed call has to say.
    """
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0)
    c.post(1_300, 0, error="boom")
    c.pre(2_000)
    c.post(2_500, text="OK")
    c.pre(3_000)
    c.post(3_600, text="Next")
    c.stop(3_700)
    self.assertEqual(c.llm(), [("RESPONSE", "hook", "OK", None), ("RESPONSE", "hook", "Next", None)])

    for privacy, at, want in (
        ("full", 3_100, [500, 600]),
        ("full", 1_100, [500, None]),
        ("full", None, [500, 600]),
        ("metadata_only", 3_100, [None, 600]),
        ("metadata_only", None, [None, None]),
    ):
      with self.subTest(privacy=privacy, at=at):
        c = self.conv(privacy)
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.post(1_300, 0, n=1, error="boom")
        c.pre(2_000, n=2)
        c.error(1, "boom")
        c.reply(2, "OK", at=2_100)
        c.post(2_500, text="OK", n=2)
        c.pre(3_000, n=3)
        c.reply(3, "Next", at=at)
        c.post(3_600, text="Next", n=3)
        c.stop(3_700)
        self.assertEqual([(writer, ms) for kind, writer, _, ms in c.llm() if kind == "RESPONSE"], [("step", ms) for ms in want])

  def test_report_of_a_call_that_was_not_seen_to_start_leaves_the_running_call_untimed(self) -> None:
    """Both begin at one step, so the next step can be of either."""
    for call in (0, None):
      for other in (False, True):
        with self.subTest(call=call, other=other):
          c = self.conv()
          c.user(0, "Q1")
          c.pre(1_000, call, n=1, executionId="e2")
          c.reply(1, "Mine")
          if other:
            c.post(1_200, call, "Mine", n=1, executionId="e1")
          c.post(1_500, call, "Mine", n=1, executionId="e2")
          c.stop(1_600)
          self.assertEqual(c.llm(), [("RESPONSE", "step", "Mine", None if other else 500)])

  def test_report_of_an_earlier_execution_leaves_the_running_call_its_time(self) -> None:
    """Its call began at an earlier step, so the running call's part of the transcript is not its own.

    With the first step of the running call, or a later one, it can be a retry of
    that call. The other execution is one of the same turn, or one whose start no
    hook saw.
    """
    for privacy in ("full", "metadata_only"):
      for other, start, call in (("e1", 2, 1), ("e0", 3, 0)):
        for n in (*range(1, start + 2), None):
          for text in ("Other", None):
            with self.subTest(privacy=privacy, other=other, n=n, text=text):
              c = self.conv(privacy)
              c.user(0, "Q1")
              c.pre(1_000, 0, n=1, executionId="e1")
              c.reply(1, "First")
              c.post(1_300, 0, "First", n=1, executionId="e1")
              if start == 3:
                c.stop(1_400, executionId="e1")
                c.user(2, "Q2")
              c.pre(2_000, call, user="Q2" if start == 3 else "Q1", n=start, executionId="e2")
              c.post(2_200, 0, text, n=n, executionId=other)
              c.reply(start, "Mine")
              c.post(2_500, call, "Mine", n=start, executionId="e2")
              c.stop(2_600, 2, executionId="e2")
              self.assertEqual([ms for _, writer, _, ms in c.llm() if writer == "step"], [300, 500 if n and n < start else None])
              self.assertEqual({ms for _, writer, _, ms in c.llm() if writer == "hook"} - {None}, set())

  def test_other_calls_report_that_reads_the_last_reply_does_not_speak_for_it(self) -> None:
    """The last call gave its text in its own report, and only a step with that text has its time."""
    for again in (True, False):
      for step, want in (("Mine", 500), ("First", None)):
        with self.subTest(again=again, step=step):
          c = self.conv()
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1, executionId="e1")
          c.reply(1, "First")
          c.post(1_300, 0, "First", n=1, executionId="e1")
          start = 2
          if again:
            c.stop(1_400, executionId="e1")
            c.user(2, "Q2")
            start = 3
          c.pre(2_000, 1, user="Q2" if again else "Q1", n=start, executionId="e2")
          c.post(2_500, 1, "Mine", n=start, executionId="e2")
          c.reply(start, step)
          c.post(2_600, 0, "First", n=1, executionId="e1")
          c.stop(2_700, 2, executionId="e2")
          self.assertEqual([ms for _, writer, _, ms in c.llm() if writer == "step"], [300, want])

  def test_late_stop_of_another_execution_times_no_reply(self) -> None:
    """It can come in the middle of the running turn, where more of the last call can still follow.

    The execution ID tells whose a Stop is, else its number. What the Stop gives as
    the last reply does not change that.
    """
    for privacy in ("full", "metadata_only"):
      for first, second, stop, want in (
          ({"executionId": "e1"}, {"executionId": "e2"}, {"executionId": "e1"}, None),
          ({"executionId": "e1"}, {"executionId": "e2"}, {"executionId": "e1", "finalModelOutput": "Mine"}, None),
          ({"executionId": "e1"}, {"executionId": "e2"}, {"executionId": "e2"}, 500),
          ({"executionNum": 1}, {"executionNum": 2}, {"executionNum": 1}, None),
          ({"executionNum": 1}, {"executionNum": 2}, {"executionNum": 2}, 500),
          ({}, {"executionId": "e2"}, {}, 500),
      ):
        with self.subTest(privacy=privacy, second=second, stop=stop):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1, **first)
          c.reply(1, "First")
          c.post(1_300, 0, "First", n=1, **first)
          c.fire("stop", 1_400, terminationReason="COMPLETED", fullyIdle=True, **first)
          c.user(2, "Q2")
          c.pre(2_000, 0, user="Q2", n=3, **second)
          c.post(2_500, 0, n=3, **second)
          c.reply(3, "Mine")
          c.fire("stop", 2_600, terminationReason="COMPLETED", fullyIdle=True, **stop)
          self.assertEqual([ms for _, writer, _, ms in c.llm() if writer == "step"], [300, want])

  def test_report_that_fits_two_attempts_times_neither(self) -> None:
    for retried in (False, True):
      with self.subTest(retried=retried):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        if retried:
          c.pre(2_500, 0, n=1, model=FLASH)
        c.reply(1, "R0")
        c.post(3_000, 0, "R0", n=1, model=None if retried else PRO)
        c.pre(4_000, 1, n=2, model=FLASH)
        c.reply(2, "R1")
        c.post(4_700, 1, "R1", n=2, model=FLASH)
        c.stop(4_800)
        want = [None, None] if retried else [2_000, 700]
        self.assertEqual(c.llm(), [("RESPONSE", "step", "R0", want[0]), ("RESPONSE", "step", "R1", want[1])])

    # Also without call numbers, and in the next turn.
    for retried in (False, True):
      with self.subTest(retried=retried, numbered=False):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, n=1)
        if retried:
          c.pre(2_500, n=1)
        c.reply(1, "R0")
        c.post(3_000, text="R0", n=1)
        c.stop(3_100)
        c.user(2, "Q2")
        c.pre(6_000, user="Q2", n=3)
        c.reply(3, "R2", at=6_100)
        c.post(6_400, text="R2", n=3)
        c.stop(6_500, 2)
        self.assertEqual([ms for *_, ms in c.llm()], [None, None] if retried else [2_000, 400])

  def test_report_of_a_first_call_that_was_retried_twice_times_no_retry(self) -> None:
    """Each start of a turn's first call opens a turn, so its report can come two turns later."""
    for retried in (False, True):
      with self.subTest(retried=retried):
        c = self.conv()
        c.user(0, "Q1")
        if retried:
          c.pre(1_000, 0, n=1, executionId="e1")
          c.pre(3_000, 0, n=1, executionId="e2")
        c.pre(4_500, 0, n=1, executionId="e1")
        c.reply(1, "First")
        c.post(5_000, 0, "First", n=1, executionId="e1")
        c.stop(5_100)
        self.assertEqual(c.llm(), [("RESPONSE", "step", "First", None if retried else 500)])

  def test_report_of_a_cancelled_turn_takes_no_time_of_the_next_turn(self) -> None:
    for call in (0, None):
      for cancelled in (False, True):
        with self.subTest(call=call, cancelled=cancelled):
          c = self.conv()
          c.user(0, "Q1")
          if cancelled:
            c.pre(1_000, call, n=1, model=FLASH, executionId="e1")
            c.stop(1_400)
          c.user(1, "Q2")
          c.pre(2_000, call, user="Q2", n=2)
          c.reply(2, "Final answer")
          if cancelled:
            c.post(2_500, call, "Final answer", n=2, model=FLASH, executionId="e1")
          else:
            c.post(2_500, call, "Final answer", n=2)
          c.stop(2_600, 2)
          self.assertEqual(c.llm(), [("RESPONSE", "step", "Final answer", None if cancelled else 500)])

  def test_report_that_belongs_to_the_stopped_turn_takes_no_time_of_the_next_turn(self) -> None:
    """Its execution is the stopped turn's, while the running call names none."""
    for first, second in ((1, 3), (None, None)):
      with self.subTest(named=first is not None):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, n=first, executionId="e1")
        c.reply(1, "First")
        c.post(1_300, text="First", n=first, executionId="e1")
        c.stop(1_400, executionId="e1")
        c.user(2, "Q2")
        c.pre(2_000, user="Q2", n=second)
        c.reply(3, "Late")
        c.post(2_200, text="Late", n=second, executionId="e1")
        self.assertEqual(c.llm(), [("RESPONSE", "step", "First", 300 if first else None), ("RESPONSE", "step", "Late", None)])

  def test_session_start_ends_the_time_of_a_running_call(self) -> None:
    for again in (False, True):
      with self.subTest(again=again):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        if again:
          c.fire("start", 9_000)
        c.reply(1, "Hi")
        c.post(9_500, 0, "Hi", n=1)
        c.stop(9_600)
        self.assertEqual(c.llm(), [("RESPONSE", "step", "Hi", None if again else 8_500)])


class TestLatencyOfFailedCalls(_LatencyTestCase):
  """The step that says only a failed call's error has its time, in an error row. Nothing else has."""

  _KINDS = ("echo", "message", "planner step")

  def _failure(self, c: _Conversation, index: int, kind: str, text: str, **fields: object) -> None:
    """Writes the step of a failed call."""
    if kind == "echo":
      c.reply(index, f"API Error: {text}", **fields)
    elif kind == "message":
      c.step(index, "ERROR_MESSAGE", error=text, **fields)
    else:
      c.step(index, "PLANNER_RESPONSE", **{"content": "", "status": "ERROR", "error": text, **fields})

  def _times(self, c: _Conversation) -> list[tuple[str, str, object]]:
    return [(kind, writer, ms) for kind, writer, _, ms in c.llm()]

  def test_each_kind_of_step_has_the_time(self) -> None:
    """The call's own report can read it, or the Stop after that. Sample Query 3 only has replies."""
    for privacy in ("full", "metadata_only"):
      for kind in self._KINDS:
        for at_report in (True, False):
          with self.subTest(privacy=privacy, kind=kind, at_report=at_report):
            c = self.conv(privacy)
            c.user(0, "Q1")
            c.pre(1_000, 0, n=1)
            if at_report:
              self._failure(c, 1, kind, "boom")
            c.post(1_300, 0, n=1, error="boom")
            if not at_report:
              self._failure(c, 1, kind, "boom")
            c.stop(1_500, error="boom")
            self.assertEqual(self._times(c), [("ERROR", "step", 300)])
            self.assertEqual((c.view(), c.query3()), ([("ERROR", 300)], []))

  def test_message_beside_an_echo_has_no_second_time(self) -> None:
    """Both are of one failure, whichever hook reads the message.

    Under metadata_only, nothing is kept that would show a later hook that the
    message is of the echo's failure, so the view then has both rows.
    """
    for privacy in ("full", "metadata_only"):
      for at_report in (0, 1, 2):
        with self.subTest(privacy=privacy, at_report=at_report):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          for index in range(1, 3):
            if index == at_report + 1:
              c.post(1_300, 0, n=1, error="boom")
            self._failure(c, index, self._KINDS[index - 1], "boom")
          if at_report == 2:
            c.post(1_300, 0, n=1, error="boom")
          c.stop(1_500, error="boom")
          self.assertEqual(self._times(c), [("ERROR", "step", 300), ("ERROR", "step", None)])
          second = [("ERROR", None)] if privacy == "metadata_only" and at_report == 1 else []
          self.assertEqual((c.view(), c.query3()), ([("ERROR", 300), *second], []))

  def test_stop_that_reads_the_step_has_to_know_the_error(self) -> None:
    """Under full, the state has a digest of the report's error. Under metadata_only it may not, so only the Stop's own counts."""
    for privacy in ("full", "metadata_only"):
      for stop, known in (({"error": "boom"}, True), ({}, False), ({"error": "bang"}, False), ({"terminationReason": "CANCELLED"}, False)):
        with self.subTest(privacy=privacy, stop=stop):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          c.post(1_300, 0, n=1, error="boom")
          self._failure(c, 1, "message", "boom")
          c.fire("stop", 1_500, **{"terminationReason": "ERROR", "fullyIdle": True, **stop})
          self.assertEqual(self._times(c), [("ERROR", "step", 300 if known or privacy == "full" else None)])

  def test_step_that_says_something_else_has_no_time(self) -> None:
    """A changed or cut text can be another error. A step of another call, model or time is not this call's."""
    secret = "login failed: password=Zq9x7Lw2Pv"
    self.assertNotEqual(state.sanitize_mod.redact_text(secret), secret)
    for name, error, step in (
        ("another error", "boom", {"text": "bang"}),
        ("more than the error", "boom", {"text": "boom, then more"}),
        ("an error with a secret", secret, {"text": secret}),
        ("a cut error", "boom", {"text": "boom", "truncated_fields": ["error"]}),
        ("another call", "boom", {"text": "boom", "call_index": 1}),
        ("another model", "boom", {"text": "boom", "model": FLASH}),
        ("before the call", "boom", {"text": "boom", "at": -1_000}),
        ("after the report", "boom", {"text": "boom", "at": 9_000}),
    ):
      for privacy in ("full", "metadata_only"):
        for at_report in (True, False):
          with self.subTest(name, privacy=privacy, at_report=at_report):
            c = self.conv(privacy)
            c.user(0, "Q1")
            c.pre(1_000, 0, n=1)
            if at_report:
              self._failure(c, 1, "message", **step)
            c.post(1_300, 0, n=1, error=error)
            if not at_report:
              self._failure(c, 1, "message", **step)
            c.stop(1_500, error=error)
            self.assertEqual([ms for _, writer, _, ms in c.llm() if writer == "step"], [None])

  def test_report_whose_error_cannot_be_compared_times_no_step(self) -> None:
    """An error with a secret, or of only brackets, has no digest in either mode. The Stop's error can be another one."""
    secret = "auth failed Bearer sk-secret-token-1234567890"
    self.assertNotEqual(state.sanitize_mod.redact_text(secret), secret)
    for error in (secret, "{}"):
      for privacy in ("full", "metadata_only"):
        for at_report in (True, False):
          with self.subTest(error=error, privacy=privacy, at_report=at_report):
            c = self.conv(privacy)
            c.user(0, "Q1")
            c.pre(1_000, 0, n=1)
            if at_report:
              self._failure(c, 1, "message", "503 unavailable")
            c.post(1_500, 0, n=1, error=error)
            if not at_report:
              self._failure(c, 1, "message", "503 unavailable")
            c.stop(1_600, error="503 unavailable")
            self.assertEqual([ms for _, writer, _, ms in c.llm() if writer == "step"], [None])
            self.assertEqual({ms for _, ms in c.view()}, {None})

  def test_error_that_was_cut_short_times_no_step(self) -> None:
    """Another error can be cut to the same text. The rows stay, and an echo and its message still count once.

    A report's whole error, by its digest under full, tells the step also at a Stop
    that cut its own.
    """
    cut = "503 unavailable [TRUNCATED]"
    whole = {"error": "503 unavailable"}
    for name, report, stop, times in (
        ("nothing is cut", whole, whole, (500, 500)),
        ("each text is cut", {"error": cut}, {"error": cut}, (None, None)),
        ("the report names it", {**whole, "truncatedFields": ["error"]}, whole, (None, None)),
        ("the report names it, the old way", {**whole, "truncated_fields": "error"}, whole, (None, None)),
        ("the report has a flag", {**whole, "errorTruncated": True}, whole, (None, None)),
        ("the report names another field", {**whole, "truncatedFields": ["lastUserInput"]}, whole, (500, 500)),
        ("the Stop's text is cut", whole, {"error": cut}, (500, None)),
        ("the Stop names it", whole, {**whole, "truncatedFields": ["error"]}, (500, None)),
        ("the Stop has a flag", whole, {**whole, "errorTruncated": True}, (500, None)),
        ("the Stop cut a field", whole, {**whole, "finalModelOutputTruncated": True}, (500, None)),
    ):
      for privacy, at_stop in zip(("full", "metadata_only"), times):
        for at_report in (True, False):
          with self.subTest(name, privacy=privacy, at_report=at_report):
            c = self.conv(privacy)
            c.user(0, "Q1")
            c.pre(1_000, 0, n=1)
            for index in (1, 2):
              if index == (2 if at_report else 1):
                c.post(1_500, 0, n=1, **report)
              self._failure(c, index, self._KINDS[index - 1], str(report["error"]))
            c.stop(1_600, **stop)
            # The report's hook has the whole error, whatever the Stop's is.
            want = times[0] if at_report else at_stop
            steps = [ms for _, writer, _, ms in c.llm() if writer == "step"]
            self.assertEqual(steps, [want, None])
            if privacy == "full":
              self.assertEqual(c.view(), [("ERROR", want)])

  def test_step_that_names_no_error_has_no_time(self) -> None:
    """A label alone can be of any failure, whichever hook reads it."""
    for text in ("API Error:", "Error:"):
      for privacy in ("full", "metadata_only"):
        for at_report in (True, False):
          with self.subTest(text=text, privacy=privacy, at_report=at_report):
            c = self.conv(privacy)
            c.user(0, "Q1")
            c.pre(1_000, 0, n=1)
            if at_report:
              c.reply(1, text)
            c.post(1_500, 0, n=1, error="503 unavailable")
            if not at_report:
              c.reply(1, text)
            c.stop(1_600, error="503 unavailable")
            self.assertEqual({ms for _, _, _, ms in c.llm()}, {None})

  def test_second_failed_step_after_an_echo_leaves_both_and_the_next_call_untimed(self) -> None:
    """Only an ERROR_MESSAGE repeats an echo. A failed planner step is of another attempt, maybe one without hooks."""
    for kind, want in (("message", [500, None, 400]), ("planner step", [None, None, None])):
      for privacy in ("full", "metadata_only"):
        with self.subTest(kind=kind, privacy=privacy):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          self._failure(c, 1, "echo", "503 unavailable")
          self._failure(c, 2, kind, "503 unavailable")
          c.post(1_500, 0, n=1, error="503 unavailable")
          c.pre(2_000, 1, n=3)
          c.reply(3, "Fine.")
          c.post(2_400, 1, "Fine.", n=3)
          c.stop(2_500)
          self.assertEqual([ms for _, writer, _, ms in c.llm() if writer == "step"], want)
    # A row that is written is not corrected.
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0, n=1)
    self._failure(c, 1, "echo", "503 unavailable")
    c.post(1_500, 0, n=1, error="503 unavailable")
    self._failure(c, 2, "planner step", "503 unavailable")
    c.stop(1_600, error="503 unavailable")
    self.assertEqual(self._times(c), [("ERROR", "step", 500), ("ERROR", "step", None)])

  def test_stop_with_another_error_than_the_report_is_only_noticed_under_full(self) -> None:
    """A known limit: under metadata_only the state keeps nothing of the report's error."""
    for privacy, want in (("full", None), ("metadata_only", 500)):
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.post(1_500, 0, n=1, error="429 rate limit")
        self._failure(c, 1, "message", "503 unavailable")
        c.stop(1_600, error="503 unavailable")
        self.assertEqual([ms for _, writer, _, ms in c.llm() if writer == "step"], [want])

  def test_reply_of_the_call_after_a_failed_one_needs_its_own_text(self) -> None:
    """A late step of the failed call can stand where that reply belongs, and only a text tells them apart."""
    for privacy in ("full", "metadata_only"):
      for text in ("Fine.", None):
        for at_report in (True, False):
          with self.subTest(privacy=privacy, text=text, at_report=at_report):
            c = self.conv(privacy)
            c.user(0, "Q1")
            c.pre(1_000, 0, n=1)
            self._failure(c, 1, "message", "boom")
            c.post(1_300, 0, n=1, error="boom")
            c.pre(2_000, 1, n=2)
            if at_report:
              c.reply(2, "Fine.")
            c.post(2_400, 1, text, n=2)
            if not at_report:
              c.reply(2, "Fine.")
            c.stop(2_500)
            # Nothing of the reported text is saved under metadata_only.
            want = 400 if text and (at_report or privacy == "full") else None
            self.assertEqual([(kind, ms) for kind, writer, _, ms in c.llm() if writer == "step"], [("ERROR", 300), ("RESPONSE", want)])

  def test_retry_of_a_call_that_wrote_no_step(self) -> None:
    """Both start at one step. A reply that the retry reports is its own, but a second error can be the first one's."""
    for privacy in ("full", "metadata_only"):
      for retry, want in ((("Fine.", None), 400), ((None, None), None), ((None, "boom"), None), ((None, "bang"), None)):
        text, error = retry
        with self.subTest(privacy=privacy, retry=retry):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          c.post(1_300, 0, n=1, error="boom")
          c.pre(2_000, 0, n=1)
          if error:
            self._failure(c, 1, "message", error)
          else:
            c.reply(1, "Fine.")
          c.post(2_400, 0, text, n=1, **({"error": error} if error else {}))
          c.stop(2_500)
          self.assertEqual(self._times(c), [("ERROR" if error else "RESPONSE", "step", want)])

  def test_message_after_an_echo_is_not_the_next_failure(self) -> None:
    """Two calls fail alike. The first one's message can come in the second one's part of the transcript."""
    for kind, want in (("message", None), ("echo", 400)):
      with self.subTest(kind=kind):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        self._failure(c, 1, "echo", "boom")
        c.post(1_300, 0, n=1, error="boom")
        c.pre(2_000, 1, n=2)
        self._failure(c, 2, kind, "boom")
        c.post(2_400, 1, n=2, error="boom")
        c.stop(2_500, error="boom")
        self.assertEqual(self._times(c), [("ERROR", "step", 300), ("ERROR", "step", want)])

  def test_error_row_never_has_the_time_of_a_reply(self) -> None:
    """Nor the other way round, whatever else the rows say."""
    for failed in (True, False):
      call = {"ms": 300, "c": 0, **({"failed": True} if failed else {})}
      for event_type in ("LLM_RESPONSE", "LLM_ERROR"):
        with self.subTest(failed=failed, event_type=event_type):
          fits = failed == (event_type == "LLM_ERROR")
          self.assertEqual(llm_timing.row_latency({1: call}, {"step_index": 1, "call_index": 0}, event_type), {"total_ms": 300} if fits else None)

  def test_state_keeps_a_digest_of_the_error_only_under_full(self) -> None:
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.post(1_300, 0, n=1, error="a synthetic private failure")
        call = c.state()["llm_timing"]["calls"][-1]
        self.assertEqual((call["failed"], call["ms"]), (True, 300))
        self.assertEqual((len(call.get("error", "")), call.get("unsaved", False)), (16, False) if privacy == "full" else (0, True))
        self.assertNotIn("synthetic", json.dumps(c.state()["llm_timing"]))


class TestLatencyOfTranscriptSteps(_LatencyTestCase):
  """A step has a latency only when it is known to be the timed call's reply."""

  def test_textless_report_times_no_step_of_the_retry_after_it(self) -> None:
    """A silent failed attempt and its retry start at the same step index, so that step is the retry's."""
    for text in (None, "Hello"):
      with self.subTest(text=text):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.post(1_200, 0, n=1)
        c.pre(1_500, 0, n=1)
        c.post(2_200, 0, text, n=1)
        c.reply(1, "Hello")
        c.stop(2_300)
        self.assertEqual(c.llm(), [*([] if text is None else [("RESPONSE", "hook", "Hello", None)]), ("RESPONSE", "step", "Hello", None)])

  def test_textless_report_times_no_step_when_another_report_names_it_too(self) -> None:
    """The retry's start is lost, and its report names the same first step."""
    for text in (None, "Hello"):
      with self.subTest(text=text):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.post(1_200, 0, n=1)
        c.post(2_200, 0, text, n=1)
        c.reply(1, "Hello")
        c.stop(2_300)
        self.assertEqual([ms for *_, ms in c.llm()], [None] if text is None else [None, None])

  def test_textless_report_times_no_step_that_comes_while_the_retry_runs(self) -> None:
    """The step can be the retry's, whose own report never comes."""
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0, n=1)
    c.post(1_200, 0, n=1)
    c.pre(1_500, 0, n=1)
    c.reply(1, "Hello", tool_calls=_RUN)
    c.tool(2_000, 2_100, 2)
    c.stop(2_300)
    self.assertEqual(c.llm(), [("RESPONSE", "step", "Hello", None)])

  def test_first_step_that_two_running_attempts_share_is_not_timed(self) -> None:
    """The first attempt never reports, and its reply can be the step that the retry's textless report names."""
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0, n=1)
    c.pre(2_500, 0, n=1, model=FLASH)
    c.reply(1, "Hello")
    c.post(3_000, 0, n=1, model=FLASH)
    c.stop(3_100)
    self.assertEqual(c.llm(), [("RESPONSE", "step", "Hello", None)])

  def test_textless_report_times_no_step_after_the_stop(self) -> None:
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0, n=1)
    c.post(1_300, 0, n=1)
    c.stop(1_400)
    c.reply(1, "Hi", tool_calls=_RUN)
    c.user(2, "Q2")
    c.pre(5_000, 0, user="Q2", n=3)
    self.assertEqual(c.llm(), [("RESPONSE", "step", "Hi", None)])
    self.assertEqual([call for call in c.state()["llm_timing"]["calls"] if "ms" in call], [])

  def test_reply_that_repeats_an_earlier_one_is_told_from_it_by_its_index_alone(self) -> None:
    for named in (True, False):
      for first_late in (False, True):
        with self.subTest(named=named, first_late=first_late):
          c = self.conv()
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1 if named else None)
          if not first_late:
            c.reply(1, "OK")
          c.post(1_300, 0, "OK", n=1 if named else None)
          c.pre(2_000, 1, n=2 if named else None)
          c.reply(1 if first_late else 2, "OK")
          c.post(2_400, 1, "OK", n=2 if named else None)
          # Once the next call began, a late step has no time.
          want = [None] if first_late else [300, 400]
          self.assertEqual([ms for _, writer, _, ms in c.llm() if writer == "step"], want if named else [None] * len(want))

  def test_planner_step_that_failed_has_a_latency_only_if_the_report_gives_its_error(self) -> None:
    """A report without an error can be of a retry, after a report that was lost."""
    for error, want in (("rate limit", 300), ("another limit", None), (None, None)):
      for at_report in (True, False):
        with self.subTest(error=error, at_report=at_report):
          c = self.conv()
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          if at_report:
            c.step(1, "PLANNER_RESPONSE", content="", status="ERROR", error="rate limit")
          c.post(1_300, 0, n=1, **({"error": error} if error else {}))
          if not at_report:
            c.step(1, "PLANNER_RESPONSE", content="", status="ERROR", error="rate limit")
          c.stop(1_400)
          self.assertEqual([(kind, ms) for kind, writer, _, ms in c.llm() if writer == "step"], [("ERROR", want)])

  def test_step_of_another_call_model_or_text_has_no_latency(self) -> None:
    for name, step in (
        ("call", {"call_index": 1}),
        ("model", {"model": FLASH}),
        ("text", {"content": "Other"}),
        ("thinking", {"content": "", "thinking": "Hi"}),
    ):
      with self.subTest(other=name):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.step(1, "PLANNER_RESPONSE", **{"content": "Hi", **step})
        c.post(1_300, 0, "Hi", n=1)
        self.assertEqual([ms for _, writer, _, ms in c.llm() if writer == "step"], [None])

  def test_step_before_the_calls_first_step_has_no_latency(self) -> None:
    """Both of the earlier call's hooks are lost, and it gave the same reply."""
    c = self.conv()
    c.user(0, "Q1")
    c.pre(3_000, 1, n=2)
    c.reply(1, "OK")
    c.post(4_100, 1, "OK", n=2)
    self.assertEqual([ms for _, writer, _, ms in c.llm() if writer == "step"], [None])

  def test_reply_text_that_two_steps_have_times_neither(self) -> None:
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0)
    c.reply(1, "OK")
    c.reply(2, "OK")
    c.post(1_300, 0, "OK")
    self.assertEqual([ms for _, writer, _, ms in c.llm() if writer == "step"], [None, None])

  def test_textless_report_without_a_step_index_times_no_step(self) -> None:
    """The next step can be a later call's."""
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0)
    c.post(1_300, 0)
    c.fire("pretool", 1_400, toolCall={"id": "t", "name": "run_command", "args": {}})
    c.step(2, "RUN_COMMAND", content="ok")
    c.reply(3, "Later")
    c.fire("posttool", 2_000, toolCall={"id": "t", "name": "run_command"}, result="ok")
    c.stop(2_100)
    self.assertEqual(c.llm(), [("RESPONSE", "step", "Later", None)])

  def test_textless_report_without_a_step_index_times_the_first_step_of_its_call_alone(self) -> None:
    """Without the first index too, nothing tells whose the step is, however plain the turn."""
    for n, want in ((1, 300), (None, None)):
      for privacy in ("full", "metadata_only"):
        with self.subTest(n=n, privacy=privacy):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=n)
          c.post(1_300, 0, n=n)
          c.reply(1, "Hi")
          c.stop(1_400)
          self.assertEqual([(kind, writer, ms) for kind, writer, _, ms in c.llm()], [("RESPONSE", "step", want)])

  def test_cut_step_at_the_calls_first_index_has_no_latency(self) -> None:
    """A text that is cut short can no longer be told from another one. Live hooks give none.

    A report without a text times no reply, so only the Stop can time the step, and only a whole one.
    """
    for text, late, cut, want in (
        (None, True, False, 300),
        (None, True, True, None),
        (None, False, True, None),
        ("A long reply", True, True, None),
        ("A long reply", False, True, None),
    ):
      with self.subTest(text=text, late=late, cut=cut):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        step = {"truncated_fields": ["content"]} if cut else {}
        if not late:
          c.reply(1, "A long rep", **step)
        c.post(1_300, 0, text, n=1)
        if late:
          c.reply(1, "A long rep", **step)
        c.stop(1_400)
        self.assertEqual([ms for _, writer, _, ms in c.llm() if writer == "step"], [want])

  def test_steps_of_a_rewritten_transcript_have_no_latency(self) -> None:
    """The step indexes that the hooks named are the old file's."""
    for text in (None, "Hi"):
      for rewritten_late in (False, True):
        with self.subTest(text=text, rewritten_late=rewritten_late):
          c = self.conv()
          c.user(0, "Q1")
          c.reply(1, "An old reply that makes the file longer than the new one", tool_calls=_RUN)
          c.pre(1_000, 0, n=2)
          if rewritten_late:
            c.post(1_300, 0, text, n=2)
          c.tx.write_text("", encoding="utf-8")
          c.user(0, "Q1")
          c.reply(2, "Hi")
          if not rewritten_late:
            c.post(1_300, 0, text, n=2)
          c.stop(1_400)
          self.assertEqual([ms for _, writer, got, ms in c.llm() if (writer, got) == ("step", "Hi")], [None])

  def test_a_line_left_out_before_a_held_transcript_is_replaced_still_counts(self) -> None:
    """A line left out of a held turn's transcript counts, also once that is replaced.

    The read stops when another file takes the place of a transcript a held
    turn ran in, and returns the steps it read before. The call they belong to
    may lack the line left out, so its time is not known. A read that left out
    no line leaves nothing in doubt.
    """
    real_read = transcript.iter_transcript_steps

    def step(index: int) -> str:
      return json.dumps({"step_index": index, "type": "PLANNER_RESPONSE", "status": "DONE", "content": f"reply {index}"}) + "\n"

    for left_out in (True, False):
      with self.subTest(left_out=left_out):
        tx = self.root / f"held-{left_out}.jsonl"
        tx.write_bytes(step(0).encode("utf-8"))
        st: dict[str, object] = {}
        how = {"state_mod": state, "transcript_mod": transcript, "drain_all": True}
        read = hook_entrypoint._tail_transcript_into_state(st, str(tx), str(self.root), **how)
        self.assertEqual([s["step_index"] for s in read], [0])
        st["skip_transcript_hashes"] = [state.path_hash(str(tx))]
        st["llm_timing"] = {"gap": False}
        first_part = ("{not a step}\n" if left_out else "") + step(1)
        with tx.open("ab") as fh:
          fh.write((first_part + step(2)).encode("utf-8"))
        reads: list[int] = []

        def replaced_after_a_part(path: object, offset: int = 0, max_bytes: int = 262_144, **kwargs: object) -> object:
          if reads:
            return real_read(path, offset, max_bytes, **kwargs)
          reads.append(offset)
          part = real_read(path, offset, len(first_part.encode("utf-8")), **kwargs)
          other = tx.with_name(f"other-{left_out}.jsonl")
          other.write_bytes((step(0) + step(1)).encode("utf-8"))
          other.replace(tx)
          return part

        with mock.patch.object(transcript, "iter_transcript_steps", replaced_after_a_part):
          read = hook_entrypoint._tail_transcript_into_state(st, str(tx), str(self.root), **how)
        self.assertEqual([s["step_index"] for s in read], [1])
        self.assertIs(st.get("_active_cursor_reset"), True)
        self.assertIs(st["llm_timing"]["gap"], left_out)


class TestLatencyIsLeftOutInDoubt(_LatencyTestCase):
  """A call whose reply, start or end is not certain has no latency, while the calls around it keep theirs."""

  def _times(self, c: _Conversation) -> list[tuple[object, object]]:
    """Returns (writer or step index, ms) of each LLM_RESPONSE row."""
    out: list[tuple[object, object]] = []
    for row in c.rows:
      if row["event_type"] == "LLM_RESPONSE":
        attributes = json.loads(str(row["attributes"]))
        out.append((attributes.get("source") if attributes.get("source") == "hook" else attributes.get("step_index"), _total_ms(row)))
    return out

  def test_ordinary_turn_has_all_its_latencies(self) -> None:
    """The call after a tool, with its steps at once or late, if the hooks name `initialNumSteps`. The reply that asks for the tool has none."""
    for privacy in ("full", "metadata_only"):
      for late in (False, True):
        for named in (False, True):
          for texts in ((None, None), ("Run", "Passed")):
            if texts[0] is None and not named:
              continue
            with self.subTest(privacy=privacy, late=late, named=named, texts=texts):
              c = self.conv(privacy)
              c.user(0, "Q1")
              c.pre(1_000, 0, n=1 if named else None)
              if not late:
                c.reply(1, "Run", tool_calls=_RUN)
              c.post(1_300, 0, texts[0], n=1 if named else None)
              c.fire("pretool", 1_400, toolCall={"id": "t", "name": "run_command", "args": {}}, stepIdx=2)
              if not late:
                c.step(2, "RUN_COMMAND", content="ok")
              c.fire("posttool", 2_000, toolCall={"id": "t", "name": "run_command"}, result="ok", stepIdx=2)
              c.pre(2_100, 1, n=3 if named else None)
              if late:
                c.reply(1, "Run", tool_calls=_RUN)
                c.step(2, "RUN_COMMAND", content="ok")
              else:
                c.reply(3, "Passed")
              c.post(2_600, 1, texts[1], n=3 if named else None)
              if late:
                c.reply(3, "Passed")
              c.stop(2_700)
              hook_rows = [("hook", None)] * 2 if late and texts[0] else []
              # Under metadata_only nothing is left of a reported text to compare a late step with.
              lost = late and privacy == "metadata_only" and texts[1]
              want = [None, 500 if named and not lost else None]
              self.assertCountEqual(self._times(c), [*hook_rows, *zip((1, 3), want)])
              timed = [ms for ms in want if ms is not None]
              self.assertEqual([ms for _, ms in c.view() if ms is not None], timed)
              self.assertEqual([ms for ms in c.query3() if ms is not None], timed)

  def test_step_that_a_report_names_is_the_only_one_it_can_time(self) -> None:
    for privacy in ("full", "metadata_only"):
      for first, second in ((1, 2), (None, None)):
        with self.subTest(privacy=privacy, named=first is not None):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=first)
          c.post(1_500, 0, "OK", n=first, stepIdx=1, modelThinking="Reading the log")
          c.pre(1_750, 1, n=second)
          c.reply(1, "OK")
          # Step 1 has this call's text too, but the report names step 2.
          c.post(2_200, 1, "OK", n=second, stepIdx=2, modelThinking="Finished the task")
          c.reply(2, "OK")
          c.stop(2_400)
          # Step 1 came after the next call began.
          want = (None, 450 if first and privacy == "full" else None)
          self.assertEqual(self._times(c), [("hook", None), (1, want[0]), ("hook", None), (2, want[1])])
          self.assertEqual(c.view(), [("RESPONSE", ms) for ms in want])

          # The named step never comes.
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=first)
          c.reply(1, "OK")
          c.post(1_500, 0, "OK", n=first, stepIdx=2)
          c.stop(1_600)
          self.assertEqual([ms for _, ms in self._times(c)], [None] * len(self._times(c)))

  def test_cut_text_beside_a_reported_one_leaves_the_step_without_a_latency(self) -> None:
    """The state only has hashes of whole texts, so what is left of a cut one agrees with nothing."""
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy, case="failed attempt's step"):
        c = self.conv(privacy)
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.post(1_300, 0, n=1, error="boom")
        c.pre(1_700, 0, n=2)
        c.reply(2, "Partial ans...[TRUNCATED]", truncated_fields=["content"])
        c.post(2_400, 0, "Success", n=2)
        c.reply(3, "Success")
        c.stop(2_500)
        self.assertEqual(self._times(c), [(2, None), (3, None)])
      for name, report, step, want in (
          ("same start", {"text": "A long reply"}, {"content": "A long rep...[TRUNCATED]"}, None),
          ("same start, cut without a marker", {"text": "A long reply"}, {"content": "A long rep...", "truncated_fields": ["content"]}, None),
          ("nothing cut", {"text": "A long reply", "modelThinking": "First this"}, {"content": "A long reply", "thinking": "First this"}, 300),
          ("other thinking", {"text": "Hi", "modelThinking": "First this"}, {"content": "Hi", "thinking": "Then that, too"}, None),
          # A report without a text times no reply, and the Stop reads no new step.
          ("no text reported, step cut", {"text": None}, {"content": "A long rep...[TRUNCATED]"}, None),
          ("other start", {"text": "A long reply"}, {"content": "Another...[TRUNCATED]"}, None),
          ("same text, thinking cut", {"text": "Hi", "modelThinking": "First this"}, {"content": "Hi", "thinking": "First...[TRUNCATED]"}, None),
          ("same text, other thinking", {"text": "Hi", "modelThinking": "First this"}, {"content": "Hi", "thinking": "Then...[TRUNCATED]"}, None),
          ("report cut", {"text": "A long", "modelOutputTruncated": True}, {"content": "A long reply"}, None),
          ("both cut", {"text": "A lo", "modelOutputTruncated": True}, {"content": "A long rep...[TRUNCATED]"}, None),
          ("both cut, other start", {"text": "An", "modelOutputTruncated": True}, {"content": "A long rep...[TRUNCATED]"}, None),
          ("report cut, other start", {"text": "Another", "modelOutputTruncated": True}, {"content": "A long reply"}, None),
      ):
        with self.subTest(privacy=privacy, case=name):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          c.step(1, "PLANNER_RESPONSE", **step)
          c.post(1_300, 0, report["text"], n=1, **{k: v for k, v in report.items() if k != "text"})
          c.stop(1_400)
          self.assertIn((1, want), self._times(c))

  def test_step_that_an_earlier_attempt_can_have_written_needs_its_own_text(self) -> None:
    """After a failed or silent attempt, an index, a size, or the start of a text does not tell whose step it is."""
    for privacy in ("full", "metadata_only"):
      for name, report, step, late in (
          ("no text", None, {"content": "Alpha"}, False),
          ("no text, late", None, {"content": "Alpha"}, True),
          ("same size, late", "Bravo", {"content": "Alpha"}, True),
          ("same start", "Success", {"content": "S...[TRUNCATED]"}, False),
          ("nothing but a cut", "Success", {"content": "...[TRUNCATED]"}, False),
      ):
        for named in (False, True):
          with self.subTest(privacy=privacy, case=name, named=named):
            c = self.conv(privacy)
            c.user(0, "Q1")
            c.pre(1_000, 0, n=1 if named else None)
            c.post(1_300, 0, n=1 if named else None, error="boom")
            c.pre(1_700, 0, n=2 if named else None)
            if named:
              c.error(1, "boom")
            if not late:
              c.step(2, "PLANNER_RESPONSE", **step)
            c.post(2_400, 0, report, n=2 if named else None)
            if late:
              c.step(2, "PLANNER_RESPONSE", **step)
            c.stop(2_500)
            self.assertIn((2, None), self._times(c))
            self.assertNotIn(700, [ms for _, ms in c.view()][-1:])

  def test_silent_attempts_at_one_first_step_time_no_step(self) -> None:
    """No report has text, so the step can be any attempt's."""
    for name, hooks in (
        ("two models", (("pre", {}), ("post", {}), ("pre", {"model": FLASH}), ("post", {"model": FLASH}))),
        ("a third attempt whose start is lost", (("pre", {}), ("post", {}), ("pre", {}), ("post", {}), ("post", {"text": "Hello"}))),
        ("the next call starts before the retry's report", (("pre", {}), ("post", {}), ("pre", {"call": 1}), ("pre", {"call": 2, "n": 2}), ("post", {"call": 2, "n": 2}))),
    ):
      with self.subTest(case=name):
        c = self.conv()
        c.user(0, "Q1")
        for i, (hook, named) in enumerate(hooks):
          if i == len(hooks) - 1:
            c.reply(1, "Hello")
          getattr(c, hook)(1_000 + 300 * i, **{"call": 0, "n": 1, **named})
        c.stop(4_000)
        self.assertEqual([ms for _, ms in self._times(c)], [None])

  def test_late_step_is_matched_by_what_the_state_keeps_of_the_report(self) -> None:
    """Its text and its thinking have to be the reported ones, and nothing may be missing before it. Sizes, all that metadata_only keeps, tell nothing."""
    for name, at, step, want in (
        ("same", 1, {"content": "Hi", "thinking": "First this"}, 300),
        ("thinking left out", 1, {"content": "Hi"}, 300),
        ("other thinking", 1, {"content": "Hi", "thinking": "Then that, too"}, None),
        ("cut text", 1, {"content": "H...[TRUNCATED]", "thinking": "First this"}, None),
        ("a step is missing", 2, {"content": "Hi", "thinking": "First this"}, None),
    ):
      for privacy in ("full", "metadata_only"):
        with self.subTest(case=name, privacy=privacy):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          c.post(1_300, 0, "Hi", n=1, modelThinking="First this")
          c.step(at, "PLANNER_RESPONSE", **step)
          c.stop(1_400)
          self.assertEqual(self._times(c), [("hook", None), (at, want if privacy == "full" else None)])

  def test_notes_before_a_reply_are_no_steps_of_a_call(self) -> None:
    for text in ("Hi", None):
      for kind, want in (("EPHEMERAL_MESSAGE", 300), ("SYSTEM_MESSAGE", 300), ("CHECKPOINT", 300), ("RUN_COMMAND", None), ("ERROR_MESSAGE", None)):
        with self.subTest(text=text, kind=kind):
          c = self.conv()
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          c.step(1, kind, content="note")
          if text:
            c.reply(2, "Hi")
          c.post(1_300, 0, text, n=1)
          if not text:
            # A report without a text times no reply, but the Stop can.
            c.reply(2, "Hi")
          c.stop(1_400)
          self.assertEqual(self._times(c), [(2, want)])

  def test_reply_followed_by_a_retry_that_no_hook_shows_has_no_latency(self) -> None:
    """The report can be the retry's, and nor is any later step of the turn certain."""
    for late in (False, True):
      with self.subTest(late=late):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.post(5_500, 0, n=1)
        if late:
          c.pre(5_600, 1, n=4)
        c.reply(1, "Hel")
        c.error(2, "stream reset")
        c.reply(3, "Hello")
        if not late:
          c.pre(5_600, 1, n=4)
        c.reply(4, "Next")
        c.post(5_900, 1, n=4)
        c.stop(6_000)
        self.assertEqual(self._times(c), [(1, None), (3, None), (4, None)])

  def test_step_of_the_next_call_or_turn_is_no_earlier_calls(self) -> None:
    """A prompt ends a turn's steps, and a call whose own reply is missing leaves the next step in doubt."""
    for first, tool, third, want in ((True, False, False, 500), (False, False, False, None), (False, True, False, None), (False, True, True, None)):
      c = self.conv()
      c.user(0, "Q1")
      c.pre(1_000, 0, n=1)
      c.post(1_300, 0, n=1)
      c.pre(1_400, 1, n=2)
      if tool:
        c.tool(1_500, 1_600)
      if third:
        c.post(1_900, 1, n=2)
        c.pre(2_000, 2, n=4)
      if first:
        c.reply(1, "First")
      else:
        c.step(1, "EPHEMERAL_MESSAGE", content="note")
      c.reply(2, "Second")
      if not third:
        c.post(1_900, 1, "Second", n=2)
      c.stop(2_100)
      with self.subTest(first=first, tool=tool, third=third):
        self.assertEqual(self._times(c), [*([(1, None)] if first else []), (2, want)])

    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0, n=1)
    c.user(1, "Q2")
    c.reply(2, "Hi")
    c.post(1_300, 0, n=1)
    c.stop(1_400)
    self.assertEqual(self._times(c), [(2, None)])

    for named in (True, False):
      c = self.conv()
      c.user(0, "Q1")
      for i, text in enumerate(("One", "Two")):
        c.pre(1_000 * i + 1_000, i, n=i + 1 if named else None)
        c.post(1_000 * i + 1_300, i, text, n=i + 1 if named else None)
      c.reply(1, "One")
      c.user(2, "Q2")
      c.reply(3, "Two")
      c.stop(3_000)
      with self.subTest(named=named):
        self.assertEqual(self._times(c), [("hook", None)] * 2 + [(1, None), (3, None)])

  def test_late_step_of_a_call_that_named_none_is_not_told_once_a_later_call_names_one(self) -> None:
    """Nor is the later call's own step, as the first call's part of the transcript has no known begin."""
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0)
    c.post(1_300, 0, "One")
    c.pre(2_000, 1, n=2)
    c.reply(1, "One")
    c.reply(2, "Two")
    c.post(2_500, 1, "Two", n=2)
    self.assertEqual(self._times(c), [("hook", None), (1, None), (2, None)])

  def test_prompt_that_waits_behind_a_reply_does_not_cost_the_reply_its_latency(self) -> None:
    for text, n, late, want in (("Hi", 1, False, 300), ("Hi", None, False, None), (None, 1, True, 300), (None, 1, False, 300), ("", 1, False, None)):
      with self.subTest(text=text, n=n, late=late):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, 0, n=n)
        if not late:
          c.reply(1, "Hi")
          c.user(2, "Q2")
        c.post(1_300, 0, text, n=n)
        if late:
          c.reply(1, "Hi")
          c.user(2, "Q2")
          c.stop(1_400)
        self.assertEqual(self._times(c), [(1, want)])

  def test_late_step_after_its_turn_ended_has_no_latency(self) -> None:
    for stop in (True, False):
      with self.subTest(stop=stop):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.post(1_300, 0, "First", n=1)
        if stop:
          c.stop(1_400)
        c.pre(2_000, 0, user="Q2", n=3)
        c.reply(1, "First")
        c.user(2, "Q2")
        c.reply(3, "Second")
        c.post(2_500, 0, "Second", n=3)
        self.assertEqual(self._times(c), [("hook", None), (1, None), (3, 500)])

  def test_size_alone_tells_no_step_while_one_of_the_turn_before_can_come(self) -> None:
    """The step that comes late in turn 2 is a partial reply of turn 1, and has the size of turn 2's reply."""
    for case in ("no step yet", "a tool ran", "a step that does not fit", "a step without an index"):
      with self.subTest(case=case):
        c = self.conv("metadata_only")
        c.pre(1_000, 0)
        if case == "a tool ran":
          c.tool(1_100, 1_200)
        if case == "a step that does not fit":
          c.reply(1, "H")
        if case == "a step without an index":
          with c.tx.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"type": "PLANNER_RESPONSE", "status": "DONE", "content": "H"}) + "\n")
        c.post(1_300, 0, "Hello")
        c.stop(1_400)
        before = len(c.rows)
        c.pre(2_000, 0, user="Q2")
        c.post(2_500, 0, "abc")
        c.reply(2, "Hel")
        c.stop(2_600, 2)
        self.assertEqual([_total_ms(r) for r in c.rows[before:] if r["event_type"] == "LLM_RESPONSE"], [None, None])

  def test_cut_text_alone_tells_no_step(self) -> None:
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0)
    c.step(1, "PLANNER_RESPONSE", content="A lo...[TRUNCATED]")
    c.post(1_300, 0, "A long reply")
    c.stop(1_400)
    self.assertIn((1, None), self._times(c))
    self.assertNotIn(300, [ms for _, ms in self._times(c)])

  def test_late_report_of_a_cancelled_call_leaves_its_own_turn_and_the_next_one_in_doubt(self) -> None:
    """The turn in which it comes has a report too many, whose reply can still come in the next turn."""
    for named in (True, False):
      with self.subTest(named=named):
        n = lambda i: i if named else None  # noqa: E731
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, 0, n=n(1))
        c.stop(1_100)
        c.pre(2_000, 0, user="Q2", n=n(2))
        c.post(2_100, 0, "Late", lastUserInput="Q1", n=n(1))
        c.user(1, "Q2")
        c.reply(2, "Mine", at=2_200)
        c.post(2_500, 0, "Mine", lastUserInput="Q2", n=n(2))
        c.stop(2_600, 2)
        for turn, user in ((3, 3), (4, 5)):
          c.user(user, f"Q{turn}")
          c.pre(1_000 * turn, 0, user=f"Q{turn}", n=n(user + 1))
          c.reply(user + 1, "Next", at=1_000 * turn + 100)
          c.post(1_000 * turn + 400, 0, "Next", lastUserInput=f"Q{turn}", n=n(user + 1))
          c.stop(1_000 * turn + 500, turn)
        self.assertEqual(self._times(c), [("hook", None), (2, None), (4, None), (6, 400 if named else None)])

  def test_size_alone_tells_no_step_after_one_that_does_not_fit(self) -> None:
    """The first reply is written cut, and has the size of the second one."""
    c = self.conv("metadata_only")
    c.user(0, "Q1")
    c.pre(1_000, 0)
    c.post(1_300, 0, "Hello")
    c.pre(1_400, 1)
    c.post(1_900, 1, "Yes")
    c.step(1, "PLANNER_RESPONSE", content="Hel")
    c.reply(2, "Yes")
    c.stop(2_000)
    self.assertEqual(self._times(c), [("hook", None), ("hook", None), (1, None), (2, None)])

  def test_size_alone_tells_no_step_after_a_failed_turn(self) -> None:
    """A step can still be the failed call's, however late, unless its index, its `created_at` and its text are the later call's."""
    # Under metadata_only, a late reply of turn 2 would leave turn 3 in doubt too.
    untimed = {2: [None], 3: [None], 4: [None, None]}
    for prompts, named, dated, want in (
        (False, False, False, untimed),
        (True, False, False, untimed),
        (True, False, True, untimed),
        (True, True, False, untimed),
        (True, True, True, {2: [None], 3: [300], 4: [None, None]}),
    ):
      with self.subTest(prompts=prompts, named=named, dated=dated):
        c = self.conv("metadata_only")
        c.pre(1_000, 0, n=0 if named else None)
        c.post(1_300, 0, n=0 if named else None, error="boom")
        c.stop(1_400)
        times: dict[int, list[object]] = {}
        index = -1 if named else 0
        for turn, late in ((2, False), (3, False), (4, True)):
          at = turn * 10_000
          before = len(c.rows)
          if prompts:
            index += 1
            c.user(index, f"Q{turn}")
          index += 1
          c.pre(at, 0, user=f"Q{turn}", n=index if named else None)
          if not late:
            c.reply(index, "x" * turn, at=at + 5 if dated else None)
          c.post(at + 100 * turn, 0, "x" * turn, n=index if named else None)
          if late:
            c.reply(index, "x" * turn, at=at + 5 if dated else None)
          c.stop(at + 900, turn)
          times[turn] = [_total_ms(r) for r in c.rows[before:] if r["event_type"] == "LLM_RESPONSE"]
        self.assertEqual(times, want)

  def test_text_of_an_earlier_untimed_report_tells_no_step(self) -> None:
    """The step can be that report's, whose own step has not come yet, also when the later report names it."""
    for named in (False, True):
      c = self.conv()
      c.user(0, "Q1")
      c.pre(1_000, 0)
      c.tool(1_100, 1_200)
      c.post(1_300, 0, "OK")
      c.pre(2_000, 1)
      c.reply(1, "OK")
      c.post(2_400, 1, "OK", **({"stepIdx": 1} if named else {}))
      c.stop(2_500)
      with self.subTest(named=named):
        self.assertEqual([ms for writer, ms in self._times(c) if writer == 1], [None])

  def test_steps_out_of_order_have_no_latency(self) -> None:
    for text in (None, "Hi"):
      with self.subTest(text=text):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.reply(1, "Hi")
        c.reply(1, "Hi")
        c.post(1_300, 0, text, n=1)
        self.assertEqual({ms for _, ms in self._times(c)}, {None})

  def test_step_without_an_index_has_a_row_and_no_latency(self) -> None:
    for n in (1, None):
      with self.subTest(n=n):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, 0, n=n)
        with c.tx.open("a", encoding="utf-8") as fh:
          fh.write(json.dumps({"type": "PLANNER_RESPONSE", "status": "DONE", "content": "Hi"}) + "\n")
        c.post(1_300, 0, "Hi", n=n)
        c.stop(1_400)
        self.assertIn("Hi", [json.loads(str(r["content"])).get("content") for r in c.rows if r["event_type"] == "LLM_RESPONSE"])
        self.assertEqual({ms for _, ms in self._times(c)}, {None})

  def test_report_that_names_nothing_is_no_calls_for_sure(self) -> None:
    """The report that comes after the next start can be the first call's."""
    c = self.conv()
    c.pre(1_000)
    c.post(1_300)
    c.pre(2_000)
    c.post(2_050, text="First")
    self.assertEqual(self._times(c), [("hook", None)])

    # An execution alone names no step.
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0, executionId="e1")
    c.post(1_300, 0, executionId="e1")
    c.reply(1, "Later")
    c.stop(1_400)
    self.assertEqual(self._times(c), [(1, None)])

  def test_report_of_another_turn_is_not_timed(self) -> None:
    first = {"invocationNum": 0, "executionNum": 2, "executionId": "e2", "initialNumSteps": 1, "modelName": PRO, "lastUserInput": "Q2"}
    for name, other, want in (
        ("the same", {}, 300),
        ("call", {"invocationNum": 1}, None),
        ("call that is not given", {"invocationNum": None}, None),
        ("execution number", {"executionNum": 1}, None),
        ("execution", {"executionId": "e1"}, None),
        ("execution that is not given", {"executionId": None}, None),
        ("first step", {"initialNumSteps": 0}, None),
        ("first step that is not given", {"initialNumSteps": None}, None),
        ("model", {"modelName": FLASH}, None),
        ("prompt", {"lastUserInput": "Q1"}, None),
        ("model that is not given", {"modelName": None}, None),
        ("prompt that is not given", {"lastUserInput": None}, 300),
    ):
      with self.subTest(other=name):
        timing = llm_timing.sanitize({"new": True}, "full")
        llm_timing.session_started(timing, True)
        llm_timing.call_started(timing, llm_timing.identity(first, str), 1_000)
        llm_timing.call_reported(timing, llm_timing.identity({**first, **other}, str), 1_300, {}, failed=False)
        self.assertEqual(timing["calls"][-1].get("ms"), want)

  def test_state_without_times_does_not_know_older_reports(self) -> None:
    """The conversation began before the plugin had this feature, or while it was off."""
    for named in (False, True):
      for steps in (False, True):
        with self.subTest(named=named, steps=steps):
          c = self.conv()
          for i in range(3):
            if i == 1:
              doc = c.state()
              del doc["llm_timing"]
              c.state_path().write_text(json.dumps(doc), encoding="utf-8")
            if steps and not i:
              c.user(0, "Q1")
            c.pre(2_000 * i + 1_000, i, n=i + 1 if named else None)
            if steps:
              c.reply(i + 1, f"Reply {i}", at=2_000 * i + 1_005)
            c.post(2_000 * i + 1_100 + 100 * i, i, f"Reply {i}", n=i + 1 if named else None)
          self.assertEqual(self._times(c), [(1, 100 if named else None), (2, None), (3, 300 if named else None)] if steps else [("hook", None)] * 3)

  def test_report_of_another_execution_number_is_not_timed(self) -> None:
    for privacy in ("full", "metadata_only"):
      for first, second, want in ((1, 2, [("hook", None), (1, None)]), (None, 2, [("hook", None), (1, None)]), (2, None, [(1, 500)])):
        with self.subTest(privacy=privacy, reports=(first, second)):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(20_000, 0, n=1, executionNum=2)
          if second is not None:
            c.post(20_100, 0, "Old", n=1, **({} if first is None else {"executionNum": first}))
          c.reply(1, "New")
          c.post(20_500, 0, "New", n=1, executionNum=2)
          c.stop(20_700, 2)
          self.assertEqual(self._times(c), want)

  def test_old_report_that_comes_again_takes_no_later_start(self) -> None:
    """Also when more calls came since than the state has room for. Only the turn after that is timed again."""
    for privacy in ("full", "metadata_only"):
      for calls in (17, 65):
        for named in (False, True):
          with self.subTest(privacy=privacy, calls=calls, named=named):
            c = self.conv(privacy)
            c.user(0, "Q1")
            for i in range(calls):
              at = 1_000 + 500 * i
              c.pre(at, i, n=i + 1 if named else None)
              c.reply(i + 1, f"Reply number {i}", at=at + 5)
              c.post(at + 200, i, f"Reply number {i}", n=i + 1 if named else None)
            c.stop(100_000)
            c.user(calls + 1, "Q2")
            c.pre(200_000, 0, user="Q2", n=calls + 2 if named else None)
            c.post(200_100, 0, "Reply number 0", n=1 if named else None)
            c.reply(calls + 2, "Fresh", at=200_005)
            c.post(200_400, 0, "Fresh", n=calls + 2 if named else None)
            c.pre(201_000, 1, user="Q2", n=calls + 3 if named else None)
            c.reply(calls + 3, "Next", at=201_005)
            c.post(201_300, 1, "Next", n=calls + 3 if named else None)
            c.stop(201_400, 2)
            c.user(calls + 4, "Q3")
            c.pre(300_000, 0, user="Q3", n=calls + 5 if named else None)
            c.reply(calls + 5, "A third one", at=300_005)
            c.post(300_250, 0, "A third one", n=calls + 5 if named else None)
            c.stop(300_300, 3)
            times = self._times(c)
            self.assertEqual(times[:calls], [(i + 1, 200 if named else None) for i in range(calls)])
            self.assertEqual([t for t in times if t[0] == "hook"], [("hook", None)])
            self.assertEqual(times[-3:], [(calls + 2, None), (calls + 3, None), (calls + 5, 250 if named else None)])

  def test_late_report_of_a_cancelled_turn_takes_no_later_start(self) -> None:
    """The turn between them had another model."""
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        c.pre(1_000, 0)
        c.stop(1_400)
        c.pre(2_000, 0, user="Q2", model=FLASH)
        c.post(2_300, 0, "Flash", model=FLASH)
        c.stop(2_400, 2)
        c.pre(3_000, 0, user="Q3")
        c.post(3_060, 0, "Late")
        c.post(3_500, 0, "Mine")
        c.stop(3_600, 3)
        self.assertEqual(self._times(c), [("hook", None), ("hook", None), ("hook", None)])

  def test_tool_or_error_step_within_a_call_leaves_it_without_a_latency(self) -> None:
    """The hooks of the tool, or of the retry, never came, and only the transcript shows it. The next call is not timed either."""
    for privacy in ("full", "metadata_only"):
      for named in ({}, {"n": 1}, {"stepIdx": 1}):
        with self.subTest(privacy=privacy, between="tool", named=named):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=named.get("n"))
          c.reply(1, "Run", tool_calls=_RUN)
          c.step(2, "RUN_COMMAND", content="ok", duration_ms=4_000)
          c.post(5_600, 0, "Run", **named)
          c.pre(5_700, 1)
          c.reply(3, "Done")
          c.post(6_000, 1, "Done")
          c.stop(6_100)
          self.assertEqual(self._times(c), [(1, None), (3, None)])
      for named in ({}, {"n": 1}, {"stepIdx": 2}):
        for late in (False, True):
          with self.subTest(privacy=privacy, between="error", named=named, late=late):
            c = self.conv(privacy)
            c.user(0, "Q1")
            c.pre(1_000, 0, n=named.get("n"))
            c.error(1, "rate limit", 0)
            if not late:
              c.reply(2, "Success")
            c.post(5_500, 0, "Success", **named)
            if late:
              c.reply(2, "Success")
            c.stop(5_600)
            self.assertEqual(self._times(c), [(2, None)])

  def test_late_steps_that_show_an_unknown_tool_get_no_latency(self) -> None:
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.post(5_600, 0, "Run", n=1)
        c.reply(1, "Run", tool_calls=_RUN)
        c.step(2, "RUN_COMMAND", content="ok", duration_ms=4_000)
        c.stop(5_700)
        self.assertEqual(self._times(c), [("hook", None), (1, None)])
        self.assertEqual((c.view(), c.query3()), ([("RESPONSE", None)], [None]))

  def test_late_step_of_a_failed_attempt_takes_no_time_of_the_retry(self) -> None:
    """Its call number is the retry's, and so is its size, or it has no text but thinking."""
    for privacy in ("full", "metadata_only"):
      for name, report, step in (
          ("same size", {"modelOutput": "Bravo"}, {"content": "Alpha"}),
          ("thinking only", {"modelThinking": "Plan the second attempt"}, {"content": "", "thinking": "First idea"}),
      ):
        with self.subTest(privacy=privacy, case=name):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          c.reply(1, "Run", tool_calls=_RUN)
          c.post(1_200, 0, "Run", n=1)
          c.tool(1_250, 1_400, 2)
          c.pre(1_500, 1, n=3)
          c.post(1_800, 1, n=3, error="boom")
          c.pre(2_000, 1, n=4)
          c.post(2_700, 1, n=4, **report)
          c.step(3, "PLANNER_RESPONSE", call_index=1, **step)
          c.stop(2_800)
          self.assertEqual(self._times(c), [(1, None), ("hook", None), (3, None)])
          self.assertEqual(c.view(), [("RESPONSE", None), ("RESPONSE", None)])

  def test_latency_never_makes_a_row_lose_content(self) -> None:
    """Near the size limit a row is the same as without the feature, and has a latency only if that still fits."""

    def _reply_row(length: int, late: bool, timed: bool) -> dict[str, object]:
      c = self.conv()
      c.env["BQAA_MAX_ROW_BYTES"] = "2048"
      c.user(0, "Q1")
      c.pre(1_000, 0, n=1)
      if not late:
        c.reply(1, "a" * length)
      with mock.patch.object(llm_timing, "call_reported", **({"wraps": llm_timing.call_reported} if timed else {"return_value": None})):
        c.post(1_300, 0, "a" * length, n=1)
      if late:
        c.reply(1, "a" * length)
        c.stop(1_400)
      (row,) = [r for r in c.rows if r["event_type"] == "LLM_RESPONSE" and json.loads(str(r["attributes"])).get("source") != "hook"]
      return {k: v for k, v in row.items() if k not in ("timestamp", "trace_id", "span_id", "parent_span_id")}

    for late in (False, True):
      seen = set()
      for length in range(1_100, 1_400, 10):
        with self.subTest(late=late, length=length):
          row, plain = (_reply_row(length, late, timed) for timed in (True, False))
          self.assertEqual({**row, "latency_ms": None}, plain)
          seen.add((_total_ms(row), plain["is_truncated"]))
      self.assertLessEqual({(300, False), (None, False)}, seen)


class TestLatencyNeedsTheWholeStory(_LatencyTestCase):
  """What the hooks and the transcript leave open costs latencies, and never a row."""

  def _ms(self, c: _Conversation) -> list[tuple[str, object]]:
    """Returns (writer, `total_ms`) of each LLM_RESPONSE row."""
    return [(writer, ms) for kind, writer, _, ms in c.llm() if kind == "RESPONSE"]

  def _ordinary_turn(self, c: _Conversation, step: int, at: int, ms: int, *, named: bool = True) -> None:
    """Adds a turn whose one call takes `ms`, with its prompt at `step`."""
    n = step + 1 if named else None
    c.user(step, f"Q at {at}")
    c.pre(at, 0, user=f"Q at {at}", n=n)
    c.reply(step + 1, f"Answer number {at}", at=at + 5)
    c.post(at + ms, 0, f"Answer number {at}", n=n)
    c.stop(at + ms + 10, at)

  def test_lost_state_gives_an_older_report_no_later_start(self) -> None:
    """The state goes between two turns, and then the first turn's report comes again. The second turn after that is timed."""

    def _delete(c: _Conversation) -> None:
      c.state_path().unlink()

    def _damage(c: _Conversation) -> None:
      c.state_path().write_text("{corrupt", encoding="utf-8")

    def _empty(c: _Conversation) -> None:
      c.state_path().write_text("", encoding="utf-8")

    def _delete_all(c: _Conversation) -> None:
      shutil.rmtree(c.root / "state")

    for privacy in ("full", "metadata_only"):
      for lose in (_delete, _damage, _empty, _delete_all):
        for named in (False, True):
          with self.subTest(privacy=privacy, lose=lose.__name__, named=named):
            c = self.conv(privacy)
            c.fire("start", 800)
            c.user(0, "Q1")
            c.pre(1_000, 0, n=1 if named else None)
            c.reply(1, "Old")
            c.post(1_300, 0, "Old", n=1 if named else None)
            c.stop(1_400)
            lose(c)
            before = len(c.rows)
            c.fire("start", 1_900)
            c.user(2, "Q2")
            c.pre(2_000, 0, user="Q2", n=3 if named else None)
            # An old report may leave its index out.
            c.post(2_060, 0, "Old")
            c.reply(3, "Fresh")
            c.post(2_500, 0, "Fresh", n=3 if named else None)
            c.stop(2_600, 2)
            self.assertEqual(self._ms(c)[0], ("step", 300 if named else None))
            self.assertEqual({ms for _, ms in self._ms(c)[1:]}, {None})
            self.assertGreater(len(c.rows), before)
            # Only a new highest `initialNumSteps` tells later reports from older ones.
            self._ordinary_turn(c, 4, 9_000, 250, named=named)
            self._ordinary_turn(c, 6, 19_000, 350, named=named)
            self.assertEqual(self._ms(c)[-2:], [("step", None), ("step", 350 if named else None)])

  def test_state_lost_within_a_turn_gives_the_next_start_no_time(self) -> None:
    """The whole state directory goes while an attempt runs, and its report comes after the retry's start.

    Nothing on disk tells this from a new conversation, but the first start that
    the new state sees is not call 0, or an earlier prompt had no call.
    """
    for privacy in ("full", "metadata_only"):
      for num, prompts in ((1, 1), (0, 2)):
        with self.subTest(privacy=privacy, num=num, prompts=prompts):
          c = self.conv(privacy)
          for i in range(prompts):
            c.user(i, f"Q{i}")
          c.pre(1_000, num, n=prompts, user=f"Q{prompts - 1}")
          shutil.rmtree(c.root / "state")
          c.pre(4_000, num, n=prompts, user=f"Q{prompts - 1}")
          c.post(4_010, num, "First", n=prompts)
          self.assertEqual(self._ms(c), [("hook", None)])

  def test_late_step_of_a_failed_attempt_takes_no_time_of_the_retry_through_its_hook_row(self) -> None:
    """The retry's text, or its size, agrees with the failed attempt's step as far as either goes."""
    for privacy, failed, report, step in (
        ("full", {"error": "stream reset"}, {"modelThinking": "Check the file"}, {"content": "", "thinking": "Check the file...[TRUNCATED]", "truncated_fields": ["thinking"]}),
        ("full", {"error": "stream reset"}, {"modelOutput": "Check the file"}, {"content": "Check...[TRUNCATED]", "truncated_fields": ["content"]}),
        ("metadata_only", {"error": "stream reset"}, {"modelOutput": "Bravo"}, {"content": "Alpha"}),
        # Only the transcript has the error.
        ("metadata_only", {}, {"modelOutput": "Bravo"}, {"content": "Alpha"}),
        ("full", {}, {"modelOutput": "Bravo"}, {"content": "Alpha"}),
        ("full", {}, {"modelOutput": "Alpha"}, {"content": "Alpha"}),
    ):
      with self.subTest(privacy=privacy, failed=failed, report=report):
        c = self.conv(privacy)
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.reply(1, "Run", 0, tool_calls=_RUN)
        c.post(1_200, 0, "Run", n=1)
        c.tool(1_250, 1_400, 2)
        c.pre(1_500, 1, n=3)
        if not failed:
          c.error(3, "stream reset", 1)
        c.post(1_800, 1, n=3, **failed)
        index = 3 if failed else 4
        c.pre(2_000, 1, n=index)
        c.post(2_700, 1, n=index, **report)
        c.step(index, "PLANNER_RESPONSE", call_index=1, **step)
        c.stop(2_800)
        self.assertEqual(self._ms(c), [("step", None), *([("hook", None)] if failed else []), ("step", None)])
        self.assertEqual([ms for kind, ms in c.view() if kind == "RESPONSE"], [None, None])
        # After two attempts at one index, the retry's own step can still come in the next turn.
        self._ordinary_turn(c, index + 1, 9_000, 250)
        self._ordinary_turn(c, index + 3, 19_000, 350)
        # The same goes for a reply that is not the reported one, or cannot be compared with it.
        in_doubt = failed or privacy == "metadata_only" or report != {"modelOutput": step["content"]}
        self.assertEqual(self._ms(c)[-2:], [("step", None if in_doubt else 250), ("step", 350)])

  def test_failure_that_only_the_transcript_shows_leaves_the_retry_without_a_step(self) -> None:
    """The step at the retry's first index is the failed attempt's: it was made before the retry began."""
    for privacy in ("full", "metadata_only"):
      for text in (None, "Alpha"):
        with self.subTest(privacy=privacy, text=text):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          c.reply(1, "Run", 0, tool_calls=_RUN)
          c.post(1_300, 0, "Run", n=1)
          c.tool(1_350, 1_450, 2)
          c.pre(1_500, 1, n=3)
          c.error(3, "stream reset", 1)
          c.post(1_800, 1, n=3)
          c.pre(2_000, 1, n=4)
          c.reply(4, "Alpha", 1)
          c.post(2_700, 1, text, n=4)
          c.stop(2_800)
          self.assertEqual(self._ms(c), [("step", None), ("step", None)])

  def test_retry_that_only_the_transcript_shows_is_not_hidden_by_a_later_call(self) -> None:
    for privacy in ("full", "metadata_only"):
      for named in (False, True):
        for text in (None, "Hello"):
          with self.subTest(privacy=privacy, named=named, text=text):
            c = self.conv(privacy)
            c.user(0, "Q1")
            c.pre(1_000, 0, n=1)
            c.post(5_500, 0, text, n=1)
            c.pre(5_600, 1, n=4 if named else None)
            c.reply(1, "Hel", 0)
            c.error(2, "stream reset", 0)
            c.reply(3, "Hello", 0)
            c.reply(4, "Next", 1)
            c.post(5_900, 1, "Next", stepIdx=4, n=4 if named else None)
            c.stop(6_000)
            self.assertEqual([r for r in self._ms(c) if r[0] == "step"], [("step", None)] * 3)

  def test_reply_after_a_new_prompt_takes_no_time_of_the_call_before_it(self) -> None:
    for privacy, reply in (("full", "Alpha"), ("metadata_only", "Bravo")):
      for named in (False, True):
        for prompt in ("Q2", "Q1"):
          with self.subTest(privacy=privacy, named=named, prompt=prompt):
            c = self.conv(privacy)
            c.user(0, "Q1")
            c.pre(1_000, 0, n=1 if named else None)
            c.post(1_300, 0, "Alpha", n=1 if named else None)
            c.user(1, prompt)
            c.reply(2, reply, 0)
            c.stop(3_000)
            self.assertEqual(self._ms(c), [("hook", None), ("step", None)])
            self.assertEqual((c.view(), c.query3()), ([("RESPONSE", None)], [None]))

  def test_step_that_the_hook_could_not_read_leaves_the_turn_without_latencies(self) -> None:
    """The call's time can span what was not read, and its reply can come late. The second turn after that is timed again."""

    def _write(c: _Conversation, data: str) -> None:
      with c.tx.open("a", encoding="utf-8") as fh:
        fh.write(data)

    def _tool(size: int) -> dict[str, object]:
      return {"step_index": 2, "type": "RUN_COMMAND", "status": "DONE", "content": "x" * size, "duration_ms": 4_000}

    for privacy in ("full", "metadata_only"):
      for name, gap in (
          ("small tool step", lambda c: _write(c, json.dumps(_tool(100)) + "\n")),
          ("tool step beyond one read", lambda c: _write(c, json.dumps(_tool(300_000)) + "\n")),
          ("tool step that is still being written", lambda c: _write(c, json.dumps(_tool(100)))),
          ("line that is no step", lambda c: _write(c, json.dumps(_tool(100))[:-20] + "\n")),
          ("missing index", lambda c: c.step(3, "RUN_COMMAND", content="ok")),
      ):
        with self.subTest(privacy=privacy, gap=name):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          c.reply(1, "Run", 0, tool_calls=_RUN)
          gap(c)
          c.post(5_600, 0, "Run", n=1)
          _write(c, "\n")
          c.stop(5_700)
          self.assertEqual(self._ms(c), [("step", None)])
          self._ordinary_turn(c, 4 if name == "missing index" else 3, 9_000, 250)
          self._ordinary_turn(c, 6 if name == "missing index" else 5, 19_000, 350)
          self.assertEqual(self._ms(c)[1:], [("step", None), ("step", 350)])

  def test_line_that_is_too_long_to_read_leaves_the_turn_without_latencies(self) -> None:
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0, n=1)
    c.step(1, "RUN_COMMAND", content="x" * 400_000)
    with mock.patch.object(transcript, "_MAX_SINGLE_LINE_BYTES", 300_000):
      c.post(5_600, 0, "Run", n=1)
      c.reply(2, "Run")
      c.stop(5_700)
    self.assertEqual(self._ms(c), [("hook", None), ("step", None)])

  def test_transcript_that_cannot_be_read_leaves_the_call_without_a_latency(self) -> None:
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0, n=1)
    with mock.patch.object(transcript, "iter_transcript_steps", side_effect=OSError("busy")):
      c.post(1_300, 0, "Hi", n=1)
    self.assertEqual(self._ms(c), [("hook", None)])

  def test_long_steps_that_the_stop_reads_in_parts_keep_their_latencies(self) -> None:
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.post(1_300, 0, "Run", n=1)
        c.tool(1_400, 1_500, 2, step=False)
        c.pre(1_600, 1, n=3)
        c.post(2_100, 1, "Done", n=3)
        c.reply(1, "Run", 0, tool_calls=_RUN)
        c.step(2, "RUN_COMMAND", content="x" * 300_000)
        c.reply(3, "Done", 1)
        c.stop(2_200)
        want = 500 if privacy == "full" else None
        self.assertEqual(self._ms(c), [("hook", None), ("hook", None), ("step", None), ("step", want)])
        self.assertEqual(c.view(), [("RESPONSE", None), ("RESPONSE", want)])

  def test_step_of_a_running_call_that_another_report_brings_up_costs_that_call_its_time(self) -> None:
    """The first call's report comes again, and that hook reads the running call's failure."""
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0, n=1)
    c.reply(1, "One")
    c.post(1_300, 0, "One", n=1)
    c.pre(2_000, 1, n=2)
    c.error(2, "stream reset", 1)
    c.post(2_100, 0, "One", n=1)
    c.post(6_000, 1, "Two", n=2)
    self.assertEqual([ms for writer, ms in self._ms(c) if writer == "step"], [300])
    self.assertNotIn(4_000, [ms for _, ms in self._ms(c)])

  def test_same_failure_twice_can_be_two_attempts(self) -> None:
    """The third attempt's start is lost, so its report has no time."""
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0, n=1)
    c.post(1_300, 0, "Error: boom", n=1, error="boom")
    c.pre(1_700, 0, n=1)
    c.post(1_750, 0, "Error: boom", n=1, error="boom")
    c.post(4_200, 0, "Success", n=1)
    self.assertEqual([ms for _, ms in self._ms(c)][-1], None)

  def test_saved_entry_with_a_part_missing_is_dropped_without_an_error(self) -> None:
    for privacy in ("full", "metadata_only"):
      for part in ("n", "reply", "odd", "after_ordinary", "closed", "t"):
        with self.subTest(privacy=privacy, part=part):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          c.post(1_300, 0, "Hi", n=1)
          doc = c.state()
          entry = doc["llm_timing"]["calls"][-1]
          self.assertEqual(entry["ms"], 300)
          del entry[part]
          c.state_path().write_text(json.dumps(doc), encoding="utf-8")
          c.reply(1, "Hi")
          rows = c.stop(1_400)
          self.assertEqual(self._ms(c), [("hook", None), ("step", None)])
          self.assertEqual(list(c.root.rglob("errors.log")), [])
          self.assertEqual([r["event_type"] for r in rows], ["LLM_RESPONSE", "AGENT_RESPONSE", "INVOCATION_COMPLETED"])

  def test_error_in_the_timing_costs_no_row(self) -> None:
    """Every row is as without the error, apart from its latency."""

    def _run(c: _Conversation, **broken: object) -> list[object]:
      c.user(0, "Q1")
      c.pre(1_000, 0, n=1)
      c.reply(1, "Run", 0, tool_calls=_RUN)
      c.post(1_300, 0, "Run", n=1)
      call = {"id": "t", "name": "run_command", "args": {}}
      c.fire("pretool", 1_400, toolCall=call, stepIdx=2, **broken)
      c.step(2, "RUN_COMMAND", content="ok")
      c.fire("posttool", 1_500, toolCall=call, result="ok", stepIdx=2, **broken)
      c.pre(1_600, 1, n=3)
      c.post(2_100, 1, "Late", n=3)
      c.reply(3, "Late", 1)
      c.stop(2_200, **broken)
      kept = ("event_type", "status", "error_message", "content", "attributes", "is_truncated")
      rows = [{k: v for k, v in r.items() if k in kept or (k == "latency_ms" and r["event_type"] != "LLM_RESPONSE")} for r in c.rows]
      return json.loads(json.dumps(rows).replace(str(c.root), ""))

    for privacy in ("full", "metadata_only"):
      plain = self.conv(privacy)
      want = _run(plain)
      self.assertEqual(self._ms(plain), [("step", None), ("hook", None), ("step", 500 if privacy == "full" else None)])
      with self.subTest(privacy=privacy, error="half of a surrogate pair in the prompt"):
        self.assertEqual(_run(self.conv(privacy), lastUserInput="cut \ud83d"), want)
      with self.subTest(privacy=privacy, error="no timing module"), mock.patch.dict(sys.modules, {"llm_timing": None}):
        c = self.conv(privacy)
        self.assertEqual(_run(c), want)
        self.assertEqual({ms for _, ms in self._ms(c)}, {None})
      for name in ("sanitize", "identity", "session_started", "call_started", "tool_began", "tool_ended", "text_hashes", "call_reported", "read_steps", "row_latency", "turn_ended"):
        with self.subTest(privacy=privacy, error=name), mock.patch.object(llm_timing, name, side_effect=RuntimeError("boom")):
          c = self.conv(privacy)
          self.assertEqual(_run(c), want)
          self.assertLessEqual({ms for _, ms in self._ms(c)}, {500, None})


class TestLatencyNeedsAProvenOwner(_LatencyTestCase):
  """Only `initialNumSteps` proves whose a reply is, and only with a transcript that has no other explanation.

  In each of these conversations a time once went to the wrong row.
  """

  def _check(self, c: _Conversation, want: list[tuple[object, object]], view: list[object]) -> None:
    """Compares the (writer or step index, ms) of all replies, and what the view and Sample Query 3 make of them.

    Sample Query 3 leaves out the same hook rows as the view: here each one it drops is replaced by its step.
    """
    rows = [r for r in c.rows if r["event_type"] == "LLM_RESPONSE"]
    names = [json.loads(str(r["attributes"])) for r in rows]
    got = [("hook" if a.get("source") == "hook" else a.get("step_index"), _total_ms(r)) for a, r in zip(names, rows)]
    self.assertEqual(got, want)
    kept = c.view()
    self.assertCountEqual([ms for _, ms in kept], view)
    self.assertCountEqual(c.query3(), [ms for kind, ms in kept if kind == "RESPONSE"])

  def test_call_without_a_first_step_index_can_span_a_tool_that_has_no_hooks(self) -> None:
    """The tool step is there before the call's report, and nothing says which call it belongs to."""
    for privacy in ("full", "metadata_only"):
      for tool in ("RUN_COMMAND", "SEARCH_WEB"):
        for named in (False, True):
          for arrives in (True, False):
            with self.subTest(privacy=privacy, tool=tool, named=named, arrives=arrives):
              c = self.conv(privacy)
              c.user(0, "Q1")
              c.pre(1_000, 0, n=1 if named else None)
              c.reply(1, "Run", tool_calls=_RUN)
              c.post(1_200, 0, "Run", n=1 if named else None)
              c.pre(2_000, 1, n=3 if named else None)
              c.step(2, tool, content="ok", duration_ms=4_000)
              c.post(6_500, 1, "Passed", n=3 if named else None)
              if arrives:
                c.reply(3, "Passed")
              c.stop(6_600)
              self._check(c, [(1, None), ("hook", None), *([(3, None)] if arrives else [])], [None, None])

  def test_report_without_a_text_takes_no_later_calls_reply(self) -> None:
    """Call 0 replied nothing that the transcript has. The reply at its first step index is call 1's, whose report says so."""
    for privacy in ("full", "metadata_only"):
      for at in (None, 2_600):
        with self.subTest(privacy=privacy, at=at):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          c.post(1_800, 0, n=1)
          c.pre(2_500, 1)
          c.reply(1, "Next", at=at)
          c.post(3_200, 1, "Next", stepIdx=1)
          c.stop(3_300)
          self._check(c, [(1, None)], [None])

  def test_late_reply_of_a_failed_turn_takes_no_time_of_this_turn(self) -> None:
    """It comes at the step index that this turn's call begins at, and pushes the call's own reply to the next one."""
    for privacy in ("full", "metadata_only"):
      for at in (1_500, None):
        for own_reply in (True, False):
          with self.subTest(privacy=privacy, at=at, own_reply=own_reply):
            c = self.conv(privacy)
            c.user(0, "Q1")
            c.pre(1_000, 0, n=1)
            c.post(1_800, 0, n=1, error="boom")
            c.stop(1_900)
            c.user(1, "Q2", at=4_000)
            c.pre(4_100, 0, n=2, user="Q2")
            c.reply(2, "Alpha", at=at)
            c.post(4_800, 0, n=2)
            if own_reply:
              c.reply(3, "Fresh Q2 reply")
            c.stop(4_900, 2)
            steps = (2, 3) if own_reply else (2,)
            self._check(c, [(i, None) for i in steps], [None for _ in steps])

  def test_late_reply_takes_no_time_of_an_ordinary_later_turn(self) -> None:
    """After a failed call, a reply also needs a `created_at` within its call."""
    for privacy in ("full", "metadata_only"):
      for at, want in ((1_500, None), (None, None), (8_100, 700)):
        with self.subTest(privacy=privacy, at=at):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          c.post(1_800, 0, n=1, error="boom")
          c.stop(1_900)
          c.user(1, "Q2", at=4_000)
          c.pre(4_100, 0, n=2, user="Q2")
          c.reply(2, "Mine", at=4_200)
          c.post(4_800, 0, n=2)
          c.stop(4_900, 2)
          c.user(3, "Q3", at=8_000)
          c.pre(8_050, 0, n=4, user="Q3")
          c.reply(4, "Alpha", at=at)
          c.post(8_750, 0, "Alpha", n=4)
          c.stop(8_800, 3)
          self._check(c, [(2, None), (4, want)], [None, want])

  def test_report_that_comes_again_without_its_first_step_index_takes_no_start(self) -> None:
    """The state is all there. The report is the first turn's and names no index, while the second turn's call runs.

    With the index of its first turn, the report writes no row at all, and the
    running call keeps its time.
    """
    for privacy in ("full", "metadata_only"):
      for again in (None, 1):
        with self.subTest(privacy=privacy, again=again):
          c = self.conv(privacy)
          c.fire("start", 900)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          c.reply(1, "Old")
          c.post(1_300, 0, "Old", n=1)
          c.stop(1_400)
          c.fire("start", 1_900)
          c.user(2, "Q2")
          c.pre(2_000, 0, n=3, user="Q2")
          c.post(2_060, 0, "Old", n=again)
          c.reply(3, "Fresh")
          c.post(2_500, 0, "Fresh", n=3)
          c.stop(2_600, 2)
          hook, want = ([("hook", None)], None) if again is None else ([], 500)
          self._check(c, [(1, 300), *hook, (3, want)], [300, want])

  def test_tool_that_only_the_transcript_shows_takes_the_time_of_its_call_and_the_next_one(self) -> None:
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy, tool="behind the next prompt"):
        c = self.conv(privacy)
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.reply(1, "Run", tool_calls=_RUN, at=1_250)
        c.user(2, "Q2", at=1_350)
        c.step(3, "RUN_COMMAND", content="ok", duration_ms=4_000, at=1_400)
        c.post(5_600, 0, "Run", n=1)
        c.stop(5_700)
        self._check(c, [(1, None)], [None])
      for first, second in ((None, None), (1, 2), (1, 3)):
        with self.subTest(privacy=privacy, tool="within the next call", named=second):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=first)
          c.reply(1, "Let me check.", tool_calls=_RUN)
          c.post(1_200, 0, "Let me check.", n=first)
          c.pre(1_500, 1, n=second)
          c.step(2, "RUN_COMMAND", content="ok", duration_ms=4_000, at=1_800)
          c.reply(3, "Done", at=6_000)
          c.post(6_100, 1, "Done", n=second)
          c.stop(6_200)
          self._check(c, [(1, None), (3, None)], [None, None])

  def test_report_without_a_readable_transcript_times_nothing(self) -> None:
    """The transcript has a tool step in the call's time, but this hook could not see it."""
    for privacy in ("full", "metadata_only"):
      for how in ("empty path", "no path", "renamed"):
        with self.subTest(privacy=privacy, how=how):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          c.reply(1, "Run", tool_calls=_RUN)
          c.step(2, "RUN_COMMAND", content="ok", duration_ms=4_000)
          if how == "renamed":
            away = c.tx.with_name("away.jsonl")
            c.tx.rename(away)
            c.post(5_600, 0, "Run", n=1)
            away.rename(c.tx)
          else:
            c.post(5_600, 0, "Run", n=1, transcriptPath="" if how == "empty path" else None)
          c.stop(5_700)
          self._check(c, [("hook", None), (1, None)], [None])

  def test_reply_is_not_timed_while_its_part_of_the_transcript_is_known_to_go_on(self) -> None:
    """The next call begins at step 3, so step 2 exists. It is read too late to take the time back."""
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.post(5_600, 0, n=1)
        c.pre(5_700, 1, n=3)
        c.reply(1, "Run", tool_calls=_RUN)
        c.post(6_000, 1, n=3)
        c.step(2, "RUN_COMMAND", content="ok", duration_ms=4_000)
        c.reply(3, "Done")
        c.stop(6_100)
        self._check(c, [(1, None), (3, None)], [None, None])

  def test_ordinary_calls_keep_their_latency_with_times_in_whole_seconds(self) -> None:
    """As live transcripts have them, at once or late, and with or without the reply's text in the report. Live reports have none."""
    for privacy in ("full", "metadata_only"):
      for late in (False, True):
        for text in (False, True):
          with self.subTest(privacy=privacy, late=late, text=text):
            c = self.conv(privacy)
            say = lambda t: t if text else None  # noqa: E731
            second = lambda s: f"2025-10-09T08:53:{20 + s:02}Z"  # noqa: E731
            c.step(0, "USER_INPUT", content="Q1", created_at=second(0))
            c.pre(1_100, 0, n=1)
            if not late:
              c.step(1, "PLANNER_RESPONSE", content="Run", tool_calls=_RUN, created_at=second(1))
            c.post(1_400, 0, say("Run"), n=1)
            c.fire("pretool", 1_450, toolCall={"id": "t", "name": "run_command", "args": {}}, stepIdx=2)
            if late:
              c.step(1, "PLANNER_RESPONSE", content="Run", tool_calls=_RUN, created_at=second(1))
            c.step(2, "RUN_COMMAND", content="ok", created_at=second(1))
            c.fire("posttool", 2_000, toolCall={"id": "t", "name": "run_command"}, result="ok", stepIdx=2)
            c.pre(2_100, 1, n=3)
            if not late:
              c.step(3, "PLANNER_RESPONSE", content="Passed", created_at=second(2))
            c.post(3_600, 1, say("Passed"), n=3)
            if late:
              c.step(3, "PLANNER_RESPONSE", content="Passed", created_at=second(2))
            c.stop(3_700)
            c.step(4, "USER_INPUT", content="Q2", created_at=second(9))
            c.pre(9_100, 0, user="Q2", n=5)
            c.step(5, "PLANNER_RESPONSE", content="Second", created_at=second(9))
            c.post(9_350, 0, say("Second"), n=5)
            c.stop(9_400, 2)
            hooks = [("hook", None)] if late and text else []
            # Under metadata_only nothing is left of a reported text to compare a late
            # step with, nor can the next call tell where its part begins.
            lost = text and late and privacy == "metadata_only"
            passed, second = (None, None) if lost else (1_500, 250)
            self._check(c, [*hooks, (1, None), *hooks, (3, passed), (5, second)], [None, passed, second])

  def test_no_single_change_to_an_ordinary_conversation_gives_a_wrong_time(self) -> None:
    """Each hook and each step is left out, comes again, comes late, or lacks one of its fields."""
    call = {"id": "t", "name": "run_command", "args": {}}
    with_fields: list[tuple[int, str, dict[str, object]]] = [
        (990, "step", {"index": 0, "kind": "USER_INPUT", "content": "Q1"}),
        (1_000, "pre", {"invocationNum": 0, "initialNumSteps": 1, "lastUserInput": "Q1"}),
        (1_190, "step", {"index": 1, "kind": "PLANNER_RESPONSE", "content": "Run it", "tool_calls": _RUN}),
        (1_200, "post", {"invocationNum": 0, "initialNumSteps": 1, "modelOutput": "Run it", "stepIdx": 1}),
        (1_250, "pretool", {"toolCall": call, "stepIdx": 2}),
        (1_800, "step", {"index": 2, "kind": "RUN_COMMAND", "content": "ok"}),
        (1_850, "posttool", {"toolCall": call, "result": "ok", "stepIdx": 2}),
        (1_900, "pre", {"invocationNum": 1, "initialNumSteps": 3, "lastUserInput": "Q1"}),
        (2_190, "step", {"index": 3, "kind": "PLANNER_RESPONSE", "content": "Passed"}),
        (2_210, "post", {"invocationNum": 1, "initialNumSteps": 3, "modelOutput": "Passed", "stepIdx": 3}),
        (2_250, "stop", {"executionNum": 1, "terminationReason": "COMPLETED", "fullyIdle": True}),
        (4_990, "step", {"index": 4, "kind": "USER_INPUT", "content": "Q2"}),
        (5_000, "pre", {"invocationNum": 0, "initialNumSteps": 5, "lastUserInput": "Q2"}),
        (5_390, "step", {"index": 5, "kind": "PLANNER_RESPONSE", "content": "Second"}),
        (5_430, "post", {"invocationNum": 0, "initialNumSteps": 5, "modelOutput": "Second", "stepIdx": 5}),
        (5_500, "stop", {"executionNum": 2, "terminationReason": "COMPLETED", "fullyIdle": True}),
    ]
    right = {(3, 310), (5, 430)}
    # As CLI 1.6.5 sends them: no field of the reply is in the report.
    no_fields = [(ms, kind, {k: v for k, v in f.items() if kind != "post" or k not in ("modelOutput", "stepIdx")}) for ms, kind, f in with_fields]

    def _run(changed: list[tuple[int, str, dict[str, object]]], privacy: str) -> list[tuple[object, object]]:
      """Returns (writer or step index, ms) of each reply that has a time."""
      c = self.conv(privacy)
      for ms, kind, fields in changed:
        if kind == "step":
          c.step(int(str(fields["index"])), str(fields["kind"]), at=ms, **{k: v for k, v in fields.items() if k not in ("index", "kind")})
        else:
          c.fire(kind, ms, **fields)
      attributes = [json.loads(str(r["attributes"])) for r in c.rows if _total_ms(r) is not None and r["event_type"] == "LLM_RESPONSE"]
      times = [_total_ms(r) for r in c.rows if _total_ms(r) is not None and r["event_type"] == "LLM_RESPONSE"]
      return [("hook" if a.get("source") == "hook" else a["step_index"], ms) for a, ms in zip(attributes, times)]

    played: list[tuple[str, bool]] = []
    for privacy, events in ((p, e) for p in ("full", "metadata_only") for e in (with_fields, no_fields)):
      played.append((privacy, events is with_fields))
      self.assertEqual(_run(events, privacy), sorted(right))
      for i, (ms, kind, fields) in enumerate(events):
        rest = events[:i] + events[i + 1 :]
        changes = {"left out": rest}
        for later in (i + 2, i + 4, len(events)):
          if later <= len(events):
            at = events[later - 1][0] + 1
            changes[f"again before event {later}"] = [*events[:later], (at, kind, fields), *events[later:]]
            if kind == "step":
              changes[f"late, before event {later}"] = [*rest[: later - 1], (at, kind, fields), *rest[later - 1 :]]
        for name in ("invocationNum", "initialNumSteps", "modelOutput", "stepIdx", "lastUserInput"):
          if kind != "step" and name in fields:
            changes[f"without {name}"] = [*events[:i], (ms, kind, {k: v for k, v in fields.items() if k != name}), *events[i + 1 :]]
        if kind != "step":
          changes["without a transcript"] = [*events[:i], (ms, kind, {**fields, "transcriptPath": ""}), *events[i + 1 :]]
        for change, changed in changes.items():
          with self.subTest(privacy=privacy, no_fields=events is no_fields, event=i, kind=kind, change=change):
            got = _run(changed, privacy)
            self.assertLessEqual(set(got), right)
            self.assertEqual(len(got), len(set(got)))
    self.assertEqual(played, [("full", True), ("full", False), ("metadata_only", True), ("metadata_only", False)])


class TestLatencyIsGivenOutOnlyOnceProven(_LatencyTestCase):
  """A written row is not corrected, so whatever can still turn out otherwise leaves its latency empty.

  In each of these conversations a time once went to the wrong row.
  """

  _TOOL = {"toolCall": {"id": "t", "name": "run_command", "args": {}}}

  def _check(self, name: str, play: Callable[[_Conversation], None], want: dict[int, object], *, start: bool = True) -> None:
    """Plays a conversation in both privacy modes."""
    for privacy in ("full", "metadata_only"):
      with self.subTest(name, privacy=privacy):
        c = self.conv(privacy, start=start)
        c.user(0, "Q1")
        play(c)
        self._assert_times(c, want)

  def _assert_times(self, c: _Conversation, want: dict[int, object]) -> None:
    """`want` has the time of each reply by step index; hook rows have none."""
    rows = [(json.loads(str(r["attributes"])), _total_ms(r)) for r in c.rows if r["event_type"] == "LLM_RESPONSE"]
    steps = [(a["step_index"], ms) for a, ms in rows if a.get("source") != "hook"]
    self.assertEqual(steps, list(want.items()))
    self.assertEqual({ms for a, ms in rows if a.get("source") == "hook"} - {None}, set())
    times = sorted(ms for ms in want.values() if ms is not None)
    self.assertEqual(sorted(ms for _, ms in c.view() if ms is not None), times)
    self.assertEqual(sorted(ms for ms in c.query3() if ms is not None), times)

  def test_reply_that_asks_for_a_tool_has_no_time(self) -> None:
    """Its tool can have run before the report, without hooks, and its step can come later or never."""

    def _play(c: _Conversation, *, report: str | None, late: bool, then: str, asked: dict[str, object]) -> None:
      c.pre(1_000, 0, n=1)
      if not late:
        c.reply(1, "Run", **asked)
      c.post(5_600, 0, report, n=1)
      if late:
        c.reply(1, "Run", **asked)
      if then != "nothing":
        c.step(2, "RUN_COMMAND", content="ok", duration_ms=4_000)
      if then == "next call":
        c.pre(5_700, 1, n=3)
        c.reply(3, "Passed")
        c.post(5_900, 1, "Passed", n=3)
      c.stop(6_000)

    ways: tuple[dict[str, object], ...] = (
        {"tool_calls": _RUN},
        {"tool_calls": "run_command"},
        # A list that was cut away still says that there was one.
        {"truncated_fields": ["tool_calls"]},
    )
    for asked in ways:
      for report in ("Run", None):
        for late in (False, True):
          for then in ("next call", "stop", "nothing"):
            # The tool had no hooks, so it can also run during the next call.
            want = {1: None, 3: None} if then == "next call" else {1: None}
            self._check(f"{asked}, {report}, {late}, {then}", lambda c: _play(c, report=report, late=late, then=then, asked=asked), want)

  def test_tool_whose_step_is_missing_leaves_the_next_call_without_a_time(self) -> None:
    """The reply asked for two tools. As long as one of them has no step, it can still run."""

    def _play(c: _Conversation, tools: int) -> None:
      c.pre(1_000, 0, n=1)
      c.reply(1, "Run", tool_calls=_RUN * 2)
      c.post(1_300, 0, n=1)
      for i in range(tools):
        c.tool(1_400 + 100 * i, 1_450 + 100 * i, 2 + i)
      c.pre(2_000, 1, n=2 + tools)
      c.reply(2 + tools, "Done")
      c.post(2_500, 1, "Done", n=2 + tools)
      c.stop(2_600)

    self._check("both ran", lambda c: _play(c, 2), {1: None, 4: 500})
    self._check("one is missing", lambda c: _play(c, 1), {1: None, 3: None})

  def test_late_reply_has_no_time_once_another_hook_ran(self) -> None:
    """The next call's `initialNumSteps` shows a step behind the reply, but the reply's row is written before that is known."""

    def _play(c: _Conversation, *, asks: bool, read_by: str) -> None:
      late = lambda: c.reply(1, "Run", **({"tool_calls": _RUN} if asks else {}))  # noqa: E731
      c.pre(1_000, 0, n=1)
      c.post(5_600, 0, n=1)
      if read_by == "PreInvocation":
        late()
      c.pre(5_700, 1, n=3)
      if read_by == "PostInvocation":
        late()
      c.post(6_000, 1, n=3)
      if read_by == "Stop":
        late()
      c.step(2, "RUN_COMMAND", content="ok", duration_ms=4_000)
      c.reply(3, "Done")
      c.stop(6_100)

    for asks in (True, False):
      for read_by in ("PreInvocation", "PostInvocation", "Stop"):
        self._check(f"asks for a tool: {asks}, read by {read_by}", lambda c: _play(c, asks=asks, read_by=read_by), {1: None, 3: None})

    def _hook_between(c: _Conversation, hook: str) -> None:
      c.pre(1_000, 0, n=1)
      c.post(1_300, 0, n=1)
      c.fire(hook, 1_350, **(self._TOOL if "tool" in hook else {}), **({"stepIdx": 2} if "tool" in hook else {}))
      c.reply(1, "Run")
      c.stop(1_400)

    for hook in ("pretool", "posttool", "start"):
      self._check(f"{hook} in between", lambda c: _hook_between(c, hook), {1: None})
    self._check("nothing in between", lambda c: (c.pre(1_000, 0, n=1), c.post(1_300, 0, n=1), c.reply(1, "Hi"), c.stop(1_400)), {1: 300})

  def test_tool_hook_within_a_call_leaves_it_without_a_time(self) -> None:
    """Even if the reply names no tool, and the tool's step is not there yet."""

    def _play(c: _Conversation, hooks: tuple[str, ...]) -> None:
      c.pre(1_000, 0, n=1)
      for i, hook in enumerate(hooks):
        c.fire(hook, 1_100 + 4_000 * i, **self._TOOL, stepIdx=2)
      c.reply(1, "Let me check.")
      c.post(5_600, 0, n=1)
      c.stop(5_700)

    for hooks in (("pretool", "posttool"), ("pretool",), ("posttool",)):
      self._check(f"{hooks}", lambda c: _play(c, hooks), {1: None})

  def test_reply_that_the_report_contradicts_spoils_the_next_call(self) -> None:
    """The first report names step 2 as its reply, so the row of step 2 has call number 0. The next call's time is not its."""

    def _play(c: _Conversation, *, own: dict[str, object], read_first: bool, n: int) -> None:
      c.pre(1_000, 0, n=1)
      c.reply(1, "Partial")
      if read_first:
        c.fire("posttool", 1_100, **self._TOOL)
      c.post(1_800, 0, "Result", n=1, **own)
      c.pre(2_500, 1, n=n)
      c.reply(2, "Result")
      c.post(3_200, 1, n=n)
      c.reply(3, "Next", call=1)
      c.stop(3_300)

    self._check("its index", lambda c: _play(c, own={"stepIdx": 2}, read_first=False, n=2), {1: None, 2: None, 3: None})
    self._check("its text alone", lambda c: _play(c, own={}, read_first=False, n=2), {1: None, 2: None, 3: None})
    self._check("read before the report", lambda c: _play(c, own={"stepIdx": 2}, read_first=True, n=2), {1: None, 2: None, 3: None})

  def test_model_that_only_one_hook_names_leaves_the_call_without_a_time(self) -> None:
    """The step and the finished row have to agree with both hooks, too."""

    def _play(c: _Conversation, pre: str | None, post: str | None, step: str | None, *, fails: bool, late: bool = False) -> None:
      c.pre(1_000, 0, n=1, model=pre)
      reply = lambda: c.reply(1, "Alpha", 0, **({"model": step} if step else {}))  # noqa: E731
      if not late:
        reply()
      # A report without a text times no reply, but the Stop can.
      c.post(5_500, 0, None if late else "Alpha", n=1, model=post)
      if late:
        reply()
      if fails:
        c.error(2, "stream reset", 0)
        c.reply(3, "Bravo", 0, model=FLASH)
      c.stop(5_700)

    for pre, post, step in ((None, FLASH, PRO), (PRO, None, PRO), (PRO, FLASH, PRO), (PRO, FLASH, None), (FLASH, FLASH, PRO), (None, None, PRO)):
      for late in (False, True):
        self._check(f"{pre}, {post}, {step}, late: {late}", lambda c: _play(c, pre, post, step, fails=False, late=late), {1: None})
      self._check(f"{pre}, {post}, {step}, then an error", lambda c: _play(c, pre, post, step, fails=True), {1: None, 3: None})
    self._check("all the same", lambda c: _play(c, PRO, PRO, PRO, fails=False), {1: 4_500})
    self._check("the step names none", lambda c: _play(c, PRO, PRO, None, fails=False), {1: 4_500})

  def test_texts_of_the_same_size_are_not_the_same_text(self) -> None:
    """metadata_only compares whole texts while the hook has both, and says nothing about them later."""

    def _play(c: _Conversation, *, text: str, late: bool, fails: bool) -> None:
      c.pre(1_000, 0, n=1)
      if not late:
        c.reply(1, "Alpha", 0, model=PRO)
      c.post(5_500, 0, text, n=1)
      if late:
        c.reply(1, "Alpha", 0, model=PRO)
      if fails:
        c.error(2, "stream reset", 0)
        c.reply(3, "Bravo", 0, model=PRO)
      c.stop(5_700)

    for late in (False, True):
      for fails in (False, True):
        self._check(f"late: {late}, fails: {fails}", lambda c: _play(c, text="Bravo", late=late, fails=fails), {1: None, 3: None} if fails else {1: None})
    self._check("the same text", lambda c: _play(c, text="Alpha", late=False, fails=False), {1: 4_500})

    for privacy, want in (("full", 4_500), ("metadata_only", None)):
      with self.subTest("the same text, late", privacy=privacy):
        c = self.conv(privacy)
        c.user(0, "Q1")
        _play(c, text="Alpha", late=True, fails=False)
        self.assertEqual([ms for *_, ms in c.llm()], [None, want])

  def test_row_that_names_another_model_or_call_than_the_timed_one_has_no_time(self) -> None:
    """A step that names neither gets both from the hook that reads it."""

    def _tool_round(c: _Conversation) -> None:
      c.pre(1_000, 0, n=1)
      c.post(1_300, 0, n=1)
      for hook, ms in (("pretool", 1_350), ("posttool", 1_850)):
        c.fire(hook, ms, **self._TOOL, stepIdx=2)
      c.reply(1, "Run", 0, tool_calls=_RUN)
      c.step(2, "RUN_COMMAND", content="ok")
      c.pre(2_000, 1, n=3, model=FLASH)
      c.reply(3, "Done", 1, model=FLASH)
      c.post(2_500, 1, "Done", n=3, model=FLASH)
      c.stop(2_700)

    self._check("read by the next call", _tool_round, {1: None, 3: 500})

    def _late(c: _Conversation, model: str) -> None:
      c.pre(1_000, 0, n=1)
      c.post(1_300, 0, n=1)
      c.reply(1, "Hi")
      c.stop(1_400, modelName=model)

    self._check("read by a Stop of another model", lambda c: _late(c, FLASH), {1: None})
    self._check("read by a Stop of the same model", lambda c: _late(c, PRO), {1: 300})

    call = {"ms": 300, "c": 1, "model": llm_timing.identity({"modelName": PRO}, str)["model"]}
    for row, want in (
        ({"step_index": 2, "call_index": 1, "model": PRO}, {"total_ms": 300}),
        ({"step_index": 2}, {"total_ms": 300}),
        ({"step_index": 2, "call_index": 0, "model": PRO}, None),
        ({"step_index": 2, "call_index": 1, "model": FLASH}, None),
        ({"step_index": 3, "call_index": 1, "model": PRO}, None),
    ):
      with self.subTest(row=row):
        self.assertEqual(llm_timing.row_latency({2: call}, row), want)
    # The hooks named neither, the row does.
    self.assertIsNone(llm_timing.row_latency({2: {"ms": 300}}, {"step_index": 2, "call_index": 1}))
    self.assertIsNone(llm_timing.row_latency({2: {"ms": 300}}, {"step_index": 2, "model": PRO}))

  def test_first_call_is_timed_only_after_its_session_start(self) -> None:
    """Without that hook, an earlier start of the same call can have been lost with the whole state directory.

    Live, the first prompt is written before SessionStart.
    """

    def _call(c: _Conversation, at: int, n: int, text: str) -> None:
      c.pre(at, 0, n=n)
      c.reply(n, text)
      c.post(at + 300, 0, text, n=n)
      c.stop(at + 400)

    def _lost(c: _Conversation, *hooks: tuple[str, dict[str, object]]) -> None:
      c.pre(1_000, 0, n=1)
      shutil.rmtree(c.root / "state")
      for i, (hook, payload) in enumerate(hooks):
        c.fire(hook, 2_900 + i, **payload)
      _call(c, 3_000, 1, "Hello")
      # The next turn is an ordinary one again.
      c.user(2, "Q2")
      _call(c, 9_000, 3, "Again")

    again = {1: None, 3: 300}
    for start in (False, True):
      self._check(f"state lost, start seen: {start}", _lost, again, start=start)
      # It finds only the prompt, as a first start does, so the call is timed from
      # the PreInvocation after it.
      self._check(f"start comes again: {start}", lambda c: _lost(c, ("start", {})), {1: 300, 3: 300}, start=start)
      # It does not say where the steps would be.
      self._check(f"start names no transcript: {start}", lambda c: _lost(c, ("start", {"transcriptPath": ""})), again, start=start)

    def _first(c: _Conversation, *, moved: bool = False, reply_first: bool = False, text: str | None = "Hello") -> None:
      if reply_first:
        c.reply(1, "Old")
      away = c.tx.with_name("away.jsonl")
      if moved:
        # The transcript can be back later, with steps of earlier calls.
        c.tx.rename(away)
      c.fire("start", 900)
      if moved:
        away.rename(c.tx)
      n = 2 if reply_first else 1
      c.pre(1_000, 0, n=n)
      if text:
        c.reply(n, text)
      c.post(1_300, 0, text, n=n)
      if not text:
        c.reply(n, "Hello")
      c.stop(1_400)

    self._check("start after the prompt", _first, {1: 300}, start=False)
    self._check("start after the prompt, no text in the report", lambda c: _first(c, text=None), {1: 300}, start=False)
    self._check("start after a reply", lambda c: _first(c, reply_first=True), {1: None, 2: None}, start=False)
    self._check("start finds no transcript", lambda c: _first(c, moved=True), {1: None}, start=False)

    def _two_turns(c: _Conversation) -> None:
      _call(c, 1_000, 1, "Hello")
      c.user(2, "Q2")
      _call(c, 9_000, 3, "Again")

    self._check("start seen", _two_turns, {1: 300, 3: 300})
    self._check("start not seen", _two_turns, again, start=False)

  def test_late_reply_of_a_turn_that_failed_has_no_time(self) -> None:
    """The error and the real reply can come later still."""

    def _play(c: _Conversation, how: dict[str, object]) -> None:
      c.pre(1_000, 0, n=1)
      c.post(5_500, 0, n=1)
      c.reply(1, "Hel")
      c.fire("stop", 5_600, executionNum=1, fullyIdle=True, **how)

    for how in (
        *({"terminationReason": reason} for reason in ("ERROR", "FAILED", "INTERNAL_ERROR", "ABORTED", "CANCELLED_ERROR", "CANCELLED", "USER_CANCELED")),
        {"terminationReason": "COMPLETED", "error": "stream reset"},
        {"terminationReason": "COMPLETED", "error": "stream res", "errorTruncated": True},
        # The turn's last reply is another one, or cannot be compared with it.
        {"terminationReason": "COMPLETED", "finalModelOutput": "Bravo"},
        {"terminationReason": "COMPLETED", "finalModelOutput": "password=example_two"},
    ):
      self._check(f"{how}", lambda c: _play(c, how), {1: None})
    for how in ({"terminationReason": "NO_TOOL_CALL"}, {"terminationReason": "COMPLETED", "finalModelOutput": "Hel"}):
      self._check(f"no failure: {how}", lambda c: _play(c, how), {1: 4_500})

  def test_late_reply_read_by_a_stop_that_cut_its_last_reply_has_no_time(self) -> None:
    """A final output that was cut can be the start of another reply."""

    def _play(c: _Conversation, cut: dict[str, object]) -> None:
      c.pre(1_000, 0, n=1)
      c.post(5_500, 0, n=1)
      c.reply(1, "Hel")
      c.stop(5_600, finalModelOutput="Hel", **cut)

    for cut in ({"finalModelOutputTruncated": True}, {"truncatedFields": ["finalModelOutput"]}, {"truncated_fields": ["finalModelOutput"]}):
      self._check(f"{cut}", lambda c: _play(c, cut), {1: None})
    self._check("not cut", lambda c: _play(c, {}), {1: 4_500})

  def test_report_without_a_text_times_no_reply_that_a_hidden_retry_can_follow(self) -> None:
    """The reply can have been cut off, with the retry's steps still to come. Only the report's text, or the Stop, can tell.

    A report without any field for a reply comes after all steps of its call. So
    it times the reply, unless it reads the retry's steps too.
    """

    def _play(c: _Conversation, model: str | None, then: str, text: str | None = "") -> None:
      named = {"model": model} if model else {}
      c.pre(1_000, 0, n=1)
      c.reply(1, "Alpha", **named)
      c.post(5_500, 0, text, n=1)
      if then == "error":
        c.error(2, "stream reset")
      if then != "nothing":
        c.reply(3 if then == "error" else 2, "Bravo", **named)
      c.stop(5_700)

    for model in (PRO, None):
      self._check(f"{model}, then an error", lambda c: _play(c, model, "error"), {1: None, 3: None})
      self._check(f"{model}, then a late reply", lambda c: _play(c, model, "reply"), {1: None, 2: None})
      self._check(f"{model}, nothing more", lambda c: _play(c, model, "nothing"), {1: None})
      self._check(f"{model}, the report has the text", lambda c: _play(c, model, "nothing", "Alpha"), {1: 4_500})
      self._check(f"{model}, the report has no field for it", lambda c: _play(c, model, "nothing", None), {1: 4_500})
      self._check(f"{model}, no field, then a late reply", lambda c: _play(c, model, "reply", None), {1: 4_500, 2: None})
    self._check("read by the Stop", lambda c: (c.pre(1_000, 0, n=1), c.post(5_500, 0, n=1), c.reply(1, "Alpha"), c.stop(5_700)), {1: 4_500})

    def _retried_before(c: _Conversation, message: bool) -> None:
      c.pre(1_000, 0, n=1)
      c.reply(1, "Alpha")
      if message:
        c.error(2, "stream reset")
      c.reply(2 + message, "Bravo")
      c.post(5_500, 0, n=1)
      c.stop(5_700)

    self._check("no field, after a retry", lambda c: _retried_before(c, False), {1: None, 2: None})
    self._check("no field, after an error and a retry", lambda c: _retried_before(c, True), {1: None, 3: None})

  def test_replies_that_differ_only_in_a_secret_are_not_the_same(self) -> None:
    """Redacted, they are. So a text with a secret is neither compared nor saved, not even as a hash."""

    def _play(c: _Conversation, step: str, report: str, *, thinking: tuple[str, str] = ("", ""), fails: bool = False) -> None:
      c.pre(1_000, 0, n=1)
      c.reply(1, step, **({"thinking": thinking[0]} if thinking[0] else {}))
      c.post(5_500, 0, report, n=1, **({"modelThinking": thinking[1]} if thinking[1] else {}))
      if "password" in report + thinking[1]:
        self.assertEqual([call for call in c.state()["llm_timing"]["calls"] if {"text", "thought"} & set(call)], [])
      if fails:
        c.error(2, "stream reset")
        c.reply(3, report)
      c.stop(5_700)

    self._check("another secret, then an error", lambda c: _play(c, "password=example_1", "password=example_two", fails=True), {1: None, 3: None})
    self._check("another secret in the thinking", lambda c: _play(c, "Alpha", "Alpha", thinking=("password=example_1", "password=example_two")), {1: None})
    self._check("the same secret", lambda c: _play(c, "password=example_two", "password=example_two"), {1: None})
    self._check("no secret", lambda c: _play(c, "Alpha", "Alpha"), {1: 4_500})

  def test_report_that_names_tools_or_leaves_out_its_text_times_no_reply(self) -> None:
    """A tool that only the report names can run before the reply's step. Output tokens without a text show a text that was left out."""

    def _tools(c: _Conversation, **report: object) -> None:
      c.pre(1_000, 0, n=1)
      c.reply(1, "Run")
      c.post(5_600, 0, "Run", n=1, **report)
      c.stop(5_700)

    for key in ("toolCalls", "tool_calls"):
      self._check(key, lambda c: _tools(c, **{key: _RUN}), {1: None})
    # A list that is cut or that is not a list of tools can name one.
    for report in ({"toolCalls": {}}, {"toolCalls": False}, {"tool_calls": 0}, {"toolCalls": ""}, {"toolCalls": [], "tool_calls": {}}, {"toolCallsTruncated": True}):
      self._check(f"{report}", lambda c: _tools(c, **report), {1: None})
    for report in ({}, {"toolCalls": None}, {"toolCalls": [], "tool_calls": []}):
      self._check(f"no tools, {report}", lambda c: _tools(c, **report), {1: 4_600})

    def _tokens(c: _Conversation, usage: dict[str, int]) -> None:
      c.pre(1_000, 0, n=1)
      c.post(5_500, 0, n=1, usageMetadata=usage)
      c.reply(1, "Hel")
      c.stop(5_600)

    for usage in ({"candidatesTokenCount": 9}, {"thoughtsTokenCount": 9}):
      self._check(f"{usage}", lambda c: _tokens(c, usage), {1: None})
    self._check("no output tokens", lambda c: _tokens(c, {"promptTokenCount": 9, "candidatesTokenCount": 0}), {1: 4_500})

  def test_report_that_names_the_tools_of_its_reply_leaves_the_next_call_its_time(self) -> None:
    """Once each tool that the reply or its report names has its step, the call after it is ordinary. A list that is cut or malformed can name more."""

    def _play(c: _Conversation, asked: dict[str, object], report: dict[str, object], doubt: bool) -> None:
      c.pre(1_000, 0, n=1)
      c.reply(1, "Run", **asked)
      c.post(1_300, 0, "Run", n=1, **report)
      c.tool(1_400, 2_000, 2)
      c.pre(2_100, 1, n=3)
      c.reply(3, "Turn 1 final")
      c.post(2_600, 1, "Turn 1 final", n=3)
      c.stop(2_700)
      c.user(4, "Q2")
      c.pre(3_000, 0, user="Q2", n=5)
      c.reply(5, "Turn 2 final")
      c.post(3_400, 0, "Turn 2 final", n=5)
      c.stop(3_500, 2)
      self.assertIs(c.state()["llm_timing"]["doubt"], doubt)

    for asked in ({"tool_calls": _RUN}, {}):
      for key in ("toolCalls", "tool_calls"):
        self._check(f"{asked}, {key}", lambda c: _play(c, asked, {key: _RUN}, False), {1: None, 3: 500, 5: 400})
    self._check("only the reply names it", lambda c: _play(c, {"tool_calls": _RUN}, {}, False), {1: None, 3: 500, 5: 400})
    self._check("both lists name it", lambda c: _play(c, {"tool_calls": _RUN}, {"toolCalls": _RUN, "tool_calls": _RUN}, False), {1: None, 3: 500, 5: 400})
    malformed = (
        {"toolCalls": "run_command"},
        {"toolCalls": ["run_command"]},
        {"toolCalls": True},
        {"toolCalls": {}},
        {"tool_calls": False},
        {"toolCalls": _RUN, "truncatedFields": ["toolCalls"]},
        {"toolCalls": _RUN, "toolCallsTruncated": True},
        # Two lists that differ do not tell which one is right.
        {"toolCalls": _RUN, "tool_calls": "x"},
        {"toolCalls": _RUN, "tool_calls": _RUN * 2},
        {"toolCalls": _RUN, "tool_calls": []},
    )
    for report in malformed:
      self._check(f"{report}", lambda c: _play(c, {"tool_calls": _RUN}, report, True), {1: None, 3: None, 5: None})

  def test_tools_that_a_report_after_them_names_count_too(self) -> None:
    """A tool's hooks can read the reply before its report. That report can still name more tools than ran, and the ones that did not run yet can still run."""

    def _play(c: _Conversation, asked: dict[str, object], named: int, *, step: bool = True) -> None:
      c.pre(1_000, 0, n=1)
      c.reply(1, "Run", **asked)
      c.tool(1_100, 1_200, 2, step=step)
      c.post(1_300, 0, n=1, toolCalls=_RUN * named)
      n = 3 if step else 2
      c.pre(2_000, 1, n=n)
      c.reply(n, "Done")
      c.post(2_500, 1, "Done", n=n)
      c.stop(2_600)

    for asked in ({}, {"tool_calls": _RUN}):
      self._check(f"{asked}, two named", lambda c: _play(c, asked, 2), {1: None, 3: None})
      self._check(f"{asked}, one named", lambda c: _play(c, asked, 1), {1: None, 3: 500})
    self._check("the reply names two, its report one", lambda c: _play(c, {"tool_calls": _RUN * 2}, 1), {1: None, 3: None})
    self._check("its step never came", lambda c: _play(c, {}, 1, step=False), {1: None, 2: None})

    def _second_tool_without_hooks(c: _Conversation) -> None:
      c.pre(1_000, 0, n=1)
      c.reply(1, "Run both", tool_calls=_RUN)
      c.tool(1_200, 1_300, 2)
      c.post(1_400, 0, n=1, toolCalls=_RUN * 2)
      c.pre(2_000, 1, n=3)
      c.reply(3, "Done")
      c.post(6_500, 1, "Done", n=3)
      c.step(4, "RUN_COMMAND", content="ok", duration_ms=4_000)
      c.stop(6_600)

    # Else the time of the second tool would be the next call's.
    self._check("a second tool without hooks", _second_tool_without_hooks, {1: None, 3: None})

  def test_report_after_a_tool_has_to_agree_with_the_reply_that_its_hooks_read(self) -> None:
    """The report can be of a retry that no hook shows, so it has to give the text and thinking of the reply. Under metadata_only, nothing of the reply is kept to compare them with."""

    def _play(c: _Conversation, report: dict[str, object], *, thinking: str = "", start: int = 1_000, at: int | None = None) -> None:
      fields: dict[str, object] = {"thinking": thinking} if thinking else {}
      if at is not None:
        fields["at"] = at
      c.pre(start, 0, n=1)
      c.reply(1, "Alpha", tool_calls=_RUN, **fields)
      c.tool(start + 100, start + 200, 2)
      kept = [call for call in c.state()["llm_timing"]["calls"] if {"text", "thought"} & set(call)]
      self.assertEqual(len(kept), 1 if c.privacy == "full" else 0)
      c.post(start + 300, 0, n=1, toolCalls=_RUN, **report)
      c.pre(start + 1_000, 1, n=3)
      c.reply(3, "Done")
      c.post(start + 1_500, 1, "Done", n=3)
      c.stop(start + 1_600)

    self._check("another text", lambda c: _play(c, {"modelOutput": "Bravo"}), {1: None, 3: None})
    self._check("text cut short", lambda c: _play(c, {"modelOutput": "Alpha", "modelOutputTruncated": True}), {1: None, 3: None})
    self._check("only the thinking", lambda c: _play(c, {"modelOutput": "", "modelThinking": "Plan"}, thinking="Plan"), {1: None, 3: None})
    self._check("the reply was made before the call", lambda c: _play(c, {}, start=5_000, at=1_000), {1: None, 3: None})
    self._check("no text", lambda c: _play(c, {}), {1: None, 3: 500})
    self._check("no text, the reply was made during the call", lambda c: _play(c, {}, start=5_000, at=5_050), {1: None, 3: 500})
    # Nothing of the reply may be saved under metadata_only, so a report with a
    # text cannot show that it is the same reply.
    for name, report, thinking in (("the same text", {"modelOutput": "Alpha"}, ""), ("the same text and thinking", {"modelOutput": "Alpha", "modelThinking": "Plan"}, "Plan")):
      for privacy, want in (("full", {1: None, 3: 500}), ("metadata_only", {1: None, 3: None})):
        with self.subTest(name, privacy=privacy):
          c = self.conv(privacy)
          c.user(0, "Q1")
          _play(c, report, thinking=thinking)
          self._assert_times(c, want)

    def _delayed(c: _Conversation) -> None:
      c.pre(1_000, 0, n=1)
      c.reply(1, "Alpha", tool_calls=_RUN)
      c.tool(1_200, 1_300, 2)
      c.post(1_400, 0, "Bravo", n=1, toolCalls=_RUN)
      c.pre(2_000, 1, n=3)
      c.post(2_500, 1, n=3)
      c.reply(3, "Bravo")
      c.stop(2_600, finalModelOutput="Bravo")

    # The report is of a retry whose reply comes later. That reply is not the next call's.
    self._check("the reply of the report comes later", _delayed, {1: None, 3: None})

  def test_report_with_a_thinking_but_no_text_times_no_reply_that_a_hidden_retry_can_follow(self) -> None:
    """A thinking alone does not tell one attempt's reply from the next one's. Output tokens without an output text show a text that was left out."""

    def _play(c: _Conversation, step: tuple[str, str], report: dict[str, object], *, late: bool = False, retried: bool = False, **stop: object) -> None:
      c.pre(1_000, 0, n=1)
      if not late:
        c.reply(1, step[0], thinking=step[1], model=PRO)
      c.post(5_500, 0, n=1, **report)
      if late:
        c.reply(1, step[0], thinking=step[1], model=PRO)
      if retried:
        c.error(2, "stream reset")
        c.reply(3, "Bravo", thinking="Plan", model=PRO)
      c.stop(5_600, **stop)

    plan = {"modelOutput": "", "modelThinking": "Plan"}
    omitted = {**plan, "usageMetadata": {"candidatesTokenCount": 25, "thoughtsTokenCount": 5}}
    for usage in ({}, {"usageMetadata": {"candidatesTokenCount": 9}}):
      self._check(f"retried, {usage}", lambda c: _play(c, ("Alpha", "Plan"), {**plan, **usage}, retried=True), {1: None, 3: None})
    self._check("retried, the reply has no text", lambda c: _play(c, ("", "Plan"), plan, retried=True, finalModelOutput="Bravo"), {1: None, 3: None})
    self._check("late, the Stop gives its text", lambda c: _play(c, ("Alpha", "Plan"), plan, late=True, finalModelOutput="Alpha"), {1: None})
    self._check("late, the reply has no text", lambda c: _play(c, ("", "Plan"), {**plan, "usageMetadata": {"candidatesTokenCount": 25}}, late=True), {1: None})
    self._check("the text left out", lambda c: _play(c, ("Visible answer omitted from report", "Plan"), omitted), {1: None})
    self._check("no field for a text", lambda c: _play(c, ("", "Plan"), {"modelThinking": "Plan"}), {1: None})

    def _two_calls(c: _Conversation) -> None:
      c.pre(1_000, 0, n=1)
      c.reply(1, "Visible answer omitted from report", thinking="Plan")
      c.post(1_300, 0, n=1, **omitted)
      c.pre(1_400, 1, n=2)
      c.reply(2, "Done")
      c.post(2_000, 1, "Done", n=2)
      c.stop(2_100)

    self._check("the text left out, then another call", _two_calls, {1: None, 2: None})
    # Thought tokens without a thinking text leave the reply's text to compare.
    thoughts = {"modelOutput": "Alpha", "usageMetadata": {"candidatesTokenCount": 9, "thoughtsTokenCount": 5}}
    self._check("only the thinking left out", lambda c: _play(c, ("Alpha", "Plan"), thoughts), {1: 4_500})

  def test_reply_that_cannot_be_told_from_another_leaves_the_next_call_without_a_time(self) -> None:
    """A reply cut short can be the report's, and so can any late one under metadata_only."""

    def _play(c: _Conversation, *, late: bool, text: str = "Partial", **fields: object) -> None:
      c.pre(1_000, 0, n=1)
      if not late:
        c.reply(1, text, **fields)
      c.post(1_800, 0, "Result", n=1)
      if late:
        c.reply(1, text, **fields)
      c.pre(2_500, 1, n=2)
      c.reply(2, "Result")
      c.post(3_200, 1, "Result", n=2)
      c.stop(3_300)

    self._check("thinking cut short", lambda c: _play(c, late=False, thinking="Check the f...[TRUNCATED]", truncated_fields=["thinking"]), {1: None, 2: None})
    self._check("late", lambda c: _play(c, late=True), {1: None, 2: None})
    self._check("the report's own", lambda c: _play(c, late=False, text="Result"), {1: 800, 2: 700})

  def test_reply_cut_short_or_with_a_secret_has_no_time_when_neither_the_report_nor_the_stop_has_a_text(self) -> None:
    """What is left of it can be the start of the real reply, which a hidden retry still writes."""

    def _play(c: _Conversation, step: dict[str, object]) -> None:
      c.pre(1_000, 0, n=1)
      c.post(1_500, 0, n=1)
      c.step(1, "PLANNER_RESPONSE", model=PRO, **step)
      c.stop(1_600)

    for step in (
        {"content": "Partial", "truncated_fields": ["content"]},
        {"content": "Alpha", "thinking": "Half", "truncated_fields": ["thinking"]},
        {"content": "Partial[TRUNCATED]"},
        {"content": "Alpha", "thinking": "Half[TRUNCATED]"},
        {"content": "password=example_1"},
    ):
      self._check(f"{step}", lambda c: _play(c, step), {1: None})
    self._check("whole", lambda c: _play(c, {"content": "Alpha", "thinking": "Half"}), {1: 500})

  def test_reply_cut_short_or_with_a_secret_leaves_the_next_call_without_a_time(self) -> None:
    """Its call's real reply can still come, also when the report has no text and a tool ran before or after the report."""

    def _play(c: _Conversation, step: dict[str, object], *, tool_first: bool) -> None:
      c.pre(1_000, 0, n=1)
      c.step(1, "PLANNER_RESPONSE", model=PRO, tool_calls=_RUN, **step)
      if tool_first:
        c.tool(1_100, 1_200, 2)
        c.post(1_300, 0, n=1, toolCalls=_RUN)
      else:
        c.post(1_100, 0, n=1, toolCalls=_RUN)
        c.tool(1_200, 1_300, 2)
      if c.privacy == "metadata_only":
        self.assertEqual([call for call in c.state()["llm_timing"]["calls"] if {"text", "thought"} & set(call)], [])
      c.pre(2_000, 1, n=3)
      c.post(2_500, 1, n=3)
      c.reply(3, "Retry answer")
      c.stop(2_600)

    for tool_first in (False, True):
      for step in (
          {"content": "Partial", "truncated_fields": ["content"]},
          {"content": "Partial[TRUNCATED]"},
          {"content": "password=example_1"},
      ):
        self._check(f"{step}, tool first: {tool_first}", lambda c: _play(c, step, tool_first=tool_first), {1: None, 3: None})
      self._check(f"whole, tool first: {tool_first}", lambda c: _play(c, {"content": "Partial"}, tool_first=tool_first), {1: None, 3: 500})

  def test_reply_whose_tools_were_cut_away_leaves_the_next_call_without_a_time(self) -> None:
    """The list can have named more tools than ran."""

    def _play(c: _Conversation, **asked: object) -> None:
      c.pre(1_000, 0, n=1)
      c.reply(1, "Run", **asked)
      c.post(1_300, 0, n=1)
      c.tool(1_400, 2_000, 2)
      c.pre(2_100, 1, n=3)
      c.reply(3, "Done")
      c.post(2_600, 1, "Done", n=3)
      c.stop(2_700)

    self._check("cut away", lambda c: _play(c, truncated_fields=["tool_calls"]), {1: None, 3: None})
    self._check("one left", lambda c: _play(c, tool_calls=_RUN, truncated_fields=["tool_calls"]), {1: None, 3: None})
    self._check("all there", lambda c: _play(c, tool_calls=_RUN), {1: None, 3: 500})

  def test_step_read_again_after_the_state_was_lost_gives_its_time_to_no_other_model(self) -> None:
    """The copy has the model of the hook that read it again, and no time. The time was of a call that named none."""
    for privacy in ("full", "metadata_only"):
      for at in (None, 1_100):
        with self.subTest(privacy=privacy, at=at):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1, model=None)
          c.reply(1, "Hi", at=at)
          c.post(1_300, 0, "Hi", n=1, model=None)
          c.stop(1_400)
          c.state_path().unlink()
          c.user(2, "Q2")
          c.pre(2_000, 0, user="Q2", n=3, model=FLASH)
          self.assertEqual([ms for *_, ms in c.llm()], [300, None])
          self.assertEqual([ms for _, ms in c.view()], [None])
          self.assertEqual(c.query3(), [None])

  def test_call_that_names_no_model_after_one_that_did_has_no_time(self) -> None:
    """Its hook rows name the model of the call before, and the dedup view can give that model to its reply."""

    def _turns(c: _Conversation, model: str | None, late: bool) -> None:
      c.pre(1_000, 0, n=1, model=model)
      c.reply(1, "One")
      c.post(1_300, 0, "One", n=1, model=model)
      c.stop(1_400)
      c.user(2, "Q2")
      c.pre(2_000, 0, user="Q2", n=3, model=None)
      if not late:
        c.reply(3, "Two")
      c.post(2_450, 0, "Two", n=3, model=None)
      if late:
        c.reply(3, "Two")
      c.stop(2_500, 2)

    def _calls(c: _Conversation, model: str | None, late: bool) -> None:
      c.pre(1_000, 0, n=1, model=model)
      c.reply(1, "Run", tool_calls=_RUN)
      c.post(1_300, 0, "Run", n=1, model=model)
      c.tool(1_400, 2_000, 2)
      c.pre(2_100, 1, n=3, model=None)
      if not late:
        c.reply(3, "Done")
      c.post(2_550, 1, "Done", n=3, model=None)
      if late:
        c.reply(3, "Done")
      c.stop(2_600)

    for privacy in ("full", "metadata_only"):
      for name, play, model, late, want in (
          ("next turn, late reply", _turns, FLASH, True, {1: 300, 3: None}),
          ("next turn", _turns, FLASH, False, {1: 300, 3: None}),
          ("next call, late reply", _calls, FLASH, True, {1: None, 3: None}),
          ("next call", _calls, FLASH, False, {1: None, 3: None}),
          # No call names a model, so there is none to give.
          ("no model at all, next turn", _turns, None, False, {1: 300, 3: 450}),
          ("no model at all, next call", _calls, None, False, {1: None, 3: 450}),
      ):
        with self.subTest(name, privacy=privacy):
          c = self.conv(privacy)
          c.user(0, "Q1")
          play(c, model, late)
          self._assert_times(c, want)
          timed = {(model, ms) for ms in want.values() if ms is not None}
          dedup = sql_tests._eval_views_in_sqlite(c.rows)["dedup"]
          self.assertEqual({(r["model"], r["total_latency_ms"]) for r in dedup if r["event_type"] == "LLM_RESPONSE" and r["total_latency_ms"] is not None}, timed)
          self.assertEqual({row for row in sql_tests._eval_sample_query3_rows(c.rows) if row[1] is not None}, timed)

  def test_steps_that_a_report_after_the_stop_reads_are_followed(self) -> None:
    """A report that comes again after its turn's Stop reads on, and the next turn's steps follow the ones it read."""

    def _play(c: _Conversation, case: str) -> object:
      c.pre(1_000, 0, n=1)
      if case != "late reply":
        c.reply(1, "A1")
      c.post(1_400, 0, "A1", n=1)
      c.stop(1_500)
      if case == "late reply":
        c.reply(1, "A1")
      elif case == "second reply":
        c.reply(2, "A1 more")
      else:
        c.step(2, "CHECKPOINT")
      c.post(1_600, 0, "A1", n=1)
      last = c.state()["llm_timing"]["last"]
      n = 2 if case == "late reply" else 3
      c.user(n, "Q2", at=1_950)
      c.pre(2_000, 0, user="Q2", n=n + 1)
      c.reply(n + 1, "A2", at=2_100)
      c.post(2_300, 0, "A2", n=n + 1)
      c.stop(2_400, 2)
      c.user(n + 2, "Q3")
      c.pre(3_000, 0, user="Q3", n=n + 3)
      c.reply(n + 3, "A3")
      c.post(3_250, 0, "A3", n=n + 3)
      c.stop(3_300, 3)
      return last

    for privacy in ("full", "metadata_only"):
      for case, last, want in (
          ("late reply", 1, {1: None, 3: 300, 5: 250}),
          # The second reply leaves the next turn in doubt.
          ("second reply", 2, {1: 400, 2: None, 4: None, 6: None}),
          ("checkpoint", 2, {1: 400, 4: 300, 6: 250}),
      ):
        with self.subTest(case, privacy=privacy):
          c = self.conv(privacy)
          c.user(0, "Q1")
          self.assertEqual(_play(c, case), last)
          if privacy == "metadata_only":
            # Nothing of the report is saved, so the one that comes again cannot be
            # told from a new one.
            want = {at: ms if at == 1 else None for at, ms in want.items()}
          self._assert_times(c, want)


class TestEachConditionOfATime(unittest.TestCase):
  """Drives `llm_timing` by itself. Each case changes one thing of an ordinary conversation, which costs a time.

  The conversation has two turns: a call that asks for a tool, the call after
  it, and a third call. Its events have names, so that a case can drop, change
  or replace them.
  """

  _TURNS = {
      "session": {"hook": "start"},
      "user1": {"step": 0, "type": "USER_INPUT"},
      "pre1": {"hook": "pre", "ms": 1_000, "initialNumSteps": 1, "invocationNum": 0},
      "reply1": {"step": 1, "at": 1_001, "tool_calls": _RUN},
      "post1": {"hook": "post", "ms": 1_300, "initialNumSteps": 1, "invocationNum": 0, "modelOutput": "Done"},
      "pretool": {"hook": "pretool", "stepIdx": 2},
      "tool": {"step": 2, "at": 1_400, "type": "RUN_COMMAND"},
      "posttool": {"hook": "posttool", "stepIdx": 2},
      "pre2": {"hook": "pre", "ms": 2_000, "initialNumSteps": 3, "invocationNum": 1},
      "reply2": {"step": 3, "at": 2_001},
      "post2": {"hook": "post", "ms": 2_500, "initialNumSteps": 3, "invocationNum": 1, "modelOutput": "Done"},
      "stop1": {"hook": "stop"},
      "user2": {"step": 4, "type": "USER_INPUT"},
      "pre3": {"hook": "pre", "ms": 5_000, "initialNumSteps": 5, "invocationNum": 0},
      "reply3": {"step": 5, "at": 5_001},
      "post3": {"hook": "post", "ms": 5_700, "initialNumSteps": 5, "invocationNum": 0, "modelOutput": "Done"},
      "stop2": {"hook": "stop"},
  }
  _ONE_CALL = {
      "session": {"hook": "start"},
      "user": {"step": 0, "type": "USER_INPUT"},
      "pre": {"hook": "pre", "ms": 1_000, "initialNumSteps": 1, "invocationNum": 0},
      "reply": {"step": 1, "at": 1_001},
      "post": {"hook": "post", "ms": 1_300, "initialNumSteps": 1, "invocationNum": 0, "modelOutput": "Done"},
      "stop": {"hook": "stop"},
  }
  _FAILURE = {
      "session": {"hook": "start"},
      "user": {"step": 0, "type": "USER_INPUT"},
      "pre1": {"hook": "pre", "ms": 1_000, "initialNumSteps": 1, "invocationNum": 0},
      "error1": {"step": 1, "at": 1_001, "type": "ERROR_MESSAGE", "content": "", "error": "boom"},
      "post1": {"hook": "post", "ms": 1_300, "initialNumSteps": 1, "invocationNum": 0, "error": "boom"},
      "pre2": {"hook": "pre", "ms": 2_000, "initialNumSteps": 2, "invocationNum": 1},
      "reply2": {"step": 2, "at": 2_001},
      "post2": {"hook": "post", "ms": 2_500, "initialNumSteps": 2, "invocationNum": 1, "modelOutput": "Done"},
      "stop": {"hook": "stop"},
  }

  def _times(self, events: list[dict[str, object]], privacy: str) -> dict[int, int]:
    """Runs the hooks as `handle_hook` does. Returns the times by step index."""
    timing: object = {"new": True}
    unread: list[dict[str, object]] = []
    out: dict[int, int] = {}
    for event in events:
      if "step" in event:
        step = {"step_index": event["step"], "type": "PLANNER_RESPONSE", "status": "DONE", "content": "Done", **event}
        if "at" in event:
          step["created_at"] = schema.iso_timestamp(datetime.fromtimestamp(int(str(event["at"])) / 1_000, tz=timezone.utc))
        unread.append(step)
        continue
      hook, now = event["hook"], int(str(event.get("ms", 0)))
      timing = llm_timing.sanitize(json.loads(json.dumps(timing)), privacy)
      named = llm_timing.identity(event, str)
      timing["gap"] = timing["gap"] or "gap" in event
      reported, error = None, event.get("error", "")
      no_reply_fields = hook == "post" and event.get("modelOutput") is None and event.get("modelThinking") is None
      if hook == "pretool":
        llm_timing.tool_began(timing, named.get("p"))
        continue
      if hook == "posttool":
        llm_timing.tool_ended(timing, named.get("p"))
      if hook == "post":
        reported = llm_timing.text_hashes(event.get("modelOutput"), event.get("modelThinking"), False, "{}|{}".format)
        asks = {"asks": event["asks"]} if "asks" in event else {}
        failed = 0 if not error else 1 if event.get("modelOutput") else 2
        if not llm_timing.call_reported(timing, named, now, reported, failed=failed, error=error or None, **asks):
          reported, error, no_reply_fields = {}, "", False
      if hook == "stop" and llm_timing.is_other_execution(timing, named):
        llm_timing.turn_ended(timing)
        error = ""
      elif hook == "stop" and error:
        llm_timing.turn_ended(timing, keep_failed=True)

      def says_failure(step: dict[str, object], digest: str | None, is_last: bool) -> bool:
        # The digest of an error is the error itself here.
        known = error if is_last and (hook == "post" or not digest) else digest
        return bool(known) and {step.get("error"), step["content"]} <= {known, None, ""}

      final = llm_timing.text_hashes(event.get("finalModelOutput"), "", False, "{}|{}".format) if hook == "stop" else None
      timed = llm_timing.read_steps(
          timing, unread, "{}|{}".format, schema.parse_iso_timestamp, reported=reported, renumbered="renumbered" in event, final=final,
          says_failure=says_failure, no_reply_fields=no_reply_fields,
      )
      unread = []
      if hook == "start":
        llm_timing.session_started(timing, "no transcript" not in event)
      if hook == "pre":
        llm_timing.call_started(timing, named, now)
      if hook in ("post", "stop"):
        out.update({at: call["ms"] for at, call in timed.items()})
      if hook == "stop":
        llm_timing.turn_ended(timing)
    return out

  def _check(self, base: dict[str, dict[str, object]], cases: list[tuple[str, dict[str, object], dict[int, int]]], privacy: str = "full") -> None:
    """A case changes named events: None drops one, a dict changes its fields, a list of events and names replaces it."""
    for name, changes, want in cases:
      with self.subTest(name):
        self.assertLessEqual(set(changes), set(base))
        events: list[dict[str, object]] = []
        for key, event in base.items():
          change = changes.get(key, {})
          if isinstance(change, dict):
            events.append({**event, **change})
          for new in change if isinstance(change, list) else ():
            events.append(base[new] if isinstance(new, str) else new)
        self.assertEqual(self._times(events, privacy), want)

  def test_ordinary_conversations(self) -> None:
    for privacy in ("full", "metadata_only"):
      late = {"reply2": None, "post2": ["post2", "reply2"]}
      textless = {**self._TURNS["post2"], "modelOutput": None}
      # The tool runs before the report. The call gets no time, the next one does.
      report = {**self._TURNS["post1"], "ms": 1_900}
      tool_first = {"post1": None, "posttool": ["posttool", report]}
      late_step = {"post1": None, "tool": None, "posttool": ["posttool", report, "tool"]}
      # Nothing of the reply that the tool's hook read may be saved under
      # metadata_only, so a report with a text cannot show that it is the same.
      after_tool_first = {3: 500, 5: 700} if privacy == "full" else {5: 700}
      self._check(self._TURNS, [
          ("as it is", {}, {3: 500, 5: 700}),
          # Nothing of the text may be saved, so nothing can tell whose the reply
          # is, nor where the next call starts.
          ("late reply", late, {3: 500, 5: 700} if privacy == "full" else {}),
          ("no field for a text in the report", {"post2": {"modelOutput": None}}, {3: 500, 5: 700}),
          # More of the call can still come, so only the Stop can time its reply.
          ("no text in the report", {"post2": {"modelOutput": ""}}, {5: 700}),
          ("no text in the report, late reply", {"reply2": None, "post2": [textless, "reply2"]}, {3: 500, 5: 700}),
          ("tool before the report", tool_first, after_tool_first),
          ("tool before the report, late step", late_step, after_tool_first),
          ("tool before a report without a text", {"post1": None, "posttool": ["posttool", {**report, "modelOutput": None}]}, {3: 500, 5: 700}),
          ("the report names the reply's tool", {"post1": {"asks": 1}}, {3: 500, 5: 700}),
          # The tool's step was read before, so the report does not count it again.
          ("tool before the report that names it", {"post1": None, "posttool": ["posttool", {**report, "asks": 1}]}, after_tool_first),
      ], privacy)
      self._check(self._ONE_CALL, [("as it is", {}, {1: 300})], privacy)

  def test_start_of_a_call(self) -> None:
    twice = {"posttool": ["posttool", {**self._TURNS["pre1"], "ms": 1_800}]}
    no_second_call = {"pre2": {"initialNumSteps": None}, "reply2": None, "post2": None, "user2": {"step": 3}, "pre3": {"initialNumSteps": 4}, "reply3": {"step": 4}, "post3": {"initialNumSteps": 4}}
    note = {"step": 3, "type": "SYSTEM_MESSAGE"}
    note_before = {"pre2": [note, "pre2"], "reply2": {"step": 4}, "user2": {"step": 5}, "pre3": {"initialNumSteps": 6}, "reply3": {"step": 6}, "post3": {"initialNumSteps": 6}}
    self._check(self._TURNS, [
        ("the call before has no report", {"post1": None}, {5: 700}),
        ("the call before began twice", twice, {5: 700}),
        ("no first step index, and nothing else of the call", no_second_call, {}),
        ("its first step was there already", note_before, {6: 700}),
        ("an earlier hook named a later step", {"post1": ["post1", {"hook": "post", "initialNumSteps": 9}]}, {}),
        ("a tool still runs", {"posttool": None}, {5: 700}),
        ("a tool hook without a step index", {"posttool": ["posttool", {"hook": "pretool"}, {"hook": "posttool"}]}, {5: 700}),
        ("a tool was there before the report", {"tool": {"at": 1_200}}, {5: 700}),
    ])

  def test_first_call_of_a_conversation(self) -> None:
    after_a_reply = {"session": None, "user": ["user", {"step": 1}, "session"], "pre": {"initialNumSteps": 2}, "reply": {"step": 2}, "post": {"initialNumSteps": 2}}
    self._check(self._ONE_CALL, [
        ("no SessionStart", {"session": None}, {}),
        ("SessionStart after the prompt", {"session": None, "user": ["user", "session"]}, {1: 300}),
        ("SessionStart after a reply", after_a_reply, {}),
        ("SessionStart finds no transcript", {"session": {"no transcript": True}}, {}),
        ("SessionStart twice", {"session": ["session", "session"]}, {1: 300}),
        ("a call was before it", {"pre": {"invocationNum": 1}, "post": {"invocationNum": 1}}, {}),
    ])

  def test_report_of_a_call(self) -> None:
    after_the_tool = {"post1": None, "posttool": ["posttool", {**self._TURNS["post1"], "stepIdx": 2}]}
    cut = {"reply2": {"content": "D[TRUNCATED]"}, "post2": {"modelOutput": "D[TRUNCATED]"}}
    self._check(self._TURNS, [
        ("failed", {"post2": {"error": "e"}}, {}),
        ("other first step", {"post2": {"initialNumSteps": 4}}, {}),
        ("no first step", {"post2": {"initialNumSteps": None}}, {}),
        ("other execution", {"post2": {"executionId": "e2"}}, {}),
        ("model given only here", {"post2": {"modelName": PRO}}, {}),
        ("model given only at the start", {"pre2": {"modelName": PRO}}, {}),
        ("other prompt", {"pre2": {"lastUserInput": "Q1"}, "post2": {"lastUserInput": "Q2"}}, {}),
        ("names another step than the reply that was read before", after_the_tool, {5: 700}),
        ("comes after the Stop", {"post2": None, "reply2": None, "stop1": ["stop1", "reply2", "post2"]}, {}),
        ("comes twice", {"reply2": None, "post2": ["post2", {**self._TURNS["post2"], "ms": 2_900}, "reply2"]}, {}),
        ("before the start", {"post2": {"ms": 1_900}, "reply2": [{"step": 3}]}, {5: 700}),
        ("an hour later", {"post2": {"ms": 3_602_001}}, {5: 700}),
        # A cut reply can also be another call's, so the next call has no time either.
        ("text cut short", cut, {}),
        ("names tools that it cannot count", {"post1": {"asks": None}}, {5: 700}),
        # The tool that did not run yet can still run.
        ("names more tools than ran", {"post1": {"asks": 2}}, {5: 700}),
        ("names a tool that the reply does not ask for", {"post2": {"asks": 1}}, {}),
        ("only a thinking, and the reply has a text", {"post2": {"modelOutput": None, "modelThinking": "Plan"}, "reply2": {"thinking": "Plan"}}, {}),
        # The rest of the call can still come, so only the Stop could time the reply.
        ("only a thinking, as in the reply", {"post2": {"modelOutput": None, "modelThinking": "Plan"}, "reply2": {"content": "", "thinking": "Plan"}}, {5: 700}),
    ])

  def test_report_after_a_tool(self) -> None:
    """A tool's hook read the reply before the report, which can be of a retry that no hook shows."""
    report = {**self._TURNS["post1"], "ms": 1_900}

    def tool_first(**changes: object) -> dict[str, object]:
      return {"post1": None, "posttool": ["posttool", {**report, **changes}]}

    for privacy in ("full", "metadata_only"):
      self._check(self._TURNS, [
          # The tool that did not run yet can still run.
          ("names more tools than ran", tool_first(asks=2, modelOutput=None), {5: 700}),
          ("another text", tool_first(modelOutput="Next"), {5: 700}),
          ("text cut short", tool_first(modelOutput="D[TRUNCATED]"), {5: 700}),
          ("no text", tool_first(modelOutput=None), {3: 500, 5: 700}),
          ("the reply was made before the call", {**tool_first(modelOutput=None), "reply1": {"at": 999}}, {5: 700}),
      ], privacy)

  def test_reply_of_a_call(self) -> None:
    named = {"pre2": {"modelName": PRO}, "post2": {"modelName": PRO}}
    second = {"reply2": ["reply2", {"step": 4}], "user2": {"step": 5}, "pre3": {"initialNumSteps": 6}, "reply3": {"step": 6}, "post3": {"initialNumSteps": 6}}

    def read_at_stop(**stop: object) -> dict[str, object]:
      return {"reply2": None, "stop1": ["reply2", {**self._TURNS["stop1"], **stop}]}

    self._check(self._TURNS, [
        ("asks for a tool", {"reply2": {"tool_calls": _RUN}}, {}),
        ("malformed tool calls", {"reply2": {"tool_calls": "x"}}, {}),
        ("tool calls as an empty map", {"reply2": {"tool_calls": {}}}, {}),
        ("tool calls as false", {"reply2": {"tool_calls": False}}, {}),
        ("tool calls that are not tool calls", {"reply1": {"tool_calls": ["run_command"]}}, {5: 700}),
        ("tool calls cut", {"reply2": {"truncated_fields": ["tool_calls"]}}, {}),
        ("failed", {"reply2": {"error": "e"}}, {}),
        ("not done", {"reply2": {"status": "RUNNING"}}, {}),
        ("not the step that the report names", {"post2": {"stepIdx": 4}}, {}),
        ("other call number", {"reply2": {"call_index": 0}}, {}),
        ("other model", {**named, "reply2": {"model": FLASH}}, {}),
        ("other text", {"post2": {"modelOutput": "Next"}}, {}),
        ("text cut short", {"reply2": {"truncated_fields": ["content"]}}, {}),
        ("read by the Stop", read_at_stop(), {3: 500, 5: 700}),
        ("read by the Stop, which gives it as the last reply", read_at_stop(finalModelOutput="Done"), {3: 500, 5: 700}),
        ("read by the Stop, which gives another last reply", read_at_stop(finalModelOutput="Next"), {}),
        ("made before the call", {"reply2": {"at": 1_999}}, {}),
        ("made after the report", {"reply2": {"at": 2_501}}, {}),
        ("made at no known time", {"reply2": [{"step": 3, "created_at": "soon"}]}, {}),
        ("a second one follows", second, {}),
        ("a second one follows, and the report has no field for a text", {**second, "post2": {"modelOutput": None}}, {}),
        ("no time in it, after a call that was not ordinary", {"post1": None, "reply3": [{"step": 5}]}, {}),
        ("no time in it, after ordinary calls", {"reply2": [{"step": 3}], "reply3": [{"step": 5}]}, {3: 500, 5: 700}),
    ])

  def test_step_of_a_failed_call(self) -> None:
    echo = {"type": "PLANNER_RESPONSE", "content": "boom", "error": None}
    three = {"pre2": {"initialNumSteps": 3}, "reply2": {"step": 3}, "post2": {"initialNumSteps": 3}}
    late = {"error1": None, "post1": ["post1", "error1"]}
    one_call: dict[str, object] = {"pre2": None, "reply2": None, "post2": None}
    late_call: dict[str, object] = {**one_call, **late}
    for privacy in ("full", "metadata_only"):
      is_full = privacy == "full"
      self._check(self._FAILURE, [
          ("as it is", {}, {1: 300, 2: 500}),
          ("an echo", {"error1": echo}, {1: 300, 2: 500}),
          ("a planner step with an error", {"error1": {"type": "PLANNER_RESPONSE", "status": "ERROR"}}, {1: 300, 2: 500}),
          ("an echo, then its message", {**three, "error1": [{**self._FAILURE["error1"], **echo}, {**self._FAILURE["error1"], "step": 2}]}, {1: 300, 3: 500}),
          # Something else in the failed call's part, so nothing in it is certain.
          ("two messages", {**three, "error1": ["error1", {**self._FAILURE["error1"], "step": 2}]}, {}),
          ("a message, then a reply", {**three, "error1": ["error1", {"step": 2, "at": 1_002}]}, {}),
          ("another error", {"error1": {"error": "bang"}}, {}),
          ("a real reply", {"error1": {"type": "PLANNER_RESPONSE", "content": "Done", "error": None}}, {}),
          ("an error with a part of a reply", {"post1": {"modelOutput": "Do"}}, {}),
          ("the report gives no error", {"post1": {"error": None}}, {}),
          ("the step names another call", {"error1": {"call_index": 1}}, {}),
          ("made before the call", {"error1": {"at": 999}}, {}),
          ("made after the report", {"error1": {"at": 1_301}}, {}),
          ("the report names a tool", {"post1": {"asks": 1}}, {}),
          # Once the next call runs, a late step has no time. What the state keeps
          # under full still shows that it is the failed call's.
          ("late step", late, {2: 500} if is_full else {}),
          ("late step, read with the reply", {"error1": None, "post1": ["post1", "pre2", "error1"], "pre2": None}, {2: 500} if is_full else {}),
          ("the reply after it has no text", {"post2": {"modelOutput": None}}, {1: 300}),
          ("the reply after it has no text, late", {"reply2": None, "post2": [{**self._FAILURE["post2"], "modelOutput": None}, "reply2"]}, {1: 300}),
          ("read by the Stop", {**late_call, "stop": {"error": "boom"}}, {1: 300}),
          ("read by a Stop without an error", late_call, {1: 300} if is_full else {}),
          ("read by a Stop with another error", {**late_call, "stop": {"error": "bang"}}, {1: 300} if is_full else {}),
          ("read by a Stop of another execution", {**late_call, "pre1": {"executionId": "e2"}, "post1": {"executionId": "e2", "stepIdx": 1}, "stop": {"error": "boom", "executionId": "e1"}}, {}),
      ], privacy)

  def test_retry_that_starts_where_the_failed_call_did(self) -> None:
    """The failed call wrote no step, or its step is late. Only a text of the retry's own report tells its reply."""
    silent = {"error1": None, "pre2": {"initialNumSteps": 1}, "reply2": {"step": 1}, "post2": {"initialNumSteps": 1}}
    message = {**self._FAILURE["error1"], "at": 2_001}
    fails_too = {**self._FAILURE["post2"], "initialNumSteps": 1, "modelOutput": None, "error": "boom"}
    again = {**self._FAILURE["pre1"], "ms": 1_500}
    self._check(self._FAILURE, [
        ("the retry gives a text", silent, {1: 500}),
        ("the retry gives none", {**silent, "post2": {"initialNumSteps": 1, "modelOutput": None}}, {}),
        ("the late step comes before its reply", {**silent, "reply2": [message, {"step": 2, "at": 2_002}]}, {}),
        ("the retry fails too", {**silent, "reply2": [message], "post2": [fails_too]}, {}),
        # The first report can be the second start's.
        ("the failed call began twice", {**silent, "pre1": ["pre1", again]}, {}),
        ("the failed call gave a part of a reply", {**silent, "post1": {"modelOutput": "Do"}}, {}),
        ("a step was there already", {**silent, "pre2": [{"step": 1, "type": "SYSTEM_MESSAGE"}, {**self._FAILURE["pre2"], "initialNumSteps": 1}], "reply2": {"step": 2}}, {}),
    ])

  def test_error_that_two_calls_share(self) -> None:
    """A message after an echo can be of either call. Another echo, or a message after a message, is the second one's."""
    echo = {**self._FAILURE["error1"], "type": "PLANNER_RESPONSE", "content": "boom", "error": None}
    second = {**self._FAILURE["post2"], "modelOutput": None, "error": "boom"}
    for name, first_step, second_step, want in (
        ("a message after an echo", echo, self._FAILURE["error1"], {1: 300}),
        ("two echoes", echo, echo, {1: 300, 2: 500}),
        ("two messages", self._FAILURE["error1"], self._FAILURE["error1"], {1: 300, 2: 500}),
    ):
      self._check(self._FAILURE, [(name, {"error1": [first_step], "reply2": [{**second_step, "step": 2, "at": 2_001}], "post2": [second]}, want)])

  def test_report_of_another_execution(self) -> None:
    """The running call only keeps its time beside one that is known to be an earlier call's."""
    ours = {"pre3": {"executionId": "e2"}, "post3": {"executionId": "e2"}}

    def beside(**changes: object) -> dict[str, object]:
      other = {"hook": "post", "ms": 5_100, "initialNumSteps": 3, "executionId": "e1", "modelOutput": "Other", **changes}
      return {**ours, "pre3": [{**self._TURNS["pre3"], "executionId": "e2"}, other]}

    late: dict[str, object] = {"reply3": None, "stop2": ["reply3", {"hook": "stop", "executionId": "e2"}]}
    textless = {"post3": {"executionId": "e2", "modelOutput": None}}
    for privacy in ("full", "metadata_only"):
      self._check(self._TURNS, [
          ("none", ours, {3: 500, 5: 700}),
          ("of an earlier step", beside(), {3: 500, 5: 700}),
          ("of an earlier step, and the running call's has no field for a text", {**beside(), **textless}, {3: 500}),
          ("of the step before", beside(initialNumSteps=4), {3: 500, 5: 700}),
          ("of the same step", beside(initialNumSteps=5), {3: 500}),
          ("of a later step", beside(initialNumSteps=6), {3: 500}),
          ("of no known step", beside(initialNumSteps=None), {3: 500}),
          ("its own step is before the call", beside(stepIdx=4), {3: 500, 5: 700}),
          ("its own step is in the call's part", beside(stepIdx=5), {3: 500}),
          ("of no known execution", beside(executionId=None), {3: 500}),
          ("of the same execution", beside(executionId="e2"), {3: 500}),
          ("of another model", beside(modelName=FLASH), {3: 500}),
          ("with an error", beside(modelOutput=None, error="boom"), {3: 500, 5: 700}),
          ("the running call names no execution", {**beside(), "pre3": ["pre3", {"hook": "post", "initialNumSteps": 3, "executionId": "e1"}], "post3": {}}, {3: 500}),
          # A late step of the other call can stand there, so the reply needs a text.
          ("the running call reports no text", {**beside(), **late, **textless}, {3: 500}),
          ("the running call reports no text, and there is none", {**ours, **late, **textless}, {3: 500, 5: 700}),
      ], privacy)

  def test_stop_of_another_execution(self) -> None:
    """The execution ID tells it, or its number if one of the two has no ID."""

    def at_stop(ours: dict[str, object], **stop: object) -> dict[str, object]:
      return {"pre": ours, "reply": None, "post": {**ours, "modelOutput": None}, "stop": ["reply", {"hook": "stop", **stop}]}

    self._check(self._ONE_CALL, [
        ("of the call's", at_stop({"executionId": "e2"}, executionId="e2"), {1: 300}),
        ("of another", at_stop({"executionId": "e2"}, executionId="e1"), {}),
        ("of the call's by its number", at_stop({"executionNum": 2}, executionNum=2), {1: 300}),
        ("of another by its number", at_stop({"executionNum": 2}, executionNum=1), {}),
        ("the ID counts, not the number", at_stop({"executionId": "e2", "executionNum": 2}, executionId="e2", executionNum=1), {1: 300}),
        ("the number counts without an ID", at_stop({"executionId": "e2", "executionNum": 2}, executionNum=1), {}),
        ("of no known one", at_stop({"executionId": "e2"}), {1: 300}),
        ("the call names none", at_stop({}, executionId="e1", executionNum=1), {1: 300}),
    ])

  def test_tools_of_a_reply_whose_list_was_cut(self) -> None:
    """`truncated_fields` is read as the hooks read it: a name in any case, or a flag that is set."""
    for cut in (["toolCalls"], ["TOOL_CALLS"], [" tool_calls "], "toolCalls", {"toolCalls": True}, True):
      with self.subTest(cut=cut):
        self.assertIsNone(llm_timing._tools_asked({"tool_calls": _RUN, "truncated_fields": cut}))
    for cut in (None, [], ["content"], "content", {"tool_calls": False}):
      with self.subTest(cut=cut):
        self.assertEqual(llm_timing._tools_asked({"tool_calls": _RUN, "truncated_fields": cut}), 1)

  def test_reading_the_transcript(self) -> None:
    late = {"reply2": None, "post2": ["post2", {"hook": "pretool", "stepIdx": 4}, "reply2"]}
    three_tools: dict[str, object] = {
        "reply1": {"tool_calls": _RUN * 3},
        "pretool": [{"hook": "pretool", "stepIdx": i} for i in (2, 3, 4)],
        "posttool": [{"hook": "posttool", "stepIdx": i} for i in (2, 3, 4)],
        "user2": None, "pre3": None, "reply3": None, "post3": None,
        "pre2": {"initialNumSteps": 5},
        "reply2": None,
    }
    tools = [{"step": i, "at": 1_400, "type": "RUN_COMMAND"} for i in (3, 4)]
    report = {**self._TURNS["post2"], "initialNumSteps": 5}
    reply = {**self._TURNS["reply2"], "step": 5}
    self._check(self._TURNS, [
        ("a step is missing", {"tool": None}, {}),
        ("another file", {"post2": {"renumbered": True}}, {}),
        ("a line was left out", {"post2": {"gap": True}}, {}),
        ("a tool hook before a late reply", late, {}),
        ("SessionStart before a late reply", {"reply2": None, "post2": ["post2", "session", "reply2"]}, {5: 700}),
        ("late reply after the Stop", {"reply2": None, "stop1": ["stop1", "reply2", "stop1"]}, {5: 700}),
        ("late steps of the call before", {**three_tools, "post2": [*tools, report, reply]}, {5: 500}),
        ("late steps of the call before in pieces", {**three_tools, "post2": [tools[0], report, tools[1], reply]}, {}),
    ])


class TestLatencyState(_LatencyTestCase):
  """What the state keeps for the latencies."""

  def test_rows_do_not_depend_on_the_latency_state(self) -> None:
    """Without the feature the same rows are written, apart from `latency_ms`."""

    def run(c: _Conversation) -> list[dict[str, object]]:
      c.user(0, "Q1")
      c.pre(1_000, 0, n=1)
      c.reply(1, "Run")
      c.post(1_300, 0, "Run", n=1)
      c.tool(1_400, 2_000, 2)
      c.pre(2_100, 1, n=3)
      c.pre(2_500, 1, n=3, model=FLASH)
      c.post(2_700, 1, "Late", n=3)
      c.post(3_000, 1, model=FLASH, n=3, error="boom")
      c.pre(3_100, 1, n=3, model=FLASH)
      c.post(3_500, 1, "Done", model=FLASH, n=3)
      c.reply(3, "Late")
      c.error(4, "boom")
      c.reply(5, "Done")
      c.stop(3_600)
      c.post(3_700, 1, "Done", model=FLASH, n=3)
      return [
          {k: v for k, v in r.items() if k in ("event_type", "status", "error_message", "content", "attributes")}
          for r in c.rows
      ]

    timed = self.conv()
    with_times = run(timed)
    self.assertEqual([ms for *_, ms in timed.llm() if ms is not None], [300])
    untimed = self.conv()
    with mock.patch.object(llm_timing, "call_reported", return_value=None):
      without_times = run(untimed)
    self.assertEqual([ms for *_, ms in untimed.llm() if ms is not None], [])
    strip = json.dumps(with_times).replace(str(timed.root), "")
    self.assertEqual(strip, json.dumps(without_times).replace(str(untimed.root), ""))

  def test_nothing_of_a_replys_text_is_left_once_the_turn_stopped_or_in_a_replay_checkpoint(self) -> None:
    """The state after an idle Stop, and a replay checkpoint, tell no part of a reply or of its thinking.

    Two conversations differ only in these texts, whose step never came. Their
    latency state differs in the signatures of the whole texts alone, and under
    metadata_only in nothing. A replay checkpoint has no latency state.
    """
    texts = (
        ("A synthetic private reply for an internal product draft.", "Consider a private plan before answering the user."),
        ("B another wholly unrelated text of the very same length!", "Take some other steps that nobody should ever rea."),
    )
    self.assertEqual(*([len(text) for text in pair] for pair in texts))
    for privacy in ("full", "metadata_only"):
      timings = []
      for out, think in texts:
        c = self.conv(privacy)
        c.pre(1_000, 0, n=1)
        c.post(1_300, 0, out, n=1, modelThinking=think)
        running = c.state()
        c.stop(1_500)
        stopped = c.state()
        for name, doc in (
            ("stopped", stopped),
            ("stopped replay", state._build_replay_checkpoint(stopped, privacy_mode=privacy, env=c.env)),
            ("running replay", state._build_replay_checkpoint(running, privacy_mode=privacy, env=c.env)),
        ):
          with self.subTest(privacy=privacy, doc=name):
            assert doc is not None
            if name != "stopped":
              self.assertNotIn("llm_timing", doc)
            if name != "running replay":
              dump = json.dumps(doc)
              for text in (out, think):
                for i in range(len(text) - 7):
                  self.assertNotIn(text[i : i + 8], dump)
        timings.append((running["llm_timing"], stopped["llm_timing"]))
      with self.subTest(privacy=privacy):
        # After the Stop, the call only still accounts for its step.
        self.assertEqual([[c.get("ms") for c in t["calls"]] for t in timings[0]], [[None, 300], [None, None]])
        for one, other in zip(*timings):
          self.assertEqual((len(one["calls"]), len(other["calls"])), (2, 2))
          calls = list(zip(one.pop("calls"), other.pop("calls")))
          self.assertEqual(one, other)
          for a, b in calls:
            differing = {k for k in {**a, **b} if a.get(k) != b.get(k)}
            self.assertEqual(differing, {"text", "thought"} & {*a} if privacy == "full" else set())
            self.assertLessEqual(max((len(str(v)) for v in a.values()), default=0), 16)

  def test_no_signature_of_a_reply_is_saved_once_the_conversation_sends_no_text(self) -> None:
    """The latency state keeps no signature of a reply, or of an error, once no text may be sent.

    Only full keeps them (see llm_timing.sanitize). A conversation that turns
    metadata_only, as a child workspace may tell it to, can save its state
    before the latencies are read again under that mode: what is saved then,
    and what an event puts back, holds nothing of them. What metadata_only
    keeps itself stays, and so does what tells that a conversation is new.
    What cannot be told apart from a signature goes as well.
    """
    c = self.conv()
    c.pre(1_000, 0, n=1)
    c.post(1_300, 0, "A private reply", n=1, modelThinking="A private plan")
    raw = c.state_path().read_bytes()
    full = json.loads(raw)["llm_timing"]
    self.assertEqual(full["privacy_mode"], "full")
    self.assertTrue(any({"text", "thought"} <= set(call) for call in full["calls"]))
    for how in ("dropped", "committed", "put_back"):
      with self.subTest(how=how):
        doc = json.loads(raw)
        if how == "dropped":
          timing = doc["llm_timing"]
          state._drop_text_for_privacy_mode(doc, "metadata_only")
          # Where the hook still holds it, it holds nothing of them either.
          self.assertIs(doc["llm_timing"], timing)
        elif how == "committed":
          doc["privacy_mode"] = "metadata_only"
          st_dir = self.root / "restricted"
          state.commit_locked_state(st_dir, "conv", doc, unlink_replay=False, env=c.env)
          doc = json.loads(next(st_dir.glob("conv-*.json")).read_text(encoding="utf-8"))
        else:
          put_back = state._sanitize_rollback_bytes(raw, privacy_mode="metadata_only", env=c.env)
          assert put_back is not None
          doc = json.loads(put_back)
        self.assertEqual(doc["llm_timing"], {})
    restricted = self.conv("metadata_only")
    restricted.pre(1_000, 0, n=1)
    restricted.post(1_300, 0, "A private reply", n=1, modelThinking="A private plan")
    own = restricted.state()["llm_timing"]
    self.assertEqual(own["privacy_mode"], "metadata_only")
    for kept in (own, {"new": True}, {}):
      with self.subTest(kept=kept):
        doc = {"llm_timing": json.loads(json.dumps(kept))}
        state._drop_text_for_privacy_mode(doc, "metadata_only")
        self.assertEqual(doc["llm_timing"], kept)
    signed = full["calls"][-1]
    failed = {k: v for k, v in signed.items() if k not in ("text", "thought")} | {"failed": True, "error": "0" * 16}
    for damaged in ([signed], {**full, "calls": []}, {**own, "calls": [signed]}, {**own, "calls": [failed]}, {**own, "calls": signed}, {**own, "calls": ["text"]}):
      with self.subTest(damaged=damaged):
        doc = {"llm_timing": json.loads(json.dumps(damaged))}
        state._drop_text_for_privacy_mode(doc, "metadata_only")
        self.assertEqual(doc["llm_timing"], {})

  def test_state_stays_small(self) -> None:
    c = self.conv()
    c.user(0, "Q1")
    for i in range(1, 59):
      c.pre(1_000 * i, i - 1, n=i, model=f"model-{i}", executionId="e" * 5_000)
      # Each call takes its own time, and its reply only comes after all of them.
      c.post(1_000 * i + 100 + i, i - 1, "x" * 2_000, n=i, stepIdx=i, model=f"model-{i}", executionId="e" * 5_000, modelThinking="y" * 5_000)
    timing = c.state()["llm_timing"]
    self.assertLessEqual(len(timing["calls"]), 16)
    self.assertLess(len(json.dumps(timing)), 8_000)
    # The steps leave out the thinking, so that one hook can read all of them.
    for i in range(1, 59):
      c.reply(i, "x" * 2_000, at=1_000 * i + 50)
    c.pre(59_000, 58, n=59, model="model-59")
    c.reply(59, "Done", at=59_100)
    c.post(59_159, 58, "Done", n=59, stepIdx=59, model="model-59")
    for i in range(60, 160):
      c.fire("pretool", 60_000 + i, toolCall={"id": f"t{i}", "name": "run_command", "args": {}}, stepIdx=i)
    timing = c.state()["llm_timing"]
    self.assertEqual({key: len(timing[key]) for key in ("tools", "open")}, {"tools": 64, "open": 64})
    self.assertLessEqual(len(timing["calls"]), 16)
    self.assertLess(len(json.dumps(timing)), 8_000)
    c.stop(70_000)
    # What no longer had room cost times, and gave none to another call.
    rows = [(json.loads(str(r["attributes"])), _total_ms(r)) for r in c.rows if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual([(a.get("step_index"), ms) for a, ms in rows if ms is not None], [(59, 159)])

  def test_other_privacy_mode_starts_afresh(self) -> None:
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0, n=1)
    c.reply(1, "Hi")
    c.privacy = "metadata_only"
    c.post(1_300, 0, n=1)
    self.assertEqual([_total_ms(r) for r in c.rows if r["event_type"] == "LLM_RESPONSE"], [None])

  def test_metadata_only_state_with_a_hash_of_a_reply_starts_afresh(self) -> None:
    """Only `full` keeps hashes of a reply or of an error, so nothing is compared with one under metadata_only."""
    for key in (None, "text", "thought", "error"):
      with self.subTest(key=key):
        c = self.conv("metadata_only")
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        if key:
          doc = c.state()
          doc["llm_timing"]["calls"][-1][key] = "0" * 16
          c.state_path().write_text(json.dumps(doc), encoding="utf-8")
        c.reply(1, "Hi")
        c.post(1_300, 0, "Hi", n=1)
        self.assertEqual([_total_ms(r) for r in c.rows if r["event_type"] == "LLM_RESPONSE"], [None] if key else [300])
        self.assertEqual(list(c.root.rglob("errors.log")), [])

  def test_malformed_latency_state_is_dropped_and_loses_no_row(self) -> None:
    """What the state said of older calls is lost with it, so the report can be one of theirs.

    Each case damages one thing of the state as the call's PreInvocation left it.
    """

    def field(**fields: object) -> Callable[[dict[str, object]], object]:
      """Changes fields of the state. One set to `...` is taken out."""
      return lambda timing: {k: v for k, v in {**timing, **fields}.items() if v is not ...}

    def calls(change: Callable[[dict[str, object], dict[str, object]], object]) -> Callable[[dict[str, object]], object]:
      """Gives the calls that `change` makes of the first entry and the running call."""
      return lambda timing: {**timing, "calls": change(*timing["calls"])}

    def running(**fields: object) -> Callable[[dict[str, object]], object]:
      """Changes fields of the running call. One set to `...` is taken out."""
      return calls(lambda first, call: [first, {k: v for k, v in {**call, **fields}.items() if v is not ...}])

    for name, change, want in (
        ("as it was", field(), 300),
        ("count of tools read", running(done=1), 300),
        ("count of tools read as text", running(done="1"), None),
        ("flags of a call that is not failed", running(failed=False, echo=False, proof=False, late=False, again=False), 300),
        ("names of an execution", running(exec="0" * 16, num=2), 300),
        ("failed as a number", running(failed=1), None),
        ("error as a flag", running(error=True), None),
        ("execution as a number", running(exec=2), None),
        ("execution number as text", running(num="2"), None),
        ("text", lambda timing: "x", None),
        ("list", lambda timing: [], None),
        ("start as text", running(t="1"), None),
        ("start as a fraction", calls(lambda first, call: [first, {**call, "t": call["t"] + 0.5}]), None),
        ("negative start", running(t=-1), None),
        ("start as a flag", running(t=True), None),
        ("time too long", running(ms=10**25), None),
        ("running call without what its hook named", running(who=...), None),
        ("names as a number", running(who=7), None),
        ("model as nothing", running(model=None), None),
        ("call number as text", running(c="0"), None),
        ("unknown name", running(z=1), None),
        ("flag as a number", running(odd=0), None),
        ("call without a flag", running(closed=...), None),
        ("no calls", field(calls=[]), None),
        ("too many calls", calls(lambda first, call: [{**call, "n": i} for i in range(17)]), None),
        ("calls out of order", calls(lambda first, call: [{**call, "n": 2}, call]), None),
        ("one first index twice", calls(lambda first, call: [first, call, call]), None),
        ("bad lists", field(calls={}, tools=3, open={}), None),
        ("bad call", calls(lambda first, call: [first, "x"]), None),
        ("bad tool", field(tools=["2"]), None),
        ("bad open tool", field(open=[-1]), None),
        ("too many tools", field(tools=list(range(2, 100))), None),
        ("no flag", field(running=None), None),
        ("bad highest index", field(top="x"), None),
        ("bad last index", field(last=-2), None),
        ("bad gap", field(gap="no"), None),
        ("bad doubt", field(doubt=9), None),
        ("another privacy mode", field(privacy_mode="metadata_only"), None),
        ("unknown field", field(upto=1), None),
        ("missing field", field(last=...), None),
    ):
      with self.subTest(case=name):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        doc = c.state()
        doc["llm_timing"] = change(doc["llm_timing"])
        kept = llm_timing.sanitize(json.loads(json.dumps(doc["llm_timing"])), "full")
        self.assertEqual(kept == llm_timing.sanitize(None, "full"), want is None)
        c.state_path().write_text(json.dumps(doc), encoding="utf-8")
        c.reply(1, "Hi")
        c.post(1_300, 0, "Hi", n=1)
        self.assertEqual(c.llm(), [("RESPONSE", "step", "Hi", want)])
        self.assertEqual(list(c.root.rglob("errors.log")), [])

  def test_malformed_hook_fields_name_nothing(self) -> None:
    named = llm_timing.identity(
        {"invocationNum": True, "initialNumSteps": -1, "executionId": None, "modelName": ["m"], "lastUserInput": 3},
        transcript.extract_user_request_text,
    )
    self.assertEqual(named, llm_timing.identity({}, transcript.extract_user_request_text))
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0, initialNumSteps="1", modelName={"a": 1}, model=None, executionId=[1])
    c.step(1, "PLANNER_RESPONSE", content="Hi", model=[], call_index={})
    c.post(1_300, 0, "Hi", initialNumSteps=None, executionId=[1])
    self.assertEqual([(kind, writer, text) for kind, writer, text, _ in c.llm()], [("RESPONSE", "step", "Hi")])

  def test_what_is_kept_of_a_reply(self) -> None:
    """Hashes of its text and thinking, or nothing to compare if it is cut short or a hash cannot be made."""
    h = "{}|{}".format
    self.assertEqual(llm_timing.text_hashes(" Hi ", " Hm ", False, h), {"text": "Hi|", "thought": "|Hm"})
    self.assertEqual(llm_timing.text_hashes("", None, False, h), {})
    for output, thinking, is_cut in (("", "", True), ("Hi", "", True), ("Hi[TRUNCATED]", "", False), ("Hi", "Hm[TRUNCATED]", False)):
      with self.subTest(output=output, thinking=thinking, is_cut=is_cut):
        self.assertIsNone(llm_timing.text_hashes(output, thinking, is_cut, h))
    self.assertIsNone(llm_timing.text_hashes("Hi", "", False, lambda output, thinking: None))

  def test_latency_without_room_or_that_is_no_count_of_milliseconds_is_left_out(self) -> None:
    """Nothing else of a row is cut for its latency."""
    row = schema.make_row(event_type="LLM_RESPONSE", session_id="s" * 700, invocation_id="i" * 700, content={"content": "x" * 200}, attributes={"step_index": 1}, max_row_bytes=1_024)
    kept = dict(row)
    self.assertFalse(schema.add_latency(row, {"total_ms": 300}, 1_024))
    self.assertEqual(row, kept)
    for latency in ({"total_ms": float("nan")}, {"total_ms": -5}, {"total_ms": True}, {"total_ms": 1.5}, {"total_ms": "300"}, {}):
      with self.subTest(latency=latency):
        row = schema.make_row(event_type="LLM_RESPONSE", content={"content": "x"}, max_row_bytes=0)
        self.assertFalse(schema.add_latency(row, latency, 0))
        self.assertIsNone(row["latency_ms"])
    self.assertTrue(schema.add_latency(row, {"total_ms": 300}, 0))
    self.assertEqual(row["latency_ms"], '{"total_ms":300}')

  def test_row_without_room_for_its_latency_costs_no_timing(self) -> None:
    """It is written without one, with no error, and the timing goes on as without the size limit."""
    for privacy in ("full", "metadata_only"):
      timings = []
      for limit in ("1024", None):
        c = self.conv(privacy, start=False)
        if limit:
          c.env["BQAA_MAX_ROW_BYTES"] = limit
        # Its IDs alone take a row over that limit.
        cid = {"conversationId": "c" * 700}
        c.fire("start", 0, **cid)
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1, **cid)
        c.reply(1, "Hi")
        c.post(1_300, 0, "Hi", n=1, **cid)
        c.stop(1_400, **cid)
        with self.subTest(privacy=privacy, limit=limit):
          self.assertEqual([_total_ms(r) for r in c.rows if r["event_type"] == "LLM_RESPONSE"], [None] if limit else [300])
          self.assertEqual(list(c.root.rglob("errors.log")), [])
        doc = json.loads((c.root / "state" / f"{state._state_prefix(cid['conversationId'])}.json").read_text(encoding="utf-8"))
        timings.append(doc["llm_timing"])
      with self.subTest(privacy=privacy):
        self.assertEqual(*timings)


class TestLatencyInSql(_LatencyTestCase):
  """The dedup view and Sample Query 3."""

  def _row(self, event_id: str, attributes: dict[str, object], ms: int | None, at: int, text: str | None = "OK", size: int = 2) -> dict[str, object]:
    return {
        "event_id": event_id * 32,
        "timestamp": f"2026-12-01T10:00:0{at}.000000Z",
        "event_type": "LLM_RESPONSE",
        "agent": "lat-proj",
        "session_id": "s1",
        "invocation_id": "s1:inv-1",
        "status": "OK",
        "content": json.dumps({**({} if text is None else {"content": text}), "content_bytes": size}),
        "attributes": json.dumps({"writer": {"plugin": "bigquery-agent-analytics-antigravity", "mode": "hook+transcript"}, "model": PRO, **attributes}),
        "latency_ms": None if ms is None else json.dumps({"total_ms": ms}),
    }

  def _hook(self, event_id: str, call: int, ms: int | None, at: int, *, text: str | None = "OK", size: int = 2, **attributes: object) -> dict[str, object]:
    return self._row(event_id, {"source": "hook", "transcript_pending": True, "call_index": call, **attributes}, ms, at, text, size)

  def _step(self, event_id: str, call: int, ms: int | None, at: int, *, index: int = 1, text: str | None = "OK", size: int = 2, **attributes: object) -> dict[str, object]:
    return self._row(event_id, {"source": "MODEL", "step_type": "PLANNER_RESPONSE", "step_index": index, "call_index": call, "call_index_inferred": False, **attributes}, ms, at, text, size)

  def _view(self, rows: list[dict[str, object]]) -> dict[str, object]:
    return {str(r["event_id"])[0]: r["total_latency_ms"] for r in sql_tests._eval_views_in_sqlite(rows)["dedup"]}

  def test_view_keeps_the_transcript_rows_own_latency(self) -> None:
    for name, rows, want in (
        ("pair", [self._hook("a", 0, None, 1), self._step("b", 0, 500, 0)], {"b": 500}),
        ("pair without text", [self._hook("a", 0, None, 1, text=None), self._step("b", 0, 500, 0, text=None)], {"b": 500}),
        ("untimed pair", [self._hook("a", 0, None, 1), self._step("b", 0, None, 0)], {"b": None}),
        ("no hook row", [self._step("b", 0, 500, 0)], {"b": 500}),
        ("two hook rows", [self._hook("a", 0, None, 1), self._hook("c", 0, None, 2), self._step("b", 0, 300, 0)], {"b": 300, "c": None}),
        ("two calls", [self._hook("a", 0, None, 1), self._step("b", 0, 500, 0), self._hook("c", 1, None, 3), self._step("d", 1, 300, 2, index=2)], {"b": 500, "d": 300}),
        ("one of two calls", [self._hook("a", 0, None, 1), self._step("b", 0, None, 0), self._hook("c", 1, None, 3), self._step("d", 1, 300, 2, index=2)], {"b": None, "d": 300}),
        ("copy without a latency", [self._hook("a", 0, None, 1), self._step("b", 0, 500, 0), self._step("b", 0, None, 0, usage_metadata={"total_token_count": 15})], {"b": 500}),
    ):
      for order in (rows, rows[::-1]):
        with self.subTest(case=name, reverse=order is not rows):
          self.assertEqual(self._view(order), want)

  def test_view_never_matches_a_latency_to_a_step_by_itself(self) -> None:
    """Text, size, call number and step index can all be those of a failed attempt's step."""
    for name, hook, step in (
        ("same text", {}, {}),
        ("same text and step index", {"step_index": 3}, {}),
        ("same size, text not logged", {"text": None, "size": 5}, {"text": None, "size": 5}),
        ("thinking only", {"text": "", "size": 0}, {"text": "", "size": 0}),
    ):
      rows = [self._hook("a", 1, 700, 1, **hook), self._step("b", 1, None, 0, index=3, **step)]
      for order in (rows, rows[::-1]):
        with self.subTest(case=name, reverse=order is not rows):
          self.assertEqual(self._view(order), {"b": None})

  def test_copy_of_a_row_without_a_latency_keeps_the_live_copys(self) -> None:
    """A transcript imported again gives a step the same event ID and timestamp, more usage fields, and no time."""
    live = self._step("b", 0, 300, 0)
    again = self._step("b", 0, None, 0, usage_metadata={"prompt_token_count": 10, "candidates_token_count": 5, "total_token_count": 15})
    unnamed = self._row("b", {"source": "MODEL", "step_type": "PLANNER_RESPONSE", "step_index": 1, "call_index": 0, "model": None}, 300, 0)
    flash = self._step("b", 0, None, 0, model=FLASH, usage_metadata={"total_token_count": 15})
    later = self._step("b", 0, 300, 1)
    for rows in ([live, again], [again, live]):
      with self.subTest(first=rows[0] is again):
        self.assertEqual(self._view(rows), {"b": 300})
        self.assertEqual(sql_tests._eval_sample_query3_rows(rows), [(PRO, 300)])
    # The time can be of another model than the one that the row shows. A copy at
    # another time is a row of its own.
    for name, rows in (("unnamed", [unnamed, again]), ("other model", [live, flash]), ("later", [again, later])):
      for order in (rows, rows[::-1]):
        with self.subTest(name, first=order is rows):
          self.assertEqual(self._view(order), {"b": None})
          self.assertEqual(sql_tests._eval_sample_query3_rows(order), [(PRO, None)])

  def test_error_row_keeps_its_latency_under_the_same_rules(self) -> None:
    """A copy without a time takes the one of a copy of the same row, unless they name different models. Sample Query 3 has no failed call."""

    def error(ms: int | None, at: int = 0, **attributes: object) -> dict[str, object]:
      return {**self._step("b", 0, ms, at, **attributes), "event_type": "LLM_ERROR", "status": "ERROR", "error_message": "boom"}

    more = {"usage_metadata": {"prompt_token_count": 10, "candidates_token_count": 5, "total_token_count": 15}}
    reply = self._step("b", 0, 300, 0)
    for name, rows, want in (
        ("one row", [error(300)], [("LLM_ERROR", 300)]),
        ("a copy without a time", [error(300), error(None, **more)], [("LLM_ERROR", 300)]),
        ("no time", [error(None), error(None, **more)], [("LLM_ERROR", None)]),
        ("another model", [error(300), error(None, model=FLASH, **more)], [("LLM_ERROR", None)]),
        ("no model in the timed copy", [error(300, model=None), error(None, **more)], [("LLM_ERROR", None)]),
        ("a copy at another time", [error(None, **more), error(300, 1)], [("LLM_ERROR", None)]),
        ("only the reply is timed", [error(None), reply], [("LLM_ERROR", None)]),
        ("only the error is timed", [error(300), {**reply, "latency_ms": None}], [("LLM_ERROR", 300)]),
    ):
      for order in (rows, rows[::-1]):
        with self.subTest(case=name, reverse=order is not rows):
          dedup = [r for r in sql_tests._eval_views_in_sqlite(order)["dedup"] if r["event_type"] == "LLM_ERROR"]
          self.assertEqual([(r["event_type"], r["total_latency_ms"]) for r in dedup], want)
          self.assertEqual([ms for _, ms in sql_tests._eval_sample_query3_rows(order) if ms == 300 and reply not in order], [])

  def test_rows_with_an_empty_event_id_are_no_copies_of_each_other(self) -> None:
    """Each keeps its own model, or none, and its latency, as rows without an event ID do."""
    pro = {**self._step("b", 0, 300, 0), "event_id": ""}
    flash = {**self._step("c", 1, 400, 1, index=2, model=FLASH), "event_id": ""}
    unnamed = {**self._step("d", 2, 500, 2, index=3, model=None), "event_id": ""}
    want = [(PRO, 300), (FLASH, 400), (None, 500)]
    rows = [pro, flash, unnamed]
    for order in (rows, rows[::-1]):
      with self.subTest(reverse=order is not rows):
        dedup = sql_tests._eval_views_in_sqlite(order)["dedup"]
        self.assertEqual(sorted(((r["model"], r["total_latency_ms"]) for r in dedup), key=lambda r: r[1]), want)
        self.assertEqual(sql_tests._eval_sample_query3_rows(order), want)


class TestLlmResponseLatencyAttribution(unittest.TestCase):
  """Which call a latency, a reply, or a failure belongs to when hooks and steps come out of order."""

  def setUp(self) -> None:
    self.tmp = tempfile.TemporaryDirectory()
    self.root = Path(self.tmp.name)
    self.ws = self.root / "ws"
    self.ws.mkdir(parents=True, exist_ok=True)
    self.home_dir = self.root / "home"
    self.tmp_dir = self.root / "tmp"
    self.home_dir.mkdir(parents=True, exist_ok=True)
    self.tmp_dir.mkdir(parents=True, exist_ok=True)
    self.state_dir = self.root / "state"
    self.spool_dir = self.root / "spool"
    self.env = {
        "HOME": str(self.home_dir),
        "TMPDIR": str(self.tmp_dir),
        "USER": "dev",
        "BQAA_TRACE_ENABLED": "true",
        "BQAA_PROJECT_ID": "gcp-lat",
        "BQAA_DATASET": "agent_analytics",
        "BQAA_AGY_PROJECT": "lat-proj",
        "BQAA_STATE_DIR": str(self.state_dir),
        "BQAA_SPOOL_DIR": str(self.spool_dir),
        "BQAA_PRIVACY_MODE": "full",
        "BQAA_NO_SPAWN_DRAINER": "1",
    }
    for patcher in (
        mock.patch.object(os, "fsync", lambda _fd: None),
        mock.patch.object(state, "_fsync_dir", lambda _path: None),
    ):
      patcher.start()
      self.addCleanup(patcher.stop)

  def tearDown(self) -> None:
    self.tmp.cleanup()

  def _fire(
      self,
      event_name: str,
      conv_id: str,
      tx_path: Path,
      *,
      now_ms: int,
      env: dict[str, str] | None = None,
      **extra: object,
  ) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    payload: dict[str, object] = {
        "conversationId": conv_id,
        "workspacePaths": [str(self.ws)],
        "transcriptPath": str(tx_path),
        **extra,
    }
    with mock.patch.object(hook_entrypoint, "_now_ms", return_value=now_ms):
      hook_entrypoint.handle_hook(
          event_name,
          payload,
          env=env or self.env,
          enqueue_fn=lambda _c, r: out.extend(r),
          drainer_fn=lambda _c: False,
      )
    return out

  def _append_step(self, tx_path: Path, step: dict[str, object]) -> None:
    with tx_path.open("a", encoding="utf-8") as fh:
      fh.write(json.dumps(step) + "\n")

  def _state_path(self, conv_id: str, env: dict[str, str] | None = None) -> Path:
    sdir = Path((env or self.env)["BQAA_STATE_DIR"])
    return sdir / f"{state._state_prefix(conv_id)}.json"

  def _state_doc(self, conv_id: str, env: dict[str, str] | None = None) -> dict[str, object]:
    return json.loads(self._state_path(conv_id, env).read_text(encoding="utf-8"))

  def _add_planner(self, tx: Path, idx: int, content: str, *, tools: bool = False, **extra: object) -> None:
    step: dict[str, object] = {"step_index": idx, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": content, **extra}
    if tools:
      step["tool_calls"] = [{"name": "bash", "id": f"tc-{idx}"}]
    self._append_step(tx, step)

  def _planner_lats(self, rows: list[dict[str, object]]) -> dict[object, tuple[object, object]]:
    """Maps each PLANNER_RESPONSE row's step_index to (total_ms, fallback_event_id)."""
    out: dict[object, tuple[object, object]] = {}
    for r in rows:
      if r["event_type"] not in ("LLM_RESPONSE", "LLM_ERROR"):
        continue
      attrs = json.loads(str(r["attributes"]))
      if attrs.get("step_type") == "PLANNER_RESPONSE":
        lat = json.loads(str(r["latency_ms"]))["total_ms"] if r["latency_ms"] else None
        out[attrs["step_index"]] = (lat, attrs.get("fallback_event_id"))
    return out

  def _planner_calls(self, rows: list[dict[str, object]]) -> dict[object, tuple[object, object]]:
    """Maps each PLANNER_RESPONSE row's step_index to (call_index, call_index_inferred)."""
    out: dict[object, tuple[object, object]] = {}
    for r in rows:
      if r["event_type"] not in ("LLM_RESPONSE", "LLM_ERROR"):
        continue
      attrs = json.loads(str(r["attributes"]))
      if attrs.get("step_type") == "PLANNER_RESPONSE":
        out[attrs["step_index"]] = (attrs.get("call_index"), attrs.get("call_index_inferred"))
    return out

  def _is_hook_llm_row(self, row: dict[str, object]) -> bool:
    """Whether `row` is a call's own hook row: an LLM_RESPONSE, or an LLM_ERROR if the call gave its error alone."""
    return row["event_type"] in ("LLM_RESPONSE", "LLM_ERROR") and json.loads(str(row["attributes"])).get("step_type") is None

  def _named_lats(self, rows: list[dict[str, object]], **hook_rows: list[dict[str, object]]) -> dict[object, tuple[object, object]]:
    """Maps each PLANNER_RESPONSE row's step_index to (total_ms, hook link), naming links to the hook rows passed by name."""
    names = {
        str(r["event_id"]): name
        for name, h_rows in hook_rows.items()
        for r in h_rows
        if self._is_hook_llm_row(r)
    }
    return {k: (lat, names.get(str(link), link)) for k, (lat, link) in self._planner_lats(rows).items()}

  def _t1_hook(
      self, event: str, cid: str, tx: Path, now_ms: int, call: int | None, **extra: object
  ) -> list[dict[str, object]]:
    """Fires a hook of Turn 1's `call` in exec-1, without a call number when `call` is None."""
    num: dict[str, object] = {} if call is None else {"invocationNum": call}
    return self._fire(event, cid, tx, now_ms=now_ms, modelName="gemini-2.5-pro", executionId="exec-1", **num, **extra)

  def _t1_idle_stop(self, cid: str, tx: Path, now_ms: int) -> list[dict[str, object]]:
    return self._fire("Stop", cid, tx, now_ms=now_ms, executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

  def _error_step(self, idx: int, error: str, call: int | None) -> dict[str, object]:
    """Returns an ERROR_MESSAGE step, with `call` as its call index unless it is None."""
    em: dict[str, object] = {"step_index": idx, "type": "ERROR_MESSAGE", "status": "ERROR", "error": error}
    if call is not None:
      em["call_index"] = call
    return em

  def _hook_calls(self, rows: list[dict[str, object]]) -> list[tuple[object, object]]:
    """Returns the (call_index, total_ms) of each call's own hook row among `rows`."""
    return [
        (
            json.loads(str(r["attributes"])).get("call_index"),
            json.loads(str(r["latency_ms"]))["total_ms"] if r["latency_ms"] else None,
        )
        for r in rows
        if self._is_hook_llm_row(r)
    ]

  def _view_replies(self, rows: list[dict[str, object]]) -> list[tuple[object, object]]:
    """Returns the sorted (model, total_latency_ms) of the dedup view's LLM_RESPONSE rows.

    Sample Query 3 must report them alike, as no hook row here has a step.
    """
    view = sorted(
        ((r["model"], r["total_latency_ms"]) for r in sql_tests._eval_views_in_sqlite(rows)["dedup"] if r["event_type"] == "LLM_RESPONSE"),
        key=repr,
    )
    self.assertEqual(sorted(sql_tests._eval_sample_query3_rows(rows), key=repr), view)
    return view

  def _hook_attempt(
      self,
      event: str,
      cid: str,
      tx: Path,
      now_ms: int,
      call: int | None,
      *,
      model: str = "gemini-2.5-pro",
      execution: str | None = "exec-1",
      env: dict[str, str] | None = None,
      **extra: object,
  ) -> list[dict[str, object]]:
    """Fires a hook of `call` from `model` in `execution`, without a call number or execution ID that is None."""
    ids: dict[str, object] = {} if call is None else {"invocationNum": call}
    if execution is not None:
      ids["executionId"] = execution
    return self._fire(event, cid, tx, now_ms=now_ms, env=env, modelName=model, **ids, **extra)

  def _new_turn(self, tag: str, privacy: str = "full") -> tuple[Path, str, dict[str, str]]:
    """Returns the transcript, conversation ID and environment of a conversation whose first turn asks "Q1"."""
    name = f"r9-{tag}-{privacy}".lower().replace("_", "-")
    tx, cid, env = self.root / f"{name}.jsonl", f"conv-lat-{name}", {**self.env, "BQAA_PRIVACY_MODE": privacy}
    self._fire("SessionStart", cid, tx, now_ms=0, env=env)
    self._append_step(tx, {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Q1"})
    return tx, cid, env

  def _stop(self, cid: str, tx: Path, now_ms: int, env: dict[str, str]) -> list[dict[str, object]]:
    return self._fire("Stop", cid, tx, now_ms=now_ms, env=env, executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

  def _run_tool(self, cid: str, tx: Path, step: int, start_ms: int, end_ms: int, env: dict[str, str]) -> list[dict[str, object]]:
    """Runs a tool whose hooks name `step`, which is written between them."""
    kw: dict[str, object] = {"stepIdx": step, "toolCall": {"name": "bash", "id": f"tc-{step}", "args": {}}}
    rows = self._fire("PreToolUse", cid, tx, now_ms=start_ms, env=env, **kw)
    self._append_step(tx, {"step_index": step, "type": "RUN_COMMAND", "status": "DONE", "content": "ok"})
    return rows + self._fire("PostToolUse", cid, tx, now_ms=end_ms, env=env, **kw)

  def _end_turn(self, cid: str, tx: Path, now_ms: int, env: dict[str, str], num: int = 1, error: str = "") -> list[dict[str, object]]:
    """Stops the turn of execution `num`, idle, with `error` if any."""
    how: dict[str, object] = {"terminationReason": "ERROR", "error": error} if error else {"terminationReason": "COMPLETED"}
    return self._fire("Stop", cid, tx, now_ms=now_ms, env=env, executionNum=num, fullyIdle=True, **how)

  def test_missing_start_timestamp_and_legacy_state_leave_latency_none(self) -> None:
    # (a) Cold-start PostInvocation without PreInvocation -> latency_ms stays None (never 0)
    tx1 = self.root / "no_pre.jsonl"
    cid1 = "conv-lat-no-pre"
    self._append_step(tx1, {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Hi"})
    self._append_step(tx1, {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "content": "No pre"})
    rows1 = self._fire("PostInvocation", cid1, tx1, now_ms=5_000, invocationNum=0, modelOutput="No pre")
    llm1 = [r for r in rows1 if r["event_type"] == "LLM_RESPONSE"][0]
    self.assertIsNone(llm1["latency_ms"])

    # (b) Call 1 misses PreInvocation(1) -> must NOT fall back to invocation_start_ms or Call 0
    tx2 = self.root / "miss_c1.jsonl"
    cid2 = "conv-lat-miss-c1"
    # Live, the first prompt is written before SessionStart.
    self._append_step(tx2, {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Multi"})
    self._fire("SessionStart", cid2, tx2, now_ms=0)
    self._fire("PreInvocation", cid2, tx2, now_ms=1_000, invocationNum=0, initialNumSteps=1, lastUserInput="Multi")
    self._append_step(tx2, {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "content": "Step 1"})
    r0 = self._fire("PostInvocation", cid2, tx2, now_ms=1_200, invocationNum=0, initialNumSteps=1, modelOutput="Step 1")
    self.assertEqual(json.loads(str([r for r in r0 if r["event_type"] == "LLM_RESPONSE"][0]["latency_ms"])), {"total_ms": 200})

    self._append_step(tx2, {"step_index": 2, "type": "PLANNER_RESPONSE", "status": "DONE", "content": "Step 2"})
    r1 = self._fire("PostInvocation", cid2, tx2, now_ms=2_000, invocationNum=1, modelOutput="Step 2")
    llm_c1 = [r for r in r1 if r["event_type"] == "LLM_RESPONSE"][0]
    self.assertIsNone(llm_c1["latency_ms"])

    # (c) Legacy state file on disk lacking llm_call_start_ms / llm_call_latencies
    tx3 = self.root / "legacy.jsonl"
    cid3 = "conv-lat-legacy"
    self._append_step(tx3, {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Legacy"})
    self._append_step(tx3, {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "content": "Legacy ans"})
    self.state_dir.mkdir(parents=True, exist_ok=True)
    legacy_path = self._state_path(cid3)
    legacy_doc = {
        "version": 2,
        "conversation_id": cid3,
        "invocation_num": 1,
        "max_invocation_num": 1,
        "invocation_id": f"{cid3}:inv-1",
        "trace_id": "a" * 32,
        "invocation_span_id": "b" * 16,
        "invocation_start_ms": 1_000,
        "turn_active": True,
        "current_call_index": 0,
    }
    legacy_path.write_text(json.dumps(legacy_doc) + "\n", encoding="utf-8")
    r_leg = self._fire("PostInvocation", cid3, tx3, now_ms=1_500, invocationNum=0, modelOutput="Legacy ans")
    llm_leg = [r for r in r_leg if r["event_type"] == "LLM_RESPONSE"][0]
    self.assertIsNone(llm_leg["latency_ms"])

  def test_clock_skew_backwards_clock_records_no_latency(self) -> None:
    tx = self.root / "skew.jsonl"
    cid = "conv-lat-skew"
    self._append_step(tx, {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Skew"})
    self._fire("PreInvocation", cid, tx, now_ms=5_000, invocationNum=0, lastUserInput="Skew")
    self._append_step(tx, {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "content": "Backwards"})
    rows = self._fire("PostInvocation", cid, tx, now_ms=4_700, invocationNum=0, modelOutput="Backwards")
    llm = [r for r in rows if r["event_type"] == "LLM_RESPONSE"][0]
    self.assertIsNone(llm["latency_ms"])

  def test_concurrent_sessions_isolated_latencies(self) -> None:
    tx_a = self.root / "sess_a.jsonl"
    tx_b = self.root / "sess_b.jsonl"
    self._append_step(tx_a, {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "A"})
    self._append_step(tx_b, {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "B"})
    self._fire("SessionStart", "conv-lat-A", tx_a, now_ms=0)
    self._fire("SessionStart", "conv-lat-B", tx_b, now_ms=0)

    self._fire("PreInvocation", "conv-lat-A", tx_a, now_ms=1_000, invocationNum=0, initialNumSteps=1, lastUserInput="A")
    self._fire("PreInvocation", "conv-lat-B", tx_b, now_ms=1_200, invocationNum=0, initialNumSteps=1, lastUserInput="B")
    self._append_step(tx_b, {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "content": "Ans B"})
    r_b = self._fire("PostInvocation", "conv-lat-B", tx_b, now_ms=1_350, invocationNum=0, initialNumSteps=1, modelOutput="Ans B")
    self._append_step(tx_a, {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "content": "Ans A"})
    r_a = self._fire("PostInvocation", "conv-lat-A", tx_a, now_ms=1_800, invocationNum=0, initialNumSteps=1, modelOutput="Ans A")

    self.assertEqual(json.loads(str([r for r in r_a if r["event_type"] == "LLM_RESPONSE"][0]["latency_ms"])), {"total_ms": 800})
    self.assertEqual(json.loads(str([r for r in r_b if r["event_type"] == "LLM_RESPONSE"][0]["latency_ms"])), {"total_ms": 150})

  def test_awaiting_cur_turn_user_disarms_when_transcript_user_input_differs_slightly(self) -> None:
    """Any current-turn USER_INPUT step disarms awaiting_cur_turn_user even when hash differs from lastUserInput."""
    tx = self.root / "user_hash_drift.jsonl"
    cid = "conv-lat-user-drift"
    # Turn 1 completes
    self._fire("SessionStart", cid, tx, now_ms=0)
    self._append_step(tx, {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Turn 1"})
    self._fire("PreInvocation", cid, tx, now_ms=1_000, invocationNum=0, initialNumSteps=1, lastUserInput="Turn 1", modelName="gemini-2.5-pro", executionId="exec-u1")
    self._append_step(tx, {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "T1 ans"})
    self._fire("PostInvocation", cid, tx, now_ms=1_250, invocationNum=0, initialNumSteps=1, executionId="exec-u1", modelName="gemini-2.5-pro", modelOutput="T1 ans")
    self._fire("Stop", cid, tx, now_ms=1_300, executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    # Turn 2: PreInvocation has "Fix bug", transcript USER_INPUT has "Fix bug @file a.py"
    self._fire("PreInvocation", cid, tx, now_ms=5_000, invocationNum=0, initialNumSteps=3, lastUserInput="Fix bug", modelName="gemini-2.5-pro", executionId="exec-u2")
    self._append_step(tx, {"step_index": 2, "type": "USER_INPUT", "status": "DONE", "content": "Fix bug @file a.py"})
    self._append_step(tx, {"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "Checking a.py"})
    r_c0 = self._fire("PostInvocation", cid, tx, now_ms=5_600, invocationNum=0, initialNumSteps=3, executionId="exec-u2", modelName="gemini-2.5-pro", modelOutput="Checking a.py")
    c0_llms = [r for r in r_c0 if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(c0_llms), 1)
    self.assertEqual(json.loads(str(c0_llms[0]["latency_ms"])), {"total_ms": 600})

    # Call 1 arrives in a subsequent batch with no USER_INPUT -> MUST still receive 900ms
    self._fire("PreInvocation", cid, tx, now_ms=7_000, invocationNum=1, initialNumSteps=4, lastUserInput="Fix bug", modelName="gemini-2.5-pro", executionId="exec-u2")
    self._append_step(tx, {"step_index": 4, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "Fixed!"})
    r_c1 = self._fire("PostInvocation", cid, tx, now_ms=7_900, invocationNum=1, initialNumSteps=4, executionId="exec-u2", modelName="gemini-2.5-pro", modelOutput="Fixed!")
    c1_llms = [r for r in r_c1 if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(c1_llms), 1)
    self.assertEqual(json.loads(str(c1_llms[0]["latency_ms"])), {"total_ms": 900})

  def test_unindexed_same_sig_and_metadata_only_length_ambiguity_taint(self) -> None:
    """Ambiguous unindexed fallback signatures taint all colliding steps in both full and metadata_only."""
    for mode, text_a, text_b in (
        ("full", "OK", "OK"),
        ("metadata_only", "OK", "OK"),
        ("metadata_only", "Alpha", "Bravo"),
    ):
      with self.subTest(mode=mode, text_a=text_a, text_b=text_b):
        env_m = {**self.env, "BQAA_PRIVACY_MODE": mode}
        tx = self.root / f"ambiguity_taint_{mode}_{text_a}_{text_b}.jsonl"
        cid = f"conv-ambiguity-taint-{mode}-{text_a}-{text_b}"
        self._append_step(tx, {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Q"})
        self._fire("PreInvocation", cid, tx, now_ms=1_000, lastUserInput="Q", env=env_m)
        self._fire("PostInvocation", cid, tx, now_ms=1_300, modelName="gemini-2.5-pro", modelOutput=text_a, env=env_m)
        self._append_step(tx, {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": text_a})
        self._append_step(tx, {"step_index": 2, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": text_b})
        r_stop = self._fire("Stop", cid, tx, now_ms=2_000, executionNum=1, terminationReason="COMPLETED", fullyIdle=True, env=env_m)
        llms = [r for r in r_stop if r["event_type"] == "LLM_RESPONSE" and json.loads(str(r["attributes"])).get("step_type") == "PLANNER_RESPONSE"]
        self.assertEqual([r["latency_ms"] for r in llms], [None, None])

  def test_cross_turn_unhooked_user_input_same_batch_veto(self) -> None:
    """Turn 2 unhooked USER_INPUT flushed in the same batch as Turn 1 USER_INPUT never steals Turn 1 latency."""
    for mode in ("full", "metadata_only"):
      env_m = {**self.env, "BQAA_PRIVACY_MODE": mode}
      # Indexed Turn 1 calls 0 (300ms) + 1 (400ms, aborted), batch has Q1 + step 1 + Q2 + step 3 on Stop -> step 3 is None
      with self.subTest(case="idx_aborted_call_q1_q2_batch", mode=mode):
        tx = self.root / f"unhooked_batch_veto_a_{mode}.jsonl"
        cid = f"conv-unhooked-batch-veto-a-{mode}"
        self._fire("PreInvocation", cid, tx, now_ms=1_000, invocationNum=0, lastUserInput="Q1", env=env_m)
        self._fire("PostInvocation", cid, tx, now_ms=1_300, invocationNum=0, modelName="gemini-2.5-pro", modelOutput="", env=env_m)
        self._fire("PreInvocation", cid, tx, now_ms=1_500, invocationNum=1, lastUserInput="Q1", env=env_m)
        self._fire("PostInvocation", cid, tx, now_ms=1_900, invocationNum=1, modelName="gemini-2.5-pro", modelOutput="", env=env_m)
        self._append_step(tx, {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Q1"})
        self._append_step(tx, {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": ""})
        self._append_step(tx, {"step_index": 2, "type": "USER_INPUT", "status": "DONE", "content": "Q2"})
        self._append_step(tx, {"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": ""})
        r_stop = self._fire("Stop", cid, tx, now_ms=2_000, executionNum=1, terminationReason="COMPLETED", fullyIdle=True, env=env_m)
        llms = [r for r in r_stop if r["event_type"] == "LLM_RESPONSE" and json.loads(str(r["attributes"])).get("step_type") == "PLANNER_RESPONSE"]
        self.assertEqual(len(llms), 2)
        self.assertIsNone(llms[1]["latency_ms"])

      # Unindexed Turn 1 call 0 (300ms, lagging), batch has Q1 + step 1 + Q2 + step 3 on Stop -> step 3 is None
      with self.subTest(case="unidx_q1_q2_batch", mode=mode):
        tx = self.root / f"unhooked_batch_veto_b_{mode}.jsonl"
        cid = f"conv-unhooked-batch-veto-b-{mode}"
        self._fire("PreInvocation", cid, tx, now_ms=1_000, lastUserInput="Q1", env=env_m)
        self._fire("PostInvocation", cid, tx, now_ms=1_300, modelName="gemini-2.5-pro", modelOutput="", env=env_m)
        self._append_step(tx, {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Q1"})
        self._append_step(tx, {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": ""})
        self._append_step(tx, {"step_index": 2, "type": "USER_INPUT", "status": "DONE", "content": "Q2"})
        self._append_step(tx, {"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": ""})
        r_stop = self._fire("Stop", cid, tx, now_ms=2_000, executionNum=1, terminationReason="COMPLETED", fullyIdle=True, env=env_m)
        llms = [r for r in r_stop if r["event_type"] == "LLM_RESPONSE" and json.loads(str(r["attributes"])).get("step_type") == "PLANNER_RESPONSE"]
        self.assertEqual(len(llms), 2)
        self.assertIsNone(llms[1]["latency_ms"])

  def test_error_step_with_unknown_call_never_steals_earlier_failed_call_latency(self) -> None:
    """Unknown-call empty error steps fail closed when another call is outstanding."""
    cases = [
        # (mode, c0_out, add_errmsg, indexed, flush_at)
        ("full", "Error: rate limit", False, True, "stop"),
        ("full", "Error: rate limit", True, True, "stop"),
        ("full", "rate limit", True, True, "stop"),
        ("full", "Error: rate limit", False, False, "stop"),
        ("full", "Error: rate limit", True, False, "stop"),
        ("full", "rate limit", True, False, "stop"),
        ("full", "Error: rate limit", False, False, "pre2"),
        ("full", "Error: rate limit", True, False, "pre2"),
        ("full", "rate limit", True, False, "pre2"),
        ("metadata_only", "Error: rate limit", False, True, "stop"),
        ("metadata_only", "Error: rate limit", True, True, "stop"),
        ("metadata_only", "Error: quota hit!", False, True, "stop"),
        ("metadata_only", "Error: rate limit", False, False, "stop"),
        ("metadata_only", "Error: rate limit", True, False, "stop"),
        ("metadata_only", "Error: quota hit!", False, False, "stop"),
        ("metadata_only", "Error: rate limit", False, False, "pre2"),
        ("metadata_only", "Error: rate limit", True, False, "pre2"),
        ("metadata_only", "Error: quota hit!", False, False, "pre2"),
        # Controls
        ("full", "", False, True, "stop"),
        ("metadata_only", "", False, False, "stop"),
        ("full", "Error: quota hit!", False, False, "stop"),
        ("full", "Error: rate limit", False, True, "pre2"),
    ]
    for case_i, (mode, c0_out, add_errmsg, indexed, flush_at) in enumerate(cases):
      with self.subTest(
          mode=mode,
          c0_out=c0_out,
          add_errmsg=add_errmsg,
          indexed=indexed,
          flush_at=flush_at,
      ):
        env_m = {**self.env, "BQAA_PRIVACY_MODE": mode}
        tx = self.root / f"err_unknown_call_{case_i}.jsonl"
        cid = f"conv-err-unknown-call-{case_i}"
        self._append_step(tx, {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Run"})
        idx0 = {"invocationNum": 0} if indexed else {}
        idx1 = {"invocationNum": 1} if indexed else {}
        idx2 = {"invocationNum": 2} if indexed else {}
        self._fire("PreInvocation", cid, tx, now_ms=1_000, lastUserInput="Run", env=env_m, **idx0)
        self._fire("PostInvocation", cid, tx, now_ms=1_300, modelName="gemini-2.5-pro", modelOutput=c0_out, env=env_m, **idx0)
        if add_errmsg:
          self._append_step(tx, {"step_index": 1, "type": "ERROR_MESSAGE", "status": "ERROR", "error": c0_out})
        self._fire("PreInvocation", cid, tx, now_ms=2_000, env=env_m, **idx1)
        self._fire("PostInvocation", cid, tx, now_ms=2_700, modelName="gemini-2.5-pro", modelOutput="", env=env_m, **idx1)
        self._append_step(
            tx,
            {
                "step_index": 2,
                "type": "PLANNER_RESPONSE",
                "status": "ERROR",
                "model": "gemini-2.5-pro",
                "content": "",
                "error": "rate limit",
            },
        )
        if flush_at == "stop":
          flushed = self._fire(
              "Stop",
              cid,
              tx,
              now_ms=4_000,
              executionNum=1,
              terminationReason="ERROR",
              fullyIdle=True,
              env=env_m,
          )
        else:
          flushed = self._fire("PreInvocation", cid, tx, now_ms=3_000, env=env_m, **idx2)
        err_rows = [
            r
            for r in flushed
            if r["event_type"] == "LLM_ERROR"
            and json.loads(str(r["attributes"])).get("step_type") == "PLANNER_RESPONSE"
        ]
        self.assertEqual(len(err_rows), 1)
        # Must NEVER steal Call 0's 300ms latency.
        self.assertIsNone(err_rows[0]["latency_ms"])

  def test_unindexed_multi_call_whose_first_report_names_nothing_has_no_latency(self) -> None:
    """The first report gives no text, call number or step index, so nothing tells which of the steps are whose."""
    for mode in ("full", "metadata_only"):
      with self.subTest(mode=mode):
        env_m = {**self.env, "BQAA_PRIVACY_MODE": mode}
        tx = self.root / f"healthy_unidx_repeat_{mode}.jsonl"
        cid = f"conv-healthy-unidx-repeat-{mode}"
        self._fire("PreInvocation", cid, tx, now_ms=1_000, lastUserInput="Q1", env=env_m)
        self._fire("PostInvocation", cid, tx, now_ms=1_300, modelName="gemini-2.5-pro", modelOutput="", env=env_m)
        self._fire("PreToolUse", cid, tx, now_ms=1_350, toolName="view_file", env=env_m)
        self._fire("PostToolUse", cid, tx, now_ms=1_400, toolName="view_file", env=env_m)
        self._fire("PreInvocation", cid, tx, now_ms=2_000, lastUserInput="Q1", env=env_m)
        self._append_step(tx, {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Q1"})
        self._append_step(tx, {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "", "tool_calls": [{"name": "view_file", "id": "tc1"}]})
        self._append_step(tx, {"step_index": 2, "type": "VIEW_FILE", "status": "DONE"})
        self._append_step(tx, {"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "Final answer"})
        r_p2 = self._fire("PostInvocation", cid, tx, now_ms=2_600, modelName="gemini-2.5-pro", modelOutput="Final answer", env=env_m)
        auth = [
            r for r in r_p2
            if r["event_type"] == "LLM_RESPONSE"
            and json.loads(str(r["attributes"])).get("step_type") == "PLANNER_RESPONSE"
        ]
        by_step = {json.loads(str(r["attributes"]))["step_index"]: (json.loads(str(r["latency_ms"]))["total_ms"] if r["latency_ms"] else None) for r in auth}
        self.assertEqual(by_step, {1: None, 3: None})

  def test_turn2_contradicts_cur_never_steals_turn1_fallback_or_eid(self) -> None:
    """Turn 2 steps after USER_INPUT never match prior-turn fallbacks (unindexed or indexed)."""
    # Sub-case A: unindexed Turn 2 step contradicting PostInvocation
    tx = self.root / "t2_no_steal_unidx.jsonl"
    cid = "conv-t2-no-steal-unidx"
    self._append_step(tx, {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Turn 1 prompt"})
    self._fire("UserPromptSubmit", cid, tx, now_ms=900, prompt="Turn 1 prompt")
    self._fire("PreInvocation", cid, tx, now_ms=1_000, invocationNum=0, lastUserInput="Turn 1 prompt", modelName="gemini-2.5-pro")
    r_t1 = self._fire("PostInvocation", cid, tx, now_ms=1_320, invocationNum=0, modelName="gemini-2.5-pro", modelOutput="Checking status...")
    t1_fb = [r for r in r_t1 if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(t1_fb), 1)
    self.assertIsNone(t1_fb[0]["latency_ms"])
    self._fire("Stop", cid, tx, now_ms=1_400, executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    # Turn 2: Turn 1's transcript step never flushed; Turn 2 has two replies but the hooks of one call.
    self._fire("UserPromptSubmit", cid, tx, now_ms=1_900, prompt="Turn 2 prompt")
    self._fire("PreInvocation", cid, tx, now_ms=2_000, lastUserInput="Turn 2 prompt", modelName="gemini-2.5-pro")
    self._append_step(tx, {"step_index": 1, "type": "USER_INPUT", "status": "DONE", "content": "Turn 2 prompt"})
    self._append_step(tx, {"step_index": 2, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "Checking status..."})
    self._append_step(tx, {"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "All green!"})
    r_t2 = self._fire("PostInvocation", cid, tx, now_ms=2_700, lastUserInput="Turn 2 prompt", modelName="gemini-2.5-pro", modelOutput="All green!")
    auth_t2 = {
        json.loads(str(r["attributes"]))["step_index"]: (
            json.loads(str(r["latency_ms"]))["total_ms"] if r["latency_ms"] else None,
            json.loads(str(r["attributes"])).get("fallback_event_id"),
        )
        for r in r_t2
        if r["event_type"] == "LLM_RESPONSE"
        and json.loads(str(r["attributes"])).get("step_type") == "PLANNER_RESPONSE"
    }
    self.assertEqual(auth_t2.get(2), (None, None))
    self.assertEqual(auth_t2.get(3), (None, None))

    # Sub-case B: explicitly indexed Turn 2 step contradicting PostInvocation
    tx_i = self.root / "t2_no_steal_idx.jsonl"
    cid_i = "conv-t2-no-steal-idx"
    self._append_step(tx_i, {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "P1"})
    self._fire("UserPromptSubmit", cid_i, tx_i, now_ms=900, prompt="P1")
    self._fire("PreInvocation", cid_i, tx_i, now_ms=1_000, invocationNum=0, lastUserInput="P1", modelName="gemini-2.5-pro")
    self._fire("PostInvocation", cid_i, tx_i, now_ms=1_350, invocationNum=0, modelName="gemini-2.5-pro", modelOutput="Shared")
    self._fire("Stop", cid_i, tx_i, now_ms=1_400, executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
    self._fire("UserPromptSubmit", cid_i, tx_i, now_ms=1_900, prompt="P2")
    self._fire("PreInvocation", cid_i, tx_i, now_ms=2_000, invocationNum=1, lastUserInput="P2", modelName="gemini-2.5-pro")
    self._append_step(tx_i, {"step_index": 1, "type": "USER_INPUT", "status": "DONE", "content": "P2"})
    self._append_step(tx_i, {"step_index": 2, "type": "PLANNER_RESPONSE", "status": "DONE", "call_index": 1, "model": "gemini-2.5-pro", "content": "Shared"})
    self._append_step(tx_i, {"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "call_index": 2, "model": "gemini-2.5-pro", "content": "Done"})
    r_t2i = self._fire("PostInvocation", cid_i, tx_i, now_ms=2_500, invocationNum=1, lastUserInput="P2", modelName="gemini-2.5-pro", modelOutput="Done")
    auth_t2i = {
        json.loads(str(r["attributes"]))["step_index"]: (
            json.loads(str(r["latency_ms"]))["total_ms"] if r["latency_ms"] else None,
            json.loads(str(r["attributes"])).get("fallback_event_id"),
        )
        for r in r_t2i
        if r["event_type"] == "LLM_RESPONSE"
        and json.loads(str(r["attributes"])).get("step_type") == "PLANNER_RESPONSE"
    }
    self.assertEqual(auth_t2i.get(2), (None, None))

  def test_redelivered_untimed_attempt_does_not_borrow_retry_latency(self) -> None:
    """A redelivered PostInvocation of an untimed attempt stays untimed after its turn stops.

    Call 1's first attempt is untimed (its PostInvocation precedes its
    PreInvocation), and its retry under another model takes 300ms. When the
    untimed attempt's PostInvocation is delivered again after Stop, its row
    keeps NULL latency instead of borrowing the retry's 300ms. The retry's row
    has none either, as it is a hook row.
    """
    model = "gemini-2.5-pro"
    for case, exec_kw, stops in (
        ("stopped-turn-retry", {"executionId": "exec-1"}, (1,)),
        ("post-stop-attach", {}, (1, 2)),
    ):
      with self.subTest(case=case):
        tx = self.root / f"untimed_{case}.jsonl"
        cid = f"conv-untimed-{case}"
        self._append_step(tx, {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Q1"})
        self._fire("PreInvocation", cid, tx, now_ms=1_000, invocationNum=0, lastUserInput="Q1", modelName=model, **exec_kw)
        self._fire("PostInvocation", cid, tx, now_ms=1_300, invocationNum=0, modelName=model, modelOutput="Zero", **exec_kw)
        self._fire("PreInvocation", cid, tx, now_ms=1_400, invocationNum=1, modelName=model, **exec_kw)
        untimed = self._fire("PostInvocation", cid, tx, now_ms=1_350, invocationNum=1, modelName=model, modelOutput="Alpha", **exec_kw)
        self._fire("PreInvocation", cid, tx, now_ms=2_000, invocationNum=1, modelName="other-model", **exec_kw)
        retry = self._fire("PostInvocation", cid, tx, now_ms=2_300, invocationNum=1, modelName="other-model", modelOutput="Bravo", **exec_kw)
        for n in stops:
          self._fire("Stop", cid, tx, now_ms=2_900 + 100 * n, executionNum=n, terminationReason="COMPLETED", fullyIdle=True)
        again = self._fire("PostInvocation", cid, tx, now_ms=3_500, invocationNum=1, modelName=model, modelOutput="Alpha", **exec_kw)
        untimed_llm, retry_llm, again_llm = ([r for r in rows if r["event_type"] == "LLM_RESPONSE"] for rows in (untimed, retry, again))
        self.assertEqual([r["latency_ms"] for r in untimed_llm], [None])
        self.assertEqual([r["latency_ms"] for r in retry_llm], [None])
        self.assertEqual([r["latency_ms"] for r in again_llm], [None])
        self.assertEqual(again_llm[0]["event_id"], untimed_llm[0]["event_id"])
        self.assertEqual(json.loads(str(again_llm[0]["attributes"])).get("call_index"), 1)

  def test_error_message_after_this_turns_first_step_gives_no_step_another_calls_index(self) -> None:
    """An ERROR_MESSAGE that flushes after a step of this turn in the same batch settles no call ahead of the steps, so no step takes another call's index.

    Call 0 fails with an error reply and the error, leaving a record and a
    note, call 1 fails with the same error without a reply, leaving only a
    note, and call 2 replies in 700ms, with text or with tool calls only.
    Call 0's error step, call 1's ERROR_MESSAGE and call 2's step flush
    together at Stop. The ERROR_MESSAGE comes after the turn's first step,
    so the call assignment of the batch keeps every call for the steps:
    call 0's step keeps call 0 or no call, and call 2's step keeps call 2
    or no call.
    """
    for out2 in ("Done.", ""):
      with self.subTest(call_2_reply=out2):
        tx = self.root / f"em_after_first_step_{bool(out2)}.jsonl"
        cid = f"conv-em-after-first-step-{bool(out2)}"
        self._append_step(tx, {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Q1"})
        self._fire("PreInvocation", cid, tx, now_ms=1_000, invocationNum=0, lastUserInput="Q1", modelName="gemini-2.5-pro", executionId="exec-1")
        self._fire("PostInvocation", cid, tx, now_ms=1_300, invocationNum=0, modelName="gemini-2.5-pro", executionId="exec-1", error="boom", modelOutput="Error: boom")
        self._fire("PreInvocation", cid, tx, now_ms=1_400, invocationNum=1, modelName="gemini-2.5-pro", executionId="exec-1")
        self._fire("PostInvocation", cid, tx, now_ms=1_900, invocationNum=1, modelName="gemini-2.5-pro", executionId="exec-1", error="boom")
        self._fire("PreInvocation", cid, tx, now_ms=2_000, invocationNum=2, modelName="gemini-2.5-pro", executionId="exec-1")
        post2 = self._fire("PostInvocation", cid, tx, now_ms=2_700, invocationNum=2, modelName="gemini-2.5-pro", executionId="exec-1", modelOutput=out2)
        self._add_planner(tx, 1, "Error: boom")
        self._append_step(tx, {"step_index": 2, "type": "ERROR_MESSAGE", "status": "ERROR", "error": "boom"})
        self._add_planner(tx, 3, out2, tools=not out2)
        rows = post2 + self._fire("Stop", cid, tx, now_ms=2_800, executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
        calls = self._planner_calls(rows)
        self.assertEqual(sorted(calls), [1, 3])
        self.assertIn(calls[1][0], (0, None))
        self.assertIn(calls[3][0], (2, None))

  def test_denied_tool_error_message_of_a_failed_call_settles_no_call_at_either_flush(self) -> None:
    """A failed call's ERROR_MESSAGE that reads as a denied tool's settles no call, whether it flushes at the call's own PostInvocation or later.

    Call 0 fails with an error that reads as a denied tool's, and its
    ERROR_MESSAGE, with its call index, flushes at call 0's own
    PostInvocation or at call 1's PreInvocation. A denied tool's error
    leaves its call pending, so call 0 is pending after call 1's
    PreInvocation either way.
    """
    err = "tool run_command denied"
    for flush_at in ("PostInvocation", "PreInvocation"):
      with self.subTest(flush_at=flush_at):
        tx = self.root / f"denied_em_of_failed_call_{flush_at}.jsonl"
        cid = f"conv-denied-em-of-failed-call-{flush_at}"
        em: dict[str, object] = {"step_index": 1, "type": "ERROR_MESSAGE", "status": "ERROR", "error": err, "call_index": 0}
        self._append_step(tx, {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Q1"})
        self._fire("PreInvocation", cid, tx, now_ms=1_000, invocationNum=0, lastUserInput="Q1", modelName="gemini-2.5-pro", executionId="exec-1")
        if flush_at == "PostInvocation":
          self._append_step(tx, em)
        self._fire("PostInvocation", cid, tx, now_ms=1_300, invocationNum=0, modelName="gemini-2.5-pro", executionId="exec-1", error=err)
        if flush_at == "PreInvocation":
          self._append_step(tx, em)
        self._fire("PreInvocation", cid, tx, now_ms=1_400, invocationNum=1, modelName="gemini-2.5-pro", executionId="exec-1")
        self.assertEqual(self._state_doc(cid).get("pending_llm_call_indices"), [0])

  def test_failed_calls_partial_reply_step_after_its_error_message_takes_the_call(self) -> None:
    """A failed call's partial reply step after its ERROR_MESSAGE in the batch at its PostInvocation takes the call, so no later step does.

    Call 0 fails after a partial reply in 450ms, and its ERROR_MESSAGE,
    with or without call 0's index, and then its partial reply's step,
    with or without call 0's index, are in the transcript at its
    PostInvocation. The step holds part of the reply, or all of it. The
    message settles call 0, and the step takes it without a latency, as
    the message is the call's step. The step of a call without hooks that
    flushes at Stop gets no call.
    """
    for em_call in (0, None):
      for pr_call, out0 in ((0, "Partial answer extra"), (None, "Partial answer extra"), (0, "Partial answer")):
        with self.subTest(error_call=em_call, step_call=pr_call, reply=out0):
          tag = f"{em_call}_{pr_call}_{len(out0)}"
          tx = self.root / f"partial_step_after_error_{tag}.jsonl"
          cid = f"conv-partial-step-after-error-{tag}"
          self._append_step(tx, {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Q1"})
          rows = self._t1_hook("PreInvocation", cid, tx, 1_000, 0, lastUserInput="Q1")
          self._append_step(tx, self._error_step(1, "stream reset", em_call))
          self._add_planner(tx, 2, "Partial answer", **({} if pr_call is None else {"call_index": pr_call}))
          rows += self._t1_hook("PostInvocation", cid, tx, 1_450, 0, error="stream reset", modelOutput=out0)
          self._add_planner(tx, 3, "Final")
          rows += self._t1_idle_stop(cid, tx, 2_000)
          lats, calls = self._planner_lats(rows), self._planner_calls(rows)
          self.assertEqual(
              ((lats.get(2), calls.get(2)), (lats.get(3), calls.get(3))),
              (((None, None), (0, False)), ((None, None), (None, None))),
          )

  def test_error_message_at_a_later_calls_success_is_its_own_once_earlier_calls_left_steps(self) -> None:
    """An ERROR_MESSAGE without a call index at a later call's successful PostInvocation is that call's step once each earlier call left its step, so the later call leaves no hook row.

    Call 0 fails, and its ERROR_MESSAGE flushes at call 1's PreInvocation
    or is in the batch at its own PostInvocation, or call 0 replies and
    its step flushes at call 1's PreInvocation. Call 1 then reports a
    partial reply, but its stream died, and an ERROR_MESSAGE without a
    call index flushes at its PostInvocation. Call 0's step came, so the
    message is call 1's, and call 1 leaves no hook row.
    """
    for mode in ("PreInvocation", "PostInvocation", "replied"):
      with self.subTest(call0=mode):
        tx = self.root / f"error_of_call_after_steps_{mode}.jsonl"
        cid = f"conv-error-of-call-after-steps-{mode}"
        self._append_step(tx, {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Q1"})
        self._t1_hook("PreInvocation", cid, tx, 1_000, 0, lastUserInput="Q1")
        if mode == "PostInvocation":
          self._append_step(tx, self._error_step(1, "boom", None))
        if mode == "replied":
          self._t1_hook("PostInvocation", cid, tx, 1_300, 0, modelOutput="Reply0")
          self._add_planner(tx, 1, "Reply0")
        else:
          self._t1_hook("PostInvocation", cid, tx, 1_300, 0, error="boom")
        if mode == "PreInvocation":
          self._append_step(tx, self._error_step(1, "boom", None))
        self._t1_hook("PreInvocation", cid, tx, 1_400, 1)
        self._append_step(tx, self._error_step(2, "Model stream terminated unexpectedly", None))
        post1 = self._t1_hook("PostInvocation", cid, tx, 1_900, 1, modelOutput="Partial streamed tokens")
        self.assertEqual(self._hook_calls(post1), [])

  def test_late_step_cut_short_takes_no_record_when_two_replies_begin_alike(self) -> None:
    """A step cut short that is a prefix of two waiting replies takes neither one's latency."""
    begin = "The same long beginning of both replies, "
    tx, cid, env = self._new_turn("cut-two")
    rows = self._hook_attempt("PreInvocation", cid, tx, 1_000, None, env=env, lastUserInput="Q1")
    rows += self._hook_attempt("PostInvocation", cid, tx, 1_500, None, env=env, modelOutput=begin + "first end")
    rows += self._hook_attempt("PreInvocation", cid, tx, 2_000, None, env=env)
    rows += self._hook_attempt("PostInvocation", cid, tx, 2_700, None, env=env, modelOutput=begin + "second end")
    self._add_planner(tx, 1, begin[:30] + "...[TRUNCATED]", truncated_fields=["content"])
    rows += self._stop(cid, tx, 2_800, env)
    self.assertEqual(self._named_lats(rows), {1: (None, None)})

  def test_step_as_long_as_no_open_record_takes_no_settled_ones_latency_beside_two_open(self) -> None:
    """Under metadata_only, a step takes the one settled record of another size only when at most one open record competes.

    Two calls without call numbers fail after partial replies of other
    sizes, and their messages came. A third replies in 700ms. A step with
    call index 1 whose size fits no record could be either failed call's, so
    it takes no latency or hook link of the third call.
    """
    tx, cid, env = self._new_turn("two-open", "metadata_only")
    rows: list[dict[str, object]] = []
    for k, (start, lat, text) in enumerate(((1_000, 300, "Partial zero!"), (1_600, 400, "Partial one"))):
      rows += self._hook_attempt("PreInvocation", cid, tx, start, None, env=env, **({} if k else {"lastUserInput": "Q1"}))
      rows += self._hook_attempt("PostInvocation", cid, tx, start + lat, None, env=env, error="boom", modelOutput=text)
      self._append_step(tx, self._error_step(1 + k, "boom", None))
    rows += self._hook_attempt("PreInvocation", cid, tx, 2_200, None, env=env)
    rows += self._hook_attempt("PostInvocation", cid, tx, 2_900, None, env=env, modelOutput="Real reply")
    self._add_planner(tx, 3, "0123456789", call_index=1)
    rows += self._stop(cid, tx, 4_000, env)
    self.assertEqual(self._named_lats(rows), {3: (None, None)})

  def test_last_of_two_textless_reports_that_name_their_first_steps_times_its_reply_unless_a_step_is_missing(self) -> None:
    """The last of two reports without text names its step. That alone is not enough: `initialNumSteps` has to tell where each call begins."""
    for named in (True, False):
      for missing in (False, True):
        with self.subTest(named=named, missing=missing):
          self._two_textless_reports(named, missing)

  def _two_textless_reports(self, named: bool, missing: bool) -> None:
    first, second = ({"initialNumSteps": n} if named else {} for n in (1, 2))
    tx, cid, env = self._new_turn(f"last-names-step-{named}-{missing}")
    rows = self._hook_attempt("PreInvocation", cid, tx, 1_000, None, env=env, lastUserInput="Q1", **first)
    rows += self._hook_attempt("PostInvocation", cid, tx, 1_300, None, env=env, **first)
    rows += self._hook_attempt("PreInvocation", cid, tx, 1_400, None, env=env, **second)
    rows += self._hook_attempt("PostInvocation", cid, tx, 1_900, None, env=env, stepIdx=2, **second)
    if not missing:
      self._add_planner(tx, 1, "First")
    self._add_planner(tx, 2, "Second")
    rows += self._stop(cid, tx, 3_000, env)
    self.assertEqual(self._named_lats(rows), {2: (None, None)} if missing else {1: (None, None), 2: (500 if named else None, None)})

  def test_step_cut_short_takes_no_record_of_a_reply_that_differs_before_the_cut(self) -> None:
    """A truncated step takes no waiting record whose reply differs from it anywhere before the cut.

    Call 0 asks for a tool, so its late step has no time. The next call's step is
    a cut copy of another reply that
    begins with the same 25 characters. It stays untimed, also when that call's
    own hooks run and name it: a cut text agrees with no reported one. Both
    replies count in the dedup view and in Sample Query 3.
    """
    pro = "gemini-2.5-pro"
    first = "Let me check the project configuration and local settings first."
    second = "Let me check the project files before making further changes."
    for named in (True, False):
      call_0, call_1 = ({"initialNumSteps": n} if named else {} for n in (1, 3))
      for hooks_run, missing in ((True, False), (True, True), (False, True), (False, False)):
        for end in (26, 30, 35):
          with self.subTest(named=named, hooks_run=hooks_run, missing=missing, end=end):
            tx, cid, env = self._new_turn(f"differs-before-cut-{named}-{hooks_run}-{missing}-{end}")
            rows = self._hook_attempt("PreInvocation", cid, tx, 1_000, None, env=env, lastUserInput="Q1", **call_0)
            post = self._hook_attempt("PostInvocation", cid, tx, 1_300, None, env=env, modelOutput=first, stepIdx=1, **call_0)
            if not missing:
              self._add_planner(tx, 1, first, tools=True)
            rows += post + self._run_tool(cid, tx, 2, 1_500, 1_900, env)
            if hooks_run:
              rows += self._hook_attempt("PreInvocation", cid, tx, 2_000, None, env=env, **call_1)
            self._add_planner(tx, 3, second[:end] + "...[TRUNCATED]", truncated_fields=["content"])
            if hooks_run:
              rows += self._hook_attempt("PostInvocation", cid, tx, 2_550, None, env=env, modelOutput=second, stepIdx=3, **call_1)
            rows += self._stop(cid, tx, 3_000, env)
            if missing:
              self.assertEqual(self._named_lats(rows, post=post), {3: (None, None)})
              self.assertEqual(self._view_replies(rows), [(pro, None), (pro, None)])
            else:
              want = {1: None, 3: None}
              self.assertEqual({k: ms for k, (ms, _) in self._planner_lats(rows).items()}, want)
              view = [r for r in sql_tests._eval_views_in_sqlite(rows)["dedup"] if r["event_type"] == "LLM_RESPONSE"]
              self.assertEqual({r["step_index"]: r["total_latency_ms"] for r in view}, want)

  def test_equal_replies_of_two_calls_that_both_fell_back_to_another_model_both_count(self) -> None:
    """A call without a call number keeps its reply although the call before it, which also changed its model, replied the same."""
    pro, flash = "gemini-2.5-pro", "gemini-2.5-flash"
    tx, cid, env = self._new_turn("fallback-twice")
    rows: list[dict[str, object]] = []
    for k, at in enumerate((1_000, 2_000)):
      rows += self._hook_attempt("PreInvocation", cid, tx, at, None, model=pro, execution=None, env=env, **({"lastUserInput": "Q1"} if k == 0 else {}))
      rows += self._hook_attempt("PostInvocation", cid, tx, at + 300, None, model=flash, execution=None, env=env, modelOutput="OK")
      if k == 0:
        rows += self._run_tool(cid, tx, 2, 1_400, 1_500, env)
    rows += self._end_turn(cid, tx, 3_000, env)
    self.assertEqual(self._view_replies(rows), [(flash, None)] * 2)

  def test_undecided_report_leaves_a_start_that_a_tool_ends(self) -> None:
    """A start that a report of either attempt left pending times no reply that comes after a tool.

    Call 0 starts on pro in exec-1 and is retried on flash. A report names
    exec-1 and no model, so it is untimed. A tool runs, the next call's
    PreInvocation is lost, and its reply gets no latency that spans both.
    """
    flash = "gemini-2.5-flash"
    tx, cid, env = self._new_turn("undecided-then-tool")
    rows = self._hook_attempt("PreInvocation", cid, tx, 1_000, None, env=env, lastUserInput="Q1")
    rows += self._hook_attempt("PreInvocation", cid, tx, 2_500, None, model=flash, execution=None, env=env, lastUserInput="Q1")
    rows += self._hook_attempt("PostInvocation", cid, tx, 2_700, None, model="", env=env, modelOutput="First")
    rows += self._run_tool(cid, tx, 2, 2_800, 2_900, env)
    rows += self._hook_attempt("PostInvocation", cid, tx, 5_000, None, model=flash, execution=None, env=env, modelOutput="Second")
    self.assertEqual(self._hook_calls(rows), [(None, None), (None, None)])

  def test_waiting_reports_latency_stays_ahead_of_a_tool_step_of_its_reply_steps_batch(self) -> None:
    """A tool's step bounds a report that waits for its step also when the later reply flushes in the same batch.

    A report without text comes at 300ms. A tool runs whose PreToolUse gives
    no step index, and its step 2 and the next call's step 3 flush together:
    at the PostToolUse, which names step 2, or at the Stop, where no hook
    named it. Step 3 is past the tool, so the 300ms are not its.
    """
    tool: dict[str, object] = {"toolCall": {"name": "bash", "id": "tc-2", "args": {}}}
    for named, at_stop in ((True, False), (True, True), (False, True)):
      with self.subTest(named=named, at_stop=at_stop):
        tx, cid, env = self._new_turn(f"tool-batch-{named}-{at_stop}")
        rows = self._hook_attempt("PreInvocation", cid, tx, 1_000, None, env=env, lastUserInput="Q1")
        rows += self._hook_attempt("PostInvocation", cid, tx, 1_300, None, env=env)
        rows += self._fire("PreToolUse", cid, tx, now_ms=1_500, env=env, **tool)
        steps = lambda: (  # noqa: E731
            self._append_step(tx, {"step_index": 2, "type": "RUN_COMMAND", "status": "DONE", "content": "ok"}),
            self._add_planner(tx, 3, "Done"),
        )
        if not at_stop:
          steps()
        rows += self._fire("PostToolUse", cid, tx, now_ms=1_900, env=env, **tool, **({"stepIdx": 2} if named else {}))
        if at_stop:
          steps()
        rows += self._end_turn(cid, tx, 3_000, env)
        self.assertEqual({k: lat for k, (lat, _) in self._planner_lats(rows).items()}, {3: None})

  def test_message_that_can_be_of_either_of_two_turns_has_no_time_of_the_report_beside_it(self) -> None:
    """One ERROR_MESSAGE that is there when a retry turn fails like the turn before has neither turn's time.

    The retry has no new USER_INPUT, so nothing tells whose message it is.
    """
    for output in ("Error: boom", "API Error: boom"):
      for call in (0, None):
        with self.subTest(output=output, call=call):
          tx, cid, env = self._new_turn(f"either-turns-message-{len(output)}-{call}")
          failed = {"error": "boom", "modelOutput": output}
          rows = self._hook_attempt("PreInvocation", cid, tx, 1_000, call, env=env, lastUserInput="Q1")
          rows += self._hook_attempt("PostInvocation", cid, tx, 1_300, call, env=env, **failed)
          rows += self._end_turn(cid, tx, 1_400, env, error="boom")
          rows += self._hook_attempt("PreInvocation", cid, tx, 1_700, call, env=env)
          self._append_step(tx, self._error_step(1, "boom", call))
          rows += self._hook_attempt("PostInvocation", cid, tx, 2_200, call, env=env, **failed)
          rows += self._end_turn(cid, tx, 2_500, env, num=2, error="boom")
          messages = [r for r in rows if json.loads(str(r["attributes"])).get("step_type") == "ERROR_MESSAGE"]
          self.assertEqual([r["latency_ms"] for r in messages], [None])
          self.assertNotIn("fallback_event_id", json.loads(str(messages[0]["attributes"])))


class TestStopRowBudget(_LatencyTestCase):
  """A Stop writes at most a byte budget of rows; the rest of its steps wait on disk.

  The cursor goes back to the end of the last line written. The turn's entry in
  `deferred_turns` keeps its IDs and the model calls of the steps left, and the
  next hook writes those steps first, once, under that turn.
  """

  # Columns that do not depend on random IDs, timestamps or latencies.
  _SAME = ("event_id", "event_type", "session_id", "invocation_id", "span_id", "content", "status")

  @staticmethod
  def _attrs(row: dict[str, object]) -> dict[str, object]:
    return json.loads(str(row["attributes"])) if row["attributes"] else {}

  def _by_step(self, c: _Conversation) -> dict[object, dict[str, object]]:
    """Returns the rows of transcript steps by step index. None may come twice."""
    out: dict[object, dict[str, object]] = {}
    for row in c.rows:
      attrs = self._attrs(row)
      if "step_type" in attrs:
        self.assertNotIn(attrs["step_index"], out, "a step was written twice")
        out[attrs["step_index"]] = row
    return out

  def _calls(self, steps: dict[object, dict[str, object]]) -> list[object]:
    return [self._attrs(steps[i]).get("call_index") for i in sorted(steps)]

  @staticmethod
  def _budget(size: int):
    return mock.patch.object(hook_entrypoint, "_STOP_ROWS_MAX_BYTES", size)

  @staticmethod
  def _deferrals(c: _Conversation) -> list[str]:
    log = c.root / "state" / "errors.log"
    text = log.read_text(encoding="utf-8") if log.exists() else ""
    return [line for line in text.splitlines() if "Stop hook deferred" in line]

  @staticmethod
  def _line_end(c: _Conversation, index: int) -> int:
    """Returns the offset just past the newline that ends step `index`'s line."""
    data = c.tx.read_bytes()
    return data.index(b"\n", data.index(b'"step_index": %d,' % index)) + 1

  @staticmethod
  def _start(c: _Conversation, calls: int) -> None:
    """Runs the first turn's model calls. Their replies are written later."""
    c.user(0, "Q1")
    for call in range(calls):
      c.pre(1_000 * (call + 1), call, n=call + 1)
      c.post(1_000 * (call + 1) + 500, call, n=call + 1)

  @staticmethod
  def _line(c: _Conversation, *replies: tuple[int, str]) -> None:
    """Writes replies on one line, split by bare carriage returns."""
    parts = [
        json.dumps(
            {"step_index": i, "type": "PLANNER_RESPONSE", "status": "DONE", "content": text}
        ).encode()
        for i, text in replies
    ]
    with c.tx.open("ab") as fh:
      fh.write(b"\r".join(parts) + b"\n")

  def _sizes(self, c: _Conversation) -> dict[object, int]:
    return {i: transcript._row_json_bytes(r) for i, r in self._by_step(c).items()}

  def _assert_cursor_at(self, c: _Conversation, offset: int) -> None:
    """The saved cursor is at `offset`, and the next hook takes it as it is."""
    st = c.state()
    digest = str(st["transcript_prefix_digest"])
    self.assertEqual(st["transcript_offset"], offset)
    self.assertEqual(digest.startswith("v2:"), c.privacy == "full")
    self.assertEqual(
        hook_entrypoint._validate_saved_transcript_offset(
            c.tx, offset, st["transcript_inode"], digest
        ),
        st["transcript_inode"],
    )

  def test_steps_past_the_budget_are_written_by_the_next_turn_with_their_own(self) -> None:
    texts = ("A" * 3_000, "B" * 3_000, "C" * 3_000)
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy):
        ref, c = self.conv(privacy), self.conv(privacy)
        for x in (ref, c):
          self._start(x, 3)
          for i, text in enumerate(texts):
            x.reply(i + 1, text)
        ref.stop(9_000)
        sizes = self._sizes(ref)
        budget = sizes[1] + sizes[2] // 2
        with self._budget(budget):
          c.stop(9_000)
        written = self._by_step(c)
        self.assertEqual(sorted(written), [0, 1])
        off = self._line_end(c, 1)
        self._assert_cursor_at(c, off)
        st = c.state()
        self.assertIs(st["last_stopped_turn"].get("df"), True)
        self.assertNotIn("df", ref.state()["last_stopped_turn"])
        # The calls of the steps left go with their turn, not to the next one.
        self.assertEqual(st["pending_llm_call_indices"], [])
        self.assertEqual(len(st["deferred_turns"]), 1)
        owner = st["deferred_turns"][0]
        self.assertEqual(owner["pc"], [1, 2])
        self.assertEqual(owner["i"], written[1]["invocation_id"])
        self.assertEqual(owner["e"], c.tx.stat().st_size)
        self.assertEqual(ref.state()["deferred_turns"], [])
        lines = self._deferrals(c)
        self.assertEqual(len(lines), 1, lines)
        self.assertTrue(
            lines[0].endswith(
                f"Stop hook deferred 2 transcript step(s) at {budget}-byte budget (emitted_rows=1, "
                f"bytes={transcript._row_json_bytes(written[1])}, offset={off})"
            ),
            lines[0],
        )

        for x in (ref, c):
          x.user(4, "Q2")
          x.pre(10_000, 0, user="Q2", n=5)
        got, want = self._by_step(c), self._by_step(ref)
        self.assertEqual((sorted(got), sorted(want)), ([0, 1, 2, 3, 4], [0, 1, 2, 3, 4]))
        for i in got:
          self.assertEqual([got[i][k] for k in self._SAME], [want[i][k] for k in self._SAME], i)
        turn_2 = c.state()["trace_id"]
        self.assertNotEqual(got[1]["trace_id"], turn_2)
        self.assertEqual(got[4]["trace_id"], turn_2)
        for i in (2, 3):
          self.assertEqual(
              (got[i]["trace_id"], got[i]["parent_span_id"]),
              (got[1]["trace_id"], got[1]["parent_span_id"]),
          )
          self.assertIn(_total_ms(got[i]), (None, _total_ms(want[i])))
        for i in (0, 1):
          self.assertEqual(_total_ms(got[i]), _total_ms(want[i]))
        self.assertEqual(len(self._deferrals(c)), 1)

  def test_steps_past_the_budget_get_their_model_calls_from_a_later_stop(self) -> None:
    texts = ("A" * 3_000, "B" * 3_000, "C" * 3_000)
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy):
        ref, c = self.conv(privacy), self.conv(privacy)
        for x in (ref, c):
          self._start(x, 3)
          for i, text in enumerate(texts):
            x.reply(i + 1, text)
        ref.stop(9_000)
        with self._budget(1):
          c.stop(9_000)
        self.assertEqual(sorted(self._by_step(c)), [0, 1])
        self.assertEqual(c.state()["pending_llm_call_indices"], [])
        self.assertEqual(c.state()["deferred_turns"][0]["pc"], [1, 2])
        for x in (ref, c):
          x.stop(9_500, num=2)
        got, want = self._by_step(c), self._by_step(ref)
        self.assertEqual(sorted(got), [0, 1, 2, 3])
        self.assertEqual(self._calls(got), [None, 0, 1, 2])
        for i in (1, 2, 3):
          self.assertEqual(self._attrs(got[i]), self._attrs(want[i]))
          self.assertEqual(
              (got[i]["invocation_id"], got[i]["trace_id"]),
              (got[1]["invocation_id"], got[1]["trace_id"]),
          )
        self.assertNotIn("df", c.state()["last_stopped_turn"])
        self.assertEqual(len(self._deferrals(c)), 1)

  def test_tool_step_past_the_budget_stays_with_its_turn(self) -> None:
    """Without a model reply among them, the steps left out are still the stopped turn's."""
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        self._start(c, 1)
        c.reply(1, "Running it.", tool_calls=_RUN)
        c.step(2, "RUN_COMMAND", content="R" * 20_000)
        with self._budget(1):
          c.stop(3_000)
        self.assertEqual(sorted(self._by_step(c)), [0, 1])
        self.assertIs(c.state()["last_stopped_turn"].get("df"), True)
        c.user(3, "Q2")
        c.pre(10_000, 0, user="Q2", n=4)
        got = self._by_step(c)
        self.assertEqual(sorted(got), [0, 1, 2, 3])
        self.assertEqual(self._attrs(got[2])["step_type"], "RUN_COMMAND")
        for k in ("invocation_id", "trace_id", "parent_span_id"):
          self.assertEqual(got[2][k], got[1][k], k)
        self.assertEqual(got[3]["trace_id"], c.state()["trace_id"])
        self.assertNotEqual(got[3]["trace_id"], got[1]["trace_id"])

  def test_stop_that_reads_its_byte_cap_leaves_the_rest_for_later(self) -> None:
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        self._start(c, 2)
        c.reply(1, "A" * 200_000)
        c.reply(2, "B" * 200_000)
        with mock.patch.object(hook_entrypoint, "_STOP_DRAIN_MAX_BYTES", 1):
          c.stop(3_000)
          self.assertEqual(sorted(self._by_step(c)), [0, 1])
          self._assert_cursor_at(c, self._line_end(c, 1))
          st = c.state()
          self.assertIs(st["last_stopped_turn"].get("df"), True)
          # The Stop did not read step 2, so its call is still pending, and
          # the turn's entry says up to where its steps have their calls.
          self.assertEqual(st["pending_llm_call_indices"], [1])
          self.assertEqual(st["deferred_turns"][0]["pc"], [])
          self.assertEqual(st["deferred_turns"][0]["r"], self._line_end(c, 1))
          c.stop(3_500, num=2)
        got = self._by_step(c)
        self.assertEqual(sorted(got), [0, 1, 2])
        self.assertEqual(self._calls(got), [None, 0, 1])
        self.assertEqual(got[2]["trace_id"], got[1]["trace_id"])
        self.assertNotIn("df", c.state()["last_stopped_turn"])
        self.assertEqual(self._deferrals(c), [])

  def test_error_step_past_the_budget_is_written_once_with_its_turn(self) -> None:
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        self._start(c, 2)
        c.reply(1, "A" * 3_000)
        c.error(2, "Model call failed: " + "E" * 6_000, call=1)
        with self._budget(1):
          c.stop(3_000)
        self.assertEqual(sorted(self._by_step(c)), [0, 1])
        c.user(3, "Q2")
        c.pre(10_000, 0, user="Q2", n=4)
        got = self._by_step(c)
        self.assertEqual(sorted(got), [0, 1, 2, 3])
        self.assertEqual(
            (got[2]["event_type"], self._attrs(got[2])["call_index"]), ("LLM_ERROR", 1)
        )
        for k in ("invocation_id", "trace_id", "parent_span_id"):
          self.assertEqual(got[2][k], got[1][k], k)
        c.reply(4, "Fine.")
        c.post(10_500, 0, n=5)
        c.stop(11_000, num=2)
        self.assertEqual(sorted(self._by_step(c)), [0, 1, 2, 3, 4])

  def test_budget_after_a_rewritten_transcript_writes_what_no_budget_does(self) -> None:
    runs = []
    for budgeted in (False, True):
      c = self.conv()
      c.user(0, "Q1")
      c.pre(1_000, 0, n=1)
      c.reply(1, "A" * 3_000)
      c.post(1_500, 0, n=1)
      for call in (1, 2):
        c.pre(1_000 * (call + 1), call, n=call + 1)
        c.post(1_000 * (call + 1) + 500, call, n=call + 1)
      c.reply(2, "B" * 3_000)
      c.reply(3, "C" * 3_000)
      fresh = c.root / "fresh.jsonl"
      fresh.write_bytes(c.tx.read_bytes())
      fresh.replace(c.tx)
      if budgeted:
        with self._budget(budget):
          c.stop(9_000)
        self.assertEqual(len(self._deferrals(c)), 1)
      else:
        stop_rows = [r for r in c.stop(9_000) if "step_type" in self._attrs(r)]
        self.assertGreaterEqual(len(stop_rows), 2)
        budget = sum(transcript._row_json_bytes(r) for r in stop_rows[:-1])
      c.stop(9_500, num=2)
      runs.append(c)
    ref, c = runs

    def tx_rows(x: _Conversation) -> tuple[list[object], list[tuple[object, ...]]]:
      rows = [r for r in x.rows if "step_type" in self._attrs(r)]
      llm = [
          (
              self._attrs(r)["step_index"],
              self._attrs(r).get("call_index"),
              r["content"],
              r["invocation_id"],
          )
          for r in rows
          if r["event_type"] == "LLM_RESPONSE"
      ]
      return sorted(str(r["event_id"]) for r in rows), sorted(llm, key=str)

    self.assertEqual(tx_rows(c), tx_rows(ref))
    self.assertEqual([i for i, *_ in tx_rows(c)[1]], [1, 2, 3])

  def test_steps_that_share_a_line_are_cut_only_at_its_ends(self) -> None:
    """A cut among the steps of one line (split by bare carriage returns) moves to an end of it."""
    with self.subTest(case="back to the line's start"):
      ref, c = self.conv(), self.conv()
      for x in (ref, c):
        self._start(x, 4)
        x.reply(1, "A" * 3_000)
        self._line(x, (2, "B" * 3_000), (3, "C" * 3_000))
        x.reply(4, "D" * 3_000)
      ref.stop(9_000)
      sizes = self._sizes(ref)
      with self._budget(sizes[1] + sizes[2] + sizes[3] // 2):
        c.stop(9_000)
      written = self._by_step(c)
      self.assertEqual(sorted(written), [0, 1])
      self._assert_cursor_at(c, self._line_end(c, 1))
      lines = self._deferrals(c)
      self.assertEqual(len(lines), 1, lines)
      self.assertIn(
          f"deferred 3 transcript step(s) at {sizes[1] + sizes[2] + sizes[3] // 2}-byte budget "
          f"(emitted_rows=1, bytes={transcript._row_json_bytes(written[1])}, ",
          lines[0],
      )
      for x in (ref, c):
        x.stop(9_500, num=2)
      got, want = self._by_step(c), self._by_step(ref)
      self.assertEqual(self._calls(got), [None, 0, 1, 2, 3])
      for i in (1, 2, 3, 4):
        self.assertEqual(self._attrs(got[i]), self._attrs(want[i]))

    with self.subTest(case="on to the line's end"):
      ref, c = self.conv(), self.conv()
      for x in (ref, c):
        self._start(x, 3)
        self._line(x, (1, "A" * 3_000), (2, "B" * 3_000))
        x.reply(3, "C" * 3_000)
      ref.stop(9_000)
      with self._budget(1):
        c.stop(9_000)
      self.assertEqual(sorted(self._by_step(c)), [0, 1, 2])
      self._assert_cursor_at(c, self._line_end(c, 2))
      self.assertEqual(self._line_end(c, 1), self._line_end(c, 2))
      lines = self._deferrals(c)
      self.assertEqual(len(lines), 1, lines)
      self.assertIn("deferred 1 transcript step(s) at 1-byte budget (emitted_rows=2, ", lines[0])
      for x in (ref, c):
        x.stop(9_500, num=2)
      got, want = self._by_step(c), self._by_step(ref)
      self.assertEqual(self._calls(got), [None, 0, 1, 2])
      for i in (1, 2, 3):
        self.assertEqual(self._attrs(got[i]), self._attrs(want[i]))

  def _turns(self, c: _Conversation) -> list[list[object]]:
    """Returns the steps with rows of each turn, the turns in step order."""
    turns: dict[str, list[object]] = {}
    for i, row in sorted(self._by_step(c).items(), key=lambda kv: (kv[0] is None, kv[0] or 0)):
      turns.setdefault(str(row["invocation_id"]), []).append(i)
    return list(turns.values())

  @staticmethod
  def _tool_turn(c: _Conversation, tools: int, size: int = 3_000) -> None:
    """Runs a first turn whose reply asks for tools, and writes their steps."""
    c.user(0, "Q1")
    c.pre(1_000, 0, n=1)
    c.reply(1, "r1", tool_calls=_RUN)
    c.post(1_500, 0, "r1", n=1, toolCalls=_RUN)
    for i in range(2, 2 + tools):
      c.step(i, "RUN_COMMAND", content=f"out{i}_" + "x" * size)

  def test_replies_left_on_disk_leave_the_next_turn_its_latency(self) -> None:
    """A later hook, not the Stop after their calls, reads the replies that a
    Stop left on disk: they get no time, and the next turns' calls keep theirs,
    whether the row budget or the read cap left them."""
    for cap in ("_STOP_ROWS_MAX_BYTES", "_STOP_DRAIN_MAX_BYTES"):
      for privacy in ("full", "metadata_only"):
        with self.subTest(cap=cap, privacy=privacy):
          ref, c = self.conv(privacy), self.conv(privacy)
          for x in (ref, c):
            x.user(0, "Q1")
            x.pre(1_000, 0, n=1)
            x.post(1_200, 0, "r0", n=1, toolCalls=_RUN)
            x.tool(1_210, 1_290, 2, step=False)
            x.pre(1_300, 1, user=None, n=3)
            x.post(1_600, 1, "done1", n=3)
            x.reply(1, "r0", tool_calls=_RUN)
            x.step(2, "RUN_COMMAND", content="ok_" + "x" * 300_000)
            x.reply(3, "done1")
          ref.stop(1_700, finalModelOutput="done1")
          with mock.patch.object(hook_entrypoint, cap, 1):
            c.stop(1_700, finalModelOutput="done1")
          self.assertEqual(len(c.state()["deferred_turns"]), 1)
          for x in (ref, c):
            x.user(4, "Q2")
            x.pre(2_100, 0, user="Q2", n=5)
            x.reply(5, "ans2")
            x.post(2_500, 0, "ans2", n=5)
            x.stop(2_600, num=2, finalModelOutput="ans2")
            x.user(6, "Q3")
            x.pre(3_100, 0, user="Q3", n=7)
            x.reply(7, "ans3")
            x.post(3_700, 0, "ans3", n=7)
            x.stop(3_800, num=3, finalModelOutput="ans3")
          self.assertEqual(self._turns(c), [[0, 1, 2, 3], [4, 5], [6, 7]])
          self.assertEqual(self._turns(ref), self._turns(c))
          if privacy == "full":
            self.assertEqual(ref.view(), [("RESPONSE", None), ("RESPONSE", 300), ("RESPONSE", 400), ("RESPONSE", 600)])
            self.assertEqual(c.view(), [("RESPONSE", None), ("RESPONSE", None), ("RESPONSE", 400), ("RESPONSE", 600)])
          else:
            # Without their text, no reply is matched to a timed call.
            self.assertEqual(c.view(), ref.view())

  def test_steps_left_on_disk_and_written_in_parts_leave_the_next_turn_its_latency(self) -> None:
    for cap in ("_STOP_ROWS_MAX_BYTES", "_STOP_DRAIN_MAX_BYTES"):
      with self.subTest(cap=cap):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.post(1_200, 0, "r0", n=1, toolCalls=_RUN)
        c.tool(1_210, 1_250, 2, step=False)
        c.tool(1_260, 1_290, 3, step=False)
        c.pre(1_300, 1, user=None, n=4)
        c.post(1_600, 1, "done1", n=4)
        c.reply(1, "r0", tool_calls=_RUN)
        c.step(2, "RUN_COMMAND", content="a_" + "x" * 300_000)
        c.step(3, "RUN_COMMAND", content="b_" + "x" * 300_000)
        c.reply(4, "done1")
        with mock.patch.object(hook_entrypoint, cap, 1):
          c.stop(1_700, finalModelOutput="done1")
        with mock.patch.object(hook_entrypoint, "_BACKLOG_DRAIN_MAX_BYTES", 1):
          c.user(5, "Q2")
          c.pre(2_100, 0, user="Q2", n=6)
          # The pre wrote only part of the steps left.
          self.assertEqual(len(c.state()["deferred_turns"]), 1)
          c.reply(6, "ans2")
          c.post(2_500, 0, "ans2", n=6)
          c.stop(2_600, num=2, finalModelOutput="ans2")
        self.assertEqual(self._turns(c), [[0, 1, 2, 3, 4], [6]])
        self.assertEqual(_total_ms(self._by_step(c)[6]), 400)
        self.assertEqual(c.state()["deferred_turns"], [])

  def test_last_reply_before_steps_left_on_disk_gets_no_time_they_rule_out(self) -> None:
    """A step after a turn's last reply can make its call odd. Steps that the
    row budget leaves were read: the reply keeps the time that all steps give.
    Steps that the read cap leaves are not known yet: the reply gets none."""
    for after, cap, want in (
        ("ERROR_MESSAGE", "_STOP_ROWS_MAX_BYTES", None),
        ("ERROR_MESSAGE", "_STOP_DRAIN_MAX_BYTES", None),
        ("CHECKPOINT", "_STOP_ROWS_MAX_BYTES", 500),
        ("CHECKPOINT", "_STOP_DRAIN_MAX_BYTES", None),
    ):
      with self.subTest(after=after, cap=cap):
        ref, c = self.conv(), self.conv()
        for x in (ref, c):
          x.user(0, "Q1")
          x.pre(1_000, 0, n=1)
          x.post(1_500, 0, "done1", n=1)
          x.reply(1, "done1")
          if after == "ERROR_MESSAGE":
            x.error(2, "boom_" + "x" * 300_000, call=0)
          else:
            x.step(2, after, content="cp_" + "x" * 300_000)
        ref.stop(1_600, finalModelOutput="done1")
        with mock.patch.object(hook_entrypoint, cap, 1):
          c.stop(1_600, finalModelOutput="done1")
        self.assertEqual(len(c.state()["deferred_turns"]), 1)
        for x in (ref, c):
          x.user(3, "Q2")
          x.pre(2_100, 0, user="Q2", n=4)
          x.reply(4, "ans2")
          x.post(2_500, 0, "ans2", n=4)
          x.stop(2_600, num=2, finalModelOutput="ans2")
        got, base = self._by_step(c), self._by_step(ref)
        self.assertEqual(_total_ms(base[1]), None if after == "ERROR_MESSAGE" else 500)
        self.assertEqual(_total_ms(got[1]), want)
        self.assertEqual(_total_ms(got[4]), _total_ms(base[4]))
        self.assertEqual(_total_ms(got[4]), None if after == "ERROR_MESSAGE" else 400)

  def test_replies_left_on_disk_keep_their_calls_after_a_session_start_or_stop(self) -> None:
    for follow in ("start", "stop"):
      with self.subTest(follow=follow):
        ref, c = self.conv(), self.conv()
        for x in (ref, c):
          x.user(0, "Q1")
          x.pre(1_000, 0, n=1, executionId="exec-1")
          x.post(1_100, 0, "c0_tool", n=1, executionId="exec-1", toolCalls=_RUN)
          x.reply(1, "c0_tool", tool_calls=_RUN)
          x.step(2, "RUN_COMMAND", content="ok")
          x.reply(3, "c1_final")
        ref.stop(1_400)
        with self._budget(1):
          c.stop(1_400)
        self.assertEqual(len(self._deferrals(c)), 1)
        for x in (ref, c):
          if follow == "start":
            x.fire("start", 1_500)
          else:
            x.stop(1_500, num=2)
        got, want = self._by_step(c), self._by_step(ref)
        self.assertEqual(self._turns(c), [[0, 1, 2, 3]])
        self.assertEqual(self._calls(got), self._calls(want))
        self.assertEqual(c.view(), ref.view())
        self.assertEqual(c.state()["deferred_turns"], [])

  def test_prompt_left_on_disk_keeps_its_reply_in_its_turn(self) -> None:
    """A Stop that leaves its turn's prompt step on disk says so, and the reply
    after that prompt stays the stopped turn's, with its call."""
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        c.pre(1_000, 0, n=0)
        c.post(1_500, 0, "Answer 1", n=0)
        c.step(0, "RUN_COMMAND", content="X" * 5_000)
        c.user(1, "Q1")
        c.reply(2, "Answer 1")
        with self._budget(1):
          c.stop(2_000)
        self.assertIs(c.state()["last_stopped_turn"].get("du"), False)
        c.user(3, "Q2")
        c.pre(3_000, 0, user="Q2", n=4)
        self.assertEqual(self._turns(c), [[0, 2], [3]])
        self.assertEqual(self._attrs(self._by_step(c)[2]).get("call_index"), 0)

  def test_large_steps_left_on_disk_stay_with_their_turn(self) -> None:
    """...also when the hooks that write them read only part of them at a time."""
    for cap in ("_STOP_ROWS_MAX_BYTES", "_STOP_DRAIN_MAX_BYTES", "_BACKLOG_DRAIN_MAX_BYTES"):
      with self.subTest(cap=cap):
        c = self.conv()
        self._tool_turn(c, 3, size=300_000)
        backlog = cap == "_BACKLOG_DRAIN_MAX_BYTES"
        with mock.patch.object(hook_entrypoint, "_STOP_ROWS_MAX_BYTES" if backlog else cap, 1):
          c.stop(2_000)
        self.assertIs(c.state()["last_stopped_turn"].get("df"), True)
        read_cap = 1 if backlog else hook_entrypoint._BACKLOG_DRAIN_MAX_BYTES
        with mock.patch.object(hook_entrypoint, "_BACKLOG_DRAIN_MAX_BYTES", read_cap):
          c.user(5, "Q2")
          c.pre(3_000, 0, user="Q2", n=6)
          if backlog:
            # The pre read only part of the steps left: the turn still waits
            # for the rest, and nothing of the new turn is read before them.
            self.assertEqual(len(c.state()["deferred_turns"]), 1)
            self.assertEqual(len(self._turns(c)), 1)
            self.assertLess(len(self._turns(c)[0]), 5)
          c.reply(6, "ans2")
          c.post(3_500, 0, "ans2", n=6)
          c.stop(4_000, num=2)
        # A prompt step read after its hook wrote the prompt gets no row of its own.
        self.assertEqual(self._turns(c), [[0, 1, 2, 3, 4], [6] if backlog else [5, 6]])
        turn_2 = self._by_step(c)[6]["invocation_id"]
        prompts = [r for r in c.rows if r["event_type"] == "USER_MESSAGE_RECEIVED" and r["invocation_id"] == turn_2]
        self.assertEqual(len(prompts), 1)
        self.assertEqual(self._attrs(self._by_step(c)[6]).get("call_index"), 0)
        self.assertEqual(c.state()["deferred_turns"], [])

  def test_steps_of_a_turn_without_model_hooks_stay_with_it(self) -> None:
    """...whichever hook comes next: a PreInvocation, a SessionStart, or a
    PostInvocation without its PreInvocation."""
    big = "x" * 180_000
    with self.subTest(next_hook="PreInvocation"):
      c = self.conv()
      c.user(0, "Q1")
      c.reply(1, "r1", tool_calls=_RUN)
      c.step(2, "RUN_COMMAND", content="out2_" + big)
      c.reply(3, "r3_" + big, tool_calls=_RUN)
      c.step(4, "RUN_COMMAND", content="out4")
      c.reply(5, "done1")
      with self._budget(1):
        c.stop(1_600)
      c.user(6, "Q2")
      c.pre(2_100, 0, user="Q2", n=7)
      c.reply(7, "ans2")
      c.post(2_500, 0, "ans2", n=7)
      c.stop(2_600, num=2)
      self.assertEqual(self._turns(c), [[0, 1, 2, 3, 4, 5], [6, 7]])
      self.assertEqual(self._attrs(self._by_step(c)[7]).get("call_index"), 0)
    with self.subTest(next_hook="SessionStart"):
      c = self.conv()
      c.user(0, "Q1")
      c.reply(1, "r1", tool_calls=_RUN)
      c.reply(2, "r2_" + big)
      c.step(3, "RUN_COMMAND", content="out3_" + big)
      with self._budget(1):
        c.stop(1_600)
      c.fire("start", 1_800)
      c.user(4, "Q2")
      c.pre(2_100, 0, user="Q2", n=5)
      self.assertEqual(self._turns(c)[0], [0, 1, 2, 3])
    with self.subTest(next_hook="PostInvocation"):
      c = self.conv()
      c.user(0, "Q1")
      c.reply(1, "r1", tool_calls=_RUN)
      c.step(2, "RUN_COMMAND", content="out2_" + big)
      c.reply(3, "r3_" + big)
      with self._budget(1):
        c.stop(1_600)
      c.user(4, "Q2")
      c.reply(5, "ans2")
      c.post(2_500, 0, "ans2", n=5)
      c.stop(2_600, num=2)
      self.assertEqual(self._turns(c)[0], [0, 1, 2, 3])
      self.assertEqual(self._turns(c)[-1][-1], 5)
      self.assertEqual(self._attrs(self._by_step(c)[5]).get("call_index"), 0)

  def test_turns_whose_stops_read_nothing_wait_in_order(self) -> None:
    """While an older turn's steps are still on disk, a Stop reads none of its
    own; its turn waits behind, and each turn's steps keep its IDs."""
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        self._tool_turn(c, 5)
        with self._budget(1):
          c.stop(2_000)
        saved = []
        with mock.patch.object(hook_entrypoint, "_BACKLOG_ROWS_MAX_BYTES", 1):
          for turn, at in ((2, 7), (3, 9)):
            c.user(at, f"Q{turn}")
            c.pre(turn * 2_000, 0, user=f"Q{turn}", n=at + 1)
            saved.append(c.state())
            c.reply(at + 1, f"a{turn}")
            c.post(turn * 2_000 + 500, 0, f"a{turn}", n=at + 1)
            saved.append(c.state())
            c.stop(turn * 2_000 + 1_000, num=turn)
            saved.append(c.state())
        owners = saved[2]["deferred_turns"]
        self.assertEqual(len(owners), 2)
        # Turn 2's Stop read none of its steps: their calls are still pending.
        self.assertEqual((owners[1]["pc"], owners[1]["r"]), ([], 0))
        self.assertTrue(all("_tx_hold" not in s for s in saved))
        self.assertEqual(self._turns(c), [[0, 1, 2, 3, 4, 5, 6], [8], [10]])
        self.assertEqual(self._attrs(self._by_step(c)[10]).get("call_index"), 0)
        self.assertEqual(c.state()["deferred_turns"], [])

  def test_steps_a_stop_did_not_read_get_their_calls_at_the_next_turn(self) -> None:
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        self._start(c, 2)
        c.reply(1, "A" * 200_000)
        c.reply(2, "B" * 200_000)
        with mock.patch.object(hook_entrypoint, "_STOP_DRAIN_MAX_BYTES", 1):
          c.stop(3_000)
        self.assertEqual(c.state()["deferred_turns"][0]["r"], self._line_end(c, 1))
        c.user(3, "Q2")
        c.pre(10_000, 0, user="Q2", n=4)
        self.assertEqual(self._turns(c), [[0, 1, 2], [3]])
        self.assertEqual(self._calls(self._by_step(c))[:3], [None, 0, 1])

  def test_tool_step_left_on_disk_keeps_its_tool_name(self) -> None:
    mcp = [{"name": "my_custom_mcp_tool", "args": {}}]
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy):
        ref, c = self.conv(privacy), self.conv(privacy)
        for x in (ref, c):
          x.user(0, "Q1")
          x.pre(1_000, 0, n=1)
          x.post(1_500, 0, "Using it.", n=1, toolCalls=mcp)
          x.reply(1, "Using it.", tool_calls=mcp)
          x.step(2, "GENERIC", content="G" * 3_000)
        ref.stop(2_000)
        with self._budget(1):
          c.stop(2_000)
        self.assertEqual(len(self._deferrals(c)), 1)
        for x in (ref, c):
          x.user(3, "Q2")
          x.pre(3_000, 0, user="Q2", n=4)
        got, want = self._by_step(c), self._by_step(ref)
        self.assertEqual(self._attrs(want[2]).get("tool_name"), "my_custom_mcp_tool")
        self.assertEqual(self._attrs(got[2]).get("tool_name"), "my_custom_mcp_tool")
        self.assertEqual(self._turns(c), self._turns(ref))

  def test_step_after_the_steps_left_on_disk_is_read_as_after_their_stop(self) -> None:
    """Once a hook writes the steps that a Stop left on disk, it reads the
    steps after them as if that Stop had written them all: a tool step written
    after the Stop gets neither that turn nor a tool name the turn left unused."""
    asked = [{"name": "my_custom_mcp_tool", "args": {}}, {"name": "run_command", "args": {}}]
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy):
        ref, c = self.conv(privacy), self.conv(privacy)
        for x in (ref, c):
          x.user(0, "Q1")
          x.pre(1_000, 0, n=1)
          x.post(1_500, 0, "Using them.", n=1, toolCalls=asked)
          x.reply(1, "Using them.", tool_calls=asked)
          x.step(2, "GENERIC", content="G" * 3_000)
        ref.stop(2_000)
        with self._budget(1):
          c.stop(2_000)
        self.assertEqual(len(self._deferrals(c)), 1)
        for x in (ref, c):
          x.step(3, "GENERIC", content="late")
          x.user(4, "Q2")
          x.pre(3_000, 0, user="Q2", n=5)
        got, want = self._by_step(c), self._by_step(ref)
        self.assertEqual(sorted(got), [0, 1, 2, 3, 4])
        self.assertEqual(self._attrs(got[2]).get("tool_name"), "my_custom_mcp_tool")
        self.assertEqual(self._attrs(want[3]).get("tool_name"), "generic")
        for i in (3, 4):
          self.assertEqual(self._attrs(got[i]), self._attrs(want[i]), i)
        self.assertEqual(self._turns(ref), [[0, 1, 2], [3, 4]])
        self.assertEqual(self._turns(c), self._turns(ref))

  def test_line_written_across_a_stop_goes_with_the_steps_before_the_next_prompt(self) -> None:
    for cap in ("_STOP_ROWS_MAX_BYTES", "_STOP_DRAIN_MAX_BYTES"):
      with self.subTest(cap=cap):
        c = self.conv()
        self._tool_turn(c, 2)
        line = json.dumps({"step_index": 4, "type": "PLANNER_RESPONSE", "status": "DONE", "content": "done1"})
        with c.tx.open("a", encoding="utf-8") as fh:
          fh.write(line[:20])
        with mock.patch.object(hook_entrypoint, cap, 1):
          c.stop(2_000)
        self.assertEqual(c.state()["deferred_turns"][0]["e"], c.tx.stat().st_size)
        with c.tx.open("a", encoding="utf-8") as fh:
          fh.write(line[20:] + "\n")
        c.user(5, "Q2")
        c.pre(3_000, 0, user="Q2", n=6)
        self.assertEqual(c.state()["deferred_turns"], [])
        self.assertEqual(self._turns(c), [[0, 1, 2, 3, 4], [5]])

  def test_steps_left_on_disk_keep_their_turns_hook_fields(self) -> None:
    """Rows of the steps that a Stop left on disk carry the hook fields of
    that Stop's turn, not those of the later hook that writes them."""
    turn_1 = {"agentName": "agent-1", "executionId": "exec-1", "rootConversationId": "root-1"}
    turn_2 = {"agentName": "agent-2", "executionId": "exec-2", "rootConversationId": "root-2"}
    ref, c = self.conv(), self.conv()
    for x in (ref, c):
      self._start(x, 3)
      for i, text in enumerate(("A" * 3_000, "B" * 3_000, "C" * 3_000)):
        x.reply(i + 1, text)
    ref.stop(9_000, **turn_1)
    with self._budget(1):
      c.stop(9_000, **turn_1)
    self.assertEqual(sorted(self._by_step(c)), [0, 1])
    for x in (ref, c):
      x.user(4, "Q2")
      x.pre(10_000, 0, user="Q2", n=5, model=FLASH, **turn_2)
    got, want = self._by_step(c), self._by_step(ref)
    self.assertEqual(sorted(got), [0, 1, 2, 3, 4])
    for i in (2, 3):
      self.assertEqual(self._attrs(got[i]).get("agent_name"), "agent-1", i)
      self.assertEqual(self._attrs(got[i]), self._attrs(want[i]), i)
    self.assertEqual(self._attrs(got[4]).get("agent_name"), "agent-2")

  def test_steps_left_on_disk_are_dropped_for_another_transcript(self) -> None:
    c = self.conv()
    self._tool_turn(c, 2)
    with self._budget(1):
      c.stop(2_000)
    self.assertEqual(len(c.state()["deferred_turns"]), 1)
    other = c.root / "other.jsonl"
    other.write_text(
        json.dumps({"step_index": 10, "type": "USER_INPUT", "status": "DONE", "content": "Q2"}) + "\n",
        encoding="utf-8",
    )
    c.pre(3_000, 0, user="Q2", n=11, transcriptPath=str(other))
    self.assertEqual(c.state()["deferred_turns"], [])
    self.assertEqual(self._turns(c), [[0, 1, 2], [10]])
    log = (c.root / "state" / "errors.log").read_text(encoding="utf-8")
    self.assertNotIn("drain skipped", log)

  def test_failed_read_of_steps_left_on_disk_falls_back_to_the_stopped_turn(self) -> None:
    """When both reads of them fail and no later hook is to try again, the
    hook goes on as if the Stop had not read them: the prompt step left on
    disk still marks where the turn ended, and none of them go to the next
    turn. As for any step a Stop did not read, a reply whose call has its hook
    row is not written again."""
    real = hook_entrypoint._tail_transcript_into_state

    def failing(when: str):
      def read(*args: object, **kwargs: object) -> object:
        if "stop_offset" not in kwargs:
          return real(*args, **kwargs)
        if when == "after the read":
          real(*args, **kwargs)
        raise RuntimeError("read failed")

      return mock.patch.object(hook_entrypoint, "_tail_transcript_into_state", side_effect=read)

    def assert_skipped(c: _Conversation) -> None:
      log = (c.root / "state" / "errors.log").read_text(encoding="utf-8")
      self.assertEqual(log.count("Deferred transcript drain skipped (RuntimeError)"), 1, log)
      self.assertEqual(log.count("Deferred transcript steps left to this hook (RuntimeError)"), 1, log)
      self.assertEqual(c.state()["deferred_turns"], [])

    for privacy in ("full", "metadata_only"):
      for when in ("before the read", "after the read"):
        with self.subTest(privacy=privacy, when=when):
          c = self.conv(privacy)
          c.pre(1_000, 0, n=0)
          c.post(1_500, 0, "Answer 1", n=0)
          c.step(0, "RUN_COMMAND", content="X" * 5_000)
          c.user(1, "Q1")
          c.reply(2, "Answer 1")
          with self._budget(1):
            c.stop(2_000)
          turn_1 = self._by_step(c)[0]["invocation_id"]
          c.user(3, "Q2")
          with failing(when), mock.patch.object(state, "_MAX_DEFERRED_DRAIN_FAILS", 0):
            c.pre(3_000, 0, user="Q2", n=4)
          assert_skipped(c)
          c.reply(4, "Answer 2")
          c.post(3_500, 0, "Answer 2", n=4)
          c.stop(4_000, num=2)
          self.assertEqual(self._turns(c), [[0], [3, 4]])
          self.assertEqual(self._attrs(self._by_step(c)[4]).get("call_index"), 0)
          hook_rows = [
              (r["invocation_id"], self._attrs(r).get("call_index"))
              for r in c.rows
              if r["event_type"] == "LLM_RESPONSE" and self._attrs(r).get("source") == "hook"
          ]
          self.assertEqual(hook_rows, [(turn_1, 0)])
    for when in ("before the read", "after the read"):
      with self.subTest(case="no hook rows", when=when):
        c = self.conv()
        c.user(0, "Q1")
        c.reply(1, "r1", tool_calls=_RUN)
        c.step(2, "RUN_COMMAND", content="out2_" + "x" * 180_000)
        c.reply(3, "done1")
        with self._budget(1):
          c.stop(1_600)
        self.assertEqual(sorted(self._by_step(c)), [0])
        c.user(4, "Q2")
        with failing(when), mock.patch.object(state, "_MAX_DEFERRED_DRAIN_FAILS", 0):
          c.pre(2_100, 0, user="Q2", n=5)
        assert_skipped(c)
        self.assertEqual(self._turns(c), [[0, 1, 2, 3], [4]])

  def test_second_undo_puts_back_values_that_a_failed_plain_read_changed(self) -> None:
    """When both reads of the steps left on disk fail, each undo puts back
    the values from before the reads, even when the plain read changed them
    in place before it failed. The tool step left on disk keeps its tool's
    time, the steps left keep the Stop's turn, and the tool data in the
    state is as the Stop left it."""
    real = hook_entrypoint._tail_transcript_into_state
    changed: list[bool] = []

    def read(*args: object, **kwargs: object) -> object:
      if "stop_offset" not in kwargs:
        return real(*args, **kwargs)
      if not kwargs["stop_offset"]:
        st = args[0]
        meta = st["step_tool_meta"]["3"]
        meta["tool_name"] = "changed"
        meta["latency_ms"]["total_ms"] = 7
        st["last_stopped_turn"]["i"] += "_changed"
        changed.append(True)
      raise RuntimeError("read failed")

    for privacy in ("full", "metadata_only"):
      for hook in ("start", "pre"):
        with self.subTest(privacy=privacy, hook=hook):
          changed.clear()
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          c.reply(1, "r1", tool_calls=_RUN * 2)
          c.post(1_500, 0, "r1", n=1, toolCalls=_RUN * 2)
          c.tool(1_600, 1_700, 2, step=False)
          c.tool(1_800, 1_900, 3, step=False)
          c.step(2, "RUN_COMMAND", content="X" * 5_000)
          c.step(3, "RUN_COMMAND", content="ok")
          c.reply(4, "done1")
          with self._budget(1):
            c.stop(2_000)
          before = c.state()
          self.assertEqual(len(before["deferred_turns"]), 1)
          self.assertIn("3", before["step_tool_meta"])
          with mock.patch.object(
              hook_entrypoint, "_tail_transcript_into_state", side_effect=read
          ), mock.patch.object(state, "_MAX_DEFERRED_DRAIN_FAILS", 0):
            if hook == "start":
              c.fire("start", 2_100)
            else:
              c.user(5, "Q2")
              c.pre(3_000, 0, user="Q2", n=6)
          self.assertEqual(changed, [True])
          log = (c.root / "state" / "errors.log").read_text(encoding="utf-8")
          skipped = "Deferred transcript drain skipped (RuntimeError)"
          left = "Deferred transcript steps left to this hook (RuntimeError)"
          self.assertEqual((log.count(skipped), log.count(left)), (1, 1), log)
          after = c.state()
          self.assertEqual(after["deferred_turns"], [])
          self.assertEqual(after["step_tool_meta"], before["step_tool_meta"])
          self.assertEqual(_total_ms(self._by_step(c)[3]), 100)
          want = [[0, 1, 2, 3, 4]] if hook == "start" else [[0, 1, 2, 3, 4], [5]]
          self.assertEqual(self._turns(c), want)

  def test_second_undo_puts_back_list_items_that_a_failed_plain_drain_changed(
      self,
  ) -> None:
    """When the plain drain of the steps left on disk changes an item of a
    saved list in place and then fails, the second undo still puts back the
    item as it was before the drains: the calls of the last turn that the
    Stop recorded are as it left them, and the steps left keep the Stop's
    turn."""
    real_read = hook_entrypoint._tail_transcript_into_state
    real_record = hook_entrypoint._record_completed_turn_calls
    seen: list[str] = []

    def read(*args: object, **kwargs: object) -> object:
      if "stop_offset" not in kwargs:
        return real_read(*args, **kwargs)
      if kwargs["stop_offset"]:
        raise RuntimeError("read failed")
      seen.append("plain")
      return real_read(*args, **kwargs)

    def record(
        steps: object, meta: object, calls: list[dict[str, object]], **kwargs: object
    ) -> object:
      if seen == ["plain"]:
        seen.append("changed")
        calls[0]["tc"] = 99
        raise RuntimeError("record failed")
      return real_record(steps, meta, calls, **kwargs)

    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy):
        seen.clear()
        c = self.conv(privacy)
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.reply(1, "r1", tool_calls=_RUN * 2)
        c.post(1_500, 0, "r1", n=1, toolCalls=_RUN * 2)
        c.tool(1_600, 1_700, 2, step=False)
        c.tool(1_800, 1_900, 3, step=False)
        c.step(2, "RUN_COMMAND", content="X" * 5_000)
        c.step(3, "RUN_COMMAND", content="ok")
        c.reply(4, "done1")
        with self._budget(1):
          c.stop(2_000)
        before = c.state()
        self.assertEqual(len(before["deferred_turns"]), 1)
        self.assertNotEqual(before["last_turn_completed_calls"][0].get("tc"), 99)
        with mock.patch.object(
            hook_entrypoint, "_tail_transcript_into_state", side_effect=read
        ), mock.patch.object(
            hook_entrypoint, "_record_completed_turn_calls", side_effect=record
        ), mock.patch.object(state, "_MAX_DEFERRED_DRAIN_FAILS", 0):
          c.fire("start", 2_100)
        self.assertEqual(seen, ["plain", "changed"])
        log = (c.root / "state" / "errors.log").read_text(encoding="utf-8")
        skipped = "Deferred transcript drain skipped (RuntimeError)"
        left = "Deferred transcript steps left to this hook (RuntimeError)"
        self.assertEqual((log.count(skipped), log.count(left)), (1, 1), log)
        after = c.state()
        self.assertEqual(after["deferred_turns"], [])
        calls = before["last_turn_completed_calls"]
        self.assertEqual(after["last_turn_completed_calls"][: len(calls)], calls)
        self.assertEqual(self._turns(c), [[0, 1, 2, 3, 4]])

  def _fail_drains(self, *, plain: bool = False):
    """Makes each read of steps left on disk fail; other reads still work.

    With `plain`, so does the read of them that a hook makes itself after the
    holds.
    """
    real = hook_entrypoint._tail_transcript_into_state

    def read(*args: object, **kwargs: object) -> object:
      if kwargs.get("stop_offset") or (plain and "stop_offset" in kwargs):
        raise RuntimeError("read failed")
      return real(*args, **kwargs)

    return mock.patch.object(hook_entrypoint, "_tail_transcript_into_state", side_effect=read)

  @staticmethod
  def _skips(c: _Conversation) -> int:
    log = c.root / "state" / "errors.log"
    text = log.read_text(encoding="utf-8") if log.exists() else ""
    return text.count("Deferred transcript drain skipped")

  @staticmethod
  def _two_calls(c: _Conversation) -> None:
    """Runs a first turn of two model calls with hook rows; its steps follow."""
    c.user(0, "Q1")
    c.pre(1_000, 0, n=1)
    c.post(1_100, 0, "r1", n=1, toolCalls=_RUN)
    c.pre(1_200, 1, n=1)
    c.post(1_300, 1, "r3", n=1)
    c.reply(1, "r1", tool_calls=_RUN)
    c.step(2, "RUN_COMMAND", content="o2_" + "x" * 3_000)
    c.reply(3, "r3")

  def test_steps_written_in_parts_after_a_newer_turn_starts_stay_in_their_turn(self) -> None:
    """Hooks of a newer turn write the steps that a Stop left on disk in parts.
    The newer turn's hooks then take none of them as its own: its call keeps
    its hook row, with or without its PreInvocation hook or a reply step."""
    for case in ("no reply", "reply", "no PreInvocation"):
      with self.subTest(case=case):
        c = self.conv()
        self._tool_turn(c, 2)
        c.reply(4, "r4", tool_calls=_RUN)
        c.step(5, "RUN_COMMAND", content="o5_" + "x" * 3_000)
        c.reply(6, "r6", tool_calls=_RUN)
        c.step(7, "RUN_COMMAND", content="o7_" + "x" * 3_000)
        c.reply(8, "r8")
        with self._budget(1):
          c.stop(2_000)
        with mock.patch.object(hook_entrypoint, "_BACKLOG_ROWS_MAX_BYTES", 1):
          c.user(9, "Q2")
          if case != "no PreInvocation":
            c.pre(3_000, 0, user="Q2")
          if case == "reply":
            c.reply(10, "a2")
          c.post(3_500, 0, "a2")
        c.stop(4_000, num=2)
        for k in range(8):
          c.fire("start", 5_000 + k)
        steps = self._by_step(c)
        turn_1 = steps[0]["invocation_id"]
        self.assertEqual({steps[i]["invocation_id"] for i in range(9)}, {turn_1})
        turn_2_calls = [
            (self._attrs(r).get("source"), self._attrs(r).get("step_index"), self._attrs(r).get("call_index"))
            for r in c.rows
            if r["event_type"] == "LLM_RESPONSE" and r["invocation_id"] != turn_1
        ]
        want = [("hook", None, 0)] + ([("MODEL", 10, 0)] if case == "reply" else [])
        self.assertEqual(turn_2_calls, want)
        self.assertEqual(c.state()["deferred_turns"], [])

  def test_turns_left_on_disk_behind_another_keep_their_pending_calls(self) -> None:
    """A turn whose Stop read none of its steps, behind an older one, keeps
    the calls still pending in its entry: its reply gets its call even once a
    newer turn has started, and the view keeps one row per call."""
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        self._tool_turn(c, 5)
        with self._budget(1):
          c.stop(2_000)
        with mock.patch.object(hook_entrypoint, "_BACKLOG_ROWS_MAX_BYTES", 1):
          for turn, at in ((2, 7), (3, 9)):
            c.user(at, f"Q{turn}")
            c.pre(turn * 2_000 - 1_000, 0, user=f"Q{turn}", n=at + 1)
            c.reply(at + 1, f"a{turn}")
            c.post(turn * 2_000 - 500, 0, f"a{turn}", n=at + 1)
            c.stop(turn * 2_000, num=turn)
            if turn == 2:
              owners = c.state()["deferred_turns"]
        self.assertEqual((owners[1]["r"], owners[1]["pp"]), (0, [0]))
        for k in range(8):
          c.fire("start", 7_000 + k)
        self.assertEqual(self._turns(c), [[0, 1, 2, 3, 4, 5, 6], [8], [10]])
        steps = self._by_step(c)
        self.assertEqual([self._attrs(steps[i]).get("call_index") for i in (1, 8, 10)], [0, 0, 0])
        self.assertEqual([kind for kind, _ in c.view()], ["RESPONSE"] * 3)

  def test_failed_drain_holds_the_steps_after_it_for_a_later_hook(self) -> None:
    """A drain that fails, after one that wrote part of the steps left on
    disk, leaves the rest for a later hook: they keep their own turn, and the
    newer turn's steps wait behind them."""
    c = self.conv()
    self._tool_turn(c, 2)
    c.reply(4, "done1")
    with self._budget(1):
      c.stop(2_000)
    with mock.patch.object(hook_entrypoint, "_BACKLOG_ROWS_MAX_BYTES", 1):
      c.user(5, "Q2")
      c.pre(3_000, 0, user="Q2", n=6)
      self.assertEqual(len(c.state()["deferred_turns"]), 1)
      with self._fail_drains():
        c.post(3_500, 0, "a2", n=6)
    self.assertEqual([o.get("f") for o in c.state()["deferred_turns"]], [1])
    self.assertEqual(self._skips(c), 1)
    c.reply(6, "a2")
    c.stop(4_000, num=2)
    for k in range(8):
      c.fire("start", 5_000 + k)
    self.assertEqual(self._turns(c), [[0, 1, 2, 3, 4], [6]])
    self.assertEqual(self._attrs(self._by_step(c)[6]).get("call_index"), 0)
    self.assertEqual(c.state()["deferred_turns"], [])

  def test_drain_that_keeps_failing_falls_back_after_its_holds(self) -> None:
    """Only a bounded number of hooks hold back for a drain that fails: the
    next one reads the steps itself and writes them under their own turn. If
    that read fails too, it takes them as steps that the Stop did not read,
    which keeps them in their turn as well."""
    for plain in (False, True):
      with self.subTest(plain_read_fails=plain):
        c = self.conv()
        self._tool_turn(c, 1)
        c.reply(3, "done1")
        with self._budget(1):
          c.stop(2_000)
        with self._fail_drains(plain=plain):
          c.fire("start", 2_100)
          self.assertEqual([o.get("f") for o in c.state()["deferred_turns"]], [1])
          for k in range(1, state._MAX_DEFERRED_DRAIN_FAILS):
            c.fire("start", 2_100 + k)
            self.assertEqual([o.get("f") for o in c.state()["deferred_turns"]], [k + 1])
          c.user(4, "Q2")
          c.pre(3_000, 0, user="Q2", n=5)
          self.assertEqual(c.state()["deferred_turns"], [])
        self.assertEqual(self._skips(c), state._MAX_DEFERRED_DRAIN_FAILS + 1)
        log = (c.root / "state" / "errors.log").read_text(encoding="utf-8")
        self.assertEqual(log.count("Deferred transcript steps left to this hook"), int(plain))
        c.reply(5, "a2")
        c.post(3_500, 0, "a2", n=5)
        c.stop(4_000, num=2)
        self.assertEqual(self._turns(c), [[0, 1, 2, 3], [4, 5]])
        self.assertEqual(self._attrs(self._by_step(c)[5]).get("call_index"), 0)

  def test_drain_that_keeps_failing_after_a_newer_turn_starts_keeps_its_turn(self) -> None:
    """Once a newer turn's start has cleared the Stop's record, the hook that
    reads the steps itself after the holds still writes them under their own
    turn, at the newer turn's PostInvocation hook or at its Stop. The newer
    turn gets only the steps after them; its prompt step has its hook row."""
    for at in ("PostInvocation", "Stop"):
      with self.subTest(at=at):
        c = self.conv()
        self._tool_turn(c, 1)
        c.reply(3, "done1")
        with self._budget(1):
          c.stop(2_000)
        c.user(4, "Q2")
        with self._fail_drains():
          c.pre(3_000, 0, user="Q2", n=5)
          self.assertFalse(c.state().get("last_stopped_turn"))
          for k in range(1, state._MAX_DEFERRED_DRAIN_FAILS - (at == "Stop")):
            c.fire("start", 3_000 + k)
          c.reply(5, "a2")
          if at == "Stop":
            c.post(3_500, 0, "a2", n=5)
          self.assertEqual([o.get("f") for o in c.state()["deferred_turns"]], [state._MAX_DEFERRED_DRAIN_FAILS])
          if at == "Stop":
            c.stop(4_000, num=2)
          else:
            c.post(3_500, 0, "a2", n=5)
          self.assertEqual(c.state()["deferred_turns"], [])
        self.assertEqual(self._skips(c), state._MAX_DEFERRED_DRAIN_FAILS + 1)
        if at == "PostInvocation":
          c.stop(4_000, num=2)
        self.assertEqual(self._turns(c), [[0, 1, 2, 3], [5]])
        self.assertEqual(self._attrs(self._by_step(c)[5]).get("call_index"), 0)

  def test_turns_left_on_disk_after_failed_drains_each_keep_their_steps(self) -> None:
    """A Stop held back by a drain that keeps failing leaves its own turn's
    steps on disk too. The hook that reads them itself after the holds, at a
    newer turn's start, writes the steps of each turn under that turn."""
    c = self.conv()
    with mock.patch.object(state, "_MAX_DEFERRED_DRAIN_FAILS", 3):
      self._tool_turn(c, 2)
      c.reply(4, "done1")
      with self._budget(1):
        c.stop(2_000)
      c.user(5, "Q2")
      with self._fail_drains():
        c.pre(3_000, 0, user="Q2", n=6)
        c.reply(6, "a2")
        c.post(3_500, 0, "a2", n=6)
        c.stop(4_000, num=2)
        owners = c.state()["deferred_turns"]
        self.assertEqual((len(owners), owners[0].get("f")), (2, 3))
        c.user(7, "Q3")
        # That read has no row budget: it writes the steps of both at once,
        # the two steps of the first one too.
        with mock.patch.object(hook_entrypoint, "_BACKLOG_ROWS_MAX_BYTES", 1):
          c.pre(5_000, 0, user="Q3", n=8)
        self.assertEqual(c.state()["deferred_turns"], [])
      self.assertEqual(self._skips(c), 4)
    c.reply(8, "a3")
    c.post(5_500, 0, "a3", n=8)
    c.stop(6_000, num=3)
    self.assertEqual(self._turns(c), [[0, 1, 2, 3, 4], [6], [7, 8]])
    steps = self._by_step(c)
    self.assertEqual([self._attrs(steps[i]).get("call_index") for i in (1, 6, 8)], [0, 0, 0])
    self.assertEqual([kind for kind, _ in c.view()], ["RESPONSE"] * 4)

  def test_failed_reads_after_a_newer_turn_starts_keep_the_stopped_turn(self) -> None:
    """If the hook's own read of the steps fails too, after a newer turn has
    started and was cut short, the next turn's start takes them as steps that
    the stopped turn's Stop left on disk: the record rebuilt from its entry
    keeps them in that turn."""
    c = self.conv()
    self._tool_turn(c, 1)
    c.reply(3, "done1")
    with self._budget(1):
      c.stop(2_000)
    turn_1 = self._by_step(c)[0]["invocation_id"]
    c.user(4, "Q2")
    with self._fail_drains(plain=True):
      c.pre(3_000, 0, user="Q2", n=5)
      c.reply(5, "a2")
      c.post(3_500, 0, "a2", n=5)
      self.assertFalse(c.state().get("last_stopped_turn"))
      c.user(6, "Q3")
      c.pre(5_000, 0, user="Q3", n=7)
      self.assertEqual(c.state()["deferred_turns"], [])
    log = (c.root / "state" / "errors.log").read_text(encoding="utf-8")
    self.assertEqual(log.count("Deferred transcript steps left to this hook (RuntimeError)"), 1, log)
    c.reply(7, "a3")
    c.post(5_500, 0, "a3", n=7)
    c.stop(6_000, num=3)
    steps = self._by_step(c)
    self.assertEqual([i for i in sorted(steps) if steps[i]["invocation_id"] == turn_1], [0, 1, 2, 3])

  def test_steps_left_on_disk_without_an_entry_keep_their_calls_pending(self) -> None:
    """A Stop whose turn cannot get an entry leaves the calls of the steps it
    did not read pending: the hook that reads those steps gives them theirs,
    and their hook rows are not counted twice."""
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        self._two_calls(c)
        with self._budget(1), mock.patch.object(state, "_MAX_DEFERRED_TURNS", 0):
          c.stop(2_000)
        st = c.state()
        self.assertEqual((st["deferred_turns"], st["pending_llm_call_indices"]), ([], [1]))
        for k in range(3):
          c.fire("start", 3_000 + k)
        self.assertEqual(self._calls(self._by_step(c)), [None, 0, None, 1])
        self.assertEqual([kind for kind, _ in c.view()], ["RESPONSE"] * 2)

  def test_turn_of_a_long_conversation_id_keeps_its_entry(self) -> None:
    """A turn's invocation ID is kept whole, up to that of a 512-character
    conversation ID: its entry and its Stop's record match."""
    cid = "c" * 510
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy):
        c = self.conv(privacy, start=False)
        fire = c.fire
        c.fire = lambda hook, ms, **payload: fire(hook, ms, **{"conversationId": cid, **payload})
        c.fire("start", 0)
        self._two_calls(c)
        with self._budget(1):
          c.stop(2_000)
        path = c.root / "state" / f"{state._state_prefix(cid)}.json"
        st = json.loads(path.read_text(encoding="utf-8"))
        (owner,) = st["deferred_turns"]
        self.assertGreater(len(owner["i"]), 512)
        self.assertEqual(st["last_stopped_turn"]["i"], owner["i"])
        for k in range(3):
          c.fire("start", 3_000 + k)
        self.assertEqual(self._calls(self._by_step(c)), [None, 0, None, 1])
        self.assertEqual([kind for kind, _ in c.view()], ["RESPONSE"] * 2)
        # Once its steps are written, the record no longer marks them as left.
        lst = json.loads(path.read_text(encoding="utf-8"))["last_stopped_turn"]
        self.assertEqual((lst["i"], "df" in lst), (owner["i"], False))

  def test_entries_keep_no_secret_or_path_of_their_hook_fields(self) -> None:
    """A turn's entry keeps its hook fields redacted, and under metadata_only
    without paths. An execution ID that this would change is kept only as
    its fingerprint. The rows of the turn's steps get the kept fields."""
    fields = {
        "agentName": "/Users/alice/secret_agent_api_key=my_secret_999",
        "executionId": "exec-secret-path-/Users/alice/password=hunter22",
    }
    kept = {
        "full": {
            "agentName": "/Users/alice/secret_agent_api_key=[REDACTED]",
            "executionId": "exec-secret-path-/Users/alice/password=[REDACTED]",
        },
        "metadata_only": {"agentName": "[PATH]=[REDACTED]"},
    }
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        self._tool_turn(c, 1)
        c.reply(3, "done1")
        with self._budget(1):
          c.stop(2_000, **fields)
        raw = c.state_path().read_text(encoding="utf-8")
        for text in ("my_secret_999", "hunter22") + (("/Users/alice",) if privacy == "metadata_only" else ()):
          self.assertNotIn(text, raw)
        (owner,) = json.loads(raw)["deferred_turns"]
        self.assertNotIn("x", owner)
        self.assertEqual(owner["xf"], hashlib.sha256(fields["executionId"].encode()).hexdigest()[:12])
        self.assertEqual(owner["ctx"], kept[privacy])
        written = set(self._by_step(c))
        c.user(4, "Q2")
        c.pre(3_000, 0, user="Q2", n=5)
        steps = self._by_step(c)
        self.assertEqual({steps[i]["invocation_id"] for i in range(4)}, {steps[0]["invocation_id"]})
        drained = sorted(set(range(4)) - written)
        self.assertTrue(drained)
        # The completed calls of its replies keep the execution ID fingerprint.
        done = [e for e in c.state()["last_turn_completed_calls"] if e.get("p") in drained]
        self.assertTrue(done)
        self.assertEqual({(e.get("x"), e.get("i")) for e in done}, {(owner["xf"], steps[0]["invocation_id"])})
        for i in drained:
          got = self._attrs(steps[i])
          self.assertEqual(got.get("agent_name"), kept[privacy]["agentName"], i)
          self.assertEqual(got.get("execution_id"), kept[privacy].get("executionId"), i)

  def test_failed_drain_leaves_the_state_as_it_was(self) -> None:
    """A drain that fails after writing part of its rows changes no state but
    the entry's count of failed drains; the next hook writes each step once,
    with its call."""
    c = self.conv()
    self._two_calls(c)
    with self._budget(1):
      c.stop(2_000)
    before = c.state()
    real = hook_entrypoint._record_completed_exec_calls
    failed: list[bool] = []

    def record(*args: object, **kwargs: object) -> object:
      out = real(*args, **kwargs)
      if not failed:
        failed.append(True)
        raise RuntimeError("late failure")
      return out

    with mock.patch.object(hook_entrypoint, "_record_completed_exec_calls", side_effect=record):
      c.fire("start", 2_500)
    after = c.state()
    self.assertEqual((failed, self._skips(c)), ([True], 1))
    owners = after.pop("deferred_turns")
    self.assertEqual([o.pop("f") for o in owners], [1])
    self.assertEqual(owners, before.pop("deferred_turns"))
    for key in (
        "pending_llm_call_indices", "llm_call_bounds", "emitted_planner_call_indices",
        "emitted_planner_step_calls", "emitted_planner_step_records", "last_turn_completed_calls",
        "completed_exec_calls", "pre_inv_step_baseline", "emitted_steps", "emitted_planner_steps",
        "step_tool_meta", "transcript_offset",
    ):
      self.assertEqual(after.get(key), before.get(key), key)
    self.assertEqual(after["last_stopped_turn"], state._sanitize_last_stopped_turn(before["last_stopped_turn"]))
    for k in range(3):
      c.fire("start", 3_000 + k)
    self.assertEqual(self._calls(self._by_step(c)), [None, 0, None, 1])
    self.assertEqual([kind for kind, _ in c.view()], ["RESPONSE"] * 2)
    self.assertEqual(c.state()["deferred_turns"], [])

  def test_failed_drain_after_a_newer_turn_starts_leaves_the_state_as_it_was(self) -> None:
    """A drain under a newer turn that fails after writing a reply of the
    older turn leaves the newer turn's step baseline and the Stop's record as
    they were. Later hooks write each step once, in its own turn."""
    c = self.conv()
    self._tool_turn(c, 2)
    c.reply(4, "r4", tool_calls=_RUN)
    c.step(5, "RUN_COMMAND", content="o5_" + "x" * 3_000)
    c.reply(6, "r6")
    with self._budget(1):
      c.stop(2_000)
    real = hook_entrypoint._record_completed_exec_calls
    failed: list[bool] = []

    def record(*args: object, **kwargs: object) -> object:
      out = real(*args, **kwargs)
      if not failed and args[3]:
        # Only once the drain has written a reply.
        failed.append(True)
        raise RuntimeError("late failure")
      return out

    with mock.patch.object(hook_entrypoint, "_BACKLOG_ROWS_MAX_BYTES", 1):
      c.user(7, "Q2")
      c.pre(3_000, 0, user="Q2")
      for k in range(6):
        before = c.state()
        with mock.patch.object(hook_entrypoint, "_record_completed_exec_calls", side_effect=record):
          c.fire("start", 3_100 + k)
        if failed:
          break
      after = c.state()
      self.assertEqual((failed, self._skips(c)), ([True], 1))
      for key in ("pre_inv_step_baseline", "last_stopped_turn", "last_turn_completed_calls", "completed_exec_calls", "emitted_steps", "transcript_offset"):
        self.assertEqual(after.get(key), before.get(key), key)
      c.post(3_500, 0, "a2")
    c.stop(4_000, num=2)
    for k in range(8):
      c.fire("start", 5_000 + k)
    steps = self._by_step(c)
    turn_1 = steps[0]["invocation_id"]
    self.assertEqual({steps[i]["invocation_id"] for i in range(7)}, {turn_1})
    turn_2_calls = [
        (self._attrs(r).get("source"), self._attrs(r).get("call_index"))
        for r in c.rows
        if r["event_type"] == "LLM_RESPONSE" and r["invocation_id"] != turn_1
    ]
    self.assertEqual(turn_2_calls, [("hook", 0)])
    self.assertEqual(c.state()["deferred_turns"], [])

  def test_error_message_cut_from_the_reply_that_repeats_it_still_names_it(self) -> None:
    """A row budget can fall between a reply that only repeats an error and the
    message with that error. Both are still error rows, and the message names
    the reply's row, as when one hook writes them, whether or not a report of
    the call gave the error."""
    for reported in (True, False):
      with self.subTest(reported=reported):
        ref, c = self.conv(), self.conv()
        for x in (ref, c):
          x.user(0, "Q1")
          for call, text in enumerate(("boom", "bang")):
            x.pre(1_000 * (call + 1), call)
            x.post(1_000 * (call + 1) + 500, call, **({"error": text} if reported else {}))
            x.reply(2 * call + 1, f"API Error: {text}", call)
            x.error(2 * call + 2, text)
        ref.stop(9_000)
        with self._budget(1), mock.patch.object(hook_entrypoint, "_BACKLOG_ROWS_MAX_BYTES", 1):
          c.stop(9_000)
          for k in range(4):
            c.fire("start", 9_100 + k)
        got, want = self._by_step(c), self._by_step(ref)
        self.assertEqual((sorted(got), sorted(want)), ([0, 1, 2, 3, 4], [0, 1, 2, 3, 4]))
        for i in got:
          self.assertEqual([got[i][k] for k in self._SAME], [want[i][k] for k in self._SAME], i)
          self.assertEqual(self._attrs(got[i]).get("error_of"), self._attrs(want[i]).get("error_of"), i)
        self.assertEqual([got[i]["event_type"] for i in (1, 2, 3, 4)], ["LLM_ERROR"] * 4)
        self.assertEqual([self._attrs(got[i])["error_of"] for i in (2, 4)], [got[i]["event_id"] for i in (1, 3)])

  @staticmethod
  def _long_turn(c: _Conversation, *, said_before: bool, at: int = 0, ms: int = 0, num: int = 1, **fields: object) -> int:
    """Runs a turn too long for one Stop to read (with `_read_cap`) up to its Stop. Returns its last step's index."""
    c.user(at, f"Q{num}")
    c.pre(ms + 1_000, 0, user=f"Q{num}", n=at + 1, **fields)
    i = at + 1
    if said_before:
      c.reply(i, f"Checking part {num}.", tool_calls=_RUN)
      c.post(ms + 1_500, 0, f"Checking part {num}.", n=at + 1, toolCalls=_RUN, **fields)
      i += 1
    for i in range(i, i + 3):
      c.step(i, "RUN_COMMAND", content="x" * 200_000)
    c.reply(i + 1, f"Fixed {num}: password=hunter{num}{num}.")
    return i + 1

  @staticmethod
  def _read_cap():
    return mock.patch.object(hook_entrypoint, "_STOP_DRAIN_MAX_BYTES", 1)

  @staticmethod
  def _answer_rows(rows: list[dict[str, object]]) -> list[dict[str, object]]:
    return [r for r in rows if r["event_type"] == "AGENT_RESPONSE"]

  # The columns of an answer row that do not depend on random IDs.
  _ANSWER = ("event_id", "session_id", "invocation_id", "agent", "user_id", "content", "attributes", "status", "is_truncated")

  def test_stop_that_did_not_read_the_last_reply_leaves_its_answer_to_the_hook_that_does(self) -> None:
    ctx = {"executionId": "exec-1", "agentName": "helper"}
    for privacy in ("full", "metadata_only"):
      for said_before in (True, False):
        with self.subTest(privacy=privacy, said_before=said_before):
          ref, c = self.conv(privacy), self.conv(privacy)
          for x in (ref, c):
            last = self._long_turn(x, said_before=said_before, **ctx)
          ref.stop(9_000, **ctx)
          (want,) = self._answer_rows(ref.rows)
          with self._read_cap():
            rows = c.stop(9_000, **ctx)
          self.assertEqual(self._answer_rows(rows), [], "the Stop never read the last reply")
          self.assertEqual([r["event_type"] for r in rows].count("INVOCATION_COMPLETED"), 1)
          saved = c.state_path().read_text(encoding="utf-8")
          self.assertNotIn("hunter11", saved)
          self.assertEqual("Checking part" in saved, said_before and privacy == "full")
          c.user(last + 1, "Q2")
          (got,) = self._answer_rows(c.pre(20_000, 0, user="Q2", n=last + 2, executionId="exec-2"))
          self.assertEqual({k: got[k] for k in self._ANSWER}, {k: want[k] for k in self._ANSWER})
          step = self._by_step(c)[last]
          for k in ("trace_id", "parent_span_id"):
            self.assertEqual(got[k], step[k], k)
          self.assertEqual(got["timestamp"], schema.iso_timestamp(datetime.fromtimestamp(1_760_000_009, tz=timezone.utc)))
          # Its turn is over: no later hook writes it again.
          c.reply(last + 2, "Fine.")
          c.post(21_000, 0, "Fine.", n=last + 2, executionId="exec-2")
          c.stop(22_000, 2, executionId="exec-2")
          self.assertEqual(len(self._answer_rows(c.rows)), 2)
          self.assertEqual(c.state()["deferred_turns"], [])

  def test_stop_that_is_given_the_last_reply_writes_its_answer_itself(self) -> None:
    c = self.conv()
    last = self._long_turn(c, said_before=True)
    with self._read_cap():
      c.stop(9_000, finalModelOutput="Fixed it.")
    self.assertEqual(c.answers(), ["Fixed it."])
    self.assertEqual(len(c.state()["deferred_turns"]), 1)
    c.user(last + 1, "Q2")
    c.pre(20_000, 0, user="Q2", n=last + 2)
    self.assertEqual(self._turns(c), [list(range(last + 1)), [last + 1]])
    self.assertEqual(c.answers(), ["Fixed it."])

  def test_answers_of_turns_written_in_parts_come_with_their_last_steps(self) -> None:
    """Two turns wait on disk, and each hook writes one step of them."""
    c = self.conv()
    with self._read_cap(), mock.patch.object(hook_entrypoint, "_BACKLOG_ROWS_MAX_BYTES", 1):
      last_1 = self._long_turn(c, said_before=True)
      c.stop(9_000)
      last_2 = self._long_turn(c, said_before=False, at=last_1 + 1, ms=10_000, num=2)
      c.stop(19_000, 2)
      self.assertEqual(len(c.state()["deferred_turns"]), 2)
      for k in range(12):
        rows = c.fire("start", 20_000 + k)
        steps = [self._attrs(r).get("step_index") for r in rows]
        for last, num in ((last_1, 1), (last_2, 2)):
          answers = [json.loads(str(r["content"]))["response"] for r in self._answer_rows(rows)]
          self.assertEqual(last in steps, any(f"Fixed {num}" in a for a in answers))
    self.assertEqual(c.answers(), ["Fixed 1: password=[REDACTED]", "Fixed 2: password=[REDACTED]"])
    self.assertEqual(len({r["event_id"] for r in self._answer_rows(c.rows)}), 2)
    # The prompt of turn 2 has the row that its hook made.
    self.assertEqual(self._turns(c), [list(range(last_1 + 1)), list(range(last_1 + 2, last_2 + 1))])

  def test_answer_of_a_turn_whose_steps_are_gone_is_the_last_reply_known(self) -> None:
    for said_before, want in ((True, ["Checking part 1."]), (False, [])):
      with self.subTest(said_before=said_before):
        c = self.conv()
        self._long_turn(c, said_before=said_before)
        with self._read_cap():
          c.stop(9_000)
        self.assertEqual(c.answers(), [])
        other = c.root / "other.jsonl"
        other.write_text("", encoding="utf-8")
        for k in range(2):
          c.pre(20_000 + k, 0, user="Q2", n=1, transcriptPath=str(other))
        self.assertEqual(c.answers(), want)

  def test_what_a_dry_run_left_on_disk_is_not_written_live(self) -> None:
    c = self.conv()
    c.env["BQAA_DRY_RUN"] = "true"
    last = self._long_turn(c, said_before=True)
    with self._read_cap():
      c.stop(9_000)
    self.assertEqual(len(c.state()["deferred_turns"]), 1)
    del c.env["BQAA_DRY_RUN"]
    live: list[bool] = []
    send = hook_entrypoint._dispatch_to_spool_and_drainer

    def spy(cfg: object, *args: object, **kwargs: object) -> object:
      live.append(not cfg.dry_run)
      return send(cfg, *args, **kwargs)

    with mock.patch.object(hook_entrypoint, "_dispatch_to_spool_and_drainer", spy):
      c.fire("start", 20_000)
      self.assertEqual(self._turns(c), [list(range(last + 1))])
      self.assertEqual(c.answers(), ["Fixed 1: password=[REDACTED]"])
      self.assertEqual(live, [False])
      # Nothing of the dry run is left: the next session goes live.
      c.fire("start", 30_000)
      self.assertEqual(live, [False, True])

  def _slow_rows(self, on_row: object):
    """Calls `on_row` for each transcript row that a hook makes."""
    make_row = transcript.schema_mod.make_row

    def slow(**kwargs: object) -> dict[str, object]:
      on_row()
      return make_row(**kwargs)

    return mock.patch.object(transcript.schema_mod, "make_row", slow)

  def _backlog(self, c: _Conversation, tools: int) -> int:
    """Leaves a turn's steps on disk at its Stop, and starts the next prompt. Returns that step's index."""
    self._tool_turn(c, tools)
    with self._budget(1):
      c.stop(2_000)
    c.user(tools + 2, "Q2")
    return tools + 2

  def test_steps_left_on_disk_take_a_later_hook_a_bounded_time(self) -> None:
    """Hooks are killed after 5 s. When rows are slow to make, a hook stops
    after a while and leaves the rest for the next ones."""
    c = self.conv()
    prompt = self._backlog(c, 24)
    clock = [1_000.0]

    def on_row() -> None:
      clock[0] += 0.25

    with self._slow_rows(on_row), mock.patch.object(time, "monotonic", lambda: clock[0]):
      hooks = 0
      while hooks < 20 and c.state()["deferred_turns"]:
        before = clock[0]
        c.pre(3_000 + hooks, 0, user="Q2", n=prompt + 1)
        hooks += 1
        self.assertLess(clock[0] - before, 4.0, "the hook would be killed")
    # 24 steps, about 8 a hook.
    self.assertIn(hooks, (3, 4))
    self.assertEqual(self._turns(c), [list(range(prompt))])

  def test_hooks_killed_while_they_write_steps_left_on_disk_try_fewer(self) -> None:
    """A killed hook saves nothing it did. The next one must not repeat the
    same work, or the conversation would write no row again."""
    class Killed(BaseException):
      pass

    c = self.conv()
    self._tool_turn(c, 12, size=30_000)
    with self._budget(1):
      c.stop(2_000)
    c.user(14, "Q2")
    made = [0]

    def on_row() -> None:
      made[0] += 1
      if made[0] > 6:
        raise Killed

    killed = 0
    with self._slow_rows(on_row), mock.patch.object(hook_entrypoint, "_BACKLOG_ROWS_MAX_BYTES", 1024 * 1024):
      for k in range(12):
        made[0] = 0
        try:
          c.pre(3_000 + k, 0, user="Q2", n=15)
        except Killed:
          killed += 1
    self.assertEqual(c.state()["deferred_turns"], [])
    self.assertEqual(self._turns(c), [list(range(14))])
    self.assertIn(killed, (1, 2))

  def test_short_steps_are_written_whole_after_any_number_of_killed_hooks(self) -> None:
    """Only a long step can be what hooks were killed over: short ones still
    get their whole rows, under their own turn."""
    c = self.conv()
    prompt = self._backlog(c, 3)
    saved = c.state()
    saved["deferred_turns"][0]["k"] = state._MAX_DEFERRED_DRAIN_KILLS + 1
    c.state_path().write_text(json.dumps(saved), encoding="utf-8")
    c.pre(3_000, 0, user="Q2", n=prompt + 1)
    self.assertEqual(self._turns(c), [list(range(prompt)), [prompt]])
    self.assertEqual(c.state()["deferred_turns"], [])
    self.assertEqual({r["is_truncated"] for r in c.rows}, {False})
    log = (c.root / "state" / "errors.log").read_text(encoding="utf-8")
    self.assertNotIn("Deferred transcript step", log)

  def test_saved_answer_keeps_no_secret_that_starts_with_punctuation(self) -> None:
    said = r"""msg="prefix token=\\'secret1 password=":gamma_canary" """
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.reply(1, said, tool_calls=_RUN)
        c.post(1_500, 0, said, n=1, toolCalls=_RUN)
        for i in (2, 3):
          c.step(i, "RUN_COMMAND", content="x" * 200_000)
        with self._read_cap():
          c.stop(9_000)
        self.assertTrue(c.state()["deferred_turns"][0]["ar"]["bytes"])
        self.assertNotIn("gamma_canary", c.state_path().read_text(encoding="utf-8"))
        c.fire("start", 10_000)
        self.assertEqual(len(self._answer_rows(c.rows)), 1)
        self.assertNotIn("gamma_canary", json.dumps(c.rows))

  @staticmethod
  def _broken_opens(c: _Conversation, broken: Callable[[int], bool]):
    """Makes the opens of the transcript fail for whose number `broken` is true."""
    real, seen = os.open, [0]

    def open_(path: object, *args: object, **kwargs: object) -> int:
      if str(path) == str(c.tx):
        seen[0] += 1
        if broken(seen[0]):
          raise OSError(errno.EIO, "read failed")
      return real(path, *args, **kwargs)

    return mock.patch.object(os, "open", open_)

  def test_failed_read_of_steps_left_on_disk_leaves_the_answer_to_the_last_reply(self) -> None:
    """Whichever read of the transcript fails while a hook writes the steps
    left on disk, and however many hooks it fails for, the turn's answer waits
    for its last reply, and each step is written once."""
    for privacy in ("full", "metadata_only"):
      ref = self.conv(privacy)
      last = self._long_turn(ref, said_before=True)
      ref.stop(9_000)
      (want,) = self._answer_rows(ref.rows)
      for name, broken, hooks in (
          *((f"open {n}", n.__eq__, 1) for n in range(1, 9)),
          ("every open", lambda n: True, 8),
      ):
        with self.subTest(privacy=privacy, broken=name):
          c = self.conv(privacy)
          self._long_turn(c, said_before=True)
          with self._read_cap():
            c.stop(9_000)
          # With steps still left after it, a hook reads nothing but those.
          with mock.patch.object(hook_entrypoint, "_BACKLOG_ROWS_MAX_BYTES", 1), self._broken_opens(c, broken):
            for k in range(hooks):
              c.fire("start", 10_000 + k)
          self.assertEqual(len(c.state()["deferred_turns"]), 1)
          for k in range(3):
            c.fire("start", 11_000 + k)
          self.assertEqual([r["content"] for r in self._answer_rows(c.rows)], [want["content"]])
          self.assertEqual(self._turns(c), [list(range(last + 1))])
          self.assertEqual(c.state()["deferred_turns"], [])

  def test_answer_of_steps_that_no_drain_can_write_is_their_last_reply(self) -> None:
    c = self.conv()
    last = self._long_turn(c, said_before=True)
    with self._read_cap():
      c.stop(9_000)
    with self._fail_drains(plain=True):
      for k in range(state._MAX_DEFERRED_DRAIN_FAILS + 1):
        c.fire("start", 10_000 + k)
    self.assertEqual(c.state()["deferred_turns"], [])
    for k in range(4):
      c.fire("start", 11_000 + k)
    self.assertEqual(c.answers(), ["Fixed 1: password=[REDACTED]"])
    self.assertEqual(self._turns(c), [list(range(last + 1))])

  def test_step_that_no_hook_can_write_in_time_is_written_cut_short(self) -> None:
    """A hook killed over one large step saves nothing, and no smaller budget
    helps the next one. After a few of them, a hook writes the step with its
    long fields cut, says so in the row and in errors.log, and goes on. Each
    step is still written once, in its turn, before the turn's answer."""
    class Killed(BaseException):
      pass

    make_row = transcript.schema_mod.make_row

    def stuck(**kwargs: object) -> dict[str, object]:
      if len(json.dumps(kwargs.get("content"))) > 50_000:
        raise Killed
      return make_row(**kwargs)

    plan_rows = llm_links.plan_rows

    def stuck_plan(steps: list[object], *args: object, **kwargs: object) -> object:
      if len(json.dumps(steps)) > 50_000:
        raise Killed
      return plan_rows(steps, *args, **kwargs)

    table = [{"name": "save_table", "args": {"rows": [["ok"] * 40] * 60}}]
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy):
        ref, c = self.conv(privacy), self.conv(privacy)
        for x in (ref, c):
          x.user(0, "Q1")
          x.pre(1_000, 0, n=1)
          x.reply(1, "Checking.", tool_calls=_RUN)
          x.step(2, "RUN_COMMAND", content="x" * 200_000)
          x.reply(3, "Saving with password=hunter33. " + "y" * 100_000, tool_calls=table)
          x.step(4, "GENERIC", content="saved")
          x.step(5, "RUN_COMMAND", content="z" * 100_000, exit_code=3)
          x.reply(6, "All saved.")
        ref.stop(9_000)
        with self._read_cap():
          c.stop(9_000)
        self.assertEqual(self._turns(c), [[0, 1, 2]])
        killed = hooks = 0
        with mock.patch.object(transcript.schema_mod, "make_row", stuck), mock.patch.object(llm_links, "plan_rows", stuck_plan):
          while hooks < 20 and c.state()["deferred_turns"]:
            hooks += 1
            try:
              c.fire("start", 10_000 + hooks)
            except Killed:
              killed += 1
        # The second such step costs one killed hook, not as many again.
        self.assertEqual((killed, hooks), (state._MAX_DEFERRED_DRAIN_KILLS + 2, state._MAX_DEFERRED_DRAIN_KILLS + 4))
        self.assertEqual(self._turns(c), [list(range(7))])
        got, want = self._by_step(c), self._by_step(ref)
        same = [k for k in self._SAME if k != "content"]
        for i in range(7):
          self.assertEqual([got[i][k] for k in same], [want[i][k] for k in same], i)
          if i not in (3, 5):
            self.assertEqual(got[i]["content"], want[i]["content"], i)
        for i, fields in ((3, ["content", "tool_calls"]), (5, ["content"])):
          self.assertIs(got[i]["is_truncated"], True)
          self.assertEqual(self._attrs(got[i])["truncated_fields"], fields)
          self.assertLess(len(str(got[i]["content"])), 5_000)
        self.assertEqual(json.loads(str(got[3]["content"]))["tool_calls"], [{"name": "save_table"}])
        self.assertEqual(self._attrs(got[4])["tool_name"], "save_table")
        self.assertEqual(self._attrs(got[5])["exit_code"], 3)
        self.assertNotIn("hunter33", json.dumps(c.rows))
        self.assertEqual(
            [r["content"] for r in self._answer_rows(c.rows)], [r["content"] for r in self._answer_rows(ref.rows)]
        )
        log = (c.root / "state" / "errors.log").read_text(encoding="utf-8")
        self.assertEqual(log.count("Deferred transcript step(s) cut short"), 2, log)

  def _pad_read(self, c: _Conversation, index: int, reply: str) -> None:
    """Writes a tool step and then a reply whose line ends just within one read."""
    start = c.tx.stat().st_size
    c.step(index, "RUN_COMMAND", content="")
    c.reply(index + 1, reply)
    room = 262_144 - 20 - (c.tx.stat().st_size - start)
    with c.tx.open("r+b") as fh:
      fh.truncate(start)
    c.step(index, "RUN_COMMAND", content="x" * room)
    c.reply(index + 1, reply)

  def _assert_same_failures(self, c: _Conversation, ref: _Conversation, steps: int) -> None:
    got, want = self._by_step(c), self._by_step(ref)
    self.assertEqual((sorted(got), sorted(want)), (list(range(steps)), list(range(steps))))
    for i in range(steps):
      self.assertEqual([got[i][k] for k in self._SAME], [want[i][k] for k in self._SAME], i)
      self.assertEqual(self._attrs(got[i]).get("error_of"), self._attrs(want[i]).get("error_of"), i)
    self.assertEqual(c.view(), ref.view())

  def _assert_error_not_saved(self, c: _Conversation) -> None:
    """Under full, the last reply is saved as such, as for any other turn."""
    saved: object = c.state()
    if c.privacy == "full":
      saved = [{k: v for k, v in o.items() if k != "ar"} for o in c.state()["deferred_turns"]]
    self.assertNotIn("stream reset", json.dumps(saved))

  def test_error_message_past_the_end_of_a_read_still_names_the_reply_that_repeats_it(self) -> None:
    """The read of a Stop, or that of a hook after it, can end between a reply
    that only repeats an error and the message with that error."""
    for privacy in ("full", "metadata_only"):
      for steps_before in (0, 1):
        with self.subTest(privacy=privacy, steps_before=steps_before):
          ref, c = self.conv(privacy), self.conv(privacy)
          for x in (ref, c):
            x.user(0, "Q1")
            x.pre(1_000, 0, n=1)
            if steps_before:
              x.step(1, "RUN_COMMAND", content="x" * 200_000)
            self._pad_read(x, steps_before + 1, "API Error: stream reset")
            x.error(steps_before + 3, "stream reset")
          ref.stop(9_000)
          self.assertEqual(ref.view(), [("ERROR", None)])
          with self._read_cap(), mock.patch.object(hook_entrypoint, "_BACKLOG_DRAIN_MAX_BYTES", 1):
            c.stop(9_000)
            self.assertEqual(len(c.state()["deferred_turns"]), 1)
            for k in range(4):
              self._assert_error_not_saved(c)
              c.fire("start", 10_000 + k)
          self._assert_same_failures(c, ref, steps_before + 4)
          self.assertEqual(self._deferrals(c), [])

  def test_error_message_and_the_reply_that_repeats_it_are_written_by_one_hook(self) -> None:
    """Under metadata_only nothing of an error is saved, so a message could
    not name its reply if a row budget came between them."""
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy):
        ref, c = self.conv(privacy), self.conv(privacy)
        for x in (ref, c):
          x.user(0, "Q1")
          x.pre(1_000, 0, n=1)
          for i, text in ((1, "boom"), (4, "bang")):
            x.reply(i, f"API Error: {text}")
            x.step(i + 1, "CHECKPOINT")
            x.error(i + 2, text)
        ref.stop(9_000)
        self.assertEqual(ref.view(), [("ERROR", None)] * 2)
        with self._budget(1), mock.patch.object(hook_entrypoint, "_BACKLOG_ROWS_MAX_BYTES", 1):
          c.stop(9_000)
          for k in range(4):
            c.fire("start", 9_100 + k)
        got, want = self._by_step(c), self._by_step(ref)
        self.assertEqual(sorted(got), sorted(want))
        for i in got:
          self.assertEqual(self._attrs(got[i]).get("error_of"), self._attrs(want[i]).get("error_of"), i)
        self.assertEqual(c.view(), ref.view())

  def test_last_reply_that_repeats_the_error_of_its_stop_is_an_error_in_a_later_hook(self) -> None:
    """A failed Stop tells which reply only repeats its error: the turn's last.
    A later hook that writes that reply knows it too, with or without the
    error's message after it, and no error text is saved for it."""
    for privacy in ("full", "metadata_only"):
      for cap in ("_STOP_ROWS_MAX_BYTES", "_STOP_DRAIN_MAX_BYTES"):
        for message in (False, True):
          with self.subTest(privacy=privacy, cap=cap, message=message):
            ref, c = self.conv(privacy), self.conv(privacy)
            for x in (ref, c):
              x.user(0, "Q1")
              x.pre(1_000, 0, n=1)
              x.reply(1, "Checking.", tool_calls=_RUN)
              for i in (2, 3):
                x.step(i, "RUN_COMMAND", content="x" * 200_000)
              x.reply(4, "API Error: stream reset")
              if message:
                x.error(5, "stream reset")
            ref.stop(9_000, error="stream reset")
            self.assertEqual(ref.view(), [("RESPONSE", None), ("ERROR", None)])
            with mock.patch.object(hook_entrypoint, cap, 1):
              c.stop(9_000, error="stream reset")
            self.assertNotIn(4, self._by_step(c))
            self._assert_error_not_saved(c)
            (owner,) = c.state()["deferred_turns"]
            self.assertEqual((owner.get("fe"), "ed" in owner), (4, privacy == "full"))
            for k in range(4):
              c.fire("start", 10_000 + k)
            self._assert_same_failures(c, ref, 5 + message)

  def test_last_reply_of_a_failed_stop_that_waits_for_another_turn_is_an_error(self) -> None:
    """The Stop reads nothing while an older turn's steps are left on disk. A
    reply that says more than the error stays a reply."""
    for text, kind in (("API Error: stream reset", "ERROR"), ("It failed twice: a stream reset", "RESPONSE")):
      with self.subTest(text=text):
        c = self.conv()
        self._tool_turn(c, 6)
        c.reply(8, "stream reset")
        with self._budget(1):
          c.stop(2_000)
        with mock.patch.object(hook_entrypoint, "_BACKLOG_ROWS_MAX_BYTES", 1):
          c.user(9, "Q2")
          c.pre(3_000, 0, user="Q2", n=10)
          c.reply(10, text)
          c.stop(4_000, num=2, error="stream reset")
          self.assertEqual(len(c.state()["deferred_turns"]), 2)
          for k in range(12):
            c.fire("start", 5_000 + k)
        steps = self._by_step(c)
        self.assertEqual([steps[i]["event_type"][4:] for i in (1, 8, 10)], ["RESPONSE", "RESPONSE", kind])
        self.assertEqual([kind for kind, _ in c.view()], ["RESPONSE", "RESPONSE", kind])

  def test_saved_deferred_turns_keep_the_reply_that_repeats_their_error(self) -> None:
    good = {"i": "inv-1", "t": "a" * 32, "s": "b" * 16, "tx": "c" * 64, "ino": 7, "e": 100, "pc": [], "pi": []}
    for privacy, ed in (("full", "e" * 16), ("metadata_only", None)):
      (got,) = state._sanitize_deferred_turns([dict(good, fe=4, ed="e" * 16)], privacy_mode=privacy)
      self.assertEqual((got["fe"], got.get("ed")), (4, ed))
    for bad in (-1, True, "4", 1.5, None):
      (got,) = state._sanitize_deferred_turns([dict(good, fe=bad, ed="e" * 16)])
      self.assertFalse({"fe", "ed"} & set(got), bad)
    for bad in ("stream reset", "", 5):
      (got,) = state._sanitize_deferred_turns([dict(good, fe=4, ed=bad)])
      self.assertEqual((got["fe"], "ed" in got), (4, False), bad)

  def test_saved_deferred_turns_keep_only_well_formed_entries(self) -> None:
    good = {
        "i": "inv-1", "t": "a" * 32, "s": "b" * 16, "tx": "c" * 64, "ino": 7, "e": 100,
        "pc": [0, None, 2], "pi": [False, True],
    }
    ctx = {"modelName": PRO, "agentName": "", "other": "x", "executionId": 5}
    raw = [
        "not a turn",
        dict(good, i=""),
        dict(good, t="not hex"),
        dict(good, ino=True),
        dict(good, e=0),
        good,
        dict(good, i="inv-x"),
        dict(good, i="inv-2", e=200, r=150, uh="d" * 64, x="exec-2", ctx=ctx),
        dict(good, i="inv-3", e=300, pc=list(range(70)), r=250),
        dict(good, i="inv-4", e=400, pc=[True, -1, "2"], r=500),
        dict(good, i="inv-5", e=500),
    ]
    out = state._sanitize_deferred_turns(raw)
    self.assertEqual([o["i"] for o in out], ["inv-1", "inv-2", "inv-3", "inv-4"])
    self.assertEqual((out[0]["pc"], out[0]["pi"]), ([0, None, 2], [False, True, False]))
    self.assertNotIn("r", out[0])
    self.assertEqual(
        (out[1]["r"], out[1]["uh"], out[1]["x"], out[1]["ctx"]), (150, "d" * 64, "exec-2", {"modelName": PRO})
    )
    # Calls cut at the cap leave later steps without theirs: none get planned.
    self.assertEqual(len(out[2]["pc"]), state._MAX_PENDING_LLM_CALLS)
    self.assertNotIn("r", out[2])
    self.assertEqual(out[3]["pc"], [None, None, None])
    self.assertNotIn("r", out[3])
    self.assertEqual(state._sanitize_deferred_turns({"i": "inv-1"}), [])
    path = self.root / "state.json"
    state._write_state_atomic(path, {**state._default_state("conv"), "deferred_turns": raw, "_tx_hold": True})
    saved = json.loads(path.read_text(encoding="utf-8"))
    self.assertNotIn("_tx_hold", saved)
    self.assertEqual(saved["deferred_turns"], out)

  def test_saved_deferred_turns_keep_a_checked_answer_and_count_of_killed_hooks(self) -> None:
    good = {"i": "inv-1", "t": "a" * 32, "s": "b" * 16, "tx": "c" * 64, "ino": 7, "e": 100, "pc": [], "pi": []}
    answer = {"n": 2, "at": 1_760_000_000_000, "text": "Set password=hunter22", "bytes": 21, "truncated": False, "x": 1}
    bare = {"n": 2, "at": 1_760_000_000_000}
    for privacy, text in ((None, "Set password=[REDACTED]"), ("metadata_only", "")):
      with self.subTest(privacy=privacy):
        (got,) = state._sanitize_deferred_turns([dict(good, ar=answer, k=3)], privacy_mode=privacy)
        self.assertEqual(got["ar"], {**bare, "text": text, "bytes": 21, "truncated": False})
        self.assertEqual(got["k"], 3)
    # A Stop that knew no reply still leaves an answer to write.
    (got,) = state._sanitize_deferred_turns([dict(good, ar=dict(bare, text="", bytes=0))])
    self.assertEqual(got["ar"], bare)
    for bad in ("text", [], {}, dict(answer, n=-1), dict(answer, n=True), dict(answer, at=None), dict(answer, at=10**18)):
      self.assertNotIn("ar", state._sanitize_deferred_turns([dict(good, ar=bad)])[0], bad)
    for bad in (0, -1, True, "1", 1.5):
      self.assertNotIn("k", state._sanitize_deferred_turns([dict(good, k=bad)])[0], bad)
    (got,) = state._sanitize_deferred_turns([dict(good, k=99)])
    self.assertEqual(got["k"], state._MAX_DEFERRED_DRAIN_KILLS + 1)

  def test_saved_deferred_turns_keep_pending_calls_and_no_secrets(self) -> None:
    good = {
        "i": "inv-1", "t": "a" * 32, "s": "b" * 16, "tx": "c" * 64, "ino": 7, "e": 100,
        "pc": [0], "pi": [False], "r": 50,
    }
    secret = dict(
        good,
        x="exec-9 password=hunter22",
        ctx={"agentName": "/home/bob/agent token=abc12345", "modelName": PRO, "rootConversationId": "x-/home/bob/r"},
    )
    path = self.root / "state.json"
    state._write_state_atomic(path, {**state._default_state("conv"), "privacy_mode": "metadata_only", "deferred_turns": [secret]})
    raw = path.read_text(encoding="utf-8")
    for text in ("hunter22", "abc12345", "/home/bob"):
      self.assertNotIn(text, raw)
    bounds = {"0": {"min": 1}, "3": {"min": 2}, "9": {"min": 4}}
    out = state._sanitize_deferred_turns([
        dict(good, pp=[3, 3, -1, True, "4", 0], pb=bounds, f=1),
        dict(good, i="inv-2", e=200, pp=[], f=state._MAX_DEFERRED_DRAIN_FAILS + 1, xf="e" * 12),
        dict(good, i="i" * (state._MAX_INV_ID_CHARS + 1), e=300),
        dict(good, i="i" * state._MAX_INV_ID_CHARS, e=400, f=True, xf="e" * 64),
        dict(good, i="inv-5", e=500, r=None, pp=[1], pb=bounds),
    ])
    self.assertEqual([len(o["i"]) for o in out], [5, 5, state._MAX_INV_ID_CHARS, 5])
    self.assertEqual((out[0]["pp"], out[0]["pb"], out[0]["f"]), ([3, 0], {"0": {"min": 1}, "3": {"min": 2}}, 1))
    self.assertEqual((out[1]["pp"], out[1]["xf"]), ([], "e" * 12))
    self.assertFalse({"pb", "f"} & set(out[1]))
    self.assertFalse({"f", "xf"} & set(out[2]))
    self.assertFalse({"r", "pp", "pb"} & set(out[3]))
    fp = hashlib.sha256(b"exec-9 password=hunter22").hexdigest()[:12]
    for privacy, ctx in (
        (None, {"agentName": "/home/bob/agent token=[REDACTED]", "modelName": PRO, "rootConversationId": "x-/home/bob/r"}),
        ("metadata_only", {"agentName": "[PATH] token=[REDACTED]", "modelName": PRO}),
    ):
      with self.subTest(privacy=privacy):
        (got,) = state._sanitize_deferred_turns([secret], privacy_mode=privacy)
        self.assertEqual((got.get("x"), got["xf"], got["ctx"]), (None, fp, ctx))
    (got,) = state._sanitize_deferred_turns([dict(good, x="exec-7", ctx={"agentName": "agent-7"})], privacy_mode="metadata_only")
    self.assertEqual((got["x"], got["ctx"]), ("exec-7", {"agentName": "agent-7"}))
    # Entries saved under full are scrubbed again once the mode is metadata_only.
    (full,) = state._sanitize_deferred_turns([secret])
    st = {"deferred_turns": [full]}
    state._drop_text_for_privacy_mode(st, "metadata_only")
    self.assertEqual(st["deferred_turns"], state._sanitize_deferred_turns([secret], privacy_mode="metadata_only"))


if __name__ == "__main__":
  unittest.main()
