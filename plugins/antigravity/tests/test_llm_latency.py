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
import json
from pathlib import Path
import shutil
import sys
import tempfile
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
    rows = [r for r in sql_tests._eval_views_in_sqlite(self.rows)["dedup"] if r["event_type"] in ("LLM_RESPONSE", "LLM_ERROR")]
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

  def conv(self, privacy: str = "full", *, start: bool = True) -> _Conversation:
    """Returns a new conversation, begun by its SessionStart hook as live ones are."""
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
    that does not tell whether a later step has the same text.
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
              # A step that comes after the Stop does not take the hook row's place.
              self.assertEqual(c.view(), [("RESPONSE", None)] * (1 + len(hook)) if at_next_turn else [("RESPONSE", want)])
              self.assertEqual(c.query3(), [None, want] if reported else [want])

  def test_report_without_text_times_the_step_that_its_call_starts_at(self) -> None:
    """External builds report no text; `initialNumSteps` then names the call's step, also when the step comes later."""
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

  def test_only_live_rows_have_a_latency(self) -> None:
    cfg = config.ResolvedConfig(enabled=True, agy_project="p", gcp_project="g", dataset="d", user_id="u")
    steps = [
        {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Q1"},
        {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "content": "Hi", "duration_ms": 880},
    ]
    rows = transcript.steps_to_rows(steps, cfg, "conv", writer_mode="import")
    self.assertEqual([r["latency_ms"] for r in rows if r["event_type"] == "LLM_RESPONSE"], [None])


class TestLatencyOfRetriedAndRepeatedCalls(_LatencyTestCase):
  """Sequences where it is easy to lose a reply, write it twice, or give it another call's time."""

  def test_failed_call_that_only_reports_its_error_times_no_step(self) -> None:
    """A later step that repeats the error is no reply that the failed call's time belongs to."""
    err = "stream reset"
    for privacy, text in (("full", f"API Error: {err}"), ("metadata_only", 23)):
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
            self.assertEqual(c.llm(), [("RESPONSE", "step", text, None)])
            self.assertEqual(c.query3(), [None])

  def test_retry_of_a_failed_call_has_one_row_without_a_latency(self) -> None:
    """A late step of the failed attempt can come at any index, so the retry's step is not certain."""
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
          self.assertEqual(c.llm(), [
              ("RESPONSE", "step", "Run", None),
              ("ERROR", "step", "boom", None),
              ("RESPONSE", "step", "Success", None),
          ])
          self.assertEqual((c.view(), c.query3()), ([("RESPONSE", None), ("ERROR", None), ("RESPONSE", None)], [None, None]))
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
    """Nor does the call keep its own, which the other report interrupts."""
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
              want += [("RESPONSE", "hook", "Done.", None), ("RESPONSE", "step", "Here it is.", None)]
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

  def test_failed_call_whose_report_has_text_keeps_its_rows_without_a_latency(self) -> None:
    inner = "Internal server error: connection reset"
    http = "HTTP error 503: Service Unavailable"
    for name, output, err, steps, want in (
        ("the error alone", inner, inner, [("reply", inner)], [("RESPONSE", "hook", inner), ("RESPONSE", "step", inner)]),
        ("a label", f"Request failed: {http}", http, [("error", http)], [("RESPONSE", "hook", f"Request failed: {http}"), ("ERROR", "step", http)]),
        ("a partial reply", "Partial", "boom", [("reply", "Partial"), ("error", "boom")], [("RESPONSE", "hook", "Partial"), ("RESPONSE", "step", "Partial"), ("ERROR", "step", "boom")]),
        ("an API error", "API Error: boom", "boom", [("reply", "API Error: boom"), ("error", "boom")], [("RESPONSE", "hook", "API Error: boom"), ("RESPONSE", "step", "API Error: boom"), ("ERROR", "step", "boom")]),
    ):
      with self.subTest(case=name):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, 0)
        c.post(1_300, 0, output, error=err)
        for i, (kind, text) in enumerate(steps, 1):
          getattr(c, kind)(i, text, 0)
        c.stop(1_500, error=err)
        self.assertEqual(c.llm(), [(*row, None) for row in want])

  def test_failed_calls_with_steps_in_one_batch_time_no_step(self) -> None:
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0)
    c.post(1_300, 0, error="boom")
    c.pre(2_000, 1)
    c.post(2_700, 1, error="bang")
    c.reply(1, "API Error: boom", 0)
    c.error(2, "boom")
    c.reply(3, "API Error: bang", 1)
    c.error(4, "bang")
    c.stop(2_900, error="bang")
    self.assertEqual(c.llm(), [
        ("RESPONSE", "step", "API Error: boom", None),
        ("ERROR", "step", "boom", None),
        ("RESPONSE", "step", "API Error: bang", None),
        ("ERROR", "step", "bang", None),
    ])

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
    for second in (0, None):
      with self.subTest(second=second):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, 0)
        c.post(1_300, 0, error="boom")
        c.error(1, "boom")
        c.stop(1_400, error="boom")
        c.user(2, "Q2")
        c.pre(5_000, second, user="Q2")
        c.post(5_700, second, error="boom")
        c.error(3, "boom")
        c.stop(5_900, 2, error="boom")
        self.assertEqual(c.llm(), [("ERROR", "step", "boom", None)] * 2)

  def test_after_a_failed_call_the_second_reply_is_timed_if_it_says_when_it_was_made(self) -> None:
    """The first one can still be the failed call's. So can the second one, unless `created_at` is after that."""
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

    for at, want in ((3_100, 600), (1_100, None), (None, None)):
      with self.subTest(at=at):
        c = self.conv()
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
        self.assertEqual([r for r in c.llm() if r[0] == "RESPONSE"], [("RESPONSE", "step", "OK", None), ("RESPONSE", "step", "Next", want)])

  def test_report_of_a_call_that_was_not_seen_to_start_leaves_the_running_call_untimed(self) -> None:
    for call in (0, None):
      with self.subTest(call=call):
        c = self.conv()
        c.pre(1_000, call, executionId="e2")
        c.post(1_200, call, "Other", executionId="e1")
        c.post(1_500, call, "Mine", executionId="e2")
        self.assertEqual(c.llm(), [("RESPONSE", "hook", "Other", None), ("RESPONSE", "hook", "Mine", None)])

  def test_report_that_fits_two_attempts_times_neither(self) -> None:
    c = self.conv()
    c.pre(1_000, 0)
    c.pre(2_500, 0, model=FLASH)
    c.post(3_000, 0, "R0", model=None)
    c.pre(4_000, 1, model=FLASH)
    c.post(4_700, 1, "R1", model=FLASH)
    self.assertEqual(c.llm(), [("RESPONSE", "hook", "R0", None), ("RESPONSE", "hook", "R1", None)])

    # Also without call numbers, and in the next turn.
    c = self.conv()
    c.pre(1_000)
    c.pre(2_500)
    c.post(3_000, text="R0")
    c.pre(4_000)
    c.post(4_700, text="R1")
    c.stop(4_800)
    c.pre(6_000, user="Q2")
    c.post(6_400, text="R2")
    self.assertEqual([ms for *_, ms in c.llm()], [None, None, None])

  def test_report_of_a_first_call_that_was_retried_twice_times_no_retry(self) -> None:
    """Each start of a turn's first call opens a turn, so its report can come two turns later."""
    c = self.conv()
    c.pre(1_000, 0, executionId="e1")
    c.pre(3_000, 0, executionId="e2")
    c.pre(4_500, 0, executionId="e1")
    c.post(4_501, 0, "First", executionId="e1")
    self.assertEqual(c.llm(), [("RESPONSE", "hook", "First", None)])

  def test_report_of_a_cancelled_turn_takes_no_time_of_the_next_turn(self) -> None:
    for call in (0, None):
      with self.subTest(call=call):
        c = self.conv()
        c.pre(1_000, call, model=FLASH, executionId="e1")
        c.stop(1_400)
        c.pre(2_000, call, user="Q2")
        c.post(2_500, call, "Final answer", model=FLASH, executionId="e1")
        self.assertEqual(c.llm(), [("RESPONSE", "hook", "Final answer", None)])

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
    c = self.conv()
    c.pre(1_000, 0)
    c.fire("start", 9_000)
    c.post(9_500, 0, "Hi")
    self.assertEqual(c.llm(), [("RESPONSE", "hook", "Hi", None)])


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

  def test_planner_step_that_failed_has_no_latency(self) -> None:
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0, n=1)
    c.step(1, "PLANNER_RESPONSE", content="", status="ERROR", error="rate limit")
    c.post(1_300, 0, n=1)
    c.stop(1_400)
    self.assertEqual(c.llm(), [("ERROR", "step", None, None)])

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

  def test_cut_step_at_the_calls_first_index_has_its_latency_unless_the_report_has_a_text(self) -> None:
    """A text that is cut short can no longer be told from another one. Live hooks give none."""
    for text, want in ((None, 300), ("A long reply", None)):
      with self.subTest(text=text):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.reply(1, "A long rep", truncated_fields=["content"])
        c.post(1_300, 0, text, n=1)
        self.assertEqual([ms for *_, ms in c.llm()], [want])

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
              want = [None, 500 if named and not (privacy == "metadata_only" and late and texts[1]) else None]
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
          ("no text reported, step cut", {"text": None}, {"content": "A long rep...[TRUNCATED]"}, 300),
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
          c.reply(2, "Hi")
          c.post(1_300, 0, text, n=1)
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
        c.post(1_900, 1, n=2)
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
    for text, n, want in (("Hi", 1, 300), ("Hi", None, None), (None, 1, 300)):
      with self.subTest(text=text, n=n):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, 0, n=n)
        c.reply(1, "Hi")
        c.user(2, "Q2")
        c.post(1_300, 0, text, n=n)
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
    untimed = {2: [None, None], 3: [None], 4: [None, None]}
    for prompts, named, dated, want in (
        (False, False, False, untimed),
        (True, False, False, untimed),
        (True, False, True, untimed),
        (True, True, False, untimed),
        (True, True, True, {2: [None, None], 3: [300], 4: [None, None]}),
    ):
      with self.subTest(prompts=prompts, named=named, dated=dated):
        c = self.conv("metadata_only")
        c.pre(1_000, 0, n=0 if named else None)
        c.post(1_300, 0, n=0 if named else None, error="boom")
        c.stop(1_400)
        times: dict[int, list[object]] = {}
        index = -1 if named else 0
        for turn, late in ((2, True), (3, False), (4, True)):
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
        self.assertEqual((c.view(), c.query3()), ([("RESPONSE", None)], [None, None]))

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
        # The same goes for a reply that is not the reported one.
        in_doubt = failed or (privacy == "full" and report != {"modelOutput": step["content"]})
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
            self.assertEqual((c.view(), c.query3()), ([("RESPONSE", None)], [None, None]))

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
    """Compares the (writer or step index, ms) of all replies, and what the view and Sample Query 3 make of them."""
    rows = [r for r in c.rows if r["event_type"] == "LLM_RESPONSE"]
    names = [json.loads(str(r["attributes"])) for r in rows]
    got = [("hook" if a.get("source") == "hook" else a.get("step_index"), _total_ms(r)) for a, r in zip(names, rows)]
    self.assertEqual(got, want)
    self.assertCountEqual([ms for _, ms in c.view()], view)
    self.assertCountEqual(c.query3(), [ms for _, ms in want])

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
          c.post(8_750, 0, n=4)
          c.stop(8_800, 3)
          self._check(c, [(2, None), (4, want)], [None, want])

  def test_report_that_comes_again_without_its_first_step_index_takes_no_start(self) -> None:
    """The state is all there. The report is the first turn's and names no index, while the second turn's call runs."""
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
          self._check(c, [(1, 300), ("hook", None), (3, None)], [300, None])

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
    """As live transcripts have them, at once or late, and with or without the reply's text in the report.

    Live reports have no text. Only the call that asks for a tool has no time then.
    """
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
            passed = None if late and text and privacy == "metadata_only" else 1_500
            self._check(c, [*hooks, (1, None), *hooks, (3, passed), (5, 250)], [None, passed, 250])

  def test_no_single_change_to_an_ordinary_conversation_gives_a_wrong_time(self) -> None:
    """Each hook and each step is left out, comes again, comes late, or lacks one of its fields."""
    call = {"id": "t", "name": "run_command", "args": {}}
    events: list[tuple[int, str, dict[str, object]]] = [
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

    for privacy in ("full", "metadata_only"):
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
          with self.subTest(privacy=privacy, event=i, kind=kind, change=change):
            got = _run(changed, privacy)
            self.assertLessEqual(set(got), right)
            self.assertEqual(len(got), len(set(got)))


class TestLatencyIsGivenOutOnlyOnceProven(_LatencyTestCase):
  """A written row is not corrected, so whatever can still turn out otherwise leaves its latency empty.

  In each of these conversations a time once went to the wrong row.
  """

  _TOOL = {"toolCall": {"id": "t", "name": "run_command", "args": {}}}

  def _check(self, name: str, play: Callable[[_Conversation], None], want: dict[int, object], *, start: bool = True) -> None:
    """Plays a conversation in both privacy modes. `want` has the time of each reply by step index; hook rows have none."""
    for privacy in ("full", "metadata_only"):
      with self.subTest(name, privacy=privacy):
        c = self.conv(privacy, start=start)
        c.user(0, "Q1")
        play(c)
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
      c.post(2_500, 1, n=2 + tools)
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
      c.post(5_500, 0, n=1, model=post)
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
      c.post(2_500, 1, n=3, model=FLASH)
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
    """Without that hook, an earlier start of the same call can have been lost with the whole state directory."""

    def _call(c: _Conversation, at: int, n: int, text: str) -> None:
      c.pre(at, 0, n=n)
      c.reply(n, text)
      c.post(at + 300, 0, n=n)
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
      # It finds a step already, or does not say where the steps would be.
      self._check(f"start comes again: {start}", lambda c: _lost(c, ("start", {})), again, start=start)
      self._check(f"start names no transcript: {start}", lambda c: _lost(c, ("start", {"transcriptPath": ""})), again, start=start)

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

    for how in ({"terminationReason": "ERROR"}, {"terminationReason": "USER_CANCELED"}, {"terminationReason": "COMPLETED", "error": "stream reset"}):
      self._check(f"{how}", lambda c: _play(c, how), {1: None})
    self._check("no failure", lambda c: _play(c, {"terminationReason": "NO_TOOL_CALL"}), {1: 4_500})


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
      "post1": {"hook": "post", "ms": 1_300, "initialNumSteps": 1, "invocationNum": 0},
      "pretool": {"hook": "pretool", "stepIdx": 2},
      "tool": {"step": 2, "at": 1_400, "type": "RUN_COMMAND"},
      "posttool": {"hook": "posttool", "stepIdx": 2},
      "pre2": {"hook": "pre", "ms": 2_000, "initialNumSteps": 3, "invocationNum": 1},
      "reply2": {"step": 3, "at": 2_001},
      "post2": {"hook": "post", "ms": 2_500, "initialNumSteps": 3, "invocationNum": 1},
      "stop1": {"hook": "stop"},
      "user2": {"step": 4, "type": "USER_INPUT"},
      "pre3": {"hook": "pre", "ms": 5_000, "initialNumSteps": 5, "invocationNum": 0},
      "reply3": {"step": 5, "at": 5_001},
      "post3": {"hook": "post", "ms": 5_700, "initialNumSteps": 5, "invocationNum": 0},
      "stop2": {"hook": "stop"},
  }
  _ONE_CALL = {
      "session": {"hook": "start"},
      "user": {"step": 0, "type": "USER_INPUT"},
      "pre": {"hook": "pre", "ms": 1_000, "initialNumSteps": 1, "invocationNum": 0},
      "reply": {"step": 1, "at": 1_001},
      "post": {"hook": "post", "ms": 1_300, "initialNumSteps": 1, "invocationNum": 0},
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
      reported = None
      if hook == "pretool":
        llm_timing.tool_began(timing, named.get("p"))
        continue
      if hook == "posttool":
        llm_timing.tool_ended(timing, named.get("p"))
      if hook == "post":
        reported = llm_timing.text_hashes(event.get("modelOutput"), "", False, "{}|{}".format)
        llm_timing.call_reported(timing, named, now, reported, failed="error" in event)
      timed = llm_timing.read_steps(
          timing, unread, "{}|{}".format, schema.parse_iso_timestamp, reported=reported, renumbered="renumbered" in event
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
      text = {"post2": {"modelOutput": "Done"}}
      late_with_text = {"reply2": None, "post2": [{**self._TURNS["post2"], "modelOutput": "Done"}, "reply2"]}
      # The tool runs before the report. The call gets no time, the next one does.
      report = {**self._TURNS["post1"], "ms": 1_900}
      tool_first = {"post1": None, "posttool": ["posttool", report]}
      late_step = {"post1": None, "tool": None, "posttool": ["posttool", report, "tool"]}
      self._check(self._TURNS, [
          ("as it is", {}, {3: 500, 5: 700}),
          ("late reply", late, {3: 500, 5: 700}),
          ("text in the report", text, {3: 500, 5: 700}),
          # Nothing of the text may be saved, so nothing can confirm the reply.
          ("late reply, text in the report", late_with_text, {3: 500, 5: 700} if privacy == "full" else {5: 700}),
          ("tool before the report", tool_first, {3: 500, 5: 700}),
          ("tool before the report, late step", late_step, {3: 500, 5: 700}),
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
    self._check(self._ONE_CALL, [
        ("no SessionStart", {"session": None}, {}),
        ("SessionStart after a step", {"session": None, "user": ["user", "session"]}, {}),
        ("SessionStart names no transcript", {"session": {"no transcript": True}}, {}),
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
        ("text cut short", cut, {5: 700}),
    ])

  def test_reply_of_a_call(self) -> None:
    named = {"pre2": {"modelName": PRO}, "post2": {"modelName": PRO}}
    second = {"reply2": ["reply2", {"step": 4}], "user2": {"step": 5}, "pre3": {"initialNumSteps": 6}, "reply3": {"step": 6}, "post3": {"initialNumSteps": 6}}
    self._check(self._TURNS, [
        ("asks for a tool", {"reply2": {"tool_calls": _RUN}}, {}),
        ("malformed tool calls", {"reply2": {"tool_calls": "x"}}, {}),
        ("tool calls cut", {"reply2": {"truncated_fields": ["tool_calls"]}}, {}),
        ("failed", {"reply2": {"error": "e"}}, {}),
        ("not done", {"reply2": {"status": "RUNNING"}}, {}),
        ("not the step that the report names", {"post2": {"stepIdx": 4}}, {}),
        ("other call number", {"reply2": {"call_index": 0}}, {}),
        ("other model", {**named, "reply2": {"model": FLASH}}, {}),
        ("other text", {"post2": {"modelOutput": "Next"}}, {}),
        ("text cut short", {"post2": {"modelOutput": "Done"}, "reply2": {"truncated_fields": ["content"]}}, {5: 700}),
        ("made before the call", {"reply2": {"at": 1_999}}, {}),
        ("made after the report", {"reply2": {"at": 2_501}}, {}),
        ("made at no known time", {"reply2": [{"step": 3, "created_at": "soon"}]}, {}),
        ("a second one follows", second, {}),
        ("no time in it, after a call that was not ordinary", {"post1": None, "reply3": [{"step": 5}]}, {}),
        ("no time in it, after ordinary calls", {"reply2": [{"step": 3}], "reply3": [{"step": 5}]}, {3: 500, 5: 700}),
    ])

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
          calls = list(zip(one.pop("calls"), other.pop("calls")))
          self.assertEqual(one, other)
          for a, b in calls:
            differing = {k for k in {**a, **b} if a.get(k) != b.get(k)}
            self.assertEqual(differing, {"text", "thought"} & {*a} if privacy == "full" else set())
            self.assertLessEqual(max((len(str(v)) for v in a.values()), default=0), 16)

  def test_state_stays_small(self) -> None:
    c = self.conv()
    c.user(0, "Q1")
    for i in range(1, 60):
      c.pre(1_000 * i, i - 1, n=i, model=f"model-{i}", executionId="e" * 5_000)
      c.post(1_000 * i + 500, i - 1, "x" * 5_000, n=i, stepIdx=i, model=f"model-{i}", executionId="e" * 5_000, modelThinking="y" * 5_000)
    for i in range(60, 160):
      c.fire("pretool", 60_000 + i, toolCall={"id": f"t{i}", "name": "run_command", "args": {}}, stepIdx=i)
    timing = c.state()["llm_timing"]
    self.assertEqual({key: len(timing[key]) for key in ("tools", "open")}, {"tools": 64, "open": 64})
    self.assertLessEqual(len(timing["calls"]), 16)
    self.assertLess(len(json.dumps(timing)), 8_000)
    # What no longer has room costs times, and gives none to another call.
    for i in range(1, 60):
      c.reply(i, "x" * 5_000, thinking="y" * 5_000)
    c.stop(70_000)
    times = {ms for _, writer, _, ms in c.llm() if writer == "step"}
    self.assertLessEqual(times, {None, 500})

  def test_other_privacy_mode_starts_afresh(self) -> None:
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0, n=1)
    c.reply(1, "Hi")
    c.privacy = "metadata_only"
    c.post(1_300, 0, n=1)
    self.assertEqual([_total_ms(r) for r in c.rows if r["event_type"] == "LLM_RESPONSE"], [None])

  def test_malformed_latency_state_is_dropped_and_loses_no_row(self) -> None:
    """What the state said of older calls is lost with it, so the report can be one of theirs."""
    call = {"n": 1, "replied": False, "odd": False, "after_ordinary": False, "t": 1_760_000_001_000}
    first = {**call, "n": -1, "replied": True}
    del first["t"]
    for name, timing, want in (
        ("as it was", {}, 300),
        ("text", "x", None),
        ("list", [], None),
        ("bad start", {"calls": [first, {**call, "t": "1"}]}, None),
        ("negative start", {"calls": [first, {**call, "t": -1}]}, None),
        ("bool start", {"calls": [first, {**call, "t": True}]}, None),
        ("call without what its hook named", {"calls": [first, call]}, None),
        ("bad names", {"calls": [first, {**call, "who": 7, "model": None}]}, None),
        ("bad call number", {"calls": [first, {**call, "c": "0"}]}, None),
        ("unknown name", {"calls": [first, {**call, "z": 1}]}, None),
        ("bad flag of a call", {"calls": [first, {**call, "odd": 0}]}, None),
        ("no calls", {"calls": []}, None),
        ("too many calls", {"calls": [{**first, "n": i} for i in range(17)]}, None),
        ("calls out of order", {"calls": [call, first]}, None),
        ("bad lists", {"calls": {}, "tools": 3, "open": {}}, None),
        ("bad call", {"calls": [first, "x"]}, None),
        ("bad tool", {"tools": ["2"]}, None),
        ("bad open tool", {"open": [-1]}, None),
        ("too many tools", {"tools": list(range(2, 100))}, None),
        ("no flag", {"running": None}, None),
        ("bad highest index", {"top": "x"}, None),
        ("bad last index", {"last": -2}, None),
        ("bad gap", {"gap": "no"}, None),
        ("bad doubt", {"doubt": 9}, None),
        ("another privacy mode", {"privacy_mode": "metadata_only"}, None),
        ("unknown field", {"upto": 1}, None),
        ("missing field", {"last": ...}, None),
    ):
      with self.subTest(case=name):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        doc = c.state()
        if isinstance(timing, dict):
          merged = {**doc["llm_timing"], **timing}
          doc["llm_timing"] = {k: v for k, v in merged.items() if v is not ...}
        else:
          doc["llm_timing"] = timing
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
    for rows in ([live, again], [again, live], [unnamed, again], [again, unnamed]):
      with self.subTest(first=rows[0] is again, unnamed=unnamed in rows):
        self.assertEqual(self._view(rows), {"b": 300})
        self.assertEqual(sql_tests._eval_sample_query3_rows(rows), [(PRO, 300)])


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
    self._fire("SessionStart", cid2, tx2, now_ms=0)
    self._append_step(tx2, {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Multi"})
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
    self._fire("SessionStart", "conv-lat-A", tx_a, now_ms=0)
    self._fire("SessionStart", "conv-lat-B", tx_b, now_ms=0)
    self._append_step(tx_a, {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "A"})
    self._append_step(tx_b, {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "B"})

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


if __name__ == "__main__":
  unittest.main()
