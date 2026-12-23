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

A call's time goes from its PreInvocation to its PostInvocation hook. The tests
give each conversation's `LLM_RESPONSE` and `LLM_ERROR` rows in full, so they
also fail when a reply is lost, written twice, or relabelled.
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import sys
import tempfile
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

  def step(self, index: int, kind: str, **fields: object) -> None:
    with self.tx.open("a", encoding="utf-8") as fh:
      fh.write(json.dumps({"step_index": index, "type": kind, "status": "DONE", **fields}) + "\n")

  def user(self, index: int, text: str) -> None:
    self.step(index, "USER_INPUT", content=text)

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


def _marked_ms(row: dict[str, object]) -> object:
  """Returns the time that a transcript row says its call's hook row has."""
  return json.loads(str(row["latency_ms"])).get("hook_row_total_ms") if row["latency_ms"] else None


class _LatencyTestCase(unittest.TestCase):

  def setUp(self) -> None:
    tmp = tempfile.TemporaryDirectory()
    self.addCleanup(tmp.cleanup)
    self.root = Path(tmp.name)
    self._count = 0

  def conv(self, privacy: str = "full") -> _Conversation:
    self._count += 1
    return _Conversation(self.root / f"conv-{self._count}", privacy)


class TestLlmResponseLatency(_LatencyTestCase):
  """Which model call rows have a latency, and which one."""

  def test_single_turn_fast_flush_populates_llm_response_latency_ms(self) -> None:
    for call in (0, None):
      with self.subTest(call=call):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(10_000, call)
        c.reply(1, "Hi there!", model=PRO, input_tokens=100, output_tokens=25)
        c.post(10_420, call, "Hi there!")
        rows = c.stop(10_500)
        self.assertEqual(c.llm(), [("RESPONSE", "step", "Hi there!", 420)])
        self.assertEqual([_total_ms(r) for r in rows if r["event_type"] == "INVOCATION_COMPLETED"], [500])
        self.assertEqual((c.view(), c.query3()), ([("RESPONSE", 420)], [420]))

  def test_multi_call_and_multi_turn_distinct_per_call_latencies(self) -> None:
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0, executionId="e1")
    c.reply(1, "Running tool.", tool_calls=_RUN)
    c.post(1_350, 0, "Running tool.", executionId="e1")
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
        ("RESPONSE", "step", "Running tool.", 350),
        ("RESPONSE", "step", "Done.", 600),
        ("RESPONSE", "step", "Second answer.", 250),
    ])
    self.assertEqual(c.view(), [("RESPONSE", 350), ("RESPONSE", 600), ("RESPONSE", 250)])

  def test_late_transcript_step_leaves_the_latency_on_the_hook_row_alone(self) -> None:
    """One raw row per call has the time, and the dedup view gives it to the transcript row that takes the hook row's place."""
    for privacy, text in (("full", "Late answer."), ("metadata_only", 12)):
      for at_next_turn in (False, True):
        with self.subTest(privacy=privacy, at_next_turn=at_next_turn):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(2_000, 0)
          c.post(2_750, 0, "Late answer.")
          if at_next_turn:
            c.stop(2_800)
          c.reply(1, "Late answer.", tool_calls=_RUN)
          if at_next_turn:
            c.user(2, "Q2")
            c.pre(9_000, 0, user="Q2")
          else:
            c.stop(5_000)
          self.assertEqual(c.llm(), [("RESPONSE", "hook", text, 750), ("RESPONSE", "step", text, None)])
          # A step that comes after the Stop does not take the hook row's place.
          self.assertEqual(c.view(), [("RESPONSE", 750), ("RESPONSE", None)] if at_next_turn else [("RESPONSE", 750)])
          self.assertEqual(c.query3(), [None, 750])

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
          self.assertEqual([(kind, writer, ms) for kind, writer, _, ms in c.llm()], [("RESPONSE", "step", 300), ("RESPONSE", "step", 500)])
          self.assertEqual((c.view(), c.query3()), ([("RESPONSE", 300), ("RESPONSE", 500)], [300, 500]))

  def test_step_index_of_the_report_names_the_step(self) -> None:
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0)
    c.post(1_300, 0, stepIdx=1)
    c.reply(1, "Hi")
    c.stop(1_400)
    self.assertEqual(c.llm(), [("RESPONSE", "step", "Hi", 300)])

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
          c.pre(10_000, 0)
          if not late:
            c.reply(1, "Hi", duration_ms=1_234)
          c.post(end, 0, "Hi")
          if late:
            c.reply(1, "Hi", duration_ms=1_234)
            c.stop(end + 100)
          self.assertEqual(c.llm(), [("RESPONSE", "hook", "Hi", want), ("RESPONSE", "step", "Hi", None)] if late else [("RESPONSE", "step", "Hi", want)])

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
      with self.subTest(output=output):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(100, 0)
        c.reply(1, "Run", tool_calls=_RUN)
        c.post(300, 0, "Run")
        c.tool(400, 900, 2)
        c.pre(1_000, 1)
        c.error(3, "boom")
        c.post(1_300, 1, output, error="boom")
        c.pre(1_700, 1)
        c.reply(4, "Success")
        c.post(2_200, 1, "Success")
        c.stop(2_300)
        self.assertEqual(c.llm(), [
            ("RESPONSE", "step", "Run", 200),
            ("ERROR", "step", "boom", None),
            ("RESPONSE", "step", "Success", None),
        ])
        self.assertEqual((c.view(), c.query3()), ([("RESPONSE", 200), ("ERROR", None), ("RESPONSE", None)], [None, 200]))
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
    for call in (0, None):
      for model in (PRO, FLASH):
        for turns_later in (1, 2):
          with self.subTest(call=call, model=model, turns_later=turns_later):
            c = self.conv()
            c.pre(1_000, call)
            c.post(1_300, call, "Done.")
            c.stop(1_400)
            want: list[tuple[str, str, object, object]] = [("RESPONSE", "hook", "Done.", 300)]
            if turns_later == 2:
              c.pre(1_500, call, user="Q2")
              c.post(1_650, call, "Second.")
              c.stop(1_700, 2)
              want.append(("RESPONSE", "hook", "Second.", 150))
            c.pre(2_000, call, user="Q3", model=model)
            c.post(2_200, call, "Done.")
            c.post(2_550, call, "Here it is.", model=model)
            c.stop(2_600, 3)
            want += [("RESPONSE", "hook", "Done.", None), ("RESPONSE", "hook", "Here it is.", 550)]
            self.assertEqual(c.llm(), want)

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

  def test_calls_without_a_number_after_a_failed_call_0_have_their_own_latency(self) -> None:
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0)
    c.post(1_300, 0, error="boom")
    c.pre(2_000)
    c.post(2_500, text="OK")
    c.pre(3_000)
    c.post(3_600, text="Next")
    c.stop(3_700)
    self.assertEqual(c.llm(), [("RESPONSE", "hook", "OK", 500), ("RESPONSE", "hook", "Next", 600)])

  def test_report_of_a_call_that_was_not_seen_to_start_leaves_the_running_call_untimed(self) -> None:
    for call in (0, None):
      with self.subTest(call=call):
        c = self.conv()
        c.pre(1_000, call, executionId="e2")
        c.post(1_200, call, "Other", executionId="e1")
        c.post(1_500, call, "Mine", executionId="e2")
        self.assertEqual(c.llm(), [("RESPONSE", "hook", "Other", None), ("RESPONSE", "hook", "Mine", None)])

  def test_report_that_fits_two_attempts_times_neither(self) -> None:
    """Later calls are timed again once the hooks tell them from the attempt that is left open."""
    c = self.conv()
    c.pre(1_000, 0)
    c.pre(2_500, 0, model=FLASH)
    c.post(3_000, 0, "R0", model=None)
    c.pre(4_000, 1, model=FLASH)
    c.post(4_700, 1, "R1", model=FLASH)
    self.assertEqual(c.llm(), [("RESPONSE", "hook", "R0", None), ("RESPONSE", "hook", "R1", 700)])

    # Without call numbers nothing does, also in the next turn.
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
    c = self.conv()
    c.pre(1_000, executionId="e1")
    c.post(1_300, text="First", executionId="e1")
    c.stop(1_400, executionId="e1")
    c.pre(2_000, user="Q2")
    c.post(2_200, text="Late", executionId="e1")
    self.assertEqual([ms for *_, ms in c.llm()], [300, None])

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
        self.assertEqual(c.llm(), [("RESPONSE", "step", "Hello", None)] if text is None else [("RESPONSE", "hook", "Hello", 700), ("RESPONSE", "step", "Hello", None)])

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
    self.assertEqual(c.state()["llm_timing"]["wait"], [])

  def test_reply_that_repeats_an_earlier_one_is_timed_once_the_earlier_step_is_known(self) -> None:
    for first_late in (False, True):
      with self.subTest(first_late=first_late):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, 0)
        if not first_late:
          c.reply(1, "OK")
        c.post(1_300, 0, "OK")
        c.pre(2_000, 1)
        c.reply(1 if first_late else 2, "OK")
        c.post(2_400, 1, "OK")
        # When only one step is there, it can be either call's.
        self.assertEqual([ms for _, writer, _, ms in c.llm() if writer == "step"], [None] if first_late else [300, 400])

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

  def test_cut_step_at_the_calls_first_index_has_its_latency(self) -> None:
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0, n=1)
    c.reply(1, "A long rep", truncated_fields=["content"])
    c.post(1_300, 0, "A long reply", n=1)
    self.assertEqual([ms for *_, ms in c.llm()], [300])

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
    """One call, a tool, and the next call, with their steps at once or late."""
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
              hook_rows = [("hook", 300), ("hook", 500)] if late and texts[0] else []
              step_rows = [(1, None), (3, None)] if hook_rows else [(1, 300), (3, 500)]
              self.assertCountEqual(self._times(c), hook_rows + step_rows)
              self.assertEqual([ms for _, ms in c.view() if ms is not None], [300, 500])
              self.assertEqual([ms for ms in c.query3() if ms is not None], [300, 500])

  def test_step_that_a_report_names_is_the_only_one_it_can_time(self) -> None:
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        c.user(0, "Q1")
        c.pre(1_000, 0)
        c.post(1_500, 0, "OK", stepIdx=1, modelThinking="Reading the log")
        c.pre(1_750, 1)
        c.reply(1, "OK")
        # Step 1 has this call's text too, but the report names step 2.
        c.post(2_200, 1, "OK", stepIdx=2, modelThinking="Finished the task")
        c.reply(2, "OK")
        c.stop(2_400)
        self.assertEqual(self._times(c), [("hook", 500), (1, None), ("hook", 450), (2, None)])
        self.assertEqual(c.view(), [("RESPONSE", 500), ("RESPONSE", 450)])

        # The named step never comes.
        c = self.conv(privacy)
        c.user(0, "Q1")
        c.pre(1_000, 0)
        c.reply(1, "OK")
        c.post(1_500, 0, "OK", stepIdx=2)
        c.stop(1_600)
        self.assertEqual([ms for _, ms in self._times(c)], [None] * len(self._times(c)))

  def test_cut_text_has_to_agree_as_far_as_it_goes(self) -> None:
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
          ("same start", {"text": "A long reply"}, {"content": "A long rep...[TRUNCATED]"}, 300),
          ("same start, cut without a marker", {"text": "A long reply"}, {"content": "A long rep...", "truncated_fields": ["content"]}, 300),
          ("other start", {"text": "A long reply"}, {"content": "Another...[TRUNCATED]"}, None),
          ("same text, thinking cut", {"text": "Hi", "modelThinking": "First this"}, {"content": "Hi", "thinking": "First...[TRUNCATED]"}, 300),
          ("same text, other thinking", {"text": "Hi", "modelThinking": "First this"}, {"content": "Hi", "thinking": "Then...[TRUNCATED]"}, None),
          ("report cut", {"text": "A long", "modelOutputTruncated": True}, {"content": "A long reply"}, 300),
          ("both cut", {"text": "A lo", "modelOutputTruncated": True}, {"content": "A long rep...[TRUNCATED]"}, 300),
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
    """Its text and its thinking have to be the reported ones, and nothing may be missing before it."""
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
          self.assertEqual([_marked_ms(r) for r in c.rows if r["event_type"] == "LLM_RESPONSE"], [None, want])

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
        self.assertEqual(self._times(c), [*([(1, 300)] if first else []), (2, want)])

    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0, n=1)
    c.user(1, "Q2")
    c.reply(2, "Hi")
    c.post(1_300, 0, n=1)
    c.stop(1_400)
    self.assertEqual(self._times(c), [(2, None)])

    c = self.conv()
    c.user(0, "Q1")
    for i, text in enumerate(("One", "Two")):
      c.pre(1_000 * i + 1_000, i)
      c.post(1_000 * i + 1_300, i, text)
    c.reply(1, "One")
    c.user(2, "Q2")
    c.reply(3, "Two")
    c.stop(3_000)
    marked = [_marked_ms(r) for r in c.rows if r["event_type"] == "LLM_RESPONSE" and _total_ms(r) is None]
    self.assertEqual(marked, [300, None])

  def test_late_step_of_a_call_that_named_none_is_not_told_once_a_later_call_names_one(self) -> None:
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0)
    c.post(1_300, 0, "One")
    c.pre(2_000, 1, n=2)
    c.reply(1, "One")
    c.reply(2, "Two")
    c.post(2_500, 1, "Two", n=2)
    marked = [_marked_ms(r) for r in c.rows if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual((self._times(c), marked), ([("hook", 300), (1, None), (2, 500)], [None] * 3))

  def test_prompt_that_waits_behind_a_reply_does_not_cost_the_reply_its_latency(self) -> None:
    for text, n in (("Hi", 1), ("Hi", None), (None, 1)):
      with self.subTest(text=text, n=n):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, 0, n=n)
        c.reply(1, "Hi")
        c.user(2, "Q2")
        c.post(1_300, 0, text, n=n)
        self.assertEqual(self._times(c), [(1, 300)])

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
        marked = [_marked_ms(r) for r in c.rows if r["event_type"] == "LLM_RESPONSE"]
        self.assertEqual((self._times(c), marked), ([("hook", 300), (1, None), (3, 500)], [None] * 3))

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
        got = [(_total_ms(r), _marked_ms(r)) for r in c.rows[before:] if r["event_type"] == "LLM_RESPONSE"]
        self.assertEqual(got, [(500, None), (None, None)])

  def test_cut_text_alone_tells_no_step(self) -> None:
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0)
    c.step(1, "PLANNER_RESPONSE", content="A lo...[TRUNCATED]")
    c.post(1_300, 0, "A long reply")
    c.stop(1_400)
    self.assertIn((1, None), self._times(c))
    self.assertNotIn(300, [ms for _, ms in self._times(c)])

  def test_late_report_of_a_cancelled_call_leaves_its_own_turn_alone_in_doubt(self) -> None:
    """The turn in which it comes has a report too many. The turn after that is timed again."""
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0)
    c.stop(1_100)
    c.pre(2_000, 0, user="Q2")
    c.post(2_100, 0, "Late", lastUserInput="Q1")
    c.user(1, "Q2")
    c.reply(2, "Mine")
    c.post(2_500, 0, "Mine", lastUserInput="Q2")
    c.stop(2_600, 2)
    c.user(3, "Q3")
    c.pre(3_000, 0, user="Q3")
    c.reply(4, "Next")
    c.post(3_400, 0, "Next", lastUserInput="Q3")
    c.stop(3_500, 3)
    self.assertEqual(self._times(c), [("hook", None), (2, None), (4, 400)])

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
    self.assertEqual(self._times(c), [("hook", 300), ("hook", 500), (1, None), (2, None)])

  def test_size_alone_tells_no_step_after_a_failed_turn_until_a_prompt_is_read(self) -> None:
    """Without prompts, a step can still be the failed call's, however late."""
    for prompts, want in ((False, {2: [200, None], 3: [None], 4: [400, None]}), (True, {2: [200, 200], 3: [300], 4: [400, 400]})):
      with self.subTest(prompts=prompts):
        c = self.conv("metadata_only")
        c.pre(1_000, 0)
        c.post(1_300, 0, error="boom")
        c.stop(1_400)
        times: dict[int, list[object]] = {}
        index = 0
        for turn, late in ((2, True), (3, False), (4, True)):
          at = turn * 10_000
          before = len(c.rows)
          if prompts:
            index += 1
            c.user(index, f"Q{turn}")
          index += 1
          c.pre(at, 0, user=f"Q{turn}")
          if not late:
            c.reply(index, "x" * turn)
          c.post(at + 100 * turn, 0, "x" * turn)
          if late:
            c.reply(index, "x" * turn)
          c.stop(at + 900, turn)
          times[turn] = [_total_ms(r) or _marked_ms(r) for r in c.rows[before:] if r["event_type"] == "LLM_RESPONSE"]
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
    timing = llm_timing.sanitize({"new": True}, "full")
    llm_timing.call_started(timing, {}, "conv:inv-2", 1_000)
    call = llm_timing.call_reported(timing, {}, "conv:inv-1", 1_300, sigs=("a", "a"), step_index=None, failed=False)
    self.assertIsNone(call)

  def test_state_without_times_does_not_know_older_reports(self) -> None:
    """The conversation began before the plugin had this feature, or while it was off."""
    for named in (False, True):
      with self.subTest(named=named):
        c = self.conv()
        c.pre(1_000, 0, n=1 if named else None)
        c.post(1_300, 0, "Done.", n=1 if named else None)
        doc = c.state()
        del doc["llm_timing"]
        c.state_path().write_text(json.dumps(doc), encoding="utf-8")
        for i in (1, 2):
          c.pre(2_000 * i, i, n=2 * i if named else None)
          c.post(2_000 * i + 100 * i, i, f"Reply {i}", n=2 * i if named else None)
        self.assertEqual(self._times(c), [("hook", 300), ("hook", None), ("hook", 200 if named else None)])

  def test_report_of_another_execution_number_is_not_timed(self) -> None:
    for privacy in ("full", "metadata_only"):
      for first, second, want in ((1, 2, [None, None]), (None, 2, [None, None]), (2, None, [500])):
        with self.subTest(privacy=privacy, reports=(first, second)):
          c = self.conv(privacy)
          c.pre(20_000, 0, executionNum=2)
          if second is None:
            c.post(20_500, 0, "New", executionNum=2)
          else:
            c.post(20_100, 0, "Old", **({} if first is None else {"executionNum": first}))
            c.post(20_500, 0, "New", executionNum=second)
          c.stop(20_700, 2)
          self.assertEqual([ms for _, ms in self._times(c)], want)

  def test_old_report_that_comes_again_takes_no_later_start(self) -> None:
    """Also when more calls came since than the state has room for."""
    for privacy in ("full", "metadata_only"):
      for calls in (17, llm_timing._MAX_SEEN + 1):
        for named in (False, True):
          with self.subTest(privacy=privacy, calls=calls, named=named):
            c = self.conv(privacy)
            c.user(0, "Q1")
            for i in range(calls):
              at = 1_000 + 500 * i
              c.pre(at, i, n=i + 1 if named else None)
              c.reply(i + 1, f"Reply number {i}")
              c.post(at + 200, i, f"Reply number {i}", n=i + 1 if named else None)
            c.stop(100_000)
            c.user(calls + 1, "Q2")
            c.pre(200_000, 0, user="Q2", n=calls + 2 if named else None)
            c.post(200_100, 0, "Reply number 0", n=1 if named else None)
            c.reply(calls + 2, "Fresh")
            c.post(200_400, 0, "Fresh", n=calls + 2 if named else None)
            c.pre(201_000, 1, user="Q2", n=calls + 3 if named else None)
            c.reply(calls + 3, "Next")
            c.post(201_300, 1, "Next", n=calls + 3 if named else None)
            c.stop(201_400, 2)
            c.user(calls + 4, "Q3")
            c.pre(300_000, 0, user="Q3", n=calls + 5 if named else None)
            c.reply(calls + 5, "A third one")
            c.post(300_250, 0, "A third one", n=calls + 5 if named else None)
            c.stop(300_300, 3)
            times = self._times(c)
            self.assertEqual(times[:17], [(i + 1, 200) for i in range(17)])
            self.assertEqual([t for t in times if t[0] == "hook"], [("hook", None)])
            # A report that is forgotten looks like one whose start was lost, so
            # its turn has no further times. After that, only a new first step
            # index tells that a report is no older one.
            is_known = calls == 17
            self.assertEqual(times[-3:], [
                (calls + 2, 400 if is_known else None),
                (calls + 3, 300 if is_known else None),
                (calls + 5, 250 if is_known or named else None),
            ])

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
        self.assertEqual(self._times(c), [("hook", 300), ("hook", None), ("hook", None)])

  def test_tool_or_error_step_within_a_call_leaves_it_without_a_latency(self) -> None:
    """The hooks of the tool, or of the retry, never came, and only the transcript shows it."""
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
          self.assertEqual(self._times(c), [(1, None), (3, 300)])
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
    """The hook row was written before that, and keeps its time."""
    for privacy in ("full", "metadata_only"):
      with self.subTest(privacy=privacy):
        c = self.conv(privacy)
        c.user(0, "Q1")
        c.pre(1_000, 0, n=1)
        c.post(5_600, 0, "Run", n=1)
        c.reply(1, "Run", tool_calls=_RUN)
        c.step(2, "RUN_COMMAND", content="ok", duration_ms=4_000)
        c.stop(5_700)
        self.assertEqual(self._times(c), [("hook", 4_600), (1, None)])
        self.assertEqual(c.view(), [("RESPONSE", None)])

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
          self.assertEqual(self._times(c), [(1, 200), ("hook", 700), (3, None)])
          self.assertEqual(c.view(), [("RESPONSE", 200), ("RESPONSE", None)])

  def test_latency_never_makes_a_row_lose_content(self) -> None:
    """Near the size limit a row is the same as without the feature, and has a latency only if that still fits."""

    def _reply_row(length: int, late: bool, timed: bool) -> dict[str, object]:
      c = self.conv()
      c.env["BQAA_MAX_ROW_BYTES"] = "2048"
      c.user(0, "Q1")
      c.pre(1_000, 0)
      if not late:
        c.reply(1, "a" * length)
      with mock.patch.object(llm_timing, "call_reported", **({"wraps": llm_timing.call_reported} if timed else {"return_value": None})):
        c.post(1_300, 0, "a" * length)
      (row,) = [r for r in c.rows if r["event_type"] == "LLM_RESPONSE"]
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

  def _ms(self, c: _Conversation) -> list[tuple[str, object, object]]:
    """Returns (writer, `total_ms`, `hook_row_total_ms`) of each LLM_RESPONSE row."""
    out: list[tuple[str, object, object]] = []
    for row in c.rows:
      if row["event_type"] == "LLM_RESPONSE":
        is_hook = json.loads(str(row["attributes"])).get("source") == "hook"
        out.append(("hook" if is_hook else "step", _total_ms(row), _marked_ms(row)))
    return out

  def _ordinary_turn(self, c: _Conversation, step: int, at: int, ms: int, *, named: bool = True) -> None:
    """Adds a turn whose one call takes `ms`, with its prompt at `step`."""
    n = step + 1 if named else None
    c.user(step, f"Q at {at}")
    c.pre(at, 0, user=f"Q at {at}", n=n)
    c.reply(step + 1, f"Answer number {at}")
    c.post(at + ms, 0, f"Answer number {at}", n=n)
    c.stop(at + ms + 10, at)

  def test_lost_state_gives_an_older_report_no_later_start(self) -> None:
    """The state goes between two turns, and then the first turn's report comes again."""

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
            self.assertEqual({(ms, marked) for _, ms, marked in self._ms(c)[1:]}, {(None, None)})
            self.assertGreater(len(c.rows), before)
            # Only a new highest `initialNumSteps` tells later reports from older ones.
            self._ordinary_turn(c, 4, 9_000, 250, named=named)
            self.assertEqual(self._ms(c)[-1], ("step", 250 if named else None, None))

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
          self.assertEqual(self._ms(c), [("hook", None, None)])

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
        # The hook row, if there is one, is the retry's own.
        self.assertEqual(self._ms(c), [("step", 200, None), *([("hook", 700, None)] if failed else []), ("step", None, None)])
        self.assertEqual([ms for kind, ms in c.view() if kind == "RESPONSE"], [200, None])
        self._ordinary_turn(c, index + 1, 9_000, 250)
        self.assertEqual(self._ms(c)[-1], ("step", 250, None))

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
          self.assertEqual(self._ms(c), [("step", 300, None), ("step", None, None)])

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
            self.assertEqual([r for r in self._ms(c) if r[0] == "step"], [("step", None, None)] * 3)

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
            self.assertEqual(self._ms(c), [("hook", 300, None), ("step", None, None)])
            # The hook row has its own call's time, which the raw table keeps.
            self.assertEqual((c.view(), c.query3()), ([("RESPONSE", None)], [None, 300]))

  def test_step_that_the_hook_could_not_read_leaves_the_turn_without_latencies(self) -> None:
    """The call's time can span what was not read. The next turn is timed again."""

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
          self.assertEqual(self._ms(c), [("step", None, None)])
          self._ordinary_turn(c, 4 if name == "missing index" else 3, 9_000, 250)
          self._ordinary_turn(c, 6 if name == "missing index" else 5, 19_000, 350)
          self.assertEqual(self._ms(c)[1:], [("step", 250, None), ("step", 350, None)])

  def test_line_that_is_too_long_to_read_leaves_the_turn_without_latencies(self) -> None:
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0, n=1)
    c.step(1, "RUN_COMMAND", content="x" * 400_000)
    with mock.patch.object(transcript, "_MAX_SINGLE_LINE_BYTES", 300_000):
      c.post(5_600, 0, "Run", n=1)
      c.reply(2, "Run")
      c.stop(5_700)
    self.assertEqual(self._ms(c), [("hook", None, None), ("step", None, None)])

  def test_transcript_that_cannot_be_read_leaves_the_call_without_a_latency(self) -> None:
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0, n=1)
    with mock.patch.object(transcript, "iter_transcript_steps", side_effect=OSError("busy")):
      c.post(1_300, 0, "Hi", n=1)
    self.assertEqual(self._ms(c), [("hook", None, None)])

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
        self.assertEqual(self._ms(c), [("hook", 300, None), ("hook", 500, None), ("step", None, 300), ("step", None, 500)])
        self.assertEqual(c.view(), [("RESPONSE", 300), ("RESPONSE", 500)])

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
    self.assertEqual([ms for writer, ms, _ in self._ms(c) if writer == "step"], [300])
    self.assertNotIn(4_000, [ms for _, ms, _ in self._ms(c)])

  def test_same_failure_twice_can_be_two_attempts(self) -> None:
    """The third attempt's start is lost, so its report has no time."""
    c = self.conv()
    c.user(0, "Q1")
    c.pre(1_000, 0, n=1)
    c.post(1_300, 0, "Error: boom", n=1, error="boom")
    c.pre(1_700, 0, n=1)
    c.post(1_750, 0, "Error: boom", n=1, error="boom")
    c.post(4_200, 0, "Success", n=1)
    self.assertEqual([ms for _, ms, _ in self._ms(c)][-1], None)

  def test_saved_entry_with_a_part_missing_is_dropped_without_an_error(self) -> None:
    for privacy in ("full", "metadata_only"):
      for part in ("o", "g", "i"):
        with self.subTest(privacy=privacy, part=part):
          c = self.conv(privacy)
          c.user(0, "Q1")
          c.pre(1_000, 0, n=1)
          c.post(1_300, 0, "Hi", n=1)
          doc = c.state()
          (entry,) = doc["llm_timing"]["wait"]
          del entry[part]
          c.state_path().write_text(json.dumps(doc), encoding="utf-8")
          c.reply(1, "Hi")
          rows = c.stop(1_400)
          self.assertEqual(self._ms(c), [("hook", 300, None), ("step", None, None)])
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
      self.assertEqual(self._ms(plain), [("step", 300, None), ("hook", 500, None), ("step", None, 500)])
      with self.subTest(privacy=privacy, error="half of a surrogate pair in the prompt"):
        self.assertEqual(_run(self.conv(privacy), lastUserInput="cut \ud83d"), want)
      with self.subTest(privacy=privacy, error="no timing module"), mock.patch.dict(sys.modules, {"llm_timing": None}):
        c = self.conv(privacy)
        self.assertEqual(_run(c), want)
        self.assertEqual({r[1:] for r in self._ms(c)}, {(None, None)})
      for name in ("sanitize", "identity", "call_started", "tool_ran", "as_reply", "call_reported", "read_steps", "is_on_hook_row", "turn_ended"):
        with self.subTest(privacy=privacy, error=name), mock.patch.object(llm_timing, name, side_effect=RuntimeError("boom")):
          c = self.conv(privacy)
          self.assertEqual(_run(c), want)
          self.assertLessEqual({ms for _, ms, _ in self._ms(c)}, {300, 500, None})


class TestLatencyState(_LatencyTestCase):
  """What the state keeps for the latencies."""

  def test_rows_do_not_depend_on_the_latency_state(self) -> None:
    """Without the feature the same rows are written, apart from `latency_ms`."""

    def run(c: _Conversation) -> list[dict[str, object]]:
      c.user(0, "Q1")
      c.pre(1_000, 0, n=1)
      c.reply(1, "Run", tool_calls=_RUN)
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
    self.assertEqual([ms for *_, ms in timed.llm() if ms is not None], [300, 400])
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
        c.pre(1_000, 0)
        c.post(1_300, 0, out, modelThinking=think)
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
        self.assertEqual([["ms" in w for w in t["wait"]] for t in timings[0]], [[True], [False]])
        for one, other in zip(*timings):
          noted = [pair for key in ("seen", "wait") for pair in zip(one.pop(key), other.pop(key))]
          self.assertEqual(one, other)
          for a, b in noted:
            differing = {k for k in {**a, **b} if a.get(k) != b.get(k)}
            self.assertEqual(differing, {"k", "g", "o"} & {*a} if privacy == "full" else set())
            self.assertLessEqual(max(len(str(a[k])) for k in ("k", "g", "o") if k in a), 16)

  def test_state_stays_small(self) -> None:
    c = self.conv()
    for i in range(60):
      c.pre(1_000 * i, i, n=i, modelName=f"model-{i}", model=None, executionId="e" * 5_000)
      if i % 2:
        c.post(1_000 * i + 500, i, stepIdx=i, model=f"model-{i}", executionId="e" * 5_000)
    timing = c.state()["llm_timing"]
    for key, most in (("open", 8), ("seen", 64), ("wait", 16)):
      self.assertLessEqual(len(timing[key]), most)
    self.assertLess(len(json.dumps(timing)), 8_000)
    self.assertTrue(timing["forgot"])

  def test_other_privacy_mode_starts_afresh(self) -> None:
    c = self.conv()
    c.pre(1_000, 0)
    c.privacy = "metadata_only"
    c.post(1_300, 0, "Hi")
    self.assertEqual([_total_ms(r) for r in c.rows if r["event_type"] == "LLM_RESPONSE"], [None])

  def test_malformed_latency_state_is_dropped_and_loses_no_row(self) -> None:
    """What the state said of older calls is lost with it, so the report can be one of theirs."""
    ok = {"t": 1_760_000_001_000, "i": "conv:inv-1"}
    said = {"i": "conv:inv-1", "asked": True}
    for name, timing, want in (
        ("as it was", {}, 300),
        ("text", "x", None),
        ("list", [], None),
        ("bad start", {"start": {"t": "1", "i": "conv:inv-1"}}, None),
        ("bad turn", {"start": {"t": 1, "i": 5}}, None),
        ("negative start", {"start": {**ok, "t": -1}}, None),
        ("bool start", {"start": {**ok, "t": True}}, None),
        ("start without a turn", {"start": {"t": 1_760_000_001_000}}, None),
        ("bad names", {"start": {**ok, "c": "0", "n": [], "x": {}, "m": 7, "u": None}}, None),
        ("one bad name", {"start": {**ok, "c": "0"}}, None),
        ("unknown name", {"start": {**ok, "z": 1}}, None),
        ("bad lists", {"open": {}, "seen": 3, "wait": {}}, None),
        ("bad open entry", {"open": [{"t": 1}]}, None),
        ("bad seen entry", {"seen": [{"k": 1}]}, None),
        ("bad wait entry", {"wait": [{"ms": "2"}]}, None),
        ("wait entry with one of its two signatures", {"wait": [{"i": "conv:inv-1", "ms": 2, "g": "a"}]}, None),
        ("bad said", {"said": {"i": "conv:inv-1"}}, None),
        ("bad number of said", {"said": {**said, "pre": -1}}, None),
        ("no flag", {"forgot": None}, None),
        ("bad highest index", {"top": "x"}, None),
        ("bad last index", {"last": -1}, None),
        ("bad doubt", {"doubt": 9}, None),
        ("unknown field", {"upto": 1}, None),
        ("missing field", {"last": ...}, None),
    ):
      with self.subTest(case=name):
        c = self.conv()
        c.user(0, "Q1")
        c.pre(1_000, 0)
        doc = c.state()
        if isinstance(timing, dict):
          merged = {**doc["llm_timing"], **timing}
          doc["llm_timing"] = {k: v for k, v in merged.items() if v is not ...}
        else:
          doc["llm_timing"] = timing
        c.state_path().write_text(json.dumps(doc), encoding="utf-8")
        c.reply(1, "Hi")
        c.post(1_300, 0, "Hi")
        self.assertEqual(c.llm(), [("RESPONSE", "step", "Hi", want)])

  def test_malformed_hook_fields_name_nothing(self) -> None:
    named = llm_timing.identity(
        {"invocationNum": True, "initialNumSteps": -1, "executionId": None, "modelName": ["m"], "lastUserInput": 3},
        transcript.extract_user_request_text,
    )
    self.assertEqual(named, {})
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

  def _step(self, event_id: str, call: int, ms: int | None, at: int, *, index: int = 1, text: str | None = "OK", size: int = 2, hook_ms: int | None = None, **attributes: object) -> dict[str, object]:
    row = self._row(event_id, {"source": "MODEL", "step_type": "PLANNER_RESPONSE", "step_index": index, "call_index": call, "call_index_inferred": False, **attributes}, ms, at, text, size)
    return row if hook_ms is None else {**row, "latency_ms": json.dumps({"hook_row_total_ms": hook_ms})}

  def _view(self, rows: list[dict[str, object]]) -> dict[str, object]:
    return {str(r["event_id"])[0]: r["total_latency_ms"] for r in sql_tests._eval_views_in_sqlite(rows)["dedup"]}

  def test_view_gives_the_hook_rows_latency_to_the_step_that_the_writer_matched(self) -> None:
    for name, rows, want in (
        ("pair", [self._hook("a", 0, 500, 1), self._step("b", 0, None, 0, hook_ms=500)], {"b": 500}),
        ("pair without text", [self._hook("a", 0, 500, 1, text=None), self._step("b", 0, None, 0, text=None, hook_ms=500)], {"b": 500}),
        ("another time", [self._hook("a", 0, 500, 1), self._step("b", 0, None, 0, hook_ms=499)], {"b": None}),
        ("untimed hook row", [self._hook("a", 0, None, 1), self._step("b", 0, None, 0, hook_ms=500)], {"b": None}),
        ("no hook row", [self._step("b", 0, None, 0, hook_ms=500)], {"b": None}),
        # The view drops row "a" here, so "c" keeps the only time.
        ("two hook rows", [self._hook("a", 0, 500, 1), self._hook("c", 0, 300, 2), self._step("b", 0, None, 0, hook_ms=300)], {"b": None, "c": 300}),
        ("own latency", [self._hook("a", 0, 500, 1), self._step("b", 0, 700, 0)], {"b": 700}),
        ("two calls", [self._hook("a", 0, 500, 1), self._step("b", 0, None, 0, hook_ms=500), self._hook("c", 1, 300, 3), self._step("d", 1, None, 2, index=2, hook_ms=300)], {"b": 500, "d": 300}),
        ("one of two calls", [self._hook("a", 0, 500, 1), self._step("b", 0, None, 0), self._hook("c", 1, 300, 3), self._step("d", 1, None, 2, index=2, hook_ms=300)], {"b": None, "d": 300}),
        ("copy without a latency", [self._hook("a", 0, 500, 1), self._step("b", 0, None, 0, hook_ms=500), self._step("b", 0, None, 0, usage_metadata={"total_token_count": 15})], {"b": 500}),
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
    tx = self.root / f"{name}.jsonl"
    self._append_step(tx, {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Q1"})
    return tx, f"conv-lat-{name}", {**self.env, "BQAA_PRIVACY_MODE": privacy}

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
    self._append_step(tx2, {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Multi"})
    self._fire("PreInvocation", cid2, tx2, now_ms=1_000, invocationNum=0, lastUserInput="Multi")
    self._append_step(tx2, {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "content": "Step 1"})
    r0 = self._fire("PostInvocation", cid2, tx2, now_ms=1_200, invocationNum=0, modelOutput="Step 1")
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

    self._fire("PreInvocation", "conv-lat-A", tx_a, now_ms=1_000, invocationNum=0, lastUserInput="A")
    self._fire("PreInvocation", "conv-lat-B", tx_b, now_ms=1_200, invocationNum=0, lastUserInput="B")
    self._append_step(tx_b, {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "content": "Ans B"})
    r_b = self._fire("PostInvocation", "conv-lat-B", tx_b, now_ms=1_350, invocationNum=0, modelOutput="Ans B")
    self._append_step(tx_a, {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "content": "Ans A"})
    r_a = self._fire("PostInvocation", "conv-lat-A", tx_a, now_ms=1_800, invocationNum=0, modelOutput="Ans A")

    self.assertEqual(json.loads(str([r for r in r_a if r["event_type"] == "LLM_RESPONSE"][0]["latency_ms"])), {"total_ms": 800})
    self.assertEqual(json.loads(str([r for r in r_b if r["event_type"] == "LLM_RESPONSE"][0]["latency_ms"])), {"total_ms": 150})

  def test_awaiting_cur_turn_user_disarms_when_transcript_user_input_differs_slightly(self) -> None:
    """Any current-turn USER_INPUT step disarms awaiting_cur_turn_user even when hash differs from lastUserInput."""
    tx = self.root / "user_hash_drift.jsonl"
    cid = "conv-lat-user-drift"
    # Turn 1 completes
    self._append_step(tx, {"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Turn 1"})
    self._fire("PreInvocation", cid, tx, now_ms=1_000, invocationNum=0, lastUserInput="Turn 1", executionId="exec-u1")
    self._append_step(tx, {"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "T1 ans"})
    self._fire("PostInvocation", cid, tx, now_ms=1_250, invocationNum=0, executionId="exec-u1", modelName="gemini-2.5-pro", modelOutput="T1 ans")
    self._fire("Stop", cid, tx, now_ms=1_300, executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    # Turn 2: PreInvocation has "Fix bug", transcript USER_INPUT has "Fix bug @file a.py"
    self._fire("PreInvocation", cid, tx, now_ms=5_000, invocationNum=0, lastUserInput="Fix bug", executionId="exec-u2")
    self._append_step(tx, {"step_index": 2, "type": "USER_INPUT", "status": "DONE", "content": "Fix bug @file a.py"})
    self._append_step(tx, {"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "Checking a.py"})
    r_c0 = self._fire("PostInvocation", cid, tx, now_ms=5_600, invocationNum=0, executionId="exec-u2", modelName="gemini-2.5-pro", modelOutput="Checking a.py")
    c0_llms = [r for r in r_c0 if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(c0_llms), 1)
    self.assertEqual(json.loads(str(c0_llms[0]["latency_ms"])), {"total_ms": 600})

    # Call 1 arrives in a subsequent batch with no USER_INPUT -> MUST still receive 900ms
    self._fire("PreInvocation", cid, tx, now_ms=7_000, invocationNum=1, lastUserInput="Fix bug", executionId="exec-u2")
    self._append_step(tx, {"step_index": 4, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "Fixed!"})
    r_c1 = self._fire("PostInvocation", cid, tx, now_ms=7_900, invocationNum=1, executionId="exec-u2", modelName="gemini-2.5-pro", modelOutput="Fixed!")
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
    self.assertEqual(json.loads(str(t1_fb[0]["latency_ms"]))["total_ms"], 320)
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
    PreInvocation), and its retry under another model measures 300ms. When the
    untimed attempt's PostInvocation is delivered again after Stop, its row
    keeps NULL latency instead of borrowing the retry's 300ms.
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
        self.assertEqual([json.loads(str(r["latency_ms"])) for r in retry_llm], [{"total_ms": 300}])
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

  def test_last_of_two_textless_reports_that_names_its_step_times_it_unless_a_step_is_missing(self) -> None:
    """Two reports without text wait, and the last one names its step. It gets its 500ms if the transcript has the step before it, too."""
    for missing in (False, True):
      with self.subTest(missing=missing):
        self._last_of_two_textless_reports(missing)

  def _last_of_two_textless_reports(self, missing: bool) -> None:
    tx, cid, env = self._new_turn(f"last-names-step-{missing}")
    rows = self._hook_attempt("PreInvocation", cid, tx, 1_000, None, env=env, lastUserInput="Q1")
    rows += self._hook_attempt("PostInvocation", cid, tx, 1_300, None, env=env)
    rows += self._hook_attempt("PreInvocation", cid, tx, 1_400, None, env=env)
    rows += self._hook_attempt("PostInvocation", cid, tx, 1_900, None, env=env, stepIdx=2)
    if not missing:
      self._add_planner(tx, 1, "", tools=True)
    self._add_planner(tx, 2, "", tools=True)
    rows += self._stop(cid, tx, 3_000, env)
    self.assertEqual(self._named_lats(rows), {2: (None, None)} if missing else {1: (None, None), 2: (500, None)})

  def test_step_cut_short_takes_no_record_of_a_reply_that_differs_before_the_cut(self) -> None:
    """A truncated step takes no waiting record whose reply differs from it anywhere before the cut.

    Call 0 replies in 300ms. The next call's step is a cut copy of another
    reply that begins with the same 25 characters. When the next call's hooks
    run, its step takes its own 550ms. When they are lost, or when call 0's step
    never comes, the step stays untimed. Both replies count in the dedup view
    and in Sample Query 3.
    """
    pro = "gemini-2.5-pro"
    first = "Let me check the project configuration and local settings first."
    second = "Let me check the project files before making further changes."
    for hooks_run, missing in ((True, False), (True, True), (False, True)):
      for end in (26, 30, 35):
        with self.subTest(hooks_run=hooks_run, missing=missing, end=end):
          tx, cid, env = self._new_turn(f"differs-before-cut-{hooks_run}-{missing}-{end}")
          rows = self._hook_attempt("PreInvocation", cid, tx, 1_000, None, env=env, lastUserInput="Q1")
          post = self._hook_attempt("PostInvocation", cid, tx, 1_300, None, env=env, modelOutput=first, stepIdx=1)
          if not missing:
            self._add_planner(tx, 1, first, tools=True)
          rows += post + self._run_tool(cid, tx, 2, 1_500, 1_900, env)
          if hooks_run:
            rows += self._hook_attempt("PreInvocation", cid, tx, 2_000, None, env=env)
          self._add_planner(tx, 3, second[:end] + "...[TRUNCATED]", truncated_fields=["content"])
          if hooks_run:
            rows += self._hook_attempt("PostInvocation", cid, tx, 2_550, None, env=env, modelOutput=second, stepIdx=3)
          rows += self._stop(cid, tx, 3_000, env)
          if missing:
            self.assertEqual(self._named_lats(rows, post=post), {3: (None, None)})
            self.assertEqual(self._view_replies(rows), [(pro, 300), (pro, None)])
          else:
            steps = {json.loads(str(r["attributes"])).get("step_index"): (_total_ms(r), _marked_ms(r)) for r in rows if r["event_type"] == "LLM_RESPONSE"}
            self.assertEqual({k: v for k, v in steps.items() if k is not None}, {1: (None, 300), 3: (550, None)})
            view = [r for r in sql_tests._eval_views_in_sqlite(rows)["dedup"] if r["event_type"] == "LLM_RESPONSE"]
            self.assertEqual({r["step_index"]: r["total_latency_ms"] for r in view}, {1: 300, 3: 550})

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
