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

"""Targeted regression tests for transcript, spool, drainer, and CI hardening."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import ast
import contextlib
import dataclasses
import inspect
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import textwrap
import time
from typing import Any
import unittest
from unittest import mock

_TESTS_DIR = Path(__file__).resolve().parent
_PLUGIN_DIR = _TESTS_DIR.parent
_SCRIPTS_DIR = _PLUGIN_DIR / "scripts"
_REPO_ROOT = _PLUGIN_DIR.parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
  sys.path.insert(0, str(_SCRIPTS_DIR))

import bigquery_rest  # noqa: E402
import config  # noqa: E402
import drainer  # noqa: E402
import spool  # noqa: E402
import transcript  # noqa: E402


@dataclasses.dataclass
class _StubConfig:
  enabled: bool = True
  dry_run: bool = False
  agy_project: str = "demo-proj"
  gcp_project: str = "test-gcp-proj"
  dataset: str = "agent_analytics"
  table: str = "agent_events"
  location: str = "US"
  auto_create_table: bool = True
  spool_dir: str = ""
  batch_size: int = 200
  max_batch_bytes: int = 3 * 1024 * 1024
  max_retry_age_s: int = 86400
  http_timeout_s: float = 5.0
  access_token_command: list[str] = dataclasses.field(default_factory=list)
  http_endpoint: str = ""
  config_path: str = ""


def _sample_row(event_id: str = "evt-wave1b-1") -> dict[str, Any]:
  return {
      "timestamp": "2026-12-02T08:00:00.000000Z",
      "event_id": event_id,
      "event_type": "TOOL_COMPLETED",
      "agent": "demo-proj",
      "session_id": "conv-wave1b",
      "invocation_id": "conv-wave1b:inv-1",
      "user_id": "dev",
      "trace_id": "a" * 32,
      "span_id": "b" * 16,
      "parent_span_id": "c" * 16,
      "content": json.dumps({"tool": "run_command", "result": "ok"}),
      "content_parts": [],
      "attributes": json.dumps({"tool_name": "run_command"}),
      "latency_ms": None,
      "status": "OK",
      "error_message": None,
      "is_truncated": False,
  }


class TestTranscriptQueueAndExitCodeHardening(unittest.TestCase):
  """Regression tests for planner tool FIFO clearing and exit_code extraction."""

  def setUp(self) -> None:
    self.cfg = config.ResolvedConfig(
        enabled=True,
        agy_project="demo",
        gcp_project="gcp-demo",
        dataset="agent_analytics",
        user_id="dev",
    )

  def test_text_only_planner_response_clears_stale_tool_queue(self) -> None:
    # PLANNER_RESPONSE schedules two tools, only the first runs, then a
    # text-only PLANNER_RESPONSE arrives. A later meta-less GENERIC step MUST
    # resolve to "generic" rather than popping stale "write_file".
    steps = [
        {
            "step_index": 0,
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "content": "Planning two tool calls.",
            "tool_calls": [
                {"name": "run_command", "args": {"CommandLine": "echo hi"}},
                {"name": "write_file", "args": {"Path": "out.txt"}},
            ],
        },
        {
            "step_index": 1,
            "type": "GENERIC",
            "status": "DONE",
            "content": "hi\n",
        },
        {
            "step_index": 2,
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "content": "Cancelling the second tool; answering in text only.",
        },
        {
            "step_index": 3,
            "type": "GENERIC",
            "status": "DONE",
            "content": "Command exited with code 2.\n",
        },
    ]
    queue: list[str] = []
    rows = transcript.steps_to_rows(
        steps,
        self.cfg,
        "conv-text-only-clear",
        pending_planner_tool_names=queue,
    )
    tool_rows = [r for r in rows if r["event_type"] == "TOOL_COMPLETED"]
    self.assertEqual(len(tool_rows), 2)
    self.assertEqual(
        json.loads(tool_rows[0]["attributes"])["tool_name"], "run_command"
    )
    self.assertEqual(
        json.loads(tool_rows[1]["attributes"])["tool_name"], "generic"
    )
    self.assertEqual(tool_rows[1]["status"], "OK")
    self.assertNotIn("exit_code", json.loads(tool_rows[1]["attributes"]))
    self.assertEqual(queue, [])

    # Explicit empty tool_calls list and errored PLANNER_RESPONSE also clear.
    for extra in ({"tool_calls": []}, {"status": "ERROR", "error": "boom"}):
      with self.subTest(extra=extra):
        stale = ["write_file", "run_command"]
        transcript.steps_to_rows(
            [{"step_index": 10, "type": "PLANNER_RESPONSE", **extra}],
            self.cfg,
            "conv-clear-variants",
            pending_planner_tool_names=stale,
        )
        self.assertEqual(stale, [])

  def test_extract_tool_exit_code_gates_explicit_field_on_command_tools(
      self,
  ) -> None:
    # Non-command tools must ignore explicit exit_code fields.
    for non_cmd in ("read_file", "view_file", "grep_search", "generic", ""):
      with self.subTest(non_cmd=non_cmd):
        step = {
            "step_index": 1,
            "type": "GENERIC",
            "status": "DONE",
            "exit_code": 2,
            "content": "file body",
        }
        self.assertIsNone(
            transcript.extract_tool_exit_code(step, tool_name=non_cmd)
        )

    self.assertIsNone(
        transcript.extract_tool_exit_code(
            {"type": "VIEW_FILE", "exit_code": 1, "content": "ok"},
            tool_name="view_file",
        )
    )

    # Non-command step in steps_to_rows stays OK with no exit_code.
    rows = transcript.steps_to_rows(
        [
            {
                "step_index": 0,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "reading",
                "tool_calls": [{"name": "read_file", "args": {"Path": "a.py"}}],
            },
            {
                "step_index": 1,
                "type": "GENERIC",
                "status": "DONE",
                "exit_code": 2,
                "content": "hello",
            },
        ],
        self.cfg,
        "conv-noncmd-exit-field",
    )
    tc = [r for r in rows if r["event_type"] == "TOOL_COMPLETED"]
    self.assertEqual(len(tc), 1)
    self.assertEqual(tc[0]["status"], "OK")
    self.assertNotIn("exit_code", json.loads(tc[0]["attributes"]))
    self.assertNotIn("exit_code", json.loads(tc[0]["content"]))

    # Command tools and RUN_COMMAND steps still accept explicit integer exit_code.
    self.assertEqual(
        transcript.extract_tool_exit_code(
            {"type": "RUN_COMMAND", "exit_code": 2}, tool_name=""
        ),
        2,
    )
    for cmd_tool in (
        "run_command",
        "bash",
        "shell",
        "execute_command",
        "command_status",
    ):
      with self.subTest(cmd_tool=cmd_tool):
        self.assertEqual(
            transcript.extract_tool_exit_code(
                {"type": "GENERIC", "exit_code": 3}, tool_name=cmd_tool
            ),
            3,
        )
    # Booleans are not exit codes.
    self.assertIsNone(
        transcript.extract_tool_exit_code(
            {"type": "RUN_COMMAND", "exit_code": True}, tool_name="run_command"
        )
    )

  def test_extract_tool_exit_code_rejects_unanchored_sole_line_on_generic(
      self,
  ) -> None:
    # A GENERIC command step whose sole content line is "Command exited with
    # code 2." with no runtime header or section marker must NOT false-positive.
    self.assertIsNone(
        transcript.extract_tool_exit_code(
            {
                "type": "GENERIC",
                "status": "DONE",
                "content": "Command exited with code 2.\n",
            },
            tool_name="run_command",
        )
    )
    self.assertIsNone(
        transcript.extract_tool_exit_code(
            {
                "type": "GENERIC",
                "status": "DONE",
                "content": (
                    "Command exited with code 0.\n"
                    "Command exited with code 2.\n"
                ),
            },
            tool_name="run_command",
        )
    )
    # With Created At / Completed At timestamp header, it IS recognized.
    self.assertEqual(
        transcript.extract_tool_exit_code(
            {
                "type": "GENERIC",
                "status": "DONE",
                "content": (
                    "Created At: 2026-12-02T10:00:00Z\n"
                    "Completed At: 2026-12-02T10:00:01Z\n"
                    "Command exited with code 2.\n"
                ),
            },
            tool_name="run_command",
        ),
        2,
    )
    # With RUN_COMMAND step type, sole status line IS recognized.
    self.assertEqual(
        transcript.extract_tool_exit_code(
            {
                "type": "RUN_COMMAND",
                "status": "DONE",
                "content": "Command exited with code 2.\n",
            },
            tool_name="run_command",
        ),
        2,
    )
    # With runtime "Command output:" body marker, header exit code IS recognized.
    self.assertEqual(
        transcript.extract_tool_exit_code(
            {
                "type": "GENERIC",
                "status": "DONE",
                "content": (
                    "Command exited with code 0.\n\n"
                    "Command output:\n"
                    "Command exited with code 2."
                ),
            },
            tool_name="run_command",
        ),
        0,
    )

  def test_extract_user_request_text_structural_no_regex_and_40kb_unclosed(
      self,
  ) -> None:
    src = textwrap.dedent(inspect.getsource(transcript.extract_user_request_text))
    tree = ast.parse(src)
    regex_methods = {
        "compile",
        "match",
        "search",
        "fullmatch",
        "sub",
        "subn",
        "findall",
        "finditer",
    }
    for node in ast.walk(tree):
      if isinstance(node, ast.Import):
        for alias in node.names:
          self.assertNotIn(alias.name, {"re", "regex"})
      elif isinstance(node, ast.ImportFrom):
        self.assertNotIn(node.module, {"re", "regex"})
      elif isinstance(node, ast.Name):
        self.assertNotEqual(node.id, "re")
        attr_val = getattr(transcript, node.id, None)
        self.assertNotIsInstance(
            attr_val,
            re.Pattern,
            f"extract_user_request_text references compiled regex {node.id!r}",
        )
      elif isinstance(node, ast.Attribute):
        self.assertNotIn(
            node.attr,
            regex_methods,
            f"extract_user_request_text uses regex attribute .{node.attr}",
        )

    unclosed = "<USER_REQUEST>\n" + ("B" * 40_960)
    t0 = time.perf_counter()
    result = transcript.extract_user_request_text(unclosed)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    self.assertEqual(result, unclosed)
    self.assertLess(elapsed_ms, 50.0)

    inner = ("X" * 20_000) + "</USER_REQUEST>" + ("Y" * 20_000)
    wrapped = (
        f"<USER_REQUEST>\n{inner}\n</USER_REQUEST>\n"
        "<ADDITIONAL_METADATA>\nnow=2026-12-02\n</ADDITIONAL_METADATA>"
    )
    self.assertEqual(transcript.extract_user_request_text(wrapped), inner)


class TestSpoolPluginBaseDirHardening(unittest.TestCase):
  """Regression tests for bqaa-antigravity-<uid> base directory hardening."""

  def setUp(self) -> None:
    self._tmp = tempfile.TemporaryDirectory()
    self.root = Path(self._tmp.name)

  def tearDown(self) -> None:
    for p in self.root.rglob("*"):
      try:
        if p.is_dir() and not p.is_symlink():
          p.chmod(0o700)
      except OSError:
        pass
    self._tmp.cleanup()

  def test_plugin_base_and_intermediate_dirs_created_0700_under_shared_tmp(
      self,
  ) -> None:
    # Simulate a shared parent directory (like /tmp) with permissive mode.
    shared_tmp = self.root / "shared_tmp"
    shared_tmp.mkdir(mode=0o755)
    if os.name == "posix":
      os.chmod(shared_tmp, 0o755)

    uid = spool._euid()
    uid_suffix = uid if uid is not None else 0
    base_dir = shared_tmp / f"bqaa-antigravity-{uid_suffix}"
    spool_root = base_dir / "spool"

    for dry_run in (False, True):
      with self.subTest(dry_run=dry_run):
        cfg = _StubConfig(spool_dir=str(spool_root), dry_run=dry_run)
        written = spool.enqueue_rows(cfg, [_sample_row(f"evt-{dry_run}")])
        self.assertEqual(len(written), 1)
        dest = spool.destination_dir(cfg)
        if os.name == "posix":
          dirs_to_verify = [base_dir, spool_root, dest]
          if dry_run:
            dirs_to_verify.append(spool_root / spool.DRY_RUN_DIRNAME)
          for d in dirs_to_verify:
            self.assertEqual(
                stat.S_IMODE(os.lstat(d).st_mode),
                0o700,
                f"Expected 0o700 on {d}",
            )
        ok, msg = spool.check_dir_security(dest)
        self.assertTrue(ok, msg)

  def test_rejects_symlink_plugin_base_dir(self) -> None:
    real_dir = self.root / "real_dir"
    real_dir.mkdir(mode=0o700)
    uid = spool._euid()
    uid_suffix = uid if uid is not None else 0
    sym_base = self.root / f"bqaa-antigravity-{uid_suffix}"
    os.symlink(real_dir, sym_base)

    cfg = _StubConfig(spool_dir=str(sym_base / "spool"))
    with self.assertRaises(spool.SpoolSecurityError):
      spool.enqueue_rows(cfg, [_sample_row("evt-sym-base")])

    ok, _ = spool.check_dir_security(spool.destination_dir(cfg))
    self.assertFalse(ok)

  def test_legacy_0755_and_0775_plugin_dirs_self_heal_while_doctor_flags_before_heal(
      self,
  ) -> None:
    if os.name != "posix":
      self.skipTest("POSIX permissions check only")

    uid = spool._euid()
    uid_suffix = uid if uid is not None else 0
    for idx, legacy_mode in enumerate((0o755, 0o775)):
      with self.subTest(legacy_mode=oct(legacy_mode)):
        parent = self.root / f"upgrade_{idx}"
        parent.mkdir(mode=0o755)
        base_dir = parent / f"bqaa-antigravity-{uid_suffix}"
        spool_dir = base_dir / "spool"
        spool_dir.mkdir(parents=True)
        os.chmod(base_dir, legacy_mode)
        os.chmod(spool_dir, legacy_mode)

        cfg = _StubConfig(spool_dir=str(spool_dir))
        dest = spool.destination_dir(cfg)
        # Non-mutating doctor audit flags permissive dirs before self-heal.
        ok_before, _ = spool.check_dir_security(dest)
        self.assertFalse(ok_before)

        # Runtime enqueue seamlessly self-heals legacy 0755/0775 dirs to 0700.
        written = spool.enqueue_rows(cfg, [_sample_row(f"evt-heal-{idx}")])
        self.assertEqual(len(written), 1)
        self.assertEqual(stat.S_IMODE(os.lstat(base_dir).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.lstat(spool_dir).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.lstat(dest).st_mode), 0o700)

        ok_after, msg_after = spool.check_dir_security(dest)
        self.assertTrue(ok_after, msg_after)

  def test_rejects_world_writable_plugin_base_and_spool_parent(self) -> None:
    if os.name != "posix":
      self.skipTest("POSIX permissions check only")

    uid = spool._euid()
    uid_suffix = uid if uid is not None else 0
    base_dir = self.root / f"bqaa-antigravity-{uid_suffix}"
    base_dir.mkdir()
    os.chmod(base_dir, 0o777)

    cfg = _StubConfig(spool_dir=str(base_dir / "spool"))
    with self.assertRaises(spool.SpoolSecurityError):
      spool.enqueue_rows(cfg, [_sample_row("evt-ww-base")])
    # Refused without silently chmodding the world-writable base dir.
    self.assertEqual(stat.S_IMODE(os.lstat(base_dir).st_mode), 0o777)
    ok, _ = spool.check_dir_security(spool.destination_dir(cfg))
    self.assertFalse(ok)

    # Tighten base_dir to 0700, make spool child world-writable (0777) -> refused.
    os.chmod(base_dir, 0o700)
    spool_dir = base_dir / "spool"
    spool_dir.mkdir()
    os.chmod(spool_dir, 0o777)
    with self.assertRaises(spool.SpoolSecurityError):
      spool.enqueue_rows(cfg, [_sample_row("evt-ww-spool")])
    self.assertEqual(stat.S_IMODE(os.lstat(spool_dir).st_mode), 0o777)
    ok2, _ = spool.check_dir_security(spool.destination_dir(cfg))
    self.assertFalse(ok2)

  def test_non_numeric_bqaa_antigravity_parent_is_not_treated_as_plugin_base(
      self,
  ) -> None:
    if os.name != "posix":
      self.skipTest("POSIX permissions check only")

    # Non-numeric worktree/repo parent (e.g. bqaa-antigravity-dev) must NOT be
    # treated as a per-UID plugin base directory or mutated/rejected.
    dev_parent = self.root / "bqaa-antigravity-dev"
    dev_parent.mkdir()
    os.chmod(dev_parent, 0o755)
    custom_spool = dev_parent / "custom_spool"
    cfg = _StubConfig(spool_dir=str(custom_spool))

    self.assertIsNone(spool._find_plugin_base_dir(spool.destination_dir(cfg)))
    written = spool.enqueue_rows(cfg, [_sample_row("evt-non-numeric-parent")])
    self.assertEqual(len(written), 1)
    # Parent dev worktree permissions are untouched; spool/dest are 0700.
    self.assertEqual(stat.S_IMODE(os.lstat(dev_parent).st_mode), 0o755)
    self.assertEqual(stat.S_IMODE(os.lstat(custom_spool).st_mode), 0o700)
    ok, msg = spool.check_dir_security(spool.destination_dir(cfg))
    self.assertTrue(ok, msg)

  def test_rejects_wrong_uid_on_plugin_base_dir(self) -> None:
    if os.name != "posix":
      self.skipTest("POSIX UID ownership check only")

    base_dir = self.root / "bqaa-antigravity-99999"
    base_dir.mkdir(mode=0o700)
    dest = base_dir / "spool" / "dest-abc"

    real_euid = os.geteuid()
    with mock.patch.object(spool, "_euid", return_value=real_euid + 1):
      with self.assertRaises(spool.SpoolSecurityError):
        spool.ensure_secure_dir(dest, root_boundary=dest)
      ok, _ = spool.check_dir_security(dest)
      self.assertFalse(ok)


class TestDrainerWindowsSpawnAndIdleExitRace(unittest.TestCase):
  """Regression tests for Windows detached spawn and idle-exit wake-up race."""

  def setUp(self) -> None:
    self._tmp = tempfile.TemporaryDirectory()
    self.root = Path(self._tmp.name)
    self.spool_root = self.root / "spool"
    self.cfg = _StubConfig(spool_dir=str(self.spool_root))

  def tearDown(self) -> None:
    self._tmp.cleanup()

  def test_ensure_drainer_uses_windows_creationflags_and_posix_new_session(
      self,
  ) -> None:
    win_calls: list[dict[str, Any]] = []

    def _capture_popen(cmd: list[str], **kwargs: Any) -> mock.MagicMock:
      win_calls.append({"cmd": list(cmd), "kwargs": dict(kwargs)})
      return mock.MagicMock()

    with (
        mock.patch.object(drainer, "_is_windows", return_value=True),
        mock.patch.object(
            drainer.subprocess, "DETACHED_PROCESS", 0x00000008, create=True
        ),
        mock.patch.object(
            drainer.subprocess,
            "CREATE_NEW_PROCESS_GROUP",
            0x00000200,
            create=True,
        ),
        mock.patch.object(
            drainer.subprocess, "CREATE_NO_WINDOW", 0x08000000, create=True
        ),
        mock.patch.object(
            drainer.subprocess, "Popen", side_effect=_capture_popen
        ),
    ):
      started_win = drainer.ensure_drainer(self.cfg)
    self.assertTrue(started_win)
    self.assertEqual(len(win_calls), 1)
    win_kwargs = win_calls[0]["kwargs"]
    self.assertNotIn("start_new_session", win_kwargs)
    # Must combine CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW without
    # DETACHED_PROCESS (which suppresses CREATE_NO_WINDOW on Win32).
    self.assertEqual(
        win_kwargs["creationflags"],
        0x00000200 | 0x08000000,
    )
    self.assertEqual(win_kwargs["creationflags"] & 0x00000008, 0)

    posix_calls: list[dict[str, Any]] = []

    def _capture_posix(cmd: list[str], **kwargs: Any) -> mock.MagicMock:
      posix_calls.append({"cmd": list(cmd), "kwargs": dict(kwargs)})
      return mock.MagicMock()

    with (
        mock.patch.object(drainer, "_is_windows", return_value=False),
        mock.patch.object(
            drainer.subprocess, "Popen", side_effect=_capture_posix
        ),
    ):
      started_posix = drainer.ensure_drainer(self.cfg)
    self.assertTrue(started_posix)
    self.assertEqual(len(posix_calls), 1)
    posix_kwargs = posix_calls[0]["kwargs"]
    self.assertTrue(posix_kwargs.get("start_new_session"))
    self.assertNotIn("creationflags", posix_kwargs)

  def test_drain_destination_reacquires_lock_when_file_arrives_at_idle_exit(
      self,
  ) -> None:
    dest = spool.destination_dir(self.cfg)
    spool.ensure_secure_dir(dest, root_boundary=self.spool_root)

    sent_ids: list[str] = []

    class _FakeClient:
      def insert_rows(
          self,
          project: str,
          dataset: str,
          table: str,
          rows: list[dict[str, Any]],
          *,
          auto_create_table: bool = True,
      ) -> Any:
        del project, dataset, table, auto_create_table
        for row in rows:
          sent_ids.append(str(row["event_id"]))
        return bigquery_rest.InsertOutcome(kind="ok", status_code=200)

    real_write_status = spool.write_drain_status
    injected = {"done": False}

    def _inject_late_envelope_before_unlock(
        target_dir: Path, status: dict[str, Any]
    ) -> None:
      real_write_status(target_dir, status)
      if not injected["done"]:
        injected["done"] = True
        # Enqueue a new file while .drainer.lock is still held right before
        # lock release (simulating a hook whose ensure_drainer saw the lock).
        spool.enqueue_rows(self.cfg, [_sample_row("evt-late-race")])

    real_acquire = drainer.acquire_dest_lock
    lock_calls = {"count": 0}

    @contextlib.contextmanager
    def _counting_lock(target_dir: Path, *, wait_s: float = 0.0):
      lock_calls["count"] += 1
      with real_acquire(target_dir, wait_s=wait_s) as acquired:
        yield acquired

    t0 = time.monotonic()
    with (
        mock.patch.object(
            spool,
            "write_drain_status",
            side_effect=_inject_late_envelope_before_unlock,
        ),
        mock.patch.object(
            drainer, "acquire_dest_lock", side_effect=_counting_lock
        ),
    ):
      stats = drainer.drain_destination(
          dest,
          self.cfg,
          once=False,
          deadline_s=5.0,
          idle_exit_s=0.02,
          client=_FakeClient(),
      )
    elapsed_s = time.monotonic() - t0

    self.assertEqual(sent_ids, ["evt-late-race"])
    self.assertEqual(lock_calls["count"], 2)
    self.assertLess(elapsed_s, 2.0, f"Drainer wakeup took {elapsed_s:.2f}s")
    self.assertEqual(stats["outcome"], "ok")
    self.assertEqual(stats["rows_sent"], 1)
    self.assertEqual(stats["files_drained"], 1)
    self.assertEqual(stats["pending_remaining"], 0)
    self.assertEqual(spool.list_pending_files(dest), [])

  def test_drain_destination_yields_when_peer_acquires_lock_on_wakeup(
      self,
  ) -> None:
    dest = spool.destination_dir(self.cfg)
    spool.ensure_secure_dir(dest, root_boundary=self.spool_root)

    real_write_status = spool.write_drain_status
    injected = {"done": False}
    lock_attempts = {"count": 0}

    def _inject_once(target_dir: Path, status: dict[str, Any]) -> None:
      real_write_status(target_dir, status)
      if not injected["done"]:
        injected["done"] = True
        spool.enqueue_rows(self.cfg, [_sample_row("evt-peer-owned")])

    @contextlib.contextmanager
    def _fake_lock(_dest: Path, *, wait_s: float = 0.0):
      del wait_s
      lock_attempts["count"] += 1
      # Pass 0 acquires; pass 1 sees another drainer took ownership.
      yield lock_attempts["count"] == 1

    class _NeverCalledClient:
      def insert_rows(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Peer drainer owns pass 1; should not insert here")

    with (
        mock.patch.object(spool, "write_drain_status", side_effect=_inject_once),
        mock.patch.object(drainer, "acquire_dest_lock", side_effect=_fake_lock),
    ):
      stats = drainer.drain_destination(
          dest,
          self.cfg,
          once=False,
          deadline_s=5.0,
          idle_exit_s=0.02,
          client=_NeverCalledClient(),
      )

    self.assertEqual(lock_attempts["count"], 2)
    self.assertEqual(stats["outcome"], "idle")


class TestAntigravityCiWorkflowValidation(unittest.TestCase):
  """Verifies antigravity-ci.yml nested hooks[] check and macOS CI runner."""

  def _extract_schema_check_script(self, workflow_text: str) -> str:
    marker = "- name: Manifest and hooks schema sanity"
    start = workflow_text.index(marker)
    heredoc_start = workflow_text.index("<< 'EOF'\n", start) + len("<< 'EOF'\n")
    heredoc_end = workflow_text.index("\n          EOF", heredoc_start)
    return textwrap.dedent(workflow_text[heredoc_start:heredoc_end])

  def test_ci_workflow_structure_and_nested_hooks_check_can_fail(self) -> None:
    wf_path = _REPO_ROOT / ".github" / "workflows" / "antigravity-ci.yml"
    self.assertTrue(wf_path.is_file())
    text = wf_path.read_text(encoding="utf-8")

    # Apache-2.0 header and required job/check names preserved.
    header = "\n".join(text.splitlines()[:20])
    self.assertIn("Licensed under the Apache License, Version 2.0", header)
    self.assertIn(
        "name: Antigravity plugin tests (Python ${{ matrix.python-version }})",
        text,
    )
    self.assertIn('python-version: ["3.9", "3.11", "3.13", "3.15"]', text)
    self.assertIn("name: Antigravity plugin tests (macOS)", text)
    self.assertIn("runs-on: macos-latest", text)

    script = self._extract_schema_check_script(text)

    # 1. Valid repo passes and checks all 6 hook commands (including nested).
    ok_proc = subprocess.run(
        [sys.executable, "-B", "-"],
        cwd=str(_REPO_ROOT),
        input=script,
        text=True,
        capture_output=True,
        check=False,
    )
    self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
    self.assertIn("(6 commands)", ok_proc.stdout)

    # 2. Mutated nested and lifecycle hooks.json payloads MUST fail!
    def _mutate_nested_cmd(doc: dict[str, Any], event_name: str, cmd: str) -> None:
      doc["bigquery-agent-analytics"][event_name][0]["hooks"][0]["command"] = cmd

    def _mutate_nested_field(
        doc: dict[str, Any], event_name: str, key: str, value: Any
    ) -> None:
      doc["bigquery-agent-analytics"][event_name][0]["hooks"][0][key] = value

    def _mutate_unknown_event(doc: dict[str, Any]) -> None:
      doc["bigquery-agent-analytics"]["Stopp"] = [
          {
              "type": "command",
              "command": "python3 ./scripts/hook_entrypoint.py Stopp",
              "timeout": 5,
          }
      ]

    def _mutate_nested_on_lifecycle(doc: dict[str, Any]) -> None:
      doc["bigquery-agent-analytics"]["Stop"] = [
          {
              "matcher": "*",
              "hooks": [
                  {
                      "type": "command",
                      "command": "python3 ./scripts/hook_entrypoint.py Stop",
                      "timeout": 5,
                  }
              ],
          }
      ]

    broken_cases = [
        (
            "missing_nested_script",
            lambda d: _mutate_nested_cmd(
                d, "PreToolUse", "python3 ./scripts/nonexistent.py PreToolUse"
            ),
        ),
        (
            "wrong_nested_event",
            lambda d: _mutate_nested_cmd(
                d, "PostToolUse", "python3 ./scripts/hook_entrypoint.py PreToolUse"
            ),
        ),
        (
            "plugin_root_in_nested",
            lambda d: _mutate_nested_cmd(
                d,
                "PreToolUse",
                "python3 $PLUGIN_ROOT/scripts/hook_entrypoint.py PreToolUse",
            ),
        ),
        (
            "bad_type_prompt",
            lambda d: _mutate_nested_field(d, "PreToolUse", "type", "prompt"),
        ),
        (
            "bad_timeout_str",
            lambda d: _mutate_nested_field(d, "PostToolUse", "timeout", "abc"),
        ),
        (
            "bad_timeout_bool",
            lambda d: _mutate_nested_field(d, "PreToolUse", "timeout", True),
        ),
        (
            "bad_timeout_zero",
            lambda d: _mutate_nested_field(d, "PostToolUse", "timeout", 0),
        ),
        ("unknown_event_stopp", _mutate_unknown_event),
        ("nested_hooks_on_lifecycle_stop", _mutate_nested_on_lifecycle),
    ]
    with tempfile.TemporaryDirectory() as tmp:
      for label, mutator in broken_cases:
        with self.subTest(case=label):
          fake_root = Path(tmp) / label
          fake_plugin = fake_root / "plugins" / "antigravity"
          (fake_plugin / "scripts").mkdir(parents=True)
          (fake_plugin / "assets").mkdir(parents=True)
          shutil.copy2(_PLUGIN_DIR / "plugin.json", fake_plugin / "plugin.json")
          shutil.copy2(
              _PLUGIN_DIR / "assets" / "logo.svg",
              fake_plugin / "assets" / "logo.svg",
          )
          shutil.copy2(
              _SCRIPTS_DIR / "hook_entrypoint.py",
              fake_plugin / "scripts" / "hook_entrypoint.py",
          )
          hooks_doc = json.loads(
              (_PLUGIN_DIR / "hooks.json").read_text(encoding="utf-8")
          )
          mutator(hooks_doc)
          (fake_plugin / "hooks.json").write_text(
              json.dumps(hooks_doc, indent=2), encoding="utf-8"
          )

          bad_proc = subprocess.run(
              [sys.executable, "-B", "-"],
              cwd=str(fake_root),
              input=script,
              text=True,
              capture_output=True,
              check=False,
          )
          self.assertNotEqual(
              bad_proc.returncode,
              0,
              f"Expected CI hook schema check to fail on {label}",
          )


if __name__ == "__main__":
  unittest.main()
