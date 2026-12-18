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

    # Explicit empty tool_calls list, errored PLANNER_RESPONSE, and malformed
    # token fields (which abort _convert_step via _safe_int) must all clear.
    for extra in (
        {"tool_calls": []},
        {"status": "ERROR", "error": "boom"},
        {"input_tokens": "not-an-int", "tool_calls": [{"name": "run_command"}]},
    ):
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

  def test_extract_tool_exit_code_command_sole_line_and_unresolved_gate(
      self,
  ) -> None:
    # A resolved command tool on a GENERIC step whose content is ONLY the exit
    # status footer ("Command exited with code 2.") MUST be recognized so quiet
    # failing commands are recorded as ERROR with exit_code=2.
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
                {
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": "Command exited with code 2.\n",
                },
                tool_name=cmd_tool,
            ),
            2,
        )

    # Row-level check: planner run_command followed by a GENERIC step whose
    # content is only "Command exited with code 2." -> ERROR and exit_code=2.
    quiet_fail_rows = transcript.steps_to_rows(
        [
            {
                "step_index": 0,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Running command.",
                "tool_calls": [
                    {"name": "run_command", "args": {"CommandLine": "exit 2"}}
                ],
            },
            {
                "step_index": 1,
                "type": "GENERIC",
                "status": "DONE",
                "content": "Command exited with code 2.",
            },
        ],
        self.cfg,
        "conv-quiet-fail",
    )
    qf_tools = [r for r in quiet_fail_rows if r["event_type"] == "TOOL_COMPLETED"]
    self.assertEqual(len(qf_tools), 1)
    self.assertEqual(qf_tools[0]["status"], "ERROR")
    self.assertEqual(qf_tools[0]["error_message"], "Command exited with code 2")
    self.assertEqual(json.loads(qf_tools[0]["attributes"])["exit_code"], 2)
    self.assertEqual(json.loads(qf_tools[0]["content"])["exit_code"], 2)

    # Unresolved ("", "generic") and non-command ("read_file", "view_file")
    # GENERIC steps with sole-line "Command exited with code 2." stay OK.
    for non_cmd in ("", "generic", "read_file", "view_file"):
      with self.subTest(non_cmd=non_cmd):
        self.assertIsNone(
            transcript.extract_tool_exit_code(
                {
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": "Command exited with code 2.",
                },
                tool_name=non_cmd,
            )
        )
    unresolved_rows = transcript.steps_to_rows(
        [
            {
                "step_index": 1,
                "type": "GENERIC",
                "status": "DONE",
                "content": "Command exited with code 2.",
            },
        ],
        self.cfg,
        "conv-unresolved-generic",
    )
    unres_tools = [
        r for r in unresolved_rows if r["event_type"] == "TOOL_COMPLETED"
    ]
    self.assertEqual(len(unres_tools), 1)
    self.assertEqual(unres_tools[0]["status"], "OK")
    self.assertNotIn("exit_code", json.loads(unres_tools[0]["attributes"]))
    self.assertNotIn("exit_code", json.loads(unres_tools[0]["content"]))

    # Ambiguous multi-line GENERIC content starting with an exit line and no
    # runtime timestamp header or body marker still returns None.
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
    result = transcript.extract_user_request_text(unclosed)
    self.assertEqual(result, unclosed)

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

  @contextlib.contextmanager
  def _patch_temp_root(self, tmp_root: Path):
    with (
        mock.patch.dict(
            os.environ,
            {
                "TMPDIR": str(tmp_root),
                "TEMP": str(tmp_root),
                "TMP": str(tmp_root),
            },
            clear=False,
        ),
        mock.patch.object(
            spool.tempfile, "gettempdir", return_value=str(tmp_root)
        ),
    ):
      yield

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

    with self._patch_temp_root(shared_tmp):
      for dry_run in (False, True):
        with self.subTest(dry_run=dry_run):
          cfg = _StubConfig(spool_dir=str(spool_root), dry_run=dry_run)
          dest = spool.destination_dir(cfg)
          ok_pre, msg_pre = spool.check_dir_security(dest)
          self.assertTrue(ok_pre, msg_pre)
          self.assertEqual(msg_pre, "ok (not yet created)")

          written = spool.enqueue_rows(cfg, [_sample_row(f"evt-{dry_run}")])
          self.assertEqual(len(written), 1)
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
          self.assertEqual(msg, "ok (0700)")

  def test_rejects_symlink_plugin_base_dir(self) -> None:
    if not hasattr(os, "symlink"):
      self.skipTest("symlinks unavailable")
    real_dir = self.root / "real_dir"
    real_dir.mkdir(mode=0o700)
    uid = spool._euid()
    uid_suffix = uid if uid is not None else 0
    sym_base = self.root / f"bqaa-antigravity-{uid_suffix}"
    try:
      os.symlink(real_dir, sym_base)
    except OSError as exc:
      if os.name != "nt" or getattr(exc, "winerror", None) != 1314:
        raise
      self.skipTest(f"symlink privilege unavailable: {exc}")

    with self._patch_temp_root(self.root):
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

        with self._patch_temp_root(parent):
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
          self.assertEqual(msg_after, "ok (0700)")

  def test_rejects_world_writable_plugin_base_and_custom_spool_dirs(
      self,
  ) -> None:
    if os.name != "posix":
      self.skipTest("POSIX permissions check only")

    uid = spool._euid()
    uid_suffix = uid if uid is not None else 0
    base_dir = self.root / f"bqaa-antigravity-{uid_suffix}"
    base_dir.mkdir()
    os.chmod(base_dir, 0o777)

    with self._patch_temp_root(self.root):
      cfg = _StubConfig(spool_dir=str(base_dir / "spool"))
      with self.assertRaises(spool.SpoolSecurityError) as ctx:
        spool.enqueue_rows(cfg, [_sample_row("evt-ww-base")])
      self.assertIn("chmod 700", str(ctx.exception))
      self.assertIn(str(base_dir), str(ctx.exception))
      # Refused without silently chmodding the world-writable base dir.
      self.assertEqual(stat.S_IMODE(os.lstat(base_dir).st_mode), 0o777)
      ok, _ = spool.check_dir_security(spool.destination_dir(cfg))
      self.assertFalse(ok)

      # Tighten base_dir to 0700, make spool child world-writable (0777) -> refused.
      os.chmod(base_dir, 0o700)
      spool_dir = base_dir / "spool"
      spool_dir.mkdir()
      os.chmod(spool_dir, 0o777)
      with self.assertRaises(spool.SpoolSecurityError) as ctx2:
        spool.enqueue_rows(cfg, [_sample_row("evt-ww-spool")])
      self.assertIn("chmod 700", str(ctx2.exception))
      self.assertEqual(stat.S_IMODE(os.lstat(spool_dir).st_mode), 0o777)
      ok2, _ = spool.check_dir_security(spool.destination_dir(cfg))
      self.assertFalse(ok2)

    # Custom spool_dir outside plugin base with 0777 is also refused with hint,
    # and check_dir_security(..., root_boundary=...) catches it even before
    # dest-<hash> exists (matching enqueue_rows).
    custom_spool = self.root / "custom_ww_spool"
    custom_spool.mkdir()
    os.chmod(custom_spool, 0o777)
    custom_cfg = _StubConfig(spool_dir=str(custom_spool))
    custom_dest_uncreated = spool.destination_dir(custom_cfg)
    self.assertFalse(custom_dest_uncreated.exists())
    ok_ww_custom, msg_ww_custom = spool.check_dir_security(
        custom_dest_uncreated, root_boundary=custom_spool
    )
    self.assertFalse(ok_ww_custom, msg_ww_custom)
    self.assertIn(str(custom_spool), msg_ww_custom)
    with self.assertRaises(spool.SpoolSecurityError) as ctx3:
      spool.enqueue_rows(custom_cfg, [_sample_row("evt-ww-custom")])
    self.assertIn("chmod 700", str(ctx3.exception))
    self.assertIn(str(custom_spool), str(ctx3.exception))
    self.assertEqual(stat.S_IMODE(os.lstat(custom_spool).st_mode), 0o777)

    # Symlink custom spool_dir is also caught by check_dir_security with
    # root_boundary even when dest-<hash> does not exist yet.
    sym_target = self.root / "sym_custom_target"
    sym_target.mkdir(mode=0o700)
    sym_custom_spool = self.root / "sym_custom_spool"
    os.symlink(sym_target, sym_custom_spool)
    sym_custom_cfg = _StubConfig(spool_dir=str(sym_custom_spool))
    ok_sym_custom, msg_sym_custom = spool.check_dir_security(
        spool.destination_dir(sym_custom_cfg), root_boundary=sym_custom_spool
    )
    self.assertFalse(ok_sym_custom, msg_sym_custom)
    self.assertIn(str(sym_custom_spool), msg_sym_custom)

    # Intermediate dry-run/ directory under a 0700 custom spool_dir is also
    # audited when root_boundary is supplied.
    os.chmod(custom_spool, 0o700)
    dry_run_dir = custom_spool / spool.DRY_RUN_DIRNAME
    dry_run_dir.mkdir()
    os.chmod(dry_run_dir, 0o777)
    dry_cfg = _StubConfig(spool_dir=str(custom_spool), dry_run=True)
    ok_dry, msg_dry = spool.check_dir_security(
        spool.destination_dir(dry_cfg), root_boundary=custom_spool
    )
    self.assertFalse(ok_dry, msg_dry)
    self.assertIn(str(dry_run_dir), msg_dry)
    os.chmod(dry_run_dir, 0o700)
    ok_dry_clean, msg_dry_clean = spool.check_dir_security(
        spool.destination_dir(dry_cfg), root_boundary=custom_spool
    )
    self.assertTrue(ok_dry_clean, msg_dry_clean)
    self.assertEqual(msg_dry_clean, "ok (not yet created)")

    # Target directory itself (seg == path) with 0777 is refused directly.
    custom_dest = spool.destination_dir(custom_cfg)
    custom_dest.mkdir()
    os.chmod(custom_dest, 0o777)
    with self.assertRaises(spool.SpoolSecurityError) as ctx4:
      spool.ensure_secure_dir(custom_dest, root_boundary=custom_dest)
    self.assertIn("chmod 700", str(ctx4.exception))
    self.assertIn(str(custom_dest), str(ctx4.exception))
    self.assertEqual(stat.S_IMODE(os.lstat(custom_dest).st_mode), 0o777)

  def test_doctor_flags_world_writable_uncreated_custom_dry_run_parent(
      self,
  ) -> None:
    if os.name != "posix":
      self.skipTest("POSIX permissions check only")

    import argparse  # noqa: PLC0415
    import io  # noqa: PLC0415
    import bqaa_agy  # noqa: PLC0415

    ws = self.root / "doctor_ws"
    ws.mkdir()
    custom_spool = self.root / "doctor_custom_spool"
    custom_spool.mkdir()
    os.chmod(custom_spool, 0o700)
    dry_run_dir = custom_spool / spool.DRY_RUN_DIRNAME
    dry_run_dir.mkdir()
    os.chmod(dry_run_dir, 0o777)

    cfg_path = self.root / "doctor_config.json"
    cfg_path.write_text(
        json.dumps({
            "defaults": {
                "enabled": False,
                "dry_run": True,
                "spool_dir": str(custom_spool),
            }
        }),
        encoding="utf-8",
    )
    os.chmod(cfg_path, 0o600)

    args = argparse.Namespace(
        workspace=str(ws),
        config=str(cfg_path),
        plugin_root=str(_PLUGIN_DIR),
        live=False,
        json=True,
    )
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
      rc = bqaa_agy._cmd_doctor(args)
    self.assertEqual(rc, 1)
    report = json.loads(buf.getvalue())
    spool_check = next(
        c for c in report["checks"] if c["name"] == "spool_permissions"
    )
    self.assertFalse(spool_check["ok"])
    self.assertIn(str(dry_run_dir), spool_check["detail"])

  def test_unrelated_or_nested_bqaa_antigravity_dirs_not_treated_as_plugin_base(
      self,
  ) -> None:
    if os.name != "posix":
      self.skipTest("POSIX permissions check only")

    uid = spool._euid()
    uid_suffix = uid if uid is not None else 0
    # 1. Non-numeric worktree/repo parent (bqaa-antigravity-dev)
    # 2. Numeric parent at arbitrary depth (projects/bqaa-antigravity-<uid>)
    # 3. Foreign-UID name directly under temp root (bqaa-antigravity-<uid+1>)
    # None of these may be treated as the OS temp plugin base directory.
    real_tmp = self.root / "os_tmp"
    real_tmp.mkdir(mode=0o755)
    nested_parent = self.root / "projects" / f"bqaa-antigravity-{uid_suffix}"
    foreign_name_parent = real_tmp / f"bqaa-antigravity-{uid_suffix + 1}"
    dev_parent = self.root / "bqaa-antigravity-dev"

    with self._patch_temp_root(real_tmp):
      for label, parent_dir in (
          ("non_numeric", dev_parent),
          ("arbitrary_depth_same_uid", nested_parent),
          ("temp_root_different_uid", foreign_name_parent),
      ):
        with self.subTest(case=label):
          parent_dir.mkdir(parents=True)
          os.chmod(parent_dir, 0o755)
          custom_spool = parent_dir / "custom_spool"
          cfg = _StubConfig(spool_dir=str(custom_spool))
          self.assertIsNone(
              spool._find_plugin_base_dir(spool.destination_dir(cfg))
          )
          written = spool.enqueue_rows(cfg, [_sample_row(f"evt-{label}")])
          self.assertEqual(len(written), 1)
          # Unrelated ancestor permissions are untouched; spool/dest are 0700.
          self.assertEqual(stat.S_IMODE(os.lstat(parent_dir).st_mode), 0o755)
          self.assertEqual(stat.S_IMODE(os.lstat(custom_spool).st_mode), 0o700)
          ok, msg = spool.check_dir_security(spool.destination_dir(cfg))
          self.assertTrue(ok, msg)

      # Symlinked temp root alias (like macOS /var -> /private/var) DOES match.
      alias_tmp = self.root / "var_tmp_alias"
      os.symlink(real_tmp, alias_tmp)
      with self._patch_temp_root(alias_tmp):
        raw_path = alias_tmp / f"bqaa-antigravity-{uid_suffix}" / "spool" / "dest-x"
        resolved_path = real_tmp / f"bqaa-antigravity-{uid_suffix}" / "spool" / "dest-x"
        self.assertEqual(
            spool._find_plugin_base_dir(raw_path),
            alias_tmp / f"bqaa-antigravity-{uid_suffix}",
        )
        self.assertEqual(
            spool._find_plugin_base_dir(resolved_path),
            real_tmp / f"bqaa-antigravity-{uid_suffix}",
        )

  def test_check_dir_security_reports_not_yet_created_when_only_parent_exists(
      self,
  ) -> None:
    if os.name != "posix":
      self.skipTest("POSIX permissions check only")
    uid = spool._euid()
    uid_suffix = uid if uid is not None else 0
    base_dir = self.root / f"bqaa-antigravity-{uid_suffix}"
    base_dir.mkdir(mode=0o700)
    os.chmod(base_dir, 0o700)
    dest = base_dir / "spool" / "dest-not-created"

    with self._patch_temp_root(self.root):
      ok, msg = spool.check_dir_security(dest)
      self.assertTrue(ok, msg)
      self.assertEqual(msg, "ok (not yet created)")

    # Whitespace-only TMPDIR falls back to tempfile.gettempdir(), and ~ expands.
    with (
        mock.patch.dict(
            os.environ, {"TMPDIR": "   ", "TEMP": "", "TMP": ""}, clear=False
        ),
        mock.patch.object(
            spool.tempfile, "gettempdir", return_value=str(self.root)
        ),
    ):
      self.assertEqual(
          spool._spool_root(_StubConfig(spool_dir="")),
          self.root / f"bqaa-antigravity-{uid_suffix}" / "spool",
      )
    with mock.patch.dict(
        os.environ,
        {
            "TMPDIR": " ~/bqaa_tmp_test ",
            "HOME": str(self.root),
            "USERPROFILE": str(self.root),
        },
        clear=False,
    ):
      self.assertEqual(
          spool._spool_root(_StubConfig(spool_dir="")),
          self.root / "bqaa_tmp_test" / f"bqaa-antigravity-{uid_suffix}" / "spool",
      )

  def test_rejects_wrong_uid_on_plugin_base_dir(self) -> None:
    if os.name != "posix":
      self.skipTest("POSIX UID ownership check only")

    real_euid = os.geteuid()
    base_dir = self.root / f"bqaa-antigravity-{real_euid}"
    base_dir.mkdir(mode=0o700)
    os.chmod(base_dir, 0o700)
    dest = base_dir / "spool" / "dest-abc"

    real_lstat = os.lstat

    def _lstat_foreign_base(p: Any, *args: Any, **kwargs: Any) -> Any:
      st = real_lstat(p, *args, **kwargs)
      if Path(p) == base_dir:
        return os.stat_result(
            (
                st.st_mode,
                st.st_ino,
                st.st_dev,
                st.st_nlink,
                real_euid + 1,
                st.st_gid,
                st.st_size,
                st.st_atime,
                st.st_mtime,
                st.st_ctime,
            )
        )
      return st

    with (
        self._patch_temp_root(self.root),
        mock.patch.object(spool.os, "lstat", side_effect=_lstat_foreign_base),
    ):
      with self.assertRaises(spool.SpoolSecurityError) as ctx:
        spool.ensure_secure_dir(dest, root_boundary=dest)
      self.assertIn(str(base_dir), str(ctx.exception))
      self.assertIn(str(real_euid + 1), str(ctx.exception))
      ok, msg = spool.check_dir_security(dest)
      self.assertFalse(ok)
      self.assertIn(str(base_dir), msg)

  def test_custom_spool_enqueue_skips_and_tolerates_failing_tempdir(self) -> None:
    custom_spool = self.root / "explicit_custom_spool"
    cfg = _StubConfig(spool_dir=str(custom_spool))
    row = {"event_id": "evt-custom-no-tmp", "event_type": "LLM_RESPONSE"}

    with mock.patch.object(
        spool.tempfile,
        "gettempdir",
        side_effect=FileNotFoundError("No usable temporary directory found"),
    ) as mock_gettempdir:
      written = spool.enqueue_rows(cfg, [row])
      self.assertEqual(len(written), 1)
      self.assertTrue(written[0].exists())
      self.assertEqual(mock_gettempdir.call_count, 0)

    # Even when a custom spool sits under a matching per-UID directory name,
    # a failing tempfile.gettempdir() MUST NOT break enqueue.
    uid = spool._euid()
    uid_suffix = uid if uid is not None else 0
    nested_spool = self.root / f"bqaa-antigravity-{uid_suffix}" / "custom_spool"
    cfg_nested = _StubConfig(spool_dir=str(nested_spool))
    with mock.patch.object(
        spool.tempfile,
        "gettempdir",
        side_effect=FileNotFoundError("No usable temporary directory found"),
    ):
      written_nested = spool.enqueue_rows(cfg_nested, [row])
      self.assertEqual(len(written_nested), 1)
      self.assertTrue(written_nested[0].exists())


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
    self.assertNotIn("start_new_session", win_kwargs.keys())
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
    self.assertNotIn("creationflags", posix_kwargs.keys())

  def test_drain_destination_reacquires_lock_when_file_arrives_at_idle_exit(
      self,
  ) -> None:
    if drainer.fcntl is None:
      self.skipTest("requires POSIX fcntl file locking")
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
          partition_expiration_days: int | None = None,
      ) -> Any:
        del project, dataset, table, auto_create_table, partition_expiration_days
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

    self.assertEqual(sent_ids, ["evt-late-race"])
    self.assertEqual(lock_calls["count"], 2)
    self.assertEqual(stats["outcome"], "ok")
    self.assertEqual(stats["rows_sent"], 1)
    self.assertEqual(stats["files_drained"], 1)
    self.assertEqual(stats["pending_remaining"], 0)
    self.assertEqual(spool.list_pending_files(dest), [])

  def test_drain_destination_yields_when_peer_acquires_lock_on_wakeup(
      self,
  ) -> None:
    if drainer.fcntl is None:
      self.skipTest("requires POSIX fcntl file locking")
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
    self.assertEqual(stats["pending_remaining"], 1)

  def test_drain_destination_skips_wakeup_pass_when_fcntl_unavailable(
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
        spool.enqueue_rows(self.cfg, [_sample_row("evt-no-fcntl")])

    @contextlib.contextmanager
    def _counting_lock(_dest: Path, *, wait_s: float = 0.0):
      del wait_s
      lock_attempts["count"] += 1
      yield True

    class _NeverCalledClient:
      def insert_rows(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Should not run extra pass when fcntl is None")

    with (
        mock.patch.object(drainer, "fcntl", None),
        mock.patch.object(spool, "write_drain_status", side_effect=_inject_once),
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
          client=_NeverCalledClient(),
      )

    self.assertEqual(lock_attempts["count"], 1)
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
    macos_runs_on_re = re.compile(
        r"(?ms)^  test-macos:\n(?:[ \t]+[^\n]*\n)*?[ \t]+runs-on:[ \t]+macos-15[ \t]*(?:#.*)?$"
    )
    self.assertRegex(text, macos_runs_on_re)
    # Exact runner pin check must reject suffixed runners such as macos-15-intel.
    self.assertIsNone(
        macos_runs_on_re.search(
            text.replace("runs-on: macos-15", "runs-on: macos-15-intel")
        )
    )

    script = self._extract_schema_check_script(text)

    # 1. Valid repo passes and validates at least 6 hook commands (incl. nested).
    ok_proc = subprocess.run(
        [sys.executable, "-B", "-"],
        cwd=str(_REPO_ROOT),
        input=script,
        text=True,
        capture_output=True,
        check=False,
    )
    self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
    count_m = re.search(r"\((\d+) commands\)", ok_proc.stdout)
    self.assertIsNotNone(count_m, ok_proc.stdout)
    self.assertGreaterEqual(int(count_m.group(1)), 6)

    def _run_with_hooks_text(label: str, hooks_text: str) -> subprocess.CompletedProcess[str]:
      with tempfile.TemporaryDirectory() as tmp:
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
        (fake_plugin / "hooks.json").write_text(hooks_text, encoding="utf-8")
        return subprocess.run(
            [sys.executable, "-B", "-"],
            cwd=str(fake_root),
            input=script,
            text=True,
            capture_output=True,
            check=False,
        )

    base_hooks = json.loads(
        (_PLUGIN_DIR / "hooks.json").read_text(encoding="utf-8")
    )

    # 2. Valid multi-group union and optional boolean "enabled" key MUST pass.
    enabled_doc = json.loads(json.dumps(base_hooks))
    enabled_doc["bigquery-agent-analytics"]["enabled"] = True
    proc_enabled = _run_with_hooks_text(
        "boolean_enabled_true", json.dumps(enabled_doc, indent=2)
    )
    self.assertEqual(
        proc_enabled.returncode, 0, proc_enabled.stdout + proc_enabled.stderr
    )

    orig_group = base_hooks["bigquery-agent-analytics"]
    split_doc = {
        "lifecycle-group": {
            "enabled": True,
            "SessionStart": orig_group["SessionStart"],
            "PreInvocation": orig_group["PreInvocation"],
            "PostInvocation": orig_group["PostInvocation"],
            "Stop": orig_group["Stop"],
        },
        "tool-group": {
            "PreToolUse": orig_group["PreToolUse"],
            "PostToolUse": orig_group["PostToolUse"],
        },
        "disabled-extra-group": {
            "enabled": False,
            "SessionEnd": [
                {
                    "type": "command",
                    "command": "python3 ./scripts/hook_entrypoint.py SessionEnd",
                    "timeout": 5,
                }
            ],
        },
    }
    proc_split = _run_with_hooks_text(
        "multi_group_union", json.dumps(split_doc, indent=2)
    )
    self.assertEqual(
        proc_split.returncode, 0, proc_split.stdout + proc_split.stderr
    )

    # 3. Mutated nested, lifecycle, enabled, and non-finite timeout payloads MUST fail!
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

    def _mutate_non_bool_enabled(doc: dict[str, Any]) -> None:
      doc["bigquery-agent-analytics"]["enabled"] = "true"

    def _mutate_disabled_required_group(doc: dict[str, Any]) -> None:
      doc["bigquery-agent-analytics"]["enabled"] = False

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
        ("non_bool_enabled", _mutate_non_bool_enabled),
        ("disabled_required_group", _mutate_disabled_required_group),
    ]
    for label, mutator in broken_cases:
      with self.subTest(case=label):
        hooks_doc = json.loads(json.dumps(base_hooks))
        mutator(hooks_doc)
        bad_proc = _run_with_hooks_text(label, json.dumps(hooks_doc, indent=2))
        self.assertNotEqual(
            bad_proc.returncode,
            0,
            f"Expected CI hook schema check to fail on {label}",
        )

    # Raw JSON NaN / Infinity / -Infinity timeouts must also fail.
    for bad_token in ("NaN", "Infinity", "-Infinity"):
      with self.subTest(case=f"non_finite_timeout_{bad_token}"):
        hooks_doc = json.loads(json.dumps(base_hooks))
        hooks_doc["bigquery-agent-analytics"]["PreToolUse"][0]["hooks"][0][
            "timeout"
        ] = "__NON_FINITE_SENTINEL__"
        raw_text = json.dumps(hooks_doc, indent=2).replace(
            '"__NON_FINITE_SENTINEL__"', bad_token
        )
        bad_proc = _run_with_hooks_text(f"timeout_{bad_token}", raw_text)
        self.assertNotEqual(
            bad_proc.returncode,
            0,
            f"Expected CI hook schema check to reject {bad_token} timeout",
        )


if __name__ == "__main__":
  unittest.main()
