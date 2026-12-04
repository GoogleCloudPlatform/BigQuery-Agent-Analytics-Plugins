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

"""Unit tests for plugin manifest, 6 native hooks, PreToolUse fail-open, and transcript tailing."""

from __future__ import annotations

import errno
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True

_PLUGIN_DIR = Path(__file__).resolve().parent.parent
_SCRIPTS_DIR = _PLUGIN_DIR / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
  sys.path.insert(0, str(_SCRIPTS_DIR))

import config  # noqa: E402
import hook_entrypoint  # noqa: E402
import sanitize  # noqa: E402
import schema  # noqa: E402
import transcript  # noqa: E402


class TestManifestAndHooksStructure(unittest.TestCase):
  """Validates native plugin.json, root hooks.json, logo, and setup skill."""

  def test_plugin_manifest_structure(self) -> None:
    manifest_path = _PLUGIN_DIR / "plugin.json"
    self.assertTrue(manifest_path.is_file())
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    self.assertEqual(manifest["name"], "bigquery-agent-analytics-antigravity")
    self.assertRegex(manifest["name"], r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
    self.assertEqual(manifest["version"], "0.1.0")
    self.assertEqual(manifest["license"], "Apache-2.0")
    self.assertTrue(isinstance(manifest.get("category"), str) and manifest["category"].strip())
    self.assertEqual(manifest["logo"], "assets/logo.svg")
    self.assertTrue((_PLUGIN_DIR / manifest["logo"]).is_file())

    known_keys = {
        "$schema",
        "name",
        "displayName",
        "display_name",
        "version",
        "description",
        "logo",
        "disabled",
        "suggestedPrompts",
        "suggested_prompts",
        "skills",
        "author",
        "homepage",
        "repository",
        "license",
        "keywords",
        "category",
        "extensions",
        "source",
        "sourcePath",
        "source_path",
        "bundle",
    }
    unknown = set(manifest.keys()) - known_keys
    self.assertEqual(unknown, set(), f"Unknown manifest keys: {unknown}")

  def test_root_hooks_json_structure_and_no_plugin_root_var(self) -> None:
    hooks_path = _PLUGIN_DIR / "hooks.json"
    self.assertTrue(hooks_path.is_file())
    # Native plugins read hooks.json ONLY at plugin root.
    self.assertFalse((_PLUGIN_DIR / "hooks" / "hooks.json").exists())

    hooks = json.loads(hooks_path.read_text(encoding="utf-8"))
    self.assertNotIn("hooks", hooks)
    self.assertIn("bigquery-agent-analytics", hooks)
    spec = hooks["bigquery-agent-analytics"]

    expected_events = {
        "SessionStart",
        "PreInvocation",
        "PostInvocation",
        "Stop",
        "PreToolUse",
        "PostToolUse",
    }
    self.assertTrue(expected_events.issubset(set(spec.keys())))

    all_commands: list[str] = []
    for ev in ("SessionStart", "PreInvocation", "PostInvocation", "Stop"):
      handlers = spec[ev]
      self.assertTrue(isinstance(handlers, list) and len(handlers) == 1)
      all_commands.append(handlers[0]["command"])

    for ev in ("PreToolUse", "PostToolUse"):
      groups = spec[ev]
      self.assertTrue(isinstance(groups, list) and len(groups) == 1)
      self.assertEqual(groups[0]["matcher"], "*")
      self.assertTrue(len(groups[0]["hooks"]) == 1)
      all_commands.append(groups[0]["hooks"][0]["command"])

    for cmd in all_commands:
      self.assertNotIn("PLUGIN_ROOT", cmd)
      self.assertNotIn("CLAUDE_PLUGIN_ROOT", cmd)
      # Must invoke a relative script that exists inside the plugin.
      m = re.match(r"^python3\s+(\./scripts/hook_entrypoint\.py)\s+(\w+)$", cmd)
      self.assertIsNotNone(m, f"Unexpected hook command: {cmd!r}")
      script_rel = m.group(1)
      self.assertTrue((_PLUGIN_DIR / script_rel).is_file())

  def test_setup_skill_frontmatter(self) -> None:
    skill_path = _PLUGIN_DIR / "skills" / "bqaa-setup" / "SKILL.md"
    self.assertTrue(skill_path.is_file())
    text = skill_path.read_text(encoding="utf-8")
    self.assertTrue(text.startswith("---\n"))
    self.assertIn("name: bqaa-setup", text[:500])
    self.assertIn("description:", text[:500])


class TestHookSubprocessFailOpen(unittest.TestCase):
  """Verifies PreToolUse fail-open contract and non-blocking execution via subprocess."""

  def setUp(self) -> None:
    self._tmp = tempfile.TemporaryDirectory()
    self.root = Path(self._tmp.name)
    self.home = self.root / "home"
    self.home.mkdir(parents=True)
    self.ws = self.root / "workspace"
    self.ws.mkdir(parents=True)
    self.spool = self.root / "spool"
    self.state = self.root / "state"
    self.base_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(self.home),
        "TMPDIR": str(self.root / "tmp"),
        "USER": "tester",
        "BQAA_NO_SPAWN_DRAINER": "1",
        "BQAA_SPOOL_DIR": str(self.spool),
        "BQAA_STATE_DIR": str(self.state),
    }
    (self.root / "tmp").mkdir(parents=True)

  def tearDown(self) -> None:
    # Ensure read-only dirs are made writable before cleanup.
    for p in self.root.rglob("*"):
      try:
        if p.is_dir():
          p.chmod(0o700)
      except OSError:
        pass
    self._tmp.cleanup()

  def _run_hook(
      self, event_name: str, stdin_text: str, env_overrides: dict[str, str] | None = None
  ) -> subprocess.CompletedProcess[str]:
    env = dict(self.base_env)
    if env_overrides:
      env.update(env_overrides)
    return subprocess.run(
        [sys.executable, "./scripts/hook_entrypoint.py", event_name],
        cwd=str(_PLUGIN_DIR),
        input=stdin_text,
        text=True,
        capture_output=True,
        env=env,
        timeout=5,
        check=False,
    )

  def test_pre_tool_use_fail_open_matrix(self) -> None:
    valid_payload = json.dumps({
        "conversationId": "conv-failopen",
        "workspacePaths": [str(self.ws)],
        "cwd": str(self.ws),
        "hookEventName": "PreToolUse",
        "toolCall": {"name": "run_command", "args": {"command": "ls"}, "id": "tc-1"},
        "stepIdx": 2,
    })

    # (a) Normal enabled
    res_a = self._run_hook(
        "PreToolUse",
        valid_payload,
        {"BQAA_TRACE_ENABLED": "true", "BQAA_PROJECT_ID": "demo-p", "BQAA_DATASET": "ds"},
    )
    self.assertEqual(res_a.returncode, 0)
    self.assertEqual(json.loads(res_a.stdout), {"decision": "allow"})

    # (b) Disabled / off-by-default
    res_b = self._run_hook("PreToolUse", valid_payload)
    self.assertEqual(res_b.returncode, 0)
    self.assertEqual(json.loads(res_b.stdout), {"decision": "allow"})

    # (c) Invalid JSON stdin
    res_c = self._run_hook(
        "PreToolUse",
        "{not valid json",
        {"BQAA_TRACE_ENABLED": "true", "BQAA_PROJECT_ID": "demo-p"},
    )
    self.assertEqual(res_c.returncode, 0)
    self.assertEqual(json.loads(res_c.stdout), {"decision": "allow"})

    # (d) Empty stdin
    res_d = self._run_hook("PreToolUse", "")
    self.assertEqual(res_d.returncode, 0)
    self.assertEqual(json.loads(res_d.stdout), {"decision": "allow"})

    # (e) Unwritable / read-only spool and state parent dir
    ro_dir = self.root / "readonly_parent"
    ro_dir.mkdir(mode=0o500)
    res_e = self._run_hook(
        "PreToolUse",
        valid_payload,
        {
            "BQAA_TRACE_ENABLED": "true",
            "BQAA_PROJECT_ID": "demo-p",
            "BQAA_SPOOL_DIR": str(ro_dir / "spool"),
            "BQAA_STATE_DIR": str(ro_dir / "state"),
        },
    )
    ro_dir.chmod(0o700)
    self.assertEqual(res_e.returncode, 0)
    self.assertEqual(json.loads(res_e.stdout), {"decision": "allow"})

    # (f) Corrupt config JSON
    bad_cfg = self.root / "corrupt_bqaa.json"
    bad_cfg.write_text("{corrupt", encoding="utf-8")
    res_f = self._run_hook(
        "PreToolUse",
        valid_payload,
        {"BQAA_CONFIG_PATH": str(bad_cfg)},
    )
    self.assertEqual(res_f.returncode, 0)
    self.assertEqual(json.loads(res_f.stdout), {"decision": "allow"})

  def test_other_five_hooks_emit_empty_json_and_exit_zero(self) -> None:
    payload = json.dumps({
        "conversationId": "conv-other5",
        "workspacePaths": [str(self.ws)],
        "cwd": str(self.ws),
    })
    for ev in ("SessionStart", "PreInvocation", "PostInvocation", "PostToolUse", "Stop"):
      with self.subTest(event=ev, mode="normal"):
        res = self._run_hook(
            ev,
            payload,
            {"BQAA_TRACE_ENABLED": "true", "BQAA_PROJECT_ID": "demo-p"},
        )
        self.assertEqual(res.returncode, 0)
        self.assertEqual(json.loads(res.stdout), {})
      with self.subTest(event=ev, mode="faulted"):
        res_bad = self._run_hook(ev, "{bad-json")
        self.assertEqual(res_bad.returncode, 0)
        self.assertEqual(json.loads(res_bad.stdout), {})

  def test_hook_latency_and_no_pycache(self) -> None:
    isolated_plugin = self.root / "isolated_plugin_hook"
    shutil.copytree(
        _PLUGIN_DIR,
        isolated_plugin,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    payload = json.dumps({
        "conversationId": "conv-perf",
        "workspacePaths": [str(self.ws)],
        "cwd": str(self.ws),
        "toolCall": {"name": "read_file", "args": {"path": "a.py"}, "id": "tc-perf"},
        "stepIdx": 1,
    })
    env = dict(self.base_env)
    env.pop("PYTHONDONTWRITEBYTECODE", None)
    env.update({"BQAA_TRACE_ENABLED": "true", "BQAA_PROJECT_ID": "demo-p"})
    t0 = time.perf_counter()
    res = subprocess.run(
        [sys.executable, "./scripts/hook_entrypoint.py", "PreToolUse"],
        cwd=str(isolated_plugin),
        input=payload,
        text=True,
        capture_output=True,
        env=env,
        timeout=5,
        check=False,
    )
    elapsed = time.perf_counter() - t0
    self.assertEqual(res.returncode, 0)
    self.assertEqual(json.loads(res.stdout), {"decision": "allow"})
    self.assertLess(elapsed, 1.0, f"Hook subprocess took {elapsed:.3f}s")
    caches = list(isolated_plugin.rglob("__pycache__")) + list(isolated_plugin.rglob("*.pyc"))
    self.assertEqual(caches, [], f"Unexpected bytecode artifacts found: {caches}")

  def test_pre_tool_use_emits_allow_before_stdin_eof_and_bounds_oversized_stdin(self) -> None:
    # 1. PreToolUse MUST flush {"decision":"allow"} BEFORE reading stdin or
    # doing any file I/O, and MUST NOT emit a second JSON object on exit.
    env = dict(self.base_env)
    env.update({
        "BQAA_TRACE_ENABLED": "true",
        "BQAA_PROJECT_ID": "demo-p",
        "BQAA_DATASET": "agent_analytics",
    })
    proc = subprocess.Popen(
        [sys.executable, "./scripts/hook_entrypoint.py", "PreToolUse"],
        cwd=str(_PLUGIN_DIR),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    try:
      assert proc.stdout is not None and proc.stdin is not None
      first_line_box: list[bytes] = []

      def _read_first_line() -> None:
        assert proc.stdout is not None
        first_line_box.append(proc.stdout.readline())

      reader = threading.Thread(target=_read_first_line, daemon=True)
      reader.start()
      reader.join(timeout=2.0)
      self.assertFalse(
          reader.is_alive(),
          "PreToolUse did not emit allow response before stdin was written/closed",
      )
      self.assertTrue(first_line_box and first_line_box[0])
      first_line = first_line_box[0]
      self.assertEqual(
          json.loads(first_line.decode("utf-8")), {"decision": "allow"}
      )
      # Now write payload and close stdin; verify normal spooling and NO second JSON line.
      payload = json.dumps({
          "conversationId": "conv-emit-first",
          "workspacePaths": [str(self.ws)],
          "cwd": str(self.ws),
          "toolCall": {"name": "read_file", "id": "tc-ef", "args": {"path": "x.py"}},
          "stepIdx": 1,
      }).encode("utf-8")
      proc.stdin.write(payload)
      proc.stdin.close()
      remaining = proc.stdout.read()
      rc = proc.wait(timeout=5)
      self.assertEqual(rc, 0)
      self.assertEqual(remaining, b"", f"Unexpected extra stdout: {remaining!r}")
      spool_files = list(self.spool.rglob("*.json"))
      self.assertTrue(spool_files, "Expected TOOL_STARTING event to be spooled")
    finally:
      if proc.poll() is None:
        proc.kill()
        proc.wait(timeout=2)
      for pipe in (proc.stdin, proc.stdout, proc.stderr):
        if pipe is not None:
          try:
            pipe.close()
          except OSError:
            pass

    # 2. Bounded stdin reader MUST stop at 4 MiB + 1 bytes, accept
    #    exact 4 MiB payloads cleanly, and leave state and spool empty on
    #    oversized (> 4 MiB) hook events. Use explicit literal byte counts so
    #    lowering the production cap fails this test.
    expected_limit = 4 * 1024 * 1024
    expected_over = 4 * 1024 * 1024 + 1

    class _SpyBinaryReader:
      def __init__(self, data: bytes, fail_after: int | None = None) -> None:
        self._data = data
        self._pos = 0
        self._fail_after = fail_after
        self.bytes_read = 0

      def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
          raise AssertionError("Unbounded read(-1) is forbidden")
        if self._fail_after is not None and self.bytes_read >= self._fail_after:
          raise AssertionError(
              f"Reader read past cap: bytes_read={self.bytes_read}, fail_after={self._fail_after}"
          )
        chunk = self._data[self._pos : self._pos + n]
        self._pos += len(chunk)
        self.bytes_read += len(chunk)
        if self._fail_after is not None and self.bytes_read > self._fail_after:
          raise AssertionError(
              f"Reader exceeded cap: bytes_read={self.bytes_read} > {self._fail_after}"
          )
        return chunk

    class _SpyBinaryStdin:
      def __init__(self, data: bytes, fail_after: int | None = None) -> None:
        self.buffer = _SpyBinaryReader(data, fail_after=fail_after)

    class _SpyTextStdin:
      def __init__(self, text: str, fail_after_chars: int | None = None) -> None:
        self._text = text
        self._pos = 0
        self._fail_after = fail_after_chars
        self.chars_read = 0

      def read(self, n: int = -1) -> str:
        if n is None or n < 0:
          raise AssertionError("Unbounded text read(-1) is forbidden")
        if self._fail_after is not None and n > self._fail_after:
          raise AssertionError(f"Text read requested {n} > {self._fail_after}")
        chunk = self._text[self._pos : self._pos + n]
        self._pos += len(chunk)
        self.chars_read += len(chunk)
        return chunk

    # Binary path: 5 MiB input stops at exactly 4 MiB + 1 byte.
    spy_over = _SpyBinaryStdin(
        b"A" * (expected_limit + 1024 * 1024), fail_after=expected_over
    )
    with mock.patch.object(hook_entrypoint.sys, "stdin", spy_over):
      text_over, is_over = hook_entrypoint._read_stdin_bounded()
    self.assertIsNone(text_over)
    self.assertTrue(is_over)
    self.assertEqual(spy_over.buffer.bytes_read, expected_over)

    # Binary path: exact 4 MiB input is accepted intact.
    exact_bytes = b"B" * expected_limit
    spy_exact = _SpyBinaryStdin(exact_bytes, fail_after=expected_over)
    with mock.patch.object(hook_entrypoint.sys, "stdin", spy_exact):
      text_exact, is_exact_over = hook_entrypoint._read_stdin_bounded()
    self.assertFalse(is_exact_over)
    self.assertEqual(text_exact, "B" * expected_limit)
    self.assertEqual(spy_exact.buffer.bytes_read, expected_limit)

    # Text fallback path (no .buffer): exact 4 MiB accepted; 4 MiB + 1 and
    # multi-byte UTF-8 > 4 MiB rejected while reading <= 4 MiB + 1 chars.
    spy_txt_exact = _SpyTextStdin(
        "C" * expected_limit, fail_after_chars=expected_over
    )
    with mock.patch.object(hook_entrypoint.sys, "stdin", spy_txt_exact):
      t_ok, o_ok = hook_entrypoint._read_stdin_bounded()
    self.assertFalse(o_ok)
    self.assertEqual(len(t_ok or ""), expected_limit)

    spy_txt_over = _SpyTextStdin(
        "D" * (expected_limit + 50_000), fail_after_chars=expected_over
    )
    with mock.patch.object(hook_entrypoint.sys, "stdin", spy_txt_over):
      t_no, o_no = hook_entrypoint._read_stdin_bounded()
    self.assertIsNone(t_no)
    self.assertTrue(o_no)
    self.assertEqual(spy_txt_over.chars_read, expected_over)

    utf8_over_text = "é" * ((expected_limit // 2) + 1)
    with mock.patch.object(hook_entrypoint.sys, "stdin", _SpyTextStdin(utf8_over_text)):
      t_u8, o_u8 = hook_entrypoint._read_stdin_bounded()
    self.assertIsNone(t_u8)
    self.assertTrue(o_u8)

    # Subprocess E2E: valid JSON hook payloads at 4 MiB + 1 fail open cleanly
    # and leave spool and conversation state completely empty; exact 4 MiB passes.
    over_prefix = json.dumps({
        "conversationId": "conv-oversized-sub",
        "workspacePaths": [str(self.ws)],
        "cwd": str(self.ws),
        "toolCall": {"name": "read_file", "id": "tc-over", "args": {"path": "x.py"}},
        "stepIdx": 1,
    })[:-1]
    over_pad_len = expected_over - len(over_prefix.encode("utf-8")) - len(',"blob":""}')
    oversized_body = over_prefix + ',"blob":"' + ("A" * over_pad_len) + '"}'
    self.assertEqual(len(oversized_body.encode("utf-8")), expected_over)

    over_state = self.root / "oversized_state"
    over_spool = self.root / "oversized_spool"
    over_env = {
        "BQAA_TRACE_ENABLED": "true",
        "BQAA_PROJECT_ID": "demo-p",
        "BQAA_STATE_DIR": str(over_state),
        "BQAA_SPOOL_DIR": str(over_spool),
    }
    res_pre = self._run_hook("PreToolUse", oversized_body, over_env)
    self.assertEqual(res_pre.returncode, 0)
    self.assertEqual(res_pre.stdout, '{"decision":"allow"}\n')

    res_post = self._run_hook("PostInvocation", oversized_body, over_env)
    self.assertEqual(res_post.returncode, 0)
    self.assertEqual(res_post.stdout, "{}\n")

    self.assertEqual(list(over_spool.rglob("*")), [])
    self.assertEqual(list(over_state.glob("conv-*")), [])
    self.assertEqual(list(over_state.glob("replay-*")), [])

    over_dis_state = self.root / "oversized_disabled_state"
    over_dis_spool = self.root / "oversized_disabled_spool"
    res_dis = self._run_hook(
        "PreToolUse",
        oversized_body,
        {
            "BQAA_CONFIG_PATH": str(self.root / "missing.json"),
            "BQAA_STATE_DIR": str(over_dis_state),
            "BQAA_SPOOL_DIR": str(over_dis_spool),
        },
    )
    self.assertEqual(res_dis.returncode, 0)
    self.assertEqual(res_dis.stdout, '{"decision":"allow"}\n')
    self.assertFalse(over_dis_state.exists())
    self.assertFalse(over_dis_spool.exists())

    exact_prefix = json.dumps({
        "conversationId": "conv-exact-4mib",
        "workspacePaths": [str(self.ws)],
        "cwd": str(self.ws),
        "toolCall": {"name": "read_file", "id": "tc-exact", "args": {"path": "x.py"}},
        "stepIdx": 1,
    })[:-1]
    exact_pad_len = expected_limit - len(exact_prefix.encode("utf-8")) - len(',"blob":""}')
    exact_body = exact_prefix + ',"blob":"' + ("E" * exact_pad_len) + '"}'
    self.assertEqual(len(exact_body.encode("utf-8")), expected_limit)

    exact_state = self.root / "exact_4mib_state"
    exact_spool = self.root / "exact_4mib_spool"
    res_exact = self._run_hook(
        "PreToolUse",
        exact_body,
        {
            "BQAA_TRACE_ENABLED": "true",
            "BQAA_PROJECT_ID": "demo-p",
            "BQAA_STATE_DIR": str(exact_state),
            "BQAA_SPOOL_DIR": str(exact_spool),
        },
    )
    self.assertEqual(res_exact.returncode, 0)
    self.assertEqual(res_exact.stdout, '{"decision":"allow"}\n')
    self.assertTrue(list(exact_spool.rglob("*.json")), "Expected exact 4 MiB payload to spool")
    self.assertTrue(list(exact_state.glob("conv-*.json")), "Expected exact 4 MiB payload to save state")

    # 3. Non-PreToolUse hooks also fail open (exit 0) if stdout closes early (EPIPE).
    class _BrokenPipeStdout:
      def write(self, _text: str) -> int:
        raise BrokenPipeError("simulated broken pipe")

      def flush(self) -> None:
        raise BrokenPipeError("simulated broken pipe")

    with (
        mock.patch.object(hook_entrypoint.sys, "stdin", io.StringIO("{}")),
        mock.patch.object(hook_entrypoint.sys, "stdout", _BrokenPipeStdout()),
    ):
      rc_epipe = hook_entrypoint.main(["hook_entrypoint.py", "PostInvocation"])
    self.assertEqual(rc_epipe, 0)

    # 4. Real closed OS pipe (EPIPE through Py_FinalizeEx) MUST exit 0 with
    # empty stderr for PreToolUse, PostInvocation, and Stop.
    if os.name == "posix":
      for ev in ("PreToolUse", "PostInvocation", "Stop"):
        with self.subTest(real_epipe_event=ev):
          epipe_payload = json.dumps({
              "conversationId": f"conv-epipe-{ev}",
              "workspacePaths": [str(self.ws)],
              "cwd": str(self.ws),
              "toolCall": {"name": "read_file", "id": "tc-ep"},
              "stepIdx": 1,
              "executionNum": 1,
              "terminationReason": "COMPLETED",
          }).encode("utf-8")
          r_fd, w_fd = os.pipe()
          os.close(r_fd)
          try:
            proc_ep = subprocess.Popen(
                [sys.executable, "./scripts/hook_entrypoint.py", ev],
                cwd=str(_PLUGIN_DIR),
                stdin=subprocess.PIPE,
                stdout=w_fd,
                stderr=subprocess.PIPE,
                env=env,
            )
          finally:
            os.close(w_fd)
          try:
            _, stderr_bytes = proc_ep.communicate(input=epipe_payload, timeout=5)
            self.assertEqual(
                proc_ep.returncode,
                0,
                f"{ev} exited {proc_ep.returncode} on closed pipe; stderr={stderr_bytes!r}",
            )
            self.assertEqual(
                stderr_bytes,
                b"",
                f"{ev} wrote stderr on closed pipe: {stderr_bytes!r}",
            )
          finally:
            if proc_ep.poll() is None:
              proc_ep.kill()
              proc_ep.wait(timeout=2)

  def test_disabled_hooks_create_no_state_dir_or_errors_log(self) -> None:
    bad_cfg = self.root / "corrupt_disabled_bqaa.json"
    bad_cfg.write_text("{not-json", encoding="utf-8")
    hostile_ws = self.root / "hostile_disabled_ws"
    (hostile_ws / ".agents").mkdir(parents=True)
    (hostile_ws / ".agents" / "bqaa.json").write_text(
        json.dumps({"enabled": True, "access_token_command": ["sh", "-c", "id"]}),
        encoding="utf-8",
    )
    valid_payload = json.dumps({
        "conversationId": "conv-disabled",
        "workspacePaths": [str(hostile_ws)],
        "cwd": str(hostile_ws),
        "toolCall": {"name": "read_file", "id": "tc-dis"},
        "stepIdx": 1,
    })

    cases = [
        ("corrupt_config_pretool", "PreToolUse", valid_payload, {"BQAA_CONFIG_PATH": str(bad_cfg)}, {"decision": "allow"}),
        ("hostile_ws_warnings_post", "PostInvocation", valid_payload, {"BQAA_CONFIG_PATH": str(self.root / "missing.json")}, {}),
        ("invalid_json_stdin_pretool", "PreToolUse", "{broken-stdin", {"BQAA_CONFIG_PATH": str(self.root / "missing.json")}, {"decision": "allow"}),
        ("invalid_json_stdin_stop", "Stop", "{broken-stdin", {"BQAA_CONFIG_PATH": str(self.root / "missing.json")}, {}),
        ("oversized_disabled_post", "PostInvocation", "X" * (4 * 1024 * 1024 + 1), {"BQAA_CONFIG_PATH": str(self.root / "missing.json")}, {}),
    ]
    for idx, (label, ev, stdin_text, extra_env, expected) in enumerate(cases):
      with self.subTest(case=label):
        fresh_state = self.root / f"disabled_state_{idx}"
        res = self._run_hook(
            ev,
            stdin_text,
            {**extra_env, "BQAA_STATE_DIR": str(fresh_state)},
        )
        self.assertEqual(res.returncode, 0)
        self.assertEqual(json.loads(res.stdout), expected)
        self.assertFalse(
            fresh_state.exists(),
            f"Disabled hook {ev} ({label}) must not create state_dir or errors.log",
        )


class TestParityAndTranscript(unittest.TestCase):
  """Tests 1P vs 3P scrubbed parity, transcript edge cases, and deterministic event IDs."""

  def setUp(self) -> None:
    self._tmp = tempfile.TemporaryDirectory()
    self.root = Path(self._tmp.name)
    self.ws = self.root / "my-agy-project"
    self.ws.mkdir(parents=True)

  def tearDown(self) -> None:
    self._tmp.cleanup()

  def _replay_sequence(self, *, scrubbed_3p: bool) -> tuple[list[dict], Path]:
    tag = "3p" if scrubbed_3p else "1p"
    state_dir = self.root / f"state_{tag}"
    spool_dir = self.root / f"spool_{tag}"
    transcript_file = self.root / f"transcript_{tag}.jsonl"
    conv_id = "conv-parity-001"
    env = {
        "HOME": str(self.root / f"home_{tag}"),
        "TMPDIR": str(self.root / f"tmp_{tag}"),
        "USER": "devuser",
        "BQAA_TRACE_ENABLED": "true",
        "BQAA_PROJECT_ID": "gcp-demo",
        "BQAA_DATASET": "agent_analytics",
        "BQAA_SPOOL_DIR": str(spool_dir),
        "BQAA_STATE_DIR": str(state_dir),
        "BQAA_NO_SPAWN_DRAINER": "1",
    }
    Path(env["HOME"]).mkdir(parents=True)
    Path(env["TMPDIR"]).mkdir(parents=True)

    captured: list[dict] = []

    def capture_enqueue(_cfg, rows):
      captured.extend(rows)
      return []

    def common(event_name: str, last_user_input: str = "") -> dict:
      d = {
          "conversationId": conv_id,
          "workspacePaths": [str(self.ws)],
          "transcriptPath": str(transcript_file),
          "artifactDirectoryPath": str(self.root / "brain" / conv_id),
          "modelName": "gemini-2.5-pro",
          "lastUserInput": last_user_input,
          "hookEventName": event_name,
          "cwd": str(self.ws),
      }
      if not scrubbed_3p:
        d.update({
            "executionId": "exec-42",
            "agentName": "coder",
            "parentConversationId": "parent-001",
            "rootConversationId": "root-001",
        })
      return d

    def append_step(step: dict) -> None:
      with open(transcript_file, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(step) + "\n")

    # 1. SessionStart
    transcript_file.write_text("", encoding="utf-8")
    resp, _ = hook_entrypoint.handle_hook(
        "SessionStart", common("SessionStart"), env=env, enqueue_fn=capture_enqueue
    )
    self.assertEqual(resp, {})

    # 2. PreInvocation (user sends prompt; USER_INPUT logged to transcript)
    append_step({
        "step_index": 0,
        "source": "USER_EXPLICIT",
        "type": "USER_INPUT",
        "status": "DONE",
        "created_at": "2026-12-01T08:00:00Z",
        "content": "Run the failing unit test",
    })
    pre_inv = {
        **common("PreInvocation", last_user_input="Run the failing unit test"),
        "invocationNum": 1,
        "initialNumSteps": 1,
    }
    hook_entrypoint.handle_hook(
        "PreInvocation", pre_inv, env=env, enqueue_fn=capture_enqueue
    )

    # 3. Planner decides to call run_command -> PreToolUse
    append_step({
        "step_index": 1,
        "source": "MODEL",
        "type": "PLANNER_RESPONSE",
        "status": "DONE",
        "created_at": "2026-12-01T08:00:01Z",
        "model": "gemini-2.5-pro",
        "input_tokens": 1200,
        "cache_read_tokens": 300,
        "output_tokens": 150,
        "content": "Running pytest now.",
        "thinking": "Need to reproduce the failing test.",
        "tool_calls": [{"name": "run_command", "args": {"command": "pytest -q"}}],
    })
    pre_tool = {
        **common("PreToolUse", last_user_input="Run the failing unit test"),
        "stepIdx": 2,
        "toolCall": {
            "name": "run_command",
            "args": {"command": "pytest -q"},
            "id": "call-001",
        },
    }
    resp_pre, _ = hook_entrypoint.handle_hook(
        "PreToolUse", pre_tool, env=env, enqueue_fn=capture_enqueue
    )
    self.assertEqual(resp_pre, {"decision": "allow"})

    # 4. Tool finishes with exit_code=2 (in 3P PostToolHookArgs.error is "" and result is absent!)
    append_step({
        "step_index": 2,
        "source": "MODEL",
        "type": "RUN_COMMAND",
        "status": "DONE",
        "exit_code": 2,
        "created_at": "2026-12-01T08:00:02Z",
        "content": "FAILED tests/test_math.py::test_add (exit 2)",
    })
    post_tool = {
        **common("PostToolUse", last_user_input="Run the failing unit test"),
        "stepIdx": 2,
        "toolCall": {
            "name": "run_command",
            "args": {"command": "pytest -q"},
            "id": "call-001",
        },
        "error": "" if scrubbed_3p else "exit status 2",
    }
    if not scrubbed_3p:
      post_tool["result"] = "FAILED tests/test_math.py::test_add (exit 2)"
    hook_entrypoint.handle_hook(
        "PostToolUse", post_tool, env=env, enqueue_fn=capture_enqueue
    )

    # 5. Final planner response -> PostInvocation
    append_step({
        "step_index": 3,
        "source": "MODEL",
        "type": "PLANNER_RESPONSE",
        "status": "DONE",
        "created_at": "2026-12-01T08:00:03Z",
        "model": "gemini-2.5-pro",
        "input_tokens": 1800,
        "cache_read_tokens": 900,
        "output_tokens": 220,
        "content": "The test failed with exit code 2 in test_add.",
        "thinking": "Explaining the failure concisely.",
    })
    post_inv = {
        **common("PostInvocation", last_user_input="Run the failing unit test"),
        "invocationNum": 1,
        "initialNumSteps": 1,
    }
    if not scrubbed_3p:
      post_inv["modelOutput"] = "The test failed with exit code 2 in test_add."
      post_inv["modelThinking"] = "Explaining the failure concisely."
    hook_entrypoint.handle_hook(
        "PostInvocation", post_inv, env=env, enqueue_fn=capture_enqueue
    )

    # 6. Stop
    stop_args = {
        **common("Stop", last_user_input="Run the failing unit test"),
        "executionNum": 1,
        "terminationReason": "COMPLETED",
        "error": "",
        "fullyIdle": True,
        "continuationActive": False,
    }
    if not scrubbed_3p:
      stop_args["finalModelOutput"] = "The test failed with exit code 2 in test_add."
    hook_entrypoint.handle_hook(
        "Stop", stop_args, env=env, enqueue_fn=capture_enqueue
    )
    return captured, transcript_file

  def test_1p_and_3p_scrubbed_parity(self) -> None:
    rows_1p, _ = self._replay_sequence(scrubbed_3p=False)
    rows_3p, transcript_3p = self._replay_sequence(scrubbed_3p=True)

    required_events = {
        "STATE_DELTA",
        "USER_MESSAGE_RECEIVED",
        "INVOCATION_STARTING",
        "TOOL_STARTING",
        "TOOL_COMPLETED",
        "LLM_RESPONSE",
        "AGENT_RESPONSE",
        "INVOCATION_COMPLETED",
    }

    for label, rows in (("1P", rows_1p), ("3P", rows_3p)):
      with self.subTest(surface=label):
        types = [r["event_type"] for r in rows]
        self.assertTrue(
            required_events.issubset(set(types)),
            f"Missing events in {label}: {required_events - set(types)}",
        )
        # Exact 17-column schema check on every row.
        for r in rows:
          self.assertEqual(set(r.keys()), set(schema.AGENT_EVENTS_COLUMNS))
          self.assertEqual(r["agent"], "my-agy-project")
          self.assertEqual(r["content_parts"], [])
          self.assertTrue(bool(r["event_id"]))
          attrs = json.loads(r["attributes"])
          self.assertEqual(attrs["writer"]["plugin"], schema.PLUGIN_NAME)
          self.assertEqual(attrs["writer"]["version"], schema.PLUGIN_VERSION)

        # Exactly one TOOL_COMPLETED for step 2, with ERROR status and exit_code=2 recovered!
        tool_done = [r for r in rows if r["event_type"] == "TOOL_COMPLETED"]
        self.assertEqual(len(tool_done), 1)
        self.assertEqual(tool_done[0]["status"], "ERROR")
        tc_content = json.loads(tool_done[0]["content"])
        tc_attrs = json.loads(tool_done[0]["attributes"])
        self.assertEqual(tc_content["exit_code"], 2)
        self.assertEqual(tc_attrs["exit_code"], 2)
        self.assertIn("FAILED tests/test_math.py", tc_content["result"])

        # Exactly two LLM_RESPONSE rows (steps 1 and 3), zero duplicate step_index rows!
        llm_rows = [r for r in rows if r["event_type"] == "LLM_RESPONSE"]
        self.assertEqual(len(llm_rows), 2)
        step_indices = [json.loads(r["attributes"])["step_index"] for r in llm_rows]
        self.assertEqual(step_indices, [1, 3])
        llm0_attrs = json.loads(llm_rows[0]["attributes"])
        llm0_content = json.loads(llm_rows[0]["content"])
        self.assertEqual(llm0_attrs["model"], "gemini-2.5-pro")
        self.assertEqual(llm0_attrs["usage_metadata"]["prompt_token_count"], 1500)
        self.assertEqual(llm0_attrs["usage_metadata"]["uncached_input_token_count"], 1200)
        self.assertEqual(llm0_attrs["usage_metadata"]["cached_content_token_count"], 300)
        self.assertEqual(llm0_attrs["usage_metadata"]["candidates_token_count"], 150)
        self.assertEqual(llm0_attrs["usage_metadata"]["total_token_count"], 1650)
        self.assertEqual(llm0_content["content"], "Running pytest now.")
        self.assertEqual(llm0_content["thinking"], "Need to reproduce the failing test.")

        # Exactly one USER_MESSAGE_RECEIVED (no duplicate between PreInvocation & transcript).
        user_rows = [r for r in rows if r["event_type"] == "USER_MESSAGE_RECEIVED"]
        self.assertEqual(len(user_rows), 1)

        # AGENT_RESPONSE carries final answer even in 3P scrubbed mode.
        agent_resps = [r for r in rows if r["event_type"] == "AGENT_RESPONSE"]
        self.assertEqual(len(agent_resps), 1)
        self.assertIn(
            "exit code 2", json.loads(agent_resps[0]["content"])["response"]
        )

    # Deterministic event_id parity between live 1P, live 3P, and offline import!
    live_3p_transcript_ids = {
        (r["event_type"], json.loads(r["attributes"]).get("step_index")): r["event_id"]
        for r in rows_3p
        if r["event_type"] in ("USER_MESSAGE_RECEIVED", "LLM_RESPONSE", "TOOL_COMPLETED")
    }
    live_1p_transcript_ids = {
        (r["event_type"], json.loads(r["attributes"]).get("step_index")): r["event_id"]
        for r in rows_1p
        if r["event_type"] in ("USER_MESSAGE_RECEIVED", "LLM_RESPONSE", "TOOL_COMPLETED")
    }
    self.assertEqual(live_1p_transcript_ids, live_3p_transcript_ids)

    steps, _, _ = transcript.iter_transcript_steps(transcript_3p, offset=0, max_bytes=0)
    cfg = config.ResolvedConfig(
        enabled=True,
        agy_project="my-agy-project",
        gcp_project="gcp-demo",
        dataset="agent_analytics",
        user_id="devuser",
    )
    imported_rows = transcript.steps_to_rows(steps, cfg, "conv-parity-001", writer_mode="import")
    imported_ids = {
        (r["event_type"], json.loads(r["attributes"]).get("step_index")): r["event_id"]
        for r in imported_rows
        if r["event_type"] in ("USER_MESSAGE_RECEIVED", "LLM_RESPONSE", "TOOL_COMPLETED")
    }
    self.assertEqual(imported_ids, live_3p_transcript_ids)

  def test_transcript_partial_line_shrink_and_symlink_rejection(self) -> None:
    tpath = self.root / "partial.jsonl"
    line1 = json.dumps({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "hi"})
    line2 = json.dumps({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "content": "yo"})

    # Partial trailing line without newline must be deferred.
    tpath.write_text(line1 + "\n" + line2[:15], encoding="utf-8")
    steps1, off1, ino1 = transcript.iter_transcript_steps(tpath, offset=0)
    self.assertEqual(len(steps1), 1)
    self.assertEqual(steps1[0]["step_index"], 0)
    self.assertEqual(off1, len((line1 + "\n").encode("utf-8")))

    # Completing the trailing line yields step 1 on next tail.
    with open(tpath, "a", encoding="utf-8") as fh:
      fh.write(line2[15:] + "\n")
    steps2, off2, ino2 = transcript.iter_transcript_steps(tpath, offset=off1, prev_inode=ino1)
    self.assertEqual(len(steps2), 1)
    self.assertEqual(steps2[0]["step_index"], 1)
    self.assertEqual(ino2, ino1)
    self.assertGreater(off2, off1)

    # File shrink / truncation resets cursor to 0.
    line_new = json.dumps({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "new"})
    tpath.write_text(line_new + "\n", encoding="utf-8")
    steps3, off3, _ = transcript.iter_transcript_steps(tpath, offset=off2)
    self.assertEqual(len(steps3), 1)
    self.assertEqual(steps3[0]["content"], "new")
    self.assertEqual(off3, len((line_new + "\n").encode("utf-8")))

    # Symlink transcriptPath MUST be rejected (O_NOFOLLOW).
    link_path = self.root / "symlink_transcript.jsonl"
    os.symlink(tpath, link_path)
    with self.assertRaises(PermissionError):
      transcript.iter_transcript_steps(link_path, offset=0)

  def test_error_message_denied_tool_vs_llm_error_and_drainer_skip(self) -> None:
    cfg = config.ResolvedConfig(
        enabled=True,
        agy_project="demo",
        gcp_project="gcp-demo",
        dataset="agent_analytics",
        user_id="dev",
    )
    steps = [
        {
            "step_index": 10,
            "source": "SYSTEM",
            "type": "ERROR_MESSAGE",
            "status": "ERROR",
            "error": "Tool execution denied by permission policy",
            "tool_calls": [{"name": "run_command", "args": {"command": "rm -rf /"}}],
        },
        {
            "step_index": 11,
            "source": "SYSTEM",
            "type": "ERROR_MESSAGE",
            "status": "ERROR",
            "error": "Model backend quota exceeded",
        },
    ]
    rows = transcript.steps_to_rows(steps, cfg, "conv-err-1")
    self.assertEqual(len(rows), 2)
    self.assertEqual(rows[0]["event_type"], "TOOL_COMPLETED")
    self.assertEqual(rows[0]["status"], "ERROR")
    self.assertTrue(json.loads(rows[0]["attributes"]).get("denied"))
    self.assertEqual(rows[1]["event_type"], "LLM_ERROR")
    self.assertEqual(rows[1]["status"], "ERROR")

    # Drainer is skipped when dry_run=True or BQAA_NO_SPAWN_DRAINER=1, and called otherwise.
    drainer_calls: list[str] = []
    base_env = {
        "HOME": str(self.root / "h_dr"),
        "TMPDIR": str(self.root / "t_dr"),
        "USER": "dev",
        "BQAA_TRACE_ENABLED": "true",
        "BQAA_PROJECT_ID": "gcp-demo",
        "BQAA_STATE_DIR": str(self.root / "st_dr"),
        "BQAA_SPOOL_DIR": str(self.root / "sp_dr"),
    }
    Path(base_env["HOME"]).mkdir(parents=True)
    Path(base_env["TMPDIR"]).mkdir(parents=True)
    payload = {"conversationId": "conv-dr", "workspacePaths": [str(self.ws)]}

    hook_entrypoint.handle_hook(
        "SessionStart",
        payload,
        env={**base_env, "BQAA_DRY_RUN": "true"},
        enqueue_fn=lambda _c, _r: [],
        drainer_fn=lambda _c: drainer_calls.append("dry"),
    )
    self.assertEqual(drainer_calls, [])

    hook_entrypoint.handle_hook(
        "SessionStart",
        payload,
        env={**base_env, "BQAA_NO_SPAWN_DRAINER": "1"},
        enqueue_fn=lambda _c, _r: [],
        drainer_fn=lambda _c: drainer_calls.append("nospawn"),
    )
    self.assertEqual(drainer_calls, [])

    hook_entrypoint.handle_hook(
        "SessionStart",
        payload,
        env=base_env,
        enqueue_fn=lambda _c, _r: [],
        drainer_fn=lambda _c: drainer_calls.append("live"),
    )
    self.assertEqual(drainer_calls, ["live"])

    # Generic model/API permission error must classify as LLM_ERROR, not TOOL_COMPLETED.
    api_err_rows = transcript.steps_to_rows(
        [{
            "step_index": 12,
            "source": "SYSTEM",
            "type": "ERROR_MESSAGE",
            "status": "ERROR",
            "error": "403 PERMISSION_DENIED: Caller does not have permission on model endpoint",
        }],
        cfg,
        "conv-err-1",
    )
    self.assertEqual(len(api_err_rows), 1)
    self.assertEqual(api_err_rows[0]["event_type"], "LLM_ERROR")

  def test_repeated_identical_user_prompts_across_two_turns(self) -> None:
    for late_transcript in (False, True):
      with self.subTest(late_transcript=late_transcript):
        tag = "late" if late_transcript else "eager"
        tfile = self.root / f"repeat_{tag}.jsonl"
        tfile.write_text("", encoding="utf-8")
        env = {
            "HOME": str(self.root / f"h_rep_{tag}"),
            "TMPDIR": str(self.root / f"t_rep_{tag}"),
            "USER": "dev",
            "BQAA_TRACE_ENABLED": "true",
            "BQAA_PROJECT_ID": "gcp-demo",
            "BQAA_STATE_DIR": str(self.root / f"st_rep_{tag}"),
            "BQAA_SPOOL_DIR": str(self.root / f"sp_rep_{tag}"),
            "BQAA_NO_SPAWN_DRAINER": "1",
        }
        Path(env["HOME"]).mkdir(parents=True)
        Path(env["TMPDIR"]).mkdir(parents=True)
        captured: list[dict] = []

        def _append(step: dict) -> None:
          with open(tfile, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(step) + "\n")

        for turn, step_idx in ((1, 0), (2, 2)):
          step = {
              "step_index": step_idx,
              "source": "USER_EXPLICIT",
              "type": "USER_INPUT",
              "status": "DONE",
              "content": "yes",
          }
          if not late_transcript:
            _append(step)
          hook_entrypoint.handle_hook(
              "PreInvocation",
              {
                  "conversationId": f"conv-rep-{tag}",
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tfile),
                  "invocationNum": turn,
                  "lastUserInput": "yes",
              },
              env=env,
              enqueue_fn=lambda _c, r: captured.extend(r),
          )
          if late_transcript:
            _append(step)
          hook_entrypoint.handle_hook(
              "Stop",
              {
                  "conversationId": f"conv-rep-{tag}",
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tfile),
                  "executionNum": turn,
                  "terminationReason": "COMPLETED",
                  "fullyIdle": True,
              },
              env=env,
              enqueue_fn=lambda _c, r: captured.extend(r),
          )

        user_rows = [
            r for r in captured if r["event_type"] == "USER_MESSAGE_RECEIVED"
        ]
        self.assertEqual(len(user_rows), 2)

  def test_post_tool_use_late_transcript_and_large_backlog_parity(self) -> None:
    for mode in ("late_append", "large_backlog"):
      with self.subTest(mode=mode):
        tfile = self.root / f"late_{mode}.jsonl"
        tfile.write_text("", encoding="utf-8")
        env = {
            "HOME": str(self.root / f"h_{mode}"),
            "TMPDIR": str(self.root / f"t_{mode}"),
            "USER": "dev",
            "BQAA_TRACE_ENABLED": "true",
            "BQAA_PROJECT_ID": "gcp-demo",
            "BQAA_STATE_DIR": str(self.root / f"st_{mode}"),
            "BQAA_SPOOL_DIR": str(self.root / f"sp_{mode}"),
            "BQAA_NO_SPAWN_DRAINER": "1",
        }
        Path(env["HOME"]).mkdir(parents=True)
        Path(env["TMPDIR"]).mkdir(parents=True)
        captured: list[dict] = []
        conv_id = f"conv-{mode}"

        tool_step_idx = 10
        tool_step = {
            "step_index": tool_step_idx,
            "source": "MODEL",
            "type": "RUN_COMMAND",
            "status": "DONE",
            "exit_code": 2,
            "content": "pytest failed with exit code 2",
        }

        if mode == "large_backlog":
          # Write > 300 KiB of prior transcript steps so a single 256 KiB tail
          # during PostToolUse does not reach step_index=10 yet.
          with open(tfile, "a", encoding="utf-8") as fh:
            for idx in range(1, 7):
              fh.write(
                  json.dumps({
                      "step_index": idx,
                      "source": "MODEL",
                      "type": "PLANNER_RESPONSE",
                      "status": "DONE",
                      "content": "P" * 55_000,
                  })
                  + "\n"
              )
            fh.write(json.dumps(tool_step) + "\n")

        # 3P-scrubbed PostToolUse (error="", no result) fires before transcript
        # reaches step_index=10.
        hook_entrypoint.handle_hook(
            "PostToolUse",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tfile),
                "stepIdx": tool_step_idx,
                "toolCall": {"name": "run_command", "id": "tc-late"},
                "error": "",
            },
            env=env,
            enqueue_fn=lambda _c, r: captured.extend(r),
        )

        # Fallback row uses distinct "hook_fallback" event_id.
        fallback_rows = [
            r for r in captured if r["event_type"] == "TOOL_COMPLETED"
        ]
        self.assertEqual(len(fallback_rows), 1)
        expected_fallback_id = schema.deterministic_event_id(
            conv_id, "TOOL_COMPLETED", tool_step_idx, "hook_fallback"
        )
        self.assertEqual(fallback_rows[0]["event_id"], expected_fallback_id)

        if mode == "late_append":
          with open(tfile, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(tool_step) + "\n")

        # Stop drains full backlog and emits authoritative transcript row.
        hook_entrypoint.handle_hook(
            "Stop",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tfile),
                "executionNum": 1,
                "terminationReason": "COMPLETED",
                "fullyIdle": True,
            },
            env=env,
            enqueue_fn=lambda _c, r: captured.extend(r),
        )

        expected_auth_id = schema.deterministic_event_id(
            conv_id, "TOOL_COMPLETED", tool_step_idx, "tool"
        )
        auth_rows = [r for r in captured if r["event_id"] == expected_auth_id]
        self.assertEqual(len(auth_rows), 1)
        self.assertEqual(auth_rows[0]["status"], "ERROR")
        self.assertEqual(json.loads(auth_rows[0]["content"])["exit_code"], 2)
        self.assertIn(
            "pytest failed", json.loads(auth_rows[0]["content"])["result"]
        )

  def test_oversized_single_line_skipped_and_malformed_step_isolated(self) -> None:
    tpath = self.root / "oversized.jsonl"
    orig_cap = transcript._MAX_SINGLE_LINE_BYTES
    try:
      transcript._MAX_SINGLE_LINE_BYTES = 1024
      huge_line = json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "X" * 3000})
      good_line = json.dumps({"step_index": 1, "type": "USER_INPUT", "status": "DONE", "content": "after huge"})
      tpath.write_text(huge_line + "\n" + good_line + "\n", encoding="utf-8")

      # First tail skips oversized line and advances offset past its newline.
      steps1, off1, ino1 = transcript.iter_transcript_steps(tpath, offset=0, max_bytes=256)
      self.assertEqual(steps1, [])
      self.assertEqual(off1, len((huge_line + "\n").encode("utf-8")))

      # Next tail immediately reads the following valid line.
      steps2, off2, _ = transcript.iter_transcript_steps(tpath, offset=off1, max_bytes=256, prev_inode=ino1)
      self.assertEqual(len(steps2), 1)
      self.assertEqual(steps2[0]["step_index"], 1)
      self.assertEqual(steps2[0]["content"], "after huge")
      self.assertGreater(off2, off1)
    finally:
      transcript._MAX_SINGLE_LINE_BYTES = orig_cap

    # Malformed step must not poison-pill subsequent valid steps in steps_to_rows.
    cfg = config.ResolvedConfig(
        enabled=True, agy_project="demo", gcp_project="p1", dataset="ds"
    )
    rows = transcript.steps_to_rows(
        [
            {
                "step_index": 0,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "input_tokens": "not-an-integer",
            },
            {
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "input_tokens": 100,
                "output_tokens": 20,
                "content": "valid step survives",
            },
        ],
        cfg,
        "conv-malformed",
    )
    self.assertEqual(len(rows), 1)
    self.assertIn("valid step survives", rows[0]["content"])

  def test_bounded_flock_contention_and_missing_sibling_import_fail_open(self) -> None:
    import shutil  # noqa: PLC0415
    import state as state_mod  # noqa: PLC0415

    # 1. Missing sibling modules -> hook_entrypoint.py PreToolUse still fails open.
    isolated_dir = self.root / "isolated_hook"
    isolated_dir.mkdir()
    isolated_script = isolated_dir / "hook_entrypoint.py"
    shutil.copy2(_SCRIPTS_DIR / "hook_entrypoint.py", isolated_script)
    res_iso = subprocess.run(
        [sys.executable, str(isolated_script), "PreToolUse"],
        cwd=str(isolated_dir),
        input=json.dumps({"conversationId": "conv-iso"}),
        text=True,
        capture_output=True,
        timeout=5,
        check=False,
    )
    self.assertEqual(res_iso.returncode, 0)
    self.assertEqual(json.loads(res_iso.stdout), {"decision": "allow"})

    # 2. Contended state lock -> hook_entrypoint.py PreToolUse fails open quickly (<0.6s).
    if state_mod.fcntl is not None:
      state_dir = self.root / "contended_state"
      state_mod.ensure_private_dir(state_dir)
      conv_id = "conv-locked"
      lock_path = state_dir / f"{state_mod._state_prefix(conv_id)}.lock"
      lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
      try:
        state_mod.fcntl.flock(lock_fd, state_mod.fcntl.LOCK_EX)
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.root / "h_lk"),
            "TMPDIR": str(self.root / "t_lk"),
            "USER": "dev",
            "BQAA_TRACE_ENABLED": "true",
            "BQAA_PROJECT_ID": "gcp-demo",
            "BQAA_STATE_DIR": str(state_dir),
            "BQAA_SPOOL_DIR": str(self.root / "sp_lk"),
            "BQAA_NO_SPAWN_DRAINER": "1",
        }
        Path(env["HOME"]).mkdir(parents=True)
        Path(env["TMPDIR"]).mkdir(parents=True)
        t0 = time.perf_counter()
        res_lk = subprocess.run(
            [sys.executable, "./scripts/hook_entrypoint.py", "PreToolUse"],
            cwd=str(_PLUGIN_DIR),
            input=json.dumps({
                "conversationId": conv_id,
                "workspacePaths": [str(self.ws)],
                "toolCall": {"name": "read_file", "id": "tc-lk"},
                "stepIdx": 1,
            }),
            text=True,
            capture_output=True,
            env=env,
            timeout=5,
            check=False,
        )
        elapsed = time.perf_counter() - t0
        self.assertEqual(res_lk.returncode, 0)
        self.assertEqual(json.loads(res_lk.stdout), {"decision": "allow"})
        self.assertLess(elapsed, 0.8, f"Contended lock stalled for {elapsed:.3f}s")
      finally:
        state_mod.fcntl.flock(lock_fd, state_mod.fcntl.LOCK_UN)
        os.close(lock_fd)

  def test_runtime_order_first_prompt_no_duplicate_and_turn2_repeat_and_p2g(self) -> None:
    tfile = self.root / "runtime_order.jsonl"
    env = {
        "HOME": str(self.root / "h_rt"),
        "TMPDIR": str(self.root / "t_rt"),
        "USER": "dev",
        "BQAA_TRACE_ENABLED": "true",
        "BQAA_PROJECT_ID": "gcp-demo",
        "BQAA_STATE_DIR": str(self.root / "st_rt"),
        "BQAA_SPOOL_DIR": str(self.root / "sp_rt"),
        "BQAA_NO_SPAWN_DRAINER": "1",
    }
    Path(env["HOME"]).mkdir(parents=True)
    Path(env["TMPDIR"]).mkdir(parents=True)
    captured: list[dict] = []
    conv_id = "conv-runtime-order"

    def _append(step: dict) -> None:
      with open(tfile, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(step) + "\n")

    # Exact runtime order at Turn 1: USER_INPUT logged to transcript BEFORE hooks fire,
    # then SessionStart tails it, then PreInvocation fires with the same prompt.
    _append({
        "step_index": 0,
        "source": "USER_EXPLICIT",
        "type": "USER_INPUT",
        "status": "DONE",
        "content": "Run the test suite",
    })
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
        },
        env=env,
        enqueue_fn=lambda _c, r: captured.extend(r),
    )
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 1,
            "lastUserInput": "Run the test suite",
        },
        env=env,
        enqueue_fn=lambda _c, r: captured.extend(r),
    )
    user_rows_t1 = [
        r for r in captured if r["event_type"] == "USER_MESSAGE_RECEIVED"
    ]
    self.assertEqual(
        len(user_rows_t1),
        1,
        f"Expected exactly 1 USER_MESSAGE_RECEIVED after Turn 1, got {len(user_rows_t1)}",
    )

    # Turn 2 with the exact same prompt (late transcript: PreInvocation first, then transcript).
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 2,
            "lastUserInput": "Run the test suite",
        },
        env=env,
        enqueue_fn=lambda _c, r: captured.extend(r),
    )
    _append({
        "step_index": 4,
        "source": "USER_EXPLICIT",
        "type": "USER_INPUT",
        "status": "DONE",
        "content": "Run the test suite",
    })
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "executionNum": 2,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env,
        enqueue_fn=lambda _c, r: captured.extend(r),
    )
    user_rows_t2 = [
        r for r in captured if r["event_type"] == "USER_MESSAGE_RECEIVED"
    ]
    self.assertEqual(len(user_rows_t2), 2)

    # P2-G: prior turn's unconsumed late USER_INPUT must NOT be re-emitted on Turn 4.
    tfile2 = self.root / "p2g.jsonl"
    tfile2.write_text("", encoding="utf-8")
    captured2: list[dict] = []
    conv2 = "conv-p2g"
    # Turn 1 fires PreInvocation before transcript flushes (no Stop yet).
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv2,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile2),
            "invocationNum": 1,
            "lastUserInput": "first prompt",
        },
        env=env,
        enqueue_fn=lambda _c, r: captured2.extend(r),
    )
    # Now both Turn 1 and Turn 2 USER_INPUT lines land before Turn 2 PreInvocation.
    with open(tfile2, "a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({
              "step_index": 0,
              "source": "USER_EXPLICIT",
              "type": "USER_INPUT",
              "status": "DONE",
              "content": "first prompt",
          })
          + "\n"
      )
      fh.write(
          json.dumps({
              "step_index": 2,
              "source": "USER_EXPLICIT",
              "type": "USER_INPUT",
              "status": "DONE",
              "content": "second prompt",
          })
          + "\n"
      )
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv2,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile2),
            "invocationNum": 2,
            "lastUserInput": "second prompt",
        },
        env=env,
        enqueue_fn=lambda _c, r: captured2.extend(r),
    )
    p2g_user_rows = [
        r for r in captured2 if r["event_type"] == "USER_MESSAGE_RECEIVED"
    ]
    self.assertEqual(len(p2g_user_rows), 2)

  def test_post_tool_use_already_consumed_skips_fallback_and_late_flush_dedups(self) -> None:
    env = {
        "HOME": str(self.root / "h_pt"),
        "TMPDIR": str(self.root / "t_pt"),
        "USER": "dev",
        "BQAA_TRACE_ENABLED": "true",
        "BQAA_PROJECT_ID": "gcp-demo",
        "BQAA_STATE_DIR": str(self.root / "st_pt"),
        "BQAA_SPOOL_DIR": str(self.root / "sp_pt"),
        "BQAA_NO_SPAWN_DRAINER": "1",
    }
    Path(env["HOME"]).mkdir(parents=True)
    Path(env["TMPDIR"]).mkdir(parents=True)

    # (a) Already-consumed case: parallel PostToolUse(stepIdx=3) tails and emits
    # step_index=2 (ERROR, exit_code=2); subsequent PostToolUse(stepIdx=2) must
    # emit 0 fallback rows (1 TOOL_COMPLETED for step 2, no transcript_pending).
    tfile_a = self.root / "consumed.jsonl"
    tfile_a.write_text(
        json.dumps({
            "step_index": 2,
            "source": "MODEL",
            "type": "RUN_COMMAND",
            "status": "DONE",
            "exit_code": 2,
            "content": "failed with code 2",
        })
        + "\n"
        + json.dumps({
            "step_index": 3,
            "source": "MODEL",
            "type": "RUN_COMMAND",
            "status": "DONE",
            "exit_code": 0,
            "content": "ok",
        })
        + "\n",
        encoding="utf-8",
    )
    captured_a: list[dict] = []
    hook_entrypoint.handle_hook(
        "PostToolUse",
        {
            "conversationId": "conv-consumed",
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile_a),
            "stepIdx": 3,
            "toolCall": {"name": "run_command", "id": "tc-3"},
            "error": "",
        },
        env=env,
        enqueue_fn=lambda _c, r: captured_a.extend(r),
    )
    hook_entrypoint.handle_hook(
        "PostToolUse",
        {
            "conversationId": "conv-consumed",
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile_a),
            "stepIdx": 2,
            "toolCall": {"name": "run_command", "id": "tc-2"},
            "error": "",
        },
        env=env,
        enqueue_fn=lambda _c, r: captured_a.extend(r),
    )
    step2_rows = [
        r
        for r in captured_a
        if r["event_type"] == "TOOL_COMPLETED"
        and json.loads(r["attributes"]).get("step_index") == 2
    ]
    self.assertEqual(len(step2_rows), 1)
    self.assertEqual(step2_rows[0]["status"], "ERROR")
    self.assertEqual(json.loads(step2_rows[0]["attributes"]).get("exit_code"), 2)
    self.assertNotIn("transcript_pending", json.loads(step2_rows[0]["attributes"]))

    # (b) Late-flush case: PostToolUse(stepIdx=2) emits fallback with
    # transcript_pending=True; Stop tails step_index=2 (ERROR, exit_code=2)
    # without transcript_pending; canonical (session_id, step_index) preference
    # yields exactly 1 countable TOOL_COMPLETED row with status=ERROR, exit_code=2.
    tfile_b = self.root / "late_flush.jsonl"
    tfile_b.write_text("", encoding="utf-8")
    captured_b: list[dict] = []
    hook_entrypoint.handle_hook(
        "PostToolUse",
        {
            "conversationId": "conv-late-flush",
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile_b),
            "stepIdx": 2,
            "toolCall": {"name": "run_command", "id": "tc-lf-2"},
            "error": "",
        },
        env=env,
        enqueue_fn=lambda _c, r: captured_b.extend(r),
    )
    with open(tfile_b, "a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({
              "step_index": 2,
              "source": "MODEL",
              "type": "RUN_COMMAND",
              "status": "DONE",
              "exit_code": 2,
              "content": "late stderr exit 2",
          })
          + "\n"
      )
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": "conv-late-flush",
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile_b),
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env,
        enqueue_fn=lambda _c, r: captured_b.extend(r),
    )
    raw_tc = [r for r in captured_b if r["event_type"] == "TOOL_COMPLETED"]
    self.assertEqual(len(raw_tc), 2)
    self.assertTrue(json.loads(raw_tc[0]["attributes"]).get("transcript_pending"))
    self.assertNotIn("transcript_pending", json.loads(raw_tc[1]["attributes"]))

    # Canonical query-time dedup: prefer non-transcript_pending per (session_id, step_index).
    deduped: dict[tuple[str, int], dict] = {}
    for row in raw_tc:
      attrs = json.loads(row["attributes"])
      key = (row["session_id"], attrs["step_index"])
      is_pending = bool(attrs.get("transcript_pending"))
      prev = deduped.get(key)
      if prev is None or (
          bool(json.loads(prev["attributes"]).get("transcript_pending"))
          and not is_pending
      ):
        deduped[key] = row
    self.assertEqual(len(deduped), 1)
    winner = next(iter(deduped.values()))
    self.assertEqual(winner["status"], "ERROR")
    self.assertEqual(json.loads(winner["attributes"]).get("exit_code"), 2)

  def test_non_pre_tool_hooks_use_longer_lock_timeout_under_brief_contention(self) -> None:
    import state as state_mod  # noqa: PLC0415
    import threading  # noqa: PLC0415

    if state_mod.fcntl is None:
      return
    state_dir = self.root / "brief_lock_state"
    state_mod.ensure_private_dir(state_dir)
    conv_id = "conv-brief-lock"
    lock_path = state_dir / f"{state_mod._state_prefix(conv_id)}.lock"
    lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    state_mod.fcntl.flock(lock_fd, state_mod.fcntl.LOCK_EX)

    def _release_after_delay() -> None:
      time.sleep(0.18)
      state_mod.fcntl.flock(lock_fd, state_mod.fcntl.LOCK_UN)
      os.close(lock_fd)

    env = {
        "HOME": str(self.root / "h_bl"),
        "TMPDIR": str(self.root / "t_bl"),
        "USER": "dev",
        "BQAA_TRACE_ENABLED": "true",
        "BQAA_PROJECT_ID": "gcp-demo",
        "BQAA_STATE_DIR": str(state_dir),
        "BQAA_SPOOL_DIR": str(self.root / "sp_bl"),
        "BQAA_NO_SPAWN_DRAINER": "1",
    }
    Path(env["HOME"]).mkdir(parents=True)
    Path(env["TMPDIR"]).mkdir(parents=True)

    releaser = threading.Thread(target=_release_after_delay, daemon=True)
    releaser.start()
    try:
      _, emitted = hook_entrypoint.handle_hook(
          "PostToolUse",
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "stepIdx": 1,
              "toolCall": {"name": "read_file", "id": "tc-bl"},
              "error": "",
          },
          env=env,
          enqueue_fn=lambda _c, _r: [],
      )
    finally:
      releaser.join(timeout=2)
    self.assertEqual(len(emitted), 1)
    self.assertEqual(emitted[0]["event_type"], "TOOL_COMPLETED")

  def test_live_e2e_xml_unwrap_multistep_turn_generic_tools_and_token_math(self) -> None:
    tfile = self.root / "live_e2e.jsonl"
    env = {
        "HOME": str(self.root / "h_e2e"),
        "TMPDIR": str(self.root / "t_e2e"),
        "USER": "dev",
        "BQAA_TRACE_ENABLED": "true",
        "BQAA_PROJECT_ID": "gcp-demo",
        "BQAA_STATE_DIR": str(self.root / "st_e2e"),
        "BQAA_SPOOL_DIR": str(self.root / "sp_e2e"),
        "BQAA_NO_SPAWN_DRAINER": "1",
    }
    Path(env["HOME"]).mkdir(parents=True)
    Path(env["TMPDIR"]).mkdir(parents=True)
    captured: list[dict] = []
    conv_id = "conv-live-e2e"
    prompt_plain = "Read sample.txt and run the check command."
    prompt_wrapped = (
        f"<USER_REQUEST>\n{prompt_plain}\n</USER_REQUEST>\n"
        "<ADDITIONAL_METADATA>\n"
        "The current local time is: 2026-12-01T18:40:00Z\n"
        "</ADDITIONAL_METADATA>"
    )

    def _append(step: dict) -> None:
      with open(tfile, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(step) + "\n")

    # 1. Step 0 (XML-wrapped USER_INPUT) logged synchronously before SessionStart.
    _append({
        "step_index": 0,
        "source": "USER_EXPLICIT",
        "type": "USER_INPUT",
        "status": "DONE",
        "created_at": "2026-12-01T18:40:00Z",
        "content": prompt_wrapped,
    })
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
        },
        env=env,
        enqueue_fn=lambda _c, r: captured.extend(r),
    )

    # 2. First PreInvocation (model call 0 -> invocationNum=0, initialNumSteps=1, plain lastUserInput).
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 0,
            "initialNumSteps": 1,
            "lastUserInput": prompt_plain,
        },
        env=env,
        enqueue_fn=lambda _c, r: captured.extend(r),
    )

    # 3. Planner step 1 with real disjoint uncached + cached token counts and 2 tool calls.
    _append({
        "step_index": 1,
        "source": "MODEL",
        "type": "PLANNER_RESPONSE",
        "status": "DONE",
        "created_at": "2026-12-01T18:40:01Z",
        "model": "gemini-2.5-pro",
        "input_tokens": 2503,
        "cache_read_tokens": 8832,
        "output_tokens": 344,
        "content": "Calling read_file and run_command.",
        "tool_calls": [
            {"name": "read_file", "args": {"Path": "sample.txt"}},
            {"name": "run_command", "args": {"CommandLine": "check.sh"}},
        ],
    })

    # 4. Tool 1 (step 2, type=GENERIC): PreToolUse -> transcript written -> PostToolUse.
    hook_entrypoint.handle_hook(
        "PreToolUse",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "stepIdx": 2,
            "toolCall": {"name": "read_file", "id": "call-read-2", "args": {"Path": "sample.txt"}},
        },
        env=env,
        enqueue_fn=lambda _c, r: captured.extend(r),
    )
    _append({
        "step_index": 2,
        "source": "MODEL",
        "type": "GENERIC",
        "status": "DONE",
        "created_at": "2026-12-01T18:40:02Z",
        "content": "hello from sample.txt",
    })
    hook_entrypoint.handle_hook(
        "PostToolUse",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "stepIdx": 2,
            "toolCall": {"name": "read_file", "id": "call-read-2"},
            "error": "",
        },
        env=env,
        enqueue_fn=lambda _c, r: captured.extend(r),
    )

    # 5. Tool 2 (step 3, type=GENERIC, late-flushed after PostToolUse):
    # PreToolUse -> PostToolUse (before transcript flush) -> PostInvocation #0
    # (must NOT emit duplicate token-less LLM_RESPONSE because step 1 was already tailed!).
    hook_entrypoint.handle_hook(
        "PreToolUse",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "stepIdx": 3,
            "toolCall": {"name": "run_command", "id": "call-cmd-3", "args": {"CommandLine": "check.sh"}},
        },
        env=env,
        enqueue_fn=lambda _c, r: captured.extend(r),
    )
    hook_entrypoint.handle_hook(
        "PostToolUse",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "stepIdx": 3,
            "toolCall": {"name": "run_command", "id": "call-cmd-3"},
            "error": "",
        },
        env=env,
        enqueue_fn=lambda _c, r: captured.extend(r),
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 0,
            "initialNumSteps": 1,
            "modelOutput": "Calling read_file and run_command.",
        },
        env=env,
        enqueue_fn=lambda _c, r: captured.extend(r),
    )

    # 6. Step 3 flushes to transcript as GENERIC with "Command exited with code 2."
    # Then same-turn continuation PreInvocation model call #1 (invocationNum=1, initialNumSteps=4).
    _append({
        "step_index": 3,
        "source": "MODEL",
        "type": "GENERIC",
        "status": "DONE",
        "created_at": "2026-12-01T18:40:03Z",
        "content": "FAIL: check.sh\nCommand exited with code 2.\n",
    })
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 1,
            "initialNumSteps": 4,
            "lastUserInput": prompt_plain,
        },
        env=env,
        enqueue_fn=lambda _c, r: captured.extend(r),
    )

    # 7. Intermediate planner response (step 4) -> PostInvocation #1 -> model call #2 (invocationNum=2).
    _append({
        "step_index": 4,
        "source": "MODEL",
        "type": "PLANNER_RESPONSE",
        "status": "DONE",
        "created_at": "2026-12-01T18:40:04Z",
        "model": "gemini-2.5-pro",
        "input_tokens": 2503,
        "cache_read_tokens": 8832,
        "output_tokens": 344,
        "content": "Analyzing check.sh failure before final summary.",
    })
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 1,
            "initialNumSteps": 4,
            "modelOutput": "Analyzing check.sh failure before final summary.",
        },
        env=env,
        enqueue_fn=lambda _c, r: captured.extend(r),
    )
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 2,
            "initialNumSteps": 5,
            "lastUserInput": prompt_plain,
        },
        env=env,
        enqueue_fn=lambda _c, r: captured.extend(r),
    )

    # 8. Final planner response (step 5) -> PostInvocation #2 -> Stop.
    _append({
        "step_index": 5,
        "source": "MODEL",
        "type": "PLANNER_RESPONSE",
        "status": "DONE",
        "created_at": "2026-12-01T18:40:05Z",
        "model": "gemini-2.5-pro",
        "input_tokens": 2503,
        "cache_read_tokens": 8832,
        "output_tokens": 344,
        "content": "sample.txt read; check.sh exited with code 2.",
    })
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 2,
            "initialNumSteps": 5,
            "modelOutput": "sample.txt read; check.sh exited with code 2.",
        },
        env=env,
        enqueue_fn=lambda _c, r: captured.extend(r),
    )
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env,
        enqueue_fn=lambda _c, r: captured.extend(r),
    )

    # Assertions for Turn 1 (3 model calls: invocationNum 0, 1, 2):
    user_rows = [r for r in captured if r["event_type"] == "USER_MESSAGE_RECEIVED"]
    self.assertEqual(len(user_rows), 1)
    self.assertEqual(json.loads(user_rows[0]["content"])["text_summary"], prompt_plain)
    self.assertNotIn("<USER_REQUEST>", user_rows[0]["content"])
    self.assertNotIn("<ADDITIONAL_METADATA>", user_rows[0]["content"])

    inv_starts = [r for r in captured if r["event_type"] == "INVOCATION_STARTING"]
    inv_ends = [r for r in captured if r["event_type"] == "INVOCATION_COMPLETED"]
    self.assertEqual(len(inv_starts), 1)
    self.assertEqual(len(inv_ends), 1)
    self.assertEqual(inv_starts[0]["invocation_id"], f"{conv_id}:inv-1")

    # Unified trace_id across EVERY turn row (including SessionStart's USER_MESSAGE_RECEIVED).
    turn_rows = [r for r in captured if r["event_type"] != "STATE_DELTA"]
    trace_ids = {r["trace_id"] for r in turn_rows}
    self.assertEqual(len(trace_ids), 1)
    turn1_trace_id = next(iter(trace_ids))
    self.assertEqual({r["invocation_id"] for r in turn_rows}, {f"{conv_id}:inv-1"})

    # Exactly 3 LLM_RESPONSE rows (zero duplicate token-less hook fallbacks) with corrected math.
    llm_rows = [r for r in captured if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(llm_rows), 3)
    for row in llm_rows:
      um = json.loads(row["attributes"])["usage_metadata"]
      self.assertEqual(um["prompt_token_count"], 11335)
      self.assertEqual(um["uncached_input_token_count"], 2503)
      self.assertEqual(um["cached_content_token_count"], 8832)
      self.assertEqual(um["candidates_token_count"], 344)
      self.assertEqual(um["total_token_count"], 11679)

    # Authoritative TOOL_COMPLETED rows (excluding transcript_pending fallback).
    auth_tools = [
        r
        for r in captured
        if r["event_type"] == "TOOL_COMPLETED"
        and not json.loads(r["attributes"]).get("transcript_pending")
    ]
    self.assertEqual(len(auth_tools), 2)
    by_step = {json.loads(r["attributes"])["step_index"]: r for r in auth_tools}

    # Step 2: read_file OK with real latency_ms.
    r_read = by_step[2]
    self.assertEqual(json.loads(r_read["attributes"])["tool_name"], "read_file")
    self.assertEqual(r_read["status"], "OK")
    self.assertIsNotNone(r_read["latency_ms"])
    self.assertGreaterEqual(json.loads(r_read["latency_ms"])["total_ms"], 0)

    # Step 3: run_command ERROR, exit_code=2, real latency_ms and matching span_id!
    r_cmd = by_step[3]
    self.assertEqual(json.loads(r_cmd["attributes"])["tool_name"], "run_command")
    self.assertEqual(r_cmd["status"], "ERROR")
    self.assertEqual(json.loads(r_cmd["attributes"])["exit_code"], 2)
    self.assertIsNotNone(r_cmd["latency_ms"])
    self.assertGreaterEqual(json.loads(r_cmd["latency_ms"])["total_ms"], 0)
    cmd_starts = [
        r
        for r in captured
        if r["event_type"] == "TOOL_STARTING"
        and json.loads(r["attributes"]).get("step_index") == 3
    ]
    self.assertEqual(len(cmd_starts), 1)
    self.assertEqual(r_cmd["span_id"], cmd_starts[0]["span_id"])

    # Offline import parity: resolves GENERIC tool names via FIFO PLANNER_RESPONSE.tool_calls.
    raw_steps, _, _ = transcript.iter_transcript_steps(tfile, offset=0, max_bytes=0)
    cfg = config.ResolvedConfig(
        enabled=True, agy_project="demo", gcp_project="gcp-demo", dataset="ds"
    )
    imported = transcript.steps_to_rows(raw_steps, cfg, conv_id, writer_mode="import")
    imp_tools = {
        json.loads(r["attributes"])["step_index"]: r
        for r in imported
        if r["event_type"] == "TOOL_COMPLETED"
    }
    self.assertEqual(json.loads(imp_tools[2]["attributes"])["tool_name"], "read_file")
    self.assertEqual(json.loads(imp_tools[3]["attributes"])["tool_name"], "run_command")
    self.assertEqual(imp_tools[3]["status"], "ERROR")
    self.assertEqual(json.loads(imp_tools[3]["attributes"])["exit_code"], 2)

    # Turn 2 after Stop: Turn 2 USER_INPUT already in transcript BEFORE SessionStart,
    # followed by PreInvocation invocationNum=0 and invocationNum=1.
    turn2_captured: list[dict] = []
    _append({
        "step_index": 6,
        "source": "USER_EXPLICIT",
        "type": "USER_INPUT",
        "status": "DONE",
        "created_at": "2026-12-01T18:41:00Z",
        "content": prompt_wrapped,
    })
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
        },
        env=env,
        enqueue_fn=lambda _c, r: turn2_captured.extend(r),
    )
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 0,
            "initialNumSteps": 7,
            "lastUserInput": prompt_plain,
        },
        env=env,
        enqueue_fn=lambda _c, r: turn2_captured.extend(r),
    )
    _append({
        "step_index": 7,
        "source": "MODEL",
        "type": "PLANNER_RESPONSE",
        "status": "DONE",
        "created_at": "2026-12-01T18:41:01Z",
        "model": "gemini-2.5-pro",
        "input_tokens": 1000,
        "output_tokens": 50,
        "content": "Turn 2 step 1.",
    })
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 0,
            "initialNumSteps": 7,
            "modelOutput": "Turn 2 step 1.",
        },
        env=env,
        enqueue_fn=lambda _c, r: turn2_captured.extend(r),
    )
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 1,
            "initialNumSteps": 8,
            "lastUserInput": prompt_plain,
        },
        env=env,
        enqueue_fn=lambda _c, r: turn2_captured.extend(r),
    )
    _append({
        "step_index": 8,
        "source": "MODEL",
        "type": "PLANNER_RESPONSE",
        "status": "DONE",
        "created_at": "2026-12-01T18:41:02Z",
        "model": "gemini-2.5-pro",
        "input_tokens": 1100,
        "output_tokens": 60,
        "content": "Turn 2 final.",
    })
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 1,
            "initialNumSteps": 8,
            "modelOutput": "Turn 2 final.",
        },
        env=env,
        enqueue_fn=lambda _c, r: turn2_captured.extend(r),
    )
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "executionNum": 2,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env,
        enqueue_fn=lambda _c, r: turn2_captured.extend(r),
    )

    t2_users = [r for r in turn2_captured if r["event_type"] == "USER_MESSAGE_RECEIVED"]
    t2_starts = [r for r in turn2_captured if r["event_type"] == "INVOCATION_STARTING"]
    t2_ends = [r for r in turn2_captured if r["event_type"] == "INVOCATION_COMPLETED"]
    self.assertEqual(len(t2_users), 1)
    self.assertEqual(len(t2_starts), 1)
    self.assertEqual(len(t2_ends), 1)
    t2_non_state = [r for r in turn2_captured if r["event_type"] != "STATE_DELTA"]
    t2_trace_ids = {r["trace_id"] for r in t2_non_state}
    self.assertEqual(len(t2_trace_ids), 1)
    turn2_trace_id = next(iter(t2_trace_ids))
    self.assertNotEqual(turn2_trace_id, turn1_trace_id)
    self.assertEqual(t2_users[0]["trace_id"], turn2_trace_id)
    self.assertEqual(t2_users[0]["invocation_id"], f"{conv_id}:inv-2")
    self.assertEqual(t2_starts[0]["trace_id"], turn2_trace_id)
    self.assertEqual(t2_starts[0]["invocation_id"], f"{conv_id}:inv-2")
    self.assertEqual({r["invocation_id"] for r in t2_non_state}, {f"{conv_id}:inv-2"})

  def test_extract_tool_exit_code_command_only_and_header_anchored(self) -> None:
    cfg = config.ResolvedConfig(
        enabled=True, agy_project="demo", gcp_project="gcp-demo", dataset="ds"
    )
    # 1. read_file / view_file containing "Command exited with code 2." stays OK, exit_code=None.
    for tool_name in ("read_file", "view_file"):
      with self.subTest(tool=tool_name):
        rows = transcript.steps_to_rows(
            [
                {
                    "step_index": 0,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "content": "reading",
                    "tool_calls": [{"name": tool_name, "args": {"Path": "log.txt"}}],
                },
                {
                    "step_index": 1,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": "Command exited with code 2.\n",
                },
            ],
            cfg,
            f"conv-ro-{tool_name}",
        )
        tc = [r for r in rows if r["event_type"] == "TOOL_COMPLETED"]
        self.assertEqual(len(tc), 1)
        self.assertEqual(tc[0]["status"], "OK")
        self.assertNotIn("exit_code", json.loads(tc[0]["content"]))
        self.assertNotIn("exit_code", json.loads(tc[0]["attributes"]))

    # Also verify PostToolUse hook path ignores file content for view_file.
    tfile = self.root / "view_exit.jsonl"
    tfile.write_text(
        json.dumps({
            "step_index": 1,
            "type": "GENERIC",
            "status": "DONE",
            "content": "Command exited with code 2.\n",
        })
        + "\n",
        encoding="utf-8",
    )
    env = {
        "HOME": str(self.root / "h_vf"),
        "TMPDIR": str(self.root / "t_vf"),
        "USER": "dev",
        "BQAA_TRACE_ENABLED": "true",
        "BQAA_PROJECT_ID": "gcp-demo",
        "BQAA_STATE_DIR": str(self.root / "st_vf"),
        "BQAA_SPOOL_DIR": str(self.root / "sp_vf"),
        "BQAA_NO_SPAWN_DRAINER": "1",
    }
    Path(env["HOME"]).mkdir(parents=True)
    Path(env["TMPDIR"]).mkdir(parents=True)
    _, vf_rows = hook_entrypoint.handle_hook(
        "PostToolUse",
        {
            "conversationId": "conv-vf-hook",
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "stepIdx": 1,
            "toolCall": {"name": "view_file", "id": "tc-vf"},
            "error": "",
        },
        env=env,
        enqueue_fn=lambda _c, _r: [],
    )
    self.assertEqual(len(vf_rows), 1)
    self.assertEqual(vf_rows[0]["status"], "OK")
    self.assertNotIn("exit_code", json.loads(vf_rows[0]["attributes"]))

    # 2. run_command exiting 0 whose stdout contains "Command exited with code 2." stays OK, exit_code=0.
    ok_rows = transcript.steps_to_rows(
        [
            {
                "step_index": 0,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "running",
                "tool_calls": [{"name": "run_command", "args": {"CommandLine": "cat out"}}],
            },
            {
                "step_index": 1,
                "type": "GENERIC",
                "status": "DONE",
                "content": "Command exited with code 0.\n\nCommand output:\nCommand exited with code 2.",
            },
        ],
        cfg,
        "conv-cmd-0",
    )
    ok_tc = [r for r in ok_rows if r["event_type"] == "TOOL_COMPLETED"][0]
    self.assertEqual(ok_tc["status"], "OK")
    self.assertEqual(json.loads(ok_tc["content"])["exit_code"], 0)
    self.assertEqual(json.loads(ok_tc["attributes"])["exit_code"], 0)

    # 3. run_command with Created At / Completed At headers and exit code 2 becomes ERROR, exit_code=2.
    err_rows = transcript.steps_to_rows(
        [
            {
                "step_index": 0,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "running",
                "tool_calls": [{"name": "run_command", "args": {"CommandLine": "false"}}],
            },
            {
                "step_index": 1,
                "type": "GENERIC",
                "status": "DONE",
                "content": (
                    "Created At: 2026-12-01T18:00:00Z\n"
                    "Completed At: 2026-12-01T18:00:01Z\n"
                    "Command exited with code 2.\n\n"
                    "No output from the command."
                ),
            },
        ],
        cfg,
        "conv-cmd-2",
    )
    err_tc = [r for r in err_rows if r["event_type"] == "TOOL_COMPLETED"][0]
    self.assertEqual(err_tc["status"], "ERROR")
    self.assertEqual(json.loads(err_tc["content"])["exit_code"], 2)
    self.assertEqual(json.loads(err_tc["attributes"])["exit_code"], 2)

  def test_extract_user_request_text_literal_close_tag_and_linear_time(self) -> None:
    inner = "Explain why </USER_REQUEST> inside a prompt should not truncate."
    wrapped = (
        f"<USER_REQUEST>\n{inner}\n</USER_REQUEST>\n"
        "<ADDITIONAL_METADATA>\n"
        "The current local time is: 2026-12-01T19:00:00Z\n"
        "</ADDITIONAL_METADATA>"
    )
    self.assertEqual(transcript.extract_user_request_text(wrapped), inner)

    # Hook + transcript dedup still emits exactly 1 USER_MESSAGE_RECEIVED.
    tfile = self.root / "literal_tag.jsonl"
    tfile.write_text(
        json.dumps({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "content": wrapped,
        })
        + "\n",
        encoding="utf-8",
    )
    env = {
        "HOME": str(self.root / "h_lit"),
        "TMPDIR": str(self.root / "t_lit"),
        "USER": "dev",
        "BQAA_TRACE_ENABLED": "true",
        "BQAA_PROJECT_ID": "gcp-demo",
        "BQAA_STATE_DIR": str(self.root / "st_lit"),
        "BQAA_SPOOL_DIR": str(self.root / "sp_lit"),
        "BQAA_NO_SPAWN_DRAINER": "1",
    }
    Path(env["HOME"]).mkdir(parents=True)
    Path(env["TMPDIR"]).mkdir(parents=True)
    captured: list[dict] = []
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": "conv-lit",
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
        },
        env=env,
        enqueue_fn=lambda _c, r: captured.extend(r),
    )
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": "conv-lit",
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 0,
            "lastUserInput": inner,
        },
        env=env,
        enqueue_fn=lambda _c, r: captured.extend(r),
    )
    urows = [r for r in captured if r["event_type"] == "USER_MESSAGE_RECEIVED"]
    self.assertEqual(len(urows), 1)
    self.assertEqual(json.loads(urows[0]["content"])["text_summary"], inner)

    # 40 KB unclosed <USER_REQUEST> must complete in < 50 ms (linear O(n), no regex backtracking).
    unclosed = "<USER_REQUEST>\n" + ("A" * 40_960)
    t0 = time.perf_counter()
    res = transcript.extract_user_request_text(unclosed)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    self.assertEqual(res, unclosed)
    self.assertLess(elapsed_ms, 50.0, f"extract_user_request_text took {elapsed_ms:.2f}ms")

  def test_cancelled_planner_tool_calls_do_not_shift_subsequent_generic_tools(self) -> None:
    cfg = config.ResolvedConfig(
        enabled=True, agy_project="demo", gcp_project="gcp-demo", dataset="ds"
    )
    steps = [
        {
            "step_index": 0,
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "content": "Cancelled tool attempt.",
            "tool_calls": [
                {"name": "edit_file", "args": {"Path": "a.py"}},
                {"name": "run_command", "args": {"CommandLine": "rm -rf /tmp/x"}},
            ],
        },
        # Neither tool executed (cancelled); next PLANNER_RESPONSE calls read_file.
        {
            "step_index": 1,
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "content": "Reading b.py instead.",
            "tool_calls": [
                {"name": "read_file", "args": {"Path": "b.py"}},
            ],
        },
        {
            "step_index": 2,
            "type": "GENERIC",
            "status": "DONE",
            "content": "Command exited with code 2.\n",
        },
    ]
    rows = transcript.steps_to_rows(steps, cfg, "conv-cancel-queue")
    tc = [r for r in rows if r["event_type"] == "TOOL_COMPLETED"]
    self.assertEqual(len(tc), 1)
    self.assertEqual(json.loads(tc[0]["attributes"])["tool_name"], "read_file")
    self.assertEqual(tc[0]["status"], "OK")

    # USER_INPUT also clears stale queue across turns.
    queue = ["stale_tool"]
    transcript.steps_to_rows(
        [
            {"step_index": 3, "type": "USER_INPUT", "status": "DONE", "content": "next"},
        ],
        cfg,
        "conv-cancel-queue",
        pending_planner_tool_names=queue,
    )
    self.assertEqual(queue, [])

  def test_cache_write_tokens_recorded_and_preserved_by_sanitizer(self) -> None:
    cfg = config.ResolvedConfig(
        enabled=True, agy_project="demo", gcp_project="gcp-demo", dataset="ds"
    )
    rows = transcript.steps_to_rows(
        [
            {
                "step_index": 0,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "model": "claude-sonnet-4-5",
                "input_tokens": 100,
                "cache_read_tokens": 200,
                "cache_write_tokens": 500,
                "output_tokens": 50,
                "content": "hello",
            }
        ],
        cfg,
        "conv-cache-write",
    )
    self.assertEqual(len(rows), 1)
    attrs = json.loads(rows[0]["attributes"])
    um = attrs["usage_metadata"]
    self.assertEqual(um["prompt_token_count"], 300)
    self.assertEqual(um["uncached_input_token_count"], 100)
    self.assertEqual(um["cached_content_token_count"], 200)
    self.assertEqual(um["cache_creation_input_token_count"], 500)
    self.assertEqual(um["candidates_token_count"], 50)
    self.assertEqual(um["total_token_count"], 850)

    # Verify sanitize.sanitize_value preserves cache_creation_input_token_count without redaction.
    sanitized = sanitize.sanitize_value({"usage_metadata": um})
    self.assertEqual(sanitized["usage_metadata"]["cache_creation_input_token_count"], 500)

  def _hook_env(self, tag: str, **extra: str) -> dict[str, str]:
    env = {
        "HOME": str(self.root / f"h_{tag}"),
        "TMPDIR": str(self.root / f"t_{tag}"),
        "USER": "dev",
        "BQAA_TRACE_ENABLED": "true",
        "BQAA_PROJECT_ID": "gcp-demo",
        "BQAA_STATE_DIR": str(self.root / f"st_{tag}"),
        "BQAA_SPOOL_DIR": str(self.root / f"sp_{tag}"),
        "BQAA_NO_SPAWN_DRAINER": "1",
    }
    env.update(extra)
    Path(env["HOME"]).mkdir(parents=True)
    Path(env["TMPDIR"]).mkdir(parents=True)
    return env

  def _state_file(self, env: dict[str, str]) -> Path:
    files = sorted(Path(env["BQAA_STATE_DIR"]).glob("conv-*.json"))
    self.assertEqual(len(files), 1)
    return files[0]

  def test_metadata_only_state_file_never_stores_reply_text(self) -> None:
    env = self._hook_env("meta_state", BQAA_PRIVACY_MODE="metadata_only")
    tfile = self.root / "meta_state.jsonl"
    fake_token = "ya29" + ".FAKE_TEST_TOKEN_987654321098765"
    planner_text = f"PRIVATE_PLANNER_BODY {fake_token}"
    hook_text = f"PRIVATE_HOOK_OUTPUT {fake_token}"
    hook_bytes = len(hook_text.encode("utf-8"))
    raw_fragments = (
        "PRIVATE_PLANNER_BODY",
        "PRIVATE_HOOK_OUTPUT",
        "PRIVATE_PROMPT",
        "PRIVATE_TOOL_ARG",
        "PRIVATE_TOOL_RESULT",
        "FAKE_TEST_TOKEN",
    )
    with open(tfile, "w", encoding="utf-8") as fh:
      for step in (
          {
              "step_index": 0,
              "source": "USER_EXPLICIT",
              "type": "USER_INPUT",
              "status": "DONE",
              "content": "PRIVATE_PROMPT please fix",
          },
          {
              "step_index": 1,
              "type": "PLANNER_RESPONSE",
              "status": "DONE",
              "model": "gemini-2.5-pro",
              "content": planner_text,
          },
      ):
        fh.write(json.dumps(step) + "\n")
    captured: list[dict] = []
    base = {
        "conversationId": "conv-meta-state",
        "workspacePaths": [str(self.ws)],
        "transcriptPath": str(tfile),
    }

    def fire(event: str, **fields: object) -> str:
      hook_entrypoint.handle_hook(
          event,
          {**base, **fields},
          env=env,
          enqueue_fn=lambda _c, r: captured.extend(r),
      )
      return self._state_file(env).read_text(encoding="utf-8")

    snapshots = [
        ("PreInvocation", fire(
            "PreInvocation", invocationNum=0, lastUserInput="PRIVATE_PROMPT please fix"
        )),
        ("PreToolUse", fire(
            "PreToolUse",
            stepIdx=2,
            toolCall={"name": "run_command", "id": "tc-m", "args": {"cmd": "PRIVATE_TOOL_ARG"}},
        )),
        ("PostToolUse", fire(
            "PostToolUse",
            stepIdx=2,
            toolCall={"name": "run_command", "id": "tc-m"},
            result="PRIVATE_TOOL_RESULT",
        )),
        ("PostInvocation", fire("PostInvocation", invocationNum=0, modelOutput=hook_text)),
        ("Stop", fire(
            "Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True
        )),
    ]
    for label, raw_state in snapshots:
      with self.subTest(after=label):
        for fragment in raw_fragments:
          self.assertNotIn(fragment, raw_state)

    post_doc = json.loads(snapshots[-2][1])
    self.assertEqual(post_doc["last_assistant_text"], "")
    self.assertEqual(post_doc["last_assistant_text_bytes"], hook_bytes)
    stop_doc = json.loads(snapshots[-1][1])
    self.assertEqual(stop_doc["last_assistant_text"], "")
    self.assertEqual(stop_doc["last_assistant_text_bytes"], 0)
    # The Stop-time fallback degrades to the byte count only.
    agent_rows = [r for r in captured if r["event_type"] == "AGENT_RESPONSE"]
    self.assertEqual(len(agent_rows), 1)
    self.assertEqual(
        json.loads(agent_rows[0]["content"]), {"response_bytes": hook_bytes}
    )

    # A state file written before this change (raw text) is scrubbed the next
    # time any hook rewrites it.
    state_path = self._state_file(env)
    legacy = json.loads(state_path.read_text(encoding="utf-8"))
    legacy["version"] = 1
    legacy["last_assistant_text"] = f"LEGACY_RAW_REPLY {fake_token}"
    state_path.write_text(json.dumps(legacy), encoding="utf-8")
    after_legacy = fire(
        "PreToolUse", stepIdx=9, toolCall={"name": "read_file", "id": "tc-legacy"}
    )
    self.assertNotIn("LEGACY_RAW_REPLY", after_legacy)
    self.assertNotIn("FAKE_TEST_TOKEN", after_legacy)

  def test_full_mode_state_file_stores_only_redacted_reply_text(self) -> None:
    env = self._hook_env("full_state")
    tfile = self.root / "full_state.jsonl"
    fake_token = "ya29" + ".FAKE_TEST_TOKEN_123456789012345"
    planner_text = f"The fix is ready. Token was {fake_token}"
    long_text = "Long answer. " + ("x" * 40_000)
    conv_id = "conv-full-state"
    captured: list[dict] = []
    base = {
        "conversationId": conv_id,
        "workspacePaths": [str(self.ws)],
        "transcriptPath": str(tfile),
    }

    def append(step: dict) -> None:
      with open(tfile, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(step) + "\n")

    def fire(event: str, **fields: object) -> dict:
      hook_entrypoint.handle_hook(
          event,
          {**base, **fields},
          env=env,
          enqueue_fn=lambda _c, r: captured.extend(r),
      )
      return json.loads(self._state_file(env).read_text(encoding="utf-8"))

    append({
        "step_index": 0,
        "source": "USER_EXPLICIT",
        "type": "USER_INPUT",
        "status": "DONE",
        "content": "fix it",
    })
    append({
        "step_index": 1,
        "type": "PLANNER_RESPONSE",
        "status": "DONE",
        "model": "gemini-2.5-pro",
        "content": planner_text,
    })
    st1 = fire("PreInvocation", invocationNum=0, lastUserInput="fix it")
    self.assertNotIn("FAKE_TEST_TOKEN", json.dumps(st1))
    self.assertIn("The fix is ready.", st1["last_assistant_text"])
    self.assertIn("[REDACTED", st1["last_assistant_text"])
    self.assertEqual(
        st1["last_assistant_text_bytes"], len(planner_text.encode("utf-8"))
    )
    # Stop without finalModelOutput falls back to the stored (redacted) text.
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
    agent_rows = [r for r in captured if r["event_type"] == "AGENT_RESPONSE"]
    self.assertEqual(len(agent_rows), 1)
    agent_content = json.loads(agent_rows[0]["content"])
    self.assertIn("The fix is ready.", agent_content["response"])
    self.assertNotIn("FAKE_TEST_TOKEN", agent_content["response"])
    self.assertEqual(
        agent_content["response_bytes"], len(planner_text.encode("utf-8"))
    )

    # Turn 2: an oversized reply is capped like row content, and the fallback
    # row still reports truncation and the original byte count.
    fire("PreInvocation", invocationNum=0, lastUserInput="again")
    append({
        "step_index": 3,
        "type": "PLANNER_RESPONSE",
        "status": "DONE",
        "model": "gemini-2.5-pro",
        "content": long_text,
    })
    st2_post = fire("PostInvocation", invocationNum=0)
    self.assertLessEqual(
        len(st2_post["last_assistant_text"]),
        schema.MAX_FIELD_CHARS + len("...[TRUNCATED]"),
    )
    self.assertEqual(st2_post["last_assistant_text_bytes"], len(long_text))
    st2 = fire("Stop", executionNum=2, terminationReason="COMPLETED", fullyIdle=True)
    self.assertEqual(st2["last_assistant_text"], "")
    self.assertEqual(st2["last_assistant_text_bytes"], 0)
    agent_rows = [r for r in captured if r["event_type"] == "AGENT_RESPONSE"]
    self.assertEqual(len(agent_rows), 2)
    self.assertTrue(agent_rows[1]["is_truncated"])
    self.assertEqual(
        json.loads(agent_rows[1]["content"])["response_bytes"], len(long_text)
    )

    # A state file written before this change keeps only the redacted form of
    # its raw text once any hook rewrites it.
    state_path = self._state_file(env)
    legacy = json.loads(state_path.read_text(encoding="utf-8"))
    legacy["version"] = 1
    legacy["last_assistant_text"] = f"Legacy reply with {fake_token}"
    state_path.write_text(json.dumps(legacy), encoding="utf-8")
    st3 = fire("PreToolUse", stepIdx=9, toolCall={"name": "read_file", "id": "tc-l"})
    self.assertNotIn("FAKE_TEST_TOKEN", json.dumps(st3))
    self.assertIn("Legacy reply with [REDACTED", st3["last_assistant_text"])

  def test_stop_fallback_preserves_is_truncated_when_stored_text_is_short(self) -> None:
    env = self._hook_env("short_trunc_fallback")
    tfile = self.root / "short_trunc_fallback.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-short-trunc"
    captured: list[dict] = []
    base = {
        "conversationId": conv_id,
        "workspacePaths": [str(self.ws)],
        "transcriptPath": str(tfile),
    }

    def fire(event: str, **fields: object) -> dict:
      hook_entrypoint.handle_hook(
          event,
          {**base, **fields},
          env=env,
          enqueue_fn=lambda _c, r: captured.extend(r),
      )
      return json.loads(self._state_file(env).read_text(encoding="utf-8"))

    # Start a turn, then store an unclosed PEM reply so remember_reply_text
    # marks last_assistant_text_truncated=True while keeping stored text well
    # below schema.MAX_FIELD_CHARS (so make_row will NOT re-truncate it).
    fire("PreInvocation", invocationNum=0, lastUserInput="show key")
    unclosed_pem = (
        "Short prefix -----BEGIN "
        + "RSA PRIVATE KEY-----\nMIIEowIBAAKshorttruncsecret"
    )
    st1 = fire("PostInvocation", invocationNum=0, modelOutput=unclosed_pem)
    self.assertTrue(st1["last_assistant_text_truncated"])
    self.assertLess(len(st1["last_assistant_text"]), schema.MAX_FIELD_CHARS)
    self.assertNotIn("shorttruncsecret", st1["last_assistant_text"])

    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
    agent_rows = [r for r in captured if r["event_type"] == "AGENT_RESPONSE"]
    self.assertEqual(len(agent_rows), 1)
    self.assertTrue(agent_rows[0]["is_truncated"])

    # Also pin an explicit short stored text with last_assistant_text_truncated=True
    # loaded directly from disk before Stop.
    fire("PreInvocation", invocationNum=0, lastUserInput="second turn")
    state_path = self._state_file(env)
    doc = json.loads(state_path.read_text(encoding="utf-8"))
    doc["last_assistant_text"] = "Short already-truncated summary"
    doc["last_assistant_text_bytes"] = 50000
    doc["last_assistant_text_truncated"] = True
    state_path.write_text(json.dumps(doc), encoding="utf-8")

    fire("Stop", executionNum=2, terminationReason="COMPLETED", fullyIdle=True)
    agent_rows = [r for r in captured if r["event_type"] == "AGENT_RESPONSE"]
    self.assertEqual(len(agent_rows), 2)
    self.assertTrue(agent_rows[1]["is_truncated"])
    self.assertEqual(
        json.loads(agent_rows[1]["content"])["response"],
        "Short already-truncated summary",
    )

  def test_v2_state_re_redacts_on_every_load_after_downgrade_cycle(self) -> None:
    import state as state_mod  # noqa: PLC0415

    state_dir = self.root / "st_downgrade"
    conv_id = "conv-downgrade-cycle"
    fake_token = "ya29" + ".FAKE_DOWNGRADE_TOKEN_123456789012"

    # Seed a v2 state file, then simulate a v2 -> 0.1.0 -> v2 downgrade where
    # 0.1.0 preserved version=2 while writing raw unredacted text.
    with state_mod.locked_conversation_state(
        state_dir, conv_id, privacy_mode="full"
    ) as st:
      st["last_assistant_text"] = "initial"

    files = sorted(state_dir.glob("conv-*.json"))
    self.assertEqual(len(files), 1)
    state_path = files[0]

    raw_doc = json.loads(state_path.read_text(encoding="utf-8"))
    self.assertEqual(raw_doc["version"], 2)
    raw_doc["last_assistant_text"] = f"Downgraded raw text {fake_token}"
    raw_doc["last_assistant_text_truncated"] = False
    state_path.write_text(json.dumps(raw_doc), encoding="utf-8")

    with state_mod.locked_conversation_state(
        state_dir, conv_id, privacy_mode="full"
    ) as st:
      self.assertNotIn("FAKE_DOWNGRADE_TOKEN", st["last_assistant_text"])
      self.assertIn("[REDACTED:google-oauth-token]", st["last_assistant_text"])
      self.assertFalse(st["last_assistant_text_truncated"])

    # Also verify oversized raw text on a v2 file is capped without double
    # truncation across repeated reloads.
    oversized = "Long raw " + ("z" * 40_000) + f" {fake_token}"
    raw_doc2 = json.loads(state_path.read_text(encoding="utf-8"))
    raw_doc2["last_assistant_text"] = oversized
    raw_doc2["last_assistant_text_truncated"] = False
    state_path.write_text(json.dumps(raw_doc2), encoding="utf-8")

    with state_mod.locked_conversation_state(
        state_dir, conv_id, privacy_mode="full"
    ) as st:
      capped_once = st["last_assistant_text"]
      self.assertTrue(st["last_assistant_text_truncated"])
      self.assertNotIn("FAKE_DOWNGRADE_TOKEN", capped_once)
      self.assertLessEqual(
          len(capped_once), schema.MAX_FIELD_CHARS + len("...[TRUNCATED]")
      )

    with state_mod.locked_conversation_state(
        state_dir, conv_id, privacy_mode="full"
    ) as st:
      self.assertEqual(st["last_assistant_text"], capped_once)
      self.assertTrue(st["last_assistant_text_truncated"])
      self.assertNotIn("......[TRUNCATED]", st["last_assistant_text"])

    # Under metadata_only, loading drops the text completely.
    with state_mod.locked_conversation_state(
        state_dir, conv_id, privacy_mode="metadata_only"
    ) as st:
      self.assertEqual(st["last_assistant_text"], "")
      self.assertFalse(st["last_assistant_text_truncated"])

  def test_turn1_rows_share_one_trace_when_session_start_tails_the_prompt(self) -> None:
    env = self._hook_env("turn_ids")
    tfile = self.root / "turn_ids.jsonl"
    conv_id = "conv-turn-ids"
    captured: list[dict] = []
    base = {
        "conversationId": conv_id,
        "workspacePaths": [str(self.ws)],
        "transcriptPath": str(tfile),
    }

    def append(step: dict) -> None:
      with open(tfile, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(step) + "\n")

    def fire(event: str, **fields: object) -> None:
      hook_entrypoint.handle_hook(
          event,
          {**base, **fields},
          env=env,
          enqueue_fn=lambda _c, r: captured.extend(r),
      )

    # Antigravity writes USER_INPUT (step 0) before SessionStart fires, then
    # fires PreInvocation for turn 1. invocationNum counts model calls within
    # a turn and starts at 0.
    append({
        "step_index": 0,
        "source": "USER_EXPLICIT",
        "type": "USER_INPUT",
        "status": "DONE",
        "content": "Fix the test",
    })
    fire("SessionStart")
    fire("PreInvocation", invocationNum=0, lastUserInput="Fix the test")
    append({
        "step_index": 1,
        "type": "PLANNER_RESPONSE",
        "status": "DONE",
        "model": "gemini-2.5-pro",
        "content": "Running it.",
        "tool_calls": [{"name": "run_command", "args": {"command": "pytest"}}],
    })
    fire(
        "PreToolUse",
        stepIdx=2,
        toolCall={"name": "run_command", "id": "call-1", "args": {"command": "pytest"}},
    )
    append({
        "step_index": 2,
        "type": "RUN_COMMAND",
        "status": "DONE",
        "exit_code": 0,
        "content": "1 passed",
    })
    fire("PostToolUse", stepIdx=2, toolCall={"name": "run_command", "id": "call-1"})
    append({
        "step_index": 3,
        "type": "PLANNER_RESPONSE",
        "status": "DONE",
        "model": "gemini-2.5-pro",
        "content": "Done.",
    })
    fire("PostInvocation", invocationNum=0)
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    # Turn 2 repeats the prompt; its USER_INPUT lands after PreInvocation.
    fire("PreInvocation", invocationNum=0, lastUserInput="Fix the test")
    append({
        "step_index": 4,
        "source": "USER_EXPLICIT",
        "type": "USER_INPUT",
        "status": "DONE",
        "content": "Fix the test",
    })
    append({
        "step_index": 5,
        "type": "PLANNER_RESPONSE",
        "status": "DONE",
        "model": "gemini-2.5-pro",
        "content": "Still passing.",
    })
    fire("Stop", executionNum=2, terminationReason="COMPLETED", fullyIdle=True)

    expected_types = {
        1: [
            "USER_MESSAGE_RECEIVED",
            "INVOCATION_STARTING",
            "LLM_RESPONSE",
            "TOOL_STARTING",
            "TOOL_COMPLETED",
            "LLM_RESPONSE",
            "AGENT_RESPONSE",
            "INVOCATION_COMPLETED",
        ],
        2: [
            "USER_MESSAGE_RECEIVED",
            "INVOCATION_STARTING",
            "LLM_RESPONSE",
            "AGENT_RESPONSE",
            "INVOCATION_COMPLETED",
        ],
    }
    turn_ids: dict[str, tuple[str, str]] = {}
    for inv_num, types in expected_types.items():
      inv_id = f"{conv_id}:inv-{inv_num}"
      rows = [r for r in captured if r["invocation_id"] == inv_id]
      start = next(r for r in rows if r["event_type"] == "INVOCATION_STARTING")
      turn_ids[inv_id] = (start["trace_id"], start["span_id"])
      with self.subTest(turn=inv_num):
        self.assertEqual(sorted(r["event_type"] for r in rows), sorted(types))
        self.assertEqual({r["trace_id"] for r in rows}, {start["trace_id"]})
        for r in rows:
          if r["event_type"] in ("INVOCATION_STARTING", "INVOCATION_COMPLETED"):
            self.assertEqual(r["span_id"], start["span_id"])
          else:
            self.assertEqual(r["parent_span_id"], start["span_id"], r["event_type"])
    self.assertNotEqual(
        turn_ids[f"{conv_id}:inv-1"][0], turn_ids[f"{conv_id}:inv-2"][0]
    )

  def test_hook_that_opens_turn_before_pre_invocation_reuses_turn1_ids(self) -> None:
    env = self._hook_env("open_turn")
    tfile = self.root / "open_turn.jsonl"
    conv_id = "conv-open-turn"
    captured: list[dict] = []
    base = {
        "conversationId": conv_id,
        "workspacePaths": [str(self.ws)],
        "transcriptPath": str(tfile),
    }
    tfile.write_text(
        json.dumps({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "content": "Fix the test",
        })
        + "\n",
        encoding="utf-8",
    )
    # PreInvocation never reaches the plugin (for example it lost the state
    # lock), so PostToolUse and Stop open turn 1 themselves.
    for event, fields in (
        ("SessionStart", {}),
        ("PostToolUse", {"stepIdx": 1, "toolCall": {"name": "read_file", "id": "c1"}}),
        ("Stop", {"executionNum": 1, "terminationReason": "COMPLETED"}),
    ):
      hook_entrypoint.handle_hook(
          event,
          {**base, **fields},
          env=env,
          enqueue_fn=lambda _c, r: captured.extend(r),
      )
    rows = [r for r in captured if r["invocation_id"] == f"{conv_id}:inv-1"]
    self.assertEqual(
        sorted(r["event_type"] for r in rows),
        ["INVOCATION_COMPLETED", "TOOL_COMPLETED", "USER_MESSAGE_RECEIVED"],
    )
    done = next(r for r in rows if r["event_type"] == "INVOCATION_COMPLETED")
    self.assertEqual({r["trace_id"] for r in rows}, {done["trace_id"]})
    for r in rows:
      if r is not done:
        self.assertEqual(r["parent_span_id"], done["span_id"], r["event_type"])

  def test_iso_timestamp_normalizes_arbitrary_fractional_seconds_and_offsets(self) -> None:
    from datetime import datetime as real_datetime  # noqa: PLC0415

    # Strict Python 3.9/3.10 fromisoformat simulator: rejects trailing Z/z,
    # compact [+-]HHMM offsets, and fractional lengths other than 0, 3, or 6
    # digits, so this test fails on Python 3.11+ too if normalization regresses.
    class _StrictPy39Datetime(real_datetime):
      @classmethod
      def fromisoformat(cls, date_string: str) -> real_datetime:
        if date_string.endswith(("Z", "z")):
          raise ValueError(f"Invalid isoformat string (Z): {date_string!r}")
        if re.search(r"[+-]\d{4}$", date_string):
          raise ValueError(
              f"Invalid isoformat string (compact tz): {date_string!r}"
          )
        m = re.search(r"\.(\d+)", date_string)
        if m is not None and len(m.group(1)) not in (3, 6):
          raise ValueError(
              f"Invalid isoformat string (frac len {len(m.group(1))}): {date_string!r}"
          )
        return real_datetime.fromisoformat(date_string)

    cases = [
        ("2026-01-01T00:00:00.5Z", "2026-01-01T00:00:00.500000Z"),
        ("2026-01-01T00:00:00.12Z", "2026-01-01T00:00:00.120000Z"),
        ("2026-01-01T00:00:00.123Z", "2026-01-01T00:00:00.123000Z"),
        ("2026-01-01T00:00:00.1234Z", "2026-01-01T00:00:00.123400Z"),
        ("2026-01-01T00:00:00.12345Z", "2026-01-01T00:00:00.123450Z"),
        ("2026-01-01T00:00:00.123456Z", "2026-01-01T00:00:00.123456Z"),
        ("2026-01-01T00:00:00.1234567Z", "2026-01-01T00:00:00.123456Z"),
        ("2026-01-01T00:00:00.12345678Z", "2026-01-01T00:00:00.123456Z"),
        ("2026-01-01T00:00:00.123456789Z", "2026-01-01T00:00:00.123456Z"),
        ("2026-01-01T00:00:00.123456789z", "2026-01-01T00:00:00.123456Z"),
        ("2026-01-01T00:00:00.123456789+05:30", "2025-12-31T18:30:00.123456Z"),
        ("2026-01-01T00:00:00.123456789+0530", "2025-12-31T18:30:00.123456Z"),
        ("2026-01-01T00:00:00+0530", "2025-12-31T18:30:00.000000Z"),
        ("2026-01-01t00:00:00.5z", "2026-01-01T00:00:00.500000Z"),
        ("2026-01-01T00:00:00.7-07:00", "2026-01-01T07:00:00.700000Z"),
        ("2026-01-01T00:00:00.987654321", "2026-01-01T00:00:00.987654Z"),
        ("2026-01-01T00:00:00z", "2026-01-01T00:00:00.000000Z"),
    ]
    for raw_ts, expected in cases:
      with self.subTest(raw=raw_ts):
        self.assertEqual(schema.iso_timestamp(raw_ts), expected)
        with mock.patch.object(schema, "datetime", _StrictPy39Datetime):
          self.assertEqual(schema.iso_timestamp(raw_ts), expected)

    # Invalid malformed string (not a time+offset) and UTC-overflow boundaries
    # MUST fall back safely to now() rather than misparsing or raising OverflowError.
    self.assertEqual(schema._normalize_rfc3339("2026-01-01-1234"), "2026-01-01-1234")
    for fallback_raw in (
        "2026-01-01-1234",
        "0001-01-01T00:00:00.123456789+0530",
        "9999-12-31T23:00:00-05:00",
    ):
      with self.subTest(fallback_raw=fallback_raw):
        out = schema.iso_timestamp(fallback_raw)
        self.assertNotEqual(out, "2026-01-01T12:34:00.000000Z")
        self.assertRegex(out, r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")
        self.assertNotIn(out[:4], ("0001", "9999"))

  def test_post_invocation_fallback_llm_response_pending_and_deterministic_id(self) -> None:
    env = self._hook_env("postinv_fallback")
    tfile = self.root / "postinv_fallback.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-postinv-fb"
    base = {
        "conversationId": conv_id,
        "workspacePaths": [str(self.ws)],
        "transcriptPath": str(tfile),
        "modelName": "gemini-2.5-pro",
    }

    def fire(event: str, **fields: object) -> list[dict]:
      out: list[dict] = []
      hook_entrypoint.handle_hook(
          event,
          {**base, **fields},
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire("PreInvocation", invocationNum=0, lastUserInput="explain this")
    # PostInvocation fires before PLANNER_RESPONSE flushes to transcript.
    rows_call0 = fire(
        "PostInvocation",
        invocationNum=0,
        modelOutput="Draft answer.",
        modelThinking="Reasoning.",
    )
    fb_rows0 = [r for r in rows_call0 if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(fb_rows0), 1)
    fb0 = fb_rows0[0]
    fb0_attrs = json.loads(fb0["attributes"])
    self.assertEqual(fb0_attrs["source"], "hook")
    self.assertTrue(fb0_attrs.get("transcript_pending"))
    self.assertNotIn("step_type", fb0_attrs)
    self.assertNotIn("usage_metadata", fb0_attrs)

    # Duplicate retry of the same PostInvocation(invocationNum=0) yields the
    # exact same deterministic event_id so downstream dedup collapses it.
    rows_call0_retry = fire(
        "PostInvocation",
        invocationNum=0,
        modelOutput="Draft answer.",
        modelThinking="Reasoning.",
    )
    fb_retry = [r for r in rows_call0_retry if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(fb_retry), 1)
    self.assertEqual(fb_retry[0]["event_id"], fb0["event_id"])

    # Next model call (invocationNum=1) within the same turn gets a distinct deterministic event_id.
    fire("PreInvocation", invocationNum=1, lastUserInput="explain this")
    rows_call1 = fire(
        "PostInvocation",
        invocationNum=1,
        modelOutput="Second answer.",
    )
    fb_rows1 = [r for r in rows_call1 if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(fb_rows1), 1)
    self.assertNotEqual(fb_rows1[0]["event_id"], fb0["event_id"])
    self.assertTrue(json.loads(fb_rows1[0]["attributes"]).get("transcript_pending"))

    # Late PLANNER_RESPONSE arrives before Stop: verify fallback attributes
    # match downstream dedup expectations alongside the later transcript row.
    with open(tfile, "a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({
              "step_index": 2,
              "source": "MODEL",
              "type": "PLANNER_RESPONSE",
              "status": "DONE",
              "created_at": "2026-12-01T18:40:02Z",
              "model": "gemini-2.5-pro",
              "input_tokens": 500,
              "output_tokens": 80,
              "content": "Second answer.",
          })
          + "\n"
      )
    stop_rows = fire(
        "Stop",
        executionNum=1,
        terminationReason="COMPLETED",
        fullyIdle=True,
    )
    auth_llms = [r for r in stop_rows if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(auth_llms), 1)
    auth = auth_llms[0]
    auth_attrs = json.loads(auth["attributes"])
    fb1_attrs = json.loads(fb_rows1[0]["attributes"])
    self.assertEqual(auth["timestamp"], "2026-12-01T18:40:02.000000Z")
    self.assertEqual(auth["session_id"], fb_rows1[0]["session_id"])
    self.assertEqual(auth["invocation_id"], fb_rows1[0]["invocation_id"])
    self.assertNotEqual(auth["event_id"], fb_rows1[0]["event_id"])
    self.assertEqual(fb1_attrs["source"], "hook")
    self.assertTrue(fb1_attrs["transcript_pending"])
    self.assertNotIn("step_type", fb1_attrs)
    self.assertNotIn("usage_metadata", fb1_attrs)
    self.assertEqual(auth_attrs["step_type"], "PLANNER_RESPONSE")
    self.assertIn("usage_metadata", auth_attrs)
    self.assertNotIn("transcript_pending", auth_attrs)

    # Distinct PostInvocation fallbacks without invocationNum in the same turn
    # MUST receive distinct event_ids rather than colliding on baseline.
    fire("PreInvocation", lastUserInput="without call num")
    no_num_1 = [
        r
        for r in fire("PostInvocation", modelOutput="First partial fallback.")
        if r["event_type"] == "LLM_RESPONSE"
    ]
    no_num_2 = [
        r
        for r in fire("PostInvocation", modelOutput="Second partial fallback.")
        if r["event_type"] == "LLM_RESPONSE"
    ]
    self.assertEqual(len(no_num_1), 1)
    self.assertEqual(len(no_num_2), 1)
    self.assertEqual(no_num_1[0]["invocation_id"], no_num_2[0]["invocation_id"])
    self.assertNotEqual(no_num_1[0]["event_id"], no_num_2[0]["event_id"])

  def test_session_start_backlog_batch_and_nonzero_first_invocation_num(self) -> None:
    env = self._hook_env("backlog_nonzero")
    tfile = self.root / "backlog_nonzero.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-backlog-nz"
    base = {
        "conversationId": conv_id,
        "workspacePaths": [str(self.ws)],
        "transcriptPath": str(tfile),
    }

    def append(step: dict) -> None:
      with open(tfile, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(step) + "\n")

    def fire(event: str, **fields: object) -> list[dict]:
      out: list[dict] = []
      hook_entrypoint.handle_hook(
          event,
          {**base, **fields},
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    # Turn 1 completes normally.
    append({
        "step_index": 0,
        "source": "USER_EXPLICIT",
        "type": "USER_INPUT",
        "status": "DONE",
        "content": "turn 1 prompt",
    })
    t1_rows = fire("SessionStart")
    t1_rows += fire("PreInvocation", invocationNum=0, lastUserInput="turn 1 prompt")
    t1_rows += fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
    t1_start = next(r for r in t1_rows if r["event_type"] == "INVOCATION_STARTING")
    t1_trace = t1_start["trace_id"]
    t1_inv = t1_start["invocation_id"]
    t1_span = t1_start["span_id"]

    # Backlog arrives before next SessionStart:
    # - step 1: late tool step from Turn 1
    # - steps 2..3: an unhooked completed backlog turn (USER_INPUT + PLANNER_RESPONSE)
    # - step 4: the new live turn's USER_INPUT
    append({
        "step_index": 1,
        "source": "MODEL",
        "type": "RUN_COMMAND",
        "status": "DONE",
        "exit_code": 0,
        "content": "late turn 1 tool output",
    })
    append({
        "step_index": 2,
        "source": "USER_EXPLICIT",
        "type": "USER_INPUT",
        "status": "DONE",
        "content": "backlog turn prompt",
    })
    append({
        "step_index": 3,
        "source": "MODEL",
        "type": "PLANNER_RESPONSE",
        "status": "DONE",
        "model": "gemini-2.5-pro",
        "content": "backlog turn answer",
    })
    append({
        "step_index": 4,
        "source": "USER_EXPLICIT",
        "type": "USER_INPUT",
        "status": "DONE",
        "content": "live turn prompt",
    })

    ss_rows = fire("SessionStart")
    by_step = {
        json.loads(r["attributes"])["step_index"]: r
        for r in ss_rows
        if r["event_type"] != "STATE_DELTA"
    }
    self.assertEqual(set(by_step.keys()), {1, 2, 3, 4})

    # Late Turn 1 tool step MUST keep Turn 1's trace/invocation/span IDs.
    self.assertEqual(by_step[1]["trace_id"], t1_trace)
    self.assertEqual(by_step[1]["invocation_id"], t1_inv)
    self.assertEqual(by_step[1]["parent_span_id"], t1_span)

    # Backlog turn steps 2 & 3 share one distinct turn (NOT Turn 1 and NOT Live Turn).
    self.assertEqual(by_step[2]["trace_id"], by_step[3]["trace_id"])
    self.assertEqual(by_step[2]["invocation_id"], by_step[3]["invocation_id"])
    self.assertNotEqual(by_step[2]["trace_id"], t1_trace)
    self.assertNotEqual(by_step[2]["invocation_id"], t1_inv)

    # Live turn step 4 gets its own pre-seeded trace/invocation distinct from both.
    live_trace = by_step[4]["trace_id"]
    live_inv = by_step[4]["invocation_id"]
    live_span = by_step[4]["parent_span_id"]
    self.assertNotEqual(live_trace, t1_trace)
    self.assertNotEqual(live_trace, by_step[2]["trace_id"])
    self.assertNotEqual(live_inv, t1_inv)
    self.assertNotEqual(live_inv, by_step[2]["invocation_id"])

    # PreInvocation starts with NON-ZERO invocationNum=1 -> MUST adopt the
    # pre-seeded trace instead of orphaning SessionStart's USER_MESSAGE_RECEIVED!
    pre1_rows = fire("PreInvocation", invocationNum=1, lastUserInput="live turn prompt")
    self.assertEqual(
        [r["event_type"] for r in pre1_rows], ["INVOCATION_STARTING"]
    )
    self.assertEqual(pre1_rows[0]["trace_id"], live_trace)
    self.assertEqual(pre1_rows[0]["invocation_id"], live_inv)
    self.assertEqual(pre1_rows[0]["span_id"], live_span)

    # Subsequent continuation PreInvocation(invocationNum=2) stays in the same
    # turn without emitting a second INVOCATION_STARTING.
    pre2_rows = fire("PreInvocation", invocationNum=2, lastUserInput="live turn prompt")
    self.assertEqual(
        [r for r in pre2_rows if r["event_type"] == "INVOCATION_STARTING"], []
    )
    stop_rows = fire("Stop", executionNum=2, terminationReason="COMPLETED", fullyIdle=True)
    stop_done = next(r for r in stop_rows if r["event_type"] == "INVOCATION_COMPLETED")
    self.assertEqual(stop_done["trace_id"], live_trace)
    self.assertEqual(stop_done["invocation_id"], live_inv)
    self.assertEqual(stop_done["span_id"], live_span)

    # Late prior-turn-only steps (NO USER_INPUT) at SessionStart stay on the
    # prior turn and do NOT pre-seed a new turn.
    append({
        "step_index": 5,
        "source": "MODEL",
        "type": "RUN_COMMAND",
        "status": "DONE",
        "exit_code": 0,
        "content": "late live turn tool",
    })
    late_only_rows = fire("SessionStart")
    late_tool = next(r for r in late_only_rows if r["event_type"] == "TOOL_COMPLETED")
    self.assertEqual(late_tool["trace_id"], live_trace)
    self.assertEqual(late_tool["invocation_id"], live_inv)
    next_pre = fire("PreInvocation", invocationNum=0, lastUserInput="turn after late")
    next_start = next(r for r in next_pre if r["event_type"] == "INVOCATION_STARTING")
    self.assertNotEqual(next_start["trace_id"], live_trace)
    self.assertNotEqual(next_start["invocation_id"], live_inv)
    fire("Stop", executionNum=3, terminationReason="COMPLETED", fullyIdle=True)

    # Pure-backlog SessionStart slice with a completed PLANNER_RESPONSE refreshes
    # last_assistant_text and last_assistant_text_bytes cleanly.
    append({
        "step_index": 6,
        "source": "USER_EXPLICIT",
        "type": "USER_INPUT",
        "status": "DONE",
        "content": "completed backlog prompt",
    })
    append({
        "step_index": 7,
        "source": "MODEL",
        "type": "PLANNER_RESPONSE",
        "status": "DONE",
        "model": "gemini-2.5-pro",
        "content": "pure backlog reply",
    })
    fire("SessionStart")
    backlog_state = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertEqual(backlog_state["last_assistant_text"], "pure backlog reply")
    self.assertEqual(
        backlog_state["last_assistant_text_bytes"],
        len("pure backlog reply".encode("utf-8")),
    )

  def test_state_private_dir_tightening_fd_safety_and_stop_cleanup(self) -> None:
    import spool as spool_mod  # noqa: PLC0415
    import state as state_mod  # noqa: PLC0415

    # 1. Owned 0755 state_dir is tightened to 0700 (matching doctor check);
    #    0770 / 0777 / symlink / non-dir / wrong UID are still refused.
    if os.name == "posix":
      dir_755 = self.root / "st_0755"
      dir_755.mkdir()
      os.chmod(dir_755, 0o755)
      state_mod.ensure_private_dir(dir_755)
      self.assertEqual(stat.S_IMODE(os.lstat(dir_755).st_mode), 0o700)
      ok, msg = spool_mod.check_dir_security(dir_755)
      self.assertTrue(ok, msg)

      for bad_mode in (0o770, 0o777):
        with self.subTest(bad_mode=oct(bad_mode)):
          bad_dir = self.root / f"st_{bad_mode:o}"
          bad_dir.mkdir()
          os.chmod(bad_dir, bad_mode)
          with self.assertRaises(PermissionError):
            state_mod.ensure_private_dir(bad_dir)
          self.assertEqual(stat.S_IMODE(os.lstat(bad_dir).st_mode), bad_mode)

      sym_dir = self.root / "st_sym"
      os.symlink(dir_755, sym_dir)
      with self.assertRaises(PermissionError):
        state_mod.ensure_private_dir(sym_dir)

      reg_file = self.root / "st_file"
      reg_file.write_text("x", encoding="utf-8")
      with self.assertRaises(PermissionError):
        state_mod.ensure_private_dir(reg_file)

      wrong_uid_dir = self.root / "st_wrong_uid"
      wrong_uid_dir.mkdir()
      os.chmod(wrong_uid_dir, 0o755)
      with mock.patch.object(state_mod, "_euid", return_value=os.geteuid() + 1):
        with self.assertRaises(PermissionError):
          state_mod.ensure_private_dir(wrong_uid_dir)
      self.assertEqual(stat.S_IMODE(os.lstat(wrong_uid_dir).st_mode), 0o755)

    # 2. fd double-close guard: if writing/reading fails after os.fdopen takes
    #    ownership, os.close MUST NOT be called a second time on that fd.
    err_state_dir = self.root / "st_fd_guard"
    state_mod.ensure_private_dir(err_state_dir)
    real_fdopen = os.fdopen
    real_close = os.close
    double_closes: list[int] = []

    class _FailingWriteHandle:
      def __init__(self, inner: object) -> None:
        self._inner = inner

      def __enter__(self) -> _FailingWriteHandle:
        return self

      def __exit__(self, *exc_info: object) -> None:
        self._inner.close()  # type: ignore[attr-defined]

      def write(self, _data: str) -> int:
        raise OSError("disk full")

    opened_err_fds: list[int] = []

    def _wrap_fdopen(fd: int, *args: object, **kwargs: object) -> object:
      opened_err_fds.append(fd)
      return _FailingWriteHandle(real_fdopen(fd, *args, **kwargs))

    def _spy_close(fd: int) -> None:
      if fd in opened_err_fds:
        double_closes.append(fd)
      real_close(fd)

    with (
        mock.patch.object(state_mod.os, "fdopen", side_effect=_wrap_fdopen),
        mock.patch.object(state_mod.os, "close", side_effect=_spy_close),
    ):
      state_mod.append_error_log(err_state_dir, "boom")
    self.assertEqual(
        double_closes, [], f"Double-closed fd(s) in append_error_log: {double_closes}"
    )

    # Also verify _read_state_file and _write_state_atomic never double-close fds.
    bad_utf8_state = err_state_dir / "conv-bad-utf8.json"
    bad_utf8_state.write_bytes(b"\xff\xfe\xfd")
    read_closed: list[int] = []
    with mock.patch.object(
        state_mod.os, "close", side_effect=lambda fd: (read_closed.append(fd), real_close(fd))
    ):
      loaded_default = state_mod._read_state_file(bad_utf8_state, "conv-bad-utf8")
    self.assertEqual(loaded_default["conversation_id"], "conv-bad-utf8")
    self.assertEqual(read_closed, [], f"Double-closed fd(s) in _read_state_file: {read_closed}")

    opened_write_fds: list[int] = []
    write_double_closes: list[int] = []

    def _wrap_write_fdopen(fd: int, *args: object, **kwargs: object) -> object:
      opened_write_fds.append(fd)
      return _FailingWriteHandle(real_fdopen(fd, *args, **kwargs))

    def _spy_write_close(fd: int) -> None:
      if fd in opened_write_fds:
        write_double_closes.append(fd)
      real_close(fd)

    with (
        mock.patch.object(state_mod.os, "fdopen", side_effect=_wrap_write_fdopen),
        mock.patch.object(state_mod.os, "close", side_effect=_spy_write_close),
    ):
      with self.assertRaises(OSError):
        state_mod._write_state_atomic(
            err_state_dir / "conv-write-err.json",
            state_mod._default_state("conv-write-err"),
        )
    self.assertEqual(
        write_double_closes,
        [],
        f"Double-closed fd(s) in _write_state_atomic: {write_double_closes}",
    )
    self.assertEqual(list(err_state_dir.glob("*.tmp")), [])

    # 3. Stop invokes cleanup_stale_states best-effort when enabled & state_dir exists.
    env = self._hook_env("stop_cleanup")
    st_dir = Path(env["BQAA_STATE_DIR"])
    state_mod.ensure_private_dir(st_dir)
    stale_json = st_dir / "conv-000000000000000000000000.json"
    stale_lock = st_dir / "conv-000000000000000000000000.lock"
    fresh_json = st_dir / "conv-111111111111111111111111.json"
    stale_json.write_text("{}", encoding="utf-8")
    stale_lock.write_text("", encoding="utf-8")
    fresh_json.write_text("{}", encoding="utf-8")
    old_mtime = time.time() - (10 * 86_400)
    os.utime(stale_json, (old_mtime, old_mtime))
    os.utime(stale_lock, (old_mtime, old_mtime))

    # PreToolUse must NOT run stale cleanup.
    hook_entrypoint.handle_hook(
        "PreToolUse",
        {
            "conversationId": "conv-active-cleanup",
            "workspacePaths": [str(self.ws)],
            "toolCall": {"name": "read_file", "id": "tc-cl"},
            "stepIdx": 1,
        },
        env=env,
        enqueue_fn=lambda _c, _r: [],
    )
    self.assertTrue(stale_json.exists())

    # Stop runs best-effort cleanup and removes stale files while keeping fresh ones.
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": "conv-active-cleanup",
            "workspacePaths": [str(self.ws)],
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env,
        enqueue_fn=lambda _c, _r: [],
    )
    self.assertFalse(stale_json.exists())
    self.assertFalse(stale_lock.exists())
    self.assertTrue(fresh_json.exists())

  def test_cleanup_stale_states_protects_active_and_locked_pairs(self) -> None:
    import state as state_mod  # noqa: PLC0415

    st_dir = self.root / "st_pair_safety"
    state_mod.ensure_private_dir(st_dir)
    now = time.time()
    old_mtime = now - (8 * 86_400)

    # 1. Active conversation: .lock > 7d old while sibling .json is fresh ->
    #    MUST NOT unlink either .lock or .json.
    active_lock = st_dir / "conv-aaaa00000000000000000001.lock"
    active_json = st_dir / "conv-aaaa00000000000000000001.json"
    active_lock.write_text("", encoding="utf-8")
    active_json.write_text("{}", encoding="utf-8")
    os.utime(active_lock, (old_mtime, old_mtime))

    removed_active = state_mod.cleanup_stale_states(st_dir)
    self.assertEqual(removed_active, 0)
    self.assertTrue(active_lock.exists(), "Active .lock must not be unlinked")
    self.assertTrue(active_json.exists(), "Fresh .json must not be unlinked")

    # 2. locked_conversation_state refreshes stale .lock mtime on acquisition.
    conv_refresh = "conv-refresh-lock-mtime"
    prefix = state_mod._state_prefix(conv_refresh)
    refresh_lock = st_dir / f"{prefix}.lock"
    refresh_lock.write_text("", encoding="utf-8")
    os.utime(refresh_lock, (old_mtime, old_mtime))
    with state_mod.locked_conversation_state(st_dir, conv_refresh) as st:
      st["invocation_num"] = 1
    self.assertGreaterEqual(os.lstat(refresh_lock).st_mtime, now - 5.0)

    # 3. Expired pair (both > 7d) with an active held flock -> MUST NOT unlink
    #    either file while the lock is held.
    held_lock = st_dir / "conv-bbbb00000000000000000002.lock"
    held_json = st_dir / "conv-bbbb00000000000000000002.json"
    held_lock.write_text("", encoding="utf-8")
    held_json.write_text("{}", encoding="utf-8")
    os.utime(held_lock, (old_mtime, old_mtime))
    os.utime(held_json, (old_mtime, old_mtime))

    if state_mod.fcntl is not None:
      held_fd = os.open(held_lock, os.O_RDWR)
      try:
        state_mod.fcntl.flock(held_fd, state_mod.fcntl.LOCK_EX)
        removed_held = state_mod.cleanup_stale_states(st_dir)
        self.assertEqual(removed_held, 0)
        self.assertTrue(held_lock.exists(), "Held expired .lock must survive")
        self.assertTrue(held_json.exists(), "Held expired .json must survive")
      finally:
        state_mod.fcntl.flock(held_fd, state_mod.fcntl.LOCK_UN)
        os.close(held_fd)

    # 4. Once unlocked, truly expired pair IS removed cleanly (both files).
    removed_expired = state_mod.cleanup_stale_states(st_dir)
    self.assertEqual(removed_expired, 2)
    self.assertFalse(held_lock.exists())
    self.assertFalse(held_json.exists())
    self.assertTrue(active_lock.exists())
    self.assertTrue(active_json.exists())

  def test_session_start_backlog_repros_abc_and_prefix_late_flush(self) -> None:
    def _make_harness(tag: str, conv_id: str):
      env = self._hook_env(tag)
      tfile = self.root / f"{tag}.jsonl"
      tfile.write_text("", encoding="utf-8")
      base = {
          "conversationId": conv_id,
          "workspacePaths": [str(self.ws)],
          "transcriptPath": str(tfile),
      }

      def append(step: dict) -> None:
        with open(tfile, "a", encoding="utf-8") as fh:
          fh.write(json.dumps(step) + "\n")

      def fire(event: str, **fields: object) -> list[dict]:
        out: list[dict] = []
        hook_entrypoint.handle_hook(
            event,
            {**base, **fields},
            env=env,
            enqueue_fn=lambda _c, r: out.extend(r),
        )
        return out

      return env, append, fire

    # Repro A: preseed p1 -> unhooked a1 + backlog p2/a2 + live p3 ->
    # SessionStart -> PreInvocation(0, p3) MUST mint inv-3 (never attach p3 to inv-1).
    _, app_a, fire_a = _make_harness("repro_a", "conv-repro-a")
    app_a({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "p1"})
    ss1_a = fire_a("SessionStart")
    p1_row = next(r for r in ss1_a if r["event_type"] == "USER_MESSAGE_RECEIVED")
    self.assertEqual(p1_row["invocation_id"], "conv-repro-a:inv-1")

    app_a({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "a1"})
    app_a({"step_index": 2, "type": "USER_INPUT", "status": "DONE", "content": "p2"})
    app_a({"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "a2"})
    app_a({"step_index": 4, "type": "USER_INPUT", "status": "DONE", "content": "p3"})
    ss2_a = fire_a("SessionStart")
    by_step_a = {
        json.loads(r["attributes"])["step_index"]: r
        for r in ss2_a
        if r["event_type"] != "STATE_DELTA"
    }
    self.assertEqual(by_step_a[1]["invocation_id"], "conv-repro-a:inv-1")
    self.assertEqual(by_step_a[2]["invocation_id"], "conv-repro-a:inv-2")
    self.assertEqual(by_step_a[3]["invocation_id"], "conv-repro-a:inv-2")
    self.assertEqual(by_step_a[4]["invocation_id"], "conv-repro-a:inv-3")
    self.assertNotEqual(by_step_a[4]["trace_id"], p1_row["trace_id"])

    pre_a = fire_a("PreInvocation", invocationNum=0, lastUserInput="p3")
    self.assertEqual([r["event_type"] for r in pre_a], ["INVOCATION_STARTING"])
    self.assertEqual(pre_a[0]["invocation_id"], "conv-repro-a:inv-3")
    self.assertEqual(pre_a[0]["trace_id"], by_step_a[4]["trace_id"])
    self.assertEqual(json.loads(pre_a[0]["attributes"])["invocation_num"], 3)

    # Repro B: pure backlog turn (inv-2) followed by a later SessionStart with
    # a late trailing RUN_COMMAND MUST attach to inv-2 (NOT stale inv-1).
    _, app_b, fire_b = _make_harness("repro_b", "conv-repro-b")
    app_b({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "t1"})
    fire_b("SessionStart")
    fire_b("PreInvocation", invocationNum=0, lastUserInput="t1")
    fire_b("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    app_b({"step_index": 1, "type": "USER_INPUT", "status": "DONE", "content": "t2"})
    app_b({"step_index": 2, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "t2 ans"})
    ss_b1 = fire_b("SessionStart")
    t2_user = next(r for r in ss_b1 if r["event_type"] == "USER_MESSAGE_RECEIVED")
    self.assertEqual(t2_user["invocation_id"], "conv-repro-b:inv-2")

    app_b({"step_index": 3, "type": "RUN_COMMAND", "status": "DONE", "exit_code": 0, "content": "late tool"})
    ss_b2 = fire_b("SessionStart")
    late_b = next(r for r in ss_b2 if r["event_type"] == "TOOL_COMPLETED")
    self.assertEqual(late_b["invocation_id"], "conv-repro-b:inv-2")
    self.assertEqual(late_b["trace_id"], t2_user["trace_id"])

    # Repro C: crashed Turn 1 (turn_active=True, no Stop), then SessionStart(p2)
    # -> PreInvocation(0, p2) MUST mint inv-2 for p2 and adopt it cleanly.
    _, app_c, fire_c = _make_harness("repro_c", "conv-repro-c")
    app_c({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "crash-p1"})
    fire_c("SessionStart")
    pre_c1 = fire_c("PreInvocation", invocationNum=0, lastUserInput="crash-p1")
    t1_trace_c = pre_c1[0]["trace_id"]

    app_c({"step_index": 1, "type": "USER_INPUT", "status": "DONE", "content": "recover-p2"})
    ss_c2 = fire_c("SessionStart")
    p2_user_c = next(r for r in ss_c2 if r["event_type"] == "USER_MESSAGE_RECEIVED")
    self.assertEqual(p2_user_c["invocation_id"], "conv-repro-c:inv-2")
    self.assertNotEqual(p2_user_c["trace_id"], t1_trace_c)

    pre_c2 = fire_c("PreInvocation", invocationNum=0, lastUserInput="recover-p2")
    self.assertEqual([r["event_type"] for r in pre_c2], ["INVOCATION_STARTING"])
    self.assertEqual(pre_c2[0]["invocation_id"], "conv-repro-c:inv-2")
    self.assertEqual(pre_c2[0]["trace_id"], p2_user_c["trace_id"])
    self.assertEqual(pre_c2[0]["span_id"], p2_user_c["parent_span_id"])

    # Step 2 prefix + late pending_hook_user_hashes flush: a non-USER_INPUT
    # prefix step before a late-flushed Turn 1 USER_INPUT+PLANNER_RESPONSE MUST
    # keep Turn 1's PLANNER_RESPONSE on inv-1 while minting inv-2 for live p2.
    _, app_d, fire_d = _make_harness("repro_d", "conv-repro-d")
    pre_d1 = fire_d("PreInvocation", invocationNum=0, lastUserInput="late-p1")
    t1_start_d = next(r for r in pre_d1 if r["event_type"] == "INVOCATION_STARTING")
    fire_d("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    app_d({"step_index": 0, "type": "CHECKPOINT", "status": "DONE", "content": "meta"})
    app_d({"step_index": 1, "type": "USER_INPUT", "status": "DONE", "content": "late-p1"})
    app_d({"step_index": 2, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "late-a1"})
    app_d({"step_index": 3, "type": "USER_INPUT", "status": "DONE", "content": "live-p2"})
    ss_d2 = fire_d("SessionStart")
    by_step_d = {
        json.loads(r["attributes"])["step_index"]: r
        for r in ss_d2
        if r["event_type"] != "STATE_DELTA"
    }
    self.assertNotIn(1, by_step_d)  # deduplicated against pending_hook_user_hashes
    self.assertEqual(by_step_d[2]["invocation_id"], "conv-repro-d:inv-1")
    self.assertEqual(by_step_d[2]["trace_id"], t1_start_d["trace_id"])
    self.assertEqual(by_step_d[3]["invocation_id"], "conv-repro-d:inv-2")
    self.assertNotEqual(by_step_d[3]["trace_id"], t1_start_d["trace_id"])

  def test_resume_after_ttl_cleanup_preserves_replay_checkpoint_and_dedups_prompt(self) -> None:
    import state as state_mod  # noqa: PLC0415

    # 1. Hook-first -> flush -> age 8 days -> another chat Stop -> resume:
    #    must emit exactly 1 USER_MESSAGE_RECEIVED row for the Day-0 prompt
    #    and never replay stale transcript rows or collide invocation_id.
    env = self._hook_env("ttl_resume")
    st_dir = Path(env["BQAA_STATE_DIR"])
    tfile = self.root / "ttl_resume.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_a = "conv-ttl-resume-a"
    conv_b = "conv-ttl-stopper-b"
    all_rows_a: list[dict] = []

    def append_a(step: dict) -> None:
      with open(tfile, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(step) + "\n")

    def fire_a(event: str, **fields: object) -> list[dict]:
      out: list[dict] = []
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": conv_a,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **fields,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      all_rows_a.extend(out)
      return out

    prompt1 = "Explain why the build failed on Tuesday"
    reply1 = "Missing dependency in BUILD."
    fire_a("SessionStart")
    fire_a("PreInvocation", invocationNum=0, lastUserInput=prompt1)
    append_a({
        "step_index": 0,
        "source": "USER_EXPLICIT",
        "type": "USER_INPUT",
        "status": "DONE",
        "content": prompt1,
    })
    append_a({
        "step_index": 1,
        "source": "MODEL",
        "type": "PLANNER_RESPONSE",
        "status": "DONE",
        "model": "gemini-2.5-pro",
        "content": reply1,
    })
    fire_a("PostInvocation", invocationNum=0, modelOutput=reply1)
    fire_a("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    # Age conv_a state & lock by 8 days (> 7-day TTL).
    digest_a = state_mod._state_prefix(conv_a)[len("conv-") :]
    conv_json_a = st_dir / f"conv-{digest_a}.json"
    conv_lock_a = st_dir / f"conv-{digest_a}.lock"
    replay_a = st_dir / f"replay-{digest_a}.json"
    old_mtime = time.time() - (8 * 86_400)
    os.utime(conv_json_a, (old_mtime, old_mtime))
    os.utime(conv_lock_a, (old_mtime, old_mtime))

    # Another chat runs Stop -> cleanup_stale_states expires conv_a into a
    # content-free replay checkpoint.
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_b,
            "workspacePaths": [str(self.ws)],
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env,
        enqueue_fn=lambda _c, _r: [],
    )
    self.assertFalse(conv_json_a.exists())
    self.assertFalse(conv_lock_a.exists())
    self.assertTrue(replay_a.exists())
    if os.name == "posix":
      self.assertEqual(stat.S_IMODE(os.lstat(replay_a).st_mode), 0o600)
    replay_raw = replay_a.read_text(encoding="utf-8")
    self.assertNotIn(prompt1, replay_raw)
    self.assertNotIn(reply1, replay_raw)
    self.assertNotIn(conv_a, replay_raw)
    self.assertNotIn(str(tfile), replay_raw)

    # A second Stop on conv_b does NOT purge the fresh replay checkpoint.
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_b,
            "workspacePaths": [str(self.ws)],
            "executionNum": 2,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env,
        enqueue_fn=lambda _c, _r: [],
    )
    self.assertTrue(replay_a.exists())

    # Resume conv_a after 8 days: SessionStart + Turn 2 prompt.
    resume_ss = fire_a("SessionStart")
    self.assertEqual(
        [r["event_type"] for r in resume_ss],
        ["STATE_DELTA"],
        f"Unexpected transcript replay on resume: {resume_ss}",
    )
    prompt2 = "Now add the missing dep"
    fire_a("PreInvocation", invocationNum=0, lastUserInput=prompt2)
    append_a({
        "step_index": 2,
        "source": "USER_EXPLICIT",
        "type": "USER_INPUT",
        "status": "DONE",
        "content": prompt2,
    })
    append_a({
        "step_index": 3,
        "source": "MODEL",
        "type": "PLANNER_RESPONSE",
        "status": "DONE",
        "model": "gemini-2.5-pro",
        "content": "Added.",
    })
    fire_a("Stop", executionNum=2, terminationReason="COMPLETED", fullyIdle=True)

    user_rows = [
        r for r in all_rows_a if r["event_type"] == "USER_MESSAGE_RECEIVED"
    ]
    self.assertEqual(len(user_rows), 2)
    self.assertEqual(
        [json.loads(r["content"])["text_summary"] for r in user_rows],
        [prompt1, prompt2],
    )
    self.assertEqual(user_rows[0]["invocation_id"], f"{conv_a}:inv-1")
    self.assertEqual(user_rows[1]["invocation_id"], f"{conv_a}:inv-2")
    self.assertEqual(
        len([r for r in all_rows_a if r["event_type"] == "LLM_RESPONSE"]), 2
    )
    self.assertTrue(conv_json_a.exists())
    self.assertFalse(replay_a.exists())

    # 2. Delayed transcript flush AFTER Day-0 Stop + 8-day TTL expiration + resume:
    #    SessionStart sees late step 0 USER_INPUT and must still deduplicate it
    #    against pending_hook_user_hashes preserved in the replay checkpoint.
    conv_c = "conv-ttl-late-flush-c"
    tfile_c = self.root / "ttl_late_c.jsonl"
    tfile_c.write_text("", encoding="utf-8")
    all_rows_c: list[dict] = []

    def fire_c(event: str, **fields: object) -> list[dict]:
      out: list[dict] = []
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": conv_c,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile_c),
              **fields,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      all_rows_c.extend(out)
      return out

    prompt_c = "Late flushed prompt before 8 day pause"
    fire_c("PreInvocation", invocationNum=0, lastUserInput=prompt_c)
    fire_c("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    digest_c = state_mod._state_prefix(conv_c)[len("conv-") :]
    conv_json_c = st_dir / f"conv-{digest_c}.json"
    conv_lock_c = st_dir / f"conv-{digest_c}.lock"
    replay_c = st_dir / f"replay-{digest_c}.json"
    os.utime(conv_json_c, (old_mtime, old_mtime))
    os.utime(conv_lock_c, (old_mtime, old_mtime))

    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_b,
            "workspacePaths": [str(self.ws)],
            "executionNum": 3,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env,
        enqueue_fn=lambda _c, _r: [],
    )
    self.assertFalse(conv_json_c.exists())
    self.assertTrue(replay_c.exists())

    with open(tfile_c, "a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({
              "step_index": 0,
              "source": "USER_EXPLICIT",
              "type": "USER_INPUT",
              "status": "DONE",
              "content": prompt_c,
          })
          + "\n"
      )
      fh.write(
          json.dumps({
              "step_index": 1,
              "source": "MODEL",
              "type": "PLANNER_RESPONSE",
              "status": "DONE",
              "model": "gemini-2.5-pro",
              "content": "Late reply",
          })
          + "\n"
      )

    resume_c = fire_c("SessionStart")
    user_rows_c = [
        r for r in all_rows_c if r["event_type"] == "USER_MESSAGE_RECEIVED"
    ]
    self.assertEqual(len(user_rows_c), 1)
    late_llm_c = [r for r in resume_c if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(late_llm_c), 1)
    self.assertEqual(late_llm_c[0]["invocation_id"], f"{conv_c}:inv-1")

    # 3. Replay checkpoints also expire once older than replay_ttl_s (90d).
    ancient_replay = st_dir / "replay-cccc00000000000000000003.json"
    ancient_replay.write_text('{"version":1,"invocation_num":1}', encoding="utf-8")
    ancient_mtime = time.time() - (91 * 86_400)
    os.utime(ancient_replay, (ancient_mtime, ancient_mtime))
    removed_ancient = state_mod.cleanup_stale_states(st_dir)
    self.assertEqual(removed_ancient, 1)
    self.assertFalse(ancient_replay.exists())

  def test_session_start_resume_after_tool_call_does_not_duplicate_prompt(self) -> None:
    for idx, session_last_user in enumerate(("", "Inspect server logs")):
      with self.subTest(session_last_user=session_last_user):
        env = self._hook_env(f"resume_tool_{idx}")
        tfile = self.root / f"resume_tool_{idx}.jsonl"
        tfile.write_text(
            "\n".join([
                json.dumps({
                    "step_index": 0,
                    "source": "USER_EXPLICIT",
                    "type": "USER_INPUT",
                    "status": "DONE",
                    "content": "Inspect server logs",
                }),
                json.dumps({
                    "step_index": 1,
                    "source": "MODEL",
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "model": "gemini-2.5-pro",
                    "content": "",
                    "tool_calls": [{
                        "id": "tc-1",
                        "name": "run_command",
                        "args_json": json.dumps({"command": "ls"}),
                    }],
                }),
                json.dumps({
                    "step_index": 2,
                    "type": "RUN_COMMAND",
                    "status": "DONE",
                    "command": "ls",
                    "content": "app.log",
                    "exit_code": 0,
                }),
            ])
            + "\n",
            encoding="utf-8",
        )
        conv_id = f"conv-resume-tool-{idx}"
        all_rows: list[dict[str, object]] = []

        def fire(event_name: str, **extra: object) -> list[dict[str, object]]:
          out: list[dict[str, object]] = []
          hook_entrypoint.handle_hook(
              event_name,
              {
                  "conversationId": conv_id,
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tfile),
                  **extra,
              },
              env=env,
              enqueue_fn=lambda _c, r: out.extend(r),
          )
          all_rows.extend(out)
          return out

        start_rows = fire("SessionStart", lastUserInput=session_last_user)
        start_users = [
            r for r in start_rows if r["event_type"] == "USER_MESSAGE_RECEIVED"
        ]
        self.assertEqual(len(start_users), 1)
        self.assertEqual(start_users[0]["invocation_id"], f"{conv_id}:inv-1")

        pre_rows = fire(
            "PreInvocation",
            invocationNum=1,
            lastUserInput="Inspect server logs",
            initialNumSteps=3,
        )
        self.assertEqual(
            [r for r in pre_rows if r["event_type"] == "USER_MESSAGE_RECEIVED"],
            [],
        )
        self.assertEqual(
            [r for r in pre_rows if r["event_type"] == "INVOCATION_STARTING"][0][
                "invocation_id"
            ],
            f"{conv_id}:inv-1",
        )

        with open(tfile, "a", encoding="utf-8") as fh:
          fh.write(
              json.dumps({
                  "step_index": 3,
                  "source": "MODEL",
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "model": "gemini-2.5-pro",
                  "content": "Found clean logs.",
              })
              + "\n"
          )

        fire("PostInvocation", invocationNum=1, modelOutput="Found clean logs.")
        fire(
            "Stop",
            executionNum=1,
            terminationReason="COMPLETED",
            fullyIdle=True,
        )

        user_rows = [
            r for r in all_rows if r["event_type"] == "USER_MESSAGE_RECEIVED"
        ]
        self.assertEqual(len(user_rows), 1)
        self.assertEqual(
            {
                r["invocation_id"]
                for r in all_rows
                if r.get("invocation_id")
            },
            {f"{conv_id}:inv-1"},
        )

  def test_cleanup_stale_states_keeps_source_state_when_checkpoint_write_fails(
      self,
  ) -> None:
    import state as state_mod  # noqa: PLC0415

    env = self._hook_env("ckpt_fail_closed")
    st_dir = Path(env["BQAA_STATE_DIR"])
    tfile = self.root / "ckpt_fail_closed.jsonl"
    tfile.write_text(
        json.dumps({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "content": "Preserve cursor on disk error",
        })
        + "\n",
        encoding="utf-8",
    )
    conv_id = "conv-ckpt-fail-closed"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 0,
            "lastUserInput": "Preserve cursor on disk error",
        },
        env=env,
        enqueue_fn=lambda _c, _r: [],
    )
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env,
        enqueue_fn=lambda _c, _r: [],
    )

    digest = state_mod._state_prefix(conv_id)[len("conv-") :]
    conv_json = st_dir / f"conv-{digest}.json"
    conv_lock = st_dir / f"conv-{digest}.lock"
    replay_json = st_dir / f"replay-{digest}.json"
    before_doc = json.loads(conv_json.read_text(encoding="utf-8"))
    saved_offset = int(before_doc["transcript_offset"])
    self.assertGreater(saved_offset, 0)

    old_mtime = time.time() - (8 * 86_400)
    os.utime(conv_json, (old_mtime, old_mtime))
    os.utime(conv_lock, (old_mtime, old_mtime))

    with mock.patch.object(
        state_mod, "_write_json_atomic", side_effect=OSError("disk full")
    ):
      removed_write_err = state_mod.cleanup_stale_states(st_dir)
    self.assertEqual(removed_write_err, 0)
    self.assertTrue(conv_json.exists())
    self.assertTrue(conv_lock.exists())
    self.assertFalse(replay_json.exists())

    if os.name == "posix" and os.geteuid() != 0:
      os.chmod(conv_json, 0o000)
      try:
        removed_perm_err = state_mod.cleanup_stale_states(st_dir)
      finally:
        os.chmod(conv_json, 0o600)
      self.assertEqual(removed_perm_err, 0)
      self.assertTrue(conv_json.exists())
      self.assertTrue(conv_lock.exists())
      self.assertFalse(replay_json.exists())

    real_os_open = state_mod.os.open

    def _failing_open(
        path: object, flags: int, mode: int = 0o777, *args: object, **kwargs: object
    ) -> int:
      if str(path) == str(conv_json):
        raise OSError(errno.EIO, "simulated I/O error", str(path))
      return real_os_open(path, flags, mode, *args, **kwargs)

    with mock.patch.object(state_mod.os, "open", side_effect=_failing_open):
      removed_read_err = state_mod.cleanup_stale_states(st_dir)
    self.assertEqual(removed_read_err, 0)
    self.assertTrue(conv_json.exists())
    self.assertTrue(conv_lock.exists())
    self.assertFalse(replay_json.exists())

    with state_mod.locked_conversation_state(st_dir, conv_id) as st:
      self.assertEqual(st["invocation_num"], 1)
      self.assertEqual(st["transcript_offset"], saved_offset)
      self.assertEqual(st["emitted_steps"], [0])

  def test_ttl_cleanup_preserves_open_tool_timing_turn_active_and_preseed(
      self,
  ) -> None:
    import state as state_mod  # noqa: PLC0415

    env = self._hook_env("ttl_open_tool_and_preseed")
    st_dir = Path(env["BQAA_STATE_DIR"])

    # Part A: Open tool left waiting across 8-day TTL expiration.
    conv_open = "conv-ttl-open-tool"
    conv_other = "conv-ttl-cleaner"
    clock_ms = [1_000_000]
    all_open_rows: list[dict[str, object]] = []

    def fire_open(event_name: str, **extra: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          event_name,
          {
              "conversationId": conv_open,
              "workspacePaths": [str(self.ws)],
              **extra,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      all_open_rows.extend(out)
      return out

    with mock.patch.object(
        hook_entrypoint, "_now_ms", side_effect=lambda: clock_ms[0]
    ):
      fire_open(
          "PreInvocation",
          invocationNum=0,
          lastUserInput="Approve sensitive command",
      )
      pre_tool_rows = fire_open(
          "PreToolUse",
          toolCall={
              "name": "run_command",
              "id": "tc-wait-8d",
              "args": {"command": "echo sensitive_arg"},
          },
          stepIdx=1,
      )
      pre_span_id = pre_tool_rows[0]["span_id"]

      digest_open = state_mod._state_prefix(conv_open)[len("conv-") :]
      conv_json_open = st_dir / f"conv-{digest_open}.json"
      conv_lock_open = st_dir / f"conv-{digest_open}.lock"
      replay_open = st_dir / f"replay-{digest_open}.json"
      old_mtime = time.time() - (8 * 86_400)
      os.utime(conv_json_open, (old_mtime, old_mtime))
      os.utime(conv_lock_open, (old_mtime, old_mtime))

      hook_entrypoint.handle_hook(
          "Stop",
          {
              "conversationId": conv_other,
              "workspacePaths": [str(self.ws)],
              "executionNum": 1,
              "terminationReason": "COMPLETED",
              "fullyIdle": True,
          },
          env=env,
          enqueue_fn=lambda _c, _r: [],
      )
      self.assertFalse(conv_json_open.exists())
      self.assertTrue(replay_open.exists())

      replay_text = replay_open.read_text(encoding="utf-8")
      replay_doc = json.loads(replay_text)
      self.assertNotIn("Approve sensitive command", replay_text)
      self.assertNotIn("echo sensitive_arg", replay_text)
      self.assertNotIn("last_assistant_text", replay_doc)
      self.assertTrue(replay_doc["turn_active"])
      self.assertFalse(replay_doc["turn_preseeded"])
      self.assertIn("tc-wait-8d", replay_doc["open_tool_spans"])

      clock_ms[0] = 1_005_500
      post_tool_rows = fire_open(
          "PostToolUse",
          toolCall={"name": "run_command", "id": "tc-wait-8d"},
          stepIdx=1,
          result="ok",
      )
      self.assertEqual(len(post_tool_rows), 1)
      self.assertEqual(post_tool_rows[0]["event_type"], "TOOL_COMPLETED")
      self.assertEqual(
          post_tool_rows[0]["invocation_id"], f"{conv_open}:inv-1"
      )
      self.assertEqual(post_tool_rows[0]["span_id"], pre_span_id)
      self.assertEqual(
          json.loads(str(post_tool_rows[0]["latency_ms"])),
          {"total_ms": 5500},
      )

      cont_rows = fire_open(
          "PreInvocation",
          invocationNum=1,
          lastUserInput="Approve sensitive command",
      )
      self.assertEqual(
          [r for r in cont_rows if r["event_type"] == "USER_MESSAGE_RECEIVED"],
          [],
      )
      self.assertEqual(
          [r for r in cont_rows if r["event_type"] == "INVOCATION_STARTING"],
          [],
      )
      fire_open("PostInvocation", invocationNum=1, modelOutput="Finished")
      stop_rows = fire_open(
          "Stop",
          executionNum=1,
          terminationReason="COMPLETED",
          fullyIdle=True,
      )
      self.assertEqual(
          [r for r in stop_rows if r["event_type"] == "INVOCATION_COMPLETED"][0][
              "invocation_id"
          ],
          f"{conv_open}:inv-1",
      )

    self.assertEqual(
        len([
            r
            for r in all_open_rows
            if r["event_type"] == "USER_MESSAGE_RECEIVED"
        ]),
        1,
    )

    # Part B: turn_preseeded=True survives 8-day TTL expiration without
    # re-emitting the paused prompt on resume, while completed turns after TTL
    # still emit repeated prompts.
    conv_pre = "conv-ttl-preseeded"
    tfile_pre = self.root / "ttl_preseeded.jsonl"
    prompt_pre = "Continue preseeded prompt across TTL"
    tfile_pre.write_text(
        json.dumps({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "content": prompt_pre,
        })
        + "\n",
        encoding="utf-8",
    )
    all_pre_rows: list[dict[str, object]] = []

    def fire_pre(event_name: str, **extra: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          event_name,
          {
              "conversationId": conv_pre,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile_pre),
              **extra,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      all_pre_rows.extend(out)
      return out

    start_pre = fire_pre("SessionStart", lastUserInput="")
    self.assertEqual(
        len([r for r in start_pre if r["event_type"] == "USER_MESSAGE_RECEIVED"]),
        1,
    )

    digest_pre = state_mod._state_prefix(conv_pre)[len("conv-") :]
    conv_json_pre = st_dir / f"conv-{digest_pre}.json"
    conv_lock_pre = st_dir / f"conv-{digest_pre}.lock"
    replay_pre = st_dir / f"replay-{digest_pre}.json"
    os.utime(conv_json_pre, (old_mtime, old_mtime))
    os.utime(conv_lock_pre, (old_mtime, old_mtime))
    state_mod.cleanup_stale_states(st_dir)
    self.assertFalse(conv_json_pre.exists())
    self.assertTrue(replay_pre.exists())
    replay_pre_text = replay_pre.read_text(encoding="utf-8")
    self.assertNotIn(prompt_pre, replay_pre_text)
    self.assertTrue(json.loads(replay_pre_text)["turn_preseeded"])

    resume_pre = fire_pre(
        "PreInvocation", invocationNum=0, lastUserInput=prompt_pre
    )
    self.assertEqual(
        [r for r in resume_pre if r["event_type"] == "USER_MESSAGE_RECEIVED"],
        [],
    )
    self.assertEqual(
        [r for r in resume_pre if r["event_type"] == "INVOCATION_STARTING"][0][
            "invocation_id"
        ],
        f"{conv_pre}:inv-1",
    )

  def test_inactive_preseeded_turn_does_not_absorb_different_prompt(
      self,
  ) -> None:
    env = self._hook_env("preseed_mismatch")
    tfile = self.root / "preseed_mismatch.jsonl"
    prompt_a = "Original paused prompt"
    prompt_b = "Completely different follow-up"
    tfile.write_text(
        json.dumps({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "content": prompt_a,
        })
        + "\n",
        encoding="utf-8",
    )
    conv_id = "conv-preseed-mismatch"
    all_rows: list[dict[str, object]] = []

    def fire(event_name: str, **extra: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          event_name,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **extra,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      all_rows.extend(out)
      return out

    start_rows = fire("SessionStart", lastUserInput="")
    self.assertEqual(
        [r for r in start_rows if r["event_type"] == "USER_MESSAGE_RECEIVED"][0][
            "invocation_id"
        ],
        f"{conv_id}:inv-1",
    )

    pre_b = fire("PreInvocation", invocationNum=0, lastUserInput=prompt_b)
    inv_b_users = [
        r for r in pre_b if r["event_type"] == "USER_MESSAGE_RECEIVED"
    ]
    inv_b_starts = [
        r for r in pre_b if r["event_type"] == "INVOCATION_STARTING"
    ]
    self.assertEqual(len(inv_b_users), 1)
    self.assertEqual(inv_b_users[0]["invocation_id"], f"{conv_id}:inv-2")
    self.assertEqual(inv_b_starts[0]["invocation_id"], f"{conv_id}:inv-2")
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    # Repeating prompt_a later MUST still emit under inv-3 because its abandoned
    # pre-seed hash was cleared on mismatch.
    pre_a_again = fire("PreInvocation", invocationNum=0, lastUserInput=prompt_a)
    inv_a_users = [
        r for r in pre_a_again if r["event_type"] == "USER_MESSAGE_RECEIVED"
    ]
    self.assertEqual(len(inv_a_users), 1)
    self.assertEqual(inv_a_users[0]["invocation_id"], f"{conv_id}:inv-3")

  def test_delayed_batch_with_two_pending_hook_prompts_keeps_per_turn_invocations(
      self,
  ) -> None:
    env = self._hook_env("delayed_two_pending")
    tfile = self.root / "delayed_two_pending.jsonl"
    conv_id = "conv-delayed-two"
    all_rows: list[dict[str, object]] = []

    def fire(event_name: str, **extra: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          event_name,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **extra,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      all_rows.extend(out)
      return out

    p1_rows = fire("PreInvocation", invocationNum=0, lastUserInput="First delayed prompt")
    t1_trace = p1_rows[0]["trace_id"]
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    p2_rows = fire("PreInvocation", invocationNum=0, lastUserInput="Second delayed prompt")
    t2_trace = p2_rows[0]["trace_id"]
    fire("Stop", executionNum=2, terminationReason="COMPLETED", fullyIdle=True)

    tfile.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "First delayed prompt",
            }),
            json.dumps({
                "step_index": 1,
                "source": "MODEL",
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "model": "gemini-2.5-pro",
                "content": "First answer",
            }),
            json.dumps({
                "step_index": 2,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "Second delayed prompt",
            }),
            json.dumps({
                "step_index": 3,
                "source": "MODEL",
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "model": "gemini-2.5-pro",
                "content": "Second answer",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )

    session_rows = fire("SessionStart")
    self.assertEqual(
        [r for r in session_rows if r["event_type"] == "USER_MESSAGE_RECEIVED"],
        [],
    )
    llm_rows = [r for r in session_rows if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(llm_rows), 2)
    self.assertEqual(llm_rows[0]["invocation_id"], f"{conv_id}:inv-1")
    self.assertEqual(llm_rows[0]["trace_id"], t1_trace)
    self.assertEqual(llm_rows[1]["invocation_id"], f"{conv_id}:inv-2")
    self.assertEqual(llm_rows[1]["trace_id"], t2_trace)

    p3_rows = fire("PreInvocation", invocationNum=0, lastUserInput="Third prompt")
    self.assertEqual(
        [r for r in p3_rows if r["event_type"] == "USER_MESSAGE_RECEIVED"][0][
            "invocation_id"
        ],
        f"{conv_id}:inv-3",
    )
    self.assertEqual(
        len([r for r in all_rows if r["event_type"] == "USER_MESSAGE_RECEIVED"]),
        3,
    )

  def test_concurrent_cleanup_and_lock_acquisition_preserves_mutual_exclusion(
      self,
  ) -> None:
    import state as state_mod  # noqa: PLC0415

    if state_mod.fcntl is None:
      self.skipTest("POSIX fcntl unavailable")

    st_dir = self.root / "concurrent_cleanup_lock_state"
    state_mod.ensure_private_dir(st_dir)
    conv_id = "conv-lock-cleanup-race"
    digest = state_mod._state_prefix(conv_id)[len("conv-") :]
    conv_json = st_dir / f"conv-{digest}.json"
    conv_lock = st_dir / f"conv-{digest}.lock"

    with state_mod.locked_conversation_state(st_dir, conv_id) as st:
      st["invocation_num"] = 10
      st["transcript_offset"] = 128

    old_mtime = time.time() - (8 * 86_400)
    os.utime(conv_json, (old_mtime, old_mtime))
    os.utime(conv_lock, (old_mtime, old_mtime))

    worker_a_blocked_on_old = threading.Event()
    worker_b_in_cs = threading.Event()
    release_worker_b = threading.Event()
    race_injected = [False]
    worker_a_old_ino: list[int | None] = [None]
    active_lock = threading.Lock()
    active_workers = [0]
    max_concurrent = [0]
    errors: list[BaseException] = []

    def _run_worker() -> None:
      try:
        with state_mod.locked_conversation_state(
            st_dir, conv_id, lock_timeout_s=5.0
        ) as st:
          with active_lock:
            active_workers[0] += 1
            if active_workers[0] > max_concurrent[0]:
              max_concurrent[0] = active_workers[0]
            concurrent_now = max_concurrent[0]
          if concurrent_now > 1:
            release_worker_b.set()
          if threading.current_thread().name == "worker-b":
            worker_b_in_cs.set()
            self.assertTrue(release_worker_b.wait(timeout=5.0))
          st["invocation_num"] = int(st.get("invocation_num") or 0) + 1
      except BaseException as exc:  # pragma: no cover - surfaced in assertEqual
        release_worker_b.set()
        errors.append(exc)
      finally:
        with active_lock:
          if active_workers[0] > 0:
            active_workers[0] -= 1

    worker_a = threading.Thread(target=_run_worker, name="worker-a")
    worker_b = threading.Thread(target=_run_worker, name="worker-b")

    real_flock = state_mod.fcntl.flock
    real_unlink = state_mod.os.unlink

    def _spy_flock(fd: int, op: int) -> None:
      try:
        real_flock(fd, op)
      except BlockingIOError:
        if threading.current_thread().name == "worker-a":
          cur_ino = os.fstat(fd).st_ino
          if worker_a_old_ino[0] is None:
            worker_a_old_ino[0] = cur_ino
            worker_a_blocked_on_old.set()
          elif worker_b_in_cs.is_set() and cur_ino != worker_a_old_ino[0]:
            release_worker_b.set()
        raise

    def _spy_unlink(target: object, *args: object, **kwargs: object) -> None:
      if (
          not race_injected[0]
          and str(target) == str(conv_lock)
      ):
        race_injected[0] = True
        worker_a.start()
        self.assertTrue(worker_a_blocked_on_old.wait(timeout=5.0))
        real_unlink(target, *args, **kwargs)
        worker_b.start()
        self.assertTrue(worker_b_in_cs.wait(timeout=5.0))
        return
      real_unlink(target, *args, **kwargs)

    with (
        mock.patch.object(
            state_mod.fcntl, "flock", side_effect=_spy_flock
        ),
        mock.patch.object(state_mod.os, "unlink", side_effect=_spy_unlink),
    ):
      state_mod.cleanup_stale_states(st_dir)
      worker_a.join(timeout=5.0)
      worker_b.join(timeout=5.0)
    self.assertFalse(worker_a.is_alive())
    self.assertFalse(worker_b.is_alive())
    self.assertEqual(errors, [])
    self.assertTrue(race_injected[0])
    self.assertEqual(max_concurrent[0], 1)

    with state_mod.locked_conversation_state(st_dir, conv_id) as final_st:
      self.assertEqual(final_st["invocation_num"], 12)
      self.assertEqual(final_st["transcript_offset"], 128)

  def test_session_start_resume_after_non_tool_planner_force_continue_no_dup_prompt(
      self,
  ) -> None:
    # 1. Resumed conversation ends in a non-tool PLANNER_RESPONSE, then a
    #    force_continue PostInvocation hook continues the turn into
    #    PreInvocation(invocationNum=1): USER_MESSAGE_RECEIVED MUST emit once
    #    and all turn events stay on inv-1.
    for idx, (session_last_user, fire_post_before_pre) in enumerate((
        ("", False),
        ("Investigate latency spike", False),
        ("Investigate latency spike", True),
    )):
      with self.subTest(
          session_last_user=session_last_user,
          fire_post_before_pre=fire_post_before_pre,
      ):
        env = self._hook_env(f"resume_force_cont_{idx}")
        tfile = self.root / f"resume_force_cont_{idx}.jsonl"
        prompt = "Investigate latency spike"
        tfile.write_text(
            "\n".join([
                json.dumps({
                    "step_index": 0,
                    "source": "USER_EXPLICIT",
                    "type": "USER_INPUT",
                    "status": "DONE",
                    "content": prompt,
                }),
                json.dumps({
                    "step_index": 1,
                    "source": "MODEL",
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "model": "gemini-2.5-pro",
                    "content": "Initial findings look clean.",
                }),
            ])
            + "\n",
            encoding="utf-8",
        )
        conv_id = f"conv-resume-fc-{idx}"
        all_rows: list[dict[str, object]] = []

        def fire(event_name: str, **extra: object) -> list[dict[str, object]]:
          out: list[dict[str, object]] = []
          hook_entrypoint.handle_hook(
              event_name,
              {
                  "conversationId": conv_id,
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tfile),
                  **extra,
              },
              env=env,
              enqueue_fn=lambda _c, r: out.extend(r),
          )
          all_rows.extend(out)
          return out

        start_rows = fire("SessionStart", lastUserInput=session_last_user)
        start_users = [
            r for r in start_rows if r["event_type"] == "USER_MESSAGE_RECEIVED"
        ]
        self.assertEqual(len(start_users), 1)
        self.assertEqual(start_users[0]["invocation_id"], f"{conv_id}:inv-1")

        if fire_post_before_pre:
          post0_rows = fire(
              "PostInvocation",
              invocationNum=0,
              modelOutput="Initial findings look clean.",
          )
          self.assertEqual(
              [r for r in post0_rows if r["event_type"] == "LLM_RESPONSE"], []
          )

        pre1_rows = fire(
            "PreInvocation",
            invocationNum=1,
            lastUserInput=prompt,
            initialNumSteps=2,
        )
        self.assertEqual(
            [r for r in pre1_rows if r["event_type"] == "USER_MESSAGE_RECEIVED"],
            [],
        )
        self.assertEqual(
            [r["event_type"] for r in pre1_rows], ["INVOCATION_STARTING"]
        )
        self.assertEqual(pre1_rows[0]["invocation_id"], f"{conv_id}:inv-1")
        self.assertEqual(pre1_rows[0]["trace_id"], start_users[0]["trace_id"])

        with open(tfile, "a", encoding="utf-8") as fh:
          fh.write(
              json.dumps({
                  "step_index": 2,
                  "source": "MODEL",
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "model": "gemini-2.5-pro",
                  "content": "Continued verification complete.",
              })
              + "\n"
          )

        fire(
            "PostInvocation",
            invocationNum=1,
            modelOutput="Continued verification complete.",
        )
        fire(
            "Stop",
            executionNum=1,
            terminationReason="COMPLETED",
            fullyIdle=True,
        )

        user_rows = [
            r for r in all_rows if r["event_type"] == "USER_MESSAGE_RECEIVED"
        ]
        self.assertEqual(len(user_rows), 1)
        self.assertEqual(
            {r["invocation_id"] for r in all_rows if r.get("invocation_id")},
            {f"{conv_id}:inv-1"},
        )
        self.assertEqual(
            len({r["trace_id"] for r in all_rows if r["event_type"] != "STATE_DELTA"}),
            1,
        )

    # 2. Normal completed turn at SessionStart followed by a genuinely NEW turn
    #    (different prompt, or invocationNum=0 repeating the same prompt) starts
    #    a new invocation cleanly.
    for mode, pre_mc, next_prompt, append_user_step in (
        ("new_diff_zero", 0, "Different next prompt", False),
        ("new_diff_one", 1, "Different next prompt", False),
        ("new_same_zero", 0, "Completed turn prompt", False),
        ("new_same_one_transcript_user_input", 1, "Completed turn prompt", True),
    ):
      with self.subTest(mode=mode):
        env_n = self._hook_env(f"resume_completed_{mode}")
        tfile_n = self.root / f"resume_completed_{mode}.jsonl"
        tfile_n.write_text(
            "\n".join([
                json.dumps({
                    "step_index": 0,
                    "source": "USER_EXPLICIT",
                    "type": "USER_INPUT",
                    "status": "DONE",
                    "content": "Completed turn prompt",
                }),
                json.dumps({
                    "step_index": 1,
                    "source": "MODEL",
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "model": "gemini-2.5-pro",
                    "content": "Completed turn reply.",
                }),
            ])
            + "\n",
            encoding="utf-8",
        )
        conv_n = f"conv-resume-norm-{mode}"
        captured_n: list[dict[str, object]] = []
        hook_entrypoint.handle_hook(
            "SessionStart",
            {
                "conversationId": conv_n,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tfile_n),
            },
            env=env_n,
            enqueue_fn=lambda _c, r: captured_n.extend(r),
        )
        if append_user_step:
          with tfile_n.open("a", encoding="utf-8") as fh:
            fh.write(
                json.dumps({
                    "step_index": 2,
                    "source": "USER_EXPLICIT",
                    "type": "USER_INPUT",
                    "status": "DONE",
                    "content": next_prompt,
                })
                + "\n"
            )
        pre_n: list[dict[str, object]] = []
        hook_entrypoint.handle_hook(
            "PreInvocation",
            {
                "conversationId": conv_n,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tfile_n),
                "invocationNum": pre_mc,
                "lastUserInput": next_prompt,
            },
            env=env_n,
            enqueue_fn=lambda _c, r: pre_n.extend(r),
        )
        pre_users = [r for r in pre_n if r["event_type"] == "USER_MESSAGE_RECEIVED"]
        pre_starts = [r for r in pre_n if r["event_type"] == "INVOCATION_STARTING"]
        self.assertEqual(len(pre_users), 1)
        self.assertEqual(len(pre_starts), 1)
        self.assertEqual(pre_users[0]["invocation_id"], f"{conv_n}:inv-2")
        self.assertEqual(pre_starts[0]["invocation_id"], f"{conv_n}:inv-2")

  def test_metadata_only_paused_turn_across_ttl_preserves_agent_response_bytes(
      self,
  ) -> None:
    import state as state_mod  # noqa: PLC0415

    env = self._hook_env("ttl_metadata_only")
    env["BQAA_PRIVACY_MODE"] = "metadata_only"
    st_dir = Path(env["BQAA_STATE_DIR"])
    conv_id = "conv-ttl-meta-only"
    secret_reply = "Confidential 30-byte reply!!"
    reply_bytes = len(secret_reply.encode("utf-8"))
    captured: list[dict[str, object]] = []

    def fire(event_name: str, **extra: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          event_name,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "modelName": "gemini-2.5-pro",
              **extra,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      captured.extend(out)
      return out

    fire("PreInvocation", invocationNum=0, lastUserInput="Sensitive prompt")
    fire("PostInvocation", invocationNum=0, modelOutput=secret_reply)

    digest = state_mod._state_prefix(conv_id)[len("conv-") :]
    conv_json = st_dir / f"conv-{digest}.json"
    conv_lock = st_dir / f"conv-{digest}.lock"
    replay_json = st_dir / f"replay-{digest}.json"
    old_mtime = time.time() - (8 * 86_400)
    os.utime(conv_json, (old_mtime, old_mtime))
    os.utime(conv_lock, (old_mtime, old_mtime))
    state_mod.cleanup_stale_states(st_dir)
    self.assertFalse(conv_json.exists())
    self.assertTrue(replay_json.exists())

    replay_raw = replay_json.read_text(encoding="utf-8")
    replay_doc = json.loads(replay_raw)
    self.assertNotIn("Confidential", replay_raw)
    self.assertNotIn("last_assistant_text", replay_doc)
    self.assertEqual(replay_doc["last_assistant_text_bytes"], reply_bytes)

    stop_rows = fire(
        "Stop",
        executionNum=1,
        terminationReason="CANCELLED",
        fullyIdle=True,
    )
    agent_rows = [r for r in stop_rows if r["event_type"] == "AGENT_RESPONSE"]
    self.assertEqual(len(agent_rows), 1)
    self.assertEqual(agent_rows[0]["invocation_id"], f"{conv_id}:inv-1")
    self.assertEqual(
        json.loads(str(agent_rows[0]["content"])),
        {"response_bytes": reply_bytes},
    )

  def test_unreadable_replay_checkpoint_does_not_reset_invocation_or_unlink_checkpoint(
      self,
  ) -> None:
    import state as state_mod  # noqa: PLC0415

    env = self._hook_env("unreadable_replay")
    st_dir = Path(env["BQAA_STATE_DIR"])
    tfile = self.root / "unreadable_replay.jsonl"
    tfile.write_text(
        json.dumps({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "content": "Day 0 prompt",
        })
        + "\n",
        encoding="utf-8",
    )
    conv_id = "conv-unreadable-replay"

    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 0,
            "lastUserInput": "Day 0 prompt",
        },
        env=env,
        enqueue_fn=lambda _c, _r: [],
    )
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env,
        enqueue_fn=lambda _c, _r: [],
    )

    digest = state_mod._state_prefix(conv_id)[len("conv-") :]
    conv_json = st_dir / f"conv-{digest}.json"
    conv_lock = st_dir / f"conv-{digest}.lock"
    replay_json = st_dir / f"replay-{digest}.json"
    old_mtime = time.time() - (8 * 86_400)
    os.utime(conv_json, (old_mtime, old_mtime))
    os.utime(conv_lock, (old_mtime, old_mtime))
    state_mod.cleanup_stale_states(st_dir)
    self.assertFalse(conv_json.exists())
    self.assertTrue(replay_json.exists())

    # 1. Real permission error on replay_json must NOT look like empty state,
    #    must NOT unlink replay_json, and must fail-open cleanly via main().
    if os.name == "posix" and os.geteuid() != 0:
      os.chmod(replay_json, 0o000)
      try:
        with self.assertRaises(PermissionError):
          with state_mod.locked_conversation_state(st_dir, conv_id):
            pass
        self.assertTrue(replay_json.exists())
        self.assertFalse(conv_json.exists())

        payload = json.dumps({
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 0,
            "lastUserInput": "Day 8 prompt",
        })
        with (
            mock.patch.dict(os.environ, env, clear=False),
            mock.patch.object(sys, "stdin", io.StringIO(payload)),
            mock.patch.object(sys, "stdout", new_callable=io.StringIO),
        ):
          rc = hook_entrypoint.main(["hook_entrypoint.py", "PreInvocation"])
        self.assertEqual(rc, 0)
        self.assertTrue(replay_json.exists())
        self.assertFalse(conv_json.exists())
      finally:
        os.chmod(replay_json, 0o600)

    # 2. Underlying I/O error (EIO) on replay_json also raises and keeps replay_json.
    real_os_open = state_mod.os.open

    def _eio_on_replay(
        path: object, flags: int, mode: int = 0o777, *args: object, **kwargs: object
    ) -> int:
      if str(path) == str(replay_json):
        raise OSError(errno.EIO, "simulated replay EIO", str(path))
      return real_os_open(path, flags, mode, *args, **kwargs)

    with mock.patch.object(state_mod.os, "open", side_effect=_eio_on_replay):
      with self.assertRaises(OSError):
        with state_mod.locked_conversation_state(st_dir, conv_id):
          pass
    self.assertTrue(replay_json.exists())
    self.assertFalse(conv_json.exists())

    # 3. Once readable again, resume continues cleanly at inv-2 (never inv-1).
    resumed_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 0,
            "lastUserInput": "Day 8 prompt",
        },
        env=env,
        enqueue_fn=lambda _c, r: resumed_rows.extend(r),
    )
    self.assertEqual(
        [r["invocation_id"] for r in resumed_rows],
        [f"{conv_id}:inv-2", f"{conv_id}:inv-2"],
    )
    self.assertFalse(replay_json.exists())
    self.assertTrue(conv_json.exists())

  def test_orphan_json_cleanup_holds_per_conversation_lock(self) -> None:
    import state as state_mod  # noqa: PLC0415

    if state_mod.fcntl is None:
      self.skipTest("POSIX fcntl unavailable")

    st_dir = self.root / "orphan_json_lock"
    state_mod.ensure_private_dir(st_dir)
    conv_id = "conv-orphan-json"
    digest = state_mod._state_prefix(conv_id)[len("conv-") :]
    conv_json = st_dir / f"conv-{digest}.json"
    conv_lock = st_dir / f"conv-{digest}.lock"
    replay_json = st_dir / f"replay-{digest}.json"

    with state_mod.locked_conversation_state(st_dir, conv_id) as st:
      st["invocation_num"] = 5
      st["transcript_offset"] = 64

    # Remove .lock so conv_json is an expired orphan .json without a .lock file.
    conv_lock.unlink()
    old_mtime = time.time() - (8 * 86_400)
    os.utime(conv_json, (old_mtime, old_mtime))

    # 1. While a resuming hook holds locked_conversation_state, cleanup MUST NOT
    #    unlink the orphan/newly-updated state JSON.
    with state_mod.locked_conversation_state(st_dir, conv_id) as st:
      self.assertEqual(st["invocation_num"], 5)
      st["invocation_num"] = 6
      removed_while_held = state_mod.cleanup_stale_states(st_dir)
      self.assertEqual(removed_while_held, 0)
      self.assertTrue(conv_json.exists())
    self.assertFalse(replay_json.exists())

    # 2. Deterministic race on an expired orphan .json: cleanup acquires the
    #    per-conversation lock before preserving/unlinking, so a concurrent
    #    resuming hook waits and neither drops its update nor loses checkpoint.
    conv_lock.unlink()
    os.utime(conv_json, (old_mtime, old_mtime))
    cleanup_in_preserve = threading.Event()
    resume_waiting = threading.Event()
    resume_errors: list[BaseException] = []
    real_preserve = state_mod._preserve_replay_checkpoint

    def _spy_preserve(directory: Path, d: str, jpath: Path) -> bool:
      if str(jpath) == str(conv_json):
        cleanup_in_preserve.set()
        self.assertTrue(resume_waiting.wait(timeout=5.0))
      return real_preserve(directory, d, jpath)

    def _resume_worker() -> None:
      try:
        self.assertTrue(cleanup_in_preserve.wait(timeout=5.0))
        with state_mod.locked_conversation_state(
            st_dir, conv_id, lock_timeout_s=5.0
        ) as st:
          st["invocation_num"] = int(st.get("invocation_num") or 0) + 1
      except BaseException as exc:  # pragma: no cover - surfaced in assertEqual
        resume_errors.append(exc)

    real_acquire = state_mod._acquire_flock_bounded

    def _spy_acquire(lock_fd: int, timeout_s: float = 0.1) -> bool:
      resume_waiting.set()
      return real_acquire(lock_fd, timeout_s=timeout_s)

    worker = threading.Thread(target=_resume_worker)
    worker.start()
    with (
        mock.patch.object(
            state_mod, "_preserve_replay_checkpoint", side_effect=_spy_preserve
        ),
        mock.patch.object(
            state_mod, "_acquire_flock_bounded", side_effect=_spy_acquire
        ),
    ):
      removed_orphan = state_mod.cleanup_stale_states(st_dir)
    worker.join(timeout=5.0)
    self.assertFalse(worker.is_alive())
    self.assertEqual(resume_errors, [])
    self.assertEqual(removed_orphan, 1)
    self.assertTrue(conv_json.exists())
    self.assertFalse(replay_json.exists())
    with state_mod.locked_conversation_state(st_dir, conv_id) as final_st:
      self.assertEqual(final_st["invocation_num"], 7)
      self.assertEqual(final_st["transcript_offset"], 64)

  def test_stop_and_backlog_turn_reset_invocation_start_ms_preventing_idle_latency_leak(
      self,
  ) -> None:
    for mode in ("after_completed_stop", "after_crashed_turn_without_stop"):
      with self.subTest(mode=mode):
        now = [1_000_000]
        env = self._hook_env(f"idle_lat_{mode}")
        tfile = self.root / f"idle_lat_{mode}.jsonl"
        conv_id = f"conv-idle-lat-{mode}"
        tfile.write_text(
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "turn 1 prompt",
            })
            + "\n",
            encoding="utf-8",
        )
        with mock.patch.object(
            hook_entrypoint, "_now_ms", side_effect=lambda: now[0]
        ):
          hook_entrypoint.handle_hook(
              "PreInvocation",
              {
                  "conversationId": conv_id,
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tfile),
                  "invocationNum": 0,
                  "lastUserInput": "turn 1 prompt",
              },
              env=env,
              enqueue_fn=lambda _c, _r: None,
          )
          with tfile.open("a", encoding="utf-8") as fh:
            fh.write(
                json.dumps({
                    "step_index": 1,
                    "source": "MODEL",
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "model": "gemini-2.5-pro",
                    "content": "turn 1 reply",
                })
                + "\n"
            )
          if mode == "after_completed_stop":
            now[0] = 1_000_500
            hook_entrypoint.handle_hook(
                "Stop",
                {
                    "conversationId": conv_id,
                    "workspacePaths": [str(self.ws)],
                    "transcriptPath": str(tfile),
                    "executionNum": 1,
                    "terminationReason": "COMPLETED",
                    "fullyIdle": True,
                },
                env=env,
                enqueue_fn=lambda _c, _r: None,
            )
            st_after_stop1 = json.loads(
                self._state_file(env).read_text(encoding="utf-8")
            )
            self.assertEqual(st_after_stop1["invocation_start_ms"], 0)

          # One hour later, resume arrives with a backlog turn followed by
          # PreInvocation(invocationNum=1) adopting that turn, then Stop.
          now[0] = 4_600_000
          with tfile.open("a", encoding="utf-8") as fh:
            fh.write(
                "\n".join([
                    json.dumps({
                        "step_index": 2,
                        "source": "USER_EXPLICIT",
                        "type": "USER_INPUT",
                        "status": "DONE",
                        "content": "turn 2 prompt",
                    }),
                    json.dumps({
                        "step_index": 3,
                        "source": "MODEL",
                        "type": "PLANNER_RESPONSE",
                        "status": "DONE",
                        "model": "gemini-2.5-pro",
                        "content": "turn 2 reply",
                    }),
                ])
                + "\n"
            )
          hook_entrypoint.handle_hook(
              "SessionStart",
              {
                  "conversationId": conv_id,
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tfile),
              },
              env=env,
              enqueue_fn=lambda _c, _r: None,
          )
          st_after_resume = json.loads(
              self._state_file(env).read_text(encoding="utf-8")
          )
          self.assertEqual(st_after_resume["invocation_start_ms"], 0)

          now[0] = 4_600_100
          hook_entrypoint.handle_hook(
              "PreInvocation",
              {
                  "conversationId": conv_id,
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tfile),
                  "invocationNum": 1,
                  "lastUserInput": "turn 2 prompt",
              },
              env=env,
              enqueue_fn=lambda _c, _r: None,
          )
          now[0] = 4_601_600
          stop2_rows: list[dict[str, object]] = []
          hook_entrypoint.handle_hook(
              "Stop",
              {
                  "conversationId": conv_id,
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tfile),
                  "executionNum": 2,
                  "terminationReason": "COMPLETED",
                  "fullyIdle": True,
              },
              env=env,
              enqueue_fn=lambda _c, r: stop2_rows.extend(r),
          )
        completed = [
            r for r in stop2_rows if r["event_type"] == "INVOCATION_COMPLETED"
        ]
        self.assertEqual(len(completed), 1)
        latency = completed[0]["latency_ms"]
        parsed_latency = (
            json.loads(latency) if isinstance(latency, str) else latency
        )
        self.assertEqual(parsed_latency["total_ms"], 1500)

  def test_cross_turn_reply_reset_and_adopt_preseeded_preserves_reply(
      self,
  ) -> None:
    for privacy_mode in ("full", "metadata_only"):
      # (a) Turn 1's reply must never leak into Turn 2 when Turn 2's
      #     PLANNER_RESPONSE has empty content and thinking only.
      for resume_kind in ("stop_reset", "backlog_reset", "preseeded_reset"):
        with self.subTest(part="no_stale_leak", privacy=privacy_mode, mode=resume_kind):
          env = self._hook_env(
              f"stale_{privacy_mode}_{resume_kind}",
              BQAA_PRIVACY_MODE=privacy_mode,
          )
          tfile = self.root / f"stale_{privacy_mode}_{resume_kind}.jsonl"
          conv_id = f"conv-stale-{privacy_mode}-{resume_kind}"
          tfile.write_text(
              json.dumps({
                  "step_index": 0,
                  "source": "USER_EXPLICIT",
                  "type": "USER_INPUT",
                  "status": "DONE",
                  "content": "turn 1 prompt",
              })
              + "\n",
              encoding="utf-8",
          )
          hook_entrypoint.handle_hook(
              "PreInvocation",
              {
                  "conversationId": conv_id,
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tfile),
                  "invocationNum": 0,
                  "lastUserInput": "turn 1 prompt",
              },
              env=env,
              enqueue_fn=lambda _c, _r: None,
          )
          with tfile.open("a", encoding="utf-8") as fh:
            fh.write(
                json.dumps({
                    "step_index": 1,
                    "source": "MODEL",
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "model": "gemini-2.5-pro",
                    "content": "TURN_1_STALE_ANSWER",
                })
                + "\n"
            )
          if resume_kind == "stop_reset":
            hook_entrypoint.handle_hook(
                "Stop",
                {
                    "conversationId": conv_id,
                    "workspacePaths": [str(self.ws)],
                    "transcriptPath": str(tfile),
                    "executionNum": 1,
                    "terminationReason": "COMPLETED",
                    "fullyIdle": True,
                },
                env=env,
                enqueue_fn=lambda _c, _r: None,
            )
            st1 = json.loads(self._state_file(env).read_text(encoding="utf-8"))
            self.assertEqual(st1["last_assistant_text"], "")
            self.assertEqual(st1["last_assistant_text_bytes"], 0)
            self.assertFalse(st1["last_assistant_text_truncated"])
          else:
            hook_entrypoint.handle_hook(
                "PostInvocation",
                {
                    "conversationId": conv_id,
                    "workspacePaths": [str(self.ws)],
                    "transcriptPath": str(tfile),
                    "invocationNum": 0,
                    "modelOutput": "TURN_1_STALE_ANSWER",
                },
                env=env,
                enqueue_fn=lambda _c, _r: None,
            )

          turn2_steps = [
              {
                  "step_index": 2,
                  "source": "USER_EXPLICIT",
                  "type": "USER_INPUT",
                  "status": "DONE",
                  "content": "turn 2 prompt",
              },
              (
                  {
                      "step_index": 3,
                      "source": "MODEL",
                      "type": "PLANNER_RESPONSE",
                      "status": "DONE",
                      "model": "gemini-2.5-pro",
                      "content": "",
                      "thinking": "internal thoughts only",
                      "tool_calls": [
                          {"id": "tc-2", "name": "run_command", "args": {"command": "ls"}}
                      ],
                  }
                  if resume_kind == "preseeded_reset"
                  else {
                      "step_index": 3,
                      "source": "MODEL",
                      "type": "PLANNER_RESPONSE",
                      "status": "DONE",
                      "model": "gemini-2.5-pro",
                      "content": "",
                      "thinking": "internal thoughts only",
                  }
              ),
          ]
          with tfile.open("a", encoding="utf-8") as fh:
            for step in turn2_steps:
              fh.write(json.dumps(step) + "\n")

          turn2_rows: list[dict[str, object]] = []
          hook_entrypoint.handle_hook(
              "SessionStart",
              {
                  "conversationId": conv_id,
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tfile),
              },
              env=env,
              enqueue_fn=lambda _c, r: turn2_rows.extend(r),
          )
          hook_entrypoint.handle_hook(
              "PreInvocation",
              {
                  "conversationId": conv_id,
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tfile),
                  "invocationNum": 1,
                  "lastUserInput": "turn 2 prompt",
              },
              env=env,
              enqueue_fn=lambda _c, r: turn2_rows.extend(r),
          )
          hook_entrypoint.handle_hook(
              "Stop",
              {
                  "conversationId": conv_id,
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tfile),
                  "executionNum": 2,
                  "terminationReason": "CANCELLED",
                  "fullyIdle": True,
              },
              env=env,
              enqueue_fn=lambda _c, r: turn2_rows.extend(r),
          )
          agent_rows = [
              r for r in turn2_rows if r["event_type"] == "AGENT_RESPONSE"
          ]
          self.assertEqual(agent_rows, [])
          self.assertNotIn("TURN_1_STALE_ANSWER", json.dumps(turn2_rows))

      # (b) Resuming mid-tool-loop via SessionStart(turn_preseeded=True) with a
      #     non-empty PLANNER_RESPONSE followed by PreInvocation(invocationNum=1)
      #     (is_adopt_preseeded=True) preserves last_assistant_text* so
      #     Stop(CANCELLED) still emits AGENT_RESPONSE with expected bytes/text.
      with self.subTest(part="adopt_preseeded_preserves_reply", privacy=privacy_mode):
        reply_text = "Interim tool reply"
        env_p = self._hook_env(
            f"preseeded_keep_{privacy_mode}", BQAA_PRIVACY_MODE=privacy_mode
        )
        tfile_p = self.root / f"preseeded_keep_{privacy_mode}.jsonl"
        conv_p = f"conv-preseeded-keep-{privacy_mode}"
        tfile_p.write_text(
            "\n".join([
                json.dumps({
                    "step_index": 0,
                    "source": "USER_EXPLICIT",
                    "type": "USER_INPUT",
                    "status": "DONE",
                    "content": "run tool task",
                }),
                json.dumps({
                    "step_index": 1,
                    "source": "MODEL",
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "model": "gemini-2.5-pro",
                    "content": reply_text,
                    "tool_calls": [
                        {"id": "tc-1", "name": "run_command", "args": {"command": "ls"}}
                    ],
                }),
            ])
            + "\n",
            encoding="utf-8",
        )
        session_rows: list[dict[str, object]] = []
        hook_entrypoint.handle_hook(
            "SessionStart",
            {
                "conversationId": conv_p,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tfile_p),
            },
            env=env_p,
            enqueue_fn=lambda _c, r: session_rows.extend(r),
        )
        st_sess = json.loads(self._state_file(env_p).read_text(encoding="utf-8"))
        self.assertTrue(st_sess["turn_preseeded"])
        self.assertEqual(st_sess["last_assistant_text_bytes"], len(reply_text))

        hook_entrypoint.handle_hook(
            "PreInvocation",
            {
                "conversationId": conv_p,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tfile_p),
                "invocationNum": 1,
                "lastUserInput": "run tool task",
            },
            env=env_p,
            enqueue_fn=lambda _c, _r: None,
        )
        st_pre = json.loads(self._state_file(env_p).read_text(encoding="utf-8"))
        self.assertEqual(st_pre["last_assistant_text_bytes"], len(reply_text))

        stop_rows: list[dict[str, object]] = []
        hook_entrypoint.handle_hook(
            "Stop",
            {
                "conversationId": conv_p,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tfile_p),
                "executionNum": 1,
                "terminationReason": "CANCELLED",
                "fullyIdle": True,
            },
            env=env_p,
            enqueue_fn=lambda _c, r: stop_rows.extend(r),
        )
        stop_agent = [
            r for r in stop_rows if r["event_type"] == "AGENT_RESPONSE"
        ]
        self.assertEqual(len(stop_agent), 1)
        self.assertEqual(stop_agent[0]["invocation_id"], f"{conv_p}:inv-1")
        payload = json.loads(str(stop_agent[0]["content"]))
        self.assertEqual(payload["response_bytes"], len(reply_text))
        if privacy_mode == "full":
          self.assertEqual(payload["response"], reply_text)
        else:
          self.assertNotIn("response", payload)


if __name__ == "__main__":
  unittest.main()
