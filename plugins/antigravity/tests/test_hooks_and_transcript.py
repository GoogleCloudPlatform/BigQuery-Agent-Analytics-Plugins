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

import contextlib
from datetime import datetime, timedelta, timezone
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
import state  # noqa: E402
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

    # 1b. Strict call-order check: main() MUST emit {"decision":"allow"} BEFORE
    #     configuring paths, loading modules, reading stdin, or resolving config.
    call_order: list[str] = []
    emitted_buf = io.StringIO()
    real_cfg_path = hook_entrypoint._configure_sys_path
    real_load_sibs = hook_entrypoint._load_siblings
    real_read_stdin = hook_entrypoint._read_stdin_bounded
    order_payload = json.dumps({
        "conversationId": "conv-emit-order",
        "workspacePaths": [str(self.ws)],
        "cwd": str(self.ws),
        "toolCall": {"name": "read_file", "id": "tc-ord"},
        "stepIdx": 1,
    })
    order_state = self.root / "order_state"
    order_spool = self.root / "order_spool"
    order_env = {
        **self.base_env,
        "BQAA_TRACE_ENABLED": "true",
        "BQAA_PROJECT_ID": "demo-p",
        "BQAA_STATE_DIR": str(order_state),
        "BQAA_SPOOL_DIR": str(order_spool),
    }

    def _assert_emitted_first(stage: str) -> None:
      raw_so_far = emitted_buf.getvalue()
      self.assertTrue(
          raw_so_far,
          f"PreToolUse must emit allow before {stage}",
      )
      self.assertEqual(json.loads(raw_so_far), {"decision": "allow"})

    def _spy_write(text: str) -> None:
      call_order.append("emit_allow")
      emitted_buf.write(text)

    def _spy_cfg_path() -> None:
      call_order.append("configure_sys_path")
      _assert_emitted_first("_configure_sys_path")
      real_cfg_path()

    def _spy_read_stdin(*args: object, **kwargs: object) -> tuple[str | None, bool]:
      call_order.append("read_stdin")
      _assert_emitted_first("_read_stdin_bounded")
      return real_read_stdin(*args, **kwargs)

    def _spy_load_sibs() -> tuple[object, object, object, object]:
      call_order.append("load_siblings")
      _assert_emitted_first("_load_siblings")
      cfg_mod, sch_mod, st_mod, tr_mod = real_load_sibs()
      orig_resolve = cfg_mod.resolve_config

      def _spy_resolve(*r_args: object, **r_kwargs: object) -> object:
        call_order.append("resolve_config")
        _assert_emitted_first("resolve_config")
        return orig_resolve(*r_args, **r_kwargs)

      cfg_mod._orig_resolve_for_test = orig_resolve  # type: ignore[attr-defined]
      cfg_mod.resolve_config = _spy_resolve
      return cfg_mod, sch_mod, st_mod, tr_mod

    try:
      with (
          mock.patch.object(hook_entrypoint, "_write_stdout_fail_open", side_effect=_spy_write),
          mock.patch.object(hook_entrypoint, "_configure_sys_path", side_effect=_spy_cfg_path),
          mock.patch.object(hook_entrypoint, "_read_stdin_bounded", side_effect=_spy_read_stdin),
          mock.patch.object(hook_entrypoint, "_load_siblings", side_effect=_spy_load_sibs),
          mock.patch.object(hook_entrypoint.sys, "stdin", io.StringIO(order_payload)),
          mock.patch.dict(hook_entrypoint.os.environ, order_env, clear=True),
      ):
        rc_order = hook_entrypoint.main(["hook_entrypoint.py", "PreToolUse"])
      self.assertEqual(rc_order, 0)
      self.assertEqual(call_order[0], "emit_allow")
      self.assertIn("resolve_config", call_order)
    finally:
      if hasattr(config, "_orig_resolve_for_test"):
        config.resolve_config = config._orig_resolve_for_test  # type: ignore[attr-defined]
        delattr(config, "_orig_resolve_for_test")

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

    # Oversized stdin inside an explicitly opted-out workspace MUST NOT create
    # state_dir or errors.log even when global tracing is enabled.
    opt_out_ws = self.root / "oversized_opt_out_ws"
    (opt_out_ws / ".agents").mkdir(parents=True)
    (opt_out_ws / ".agents" / "bqaa.json").write_text(
        json.dumps({"enabled": False}), encoding="utf-8"
    )
    opt_out_prefix = json.dumps({
        "conversationId": "conv-oversized-optout",
        "workspacePaths": [str(opt_out_ws)],
        "cwd": str(opt_out_ws),
        "toolCall": {"name": "read_file", "id": "tc-optout"},
        "stepIdx": 1,
    })[:-1]
    opt_out_pad = expected_over - len(opt_out_prefix.encode("utf-8")) - len(',"blob":""}')
    opt_out_body = opt_out_prefix + ',"blob":"' + ("O" * opt_out_pad) + '"}'
    opt_out_state = self.root / "oversized_opt_out_state"
    opt_out_spool = self.root / "oversized_opt_out_spool"
    res_optout = self._run_hook(
        "PostInvocation",
        opt_out_body,
        {
            "BQAA_TRACE_ENABLED": "true",
            "BQAA_PROJECT_ID": "demo-p",
            "BQAA_STATE_DIR": str(opt_out_state),
            "BQAA_SPOOL_DIR": str(opt_out_spool),
        },
    )
    self.assertEqual(res_optout.returncode, 0)
    self.assertEqual(res_optout.stdout, "{}\n")
    self.assertFalse(opt_out_state.exists())
    self.assertFalse(opt_out_spool.exists())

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
        ("2026-01-01T00:00:00.1234567890Z", "2026-01-01T00:00:00.123456Z"),
        ("2026-01-01T00:00:00.123456789012Z", "2026-01-01T00:00:00.123456Z"),
        ("2026-01-01T00:00:00.123456789012345+0530", "2025-12-31T18:30:00.123456Z"),
        ("2026-01-01T00:00:00.987654321098-07:00", "2026-01-01T07:00:00.987654Z"),
        ("2026-01-01T00:00:00.123456789z", "2026-01-01T00:00:00.123456Z"),
        ("2026-01-01T00:00:00.123456789+05:30", "2025-12-31T18:30:00.123456Z"),
        ("2026-01-01T00:00:00.123456789+0530", "2025-12-31T18:30:00.123456Z"),
        ("2026-01-01T00:00:00+0530", "2025-12-31T18:30:00.000000Z"),
        ("2026-01-01t00:00:00.5z", "2026-01-01T00:00:00.500000Z"),
        ("2026-01-01T00:00:00.7-07:00", "2026-01-01T07:00:00.700000Z"),
        ("2026-01-01T00:00:00.987654321", "2026-01-01T00:00:00.987654Z"),
        ("2026-01-01T00:00:00z", "2026-01-01T00:00:00.000000Z"),
        ("2026-01-01T12:30+0530", "2026-01-01T07:00:00.000000Z"),
        ("2026-01-01T12:30-0700", "2026-01-01T19:30:00.000000Z"),
        ("2026-01-01 12:30-0530", "2026-01-01T18:00:00.000000Z"),
        ("2026-01-01T12:30Z", "2026-01-01T12:30:00.000000Z"),
        ("2026-01-01T12:30:45+0530", "2026-01-01T07:00:45.000000Z"),
    ]
    for raw_ts, expected in cases:
      with self.subTest(raw=raw_ts):
        self.assertEqual(schema.iso_timestamp(raw_ts), expected)
        with mock.patch.object(schema, "datetime", _StrictPy39Datetime):
          self.assertEqual(schema.iso_timestamp(raw_ts), expected)

    # Invalid malformed string (not a time+offset), invalid calendar date, and
    # UTC-overflow boundaries MUST fall back safely to live now() rather than
    # misparsing, raising OverflowError, or returning a fixed epoch constant.
    for fallback_raw in (
        "2026-01-01-1234",
        "2026-02-30T12:30+0530",
        "0001-01-01T00:00:00.123456789+0530",
        "9999-12-31T23:00:00-05:00",
    ):
      with self.subTest(fallback_raw=fallback_raw):
        before_dt = datetime.now(timezone.utc) - timedelta(seconds=2)
        out = schema.iso_timestamp(fallback_raw)
        after_dt = datetime.now(timezone.utc) + timedelta(seconds=2)
        self.assertNotEqual(out, "2026-01-01T12:34:00.000000Z")
        self.assertRegex(out, r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")
        self.assertNotIn(out[:4], ("0001", "1970", "9999"))
        parsed_dt = datetime.strptime(out, "%Y-%m-%dT%H:%M:%S.%fZ").replace(
            tzinfo=timezone.utc
        )
        self.assertGreaterEqual(parsed_dt, before_dt)
        self.assertLessEqual(parsed_dt, after_dt)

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

    fire(
        "PreInvocation",
        invocationNum=0,
        lastUserInput="explain this",
        initialNumSteps=1,
    )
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
    fire(
        "PreInvocation",
        invocationNum=1,
        lastUserInput="explain this",
        initialNumSteps=2,
    )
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
    self.assertIsNotNone(fb1_attrs.get("call_index"))
    self.assertEqual(fb1_attrs.get("call_index"), 1)
    self.assertEqual(auth_attrs.get("call_index"), fb1_attrs.get("call_index"))
    self.assertIsNotNone(auth_attrs.get("step_index"))
    self.assertEqual(json.loads(fb0["attributes"]).get("call_index"), 0)

    # Call 0 in a subsequent turn MUST receive a distinct deterministic event_id
    # from Turn 1's call 0 fallback (scoped by invocation_id).
    fire(
        "PreInvocation",
        invocationNum=0,
        lastUserInput="second turn prompt",
        initialNumSteps=3,
    )
    turn2_call0_rows = [
        r
        for r in fire(
            "PostInvocation",
            invocationNum=0,
            modelOutput="Turn 2 draft answer.",
        )
        if r["event_type"] == "LLM_RESPONSE"
    ]
    self.assertEqual(len(turn2_call0_rows), 1)
    self.assertNotEqual(turn2_call0_rows[0]["invocation_id"], fb0["invocation_id"])
    self.assertNotEqual(turn2_call0_rows[0]["event_id"], fb0["event_id"])
    self.assertEqual(
        json.loads(turn2_call0_rows[0]["attributes"]).get("call_index"), 0
    )
    fire(
        "Stop",
        executionNum=2,
        terminationReason="COMPLETED",
        fullyIdle=True,
    )

    # Explicit stepIdx on PostInvocation fallback propagates step_index too.
    fire(
        "PreInvocation",
        invocationNum=2,
        lastUserInput="explain step",
        initialNumSteps=3,
    )
    fb_step_rows = [
        r
        for r in fire(
            "PostInvocation",
            invocationNum=2,
            stepIdx=3,
            modelOutput="Explicit step fallback.",
        )
        if r["event_type"] == "LLM_RESPONSE"
    ]
    self.assertEqual(len(fb_step_rows), 1)
    fb_step_attrs = json.loads(fb_step_rows[0]["attributes"])
    self.assertEqual(fb_step_attrs.get("call_index"), 2)
    self.assertEqual(fb_step_attrs.get("step_index"), 3)
    with open(tfile, "a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({
              "step_index": 3,
              "source": "MODEL",
              "type": "PLANNER_RESPONSE",
              "status": "DONE",
              "created_at": "2026-12-01T18:40:05Z",
              "model": "gemini-2.5-pro",
              "content": "Explicit step fallback.",
          })
          + "\n"
      )
    step3_stop_llms = [
        r
        for r in fire("Stop", executionNum=2, terminationReason="COMPLETED", fullyIdle=True)
        if r["event_type"] == "LLM_RESPONSE"
    ]
    self.assertEqual(len(step3_stop_llms), 1)
    step3_auth_attrs = json.loads(step3_stop_llms[0]["attributes"])
    self.assertEqual(step3_auth_attrs.get("call_index"), 2)
    self.assertEqual(step3_auth_attrs.get("step_index"), 3)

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
    # 1. Resumed conversation ends in a non-tool PLANNER_RESPONSE, then either a
    #    force_continue PostInvocation hook or a continuation transcript step
    #    continues the turn into PreInvocation(invocationNum=1):
    #    USER_MESSAGE_RECEIVED MUST emit once and all turn events stay on inv-1.
    for idx, (session_last_user, cont_mode) in enumerate((
        ("", "post_before_pre"),
        ("Investigate latency spike", "post_before_pre"),
        ("Investigate latency spike", "transcript_step_before_pre"),
    )):
      with self.subTest(
          session_last_user=session_last_user,
          cont_mode=cont_mode,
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

        if cont_mode == "post_before_pre":
          post0_rows = fire(
              "PostInvocation",
              invocationNum=0,
              modelOutput="Initial findings look clean.",
          )
          self.assertEqual(
              [r for r in post0_rows if r["event_type"] == "LLM_RESPONSE"], []
          )
        else:
          with open(tfile, "a", encoding="utf-8") as fh:
            fh.write(
                json.dumps({
                    "step_index": 2,
                    "source": "MODEL",
                    "type": "RUN_COMMAND",
                    "status": "DONE",
                    "exit_code": 0,
                    "content": "checked tail",
                })
                + "\n"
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
        pre1_starts = [
            r for r in pre1_rows if r["event_type"] == "INVOCATION_STARTING"
        ]
        self.assertEqual(len(pre1_starts), 1)
        self.assertEqual(pre1_starts[0]["invocation_id"], f"{conv_id}:inv-1")
        self.assertEqual(pre1_starts[0]["trace_id"], start_users[0]["trace_id"])
        for row in pre1_rows:
          self.assertEqual(row["invocation_id"], f"{conv_id}:inv-1")
          self.assertEqual(row["trace_id"], start_users[0]["trace_id"])

        with open(tfile, "a", encoding="utf-8") as fh:
          fh.write(
              json.dumps({
                  "step_index": 3,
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
    #    (including invocationNum=1 repeating the prompt BEFORE the new
    #    USER_INPUT line lands in transcript) starts inv-2 cleanly.
    for mode, pre_mc, next_prompt, append_user_step in (
        ("new_diff_zero", 0, "Different next prompt", False),
        ("new_diff_one", 1, "Different next prompt", False),
        ("new_same_zero", 0, "Completed turn prompt", False),
        ("new_same_one_empty_tail", 1, "Completed turn prompt", False),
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

  def test_legacy_preseeded_state_requires_positive_prompt_match(self) -> None:
    import state as state_mod  # noqa: PLC0415
    import transcript as transcript_mod  # noqa: PLC0415

    prompt_a = "Legacy paused prompt A"
    prompt_b = "Brand new prompt B"
    hash_a = transcript_mod.user_input_hash(prompt_a)

    # 1. Legacy state with turn_preseeded=True and empty turn_user_hash MUST
    #    recover hash_a from transcript_emitted_user_hashes: a different prompt B
    #    starts inv-2 cleanly, and repeating A later still emits inv-3.
    env_diff = self._hook_env("legacy_preseed_diff")
    conv_diff = "conv-legacy-preseed-diff"
    with state_mod.locked_conversation_state(
        env_diff["BQAA_STATE_DIR"], conv_diff
    ) as st:
      st["invocation_num"] = 1
      st["trace_id"] = "a" * 32
      st["invocation_id"] = f"{conv_diff}:inv-1"
      st["invocation_span_id"] = "b" * 16
      st["turn_preseeded"] = True
      st["turn_active"] = False
      st["turn_user_hash"] = ""
      st["transcript_emitted_user_hashes"] = [hash_a]

    rows_b: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_diff,
            "workspacePaths": [str(self.ws)],
            "invocationNum": 0,
            "lastUserInput": prompt_b,
        },
        env=env_diff,
        enqueue_fn=lambda _c, r: rows_b.extend(r),
    )
    users_b = [r for r in rows_b if r["event_type"] == "USER_MESSAGE_RECEIVED"]
    starts_b = [r for r in rows_b if r["event_type"] == "INVOCATION_STARTING"]
    self.assertEqual(len(users_b), 1)
    self.assertEqual(users_b[0]["invocation_id"], f"{conv_diff}:inv-2")
    self.assertEqual(starts_b[0]["invocation_id"], f"{conv_diff}:inv-2")

    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_diff,
            "workspacePaths": [str(self.ws)],
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env_diff,
        enqueue_fn=lambda _c, _r: None,
    )
    rows_a_again: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_diff,
            "workspacePaths": [str(self.ws)],
            "invocationNum": 0,
            "lastUserInput": prompt_a,
        },
        env=env_diff,
        enqueue_fn=lambda _c, r: rows_a_again.extend(r),
    )
    users_a2 = [
        r for r in rows_a_again if r["event_type"] == "USER_MESSAGE_RECEIVED"
    ]
    self.assertEqual(len(users_a2), 1)
    self.assertEqual(users_a2[0]["invocation_id"], f"{conv_diff}:inv-3")

    # 2. Legacy state matching prompt_a positively adopts inv-1 without duping.
    env_match = self._hook_env("legacy_preseed_match")
    conv_match = "conv-legacy-preseed-match"
    with state_mod.locked_conversation_state(
        env_match["BQAA_STATE_DIR"], conv_match
    ) as st:
      st["invocation_num"] = 1
      st["trace_id"] = "c" * 32
      st["invocation_id"] = f"{conv_match}:inv-1"
      st["invocation_span_id"] = "d" * 16
      st["turn_preseeded"] = True
      st["turn_active"] = False
      st["turn_user_hash"] = ""
      st["transcript_emitted_user_hashes"] = [hash_a]

    rows_match: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_match,
            "workspacePaths": [str(self.ws)],
            "invocationNum": 0,
            "lastUserInput": prompt_a,
        },
        env=env_match,
        enqueue_fn=lambda _c, r: rows_match.extend(r),
    )
    self.assertEqual(
        [r for r in rows_match if r["event_type"] == "USER_MESSAGE_RECEIVED"],
        [],
    )
    starts_match = [
        r for r in rows_match if r["event_type"] == "INVOCATION_STARTING"
    ]
    self.assertEqual(len(starts_match), 1)
    self.assertEqual(starts_match[0]["invocation_id"], f"{conv_match}:inv-1")

    # 3. Missing prompt hash on PreInvocation (empty lastUserInput) MUST NOT
    #    adopt a pending preseeded turn either.
    env_empty = self._hook_env("preseed_empty_prompt")
    conv_empty = "conv-preseed-empty"
    with state_mod.locked_conversation_state(
        env_empty["BQAA_STATE_DIR"], conv_empty
    ) as st:
      st["invocation_num"] = 1
      st["trace_id"] = "e" * 32
      st["invocation_id"] = f"{conv_empty}:inv-1"
      st["invocation_span_id"] = "f" * 16
      st["turn_preseeded"] = True
      st["turn_active"] = False
      st["turn_user_hash"] = hash_a

    rows_empty: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_empty,
            "workspacePaths": [str(self.ws)],
            "invocationNum": 0,
            "lastUserInput": "",
        },
        env=env_empty,
        enqueue_fn=lambda _c, r: rows_empty.extend(r),
    )
    self.assertEqual(
        rows_empty[0]["invocation_id"],
        f"{conv_empty}:inv-2",
    )

  def test_post_tool_use_before_pre_tool_use_reconciles_without_stale_open_span(
      self,
  ) -> None:
    # (a) Forced completion before start registration (with both toolCall.id and
    #     stepIdx-only payloads): leaves open_tool_spans empty, matches span_id
    #     and invocation_id, and reconciles step_tool_meta latency for Stop.
    for case_name, tool_call_base in (
        ("with_call_id", {"name": "run_command", "id": "tc-race-1"}),
        ("step_only", {"name": "run_command"}),
    ):
      with self.subTest(case=case_name):
        env = self._hook_env(f"tool_race_{case_name}")
        tfile = self.root / f"tool_race_{case_name}.jsonl"
        tfile.write_text("", encoding="utf-8")
        conv_id = f"conv-tool-race-{case_name}"
        clock_ms = [1_000]
        pre_captured_clock = threading.Event()
        post_completed = threading.Event()

        def _controlled_now_ms() -> int:
          if threading.current_thread().name == f"pre-{case_name}":
            t_pre = clock_ms[0]
            pre_captured_clock.set()
            self.assertTrue(post_completed.wait(timeout=5.0))
            return t_pre
          return clock_ms[0]

        pre_rows: list[dict[str, object]] = []
        pre_errs: list[BaseException] = []

        def _run_delayed_pre() -> None:
          try:
            hook_entrypoint.handle_hook(
                "PreToolUse",
                {
                    "conversationId": conv_id,
                    "workspacePaths": [str(self.ws)],
                    "transcriptPath": str(tfile),
                    "toolCall": {**tool_call_base, "args": {"command": "echo hi"}},
                    "stepIdx": 1,
                },
                env=env,
                enqueue_fn=lambda _c, r: pre_rows.extend(r),
            )
          except BaseException as exc:  # pragma: no cover
            pre_errs.append(exc)

        with mock.patch.object(
            hook_entrypoint, "_now_ms", side_effect=_controlled_now_ms
        ):
          hook_entrypoint.handle_hook(
              "PreInvocation",
              {
                  "conversationId": conv_id,
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tfile),
                  "invocationNum": 0,
                  "lastUserInput": "Run fast echo",
              },
              env=env,
              enqueue_fn=lambda _c, _r: None,
          )
          t_pre = threading.Thread(
              target=_run_delayed_pre, name=f"pre-{case_name}"
          )
          t_pre.start()
          self.assertTrue(pre_captured_clock.wait(timeout=5.0))

          clock_ms[0] = 1_035
          post_rows: list[dict[str, object]] = []
          hook_entrypoint.handle_hook(
              "PostToolUse",
              {
                  "conversationId": conv_id,
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tfile),
                  "toolCall": dict(tool_call_base),
                  "stepIdx": 1,
                  "error": "",
              },
              env=env,
              enqueue_fn=lambda _c, r: post_rows.extend(r),
          )
          post_completed.set()
          t_pre.join(timeout=5.0)
        self.assertFalse(t_pre.is_alive())
        self.assertEqual(pre_errs, [])
        self.assertEqual(len(post_rows), 1)
        self.assertEqual(len(pre_rows), 1)
        self.assertEqual(pre_rows[0]["event_type"], "TOOL_STARTING")
        self.assertEqual(post_rows[0]["event_type"], "TOOL_COMPLETED")
        self.assertEqual(pre_rows[0]["span_id"], post_rows[0]["span_id"])
        self.assertEqual(
            pre_rows[0]["invocation_id"], post_rows[0]["invocation_id"]
        )

        st_doc = json.loads(self._state_file(env).read_text(encoding="utf-8"))
        self.assertEqual(st_doc["open_tool_spans"], {})
        self.assertEqual(st_doc["completed_tool_spans"], {})
        self.assertEqual(
            st_doc["step_tool_meta"]["1"]["latency_ms"], {"total_ms": 35}
        )

        # Late transcript step picked up at Stop receives the reconciled latency.
        tfile.write_text(
            json.dumps({
                "step_index": 1,
                "source": "MODEL",
                "type": "RUN_COMMAND",
                "status": "DONE",
                "exit_code": 0,
                "content": "hi",
            })
            + "\n",
            encoding="utf-8",
        )
        stop_rows: list[dict[str, object]] = []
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
            enqueue_fn=lambda _c, r: stop_rows.extend(r),
        )
        auth_tc = [r for r in stop_rows if r["event_type"] == "TOOL_COMPLETED"]
        self.assertEqual(len(auth_tc), 1)
        self.assertEqual(auth_tc[0]["span_id"], post_rows[0]["span_id"])
        self.assertEqual(
            json.loads(str(auth_tc[0]["latency_ms"])), {"total_ms": 35}
        )

    # (b) Concurrent fast overtake within bounded wait catches PreToolUse start
    #     and emits TOOL_COMPLETED with latency directly (synchronized via
    #     threading.Event rather than wall-clock sleep).
    env_wait = self._hook_env("tool_race_wait")
    conv_wait = "conv-tool-race-wait"
    post_wait_rows: list[dict[str, object]] = []
    pre_wait_rows: list[dict[str, object]] = []
    post_missed_first_peek = threading.Event()
    pre_registered_span = threading.Event()
    peek_count = [0]
    real_locked = state.locked_conversation_state
    real_sleep = hook_entrypoint.time.sleep

    @contextlib.contextmanager
    def _coordinated_locked(*args: object, **kwargs: object):
      is_peek = kwargs.get("write_back") is False
      with real_locked(*args, **kwargs) as st:
        if is_peek:
          peek_count[0] += 1
        yield st

    def _coordinated_sleep(_seconds: float) -> None:
      post_missed_first_peek.set()
      self.assertTrue(pre_registered_span.wait(timeout=5.0))

    def _delayed_pre_on_event() -> None:
      self.assertTrue(post_missed_first_peek.wait(timeout=5.0))
      hook_entrypoint.handle_hook(
          "PreToolUse",
          {
              "conversationId": conv_wait,
              "workspacePaths": [str(self.ws)],
              "toolCall": {"name": "read_file", "id": "tc-fast"},
              "stepIdx": 2,
          },
          env=env_wait,
          enqueue_fn=lambda _c, r: pre_wait_rows.extend(r),
      )
      pre_registered_span.set()

    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_wait,
            "workspacePaths": [str(self.ws)],
            "invocationNum": 0,
            "lastUserInput": "fast wait",
        },
        env=env_wait,
        enqueue_fn=lambda _c, _r: None,
    )
    with (
        mock.patch.object(
            state, "locked_conversation_state", side_effect=_coordinated_locked
        ),
        mock.patch.object(hook_entrypoint, "_POST_TOOL_WAIT_OPEN_SPAN_S", 2.0),
        mock.patch.object(
            hook_entrypoint.time, "sleep", side_effect=_coordinated_sleep
        ),
    ):
      worker = threading.Thread(target=_delayed_pre_on_event)
      worker.start()
      hook_entrypoint.handle_hook(
          "PostToolUse",
          {
              "conversationId": conv_wait,
              "workspacePaths": [str(self.ws)],
              "toolCall": {"name": "read_file", "id": "tc-fast"},
              "stepIdx": 2,
              "error": "",
          },
          env=env_wait,
          enqueue_fn=lambda _c, r: post_wait_rows.extend(r),
      )
      worker.join(timeout=5.0)
    self.assertFalse(worker.is_alive())
    self.assertGreaterEqual(peek_count[0], 2)
    self.assertEqual(len(post_wait_rows), 1)
    self.assertEqual(len(pre_wait_rows), 1)
    self.assertEqual(post_wait_rows[0]["span_id"], pre_wait_rows[0]["span_id"])
    self.assertIsNotNone(post_wait_rows[0]["latency_ms"])
    st_wait = json.loads(self._state_file(env_wait).read_text(encoding="utf-8"))
    self.assertEqual(st_wait["open_tool_spans"], {})
    del real_sleep

  def test_backlog_replay_never_overwrites_live_turn_b(self) -> None:
    for start_via in ("pre_invocation", "pre_tool_use"):
      with self.subTest(start_via=start_via):
        env = self._hook_env(f"live_b_backlog_{start_via}")
        tfile = self.root / f"live_b_backlog_{start_via}.jsonl"
        conv_id = f"conv-live-b-{start_via}"
        tfile.write_text("", encoding="utf-8")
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

        # Tracing starts in the middle of Turn B (inv-1), BEFORE SessionStart
        # replays unhooked backlog Turn A alongside Turn B.
        if start_via == "pre_invocation":
          start_b = fire("PreInvocation", invocationNum=0, lastUserInput="Live task B")
          b_inv = start_b[0]["invocation_id"]
          b_trace = start_b[0]["trace_id"]
        else:
          start_b = fire(
              "PreToolUse",
              toolCall={"name": "read_file", "id": "tc-live-b"},
              stepIdx=3,
          )
          b_inv = start_b[0]["invocation_id"]
          b_trace = start_b[0]["trace_id"]
        self.assertEqual(b_inv, f"{conv_id}:inv-1")

        # Transcript delivers backlog Turn A + live Turn B together at SessionStart.
        b_steps = [
            {
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "Unhooked backlog task A",
            },
            {
                "step_index": 1,
                "source": "MODEL",
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "model": "gemini-2.5-pro",
                "content": "Backlog answer A",
            },
            {
                "step_index": 2,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "Live task B",
            },
        ]
        b_steps.append({
            "step_index": 3,
            "source": "MODEL",
            "type": "RUN_COMMAND",
            "status": "DONE",
            "exit_code": 0,
            "content": "ok",
        })
        tfile.write_text(
            "\n".join(json.dumps(s) for s in b_steps) + "\n",
            encoding="utf-8",
        )
        ss_rows = fire("SessionStart")
        step_rows = {
            json.loads(str(r["attributes"]))["step_index"]: r
            for r in ss_rows
            if r["event_type"] != "STATE_DELTA"
        }
        # Turn A gets its own inv-2; Turn B steps stay under inv-1!
        self.assertEqual(step_rows[0]["invocation_id"], f"{conv_id}:inv-2")
        self.assertEqual(step_rows[1]["invocation_id"], f"{conv_id}:inv-2")
        if start_via == "pre_invocation":
          self.assertNotIn(2, step_rows)
        else:
          self.assertEqual(step_rows[2]["invocation_id"], b_inv)
          self.assertEqual(step_rows[2]["trace_id"], b_trace)
        self.assertEqual(step_rows[3]["invocation_id"], b_inv)
        self.assertEqual(step_rows[3]["trace_id"], b_trace)

        # Turn B's completion MUST stay on B's inv-1 (NEVER overwritten by A's inv-2).
        with open(tfile, "a", encoding="utf-8") as fh:
          fh.write(
              json.dumps({
                  "step_index": 4,
                  "source": "MODEL",
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "model": "gemini-2.5-pro",
                  "content": "Final answer B",
              })
              + "\n"
          )
        post_b = fire("PostInvocation", invocationNum=0, modelOutput="Final answer B")
        stop_b = fire(
            "Stop",
            executionNum=1,
            terminationReason="COMPLETED",
            fullyIdle=True,
        )
        for row in post_b + stop_b:
          if row.get("invocation_id"):
            self.assertEqual(row["invocation_id"], b_inv)
            self.assertEqual(row["trace_id"], b_trace)

        # Next Turn C allocates inv-3 (never colliding with A's inv-2 or B's inv-1).
        pre_c = fire("PreInvocation", invocationNum=0, lastUserInput="Next task C")
        self.assertEqual(pre_c[0]["invocation_id"], f"{conv_id}:inv-3")

  def test_paused_full_mode_turn_preserves_redacted_reply_across_ttl_while_metadata_only_omits_text(
      self,
  ) -> None:
    import state as state_mod  # noqa: PLC0415

    fake_secret = "ya29" + ".PAUSED_FULL_SECRET_1234567890"
    raw_reply = f"Paused full answer with Bearer {fake_secret}"
    reply_bytes = len(raw_reply.encode("utf-8"))

    # 1. Full mode: paused turn preserves redacted reply text across TTL expiry,
    #    never storing the raw secret, so Stop without finalModelOutput emits
    #    non-empty redacted response + exact response_bytes.
    env_full = self._hook_env("paused_full_ttl", BQAA_PRIVACY_MODE="full")
    st_dir_full = Path(env_full["BQAA_STATE_DIR"])
    conv_full = "conv-paused-full-ttl"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_full,
            "workspacePaths": [str(self.ws)],
            "invocationNum": 0,
            "lastUserInput": "Summarize secrets handling",
        },
        env=env_full,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_full,
            "workspacePaths": [str(self.ws)],
            "invocationNum": 0,
            "modelOutput": raw_reply,
        },
        env=env_full,
        enqueue_fn=lambda _c, _r: None,
    )

    digest_full = state_mod._state_prefix(conv_full)[len("conv-") :]
    conv_json_full = st_dir_full / f"conv-{digest_full}.json"
    conv_lock_full = st_dir_full / f"conv-{digest_full}.lock"
    replay_full = st_dir_full / f"replay-{digest_full}.json"
    old_mtime = time.time() - (8 * 86_400)
    os.utime(conv_json_full, (old_mtime, old_mtime))
    os.utime(conv_lock_full, (old_mtime, old_mtime))
    state_mod.cleanup_stale_states(st_dir_full)
    self.assertFalse(conv_json_full.exists())
    self.assertTrue(replay_full.exists())
    if os.name == "posix":
      self.assertEqual(stat.S_IMODE(os.lstat(replay_full).st_mode), 0o600)

    replay_full_raw = replay_full.read_text(encoding="utf-8")
    replay_full_doc = json.loads(replay_full_raw)
    self.assertNotIn("PAUSED_FULL_SECRET", replay_full_raw)
    self.assertIn("Paused full answer", replay_full_doc["last_assistant_text"])
    self.assertEqual(replay_full_doc["last_assistant_text_bytes"], reply_bytes)

    stop_full: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_full,
            "workspacePaths": [str(self.ws)],
            "executionNum": 1,
            "terminationReason": "CANCELLED",
            "fullyIdle": True,
        },
        env=env_full,
        enqueue_fn=lambda _c, r: stop_full.extend(r),
    )
    agent_full = [r for r in stop_full if r["event_type"] == "AGENT_RESPONSE"]
    self.assertEqual(len(agent_full), 1)
    self.assertEqual(agent_full[0]["invocation_id"], f"{conv_full}:inv-1")
    payload_full = json.loads(str(agent_full[0]["content"]))
    self.assertNotIn("PAUSED_FULL_SECRET", payload_full["response"])
    self.assertIn("Paused full answer", payload_full["response"])
    self.assertEqual(payload_full["response_bytes"], reply_bytes)

    # 2. metadata_only mode: replay checkpoint MUST NOT contain reply text.
    env_meta = self._hook_env(
        "paused_meta_ttl", BQAA_PRIVACY_MODE="metadata_only"
    )
    st_dir_meta = Path(env_meta["BQAA_STATE_DIR"])
    conv_meta = "conv-paused-meta-ttl"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_meta,
            "workspacePaths": [str(self.ws)],
            "invocationNum": 0,
            "lastUserInput": "Secret meta prompt",
        },
        env=env_meta,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_meta,
            "workspacePaths": [str(self.ws)],
            "invocationNum": 0,
            "modelOutput": raw_reply,
        },
        env=env_meta,
        enqueue_fn=lambda _c, _r: None,
    )
    digest_meta = state_mod._state_prefix(conv_meta)[len("conv-") :]
    os.utime(st_dir_meta / f"conv-{digest_meta}.json", (old_mtime, old_mtime))
    os.utime(st_dir_meta / f"conv-{digest_meta}.lock", (old_mtime, old_mtime))
    state_mod.cleanup_stale_states(st_dir_meta)
    replay_meta_raw = (st_dir_meta / f"replay-{digest_meta}.json").read_text(
        encoding="utf-8"
    )
    replay_meta_doc = json.loads(replay_meta_raw)
    self.assertNotIn("Paused full answer", replay_meta_raw)
    self.assertNotIn("last_assistant_text", replay_meta_doc)
    self.assertEqual(replay_meta_doc["last_assistant_text_bytes"], reply_bytes)

  def test_adopt_preseeded_resets_idle_clock_and_stop_spools_before_cleanup(
      self,
  ) -> None:
    import state as state_mod  # noqa: PLC0415

    now = [1_000_000]
    env = self._hook_env("adopt_idle_clock")
    tfile = self.root / "adopt_idle_clock.jsonl"
    conv_id = "conv-adopt-idle-clock"
    tfile.write_text(
        json.dumps({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "content": "Paused prompt across 1h idle",
        })
        + "\n",
        encoding="utf-8",
    )

    events_order: list[str] = []
    real_dispatch = hook_entrypoint._dispatch_to_spool_and_drainer
    real_cleanup = state_mod.cleanup_stale_states

    def _spy_dispatch(*args: object, **kwargs: object) -> None:
      events_order.append("dispatch")
      real_dispatch(*args, **kwargs)

    def _spy_cleanup(*args: object, **kwargs: object) -> int:
      events_order.append("cleanup")
      return real_cleanup(*args, **kwargs)

    with (
        mock.patch.object(hook_entrypoint, "_now_ms", side_effect=lambda: now[0]),
        mock.patch.object(
            hook_entrypoint,
            "_dispatch_to_spool_and_drainer",
            side_effect=_spy_dispatch,
        ),
        mock.patch.object(
            state_mod, "cleanup_stale_states", side_effect=_spy_cleanup
        ),
    ):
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
      now[0] = 4_600_000
      pre_rows: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          "PreInvocation",
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              "invocationNum": 0,
              "lastUserInput": "Paused prompt across 1h idle",
          },
          env=env,
          enqueue_fn=lambda _c, r: pre_rows.extend(r),
      )
      self.assertEqual(pre_rows[0]["invocation_id"], f"{conv_id}:inv-1")

      now[0] = 4_601_200
      events_order.clear()
      stop_rows: list[dict[str, object]] = []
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
          enqueue_fn=lambda _c, r: stop_rows.extend(r),
      )

    completed = [
        r for r in stop_rows if r["event_type"] == "INVOCATION_COMPLETED"
    ]
    self.assertEqual(len(completed), 1)
    latency = completed[0]["latency_ms"]
    parsed_latency = json.loads(latency) if isinstance(latency, str) else latency
    self.assertEqual(parsed_latency["total_ms"], 1200)
    self.assertEqual(events_order, ["dispatch", "cleanup"])

  def test_staggered_multi_call_late_flush_fifo_and_emitted_steps_skip(
      self,
  ) -> None:
    pending = [0, 1]
    skipped = hook_entrypoint._planner_call_indices_for_steps(
        {"current_call_index": 2},
        [
            {"step_index": 1, "type": "PLANNER_RESPONSE"},
            {"step_index": 2, "type": "PLANNER_RESPONSE"},
        ],
        pending,
        explicit_call_num=2,
        emitted_steps={1},
        strict_ambiguous=False,
    )
    self.assertEqual(skipped, [0])
    self.assertEqual(pending, [1])

    # Bounded partial drain resolves the call whose boundary contains the step
    # and keeps unresolved pending entries intact.
    bounded_pending_0 = [0, 1]
    bounded_0 = hook_entrypoint._planner_call_indices_for_steps(
        {
            "current_call_index": 1,
            "llm_call_bounds": {"0": {"min": 1}, "1": {"min": 3}},
        },
        [{"step_index": 1, "type": "PLANNER_RESPONSE"}],
        bounded_pending_0,
        strict_ambiguous=True,
    )
    self.assertEqual(bounded_0, [0])
    self.assertEqual(bounded_pending_0, [1])

    bounded_pending_1 = [0, 1]
    bounded_1 = hook_entrypoint._planner_call_indices_for_steps(
        {
            "current_call_index": 1,
            "llm_call_bounds": {"0": {"min": 1}, "1": {"min": 3}},
        },
        [{"step_index": 4, "type": "PLANNER_RESPONSE"}],
        bounded_pending_1,
        strict_ambiguous=True,
    )
    self.assertEqual(bounded_1, [1])
    self.assertEqual(bounded_pending_1, [0])

    # Without separating bounds, a partial strict drain leaves call_index unset
    # and keeps pending entries untouched rather than shifting onto the tail.
    ambig_pending = [0, 1]
    ambig = hook_entrypoint._planner_call_indices_for_steps(
        {"current_call_index": 1},
        [{"step_index": 1, "type": "PLANNER_RESPONSE"}],
        ambig_pending,
        strict_ambiguous=True,
    )
    self.assertEqual(ambig, [None])
    self.assertEqual(ambig_pending, [0, 1])

    env = self._hook_env("staggered_fifo")
    tfile = self.root / "staggered_fifo.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-staggered-fifo"
    emitted: list[dict[str, object]] = []

    def fire(event: str, **fields: object) -> None:
      payload = {
          "conversationId": conv_id,
          "workspacePaths": [str(self.ws)],
          "transcriptPath": str(tfile),
          **fields,
      }
      hook_entrypoint.handle_hook(
          event, payload, env=env, enqueue_fn=lambda _c, r: emitted.extend(r)
      )

    fire("PreInvocation", invocationNum=0, lastUserInput="Multi call turn")
    fire(
        "PostInvocation",
        invocationNum=0,
        modelOutput="Call 0 buffered",
        modelName="gemini-2.5-pro",
    )
    fire("PreInvocation", invocationNum=1, lastUserInput="Multi call turn")
    fire(
        "PostInvocation",
        invocationNum=1,
        modelOutput="Call 1 buffered",
        modelName="gemini-2.5-pro",
    )

    tfile.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "Multi call turn",
            }),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "response": "Step for call 0",
                "model": "gemini-2.5-pro",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire("PreInvocation", invocationNum=2, lastUserInput="Multi call turn")

    with tfile.open("a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({
              "step_index": 2,
              "type": "PLANNER_RESPONSE",
              "status": "DONE",
              "response": "Step for call 1",
              "model": "gemini-2.5-pro",
          })
          + "\n"
      )
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    tx_llms = [
        r
        for r in emitted
        if r["event_type"] == "LLM_RESPONSE"
        and json.loads(str(r["attributes"])).get("source") != "hook"
    ]
    by_step = {
        json.loads(str(r["attributes"]))["step_index"]: json.loads(
            str(r["attributes"])
        )["call_index"]
        for r in tx_llms
    }
    self.assertEqual(by_step, {1: 0, 2: 1})

  def test_pretool_turn_session_start_does_not_suppress_repeated_prompt_in_next_turn(
      self,
  ) -> None:
    env = self._hook_env("pretool_repeat_prompt")
    tfile = self.root / "pretool_repeat_prompt.jsonl"
    conv_id = "conv-pretool-repeat"
    emitted: list[dict[str, object]] = []

    def fire(event: str, **fields: object) -> None:
      payload = {
          "conversationId": conv_id,
          "workspacePaths": [str(self.ws)],
          "transcriptPath": str(tfile),
          **fields,
      }
      hook_entrypoint.handle_hook(
          event, payload, env=env, enqueue_fn=lambda _c, r: emitted.extend(r)
      )

    tfile.write_text("", encoding="utf-8")
    fire(
        "PreToolUse",
        stepIdx=3,
        toolCall={"name": "run_command", "id": "tc-pt-b", "args": {"cmd": "ls"}},
    )
    tfile.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "First backlog turn",
            }),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "response": "First backlog reply",
            }),
            json.dumps({
                "step_index": 2,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "Repeated prompt",
            }),
            json.dumps({
                "step_index": 3,
                "type": "RUN_COMMAND",
                "status": "DONE",
                "command": "ls",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire("SessionStart", lastUserInput="Repeated prompt")
    fire(
        "PostToolUse",
        stepIdx=3,
        toolCall={"name": "run_command", "id": "tc-pt-b"},
        error="",
    )
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    turn_c_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 0,
            "lastUserInput": "Repeated prompt",
        },
        env=env,
        enqueue_fn=lambda _c, r: turn_c_rows.extend(r),
    )
    user_rows = [
        r for r in turn_c_rows if r["event_type"] == "USER_MESSAGE_RECEIVED"
    ]
    self.assertEqual(len(user_rows), 1)
    self.assertIn(
        "Repeated prompt",
        json.loads(str(user_rows[0]["content"]))["text_summary"],
    )

  def test_post_tool_use_does_not_steal_different_tool_call_id_on_same_step(
      self,
  ) -> None:
    import state as state_mod  # noqa: PLC0415

    now = [2_000_000]
    env = self._hook_env("same_step_distinct_id")
    conv_id = "conv-same-step-id"
    emitted: list[dict[str, object]] = []

    with (
        mock.patch.object(hook_entrypoint, "_now_ms", side_effect=lambda: now[0]),
        mock.patch.object(hook_entrypoint, "_POST_TOOL_WAIT_OPEN_SPAN_S", 0.02),
        mock.patch.object(hook_entrypoint, "_POST_TOOL_WAIT_POLL_S", 0.005),
    ):
      hook_entrypoint.handle_hook(
          "PreToolUse",
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "stepIdx": 5,
              "toolCall": {"name": "bash", "id": "tc-1"},
          },
          env=env,
          enqueue_fn=lambda _c, r: emitted.extend(r),
      )
      now[0] = 2_000_500
      hook_entrypoint.handle_hook(
          "PostToolUse",
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "stepIdx": 5,
              "toolCall": {"name": "grep", "id": "tc-2"},
              "error": "",
          },
          env=env,
          enqueue_fn=lambda _c, r: emitted.extend(r),
      )

      with state_mod.locked_conversation_state(
          env["BQAA_STATE_DIR"], conv_id, write_back=False
      ) as peek:
        self.assertIn("tc-1", peek["open_tool_spans"])
        self.assertEqual(len(peek["open_tool_spans"]), 1)

      now[0] = 2_001_200
      hook_entrypoint.handle_hook(
          "PostToolUse",
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "stepIdx": 5,
              "toolCall": {"name": "bash", "id": "tc-1"},
              "error": "",
          },
          env=env,
          enqueue_fn=lambda _c, r: emitted.extend(r),
      )

    start_tc1 = [
        r
        for r in emitted
        if r["event_type"] == "TOOL_STARTING"
        and json.loads(str(r["attributes"])).get("tool_call_id") == "tc-1"
    ][0]
    done_tc2 = [
        r
        for r in emitted
        if r["event_type"] == "TOOL_COMPLETED"
        and json.loads(str(r["attributes"])).get("tool_call_id") == "tc-2"
    ][0]
    done_tc1 = [
        r
        for r in emitted
        if r["event_type"] == "TOOL_COMPLETED"
        and json.loads(str(r["attributes"])).get("tool_call_id") == "tc-1"
    ][0]
    self.assertNotEqual(done_tc2["span_id"], start_tc1["span_id"])
    self.assertIsNone(done_tc2["latency_ms"])
    self.assertEqual(done_tc1["span_id"], start_tc1["span_id"])
    self.assertEqual(json.loads(str(done_tc1["latency_ms"]))["total_ms"], 1200)

  def test_oversized_hints_recursion_error_and_short_chunk_prefix(
      self,
  ) -> None:
    opt_out_ws = self.root / "oversized_rec_opt_out"
    (opt_out_ws / ".agents").mkdir(parents=True)
    (opt_out_ws / ".agents" / "bqaa.json").write_text(
        json.dumps({"enabled": False}), encoding="utf-8"
    )
    deep_nested = ("[" * 6000) + ("]" * 6000)
    prefix = (
        '{"conversationId":"conv-rec-chunk","workspacePaths":'
        + deep_nested
        + ',"cwd":'
        + json.dumps(str(opt_out_ws))
        + ',"blob":"'
    )
    pad_len = (4 * 1024 * 1024 + 1024) - len(prefix.encode("utf-8")) - 2
    full_bytes = (prefix + ("Z" * pad_len) + '"}').encode("utf-8")

    ws_hints, cwd_hint = hook_entrypoint._extract_oversized_hints(
        full_bytes[:65_536].decode("utf-8", errors="ignore")
    )
    self.assertIn(ws_hints, (None, []))
    self.assertEqual(cwd_hint, str(opt_out_ws))

    real_raw_decode = json.JSONDecoder.raw_decode
    decode_calls = [0]

    def _raw_decode_rec_first(self_dec: json.JSONDecoder, s: str, idx: int = 0):
      decode_calls[0] += 1
      if decode_calls[0] == 1:
        raise RecursionError("simulated nested raw_decode depth overflow")
      return real_raw_decode(self_dec, s, idx)

    with mock.patch.object(
        json.JSONDecoder, "raw_decode", new=_raw_decode_rec_first
    ):
      rec_ws, rec_cwd = hook_entrypoint._extract_oversized_hints(
          full_bytes[:65_536].decode("utf-8", errors="ignore")
      )
    self.assertIsNone(rec_ws)
    self.assertEqual(rec_cwd, str(opt_out_ws))

    class _ShortChunkStdin:
      def __init__(self, data: bytes, max_chunk: int = 64) -> None:
        self._data = data
        self._pos = 0
        self._max_chunk = max_chunk
        self.buffer = self

      def read(self, n: int = -1) -> bytes:
        if self._pos >= len(self._data):
          return b""
        take = self._max_chunk if n < 0 else min(n, self._max_chunk)
        out = self._data[self._pos : self._pos + take]
        self._pos += len(out)
        return out

    hints: dict[str, object] = {}
    with mock.patch.object(
        hook_entrypoint.sys, "stdin", _ShortChunkStdin(full_bytes, max_chunk=64)
    ):
      text, is_over = hook_entrypoint._read_stdin_bounded(hints_out=hints)
    self.assertIsNone(text)
    self.assertTrue(is_over)
    self.assertEqual(hints.get("cwd"), str(opt_out_ws))

    state_dir = self.root / "rec_optout_state"
    spool_dir = self.root / "rec_optout_spool"
    stdout_buf = io.StringIO()
    with (
        mock.patch.object(
            hook_entrypoint.sys,
            "stdin",
            _ShortChunkStdin(full_bytes, max_chunk=64),
        ),
        mock.patch.object(hook_entrypoint.sys, "stdout", stdout_buf),
        mock.patch.dict(
            os.environ,
            {
                "BQAA_TRACE_ENABLED": "true",
                "BQAA_PROJECT_ID": "demo-p",
                "BQAA_STATE_DIR": str(state_dir),
                "BQAA_SPOOL_DIR": str(spool_dir),
                "BQAA_NO_SPAWN_DRAINER": "1",
            },
        ),
    ):
      rc = hook_entrypoint.main(["hook_entrypoint.py", "PostInvocation"])
    self.assertEqual(rc, 0)
    self.assertEqual(stdout_buf.getvalue(), "{}\n")
    self.assertFalse(state_dir.exists())
    self.assertFalse(spool_dir.exists())

  def test_session_start_adopts_pretool_turn_after_planner_response_landed(
      self,
  ) -> None:
    env = self._hook_env("adopt_completed_pretool")
    tfile = self.root / "adopt_completed_pretool.jsonl"
    conv_id = "conv-adopt-done-pretool"
    emitted: list[dict[str, object]] = []

    def fire(event: str, **fields: object) -> None:
      payload = {
          "conversationId": conv_id,
          "workspacePaths": [str(self.ws)],
          "transcriptPath": str(tfile),
          **fields,
      }
      hook_entrypoint.handle_hook(
          event, payload, env=env, enqueue_fn=lambda _c, r: emitted.extend(r)
      )

    tfile.write_text("", encoding="utf-8")
    fire(
        "PreToolUse",
        stepIdx=3,
        toolCall={"name": "run_command", "id": "tc-done-b", "args": {"cmd": "pwd"}},
    )
    tfile.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "Turn A backlog",
            }),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "response": "Turn A answer",
            }),
            json.dumps({
                "step_index": 2,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "Turn B live",
            }),
            json.dumps({
                "step_index": 3,
                "type": "RUN_COMMAND",
                "status": "DONE",
                "command": "pwd",
            }),
            json.dumps({
                "step_index": 4,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "response": "Turn B final reply",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire("SessionStart")
    fire(
        "PostToolUse",
        stepIdx=3,
        toolCall={"name": "run_command", "id": "tc-done-b"},
        error="",
    )
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    by_step_inv = {}
    for r in emitted:
      attrs = json.loads(str(r["attributes"]))
      if "step_index" in attrs and r["event_type"] != "TOOL_STARTING":
        by_step_inv[(r["event_type"], attrs["step_index"])] = r["invocation_id"]
    self.assertEqual(
        by_step_inv[("USER_MESSAGE_RECEIVED", 0)], f"{conv_id}:inv-2"
    )
    self.assertEqual(by_step_inv[("LLM_RESPONSE", 1)], f"{conv_id}:inv-2")
    self.assertEqual(
        by_step_inv[("USER_MESSAGE_RECEIVED", 2)], f"{conv_id}:inv-1"
    )
    self.assertEqual(by_step_inv[("TOOL_COMPLETED", 3)], f"{conv_id}:inv-1")
    self.assertEqual(by_step_inv[("LLM_RESPONSE", 4)], f"{conv_id}:inv-1")

  def test_post_tool_use_wait_loop_peeks_without_rewriting_state(self) -> None:
    import state as state_mod  # noqa: PLC0415

    env = self._hook_env("posttool_peek_nowrite")
    conv_id = "conv-peek-nowrite"
    hook_entrypoint.handle_hook(
        "SessionStart",
        {"conversationId": conv_id, "workspacePaths": [str(self.ws)]},
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    digest = state_mod._conv_digest(conv_id)
    replay_path = Path(env["BQAA_STATE_DIR"]) / f"replay-{digest}.json"
    replay_path.write_text(json.dumps({"version": 1}), encoding="utf-8")

    write_calls: list[str] = []
    real_write = state_mod._write_state_atomic

    def _spy_write(path: object, st_obj: dict) -> None:
      write_calls.append(str(path))
      real_write(path, st_obj)

    with mock.patch.object(
        state_mod, "_write_state_atomic", side_effect=_spy_write
    ):
      with state_mod.locked_conversation_state(
          env["BQAA_STATE_DIR"], conv_id, write_back=False
      ) as peek_st:
        self.assertEqual(peek_st["conversation_id"], conv_id)
      self.assertEqual(write_calls, [])
      self.assertTrue(replay_path.exists())

      with (
          mock.patch.object(hook_entrypoint, "_POST_TOOL_WAIT_OPEN_SPAN_S", 0.025),
          mock.patch.object(hook_entrypoint, "_POST_TOOL_WAIT_POLL_S", 0.005),
      ):
        hook_entrypoint.handle_hook(
            "PostToolUse",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(self.ws)],
                "stepIdx": 9,
                "toolCall": {"name": "bash", "id": "tc-miss"},
                "error": "",
            },
            env=env,
            enqueue_fn=lambda _c, _r: None,
        )
    self.assertEqual(len(write_calls), 1)

  def test_backlog_post_inv_seen_does_not_merge_new_user_input_into_turn_1(
      self,
  ) -> None:
    env = self._hook_env("backlog_postinv_new_user")
    tfile = self.root / "backlog_postinv_new_user.jsonl"
    conv_id = "conv-backlog-postinv-new-user"
    emitted: list[dict[str, object]] = []

    def fire(event: str, **fields: object) -> None:
      payload = {
          "conversationId": conv_id,
          "workspacePaths": [str(self.ws)],
          "transcriptPath": str(tfile),
          **fields,
      }
      hook_entrypoint.handle_hook(
          event, payload, env=env, enqueue_fn=lambda _c, r: emitted.extend(r)
      )

    tfile.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "retry",
            }),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "response": "Turn 1 done",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire("SessionStart")
    fire("PostInvocation", invocationNum=0, modelOutput="Turn 1 done")

    with tfile.open("a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({
              "step_index": 2,
              "source": "USER_EXPLICIT",
              "type": "USER_INPUT",
              "status": "DONE",
              "content": "retry",
          })
          + "\n"
      )
    turn2_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 1,
            "lastUserInput": "retry",
        },
        env=env,
        enqueue_fn=lambda _c, r: turn2_rows.extend(r),
    )
    self.assertEqual(
        [(r["event_type"], r["invocation_id"]) for r in turn2_rows],
        [
            ("USER_MESSAGE_RECEIVED", f"{conv_id}:inv-2"),
            ("INVOCATION_STARTING", f"{conv_id}:inv-2"),
        ],
    )

  def test_tool_only_call_zero_records_pending_call_index_for_stop_drain(
      self,
  ) -> None:
    env = self._hook_env("tool_only_call0")
    tfile = self.root / "tool_only_call0.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-tool-only-call0"
    emitted: list[dict[str, object]] = []

    def fire(event: str, **fields: object) -> None:
      payload = {
          "conversationId": conv_id,
          "workspacePaths": [str(self.ws)],
          "transcriptPath": str(tfile),
          **fields,
      }
      hook_entrypoint.handle_hook(
          event, payload, env=env, enqueue_fn=lambda _c, r: emitted.extend(r)
      )

    fire("PreInvocation", invocationNum=0, lastUserInput="Check repo and reply")
    fire(
        "PostInvocation",
        invocationNum=0,
        modelOutput="",
        modelThinking="",
        modelName="gemini-2.5-pro",
    )
    fire("PreInvocation", invocationNum=1, lastUserInput="Check repo and reply")
    fire(
        "PostInvocation",
        invocationNum=1,
        modelOutput="Final reply",
        modelName="gemini-2.5-pro",
    )

    tfile.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "Check repo and reply",
            }),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "response": "",
                "tool_calls": [{"name": "run_command", "id": "tc-c0"}],
                "model": "gemini-2.5-pro",
            }),
            json.dumps({
                "step_index": 2,
                "type": "RUN_COMMAND",
                "status": "DONE",
                "command": "pwd",
            }),
            json.dumps({
                "step_index": 3,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "response": "Final reply",
                "model": "gemini-2.5-pro",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    tx_llms = [
        r
        for r in emitted
        if r["event_type"] == "LLM_RESPONSE"
        and json.loads(str(r["attributes"])).get("source") != "hook"
    ]
    by_step = {
        json.loads(str(r["attributes"]))["step_index"]: json.loads(
            str(r["attributes"])
        )["call_index"]
        for r in tx_llms
    }
    self.assertEqual(by_step, {1: 0, 3: 1})

  def test_planner_call_indices_reconciles_explicit_and_dedups_step_index(
      self,
  ) -> None:
    pending_exp = [0, 1]
    res_exp = hook_entrypoint._planner_call_indices_for_steps(
        {},
        [
            {"step_index": 1, "type": "PLANNER_RESPONSE", "call_index": 0},
            {"step_index": 3, "type": "PLANNER_RESPONSE"},
        ],
        pending_exp,
        strict_ambiguous=False,
    )
    self.assertEqual(res_exp, [1])
    self.assertEqual(pending_exp, [])

    pending_exp_only = [0, 1]
    res_exp_only = hook_entrypoint._planner_call_indices_for_steps(
        {},
        [{"step_index": 1, "type": "PLANNER_RESPONSE", "call_index": 0}],
        pending_exp_only,
        strict_ambiguous=False,
    )
    self.assertEqual(res_exp_only, [])
    self.assertEqual(pending_exp_only, [1])

    pending_dup = [0, 1]
    res_dup = hook_entrypoint._planner_call_indices_for_steps(
        {},
        [
            {"step_index": 1, "type": "PLANNER_RESPONSE"},
            {"step_index": 1, "type": "PLANNER_RESPONSE"},
        ],
        pending_dup,
        emitted_steps=set(),
        strict_ambiguous=False,
    )
    self.assertEqual(res_dup, [0])
    self.assertEqual(pending_dup, [1])

    pending_batch = [0, 1]
    batch_steps = [
        {"step_index": 1, "type": "PLANNER_RESPONSE", "response": "first"},
        {"step_index": 1, "type": "PLANNER_RESPONSE", "response": "dup"},
        {"step_index": 3, "type": "PLANNER_RESPONSE", "response": "second"},
    ]
    cfg = config.ResolvedConfig(
        enabled=True,
        agy_project="my-agy-project",
        gcp_project="gcp-demo",
        dataset="agent_analytics",
        user_id="devuser",
    )
    emitted_steps: set[int] = set()
    indices = hook_entrypoint._planner_call_indices_for_steps(
        {},
        batch_steps,
        pending_batch,
        emitted_steps=emitted_steps,
        strict_ambiguous=False,
    )
    self.assertEqual(indices, [0, 1])
    self.assertEqual(pending_batch, [])
    rows = transcript.steps_to_rows(
        batch_steps,
        cfg,
        "conv-dup-step",
        emitted_steps=emitted_steps,
        planner_call_indices=indices,
    )
    self.assertEqual(
        [json.loads(str(r["attributes"]))["call_index"] for r in rows],
        [0, 1],
    )

  def test_pre_invocation_empty_call_list_does_not_bleed_next_call_num(
      self,
  ) -> None:
    cfg = config.ResolvedConfig(
        enabled=True,
        agy_project="my-agy-project",
        gcp_project="gcp-demo",
        dataset="agent_analytics",
        user_id="devuser",
    )
    step = {
        "step_index": 1,
        "type": "PLANNER_RESPONSE",
        "response": "",
        "tool_calls": [{"name": "bash", "id": "tc-nb"}],
    }
    rows_explicit_empty = transcript.steps_to_rows(
        [step],
        cfg,
        "conv-no-bleed-unit",
        planner_call_indices=[],
        hook_context={"invocationNum": 1},
    )
    self.assertNotIn(
        "call_index",
        json.loads(str(rows_explicit_empty[0]["attributes"])),
    )
    rows_none = transcript.steps_to_rows(
        [step],
        cfg,
        "conv-no-bleed-none",
        planner_call_indices=None,
        hook_context={"invocationNum": 2},
    )
    self.assertEqual(
        json.loads(str(rows_none[0]["attributes"]))["call_index"], 2
    )

    env = self._hook_env("preinv_no_bleed")
    tfile = self.root / "preinv_no_bleed.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-preinv-no-bleed"
    hook_entrypoint.handle_hook(
        "PreToolUse",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "stepIdx": 2,
            "toolCall": {"name": "bash", "id": "tc-pt-nb"},
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    tfile.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "Continue without prior PreInvocation",
            }),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "response": "",
                "tool_calls": [{"name": "bash", "id": "tc-pt-nb"}],
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    pre1_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 1,
            "lastUserInput": "Continue without prior PreInvocation",
        },
        env=env,
        enqueue_fn=lambda _c, r: pre1_rows.extend(r),
    )
    llm_rows = [r for r in pre1_rows if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(llm_rows), 1)
    self.assertNotIn("call_index", json.loads(str(llm_rows[0]["attributes"])))

  def test_extract_oversized_hints_skips_literal_value_matches(self) -> None:
    opt_out_ws = self.root / "oversized_literal_optout"
    (opt_out_ws / ".agents").mkdir(parents=True)
    (opt_out_ws / ".agents" / "bqaa.json").write_text(
        json.dumps({"enabled": False}), encoding="utf-8"
    )
    sample_prefix = json.dumps({
        "note": "cwd",
        "bad": {"cwd": 123},
        "cwd": str(opt_out_ws),
        "tag": "workspacePaths",
        "bad_ws": {"workspacePaths": "not-a-list"},
        "workspacePaths": [str(opt_out_ws)],
    })
    ws_hints, cwd_hint = hook_entrypoint._extract_oversized_hints(sample_prefix)
    self.assertEqual(ws_hints, [str(opt_out_ws)])
    self.assertEqual(cwd_hint, str(opt_out_ws))

    pad_len = (4 * 1024 * 1024 + 512) - len(sample_prefix[:-1].encode("utf-8")) - 12
    full_bytes = (
        sample_prefix[:-1] + ',"blob":"' + ("L" * pad_len) + '"}'
    ).encode("utf-8")
    state_dir = self.root / "lit_optout_state"
    spool_dir = self.root / "lit_optout_spool"

    class _BytesStdin:
      def __init__(self, data: bytes) -> None:
        self.buffer = io.BytesIO(data)

    stdout_buf = io.StringIO()
    with (
        mock.patch.object(
            hook_entrypoint.sys, "stdin", _BytesStdin(full_bytes)
        ),
        mock.patch.object(hook_entrypoint.sys, "stdout", stdout_buf),
        mock.patch.dict(
            os.environ,
            {
                "BQAA_TRACE_ENABLED": "true",
                "BQAA_PROJECT_ID": "demo-p",
                "BQAA_STATE_DIR": str(state_dir),
                "BQAA_SPOOL_DIR": str(spool_dir),
                "BQAA_NO_SPAWN_DRAINER": "1",
            },
        ),
    ):
      rc = hook_entrypoint.main(["hook_entrypoint.py", "PostInvocation"])
    self.assertEqual(rc, 0)
    self.assertEqual(stdout_buf.getvalue(), "{}\n")
    self.assertFalse(state_dir.exists())
    self.assertFalse(spool_dir.exists())

  def test_post_invocation_staggered_prior_call_flush_keeps_current_call_index(
      self,
  ) -> None:
    env = self._hook_env("staggered_h24")
    tfile = self.root / "staggered_h24.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-staggered-h24"
    emitted: list[dict[str, object]] = []

    def fire(event: str, **fields: object) -> None:
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **fields,
          },
          env=env,
          enqueue_fn=lambda _c, r: emitted.extend(r),
      )

    fire(
        "PreInvocation",
        invocationNum=0,
        initialNumSteps=1,
        lastUserInput="Staggered prompt",
    )
    fire("PostInvocation", invocationNum=0, modelOutput="", modelThinking="")
    fire(
        "PreInvocation",
        invocationNum=1,
        initialNumSteps=3,
        lastUserInput="Staggered prompt",
    )
    tfile.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "Staggered prompt",
            }),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "response": "",
                "tool_calls": [{"name": "bash", "id": "tc-h24-1"}],
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire(
        "PostInvocation",
        invocationNum=1,
        modelOutput="call 1 hook text",
        modelName="gemini-2.5-pro",
    )
    fire(
        "PreInvocation",
        invocationNum=2,
        initialNumSteps=5,
        lastUserInput="Staggered prompt",
    )
    fire(
        "PostInvocation",
        invocationNum=2,
        modelOutput="call 2 hook text",
        modelName="gemini-2.5-pro",
    )
    with tfile.open("a", encoding="utf-8") as fh:
      fh.write(
          "\n".join([
              json.dumps({
                  "step_index": 2,
                  "type": "RUN_COMMAND",
                  "status": "DONE",
                  "command": "echo 1",
              }),
              json.dumps({
                  "step_index": 3,
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "response": "call 1 tx text",
                  "tool_calls": [{"name": "bash", "id": "tc-h24-2"}],
              }),
              json.dumps({
                  "step_index": 4,
                  "type": "RUN_COMMAND",
                  "status": "DONE",
                  "command": "echo 2",
              }),
              json.dumps({
                  "step_index": 5,
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "response": "call 2 tx text",
              }),
          ])
          + "\n"
      )
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    hook_fallbacks = [
        json.loads(str(r["attributes"]))["call_index"]
        for r in emitted
        if r["event_type"] == "LLM_RESPONSE"
        and json.loads(str(r["attributes"])).get("source") == "hook"
    ]
    self.assertEqual(hook_fallbacks, [1, 2])
    tx_by_step = {
        json.loads(str(r["attributes"]))["step_index"]: json.loads(
            str(r["attributes"])
        )["call_index"]
        for r in emitted
        if r["event_type"] == "LLM_RESPONSE"
        and json.loads(str(r["attributes"])).get("source") != "hook"
    }
    self.assertEqual(tx_by_step, {1: 0, 3: 1, 5: 2})

  def test_post_invocation_prior_call_flush_does_not_suppress_never_flushed_call_fallback(
      self,
  ) -> None:
    env = self._hook_env("staggered_h25")
    tfile = self.root / "staggered_h25.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-staggered-h25"
    emitted: list[dict[str, object]] = []

    def fire(event: str, **fields: object) -> None:
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **fields,
          },
          env=env,
          enqueue_fn=lambda _c, r: emitted.extend(r),
      )

    fire(
        "PreInvocation",
        invocationNum=0,
        initialNumSteps=1,
        lastUserInput="Never flushed tail",
    )
    fire("PostInvocation", invocationNum=0, modelOutput="", modelThinking="")
    fire(
        "PreInvocation",
        invocationNum=1,
        initialNumSteps=3,
        lastUserInput="Never flushed tail",
    )
    tfile.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "Never flushed tail",
            }),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "response": "",
                "tool_calls": [{"name": "bash", "id": "tc-h25"}],
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire(
        "PostInvocation",
        invocationNum=1,
        modelOutput="call 1 fallback only",
        modelName="gemini-2.5-pro",
    )
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    call1_rows = [
        r
        for r in emitted
        if r["event_type"] == "LLM_RESPONSE"
        and json.loads(str(r["attributes"])).get("call_index") == 1
    ]
    self.assertEqual(len(call1_rows), 1)
    self.assertEqual(
        json.loads(str(call1_rows[0]["content"]))["content"],
        "call 1 fallback only",
    )

  def test_pre_invocation_without_initial_num_steps_updates_baseline_after_tailing(
      self,
  ) -> None:
    env = self._hook_env("staggered_h26")
    tfile = self.root / "staggered_h26.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-staggered-h26"
    emitted: list[dict[str, object]] = []

    def fire(event: str, **fields: object) -> None:
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **fields,
          },
          env=env,
          enqueue_fn=lambda _c, r: emitted.extend(r),
      )

    fire("PreInvocation", invocationNum=0, lastUserInput="No initialNumSteps")
    fire("PostInvocation", invocationNum=0, modelOutput="", modelThinking="")
    tfile.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "No initialNumSteps",
            }),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "response": "",
                "tool_calls": [{"name": "bash", "id": "tc-h26-1"}],
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire("PreInvocation", invocationNum=1, lastUserInput="No initialNumSteps")
    fire("PostInvocation", invocationNum=1, modelOutput="", modelThinking="")
    fire("PreInvocation", invocationNum=2, lastUserInput="No initialNumSteps")
    fire("PostInvocation", invocationNum=2, modelOutput="done")
    with tfile.open("a", encoding="utf-8") as fh:
      fh.write(
          "\n".join([
              json.dumps({
                  "step_index": 2,
                  "type": "RUN_COMMAND",
                  "status": "DONE",
                  "command": "echo 1",
              }),
              json.dumps({
                  "step_index": 3,
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "response": "call 1 step",
                  "tool_calls": [{"name": "bash", "id": "tc-h26-2"}],
              }),
              json.dumps({
                  "step_index": 4,
                  "type": "RUN_COMMAND",
                  "status": "DONE",
                  "command": "echo 2",
              }),
              json.dumps({
                  "step_index": 5,
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "response": "call 2 step",
              }),
          ])
          + "\n"
      )
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    tx_by_step = {
        json.loads(str(r["attributes"]))["step_index"]: json.loads(
            str(r["attributes"])
        )["call_index"]
        for r in emitted
        if r["event_type"] == "LLM_RESPONSE"
        and json.loads(str(r["attributes"])).get("source") != "hook"
    }
    self.assertEqual(tx_by_step, {1: 0, 3: 1, 5: 2})

  def test_four_call_staggered_flush_across_pre_post_and_stop(self) -> None:
    env = self._hook_env("staggered_h28")
    tfile = self.root / "staggered_h28.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-staggered-h28"
    emitted: list[dict[str, object]] = []

    def fire(event: str, **fields: object) -> None:
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **fields,
          },
          env=env,
          enqueue_fn=lambda _c, r: emitted.extend(r),
      )

    fire(
        "PreInvocation",
        invocationNum=0,
        initialNumSteps=1,
        lastUserInput="Four calls staggered",
    )
    fire("PostInvocation", invocationNum=0, modelOutput="")
    fire(
        "PreInvocation",
        invocationNum=1,
        initialNumSteps=3,
        lastUserInput="Four calls staggered",
    )
    fire("PostInvocation", invocationNum=1, modelOutput="")

    tfile.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "Four calls staggered",
            }),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "response": "",
                "tool_calls": [{"name": "bash", "id": "tc-h28-1"}],
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire(
        "PreInvocation",
        invocationNum=2,
        initialNumSteps=5,
        lastUserInput="Four calls staggered",
    )
    with tfile.open("a", encoding="utf-8") as fh:
      fh.write(
          "\n".join([
              json.dumps({
                  "step_index": 2,
                  "type": "RUN_COMMAND",
                  "status": "DONE",
                  "command": "echo 1",
              }),
              json.dumps({
                  "step_index": 3,
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "response": "",
                  "tool_calls": [{"name": "bash", "id": "tc-h28-2"}],
              }),
          ])
          + "\n"
      )
    fire("PostInvocation", invocationNum=2, modelOutput="call 2 staggered")
    fire(
        "PreInvocation",
        invocationNum=3,
        initialNumSteps=7,
        lastUserInput="Four calls staggered",
    )
    fire("PostInvocation", invocationNum=3, modelOutput="call 3 final")
    with tfile.open("a", encoding="utf-8") as fh:
      fh.write(
          "\n".join([
              json.dumps({
                  "step_index": 4,
                  "type": "RUN_COMMAND",
                  "status": "DONE",
                  "command": "echo 2",
              }),
              json.dumps({
                  "step_index": 5,
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "response": "call 2 step",
                  "tool_calls": [{"name": "bash", "id": "tc-h28-3"}],
              }),
              json.dumps({
                  "step_index": 6,
                  "type": "RUN_COMMAND",
                  "status": "DONE",
                  "command": "echo 3",
              }),
              json.dumps({
                  "step_index": 7,
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "response": "call 3 step",
              }),
          ])
          + "\n"
      )
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    tx_by_step = {
        json.loads(str(r["attributes"]))["step_index"]: json.loads(
            str(r["attributes"])
        )["call_index"]
        for r in emitted
        if r["event_type"] == "LLM_RESPONSE"
        and json.loads(str(r["attributes"])).get("source") != "hook"
    }
    self.assertEqual(tx_by_step, {1: 0, 3: 1, 5: 2, 7: 3})

  def test_steps_to_rows_pops_planner_call_index_before_malformed_tokens(
      self,
  ) -> None:
    cfg = config.ResolvedConfig(
        enabled=True,
        agy_project="my-agy-project",
        gcp_project="gcp-demo",
        dataset="agent_analytics",
        user_id="devuser",
    )
    call_indices = [0, 1, 2]
    steps = [
        {
            "step_index": 0,
            "type": "PLANNER_RESPONSE",
            "response": "first valid with tool call",
            "tool_calls": [{"name": "read_file", "id": "tc-stale"}],
            "input_tokens": 10,
            "output_tokens": 5,
        },
        {
            "step_index": 1,
            "type": "PLANNER_RESPONSE",
            "response": "malformed tokens",
            "input_tokens": "bad-int",
            "output_tokens": 10,
        },
        {
            "step_index": 2,
            "type": "RUN_COMMAND",
            "command": "pwd",
        },
        {
            "step_index": 3,
            "type": "PLANNER_RESPONSE",
            "response": "later valid call",
            "input_tokens": 12,
            "output_tokens": 8,
        },
    ]
    rows = transcript.steps_to_rows(
        steps, cfg, "conv-pop-before-tokens", planner_call_indices=call_indices
    )
    self.assertEqual(call_indices, [])
    llms = [r for r in rows if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(
        [
            (
                json.loads(str(r["attributes"]))["step_index"],
                json.loads(str(r["attributes"]))["call_index"],
            )
            for r in llms
        ],
        [(0, 0), (3, 2)],
    )
    tools = [r for r in rows if r["event_type"] == "TOOL_COMPLETED"]
    self.assertEqual(len(tools), 1)
    self.assertEqual(
        json.loads(str(tools[0]["attributes"])).get("tool_name"), "run_command"
    )

  def test_partial_flush_at_stop_never_shifts_call_index(self) -> None:
    for with_bounds in (True, False):
      with self.subTest(with_bounds=with_bounds):
        tag = "with_bounds" if with_bounds else "no_bounds"
        env = self._hook_env(f"stop_partial_{tag}")
        tfile = self.root / f"stop_partial_{tag}.jsonl"
        tfile.write_text("", encoding="utf-8")
        conv_id = f"conv-stop-partial-{tag}"
        emitted: list[dict[str, object]] = []

        def fire(event: str, **fields: object) -> None:
          hook_entrypoint.handle_hook(
              event,
              {
                  "conversationId": conv_id,
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tfile),
                  **fields,
              },
              env=env,
              enqueue_fn=lambda _c, r: emitted.extend(r),
          )

        pre0_kwargs: dict[str, object] = {
            "invocationNum": 0,
            "lastUserInput": "Run command then answer",
        }
        pre1_kwargs: dict[str, object] = {
            "invocationNum": 1,
            "lastUserInput": "Run command then answer",
        }
        if with_bounds:
          pre0_kwargs["initialNumSteps"] = 1
          pre1_kwargs["initialNumSteps"] = 3

        fire("PreInvocation", **pre0_kwargs)
        fire(
            "PostInvocation",
            invocationNum=0,
            modelOutput="",
            modelThinking="",
            modelName="gemini-2.5-pro",
        )
        fire("PreInvocation", **pre1_kwargs)
        fire(
            "PostInvocation",
            invocationNum=1,
            modelOutput="Final call 1 answer",
            modelName="gemini-2.5-pro",
        )

        # At Stop, only Call 0's planner reply and tool result reached the transcript.
        tfile.write_text(
            "\n".join([
                json.dumps({
                    "step_index": 0,
                    "source": "USER_EXPLICIT",
                    "type": "USER_INPUT",
                    "status": "DONE",
                    "content": "Run command then answer",
                }),
                json.dumps({
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "content": "",
                    "tool_calls": [{"name": "run_command", "id": "tc-p0"}],
                    "model": "gemini-2.5-pro",
                }),
                json.dumps({
                    "step_index": 2,
                    "type": "RUN_COMMAND",
                    "status": "DONE",
                    "exit_code": 0,
                    "content": "ok",
                }),
            ])
            + "\n",
            encoding="utf-8",
        )
        fire(
            "Stop",
            executionNum=1,
            terminationReason="COMPLETED",
            fullyIdle=True,
        )

        tx_llms = [
            r
            for r in emitted
            if r["event_type"] == "LLM_RESPONSE"
            and json.loads(str(r["attributes"])).get("source") != "hook"
        ]
        self.assertEqual(len(tx_llms), 1)
        tx_attrs = json.loads(str(tx_llms[0]["attributes"]))
        self.assertEqual(tx_attrs["step_index"], 1)
        if with_bounds:
          self.assertEqual(tx_attrs.get("call_index"), 0)
        else:
          self.assertNotIn("call_index", tx_attrs)

        fb_llms = [
            r
            for r in emitted
            if r["event_type"] == "LLM_RESPONSE"
            and json.loads(str(r["attributes"])).get("source") == "hook"
        ]
        self.assertEqual(len(fb_llms), 1)
        self.assertEqual(
            json.loads(str(fb_llms[0]["attributes"])).get("call_index"), 1
        )

  def test_resume_after_missed_stop_emits_new_prompt_once(self) -> None:
    for pre_crash_tail in (False, True):
      for ss_last_user in ("Second", ""):
        with self.subTest(
            pre_crash_tail=pre_crash_tail, ss_last_user=ss_last_user
        ):
          tag = f"missed_stop_{int(pre_crash_tail)}_{'named' if ss_last_user else 'empty'}"
          env = self._hook_env(tag)
          tfile = self.root / f"{tag}.jsonl"
          tfile.write_text("", encoding="utf-8")
          conv_id = f"conv-{tag}"
          emitted: list[dict[str, object]] = []

          def fire(event: str, **fields: object) -> list[dict[str, object]]:
            out: list[dict[str, object]] = []
            hook_entrypoint.handle_hook(
                event,
                {
                    "conversationId": conv_id,
                    "workspacePaths": [str(self.ws)],
                    "transcriptPath": str(tfile),
                    **fields,
                },
                env=env,
                enqueue_fn=lambda _c, r: out.extend(r),
            )
            emitted.extend(out)
            return out

          pre1 = fire("PreInvocation", invocationNum=0, lastUserInput="First")
          inv1_id = pre1[0]["invocation_id"]
          if pre_crash_tail:
            tfile.write_text(
                "\n".join([
                    json.dumps({
                        "step_index": 0,
                        "source": "USER_EXPLICIT",
                        "type": "USER_INPUT",
                        "status": "DONE",
                        "content": "First",
                    }),
                    json.dumps({
                        "step_index": 1,
                        "type": "PLANNER_RESPONSE",
                        "status": "DONE",
                        "content": "Answer 1",
                        "model": "gemini-2.5-pro",
                    }),
                ])
                + "\n",
                encoding="utf-8",
            )
          fire("PostInvocation", invocationNum=0, modelOutput="Answer 1")

          # Process exits before Stop; transcript now holds First / answer / Second.
          if pre_crash_tail:
            with tfile.open("a", encoding="utf-8") as fh:
              fh.write(
                  json.dumps({
                      "step_index": 2,
                      "source": "USER_EXPLICIT",
                      "type": "USER_INPUT",
                      "status": "DONE",
                      "content": "Second",
                  })
                  + "\n"
              )
          else:
            tfile.write_text(
                "\n".join([
                    json.dumps({
                        "step_index": 0,
                        "source": "USER_EXPLICIT",
                        "type": "USER_INPUT",
                        "status": "DONE",
                        "content": "First",
                    }),
                    json.dumps({
                        "step_index": 1,
                        "type": "PLANNER_RESPONSE",
                        "status": "DONE",
                        "content": "Answer 1",
                        "model": "gemini-2.5-pro",
                    }),
                    json.dumps({
                        "step_index": 2,
                        "source": "USER_EXPLICIT",
                        "type": "USER_INPUT",
                        "status": "DONE",
                        "content": "Second",
                    }),
                ])
                + "\n",
                encoding="utf-8",
            )

          ss_kwargs: dict[str, object] = {}
          if ss_last_user:
            ss_kwargs["lastUserInput"] = ss_last_user
          ss_rows = fire("SessionStart", **ss_kwargs)
          pre2_rows = fire(
              "PreInvocation", invocationNum=0, lastUserInput="Second"
          )

          second_users = [
              r
              for r in emitted
              if r["event_type"] == "USER_MESSAGE_RECEIVED"
              and json.loads(str(r["content"])).get("text_summary") == "Second"
          ]
          self.assertEqual(len(second_users), 1)
          self.assertNotEqual(second_users[0]["invocation_id"], inv1_id)
          pre2_starts = [
              r for r in pre2_rows if r["event_type"] == "INVOCATION_STARTING"
          ]
          self.assertEqual(len(pre2_starts), 1)
          self.assertEqual(
              pre2_starts[0]["invocation_id"], second_users[0]["invocation_id"]
          )
          self.assertEqual(
              [r for r in pre2_rows if r["event_type"] == "USER_MESSAGE_RECEIVED"],
              [],
          )
          if not pre_crash_tail:
            ans1_rows = [
                r
                for r in ss_rows
                if r["event_type"] == "LLM_RESPONSE"
                and json.loads(str(r["content"])).get("content") == "Answer 1"
            ]
            self.assertEqual(len(ans1_rows), 1)
            self.assertEqual(ans1_rows[0]["invocation_id"], inv1_id)

  def test_preserve_live_turn_after_consumed_hash_and_stale_preseed_repeat(
      self,
  ) -> None:
    # (a) Active Turn B already consumed its prompt hash; SessionStart with
    #     empty lastUserInput on a rotated backlog transcript preserves Turn B.
    env_a = self._hook_env("preserve_consumed_hash")
    tfile_live = self.root / "preserve_live_b.jsonl"
    tfile_backlog = self.root / "preserve_backlog_a.jsonl"
    conv_a = "conv-preserve-consumed-hash"
    tfile_live.write_text(
        json.dumps({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "content": "Live Turn B",
        })
        + "\n",
        encoding="utf-8",
    )
    pre_b: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_a,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile_live),
            "invocationNum": 0,
            "lastUserInput": "Live Turn B",
        },
        env=env_a,
        enqueue_fn=lambda _c, r: pre_b.extend(r),
    )
    inv_b = pre_b[0]["invocation_id"]
    trace_b = pre_b[0]["trace_id"]
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_a,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile_live),
            "invocationNum": 0,
            "modelOutput": "Live Reply B",
        },
        env=env_a,
        enqueue_fn=lambda _c, _r: None,
    )
    st_mid = json.loads(self._state_file(env_a).read_text(encoding="utf-8"))
    self.assertEqual(st_mid["pending_hook_user_hashes"], [])
    self.assertTrue(st_mid["turn_active"])
    self.assertEqual(st_mid["last_assistant_text"], "Live Reply B")

    tfile_backlog.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "Older Backlog A",
            }),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Done A",
                "model": "gemini-2.5-pro",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    ss_a: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_a,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile_backlog),
        },
        env=env_a,
        enqueue_fn=lambda _c, r: ss_a.extend(r),
    )
    st_after_ss = json.loads(self._state_file(env_a).read_text(encoding="utf-8"))
    self.assertTrue(st_after_ss["turn_active"])
    self.assertEqual(st_after_ss["invocation_id"], inv_b)
    self.assertEqual(st_after_ss["trace_id"], trace_b)
    self.assertEqual(st_after_ss["last_assistant_text"], "Live Reply B")
    backlog_llms = [r for r in ss_a if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(backlog_llms), 1)
    self.assertNotEqual(backlog_llms[0]["invocation_id"], inv_b)
    self.assertNotEqual(backlog_llms[0]["trace_id"], trace_b)

    # (b) Stale turn_preseeded=True completes without hooks, then Turn 2 repeats
    #     the exact same prompt before SessionStart -> Turn 2 pre-seeds inv-2.
    env_b = self._hook_env("stale_preseed_repeat")
    tfile_b = self.root / "stale_preseed_repeat.jsonl"
    conv_b = "conv-stale-preseed-repeat"
    tfile_b.write_text(
        json.dumps({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "content": "retry",
        })
        + "\n",
        encoding="utf-8",
    )
    ss1_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_b,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile_b),
            "lastUserInput": "retry",
        },
        env=env_b,
        enqueue_fn=lambda _c, r: ss1_rows.extend(r),
    )
    st_pre1 = json.loads(self._state_file(env_b).read_text(encoding="utf-8"))
    self.assertTrue(st_pre1["turn_preseeded"])
    self.assertEqual(st_pre1["invocation_id"], f"{conv_b}:inv-1")

    with tfile_b.open("a", encoding="utf-8") as fh:
      fh.write(
          "\n".join([
              json.dumps({
                  "step_index": 1,
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "content": "Done 1",
                  "model": "gemini-2.5-pro",
              }),
              json.dumps({
                  "step_index": 2,
                  "source": "USER_EXPLICIT",
                  "type": "USER_INPUT",
                  "status": "DONE",
                  "content": "retry",
              }),
          ])
          + "\n"
      )
    ss2_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_b,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile_b),
            "lastUserInput": "retry",
        },
        env=env_b,
        enqueue_fn=lambda _c, r: ss2_rows.extend(r),
    )
    st_pre2 = json.loads(self._state_file(env_b).read_text(encoding="utf-8"))
    self.assertTrue(st_pre2["turn_preseeded"])
    self.assertEqual(st_pre2["invocation_id"], f"{conv_b}:inv-2")

    pre2_b: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_b,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile_b),
            "invocationNum": 0,
            "lastUserInput": "retry",
        },
        env=env_b,
        enqueue_fn=lambda _c, r: pre2_b.extend(r),
    )
    self.assertEqual(
        [r for r in pre2_b if r["event_type"] == "USER_MESSAGE_RECEIVED"], []
    )
    self.assertEqual(pre2_b[0]["invocation_id"], f"{conv_b}:inv-2")

  def test_attachment_only_preseeded_prompt_stays_in_single_trace_with_mismatch_guards(
      self,
  ) -> None:
    # (a) Screenshot-only USER_INPUT (empty content, non-empty media) stays in
    #     one trace/invocation across SessionStart -> PreInvocation -> Stop.
    env = self._hook_env("media_only_adopt")
    tfile = self.root / "media_only_adopt.jsonl"
    conv_id = "conv-media-only-adopt"
    tfile.write_text(
        json.dumps({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "content": "",
            "media": [{"mime_type": "image/png", "uri": "file:///shot.png"}],
        })
        + "\n",
        encoding="utf-8",
    )
    emitted: list[dict[str, object]] = []

    def fire(event: str, **fields: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **fields,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      emitted.extend(out)
      return out

    ss_rows = fire("SessionStart", lastUserInput="")
    pre_rows = fire(
        "PreInvocation", invocationNum=0, lastUserInput="", initialNumSteps=1
    )
    with tfile.open("a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({
              "step_index": 1,
              "type": "PLANNER_RESPONSE",
              "status": "DONE",
              "content": "Looks like a dashboard screenshot.",
              "model": "gemini-2.5-pro",
          })
          + "\n"
      )
    fire("PostInvocation", invocationNum=0, modelOutput="Looks like a dashboard screenshot.")
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    turn_rows = [r for r in emitted if r["event_type"] != "STATE_DELTA"]
    inv_ids = {r["invocation_id"] for r in turn_rows}
    trace_ids = {r["trace_id"] for r in turn_rows}
    self.assertEqual(inv_ids, {f"{conv_id}:inv-1"})
    self.assertEqual(len(trace_ids), 1)
    user_rows = [r for r in ss_rows if r["event_type"] == "USER_MESSAGE_RECEIVED"]
    self.assertEqual(len(user_rows), 1)
    self.assertEqual(pre_rows[0]["event_type"], "INVOCATION_STARTING")
    self.assertEqual(pre_rows[0]["invocation_id"], f"{conv_id}:inv-1")

    # (b) Mismatch guard: textless pre-seed + non-empty text PreInvocation -> inv-2.
    env_mm = self._hook_env("media_only_text_mismatch")
    tfile_mm = self.root / "media_only_text_mismatch.jsonl"
    conv_mm = "conv-media-only-text-mismatch"
    tfile_mm.write_text(
        json.dumps({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "content": "",
            "media": [{"mime_type": "image/png", "uri": "file:///shot.png"}],
        })
        + "\n",
        encoding="utf-8",
    )
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_mm,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile_mm),
            "lastUserInput": "",
        },
        env=env_mm,
        enqueue_fn=lambda _c, _r: None,
    )
    mm_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_mm,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile_mm),
            "invocationNum": 0,
            "lastUserInput": "different text prompt",
        },
        env=env_mm,
        enqueue_fn=lambda _c, r: mm_rows.extend(r),
    )
    self.assertEqual(mm_rows[0]["invocation_id"], f"{conv_mm}:inv-2")

    # (c) Non-first call (invocationNum=1) does NOT adopt a textless pre-seed.
    env_c1 = self._hook_env("media_only_call1_guard")
    tfile_c1 = self.root / "media_only_call1_guard.jsonl"
    conv_c1 = "conv-media-only-call1-guard"
    tfile_c1.write_text(
        json.dumps({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "content": "",
            "media": [{"mime_type": "image/png", "uri": "file:///shot.png"}],
        })
        + "\n",
        encoding="utf-8",
    )
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_c1,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile_c1),
        },
        env=env_c1,
        enqueue_fn=lambda _c, _r: None,
    )
    c1_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_c1,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile_c1),
            "invocationNum": 1,
            "lastUserInput": "",
        },
        env=env_c1,
        enqueue_fn=lambda _c, r: c1_rows.extend(r),
    )
    self.assertEqual(c1_rows[0]["invocation_id"], f"{conv_c1}:inv-2")

    # (d) Legacy empty-hash state without turn_preseed_textless MUST NOT adopt.
    env_leg = self._hook_env("legacy_empty_preseed_guard")
    conv_leg = "conv-legacy-empty-preseed"
    with state.locked_conversation_state(env_leg["BQAA_STATE_DIR"], conv_leg) as st:
      st["invocation_num"] = 1
      st["max_invocation_num"] = 1
      st["trace_id"] = "a" * 32
      st["invocation_id"] = f"{conv_leg}:inv-1"
      st["invocation_span_id"] = "b" * 16
      st["turn_preseeded"] = True
      st["turn_active"] = False
      st["turn_user_hash"] = ""
    leg_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_leg,
            "workspacePaths": [str(self.ws)],
            "invocationNum": 0,
            "lastUserInput": "",
        },
        env=env_leg,
        enqueue_fn=lambda _c, r: leg_rows.extend(r),
    )
    self.assertEqual(leg_rows[0]["invocation_id"], f"{conv_leg}:inv-2")

    # (e) New unemitted media-only USER_INPUT in transcript prevents adopting old
    #     textless pre-seed.
    env_new = self._hook_env("media_only_new_user_guard")
    tfile_new = self.root / "media_only_new_user_guard.jsonl"
    conv_new = "conv-media-only-new-user"
    tfile_new.write_text(
        json.dumps({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "content": "",
            "media": [{"mime_type": "image/png", "uri": "file:///shot1.png"}],
        })
        + "\n",
        encoding="utf-8",
    )
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_new,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile_new),
        },
        env=env_new,
        enqueue_fn=lambda _c, _r: None,
    )
    with tfile_new.open("a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({
              "step_index": 2,
              "source": "USER_EXPLICIT",
              "type": "USER_INPUT",
              "status": "DONE",
              "content": "",
              "media": [{"mime_type": "image/png", "uri": "file:///shot2.png"}],
          })
          + "\n"
      )
    new_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_new,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile_new),
            "invocationNum": 0,
            "lastUserInput": "",
        },
        env=env_new,
        enqueue_fn=lambda _c, r: new_rows.extend(r),
    )
    self.assertEqual(new_rows[0]["invocation_id"], f"{conv_new}:inv-2")

  def test_oversized_and_unreadable_state_files_fail_closed_and_preserve_replay(
      self,
  ) -> None:
    st_dir = self.root / "st_oversized_guard"
    state.ensure_private_dir(st_dir)
    conv_id = "conv-oversized-state-guard"
    digest = state._conv_digest(conv_id)
    conv_json = st_dir / f"conv-{digest}.json"
    conv_lock = st_dir / f"conv-{digest}.lock"
    replay_json = st_dir / f"replay-{digest}.json"

    # Build a >16 MiB valid JSON state file (invocation_num=7).
    base_doc = state._default_state(conv_id)
    base_doc["invocation_num"] = 7
    base_doc["max_invocation_num"] = 7
    base_doc["transcript_offset"] = 1234
    base_doc["pad"] = "X" * (16 * 1024 * 1024 + 512)
    conv_json.write_text(json.dumps(base_doc), encoding="utf-8")
    conv_lock.write_text("", encoding="utf-8")
    old_mtime = time.time() - (8 * 86_400)
    os.utime(conv_json, (old_mtime, old_mtime))
    os.utime(conv_lock, (old_mtime, old_mtime))

    # cleanup_stale_states MUST NOT unlink oversized conv-*.json without checkpoint.
    removed = state.cleanup_stale_states(st_dir)
    self.assertEqual(removed, 0)
    self.assertTrue(conv_json.exists())
    self.assertTrue(conv_lock.exists())
    self.assertFalse(replay_json.exists())

    # locked_conversation_state MUST raise rather than silently reset to 0 or
    # overwrite conv-*.json / unlink replay-*.json.
    replay_json.write_text(
        json.dumps({"version": 1, "invocation_num": 6, "transcript_offset": 900}),
        encoding="utf-8",
    )
    with self.assertRaises(OSError):
      with state.locked_conversation_state(st_dir, conv_id, write_back=False):
        pass
    with self.assertRaises(OSError):
      with state.locked_conversation_state(st_dir, conv_id, write_back=True):
        pass
    self.assertGreater(conv_json.stat().st_size, 16 * 1024 * 1024)
    self.assertTrue(replay_json.exists())

    # Hook CLI fails open (exit 0) without clobbering the oversized state file.
    sub_env = os.environ.copy()
    sub_env.update({
        "BQAA_TRACE_ENABLED": "true",
        "BQAA_PROJECT_ID": "demo-p",
        "BQAA_STATE_DIR": str(st_dir),
        "BQAA_SPOOL_DIR": str(self.root / "spool_oversized_guard"),
        "BQAA_NO_SPAWN_DRAINER": "1",
    })
    res = subprocess.run(
        [sys.executable, "-B", str(_SCRIPTS_DIR / "hook_entrypoint.py"), "Stop"],
        input=json.dumps({
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        }),
        text=True,
        capture_output=True,
        env=sub_env,
        cwd=str(_PLUGIN_DIR),
        timeout=15,
        check=False,
    )
    self.assertEqual(res.returncode, 0)
    self.assertEqual(res.stdout, "{}\n")
    self.assertGreater(conv_json.stat().st_size, 16 * 1024 * 1024)

    # Corrupt (invalid JSON) conv-*.json: _preserve_replay_checkpoint returns
    # False so cleanup keeps it, while _read_state_file falls back to replay-*.json.
    conv_corrupt = "conv-corrupt-replay-fallback"
    c_digest = state._conv_digest(conv_corrupt)
    c_json = st_dir / f"conv-{c_digest}.json"
    c_lock = st_dir / f"conv-{c_digest}.lock"
    c_replay = st_dir / f"replay-{c_digest}.json"
    c_json.write_text("{corrupt-json", encoding="utf-8")
    c_lock.write_text("", encoding="utf-8")
    c_replay.write_text(
        json.dumps({
            "version": 1,
            "invocation_num": 4,
            "max_invocation_num": 4,
            "transcript_offset": 512,
        }),
        encoding="utf-8",
    )
    os.utime(c_json, (old_mtime, old_mtime))
    os.utime(c_lock, (old_mtime, old_mtime))
    self.assertFalse(state._preserve_replay_checkpoint(st_dir, c_digest, c_json))
    self.assertEqual(state.cleanup_stale_states(st_dir), 0)
    self.assertTrue(c_json.exists())
    with state.locked_conversation_state(
        st_dir, conv_corrupt, write_back=False
    ) as recovered:
      self.assertEqual(recovered["invocation_num"], 4)
      self.assertEqual(recovered["transcript_offset"], 512)

  def test_session_start_mid_turn_assigns_call_index_and_drains_pending_queue(
      self,
  ) -> None:
    env = self._hook_env("ss_mid_turn_call_idx")
    tfile = self.root / "ss_mid_turn_call_idx.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-ss-mid-turn-call-idx"
    emitted: list[dict[str, object]] = []

    def fire(event: str, **fields: object) -> None:
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **fields,
          },
          env=env,
          enqueue_fn=lambda _c, r: emitted.extend(r),
      )

    fire("PreInvocation", invocationNum=0, initialNumSteps=1, lastUserInput="Mid turn")
    fire("PostInvocation", invocationNum=0, modelOutput="Call 0 pending")
    fire("PreInvocation", invocationNum=1, initialNumSteps=3, lastUserInput="Mid turn")
    fire("PostInvocation", invocationNum=1, modelOutput="Call 1 pending")

    # SessionStart tails step 1 & step 3 mid-turn (no USER_INPUT in this batch).
    tfile.write_text(
        "\n".join([
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Call 0 tx",
                "tool_calls": [{"name": "bash", "id": "tc-ss-0"}],
                "model": "gemini-2.5-pro",
            }),
            json.dumps({
                "step_index": 3,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Call 1 tx",
                "tool_calls": [{"name": "bash", "id": "tc-ss-1"}],
                "model": "gemini-2.5-pro",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire("SessionStart")
    st_mid = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertEqual(st_mid["pending_llm_call_indices"], [])

    fire("PreInvocation", invocationNum=2, initialNumSteps=5, lastUserInput="Mid turn")
    with tfile.open("a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({
              "step_index": 5,
              "type": "PLANNER_RESPONSE",
              "status": "DONE",
              "content": "Call 2 tx",
              "model": "gemini-2.5-pro",
          })
          + "\n"
      )
    fire("PostInvocation", invocationNum=2, modelOutput="Call 2 tx")
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    tx_pairs = [
        (
            json.loads(str(r["attributes"]))["step_index"],
            json.loads(str(r["attributes"])).get("call_index"),
        )
        for r in emitted
        if r["event_type"] == "LLM_RESPONSE"
        and json.loads(str(r["attributes"])).get("source") != "hook"
    ]
    self.assertEqual(tx_pairs, [(1, 0), (3, 1), (5, 2)])

  def test_pre_invocation_adopt_does_not_stamp_upcoming_call_num_on_prior_planner_step(
      self,
  ) -> None:
    env = self._hook_env("preinv_no_stamp_prior")
    tfile = self.root / "preinv_no_stamp_prior.jsonl"
    conv_id = "conv-preinv-no-stamp-prior"
    tfile.write_text(
        json.dumps({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "content": "Adopt without call bleed",
        })
        + "\n",
        encoding="utf-8",
    )
    emitted: list[dict[str, object]] = []

    def fire(event: str, **fields: object) -> None:
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **fields,
          },
          env=env,
          enqueue_fn=lambda _c, r: emitted.extend(r),
      )

    fire("SessionStart", lastUserInput="Adopt without call bleed")
    # Call 0 writes step 1 before PreInvocation(invocationNum=1) runs.
    with tfile.open("a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({
              "step_index": 1,
              "type": "PLANNER_RESPONSE",
              "status": "DONE",
              "content": "Call 0 reply",
              "tool_calls": [{"name": "bash", "id": "tc-ns-0"}],
              "model": "gemini-2.5-pro",
          })
          + "\n"
      )
    fire(
        "PreInvocation",
        invocationNum=1,
        initialNumSteps=1,
        lastUserInput="Adopt without call bleed",
    )
    with tfile.open("a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({
              "step_index": 3,
              "type": "PLANNER_RESPONSE",
              "status": "DONE",
              "content": "Call 1 reply",
              "model": "gemini-2.5-pro",
          })
          + "\n"
      )
    fire("PostInvocation", invocationNum=1, modelOutput="Call 1 reply")
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    tx_by_step = {
        json.loads(str(r["attributes"]))["step_index"]: json.loads(
            str(r["attributes"])
        ).get("call_index")
        for r in emitted
        if r["event_type"] == "LLM_RESPONSE"
        and json.loads(str(r["attributes"])).get("source") != "hook"
    }
    self.assertIsNone(tx_by_step[1])
    self.assertEqual(tx_by_step[3], 1)

  def test_stop_clears_transcript_emitted_user_hashes_for_repeated_prompt(
      self,
  ) -> None:
    env = self._hook_env("stop_clears_tx_user_hashes")
    tfile = self.root / "stop_clears_tx_user_hashes.jsonl"
    conv_id = "conv-stop-clears-tx-user-hashes"
    tfile.write_text(
        json.dumps({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "content": "retry",
        })
        + "\n",
        encoding="utf-8",
    )
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "lastUserInput": "retry",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "executionNum": 1,
            "terminationReason": "CANCELLED",
            "fullyIdle": True,
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    st_after = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertEqual(st_after["transcript_emitted_user_hashes"], [])

    next_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 0,
            "lastUserInput": "retry",
        },
        env=env,
        enqueue_fn=lambda _c, r: next_rows.extend(r),
    )
    self.assertEqual(
        [r["event_type"] for r in next_rows],
        ["USER_MESSAGE_RECEIVED", "INVOCATION_STARTING"],
    )

  def test_post_invocation_saw_planner_gates_by_call_index_when_baseline_zero(
      self,
  ) -> None:
    env = self._hook_env("saw_planner_call_gate")
    tfile = self.root / "saw_planner_call_gate.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-saw-planner-call-gate"
    emitted: list[dict[str, object]] = []

    def fire(event: str, **fields: object) -> None:
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **fields,
          },
          env=env,
          enqueue_fn=lambda _c, r: emitted.extend(r),
      )

    fire("PreInvocation", invocationNum=0, lastUserInput="Gate by call index")
    fire("PostInvocation", invocationNum=0, modelOutput="", modelThinking="")
    # PreInvocation(1) omits initialNumSteps (baseline=0).
    fire("PreInvocation", invocationNum=1, lastUserInput="Gate by call index")

    # Out-of-order PostToolUse emits Call 0's step 1 (call_index=0) before PostInvocation(1).
    tfile.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "Gate by call index",
            }),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "",
                "tool_calls": [{"name": "bash", "id": "tc-gate-0"}],
                "model": "gemini-2.5-pro",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire("PostToolUse", toolCall={"name": "bash", "id": "tc-gate-0"}, stepIdx=2)
    fire(
        "PostInvocation",
        invocationNum=1,
        modelOutput="Call 1 fallback",
        modelName="gemini-2.5-pro",
    )
    fire("PreInvocation", invocationNum=2, lastUserInput="Gate by call index")
    fire(
        "PostInvocation",
        invocationNum=2,
        modelOutput="Call 2 fallback",
        modelName="gemini-2.5-pro",
    )
    with tfile.open("a", encoding="utf-8") as fh:
      fh.write(
          "\n".join([
              json.dumps({
                  "step_index": 3,
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "content": "Call 1 tx",
                  "tool_calls": [{"name": "bash", "id": "tc-gate-1"}],
                  "model": "gemini-2.5-pro",
              }),
              json.dumps({
                  "step_index": 5,
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "content": "Call 2 tx",
                  "model": "gemini-2.5-pro",
              }),
          ])
          + "\n"
      )
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    fb_calls = [
        json.loads(str(r["attributes"])).get("call_index")
        for r in emitted
        if r["event_type"] == "LLM_RESPONSE"
        and json.loads(str(r["attributes"])).get("source") == "hook"
    ]
    self.assertEqual(fb_calls, [1, 2])
    tx_pairs = [
        (
            json.loads(str(r["attributes"]))["step_index"],
            json.loads(str(r["attributes"])).get("call_index"),
        )
        for r in emitted
        if r["event_type"] == "LLM_RESPONSE"
        and json.loads(str(r["attributes"])).get("source") != "hook"
    ]
    self.assertEqual(tx_pairs, [(1, 0), (3, 1), (5, 2)])

  def test_cleanup_ignores_non_24hex_files_clamps_max_inv_and_drops_metadata_only_reply(
      self,
  ) -> None:
    st_dir = self.root / "st_cleanup_strict_name"
    state.ensure_private_dir(st_dir)
    old_mtime = time.time() - (95 * 86_400)

    # 1. Exact 24-hex regex: backup/custom files are never checkpointed or removed.
    valid_digest = "0123456789abcdef01234567"
    backup_conv = st_dir / f"conv-{valid_digest}.backup.json"
    custom_conv = st_dir / "conv-custom.json"
    backup_replay = st_dir / f"replay-{valid_digest}.backup.json"
    for p in (backup_conv, custom_conv, backup_replay):
      p.write_text('{"invocation_num":3}', encoding="utf-8")
      os.utime(p, (old_mtime, old_mtime))

    # Real 24-hex stale conv file written in full mode with reply text.
    real_conv = "conv-metadata-mode-switch"
    real_digest = state._conv_digest(real_conv)
    real_json = st_dir / f"conv-{real_digest}.json"
    real_lock = st_dir / f"conv-{real_digest}.lock"
    real_replay = st_dir / f"replay-{real_digest}.json"
    full_doc = state._default_state(real_conv)
    full_doc["invocation_num"] = 2
    full_doc["max_invocation_num"] = 2
    full_doc["turn_active"] = True
    full_doc["last_assistant_text"] = "Sensitive full reply"
    full_doc["last_assistant_text_bytes"] = 20
    full_doc["last_assistant_text_truncated"] = True
    real_json.write_text(json.dumps(full_doc), encoding="utf-8")
    real_lock.write_text("", encoding="utf-8")
    os.utime(real_json, (old_mtime, old_mtime))
    os.utime(real_lock, (old_mtime, old_mtime))

    removed = state.cleanup_stale_states(st_dir, privacy_mode="metadata_only")
    self.assertEqual(removed, 2)
    self.assertTrue(backup_conv.exists())
    self.assertTrue(custom_conv.exists())
    self.assertTrue(backup_replay.exists())
    self.assertFalse(real_json.exists())
    self.assertFalse(real_lock.exists())
    self.assertTrue(real_replay.exists())

    # 2. Replay checkpoint drops last_assistant_text under metadata_only.
    replay_doc = json.loads(real_replay.read_text(encoding="utf-8"))
    self.assertNotIn("last_assistant_text", replay_doc)
    self.assertFalse(replay_doc["last_assistant_text_truncated"])
    self.assertEqual(replay_doc["last_assistant_text_bytes"], 20)

    # 3. Pre-R5 state omitting max_invocation_num clamps max_invocation_num >= invocation_num.
    legacy_conv = "conv-pre-r5-max-inv"
    leg_digest = state._conv_digest(legacy_conv)
    leg_json = st_dir / f"conv-{leg_digest}.json"
    leg_json.write_text(
        json.dumps({"version": 2, "conversation_id": legacy_conv, "invocation_num": 5}),
        encoding="utf-8",
    )
    with state.locked_conversation_state(
        st_dir, legacy_conv, write_back=False
    ) as loaded:
      self.assertEqual(loaded["invocation_num"], 5)
      self.assertEqual(loaded["max_invocation_num"], 5)

  def test_media_only_turn1_missed_stop_never_merges_turn2_and_preserves_pretool_adopt(
      self,
  ) -> None:
    # (a) Media-only Turn 1 -> missed Stop -> Turn 2 text ("Second") with both
    #     named and empty SessionStart lastUserInput emits "Second" ONCE under inv-2.
    for ss_last_user in ("Second", ""):
      with self.subTest(turn2="text", ss_last_user=ss_last_user):
        tag = f"media_missed_text_{'named' if ss_last_user else 'empty'}"
        env = self._hook_env(tag)
        tfile = self.root / f"{tag}.jsonl"
        tfile.write_text("", encoding="utf-8")
        conv_id = f"conv-{tag}"
        emitted: list[dict[str, object]] = []

        def fire(event: str, **fields: object) -> list[dict[str, object]]:
          out: list[dict[str, object]] = []
          hook_entrypoint.handle_hook(
              event,
              {
                  "conversationId": conv_id,
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tfile),
                  **fields,
              },
              env=env,
              enqueue_fn=lambda _c, r: out.extend(r),
          )
          emitted.extend(out)
          return out

        pre1 = fire(
            "PreInvocation",
            invocationNum=0,
            lastUserInput="",
            initialNumSteps=0,
        )
        inv1_id = pre1[0]["invocation_id"]
        self.assertEqual(inv1_id, f"{conv_id}:inv-1")
        tfile.write_text(
            "\n".join([
                json.dumps({
                    "step_index": 0,
                    "source": "USER_EXPLICIT",
                    "type": "USER_INPUT",
                    "status": "DONE",
                    "content": "",
                    "media": [{"mime_type": "image/png", "uri": "file:///s1.png"}],
                }),
                json.dumps({
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "content": "Described screenshot 1",
                    "model": "gemini-2.5-pro",
                }),
            ])
            + "\n",
            encoding="utf-8",
        )
        fire(
            "PostInvocation",
            invocationNum=0,
            modelOutput="Described screenshot 1",
        )
        # Process exits before Stop; Turn 2 text prompt lands in transcript.
        with tfile.open("a", encoding="utf-8") as fh:
          fh.write(
              json.dumps({
                  "step_index": 2,
                  "source": "USER_EXPLICIT",
                  "type": "USER_INPUT",
                  "status": "DONE",
                  "content": "Second",
              })
              + "\n"
          )

        ss_kwargs: dict[str, object] = {}
        if ss_last_user:
          ss_kwargs["lastUserInput"] = ss_last_user
        fire("SessionStart", **ss_kwargs)
        pre2 = fire(
            "PreInvocation",
            invocationNum=0,
            lastUserInput="Second",
            initialNumSteps=2,
        )
        second_users = [
            r
            for r in emitted
            if r["event_type"] == "USER_MESSAGE_RECEIVED"
            and json.loads(str(r["content"])).get("text_summary") == "Second"
        ]
        self.assertEqual(len(second_users), 1)
        self.assertEqual(second_users[0]["invocation_id"], f"{conv_id}:inv-2")
        self.assertEqual(
            [r for r in pre2 if r["event_type"] == "USER_MESSAGE_RECEIVED"], []
        )
        pre2_starts = [
            r for r in pre2 if r["event_type"] == "INVOCATION_STARTING"
        ]
        self.assertEqual(len(pre2_starts), 1)
        self.assertEqual(pre2_starts[0]["invocation_id"], f"{conv_id}:inv-2")

    # (b) Media-only Turn 1 -> missed Stop -> Media-only Turn 2 emits Turn 2 ONCE
    #     under inv-2 and adopts inv-2 in PreInvocation.
    with self.subTest(turn2="media_only"):
      env_m = self._hook_env("media_missed_media2")
      tfile_m = self.root / "media_missed_media2.jsonl"
      tfile_m.write_text("", encoding="utf-8")
      conv_m = "conv-media-missed-media2"
      emitted_m: list[dict[str, object]] = []

      def fire_m(event: str, **fields: object) -> list[dict[str, object]]:
        out: list[dict[str, object]] = []
        hook_entrypoint.handle_hook(
            event,
            {
                "conversationId": conv_m,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tfile_m),
                **fields,
            },
            env=env_m,
            enqueue_fn=lambda _c, r: out.extend(r),
        )
        emitted_m.extend(out)
        return out

      fire_m("PreInvocation", invocationNum=0, lastUserInput="", initialNumSteps=0)
      tfile_m.write_text(
          "\n".join([
              json.dumps({
                  "step_index": 0,
                  "source": "USER_EXPLICIT",
                  "type": "USER_INPUT",
                  "status": "DONE",
                  "content": "",
                  "media": [{"mime_type": "image/png", "uri": "file:///s1.png"}],
              }),
              json.dumps({
                  "step_index": 1,
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "content": "Described screenshot 1",
                  "model": "gemini-2.5-pro",
              }),
          ])
          + "\n",
          encoding="utf-8",
      )
      fire_m(
          "PostInvocation",
          invocationNum=0,
          modelOutput="Described screenshot 1",
      )
      with tfile_m.open("a", encoding="utf-8") as fh:
        fh.write(
            json.dumps({
                "step_index": 2,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "",
                "media": [{"mime_type": "image/png", "uri": "file:///s2.png"}],
            })
            + "\n"
        )
      ss_m = fire_m("SessionStart", lastUserInput="")
      pre2_m = fire_m(
          "PreInvocation", invocationNum=0, lastUserInput="", initialNumSteps=3
      )
      turn2_users = [
          r for r in ss_m if r["event_type"] == "USER_MESSAGE_RECEIVED"
      ]
      self.assertEqual(len(turn2_users), 1)
      self.assertEqual(turn2_users[0]["invocation_id"], f"{conv_m}:inv-2")
      self.assertEqual(
          [r for r in pre2_m if r["event_type"] == "USER_MESSAGE_RECEIVED"], []
      )
      self.assertEqual(pre2_m[0]["event_type"], "INVOCATION_STARTING")
      self.assertEqual(pre2_m[0]["invocation_id"], f"{conv_m}:inv-2")

    # (c) Genuine PreToolUse-opened live turn adopts its media-only USER_INPUT
    #     into inv-1, clears turn_awaiting_user_input, and a subsequent missed
    #     Stop + Turn 2 still pre-seeds inv-2 cleanly.
    with self.subTest(turn2="pretool_adopt_then_missed_stop"):
      env_pt = self._hook_env("pretool_adopt_media_then_turn2")
      tfile_pt = self.root / "pretool_adopt_media_then_turn2.jsonl"
      tfile_pt.write_text("", encoding="utf-8")
      conv_pt = "conv-pretool-adopt-media"
      emitted_pt: list[dict[str, object]] = []

      def fire_pt(event: str, **fields: object) -> list[dict[str, object]]:
        out: list[dict[str, object]] = []
        hook_entrypoint.handle_hook(
            event,
            {
                "conversationId": conv_pt,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tfile_pt),
                **fields,
            },
            env=env_pt,
            enqueue_fn=lambda _c, r: out.extend(r),
        )
        emitted_pt.extend(out)
        return out

      pt_start = fire_pt(
          "PreToolUse",
          toolCall={"name": "read_file", "id": "tc-pt-media"},
          stepIdx=1,
      )
      self.assertEqual(pt_start[0]["invocation_id"], f"{conv_pt}:inv-1")
      tfile_pt.write_text(
          "\n".join([
              json.dumps({
                  "step_index": 0,
                  "source": "USER_EXPLICIT",
                  "type": "USER_INPUT",
                  "status": "DONE",
                  "content": "",
                  "media": [{"mime_type": "image/png", "uri": "file:///pt.png"}],
              }),
              json.dumps({
                  "step_index": 1,
                  "type": "RUN_COMMAND",
                  "status": "DONE",
                  "exit_code": 0,
                  "content": "ok",
              }),
          ])
          + "\n",
          encoding="utf-8",
      )
      ss1_pt = fire_pt("SessionStart", lastUserInput="")
      adopted_users = [
          r for r in ss1_pt if r["event_type"] == "USER_MESSAGE_RECEIVED"
      ]
      self.assertEqual(len(adopted_users), 1)
      self.assertEqual(adopted_users[0]["invocation_id"], f"{conv_pt}:inv-1")
      st_mid = json.loads(self._state_file(env_pt).read_text(encoding="utf-8"))
      self.assertFalse(st_mid["turn_awaiting_user_input"])

      # Now Turn 2 starts after a missed Stop on inv-1.
      with tfile_pt.open("a", encoding="utf-8") as fh:
        fh.write(
            json.dumps({
                "step_index": 2,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "Followup",
            })
            + "\n"
        )
      ss2_pt = fire_pt("SessionStart", lastUserInput="Followup")
      pre2_pt = fire_pt(
          "PreInvocation",
          invocationNum=0,
          lastUserInput="Followup",
          initialNumSteps=3,
      )
      followup_users = [
          r
          for r in ss2_pt + pre2_pt
          if r["event_type"] == "USER_MESSAGE_RECEIVED"
      ]
      self.assertEqual(len(followup_users), 1)
      self.assertEqual(followup_users[0]["invocation_id"], f"{conv_pt}:inv-2")
      self.assertEqual(pre2_pt[0]["invocation_id"], f"{conv_pt}:inv-2")

  def test_non_increasing_initial_num_steps_does_not_collapse_call_interval(
      self,
  ) -> None:
    # (a) Direct interval check: equal initialNumSteps or Call 1 min=0 MUST NOT
    #     collapse Call 0 to an empty [lo, hi) interval.
    self.assertEqual(
        hook_entrypoint._call_step_interval(
            0, {0: {"min": 1}, 1: {"min": 1}}
        ),
        (1, None),
    )
    self.assertEqual(
        hook_entrypoint._call_step_interval(0, {1: {"min": 0}}),
        (None, None),
    )
    self.assertEqual(
        hook_entrypoint._call_step_interval(
            0, {0: {"min": 1}, 1: {"min": 1}, 2: {"min": 5}}
        ),
        (1, 5),
    )

    # (b) End-to-end partial and full Stop flush with equal initialNumSteps=1:
    #     partial Stop leaves call_index unset (never shifts Call 0 onto 1);
    #     full Stop still assigns [0, 1].
    for partial in (True, False):
      with self.subTest(partial=partial):
        env = self._hook_env(f"dup_bounds_{partial}")
        tfile = self.root / f"dup_bounds_{partial}.jsonl"
        tfile.write_text("", encoding="utf-8")
        conv_id = f"conv-dup-bounds-{partial}"
        emitted: list[dict[str, object]] = []

        def fire(ev: str, **kw: object) -> None:
          hook_entrypoint.handle_hook(
              ev,
              {
                  "conversationId": conv_id,
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tfile),
                  **kw,
              },
              env=env,
              enqueue_fn=lambda _c, r: emitted.extend(r),
          )

        fire(
            "PreInvocation",
            invocationNum=0,
            lastUserInput="go",
            initialNumSteps=1,
        )
        fire("PostInvocation", invocationNum=0, modelOutput="")
        fire(
            "PreInvocation",
            invocationNum=1,
            lastUserInput="go",
            initialNumSteps=1,
        )
        fire("PostInvocation", invocationNum=1, modelOutput="final")
        steps = [
            {"step_index": 0, "type": "USER_INPUT", "content": "go"},
            {
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "content": "",
                "tool_calls": [{"name": "bash", "id": "tc-dup"}],
            },
            {"step_index": 2, "type": "RUN_COMMAND", "content": "ok"},
        ]
        if not partial:
          steps.append({
              "step_index": 3,
              "type": "PLANNER_RESPONSE",
              "content": "final",
          })
        tfile.write_text(
            "\n".join(json.dumps(s) for s in steps) + "\n", encoding="utf-8"
        )
        fire(
            "Stop",
            executionNum=1,
            terminationReason="COMPLETED",
            fullyIdle=True,
        )
        tx_step_calls = [
            (
                json.loads(str(r["attributes"])).get("step_index"),
                json.loads(str(r["attributes"])).get("call_index"),
            )
            for r in emitted
            if r["event_type"] == "LLM_RESPONSE"
            and json.loads(str(r["attributes"])).get("source") != "hook"
        ]
        if partial:
          self.assertEqual(tx_step_calls, [(1, None)])
        else:
          self.assertEqual(tx_step_calls, [(1, 0), (3, 1)])

  def test_session_start_leading_non_user_step_preserves_live_turn(
      self,
  ) -> None:
    # Leading CHECKPOINT before backlog + live turn MUST NOT clear
    # preserve_live_turn for either PreInvocation- or PreToolUse-opened turns.
    for start_via in ("pre_invocation", "pre_tool_use"):
      with self.subTest(start_via=start_via):
        env = self._hook_env(f"lead_ckpt_{start_via}")
        tfile = self.root / f"lead_ckpt_{start_via}.jsonl"
        tfile.write_text("", encoding="utf-8")
        conv_id = f"conv-lead-ckpt-{start_via}"

        def fire(ev: str, **kw: object) -> list[dict[str, object]]:
          out: list[dict[str, object]] = []
          hook_entrypoint.handle_hook(
              ev,
              {
                  "conversationId": conv_id,
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tfile),
                  **kw,
              },
              env=env,
              enqueue_fn=lambda _c, r: out.extend(r),
          )
          return out

        if start_via == "pre_invocation":
          r0 = fire("PreInvocation", invocationNum=0, lastUserInput="Live B")
          steps = [
              {"step_index": 0, "type": "CHECKPOINT", "content": "ckpt"},
              {"step_index": 1, "type": "USER_INPUT", "content": "Backlog A"},
              {
                  "step_index": 2,
                  "type": "PLANNER_RESPONSE",
                  "content": "Answer A",
              },
              {"step_index": 3, "type": "USER_INPUT", "content": "Live B"},
              {"step_index": 4, "type": "RUN_COMMAND", "content": "ok"},
          ]
        else:
          r0 = fire(
              "PreToolUse",
              stepIdx=2,
              toolCall={"name": "run_command", "id": "tc-ckpt-pt"},
          )
          steps = [
              {"step_index": 0, "type": "CHECKPOINT", "content": "ckpt"},
              {"step_index": 1, "type": "USER_INPUT", "content": "Live PT"},
              {"step_index": 2, "type": "RUN_COMMAND", "content": "ok"},
          ]
        b_inv = r0[0]["invocation_id"]
        self.assertEqual(b_inv, f"{conv_id}:inv-1")
        tfile.write_text(
            "\n".join(json.dumps(s) for s in steps) + "\n", encoding="utf-8"
        )
        ss_rows = fire("SessionStart")
        if start_via == "pre_tool_use":
          ss_invs = [
              r["invocation_id"]
              for r in ss_rows
              if r["event_type"] != "STATE_DELTA"
          ]
          self.assertTrue(ss_invs)
          self.assertTrue(all(inv == b_inv for inv in ss_invs))
        stop_rows = fire(
            "Stop",
            executionNum=1,
            terminationReason="COMPLETED",
            fullyIdle=True,
        )
        stop_invs = [
            r["invocation_id"]
            for r in stop_rows
            if r["event_type"] == "INVOCATION_COMPLETED"
        ]
        self.assertEqual(stop_invs, [b_inv])

    # Contrast: missed Stop where prior turn's PLANNER_RESPONSE prefix is
    # followed by Turn 2's USER_INPUT still splits Turn 2 cleanly to inv-2.
    env_ms = self._hook_env("prefix_missed_stop")
    tfile_ms = self.root / "prefix_missed_stop.jsonl"
    tfile_ms.write_text(
        json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "First"})
        + "\n",
        encoding="utf-8",
    )
    conv_ms = "conv-prefix-missed-stop"
    ms_all: list[dict[str, object]] = []

    def fire_ms(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_ms,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile_ms),
              **kw,
          },
          env=env_ms,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      ms_all.extend(out)
      return out

    fire_ms("PreInvocation", invocationNum=0, lastUserInput="First")
    fire_ms("PostInvocation", invocationNum=0, modelOutput="Ans 1")
    with tfile_ms.open("a", encoding="utf-8") as fh:
      fh.write(
          "\n".join([
              json.dumps(
                  {"step_index": 1, "type": "PLANNER_RESPONSE", "content": "Ans 1"}
              ),
              json.dumps(
                  {"step_index": 2, "type": "USER_INPUT", "content": "Second"}
              ),
          ])
          + "\n"
      )
    fire_ms("SessionStart")
    fire_ms("PreInvocation", invocationNum=0, lastUserInput="Second")
    second_umrs = [
        r["invocation_id"]
        for r in ms_all
        if r["event_type"] == "USER_MESSAGE_RECEIVED"
        and json.loads(str(r["content"])).get("text_summary") == "Second"
    ]
    self.assertEqual(second_umrs, [f"{conv_ms}:inv-2"])

    # Contrast (b): missed Stop where steps omit step_index and Turn 2 repeats
    # the exact same prompt after Turn 1's PLANNER_RESPONSE prefix MUST still
    # clear preserve_live_turn via the prefix_rows guard so Turn 2 pre-seeds
    # under inv-2 without duplicating USER_MESSAGE_RECEIVED.
    env_ms2 = self._hook_env("prefix_missed_stop_repeat_no_idx")
    tfile_ms2 = self.root / "prefix_missed_stop_repeat_no_idx.jsonl"
    tfile_ms2.write_text(
        json.dumps({"type": "USER_INPUT", "content": "Repeat me"}) + "\n",
        encoding="utf-8",
    )
    conv_ms2 = "conv-prefix-ms-repeat"
    ms2_all: list[dict[str, object]] = []

    def fire_ms2(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_ms2,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile_ms2),
              **kw,
          },
          env=env_ms2,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      ms2_all.extend(out)
      return out

    fire_ms2("PreInvocation", invocationNum=0, lastUserInput="Repeat me")
    fire_ms2("PostInvocation", invocationNum=0, modelOutput="Ans 1")
    with tfile_ms2.open("a", encoding="utf-8") as fh:
      fh.write(
          "\n".join([
              json.dumps({"type": "PLANNER_RESPONSE", "content": "Ans 1"}),
              json.dumps({"type": "USER_INPUT", "content": "Repeat me"}),
          ])
          + "\n"
      )
    fire_ms2("SessionStart")
    fire_ms2("PreInvocation", invocationNum=0, lastUserInput="Repeat me")
    repeat_umrs = [
        r["invocation_id"]
        for r in ms2_all
        if r["event_type"] == "USER_MESSAGE_RECEIVED"
        and json.loads(str(r["content"])).get("text_summary") == "Repeat me"
    ]
    self.assertEqual(repeat_umrs, [f"{conv_ms2}:inv-1", f"{conv_ms2}:inv-2"])

    # Isolated guard clauses (each clause tested with the other 3 satisfied):
    # 1. not awaiting_user_input: row-emitting prefix before PreToolUse-opened
    #    turn (active_hash='', not rotated, prefix_rows non-empty).
    env_aw = self._hook_env("iso_awaiting")
    tf_aw = self.root / "iso_awaiting.jsonl"
    tf_aw.write_text("", encoding="utf-8")
    conv_aw = "conv-iso-awaiting"
    r_aw0: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PreToolUse",
        {
            "conversationId": conv_aw,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_aw),
            "stepIdx": 2,
            "toolCall": {"name": "run_command", "id": "tc-iso-aw"},
        },
        env=env_aw,
        enqueue_fn=lambda _c, r: r_aw0.extend(r),
    )
    tf_aw.write_text(
        "\n".join([
            json.dumps(
                {"step_index": 0, "type": "PLANNER_RESPONSE", "content": "Prior"}
            ),
            json.dumps(
                {"step_index": 1, "type": "USER_INPUT", "content": "Live PT"}
            ),
            json.dumps(
                {"step_index": 2, "type": "RUN_COMMAND", "content": "ok"}
            ),
        ])
        + "\n",
        encoding="utf-8",
    )
    ss_aw: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_aw,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_aw),
        },
        env=env_aw,
        enqueue_fn=lambda _c, r: ss_aw.extend(r),
    )
    stop_aw: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_aw,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_aw),
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env_aw,
        enqueue_fn=lambda _c, r: stop_aw.extend(r),
    )
    self.assertEqual(
        [r["invocation_id"] for r in stop_aw if r["event_type"] == "INVOCATION_COMPLETED"],
        [f"{conv_aw}:inv-1"],
    )

    # 2. active_hash not in pending_hook_user_hashes: row-emitting prefix before
    #    [Backlog A, Live B] while Live B's hash is still pending.
    env_ph = self._hook_env("iso_pending_hash")
    tf_ph = self.root / "iso_pending_hash.jsonl"
    tf_ph.write_text("", encoding="utf-8")
    conv_ph = "conv-iso-pending-hash"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_ph,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_ph),
            "invocationNum": 0,
            "lastUserInput": "Live B",
        },
        env=env_ph,
        enqueue_fn=lambda _c, _r: None,
    )
    tf_ph.write_text(
        "\n".join([
            json.dumps(
                {"step_index": 0, "type": "PLANNER_RESPONSE", "content": "Prior"}
            ),
            json.dumps(
                {"step_index": 1, "type": "USER_INPUT", "content": "Backlog A"}
            ),
            json.dumps(
                {"step_index": 2, "type": "PLANNER_RESPONSE", "content": "Ans A"}
            ),
            json.dumps(
                {"step_index": 3, "type": "USER_INPUT", "content": "Live B"}
            ),
            json.dumps(
                {"step_index": 4, "type": "RUN_COMMAND", "content": "ok"}
            ),
        ])
        + "\n",
        encoding="utf-8",
    )
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_ph,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_ph),
        },
        env=env_ph,
        enqueue_fn=lambda _c, _r: None,
    )
    stop_ph: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_ph,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_ph),
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env_ph,
        enqueue_fn=lambda _c, r: stop_ph.extend(r),
    )
    self.assertEqual(
        [r["invocation_id"] for r in stop_ph if r["event_type"] == "INVOCATION_COMPLETED"],
        [f"{conv_ph}:inv-1"],
    )

    # 3. not transcript_rotated: row-emitting prefix on a rotated backlog file
    #    after Live B's USER_INPUT already popped pending_hook_user_hashes.
    env_rot = self._hook_env("iso_rotated")
    tf_rot1 = self.root / "iso_rot_1.jsonl"
    tf_rot1.write_text(
        json.dumps({"step_index": 10, "type": "USER_INPUT", "content": "Live B"})
        + "\n",
        encoding="utf-8",
    )
    conv_rot = "conv-iso-rotated"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_rot,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_rot1),
            "invocationNum": 0,
            "lastUserInput": "Live B",
        },
        env=env_rot,
        enqueue_fn=lambda _c, _r: None,
    )
    tf_rot2 = self.root / "iso_rot_2.jsonl"
    tf_rot2.write_text(
        "\n".join([
            json.dumps(
                {"step_index": 0, "type": "PLANNER_RESPONSE", "content": "Prior"}
            ),
            json.dumps(
                {"step_index": 1, "type": "USER_INPUT", "content": "Old A"}
            ),
            json.dumps(
                {"step_index": 2, "type": "PLANNER_RESPONSE", "content": "Old Ans"}
            ),
        ])
        + "\n",
        encoding="utf-8",
    )
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_rot,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_rot2),
        },
        env=env_rot,
        enqueue_fn=lambda _c, _r: None,
    )
    stop_rot: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_rot,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_rot1),
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env_rot,
        enqueue_fn=lambda _c, r: stop_rot.extend(r),
    )
    self.assertEqual(
        [r["invocation_id"] for r in stop_rot if r["event_type"] == "INVOCATION_COMPLETED"],
        [f"{conv_rot}:inv-1"],
    )

    # 4. bool(prefix_rows): 0-row CHECKPOINT prefix on the same (unrotated)
    #    transcript after Live B's USER_INPUT (step 5) already popped its hash.
    env_pr = self._hook_env("iso_prefix_rows")
    tf_pr = self.root / "iso_prefix_rows.jsonl"
    tf_pr.write_text(
        json.dumps({"step_index": 5, "type": "USER_INPUT", "content": "Live B"})
        + "\n",
        encoding="utf-8",
    )
    conv_pr = "conv-iso-prefix-rows"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_pr,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_pr),
            "invocationNum": 0,
            "lastUserInput": "Live B",
        },
        env=env_pr,
        enqueue_fn=lambda _c, _r: None,
    )
    with tf_pr.open("a", encoding="utf-8") as fh:
      fh.write(
          "\n".join([
              json.dumps({"step_index": 0, "type": "CHECKPOINT", "content": "c"}),
              json.dumps(
                  {"step_index": 1, "type": "USER_INPUT", "content": "Old A"}
              ),
              json.dumps(
                  {"step_index": 2, "type": "PLANNER_RESPONSE", "content": "Old"}
              ),
          ])
          + "\n"
      )
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_pr,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_pr),
        },
        env=env_pr,
        enqueue_fn=lambda _c, _r: None,
    )
    stop_pr: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_pr,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_pr),
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env_pr,
        enqueue_fn=lambda _c, r: stop_pr.extend(r),
    )
    self.assertEqual(
        [r["invocation_id"] for r in stop_pr if r["event_type"] == "INVOCATION_COMPLETED"],
        [f"{conv_pr}:inv-1"],
    )

  def test_oversized_stdin_late_or_truncated_workspace_fields_fail_closed(
      self,
  ) -> None:
    opt_ws = self.root / "oversized_late_optout"
    (opt_ws / ".agents").mkdir(parents=True)
    (opt_ws / ".agents" / "bqaa.json").write_text(
        json.dumps({"enabled": False}), encoding="utf-8"
    )
    enabled_ws = self.root / "oversized_late_enabled"
    enabled_ws.mkdir(parents=True)

    class _BytesStdin:
      def __init__(self, data: bytes) -> None:
        self.buffer = io.BytesIO(data)

    # (a) Result > 64 KiB before workspacePaths/cwd (still within 4 MiB) for an
    #     opted-out workspace MUST NOT create state_dir/errors.log, while an
    #     enabled workspace recovers its late hints and logs the diagnostic.
    mid_pad = "R" * 100_000
    tail_pad = "T" * (4 * 1024 * 1024)
    for label, target_ws, expect_log in (
        ("late_within_4mib_optout", opt_ws, False),
        ("late_within_4mib_enabled", enabled_ws, True),
    ):
      with self.subTest(case=label):
        payload = (
            '{"conversationId":"conv-mid","result":"'
            + mid_pad
            + '","workspacePaths":'
            + json.dumps([str(target_ws)])
            + ',"cwd":'
            + json.dumps(str(target_ws))
            + ',"tail":"'
            + tail_pad
            + '"}'
        ).encode("utf-8")
        st_dir = self.root / f"st_{label}"
        sp_dir = self.root / f"sp_{label}"
        stdout_buf = io.StringIO()
        with (
            mock.patch.object(
                hook_entrypoint.sys, "stdin", _BytesStdin(payload)
            ),
            mock.patch.object(hook_entrypoint.sys, "stdout", stdout_buf),
            mock.patch.dict(
                os.environ,
                {
                    "BQAA_TRACE_ENABLED": "true",
                    "BQAA_PROJECT_ID": "demo-p",
                    "BQAA_STATE_DIR": str(st_dir),
                    "BQAA_SPOOL_DIR": str(sp_dir),
                    "BQAA_NO_SPAWN_DRAINER": "1",
                },
            ),
        ):
          rc = hook_entrypoint.main(["hook_entrypoint.py", "PostToolUse"])
        self.assertEqual(rc, 0)
        self.assertEqual(stdout_buf.getvalue(), "{}\n")
        self.assertEqual((st_dir / "errors.log").exists(), expect_log)

    # (b) Result > 4 MiB pushing workspacePaths/cwd past the read cap MUST fail
    #     closed (never fall back to os.getcwd() to write into an opted-out ws).
    past_cap_payload = (
        '{"conversationId":"conv-past-cap","result":"'
        + ("X" * (4 * 1024 * 1024 + 1024))
        + '","workspacePaths":'
        + json.dumps([str(opt_ws)])
        + ',"cwd":'
        + json.dumps(str(opt_ws))
        + "}"
    ).encode("utf-8")
    st_past = self.root / "st_past_cap_optout"
    sp_past = self.root / "sp_past_cap_optout"
    stdout_past = io.StringIO()
    with (
        mock.patch.object(
            hook_entrypoint.sys, "stdin", _BytesStdin(past_cap_payload)
        ),
        mock.patch.object(hook_entrypoint.sys, "stdout", stdout_past),
        mock.patch.dict(
            os.environ,
            {
                "BQAA_TRACE_ENABLED": "true",
                "BQAA_PROJECT_ID": "demo-p",
                "BQAA_STATE_DIR": str(st_past),
                "BQAA_SPOOL_DIR": str(sp_past),
                "BQAA_NO_SPAWN_DRAINER": "1",
            },
        ),
    ):
      rc_past = hook_entrypoint.main(["hook_entrypoint.py", "PostToolUse"])
    self.assertEqual(rc_past, 0)
    self.assertEqual(stdout_past.getvalue(), "{}\n")
    self.assertFalse(st_past.exists())
    self.assertFalse(sp_past.exists())

    # (c) A JSON key ending in \"workspacePaths MUST NOT shadow the real
    #     workspacePaths field that follows it.
    spoof_prefix = (
        '{"foo \\"workspacePaths": [], "workspacePaths":'
        + json.dumps([str(opt_ws)])
        + "}"
    )
    extracted_ws, _ = hook_entrypoint._extract_oversized_hints(spoof_prefix)
    self.assertEqual(extracted_ws, [str(opt_ws)])

    # (d) Key starting before 65_504 (65_536 - 32) whose value straddles byte
    #     65_536 MUST be recovered on both bytes and text stdin paths so an
    #     opted-out workspacePaths never leaks errors.log and enabled straddling
    #     workspacePaths/cwd still record the diagnostic.
    straddle_cases = [
        (
            "optout_ws_straddle_over_enabled_cwd",
            f'{{"cwd":{json.dumps(str(enabled_ws))},"pad":"',
            f'","workspacePaths":{json.dumps([str(opt_ws)])},"tail":"',
            [str(opt_ws)],
            str(enabled_ws),
            False,
        ),
        (
            "enabled_ws_straddle_only",
            '{"pad":"',
            f'","workspacePaths":{json.dumps([str(enabled_ws)])},"tail":"',
            [str(enabled_ws)],
            None,
            True,
        ),
        (
            "enabled_cwd_straddle_only",
            '{"pad":"',
            f'","cwd":{json.dumps(str(enabled_ws))},"tail":"',
            None,
            str(enabled_ws),
            True,
        ),
    ]
    for case_name, head_prefix, field_fragment, exp_ws, exp_cwd, expect_log in straddle_cases:
      # Place the start of the field key at byte 65_480 (< 65_504) while its
      # value extends past byte 65_536.
      target_key_offset = 65_480
      pad_len = target_key_offset - len(head_prefix.encode("utf-8")) - 2
      self.assertGreater(pad_len, 0)
      raw_text = (
          head_prefix
          + ("P" * pad_len)
          + field_fragment
          + ("T" * (4 * 1024 * 1024))
          + '"}'
      )
      raw_bytes = raw_text.encode("utf-8")
      key_token = '"workspacePaths"' if '"workspacePaths"' in field_fragment else '"cwd"'
      key_pos = raw_text.find(key_token)
      self.assertLess(key_pos, 65_536 - 32)
      self.assertGreater(key_pos + len(field_fragment), 65_536)
      for mode in ("bytes", "text"):
        with self.subTest(straddle=case_name, mode=mode):
          stdin_obj: object = (
              _BytesStdin(raw_bytes) if mode == "bytes" else io.StringIO(raw_text)
          )
          hints_out: dict[str, object] = {}
          with mock.patch.object(hook_entrypoint.sys, "stdin", stdin_obj):
            txt, is_over = hook_entrypoint._read_stdin_bounded(hints_out=hints_out)
          self.assertIsNone(txt)
          self.assertTrue(is_over)
          self.assertEqual(hints_out.get("workspacePaths"), exp_ws)
          self.assertEqual(hints_out.get("cwd"), exp_cwd)

          st_str = self.root / f"st_{case_name}_{mode}"
          sp_str = self.root / f"sp_{case_name}_{mode}"
          stdin_main: object = (
              _BytesStdin(raw_bytes) if mode == "bytes" else io.StringIO(raw_text)
          )
          out_str = io.StringIO()
          with (
              mock.patch.object(hook_entrypoint.sys, "stdin", stdin_main),
              mock.patch.object(hook_entrypoint.sys, "stdout", out_str),
              mock.patch.dict(
                  os.environ,
                  {
                      "BQAA_TRACE_ENABLED": "true",
                      "BQAA_PROJECT_ID": "demo-p",
                      "BQAA_STATE_DIR": str(st_str),
                      "BQAA_SPOOL_DIR": str(sp_str),
                      "BQAA_NO_SPAWN_DRAINER": "1",
                  },
              ),
          ):
            rc_str = hook_entrypoint.main(["hook_entrypoint.py", "PostToolUse"])
          self.assertEqual(rc_str, 0)
          self.assertEqual(out_str.getvalue(), "{}\n")
          self.assertEqual((st_str / "errors.log").exists(), expect_log)

  def test_call_zero_pretailed_planner_step_suppresses_duplicate_post_invocation_fallback(
      self,
  ) -> None:
    # (a) Call 0's PLANNER_RESPONSE already in transcript during SessionStart or
    #     PreInvocation(0) MUST NOT cause PostInvocation(0) to emit a duplicate
    #     source='hook' fallback, while Call 1 still emits its fallback when its
    #     own transcript step has not flushed yet.
    for tailed_in in ("PreInvocation0", "SessionStart"):
      with self.subTest(tailed_in=tailed_in):
        env = self._hook_env(f"call0_pretail_{tailed_in}")
        tfile = self.root / f"call0_pretail_{tailed_in}.jsonl"
        conv_id = f"conv-call0-pretail-{tailed_in}"
        emitted: list[dict[str, object]] = []

        def fire(ev: str, **kw: object) -> list[dict[str, object]]:
          out: list[dict[str, object]] = []
          hook_entrypoint.handle_hook(
              ev,
              {
                  "conversationId": conv_id,
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tfile),
                  **kw,
              },
              env=env,
              enqueue_fn=lambda _c, r: out.extend(r),
          )
          emitted.extend(out)
          return out

        planner_step: dict[str, object] = {
            "step_index": 1,
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "content": "Ans 0",
            "model": "gemini-2.5-pro",
        }
        if tailed_in == "SessionStart":
          planner_step["tool_calls"] = [{"name": "bash", "id": "tc-c0-ss"}]
        tfile.write_text(
            "\n".join([
                json.dumps({
                    "step_index": 0,
                    "source": "USER_EXPLICIT",
                    "type": "USER_INPUT",
                    "status": "DONE",
                    "content": "Hello Call 0",
                }),
                json.dumps(planner_step),
            ])
            + "\n",
            encoding="utf-8",
        )
        if tailed_in == "SessionStart":
          fire("SessionStart", lastUserInput="Hello Call 0")
        fire(
            "PreInvocation",
            invocationNum=0,
            initialNumSteps=1,
            lastUserInput="Hello Call 0",
        )
        post0 = fire(
            "PostInvocation",
            invocationNum=0,
            modelOutput="Ans 0",
            modelName="gemini-2.5-pro",
        )
        self.assertEqual(
            [r for r in post0 if r["event_type"] == "LLM_RESPONSE"], []
        )
        llms_so_far = [r for r in emitted if r["event_type"] == "LLM_RESPONSE"]
        self.assertEqual(len(llms_so_far), 1)
        self.assertNotEqual(
            json.loads(str(llms_so_far[0]["attributes"])).get("source"), "hook"
        )

        # Call 1 without a flushed transcript step MUST still emit a fallback.
        fire(
            "PreInvocation",
            invocationNum=1,
            initialNumSteps=3,
            lastUserInput="Hello Call 0",
        )
        post1 = fire(
            "PostInvocation",
            invocationNum=1,
            modelOutput="Call 1 fallback",
            modelName="gemini-2.5-pro",
        )
        call1_fbs = [
            r
            for r in post1
            if r["event_type"] == "LLM_RESPONSE"
            and json.loads(str(r["attributes"])).get("source") == "hook"
        ]
        self.assertEqual(len(call1_fbs), 1)
        self.assertEqual(
            json.loads(str(call1_fbs[0]["attributes"])).get("call_index"), 1
        )

    # (b) Multi-turn non-regression: Turn 2 Call 0 (omitting initialNumSteps)
    #     MUST NOT be suppressed by Turn 1's unlabeled PLANNER_RESPONSE.
    env_mt = self._hook_env("call0_multiturn_floor")
    tfile_mt = self.root / "call0_multiturn_floor.jsonl"
    conv_mt = "conv-call0-mt-floor"
    tfile_mt.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "Turn 1",
            }),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Turn 1 ans",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_mt,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile_mt),
        },
        env=env_mt,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_mt,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile_mt),
            "invocationNum": 0,
            "lastUserInput": "Turn 2",
        },
        env=env_mt,
        enqueue_fn=lambda _c, _r: None,
    )
    post_t2: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_mt,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile_mt),
            "invocationNum": 0,
            "modelOutput": "Turn 2 fallback",
        },
        env=env_mt,
        enqueue_fn=lambda _c, r: post_t2.extend(r),
    )
    t2_fbs = [
        r
        for r in post_t2
        if r["event_type"] == "LLM_RESPONSE"
        and json.loads(str(r["attributes"])).get("source") == "hook"
    ]
    self.assertEqual(len(t2_fbs), 1)

    # (c) 2-turn SessionStart preseed: Turn 1 emits unlabeled step 1, then
    #     SessionStart pre-seeds Turn 2 (step 2, no Turn 2 planner step yet) and
    #     PreInvocation(0) omits initialNumSteps -> PostInvocation(0) MUST emit
    #     Turn 2's fallback rather than matching Turn 1's unlabeled step 1.
    env_ss2 = self._hook_env("call0_ss_preseed_turn2_floor")
    tfile_ss2 = self.root / "call0_ss_preseed_turn2_floor.jsonl"
    conv_ss2 = "conv-call0-ss-preseed-t2"
    tfile_ss2.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "Turn 1",
            }),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Turn 1 ans",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_ss2,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile_ss2),
        },
        env=env_ss2,
        enqueue_fn=lambda _c, _r: None,
    )
    with tfile_ss2.open("a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({
              "step_index": 2,
              "source": "USER_EXPLICIT",
              "type": "USER_INPUT",
              "status": "DONE",
              "content": "Turn 2 preseeded",
          })
          + "\n"
      )
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_ss2,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile_ss2),
            "lastUserInput": "Turn 2 preseeded",
        },
        env=env_ss2,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_ss2,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile_ss2),
            "invocationNum": 0,
            "lastUserInput": "Turn 2 preseeded",
        },
        env=env_ss2,
        enqueue_fn=lambda _c, _r: None,
    )
    post_ss2: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_ss2,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile_ss2),
            "invocationNum": 0,
            "modelOutput": "Turn 2 preseed fallback",
        },
        env=env_ss2,
        enqueue_fn=lambda _c, r: post_ss2.extend(r),
    )
    ss2_fbs = [
        r
        for r in post_ss2
        if r["event_type"] == "LLM_RESPONSE"
        and json.loads(str(r["attributes"])).get("source") == "hook"
    ]
    self.assertEqual(len(ss2_fbs), 1)
    self.assertEqual(ss2_fbs[0]["invocation_id"], f"{conv_ss2}:inv-2")

  def test_pretool_opened_turn_missed_stop_splits_turn2_cleanly_without_duplicate(
      self,
  ) -> None:
    # (a) PreToolUse(stepIdx=2) opens inv-1, misses Stop; SessionStart sees
    #     Turn 1 (steps 0..2) + Turn 2 (step 3 USER_INPUT). Turn 1 stays on
    #     inv-1 and Turn 2 emits USER_MESSAGE_RECEIVED once under inv-2.
    env_a1 = self._hook_env("pretool_ms_a1")
    tf_a1 = self.root / "pretool_ms_a1.jsonl"
    tf_a1.write_text("", encoding="utf-8")
    conv_a1 = "conv-pretool-ms-a1"
    all_a1: list[dict[str, object]] = []

    def fire_a1(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_a1,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tf_a1),
              **kw,
          },
          env=env_a1,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      all_a1.extend(out)
      return out

    fire_a1(
        "PreToolUse",
        stepIdx=2,
        toolCall={"name": "run_command", "id": "tc-pt-ms-a1"},
    )
    tf_a1.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "First"}),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "content": "",
                "tool_calls": [{"name": "run_command", "id": "tc-pt-ms-a1"}],
            }),
            json.dumps({"step_index": 2, "type": "RUN_COMMAND", "content": "ok"}),
            json.dumps({"step_index": 3, "type": "USER_INPUT", "content": "Second"}),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire_a1("SessionStart", lastUserInput="Second")
    pre_a1 = fire_a1("PreInvocation", invocationNum=0, lastUserInput="Second")
    first_umrs = [
        r["invocation_id"]
        for r in all_a1
        if r["event_type"] == "USER_MESSAGE_RECEIVED"
        and json.loads(str(r["content"])).get("text_summary") == "First"
    ]
    second_umrs = [
        r["invocation_id"]
        for r in all_a1
        if r["event_type"] == "USER_MESSAGE_RECEIVED"
        and json.loads(str(r["content"])).get("text_summary") == "Second"
    ]
    self.assertEqual(first_umrs, [f"{conv_a1}:inv-1"])
    self.assertEqual(second_umrs, [f"{conv_a1}:inv-2"])
    self.assertEqual(
        [r["invocation_id"] for r in pre_a1 if r["event_type"] == "INVOCATION_STARTING"],
        [f"{conv_a1}:inv-2"],
    )

    # (b) PreToolUse(stepIdx=2) + PostToolUse(stepIdx=2), missed Stop,
    #     SessionStart sees only Turn 2 USER_INPUT at step_index=3 (> max tracked).
    env_a2 = self._hook_env("pretool_ms_a2")
    tf_a2 = self.root / "pretool_ms_a2.jsonl"
    tf_a2.write_text("", encoding="utf-8")
    conv_a2 = "conv-pretool-ms-a2"
    all_a2: list[dict[str, object]] = []

    def fire_a2(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_a2,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tf_a2),
              **kw,
          },
          env=env_a2,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      all_a2.extend(out)
      return out

    fire_a2(
        "PreToolUse",
        stepIdx=2,
        toolCall={"name": "run_command", "id": "tc-pt-ms-a2"},
    )
    fire_a2(
        "PostToolUse",
        stepIdx=2,
        toolCall={"name": "run_command", "id": "tc-pt-ms-a2"},
        error="",
    )
    tf_a2.write_text(
        json.dumps({"step_index": 3, "type": "USER_INPUT", "content": "Second"})
        + "\n",
        encoding="utf-8",
    )
    fire_a2("SessionStart", lastUserInput="Second")
    pre_a2 = fire_a2("PreInvocation", invocationNum=0, lastUserInput="Second")
    second_umrs_a2 = [
        r["invocation_id"]
        for r in all_a2
        if r["event_type"] == "USER_MESSAGE_RECEIVED"
        and json.loads(str(r["content"])).get("text_summary") == "Second"
    ]
    self.assertEqual(second_umrs_a2, [f"{conv_a2}:inv-2"])
    self.assertEqual(
        [r["invocation_id"] for r in pre_a2 if r["event_type"] == "INVOCATION_STARTING"],
        [f"{conv_a2}:inv-2"],
    )

    # (c) PreToolUse without stepIdx -> missed Stop -> transcript with Turn 1 +
    #     Turn 2 bare USER_INPUT: Turn 2 still emits once under one invocation ID.
    env_a3 = self._hook_env("pretool_ms_a3")
    tf_a3 = self.root / "pretool_ms_a3.jsonl"
    tf_a3.write_text("", encoding="utf-8")
    conv_a3 = "conv-pretool-ms-a3"
    all_a3: list[dict[str, object]] = []

    def fire_a3(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_a3,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tf_a3),
              **kw,
          },
          env=env_a3,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      all_a3.extend(out)
      return out

    fire_a3("PreToolUse", toolCall={"name": "run_command", "id": "tc-pt-ms-a3"})
    tf_a3.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "First"}),
            json.dumps({"step_index": 1, "type": "RUN_COMMAND", "content": "ok"}),
            json.dumps({"step_index": 2, "type": "USER_INPUT", "content": "Second"}),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire_a3("SessionStart", lastUserInput="Second")
    pre_a3 = fire_a3("PreInvocation", invocationNum=0, lastUserInput="Second")
    second_umrs_a3 = [
        r["invocation_id"]
        for r in all_a3
        if r["event_type"] == "USER_MESSAGE_RECEIVED"
        and json.loads(str(r["content"])).get("text_summary") == "Second"
    ]
    self.assertEqual(len(second_umrs_a3), 1)
    self.assertEqual(
        [r["invocation_id"] for r in pre_a3 if r["event_type"] == "INVOCATION_STARTING"],
        second_umrs_a3,
    )

    # (d) PreToolUse + PostToolUse on tfile1 -> missed Stop -> rotated tfile2
    #     with Turn 2 bare USER_INPUT -> emits once under inv-2.
    env_rot = self._hook_env("pretool_ms_rot")
    tf_r1 = self.root / "pretool_ms_rot1.jsonl"
    tf_r2 = self.root / "pretool_ms_rot2.jsonl"
    tf_r1.write_text(
        json.dumps({"step_index": 5, "type": "RUN_COMMAND", "content": "ok"}) + "\n",
        encoding="utf-8",
    )
    conv_rot = "conv-pretool-ms-rot"
    all_rot: list[dict[str, object]] = []

    def fire_rot(ev: str, tf: Path, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_rot,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tf),
              **kw,
          },
          env=env_rot,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      all_rot.extend(out)
      return out

    fire_rot("PreToolUse", tf_r1, toolCall={"name": "run_command", "id": "tc-r"})
    fire_rot(
        "PostToolUse",
        tf_r1,
        toolCall={"name": "run_command", "id": "tc-r"},
        error="",
    )
    tf_r2.write_text(
        json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Second"})
        + "\n",
        encoding="utf-8",
    )
    fire_rot("SessionStart", tf_r2, lastUserInput="Second")
    pre_rot = fire_rot(
        "PreInvocation", tf_r2, invocationNum=0, lastUserInput="Second"
    )
    second_umrs_rot = [
        r["invocation_id"]
        for r in all_rot
        if r["event_type"] == "USER_MESSAGE_RECEIVED"
        and json.loads(str(r["content"])).get("text_summary") == "Second"
    ]
    self.assertEqual(second_umrs_rot, [f"{conv_rot}:inv-2"])
    self.assertEqual(
        [r["invocation_id"] for r in pre_rot if r["event_type"] == "INVOCATION_STARTING"],
        [f"{conv_rot}:inv-2"],
    )

    # (e) Rotated transcript with tracked stepIdx=5 on tf1 and len(live_steps)==2
    #     (USER_INPUT(0) + PLANNER_RESPONSE(1, tool_calls)) on tf2: MUST clear
    #     preserve_live_turn on rotation and emit Turn 2 once under inv-2.
    env_rot2 = self._hook_env("pretool_ms_rot_tracked_len2")
    tf_rt1 = self.root / "pretool_ms_rt1.jsonl"
    tf_rt2 = self.root / "pretool_ms_rt2.jsonl"
    tf_rt1.write_text(
        json.dumps({"step_index": 5, "type": "RUN_COMMAND", "content": "ok"}) + "\n",
        encoding="utf-8",
    )
    conv_rt = "conv-pretool-ms-rot-tracked"
    all_rt: list[dict[str, object]] = []

    def fire_rt(ev: str, tf: Path, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_rt,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tf),
              **kw,
          },
          env=env_rot2,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      all_rt.extend(out)
      return out

    fire_rt(
        "PreToolUse",
        tf_rt1,
        stepIdx=5,
        toolCall={"name": "run_command", "id": "tc-rt5"},
    )
    fire_rt(
        "PostToolUse",
        tf_rt1,
        stepIdx=5,
        toolCall={"name": "run_command", "id": "tc-rt5"},
        error="",
    )
    tf_rt2.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Second"}),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "content": "",
                "tool_calls": [{"name": "bash", "id": "tc-rt-next"}],
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire_rt("SessionStart", tf_rt2, lastUserInput="Second")
    pre_rt = fire_rt(
        "PreInvocation", tf_rt2, invocationNum=0, lastUserInput="Second"
    )
    second_umrs_rt = [
        r["invocation_id"]
        for r in all_rt
        if r["event_type"] == "USER_MESSAGE_RECEIVED"
        and json.loads(str(r["content"])).get("text_summary") == "Second"
    ]
    self.assertEqual(second_umrs_rt, [f"{conv_rt}:inv-2"])
    self.assertEqual(
        [r["invocation_id"] for r in pre_rt if r["event_type"] == "INVOCATION_STARTING"],
        [f"{conv_rt}:inv-2"],
    )

    # (f) Unindexed PreToolUse -> missed Stop -> SessionStart sees Turn 1 prefix
    #     [PLANNER_RESPONSE, RUN_COMMAND] (first_u > 0, had_prefix_rows=True) +
    #     Turn 2 bare USER_INPUT (len(user_indices)==1): emits once under inv-2.
    env_p2a = self._hook_env("pretool_ms_prefix_p2a")
    tf_p2a = self.root / "pretool_ms_p2a.jsonl"
    tf_p2a.write_text("", encoding="utf-8")
    conv_p2a = "conv-pretool-ms-p2a"
    all_p2a: list[dict[str, object]] = []

    def fire_p2a(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_p2a,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tf_p2a),
              **kw,
          },
          env=env_p2a,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      all_p2a.extend(out)
      return out

    fire_p2a("PreToolUse", toolCall={"name": "run_command", "id": "tc-p2a"})
    tf_p2a.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "type": "PLANNER_RESPONSE",
                "content": "",
                "tool_calls": [{"name": "run_command", "id": "tc-p2a"}],
            }),
            json.dumps({"step_index": 1, "type": "RUN_COMMAND", "content": "ok"}),
            json.dumps({"step_index": 2, "type": "USER_INPUT", "content": "Second"}),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire_p2a("SessionStart", lastUserInput="Second")
    pre_p2a = fire_p2a("PreInvocation", invocationNum=0, lastUserInput="Second")
    second_umrs_p2a = [
        r["invocation_id"]
        for r in all_p2a
        if r["event_type"] == "USER_MESSAGE_RECEIVED"
        and json.loads(str(r["content"])).get("text_summary") == "Second"
    ]
    self.assertEqual(second_umrs_p2a, [f"{conv_p2a}:inv-2"])
    self.assertEqual(
        [r["invocation_id"] for r in pre_p2a if r["event_type"] == "INVOCATION_STARTING"],
        [f"{conv_p2a}:inv-2"],
    )

    # (g) Unindexed PreToolUse -> missed Stop -> transcript has Turn 1 + Turn 2
    #     with len(live_steps)==2 (USER_INPUT + PLANNER_RESPONSE, no tool step):
    #     emits Turn 2 once under one invocation ID.
    env_u2 = self._hook_env("pretool_ms_unindexed_len2")
    tf_u2 = self.root / "pretool_ms_u2.jsonl"
    tf_u2.write_text("", encoding="utf-8")
    conv_u2 = "conv-pretool-ms-u2"
    all_u2: list[dict[str, object]] = []

    def fire_u2(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_u2,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tf_u2),
              **kw,
          },
          env=env_u2,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      all_u2.extend(out)
      return out

    fire_u2("PreToolUse", toolCall={"name": "run_command", "id": "tc-u2"})
    tf_u2.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "First"}),
            json.dumps({"step_index": 1, "type": "RUN_COMMAND", "content": "ok"}),
            json.dumps({"step_index": 2, "type": "USER_INPUT", "content": "Second"}),
            json.dumps({
                "step_index": 3,
                "type": "PLANNER_RESPONSE",
                "content": "",
                "tool_calls": [{"name": "bash", "id": "tc-u2-next"}],
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire_u2("SessionStart", lastUserInput="Second")
    pre_u2 = fire_u2("PreInvocation", invocationNum=0, lastUserInput="Second")
    second_umrs_u2 = [
        r["invocation_id"]
        for r in all_u2
        if r["event_type"] == "USER_MESSAGE_RECEIVED"
        and json.loads(str(r["content"])).get("text_summary") == "Second"
    ]
    self.assertEqual(len(second_umrs_u2), 1)
    self.assertEqual(
        [r["invocation_id"] for r in pre_u2 if r["event_type"] == "INVOCATION_STARTING"],
        second_umrs_u2,
    )

    # (h) Contrast: unindexed PreToolUse that IS live mid-turn (live_steps[1:]
    #     contains its RUN_COMMAND tool step after a backlog turn) MUST stay on
    #     inv-1 rather than clearing preserve_live_turn.
    env_live_u = self._hook_env("pretool_live_unindexed_with_tool")
    tf_lu = self.root / "pretool_live_u.jsonl"
    tf_lu.write_text("", encoding="utf-8")
    conv_lu = "conv-pretool-live-unindexed"
    hook_entrypoint.handle_hook(
        "PreToolUse",
        {
            "conversationId": conv_lu,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_lu),
            "toolCall": {"name": "run_command", "id": "tc-lu"},
        },
        env=env_live_u,
        enqueue_fn=lambda _c, _r: None,
    )
    tf_lu.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Old A"}),
            json.dumps({"step_index": 1, "type": "PLANNER_RESPONSE", "content": "Ans A"}),
            json.dumps({"step_index": 2, "type": "USER_INPUT", "content": "Live B"}),
            json.dumps({"step_index": 3, "type": "RUN_COMMAND", "content": "ok"}),
        ])
        + "\n",
        encoding="utf-8",
    )
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_lu,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_lu),
        },
        env=env_live_u,
        enqueue_fn=lambda _c, _r: None,
    )
    stop_lu: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_lu,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_lu),
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env_live_u,
        enqueue_fn=lambda _c, r: stop_lu.extend(r),
    )
    self.assertEqual(
        [r["invocation_id"] for r in stop_lu if r["event_type"] == "INVOCATION_COMPLETED"],
        [f"{conv_lu}:inv-1"],
    )

    # (i) PreToolUse(tf1, stepIdx=5) WITHOUT PostToolUse + missed Stop ->
    #     rotated tf2 (new path OR replaced inode) with USER_INPUT(0) +
    #     PLANNER_RESPONSE(1, tool_calls): MUST detect rotation and emit Turn 2
    #     once under inv-2 (never duplicating across inv-1 and inv-2).
    for rot_mode in ("new_path", "new_inode"):
      with self.subTest(pretool_only_rot=rot_mode):
        env_po = self._hook_env(f"pretool_only_rot_{rot_mode}")
        tf_po1 = self.root / f"pretool_only_{rot_mode}_1.jsonl"
        tf_po1.write_text(
            json.dumps({"step_index": 5, "type": "RUN_COMMAND", "content": "ok"})
            + "\n",
            encoding="utf-8",
        )
        conv_po = f"conv-pretool-only-rot-{rot_mode}"
        all_po: list[dict[str, object]] = []

        def fire_po(ev: str, tf: Path, **kw: object) -> list[dict[str, object]]:
          out: list[dict[str, object]] = []
          hook_entrypoint.handle_hook(
              ev,
              {
                  "conversationId": conv_po,
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tf),
                  **kw,
              },
              env=env_po,
              enqueue_fn=lambda _c, r: out.extend(r),
          )
          all_po.extend(out)
          return out

        fire_po(
            "PreToolUse",
            tf_po1,
            stepIdx=5,
            toolCall={"name": "run_command", "id": f"tc-po-{rot_mode}"},
        )
        turn2_lines = (
            "\n".join([
                json.dumps(
                    {"step_index": 0, "type": "USER_INPUT", "content": "Second"}
                ),
                json.dumps({
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "content": "",
                    "tool_calls": [{"name": "bash", "id": "tc-po-next"}],
                }),
            ])
            + "\n"
        )
        if rot_mode == "new_path":
          tf_po2 = self.root / f"pretool_only_{rot_mode}_2.jsonl"
          tf_po2.write_text(turn2_lines, encoding="utf-8")
        else:
          tf_po_tmp = self.root / f"pretool_only_{rot_mode}_tmp.jsonl"
          tf_po_tmp.write_text(turn2_lines, encoding="utf-8")
          # Keep old inode referenced briefly so the replacement gets a distinct inode.
          old_fd = os.open(tf_po1, os.O_RDONLY)
          try:
            os.replace(tf_po_tmp, tf_po1)
          finally:
            os.close(old_fd)
          tf_po2 = tf_po1

        fire_po("SessionStart", tf_po2, lastUserInput="Second")
        pre_po = fire_po(
            "PreInvocation", tf_po2, invocationNum=0, lastUserInput="Second"
        )
        second_umrs_po = [
            r["invocation_id"]
            for r in all_po
            if r["event_type"] == "USER_MESSAGE_RECEIVED"
            and json.loads(str(r["content"])).get("text_summary") == "Second"
        ]
        self.assertEqual(second_umrs_po, [f"{conv_po}:inv-2"])
        self.assertEqual(
            [r["invocation_id"] for r in pre_po if r["event_type"] == "INVOCATION_STARTING"],
            [f"{conv_po}:inv-2"],
        )

  def test_session_start_step2_pretool_adoption_rejects_rotated_and_non_tool_collisions(
      self,
  ) -> None:
    # (a) PreToolUse(tf1, stepIdx=2) opens inv-1 and misses Stop; transcript
    #     rotates to tf2 with a multi-turn backlog whose Turn A has step_index=2.
    #     Step 2 MUST NOT attach post-rotation Turn A onto stale pre-rotation inv-1.
    env_rot = self._hook_env("step2_rot_collision")
    tf1 = self.root / "step2_rot_1.jsonl"
    tf2 = self.root / "step2_rot_2.jsonl"
    tf1.write_text(
        json.dumps({"step_index": 2, "type": "RUN_COMMAND", "content": "old"}) + "\n",
        encoding="utf-8",
    )
    conv_rot = "conv-step2-rot-collision"
    all_rot: list[dict[str, object]] = []

    def fire_rot(ev: str, tf: Path, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_rot,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tf),
              **kw,
          },
          env=env_rot,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      all_rot.extend(out)
      return out

    fire_rot(
        "PreToolUse",
        tf1,
        stepIdx=2,
        toolCall={"name": "run_command", "id": "tc-rot-c2"},
    )
    tf2.write_text(
        "\n".join([
            json.dumps(
                {"step_index": 0, "type": "USER_INPUT", "content": "Rotated Turn A"}
            ),
            json.dumps(
                {"step_index": 1, "type": "PLANNER_RESPONSE", "content": "Ans A"}
            ),
            json.dumps({"step_index": 2, "type": "RUN_COMMAND", "content": "ok"}),
            json.dumps(
                {"step_index": 3, "type": "USER_INPUT", "content": "Rotated Turn B"}
            ),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire_rot("SessionStart", tf2, lastUserInput="Rotated Turn B")
    pre_rot = fire_rot(
        "PreInvocation", tf2, invocationNum=0, lastUserInput="Rotated Turn B"
    )
    umr_pairs = [
        (r["invocation_id"], json.loads(str(r["content"])).get("text_summary"))
        for r in all_rot
        if r["event_type"] == "USER_MESSAGE_RECEIVED"
    ]
    self.assertEqual(
        umr_pairs,
        [
            (f"{conv_rot}:inv-2", "Rotated Turn A"),
            (f"{conv_rot}:inv-3", "Rotated Turn B"),
        ],
    )
    self.assertEqual(
        [r["invocation_id"] for r in pre_rot if r["event_type"] == "INVOCATION_STARTING"],
        [f"{conv_rot}:inv-3"],
    )

    # (b) Unrotated transcript where an earlier segment has a non-tool step
    #     (PLANNER_RESPONSE) at step_index == tracked_tool_step MUST NOT adopt
    #     that earlier segment onto inv-1; live Turn B adopts inv-1 instead.
    env_nt = self._hook_env("step2_non_tool_collision")
    tf_nt = self.root / "step2_non_tool.jsonl"
    tf_nt.write_text("", encoding="utf-8")
    conv_nt = "conv-step2-non-tool"
    all_nt: list[dict[str, object]] = []

    def fire_nt(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_nt,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tf_nt),
              **kw,
          },
          env=env_nt,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      all_nt.extend(out)
      return out

    fire_nt(
        "PreToolUse",
        stepIdx=2,
        toolCall={"name": "run_command", "id": "tc-nt-2"},
    )
    tf_nt.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Old A"}),
            json.dumps(
                {"step_index": 2, "type": "PLANNER_RESPONSE", "content": "Ans A"}
            ),
            json.dumps({"step_index": 1, "type": "USER_INPUT", "content": "Live B"}),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire_nt("SessionStart", lastUserInput="Live B")
    stop_nt = fire_nt(
        "Stop",
        executionNum=1,
        terminationReason="COMPLETED",
        fullyIdle=True,
    )
    umr_nt = [
        (r["invocation_id"], json.loads(str(r["content"])).get("text_summary"))
        for r in all_nt
        if r["event_type"] == "USER_MESSAGE_RECEIVED"
    ]
    self.assertEqual(
        umr_nt,
        [
            (f"{conv_nt}:inv-2", "Old A"),
            (f"{conv_nt}:inv-1", "Live B"),
        ],
    )
    self.assertEqual(
        [r["invocation_id"] for r in stop_nt if r["event_type"] == "INVOCATION_COMPLETED"],
        [f"{conv_nt}:inv-1"],
    )

  def test_unindexed_post_tool_emitted_step_splits_missed_stop_without_breaking_turn2_adoption(
      self,
  ) -> None:
    # (a) Unindexed PreToolUse + PostToolUse (both omitting stepIdx) where
    #     PostToolUse tails step 1 (RUN_COMMAND) without USER_INPUT, then misses
    #     Stop: single-turn SessionStart([USER_INPUT(2, "Second")]) + PreInvocation(0)
    #     MUST emit "Second" once under inv-2 (also across a TTL replay checkpoint).
    for with_ttl in (False, True):
      with self.subTest(with_ttl=with_ttl):
        env_u = self._hook_env(f"unindexed_posttool_emit_{with_ttl}")
        tf_u = self.root / f"unindexed_posttool_emit_{with_ttl}.jsonl"
        tf_u.write_text(
            json.dumps({"step_index": 1, "type": "RUN_COMMAND", "content": "ok"})
            + "\n",
            encoding="utf-8",
        )
        conv_u = f"conv-unidx-pt-emit-{with_ttl}"
        all_u: list[dict[str, object]] = []

        def fire_u(ev: str, **kw: object) -> list[dict[str, object]]:
          out: list[dict[str, object]] = []
          hook_entrypoint.handle_hook(
              ev,
              {
                  "conversationId": conv_u,
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tf_u),
                  **kw,
              },
              env=env_u,
              enqueue_fn=lambda _c, r: out.extend(r),
          )
          all_u.extend(out)
          return out

        fire_u("PreToolUse", toolCall={"name": "run_command", "id": "tc-u-e1"})
        fire_u(
            "PostToolUse",
            toolCall={"name": "run_command", "id": "tc-u-e1"},
            error="",
        )
        if with_ttl:
          st_dir_u = Path(env_u["BQAA_STATE_DIR"])
          digest_u = state._state_prefix(conv_u)[len("conv-") :]
          old_t = time.time() - (8 * 86_400)
          os.utime(st_dir_u / f"conv-{digest_u}.json", (old_t, old_t))
          os.utime(st_dir_u / f"conv-{digest_u}.lock", (old_t, old_t))
          state.cleanup_stale_states(st_dir_u)
          self.assertTrue((st_dir_u / f"replay-{digest_u}.json").exists())

        with tf_u.open("a", encoding="utf-8") as fh:
          fh.write(
              json.dumps(
                  {"step_index": 2, "type": "USER_INPUT", "content": "Second"}
              )
              + "\n"
          )
        fire_u("SessionStart", lastUserInput="Second")
        pre_u = fire_u("PreInvocation", invocationNum=0, lastUserInput="Second")
        second_umrs = [
            r["invocation_id"]
            for r in all_u
            if r["event_type"] == "USER_MESSAGE_RECEIVED"
            and json.loads(str(r["content"])).get("text_summary") == "Second"
        ]
        self.assertEqual(second_umrs, [f"{conv_u}:inv-2"])
        self.assertEqual(
            [r["invocation_id"] for r in pre_u if r["event_type"] == "INVOCATION_STARTING"],
            [f"{conv_u}:inv-2"],
        )

    # (b) Non-regression: after a prior turn populated global emitted_steps={0, 1},
    #     Turn 2 opens via unindexed PreToolUse (awaiting_emitted_steps=[]);
    #     SessionStart([USER_INPUT(3, "Turn 2")]) MUST still adopt Turn 2 onto
    #     inv-2 rather than comparing live_step_idx (3) against global emitted_steps.
    env_t2 = self._hook_env("turn2_unindexed_pretool_adopt")
    tf_t2 = self.root / "turn2_unindexed_pretool_adopt.jsonl"
    tf_t2.write_text(
        "\n".join([
            json.dumps(
                {"step_index": 0, "type": "PLANNER_RESPONSE", "content": "Prior"}
            ),
            json.dumps({"step_index": 1, "type": "RUN_COMMAND", "content": "ok"}),
        ])
        + "\n",
        encoding="utf-8",
    )
    conv_t2 = "conv-turn2-unidx-adopt"
    all_t2: list[dict[str, object]] = []

    def fire_t2(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_t2,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tf_t2),
              **kw,
          },
          env=env_t2,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      all_t2.extend(out)
      return out

    fire_t2("SessionStart")
    r_pt2 = fire_t2(
        "PreToolUse", toolCall={"name": "run_command", "id": "tc-t2-live"}
    )
    self.assertEqual(r_pt2[0]["invocation_id"], f"{conv_t2}:inv-2")
    with tf_t2.open("a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({"step_index": 3, "type": "USER_INPUT", "content": "Turn 2"})
          + "\n"
      )
    fire_t2("SessionStart", lastUserInput="Turn 2")
    stop_t2 = fire_t2(
        "Stop",
        executionNum=2,
        terminationReason="COMPLETED",
        fullyIdle=True,
    )
    turn2_umrs = [
        r["invocation_id"]
        for r in all_t2
        if r["event_type"] == "USER_MESSAGE_RECEIVED"
        and json.loads(str(r["content"])).get("text_summary") == "Turn 2"
    ]
    self.assertEqual(turn2_umrs, [f"{conv_t2}:inv-2"])
    self.assertEqual(
        [r["invocation_id"] for r in stop_t2 if r["event_type"] == "INVOCATION_COMPLETED"],
        [f"{conv_t2}:inv-2"],
    )

    # (c) Unindexed PreToolUse -> PreInvocation(continuation, invocationNum=1)
    #     emits non-USER_INPUT step 1 -> missed Stop -> SessionStart([USER_INPUT(2, "Second")])
    #     + PreInvocation(0) MUST split cleanly onto inv-2 without duplicating "Second".
    env_pc = self._hook_env("unindexed_preinv_cont_emit")
    tf_pc = self.root / "unindexed_preinv_cont_emit.jsonl"
    tf_pc.write_text("", encoding="utf-8")
    conv_pc = "conv-unidx-preinv-cont"
    all_pc: list[dict[str, object]] = []

    def fire_pc(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_pc,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tf_pc),
              **kw,
          },
          env=env_pc,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      all_pc.extend(out)
      return out

    fire_pc("PreToolUse", toolCall={"name": "run_command", "id": "tc-pc-1"})
    tf_pc.write_text(
        json.dumps({"step_index": 1, "type": "RUN_COMMAND", "content": "ok"})
        + "\n",
        encoding="utf-8",
    )
    fire_pc("PreInvocation", invocationNum=1, lastUserInput="")
    with tf_pc.open("a", encoding="utf-8") as fh:
      fh.write(
          json.dumps(
              {"step_index": 2, "type": "USER_INPUT", "content": "Second"}
          )
          + "\n"
      )
    fire_pc("SessionStart", lastUserInput="Second")
    pre_pc = fire_pc("PreInvocation", invocationNum=0, lastUserInput="Second")
    second_umrs_pc = [
        r["invocation_id"]
        for r in all_pc
        if r["event_type"] == "USER_MESSAGE_RECEIVED"
        and json.loads(str(r["content"])).get("text_summary") == "Second"
    ]
    self.assertEqual(second_umrs_pc, [f"{conv_pc}:inv-2"])
    self.assertEqual(
        [r["invocation_id"] for r in pre_pc if r["event_type"] == "INVOCATION_STARTING"],
        [f"{conv_pc}:inv-2"],
    )

    # (d) Unindexed PreToolUse -> missed Stop -> SessionStart with prefix
    #     [PLANNER_RESPONSE(0), RUN_COMMAND(1)] + live [USER_INPUT(2, "Second"),
    #     RUN_COMMAND(3)] (has_live_tool_step=True): prefix populates
    #     awaiting_emitted_steps={0, 1}, so Step 3 splits "Second" onto inv-2.
    env_px = self._hook_env("unindexed_prefix_live_tool")
    tf_px = self.root / "unindexed_prefix_live_tool.jsonl"
    tf_px.write_text("", encoding="utf-8")
    conv_px = "conv-unidx-prefix-live-tool"
    all_px: list[dict[str, object]] = []

    def fire_px(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_px,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tf_px),
              **kw,
          },
          env=env_px,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      all_px.extend(out)
      return out

    fire_px("PreToolUse", toolCall={"name": "run_command", "id": "tc-px-1"})
    tf_px.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "type": "PLANNER_RESPONSE",
                "content": "",
                "tool_calls": [{"name": "run_command", "id": "tc-px-1"}],
            }),
            json.dumps({"step_index": 1, "type": "RUN_COMMAND", "content": "ok"}),
            json.dumps(
                {"step_index": 2, "type": "USER_INPUT", "content": "Second"}
            ),
            json.dumps(
                {"step_index": 3, "type": "RUN_COMMAND", "content": "ok2"}
            ),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire_px("SessionStart", lastUserInput="Second")
    pre_px = fire_px("PreInvocation", invocationNum=0, lastUserInput="Second")
    second_umrs_px = [
        r["invocation_id"]
        for r in all_px
        if r["event_type"] == "USER_MESSAGE_RECEIVED"
        and json.loads(str(r["content"])).get("text_summary") == "Second"
    ]
    self.assertEqual(second_umrs_px, [f"{conv_px}:inv-2"])
    self.assertEqual(
        [r["invocation_id"] for r in pre_px if r["event_type"] == "INVOCATION_STARTING"],
        [f"{conv_px}:inv-2"],
    )

    # (e) Corrupt ID-less state carrying stale awaiting_emitted_steps=[99]:
    #     opening a new turn via _ensure_active_turn clears BOTH the state dict
    #     and the local awaiting_emitted_steps set persisted to disk.
    env_st = self._hook_env("corrupt_idless_awaiting_steps")
    conv_st = "conv-corrupt-idless-await"
    with state.locked_conversation_state(
        env_st["BQAA_STATE_DIR"], conv_st
    ) as st_doc:
      st_doc["trace_id"] = ""
      st_doc["invocation_id"] = ""
      st_doc["invocation_span_id"] = ""
      st_doc["awaiting_emitted_steps"] = [99]
    hook_entrypoint.handle_hook(
        "PreToolUse",
        {
            "conversationId": conv_st,
            "workspacePaths": [str(self.ws)],
            "toolCall": {"name": "run_command", "id": "tc-idless"},
        },
        env=env_st,
        enqueue_fn=lambda _c, _r: None,
    )
    persisted_st = json.loads(self._state_file(env_st).read_text(encoding="utf-8"))
    self.assertEqual(persisted_st["awaiting_emitted_steps"], [])

    # (f) Negative stepIdx on PostToolUse matched_step MUST NOT enter
    #     awaiting_emitted_steps.
    env_neg = self._hook_env("posttool_neg_step_idx")
    tf_neg = self.root / "posttool_neg_step_idx.jsonl"
    tf_neg.write_text(
        json.dumps({"step_index": -1, "type": "RUN_COMMAND", "content": "ok"})
        + "\n",
        encoding="utf-8",
    )
    conv_neg = "conv-posttool-neg-step"
    hook_entrypoint.handle_hook(
        "PreToolUse",
        {
            "conversationId": conv_neg,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_neg),
            "toolCall": {"name": "run_command", "id": "tc-neg"},
        },
        env=env_neg,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PostToolUse",
        {
            "conversationId": conv_neg,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_neg),
            "stepIdx": -1,
            "toolCall": {"name": "run_command", "id": "tc-neg"},
            "error": "",
        },
        env=env_neg,
        enqueue_fn=lambda _c, _r: None,
    )
    persisted_neg = json.loads(
        self._state_file(env_neg).read_text(encoding="utf-8")
    )
    self.assertEqual(persisted_neg["awaiting_emitted_steps"], [])

  def test_cleanup_stale_states_unlinks_probe_lock_on_lstat_permission_error(
      self,
  ) -> None:
    st_dir = self.root / "st_probe_lock_lstat_err"
    st_dir.mkdir(mode=0o700)
    digest = "a" * 24
    json_path = st_dir / f"conv-{digest}.json"
    lock_path = st_dir / f"conv-{digest}.lock"
    json_path.write_text(
        json.dumps({"version": 2, "invocation_num": 3}), encoding="utf-8"
    )
    old_mtime = time.time() - (8 * 86_400)
    os.utime(json_path, (old_mtime, old_mtime))

    real_lstat = os.lstat
    lstat_calls = [0]

    def _lstat_eacces_second(path: object) -> os.stat_result:
      if Path(os.fspath(path)) == json_path:
        lstat_calls[0] += 1
        # First call is initial directory scan; second is under the probe lock.
        if lstat_calls[0] >= 2:
          raise PermissionError(errno.EACCES, "simulated EACCES", str(path))
      return real_lstat(path)

    with mock.patch.object(state.os, "lstat", side_effect=_lstat_eacces_second):
      removed = state.cleanup_stale_states(st_dir)

    self.assertEqual(removed, 0)
    self.assertTrue(json_path.exists())
    self.assertFalse(
        lock_path.exists(), "cleanup_stale_states leaked probe .lock on EACCES"
    )

  def test_cross_workspace_stale_sweep_preserves_owning_conversation_privacy_mode(
      self,
  ) -> None:
    shared_state = self.root / "st_shared_privacy"
    shared_spool = self.root / "sp_shared_privacy"
    ws_full = self.root / "ws_full_owner"
    ws_meta = self.root / "ws_meta_sweeper"
    ws_full.mkdir()
    (ws_meta / ".agents").mkdir(parents=True)
    (ws_meta / ".agents" / "bqaa.json").write_text(
        json.dumps({"privacy_mode": "metadata_only"}), encoding="utf-8"
    )
    base_env = {
        **self._hook_env("shared_priv"),
        "BQAA_STATE_DIR": str(shared_state),
        "BQAA_SPOOL_DIR": str(shared_spool),
        "BQAA_PRIVACY_MODE": "full",
    }

    # 1. Full-mode conversation pauses mid-turn with a saved reply.
    conv_full = "conv-full-owner"
    tf_full = self.root / "full_owner.jsonl"
    tf_full.write_text("", encoding="utf-8")
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_full,
            "workspacePaths": [str(ws_full)],
            "transcriptPath": str(tf_full),
            "invocationNum": 0,
            "lastUserInput": "Hello full",
        },
        env=base_env,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_full,
            "workspacePaths": [str(ws_full)],
            "transcriptPath": str(tf_full),
            "invocationNum": 0,
            "modelOutput": "Saved full-mode reply",
        },
        env=base_env,
        enqueue_fn=lambda _c, _r: None,
    )

    # 2. Metadata-only conversation also pauses mid-turn (only byte count saved).
    conv_meta = "conv-meta-owner"
    tf_meta = self.root / "meta_owner.jsonl"
    tf_meta.write_text("", encoding="utf-8")
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_meta,
            "workspacePaths": [str(ws_meta)],
            "transcriptPath": str(tf_meta),
            "invocationNum": 0,
            "lastUserInput": "Hello meta",
        },
        env=base_env,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_meta,
            "workspacePaths": [str(ws_meta)],
            "transcriptPath": str(tf_meta),
            "invocationNum": 0,
            "modelOutput": "Should stay metadata only",
        },
        env=base_env,
        enqueue_fn=lambda _c, _r: None,
    )

    # Age conv_full past the TTL, then let a Stop in ws_meta sweep shared_state.
    full_prefix = state._state_prefix(conv_full)
    full_digest = full_prefix[len("conv-") :]
    old_mtime = time.time() - (8 * 86_400)
    os.utime(shared_state / f"{full_prefix}.json", (old_mtime, old_mtime))
    os.utime(shared_state / f"{full_prefix}.lock", (old_mtime, old_mtime))

    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": "conv-meta-sweeper-turn",
            "workspacePaths": [str(ws_meta)],
            "transcriptPath": str(tf_meta),
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=base_env,
        enqueue_fn=lambda _c, _r: None,
    )
    replay_full = shared_state / f"replay-{full_digest}.json"
    self.assertTrue(replay_full.exists())
    replay_doc = json.loads(replay_full.read_text(encoding="utf-8"))
    self.assertEqual(replay_doc.get("privacy_mode"), "full")
    self.assertEqual(replay_doc.get("last_assistant_text"), "Saved full-mode reply")

    # Resuming conv_full with Stop (no finalModelOutput) recovers full reply.
    stop_full_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_full,
            "workspacePaths": [str(ws_full)],
            "transcriptPath": str(tf_full),
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=base_env,
        enqueue_fn=lambda _c, r: stop_full_rows.extend(r),
    )
    agent_resps = [
        json.loads(str(r["content"]))
        for r in stop_full_rows
        if r["event_type"] == "AGENT_RESPONSE"
    ]
    self.assertEqual(len(agent_resps), 1)
    self.assertEqual(agent_resps[0]["response"], "Saved full-mode reply")

    # Reverse direction: metadata_only conversation swept by a full-mode Stop
    # MUST keep reply text stripped even if raw JSON had stray text.
    meta_prefix = state._state_prefix(conv_meta)
    meta_digest = meta_prefix[len("conv-") :]
    meta_json_path = shared_state / f"{meta_prefix}.json"
    meta_doc = json.loads(meta_json_path.read_text(encoding="utf-8"))
    self.assertEqual(meta_doc.get("privacy_mode"), "metadata_only")
    meta_doc["last_assistant_text"] = "Injected text that must be dropped"
    meta_json_path.write_text(json.dumps(meta_doc), encoding="utf-8")
    os.utime(meta_json_path, (old_mtime, old_mtime))
    os.utime(shared_state / f"{meta_prefix}.lock", (old_mtime, old_mtime))

    state.cleanup_stale_states(shared_state, privacy_mode="full")
    replay_meta = shared_state / f"replay-{meta_digest}.json"
    self.assertTrue(replay_meta.exists())
    replay_meta_doc = json.loads(replay_meta.read_text(encoding="utf-8"))
    self.assertEqual(replay_meta_doc.get("privacy_mode"), "metadata_only")
    self.assertNotIn("last_assistant_text", replay_meta_doc)
    self.assertGreater(replay_meta_doc.get("last_assistant_text_bytes", 0), 0)

  def test_small_max_row_bytes_preserves_planner_call_index_tracking_without_double_fallback(
      self,
  ) -> None:
    env = {
        **self._hook_env("small_row_budget"),
        "BQAA_MAX_ROW_BYTES": "1024",
    }
    tfile = self.root / "small_row_budget.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-small-row-budget"
    emitted: list[dict[str, object]] = []

    def fire(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **kw,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      emitted.extend(out)
      return out

    fire(
        "PreInvocation",
        invocationNum=0,
        initialNumSteps=1,
        lastUserInput="Summarize",
    )
    large_reply = "A" * 2500
    tfile.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "type": "USER_INPUT",
                "content": "Summarize",
            }),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": large_reply,
                "model": "gemini-2.5-pro",
                "input_tokens": 100,
                "output_tokens": 200,
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    post_rows = fire(
        "PostInvocation",
        invocationNum=0,
        modelOutput=large_reply,
        modelName="gemini-2.5-pro",
    )
    llm_rows = [r for r in post_rows if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(llm_rows), 1)
    self.assertTrue(llm_rows[0]["is_truncated"])
    # Verify fit_row_bytes actually dropped call_index from serialized attributes
    # (proving tracking did NOT depend on the post-truncation attributes blob).
    raw_attrs = llm_rows[0].get("attributes")
    parsed_attrs = json.loads(str(raw_attrs)) if raw_attrs else {}
    self.assertNotIn("call_index", parsed_attrs)

    st_after = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertIn(0, st_after["emitted_planner_call_indices"])
    self.assertEqual(st_after["emitted_planner_step_calls"].get("1"), 0)

  def test_failed_spool_write_on_stop_preserves_saved_reply_for_retry(
      self,
  ) -> None:
    env = self._hook_env("stop_spool_fail")
    tfile = self.root / "stop_spool_fail.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-stop-spool-fail"

    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 0,
            "lastUserInput": "Hi",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 0,
            "modelOutput": "Recoverable stop reply",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )

    # First Stop hits a real spool.enqueue_rows failure (no enqueue_fn override)
    # without finalModelOutput -> saved reply MUST be restored in state.
    import spool as spool_mod

    with mock.patch.object(
        spool_mod, "enqueue_rows", side_effect=OSError("simulated disk full")
    ):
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
      )
    st_after_fail = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertEqual(st_after_fail["last_assistant_text"], "")
    self.assertEqual(st_after_fail["last_assistant_text_bytes"], 0)
    self.assertEqual(
        st_after_fail["stop_retry_replies"][f"{conv_id}:inv-1:exec-1"]["text"],
        "Recoverable stop reply",
    )
    self.assertGreater(
        st_after_fail["stop_retry_replies"][f"{conv_id}:inv-1:exec-1"]["bytes"],
        0,
    )
    self.assertTrue((Path(env["BQAA_STATE_DIR"]) / "errors.log").exists())

    # Retried Stop (still without finalModelOutput) succeeds and emits AGENT_RESPONSE.
    retry_rows: list[dict[str, object]] = []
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
        enqueue_fn=lambda _c, r: retry_rows.extend(r),
    )
    agent_resps = [
        json.loads(str(r["content"]))
        for r in retry_rows
        if r["event_type"] == "AGENT_RESPONSE"
    ]
    self.assertEqual(len(agent_resps), 1)
    self.assertEqual(agent_resps[0]["response"], "Recoverable stop reply")
    st_after_ok = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertEqual(st_after_ok["last_assistant_text"], "")
    self.assertEqual(st_after_ok["last_assistant_text_bytes"], 0)
    self.assertEqual(st_after_ok["stop_retry_replies"], {})

  def test_post_invocation_seen_first_uses_initial_num_steps_as_lower_bound(
      self,
  ) -> None:
    # (a) Tracing starts on PostInvocation(2, initialNumSteps=5) while transcript
    #     only has earlier Call 0 step 1 -> step 1 MUST NOT get call_index=2,
    #     and Call 2 emits its fallback with call_index=2.
    for include_step5 in (False, True):
      with self.subTest(include_step5=include_step5):
        env = self._hook_env(f"post_first_{include_step5}")
        tfile = self.root / f"post_first_{include_step5}.jsonl"
        steps = [
            {"step_index": 0, "type": "USER_INPUT", "content": "Mid loop"},
            {
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Earlier call 0",
                "model": "gemini-2.5-pro",
            },
        ]
        if include_step5:
          steps.append({
              "step_index": 5,
              "type": "PLANNER_RESPONSE",
              "status": "DONE",
              "content": "Call 2 answer",
              "model": "gemini-2.5-pro",
          })
        tfile.write_text(
            "\n".join(json.dumps(s) for s in steps) + "\n", encoding="utf-8"
        )
        out: list[dict[str, object]] = []
        hook_entrypoint.handle_hook(
            "PostInvocation",
            {
                "conversationId": f"conv-post-first-{include_step5}",
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tfile),
                "invocationNum": 2,
                "initialNumSteps": 5,
                "modelOutput": "Call 2 answer",
                "modelName": "gemini-2.5-pro",
            },
            env=env,
            enqueue_fn=lambda _c, r: out.extend(r),
        )
        tx_llms = [
            (
                json.loads(str(r["attributes"])).get("step_index"),
                json.loads(str(r["attributes"])).get("call_index"),
            )
            for r in out
            if r["event_type"] == "LLM_RESPONSE"
            and json.loads(str(r["attributes"])).get("source") != "hook"
        ]
        fb_llms = [
            json.loads(str(r["attributes"])).get("call_index")
            for r in out
            if r["event_type"] == "LLM_RESPONSE"
            and json.loads(str(r["attributes"])).get("source") == "hook"
        ]
        if include_step5:
          self.assertEqual(tx_llms, [(1, None), (5, 2)])
          self.assertEqual(fb_llms, [])
        else:
          self.assertEqual(tx_llms, [(1, None)])
          self.assertEqual(fb_llms, [2])

  def test_replayed_post_invocation_across_upgrade_against_legacy_state_does_not_duplicate(
      self,
  ) -> None:
    # (a) Legacy state has turn_active=True, pre_inv_step_baseline=3,
    #     emitted_planner_steps=[1, 3], and NO call maps -> replayed
    #     PostInvocation(1) MUST NOT emit a duplicate fallback.
    env = self._hook_env("legacy_upgrade_replay")
    tfile = self.root / "legacy_upgrade_replay.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-legacy-upgrade-replay"
    st_dir = Path(env["BQAA_STATE_DIR"])
    st_dir.mkdir(parents=True, mode=0o700)
    st_path = st_dir / f"{state._state_prefix(conv_id)}.json"
    legacy_state = {
        "version": 1,
        "conversation_id": conv_id,
        "invocation_num": 1,
        "max_invocation_num": 1,
        "invocation_id": f"{conv_id}:inv-1",
        "trace_id": "a" * 32,
        "invocation_span_id": "b" * 16,
        "turn_active": True,
        "pre_inv_step_baseline": 3,
        "emitted_steps": [0, 1, 2, 3],
        "emitted_planner_steps": [1, 3],
    }
    st_path.write_text(json.dumps(legacy_state), encoding="utf-8")

    out1: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 1,
            "modelOutput": "Already emitted call 1",
        },
        env=env,
        enqueue_fn=lambda _c, r: out1.extend(r),
    )
    self.assertEqual([r for r in out1 if r["event_type"] == "LLM_RESPONSE"], [])
    st_after = json.loads(st_path.read_text(encoding="utf-8"))
    self.assertIn(1, st_after["emitted_planner_call_indices"])
    self.assertEqual(st_after["emitted_planner_step_calls"].get("3"), 1)

    # (b) Contrast: legacy state where Call 1's planner step never flushed
    #     (only Call 0's step 1 < baseline=3) MUST still emit Call 1's fallback.
    env_b = self._hook_env("legacy_upgrade_missing_call1")
    conv_b = "conv-legacy-upgrade-missing"
    st_dir_b = Path(env_b["BQAA_STATE_DIR"])
    st_dir_b.mkdir(parents=True, mode=0o700)
    st_path_b = st_dir_b / f"{state._state_prefix(conv_b)}.json"
    legacy_missing = {
        **legacy_state,
        "conversation_id": conv_b,
        "invocation_id": f"{conv_b}:inv-1",
        "emitted_steps": [0, 1, 2],
        "emitted_planner_steps": [1],
    }
    st_path_b.write_text(json.dumps(legacy_missing), encoding="utf-8")
    out_b: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_b,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 1,
            "modelOutput": "Missing call 1 fallback",
        },
        env=env_b,
        enqueue_fn=lambda _c, r: out_b.extend(r),
    )
    self.assertEqual(len([r for r in out_b if r["event_type"] == "LLM_RESPONSE"]), 1)

  def test_delayed_call_zero_retry_across_turn_boundary_uses_distinct_insert_id(
      self,
  ) -> None:
    env = self._hook_env("delayed_retry_insert_id")
    tfile = self.root / "delayed_retry_insert_id.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-delayed-retry-insert-id"

    def fire(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **kw,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    # Turn 1 completes, Turn 2 starts.
    fire("PreInvocation", invocationNum=0, lastUserInput="Turn 1")
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
    fire("PreInvocation", invocationNum=0, lastUserInput="Turn 2")

    # Delayed Turn 1 Call 0 retry arrives after Turn 2 started, then Turn 2 Call 0 arrives.
    late_t1 = fire(
        "PostInvocation",
        invocationNum=0,
        modelOutput="Turn 1 delayed output",
        executionId="exec-turn-1",
    )
    real_t2 = fire(
        "PostInvocation",
        invocationNum=0,
        modelOutput="Turn 2 real output",
        executionId="exec-turn-2",
    )
    retry_t2 = fire(
        "PostInvocation",
        invocationNum=0,
        modelOutput="Turn 2 real output",
        executionId="exec-turn-2",
    )
    id_t1 = [r["event_id"] for r in late_t1 if r["event_type"] == "LLM_RESPONSE"]
    id_t2 = [r["event_id"] for r in real_t2 if r["event_type"] == "LLM_RESPONSE"]
    id_t2_retry = [r["event_id"] for r in retry_t2 if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(id_t1), 1)
    self.assertEqual(len(id_t2), 1)
    self.assertNotEqual(id_t1[0], id_t2[0])
    # Genuine same-turn idempotent retry keeps the exact same deterministic insertId.
    self.assertEqual(id_t2[0], id_t2_retry[0])

  def test_late_planner_after_stop_retains_call_index_for_session_start_pairing(
      self,
  ) -> None:
    env = self._hook_env("late_planner_after_stop")
    tfile = self.root / "late_planner_after_stop.jsonl"
    tfile.write_text(
        json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Hello"})
        + "\n",
        encoding="utf-8",
    )
    conv_id = "conv-late-planner-after-stop"

    def fire(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **kw,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire("PreInvocation", invocationNum=0, initialNumSteps=1, lastUserInput="Hello")
    post_rows = fire("PostInvocation", invocationNum=0, modelOutput="Final reply")
    fb_rows = [
        r
        for r in post_rows
        if r["event_type"] == "LLM_RESPONSE"
        and json.loads(str(r["attributes"])).get("source") == "hook"
    ]
    self.assertEqual(len(fb_rows), 1)
    self.assertEqual(json.loads(str(fb_rows[0]["attributes"])).get("call_index"), 0)

    # Stop runs before the transcript flushes step 1 -> unresolved call 0 stays queued.
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
    st_after_stop = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertEqual(st_after_stop["pending_llm_call_indices"], [0])

    # Later SessionStart reads step 1 -> MUST emit call_index=0 under inv-1 to pair with fallback.
    with tfile.open("a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({
              "step_index": 1,
              "type": "PLANNER_RESPONSE",
              "status": "DONE",
              "content": "Final reply",
              "model": "gemini-2.5-pro",
          })
          + "\n"
      )
    ss_rows = fire("SessionStart")
    tx_llms = [r for r in ss_rows if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(tx_llms), 1)
    self.assertEqual(tx_llms[0]["invocation_id"], f"{conv_id}:inv-1")
    self.assertEqual(json.loads(str(tx_llms[0]["attributes"])).get("call_index"), 0)

  def test_session_start_rotated_without_user_input_clears_awaiting_emitted_steps(
      self,
  ) -> None:
    env = self._hook_env("rot_no_user_clears_await")
    tf1 = self.root / "rot_no_user_1.jsonl"
    tf2 = self.root / "rot_no_user_2.jsonl"
    tf1.write_text(
        json.dumps({"step_index": 1, "type": "RUN_COMMAND", "content": "ok"})
        + "\n",
        encoding="utf-8",
    )
    conv_id = "conv-rot-no-user-await"
    hook_entrypoint.handle_hook(
        "PreToolUse",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf1),
            "toolCall": {"name": "run_command", "id": "tc-rot-await"},
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PostToolUse",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf1),
            "toolCall": {"name": "run_command", "id": "tc-rot-await"},
            "error": "",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    st_mid = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertEqual(st_mid["awaiting_emitted_steps"], [1])

    # Rotate to tf2 with only a non-USER_INPUT step -> awaiting_emitted_steps MUST clear.
    tf2.write_text(
        json.dumps({"step_index": 0, "type": "RUN_COMMAND", "content": "rot"})
        + "\n",
        encoding="utf-8",
    )
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf2),
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    st_after = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertEqual(st_after["awaiting_emitted_steps"], [])

  def test_stop_partial_flush_late_final_planner_stays_unlabeled_and_turn2_missing_preinv_emits(
      self,
  ) -> None:
    # (a) Two calls without step bounds: Call 0 planner + tool flush at Stop
    #     (unlabeled, [0, 1] pending); Call 1 final planner flushes at post-Stop
    #     SessionStart -> MUST stay unlabeled (None), never mis-assigned index 0.
    env_a = self._hook_env("stop_partial_late_final")
    tf_a = self.root / "stop_partial_late_final.jsonl"
    tf_a.write_text("", encoding="utf-8")
    conv_a = "conv-stop-partial-late-final"

    def fire_a(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_a,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tf_a),
              **kw,
          },
          env=env_a,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire_a("PreInvocation", invocationNum=0, lastUserInput="Two calls")
    fire_a("PostInvocation", invocationNum=0, modelOutput="Call 0 draft")
    fire_a("PreInvocation", invocationNum=1, lastUserInput="Two calls")
    fire_a("PostInvocation", invocationNum=1, modelOutput="Call 1 final")
    tf_a.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Two calls"}),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Call 0 draft",
                "tool_calls": [{"name": "bash", "id": "tc-splf"}],
            }),
            json.dumps({"step_index": 2, "type": "RUN_COMMAND", "content": "ok"}),
        ])
        + "\n",
        encoding="utf-8",
    )
    stop_a = fire_a("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
    stop_llms = [r for r in stop_a if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(stop_llms), 1)
    self.assertIsNone(json.loads(str(stop_llms[0]["attributes"])).get("call_index"))

    with tf_a.open("a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({
              "step_index": 3,
              "type": "PLANNER_RESPONSE",
              "status": "DONE",
              "content": "Call 1 final",
          })
          + "\n"
      )
    ss_a = fire_a("SessionStart")
    ss_llms = [r for r in ss_a if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(ss_llms), 1)
    self.assertIsNone(json.loads(str(ss_llms[0]["attributes"])).get("call_index"))

    # (b) Turn 2 missing PreInvocation after Turn 1 Stop: PostInvocation(0)
    #     MUST emit fallback when Turn 2 planner hasn't flushed, MUST assign
    #     call_index=0 when Turn 2 planner HAS flushed (both when Turn 1 had
    #     pending=[] and pending=[1] at Stop), and MUST NOT re-fire the reset
    #     on Call 0 retries (Trigger A) or Call 1 (Trigger B).
    for turn1_pending_at_stop in (False, True):
      for turn2_flushed in (False, True):
        with self.subTest(
            turn1_pending_at_stop=turn1_pending_at_stop,
            turn2_flushed=turn2_flushed,
        ):
          env_b = self._hook_env(
              f"turn2_missing_preinv_{turn1_pending_at_stop}_{turn2_flushed}"
          )
          tf_b = (
              self.root
              / f"turn2_missing_preinv_{turn1_pending_at_stop}_{turn2_flushed}.jsonl"
          )
          tf_b.write_text(
              "\n".join([
                  json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "T1"}),
                  json.dumps({
                      "step_index": 1,
                      "type": "PLANNER_RESPONSE",
                      "status": "DONE",
                      "content": "T1 ans",
                  }),
              ])
              + "\n",
              encoding="utf-8",
          )
          conv_b = f"conv-t2-mp-{turn1_pending_at_stop}-{turn2_flushed}"

          def fire_b(ev: str, **kw: object) -> list[dict[str, object]]:
            out: list[dict[str, object]] = []
            hook_entrypoint.handle_hook(
                ev,
                {
                    "conversationId": conv_b,
                    "workspacePaths": [str(self.ws)],
                    "transcriptPath": str(tf_b),
                    **kw,
                },
                env=env_b,
                enqueue_fn=lambda _c, r: out.extend(r),
            )
            return out

          fire_b("PreInvocation", invocationNum=0, initialNumSteps=1, lastUserInput="T1")
          fire_b("PostInvocation", invocationNum=0, modelOutput="T1 ans")
          if turn1_pending_at_stop:
            fire_b(
                "PreInvocation",
                invocationNum=1,
                initialNumSteps=2,
                lastUserInput="T1",
            )
            fire_b("PostInvocation", invocationNum=1, modelOutput="T1 call 1 pending")
          fire_b("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
          if turn1_pending_at_stop:
            st_stop = json.loads(self._state_file(env_b).read_text(encoding="utf-8"))
            self.assertEqual(st_stop["pending_llm_call_indices"], [1])

          if turn2_flushed:
            with tf_b.open("a", encoding="utf-8") as fh:
              fh.write(
                  "\n".join([
                      json.dumps({"step_index": 2, "type": "USER_INPUT", "content": "T2"}),
                      json.dumps({
                          "step_index": 3,
                          "type": "PLANNER_RESPONSE",
                          "status": "DONE",
                          "content": "T2 flushed ans",
                      }),
                  ])
                  + "\n"
              )
          post_t2 = fire_b(
              "PostInvocation", invocationNum=0, modelOutput="T2 missing preinv"
          )
          t2_llms = [r for r in post_t2 if r["event_type"] == "LLM_RESPONSE"]
          self.assertEqual(len(t2_llms), 1)
          attrs_t2 = json.loads(str(t2_llms[0]["attributes"]))
          self.assertEqual(attrs_t2.get("call_index"), 0)
          if turn2_flushed:
            self.assertEqual(attrs_t2.get("step_index"), 3)
            self.assertNotEqual(attrs_t2.get("source"), "hook")
            # Trigger A: retry of PostInvocation(0) after step 3 already emitted
            # MUST NOT emit a duplicate fallback.
            retry_t2 = fire_b(
                "PostInvocation", invocationNum=0, modelOutput="T2 missing preinv"
            )
            self.assertEqual(
                [r for r in retry_t2 if r["event_type"] == "LLM_RESPONSE"], []
            )
          else:
            self.assertEqual(attrs_t2.get("source"), "hook")
            # Trigger B: Turn 2 multi-call (Call 1 also missing PreInvocation)
            # MUST preserve Call 0's pending entry so Stop pairs [0, 1] cleanly.
            fire_b("PostInvocation", invocationNum=1, modelOutput="T2 call 1")
            with tf_b.open("a", encoding="utf-8") as fh:
              fh.write(
                  "\n".join([
                      json.dumps({"step_index": 2, "type": "USER_INPUT", "content": "T2"}),
                      json.dumps({
                          "step_index": 3,
                          "type": "PLANNER_RESPONSE",
                          "status": "DONE",
                          "content": "T2 call 0",
                          "tool_calls": [{"name": "bash", "id": "tc-t2-0"}],
                      }),
                      json.dumps({"step_index": 4, "type": "RUN_COMMAND", "content": "ok"}),
                      json.dumps({
                          "step_index": 5,
                          "type": "PLANNER_RESPONSE",
                          "status": "DONE",
                          "content": "T2 call 1",
                      }),
                  ])
                  + "\n"
              )
            stop_t2 = fire_b(
                "Stop", executionNum=2, terminationReason="COMPLETED", fullyIdle=True
            )
            stop_t2_pairs = [
                (
                    json.loads(str(r["attributes"])).get("step_index"),
                    json.loads(str(r["attributes"])).get("call_index"),
                )
                for r in stop_t2
                if r["event_type"] == "LLM_RESPONSE"
            ]
            self.assertEqual(stop_t2_pairs, [(3, 0), (5, 1)])

  def test_fresh_tool_hook_session_not_mistaken_for_legacy_state_on_post_invocation(
      self,
  ) -> None:
    env = self._hook_env("fresh_tool_not_legacy")
    tfile = self.root / "fresh_tool_not_legacy.jsonl"
    tfile.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Run tool"}),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "",
                "tool_calls": [{"name": "bash", "id": "tc-ftl"}],
            }),
            json.dumps({"step_index": 2, "type": "RUN_COMMAND", "content": "ok"}),
        ])
        + "\n",
        encoding="utf-8",
    )
    conv_id = "conv-fresh-tool-not-legacy"

    def fire(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **kw,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire("PreToolUse", stepIdx=2, toolCall={"name": "bash", "id": "tc-ftl"})
    fire("PostToolUse", stepIdx=2, toolCall={"name": "bash", "id": "tc-ftl"}, error="")
    st_mid = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertTrue(st_mid.get("call_tracking_v2"))

    post1 = fire("PostInvocation", invocationNum=1, modelOutput="Real final answer")
    fb_rows = [
        r
        for r in post1
        if r["event_type"] == "LLM_RESPONSE"
        and json.loads(str(r["attributes"])).get("source") == "hook"
    ]
    self.assertEqual(len(fb_rows), 1)
    self.assertEqual(json.loads(str(fb_rows[0]["attributes"])).get("call_index"), 1)
    self.assertEqual(
        json.loads(str(fb_rows[0]["content"])).get("content"), "Real final answer"
    )

  def test_rotated_session_start_preserves_live_prompt_and_call_maps_and_clears_stale_prefix_call_index(
      self,
  ) -> None:
    # (a) Replacement transcript repeating the already-emitted live USER_INPUT
    #     matching SessionStart.lastUserInput + new answer stays on inv-1 and
    #     updates the live reply cache.
    env_a = self._hook_env("rot_replace_live_prompt")
    tf_a1 = self.root / "rot_replace_1.jsonl"
    tf_a2 = self.root / "rot_replace_2.jsonl"
    tf_a1.write_text(
        json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Fix bug"})
        + "\n",
        encoding="utf-8",
    )
    conv_a = "conv-rot-replace-live"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_a,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_a1),
            "invocationNum": 0,
            "lastUserInput": "Fix bug",
        },
        env=env_a,
        enqueue_fn=lambda _c, _r: None,
    )
    tf_a2.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Fix bug"}),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Replacement live answer",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    ss_a: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_a,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_a2),
            "lastUserInput": "Fix bug",
        },
        env=env_a,
        enqueue_fn=lambda _c, r: ss_a.extend(r),
    )
    llms_a = [r for r in ss_a if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(llms_a), 1)
    self.assertEqual(llms_a[0]["invocation_id"], f"{conv_a}:inv-1")
    st_a = json.loads(self._state_file(env_a).read_text(encoding="utf-8"))
    self.assertEqual(st_a["last_assistant_text"], "Replacement live answer")

    # (b) Rotated unrelated backlog while preserve_live_turn=True MUST NOT wipe
    #     pending_llm_call_indices or emitted_planner_call_indices of inv-1.
    for with_user in (False, True):
      with self.subTest(rotated_unrelated_with_user=with_user):
        env_b = self._hook_env(f"rot_keep_calls_{with_user}")
        tf_b1 = self.root / f"rot_keep_{with_user}_1.jsonl"
        tf_b2 = self.root / f"rot_keep_{with_user}_2.jsonl"
        tf_b1.write_text(
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Live"})
            + "\n",
            encoding="utf-8",
        )
        conv_b = f"conv-rot-keep-calls-{with_user}"
        hook_entrypoint.handle_hook(
            "PreInvocation",
            {
                "conversationId": conv_b,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tf_b1),
                "invocationNum": 0,
                "lastUserInput": "Live",
            },
            env=env_b,
            enqueue_fn=lambda _c, _r: None,
        )
        hook_entrypoint.handle_hook(
            "PostInvocation",
            {
                "conversationId": conv_b,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tf_b1),
                "invocationNum": 0,
                "modelOutput": "Pending call 0",
            },
            env=env_b,
            enqueue_fn=lambda _c, _r: None,
        )
        steps_b2 = [
            json.dumps({
                "step_index": 10,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Unrelated backlog",
            })
        ]
        if with_user:
          steps_b2 = [
              json.dumps({"step_index": 9, "type": "USER_INPUT", "content": "Old"}),
              *steps_b2,
          ]
        tf_b2.write_text("\n".join(steps_b2) + "\n", encoding="utf-8")
        hook_entrypoint.handle_hook(
            "SessionStart",
            {
                "conversationId": conv_b,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tf_b2),
            },
            env=env_b,
            enqueue_fn=lambda _c, _r: None,
        )
        st_b = json.loads(self._state_file(env_b).read_text(encoding="utf-8"))
        self.assertTrue(st_b["turn_active"])
        self.assertEqual(st_b["pending_llm_call_indices"], [0])

    # (c) Idle rotated SessionStart with first_u > 0 MUST clear stale
    #     current_call_index and NOT stamp it onto prefix PLANNER_RESPONSE.
    env_c = self._hook_env("rot_prefix_clear_call_idx")
    tf_c1 = self.root / "rot_prefix_1.jsonl"
    tf_c2 = self.root / "rot_prefix_2.jsonl"
    tf_c1.write_text(
        json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Old"})
        + "\n",
        encoding="utf-8",
    )
    conv_c = "conv-rot-prefix-clear-ci"
    with state.locked_conversation_state(env_c["BQAA_STATE_DIR"], conv_c) as stc:
      stc["invocation_num"] = 1
      stc["max_invocation_num"] = 1
      stc["trace_id"] = "c" * 32
      stc["invocation_id"] = f"{conv_c}:inv-1"
      stc["invocation_span_id"] = "d" * 16
      stc["turn_active"] = False
      stc["current_call_index"] = 2
      stc["transcript_path"] = str(tf_c1)
      stc["transcript_path_hash"] = state.path_hash(str(tf_c1))
      stc["transcript_inode"] = os.lstat(tf_c1).st_ino
    tf_c2.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Rotated prefix ans",
            }),
            json.dumps({"step_index": 1, "type": "USER_INPUT", "content": "New"}),
        ])
        + "\n",
        encoding="utf-8",
    )
    ss_c: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_c,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_c2),
        },
        env=env_c,
        enqueue_fn=lambda _c, r: ss_c.extend(r),
    )
    llms_c = [r for r in ss_c if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(llms_c), 1)
    self.assertIsNone(json.loads(str(llms_c[0]["attributes"])).get("call_index"))

  def test_stop_retry_deterministic_id_final_output_backup_and_guarded_restore(
      self,
  ) -> None:
    # (a) Deterministic AGENT_RESPONSE & INVOCATION_COMPLETED event_ids on retry,
    #     AND Stop with newer finalModelOutput backs up finalModelOutput (not
    #     stale cached draft) when enqueue fails.
    env = self._hook_env("stop_retry_det_and_final")
    tfile = self.root / "stop_retry_det.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-stop-retry-det"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 0,
            "lastUserInput": "Hi",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 0,
            "modelOutput": "Earlier stale draft",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    first_stop_rows: list[dict[str, object]] = []

    def _fail_after_capture(_cfg: object, r: list[dict[str, object]]) -> None:
      first_stop_rows.extend(r)
      raise OSError("simulated partial spool failure")

    with self.assertRaises(OSError):
      hook_entrypoint.handle_hook(
          "Stop",
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              "executionNum": 1,
              "terminationReason": "COMPLETED",
              "fullyIdle": True,
              "finalModelOutput": "Newer authoritative final output",
          },
          env=env,
          enqueue_fn=_fail_after_capture,
      )
    st_fail = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertEqual(st_fail["last_assistant_text"], "")
    self.assertEqual(
        st_fail["stop_retry_replies"][f"{conv_id}:inv-1:exec-1"]["text"],
        "Newer authoritative final output",
    )

    retry_rows: list[dict[str, object]] = []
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
        enqueue_fn=lambda _c, r: retry_rows.extend(r),
    )
    ar1 = [r for r in first_stop_rows if r["event_type"] == "AGENT_RESPONSE"][0]
    ar2 = [r for r in retry_rows if r["event_type"] == "AGENT_RESPONSE"][0]
    ic1 = [r for r in first_stop_rows if r["event_type"] == "INVOCATION_COMPLETED"][0]
    ic2 = [r for r in retry_rows if r["event_type"] == "INVOCATION_COMPLETED"][0]
    self.assertEqual(ar1["event_id"], ar2["event_id"])
    self.assertEqual(ic1["event_id"], ic2["event_id"])
    self.assertEqual(
        json.loads(str(ar2["content"]))["response"],
        "Newer authoritative final output",
    )

    # (b) Concurrent SessionStart advancing to inv-2 before enqueue fails MUST
    #     NOT have Turn 1's reply written into inv-2 by _restore_stop_reply().
    env_c = self._hook_env("stop_restore_concurrent_inv2")
    tf_c = self.root / "stop_restore_conc.jsonl"
    tf_c.write_text("", encoding="utf-8")
    conv_c = "conv-stop-restore-conc"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_c,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_c),
            "invocationNum": 0,
            "lastUserInput": "Turn 1",
        },
        env=env_c,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_c,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_c),
            "invocationNum": 0,
            "modelOutput": "Turn 1 reply",
        },
        env=env_c,
        enqueue_fn=lambda _c, _r: None,
    )

    def _preseed_inv2_then_fail(_cfg: object, _r: list[dict[str, object]]) -> None:
      tf_c.write_text(
          json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Turn 2"})
          + "\n",
          encoding="utf-8",
      )
      hook_entrypoint.handle_hook(
          "SessionStart",
          {
              "conversationId": conv_c,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tf_c),
              "lastUserInput": "Turn 2",
          },
          env=env_c,
          enqueue_fn=lambda _c, _r: None,
      )
      raise OSError("enqueue failed after concurrent SessionStart")

    with self.assertRaises(OSError):
      hook_entrypoint.handle_hook(
          "Stop",
          {
              "conversationId": conv_c,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tf_c),
              "executionNum": 1,
              "terminationReason": "COMPLETED",
              "fullyIdle": True,
          },
          env=env_c,
          enqueue_fn=_preseed_inv2_then_fail,
      )
    st_c = json.loads(self._state_file(env_c).read_text(encoding="utf-8"))
    self.assertEqual(st_c["invocation_id"], f"{conv_c}:inv-2")
    self.assertEqual(st_c["last_assistant_text"], "")
    self.assertEqual(st_c["last_assistant_text_bytes"], 0)

    # Also test completed Turn 2 (turn_active=False, turn_preseeded=False, inv-2)
    # between Stop lock release and enqueue failure -> invocation_id == stop_inv_id
    # guard alone MUST still prevent restoring Turn 1's reply onto inv-2.
    env_c2 = self._hook_env("stop_restore_completed_inv2")
    conv_c2 = "conv-stop-restore-comp2"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_c2,
            "workspacePaths": [str(self.ws)],
            "invocationNum": 0,
            "lastUserInput": "Turn 1",
        },
        env=env_c2,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_c2,
            "workspacePaths": [str(self.ws)],
            "invocationNum": 0,
            "modelOutput": "Turn 1 reply",
        },
        env=env_c2,
        enqueue_fn=lambda _c, _r: None,
    )

    def _complete_inv2_then_fail(_cfg: object, _r: list[dict[str, object]]) -> None:
      hook_entrypoint.handle_hook(
          "PreInvocation",
          {
              "conversationId": conv_c2,
              "workspacePaths": [str(self.ws)],
              "invocationNum": 0,
              "lastUserInput": "Turn 2",
          },
          env=env_c2,
          enqueue_fn=lambda _c, _r: None,
      )
      hook_entrypoint.handle_hook(
          "Stop",
          {
              "conversationId": conv_c2,
              "workspacePaths": [str(self.ws)],
              "executionNum": 2,
              "terminationReason": "COMPLETED",
              "fullyIdle": True,
          },
          env=env_c2,
          enqueue_fn=lambda _c, _r: None,
      )
      raise OSError("enqueue failed after Turn 2 Stop")

    with self.assertRaises(OSError):
      hook_entrypoint.handle_hook(
          "Stop",
          {
              "conversationId": conv_c2,
              "workspacePaths": [str(self.ws)],
              "executionNum": 1,
              "terminationReason": "COMPLETED",
              "fullyIdle": True,
          },
          env=env_c2,
          enqueue_fn=_complete_inv2_then_fail,
      )
    st_c2 = json.loads(self._state_file(env_c2).read_text(encoding="utf-8"))
    self.assertEqual(st_c2["invocation_id"], f"{conv_c2}:inv-2")
    self.assertFalse(st_c2["turn_preseeded"])
    self.assertEqual(st_c2["last_assistant_text"], "")
    self.assertEqual(st_c2["last_assistant_text_bytes"], 0)

    # (c) Concurrent metadata_only tightening before restore MUST NOT be
    #     downgraded back to full or store plaintext reply text.
    env_p = self._hook_env("stop_restore_privacy_tighten")
    conv_p = "conv-stop-restore-privacy"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_p,
            "workspacePaths": [str(self.ws)],
            "invocationNum": 0,
            "lastUserInput": "Turn 1",
        },
        env=env_p,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_p,
            "workspacePaths": [str(self.ws)],
            "invocationNum": 0,
            "modelOutput": "Sensitive full reply",
        },
        env=env_p,
        enqueue_fn=lambda _c, _r: None,
    )

    def _tighten_privacy_then_fail(_cfg: object, _r: list[dict[str, object]]) -> None:
      with state.locked_conversation_state(
          env_p["BQAA_STATE_DIR"], conv_p, privacy_mode="metadata_only"
      ):
        pass
      raise OSError("enqueue failed after privacy tighten")

    with self.assertRaises(OSError):
      hook_entrypoint.handle_hook(
          "Stop",
          {
              "conversationId": conv_p,
              "workspacePaths": [str(self.ws)],
              "executionNum": 1,
              "terminationReason": "COMPLETED",
              "fullyIdle": True,
          },
          env=env_p,
          enqueue_fn=_tighten_privacy_then_fail,
      )
    st_p = json.loads(self._state_file(env_p).read_text(encoding="utf-8"))
    self.assertEqual(st_p["privacy_mode"], "metadata_only")
    self.assertEqual(st_p["last_assistant_text"], "")
    self.assertEqual(st_p["last_assistant_text_bytes"], 0)
    self.assertEqual(
        st_p["stop_retry_replies"].get(f"{conv_p}:inv-1:exec-1"),
        {"text": "", "bytes": len("Sensitive full reply"), "truncated": False},
    )

    # (d) If enqueue_fn succeeds and ONLY drainer_fn raises, _restore_stop_reply
    #     MUST NOT restore last_assistant_text.
    env_d = {**self._hook_env("stop_drainer_only_fail"), "BQAA_NO_SPAWN_DRAINER": "0"}
    conv_d = "conv-stop-drainer-fail"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_d,
            "workspacePaths": [str(self.ws)],
            "invocationNum": 0,
            "lastUserInput": "Hi",
        },
        env=env_d,
        enqueue_fn=lambda _c, _r: None,
        drainer_fn=lambda _c: None,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_d,
            "workspacePaths": [str(self.ws)],
            "invocationNum": 0,
            "modelOutput": "Already spooled reply",
        },
        env=env_d,
        enqueue_fn=lambda _c, _r: None,
        drainer_fn=lambda _c: None,
    )
    with self.assertRaises(RuntimeError):
      hook_entrypoint.handle_hook(
          "Stop",
          {
              "conversationId": conv_d,
              "workspacePaths": [str(self.ws)],
              "executionNum": 1,
              "terminationReason": "COMPLETED",
              "fullyIdle": True,
          },
          env=env_d,
          enqueue_fn=lambda _c, _r: None,
          drainer_fn=lambda _c: (_ for _ in ()).throw(RuntimeError("drainer fail")),
      )
    st_d = json.loads(self._state_file(env_d).read_text(encoding="utf-8"))
    self.assertEqual(st_d["last_assistant_text"], "")
    self.assertEqual(st_d["last_assistant_text_bytes"], 0)

    # (e) Multi-execution Stop on the same invocation_id MUST assign distinct
    #     AGENT_RESPONSE event_ids per executionNum while retries keep the same ID.
    env_e = self._hook_env("stop_multi_exec_agent_resp_id")
    conv_e = "conv-stop-multi-exec-ar"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_e,
            "workspacePaths": [str(self.ws)],
            "invocationNum": 0,
            "lastUserInput": "Multi-exec",
        },
        env=env_e,
        enqueue_fn=lambda _c, _r: None,
    )
    stop_e1: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_e,
            "workspacePaths": [str(self.ws)],
            "executionNum": 1,
            "continuationActive": True,
            "finalModelOutput": "Interim execution 1 output",
        },
        env=env_e,
        enqueue_fn=lambda _c, r: stop_e1.extend(r),
    )
    stop_e2: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_e,
            "workspacePaths": [str(self.ws)],
            "executionNum": 2,
            "fullyIdle": True,
            "finalModelOutput": "Final execution 2 output",
        },
        env=env_e,
        enqueue_fn=lambda _c, r: stop_e2.extend(r),
    )
    stop_e2_retry: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_e,
            "workspacePaths": [str(self.ws)],
            "executionNum": 2,
            "fullyIdle": True,
            "finalModelOutput": "Final execution 2 output",
        },
        env=env_e,
        enqueue_fn=lambda _c, r: stop_e2_retry.extend(r),
    )
    ar_e1 = [r for r in stop_e1 if r["event_type"] == "AGENT_RESPONSE"][0]
    ar_e2 = [r for r in stop_e2 if r["event_type"] == "AGENT_RESPONSE"][0]
    ar_e2_r = [r for r in stop_e2_retry if r["event_type"] == "AGENT_RESPONSE"][0]
    self.assertEqual(ar_e1["invocation_id"], ar_e2["invocation_id"])
    self.assertNotEqual(ar_e1["event_id"], ar_e2["event_id"])
    self.assertEqual(ar_e2["event_id"], ar_e2_r["event_id"])

  def test_fallback_id_upgrade_stability_delayed_retry_metadata_only_and_monotonic_bounds(
      self,
  ) -> None:
    # (a) Upgrade stability: Call 1 fallback keeps exact legacy event_id formula
    #     deterministic_event_id(conv, "LLM_RESPONSE", f"{inv_id}:call-1", "hook_fallback").
    env_a = self._hook_env("fb_upgrade_stable")
    conv_a = "conv-fb-upgrade-stable"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_a,
            "workspacePaths": [str(self.ws)],
            "invocationNum": 0,
            "lastUserInput": "Hi",
        },
        env=env_a,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_a,
            "workspacePaths": [str(self.ws)],
            "invocationNum": 1,
            "initialNumSteps": 5,
            "lastUserInput": "Hi",
        },
        env=env_a,
        enqueue_fn=lambda _c, _r: None,
    )
    # Also verify (d): weaker PostInvocation initialNumSteps=1 MUST NOT
    # overwrite stricter PreInvocation bound min=5!
    out_c1: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_a,
            "workspacePaths": [str(self.ws)],
            "invocationNum": 1,
            "initialNumSteps": 1,
            "modelOutput": "Call 1 output",
        },
        env=env_a,
        enqueue_fn=lambda _c, r: out_c1.extend(r),
    )
    fb_c1 = [r for r in out_c1 if r["event_type"] == "LLM_RESPONSE"][0]
    expected_id = schema.deterministic_event_id(
        conv_a, "LLM_RESPONSE", f"{conv_a}:inv-1:call-1", "hook_fallback"
    )
    self.assertEqual(fb_c1["event_id"], expected_id)
    st_a = json.loads(self._state_file(env_a).read_text(encoding="utf-8"))
    self.assertEqual(st_a["llm_call_bounds"]["1"]["min"], 5)

    # (b) Delayed identical Turn 1 Call 0 retry after Turn 2 starts MUST reuse
    #     Turn 1's invocation_id and event_id without polluting Turn 2.
    env_b = self._hook_env("fb_delayed_identical_retry")
    conv_b = "conv-fb-delayed-identical"

    def fire_b(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {"conversationId": conv_b, "workspacePaths": [str(self.ws)], **kw},
          env=env_b,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire_b("PreInvocation", invocationNum=0, lastUserInput="T1")
    t1_post = fire_b(
        "PostInvocation",
        invocationNum=0,
        modelOutput="Turn 1 draft",
        executionId="exec-1",
    )
    t1_fb = [r for r in t1_post if r["event_type"] == "LLM_RESPONSE"][0]
    fire_b("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
    fire_b("PreInvocation", invocationNum=0, lastUserInput="T2")
    delayed_retry = fire_b(
        "PostInvocation",
        invocationNum=0,
        modelOutput="Turn 1 draft",
        executionId="exec-1",
    )
    retry_fb = [r for r in delayed_retry if r["event_type"] == "LLM_RESPONSE"][0]
    self.assertEqual(retry_fb["invocation_id"], t1_fb["invocation_id"])
    self.assertEqual(retry_fb["event_id"], t1_fb["event_id"])
    st_b = json.loads(self._state_file(env_b).read_text(encoding="utf-8"))
    self.assertEqual(st_b["last_assistant_text"], "")
    self.assertEqual(st_b["pending_llm_call_indices"], [])

    # (c) Under metadata_only, fallback fingerprints MUST NOT hash raw unredacted
    #     model text (two different secrets of identical byte length produce the
    #     exact same fingerprint).
    fps: list[str] = []
    for idx, secret_text in enumerate(("SECRET_ALPHA_111", "SECRET_OMEGA_999")):
      env_m = self._hook_env(f"fb_meta_fp_{idx}", BQAA_PRIVACY_MODE="metadata_only")
      conv_m = f"conv-fb-meta-fp-{idx}"
      hook_entrypoint.handle_hook(
          "PreInvocation",
          {
              "conversationId": conv_m,
              "workspacePaths": [str(self.ws)],
              "invocationNum": 0,
              "lastUserInput": "Hi",
          },
          env=env_m,
          enqueue_fn=lambda _c, _r: None,
      )
      hook_entrypoint.handle_hook(
          "PostInvocation",
          {
              "conversationId": conv_m,
              "workspacePaths": [str(self.ws)],
              "invocationNum": 0,
              "modelOutput": secret_text,
          },
          env=env_m,
          enqueue_fn=lambda _c, _r: None,
      )
      st_m = json.loads(self._state_file(env_m).read_text(encoding="utf-8"))
      fps.append(st_m["recent_fallbacks"][-1]["f"])
    self.assertEqual(fps[0], fps[1])

    # (d) Without executionId/stepIdx, Turn 2 replying with identical text
    #     (full mode: "Done." -> "Done.") or identical byte length (metadata_only:
    #     "Done." -> "Sure!") MUST NOT cross-match Turn 1's recent_fallbacks;
    #     Turn 2 MUST emit its own LLM_RESPONSE and AGENT_RESPONSE on inv-2.
    for mode, t1_out, t2_out in (
        ("full", "Done.", "Done."),
        ("metadata_only", "Done.", "Sure!"),
    ):
      with self.subTest(no_disc_mode=mode):
        env_nd = self._hook_env(f"fb_no_disc_{mode}", BQAA_PRIVACY_MODE=mode)
        conv_nd = f"conv-fb-no-disc-{mode}"

        def fire_nd(ev: str, **kw: object) -> list[dict[str, object]]:
          out: list[dict[str, object]] = []
          hook_entrypoint.handle_hook(
              ev,
              {"conversationId": conv_nd, "workspacePaths": [str(self.ws)], **kw},
              env=env_nd,
              enqueue_fn=lambda _c, r: out.extend(r),
          )
          return out

        fire_nd("PreInvocation", invocationNum=0, lastUserInput="Turn 1")
        t1_r = fire_nd("PostInvocation", invocationNum=0, modelOutput=t1_out)
        t1_llm = [r for r in t1_r if r["event_type"] == "LLM_RESPONSE"][0]
        fire_nd("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
        fire_nd("PreInvocation", invocationNum=0, lastUserInput="Turn 2")
        t2_r = fire_nd("PostInvocation", invocationNum=0, modelOutput=t2_out)
        t2_llms = [r for r in t2_r if r["event_type"] == "LLM_RESPONSE"]
        self.assertEqual(len(t2_llms), 1)
        self.assertEqual(t2_llms[0]["invocation_id"], f"{conv_nd}:inv-2")
        self.assertNotEqual(t2_llms[0]["event_id"], t1_llm["event_id"])
        t2_stop = fire_nd(
            "Stop", executionNum=2, terminationReason="COMPLETED", fullyIdle=True
        )
        t2_ars = [r for r in t2_stop if r["event_type"] == "AGENT_RESPONSE"]
        self.assertEqual(len(t2_ars), 1)
        self.assertEqual(t2_ars[0]["invocation_id"], f"{conv_nd}:inv-2")

    # (e) Delayed Call 0 retry carrying stepIdx (no executionId) STILL routes
    #     cleanly back to Turn 1's invocation_id and event_id.
    env_si = self._hook_env("fb_delayed_step_idx")
    conv_si = "conv-fb-delayed-step-idx"

    def fire_si(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {"conversationId": conv_si, "workspacePaths": [str(self.ws)], **kw},
          env=env_si,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire_si("PreInvocation", invocationNum=0, lastUserInput="T1")
    t1_si = [
        r
        for r in fire_si(
            "PostInvocation", invocationNum=0, stepIdx=1, modelOutput="Done."
        )
        if r["event_type"] == "LLM_RESPONSE"
    ][0]
    fire_si("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
    fire_si("PreInvocation", invocationNum=0, lastUserInput="T2")
    retry_si = [
        r
        for r in fire_si(
            "PostInvocation", invocationNum=0, stepIdx=1, modelOutput="Done."
        )
        if r["event_type"] == "LLM_RESPONSE"
    ][0]
    self.assertEqual(retry_si["invocation_id"], t1_si["invocation_id"])
    self.assertEqual(retry_si["event_id"], t1_si["event_id"])

  def test_delayed_prior_turn_post_invocation_retry_preserves_active_turn_bounds_and_call_index(
      self,
  ) -> None:
    env = self._hook_env("delayed_retry_preserves_bounds")
    tfile = self.root / "delayed_retry_preserves_bounds.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-delayed-retry-bounds"

    def fire(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **kw,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    # Turn 1 completes with a Call 0 fallback at stepIdx=1.
    fire("PreInvocation", invocationNum=0, lastUserInput="Turn 1")
    t1_post = fire(
        "PostInvocation", invocationNum=0, stepIdx=1, modelOutput="Done."
    )
    t1_fb = [r for r in t1_post if r["event_type"] == "LLM_RESPONSE"][0]
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    # Turn 2 advances to Call 1 with strict bounds {'0': {'min': 5}, '1': {'min': 7}}.
    fire(
        "PreInvocation",
        invocationNum=0,
        initialNumSteps=5,
        lastUserInput="Turn 2",
    )
    fire("PostInvocation", invocationNum=0, modelOutput="Call 0 reply.")
    fire(
        "PreInvocation",
        invocationNum=1,
        initialNumSteps=7,
        lastUserInput="Turn 2",
    )

    # Delayed Turn 1 Call 0 retry arrives during active Turn 2 Call 1.
    delayed = fire(
        "PostInvocation", invocationNum=0, stepIdx=1, modelOutput="Done."
    )
    delayed_llms = [r for r in delayed if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(delayed_llms), 1)
    self.assertEqual(delayed_llms[0]["invocation_id"], t1_fb["invocation_id"])
    self.assertEqual(delayed_llms[0]["event_id"], t1_fb["event_id"])

    # Active Turn 2 state MUST remain completely uncorrupted.
    st_mid = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertEqual(st_mid["current_call_index"], 1)
    self.assertEqual(st_mid["llm_call_bounds"], {"0": {"min": 5}, "1": {"min": 7}})
    self.assertEqual(st_mid["pending_llm_call_indices"], [0])
    self.assertEqual(st_mid["last_assistant_text"], "Call 0 reply.")

    # When Turn 2's step 5 flushes at Stop, it MUST still emit call_index=0.
    tfile.write_text(
        "\n".join([
            json.dumps({"step_index": 4, "type": "USER_INPUT", "content": "Turn 2"}),
            json.dumps({
                "step_index": 5,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Call 0 reply.",
                "tool_calls": [{"name": "bash", "id": "tc-t2-5"}],
            }),
            json.dumps({"step_index": 6, "type": "RUN_COMMAND", "content": "ok"}),
            json.dumps({
                "step_index": 7,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Call 1 reply.",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    stop_t2 = fire(
        "Stop", executionNum=2, terminationReason="COMPLETED", fullyIdle=True
    )
    tx_pairs = [
        (
            json.loads(str(r["attributes"])).get("step_index"),
            json.loads(str(r["attributes"])).get("call_index"),
        )
        for r in stop_t2
        if r["event_type"] == "LLM_RESPONSE"
    ]
    self.assertEqual(tx_pairs, [(5, 0), (7, 1)])

  def test_delayed_post_stop_retry_preserves_pending_calls_and_turn_inactive(
      self,
  ) -> None:
    env = self._hook_env("delayed_post_stop_retry")
    tfile = self.root / "delayed_post_stop_retry.jsonl"
    tfile.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "T1"}),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Call 0 ans.",
                "tool_calls": [{"name": "bash", "id": "tc-dps-1"}],
            }),
            json.dumps({"step_index": 2, "type": "RUN_COMMAND", "content": "ok"}),
        ])
        + "\n",
        encoding="utf-8",
    )
    conv_id = "conv-delayed-post-stop"

    def fire(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **kw,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire("PreInvocation", invocationNum=0, initialNumSteps=1, lastUserInput="T1")
    fire("PostInvocation", invocationNum=0, modelOutput="Call 0 ans.")
    fire("PreInvocation", invocationNum=1, initialNumSteps=3, lastUserInput="T1")
    p1 = fire(
        "PostInvocation", invocationNum=1, stepIdx=3, modelOutput="Call 1 pending."
    )
    p1_fb = [r for r in p1 if r["event_type"] == "LLM_RESPONSE"][0]
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    # Delayed post-Stop retry of already-emitted Call 0 (stepIdx=1) MUST NOT
    # wipe pending=[1], set turn_active=True, or emit a duplicate fallback.
    retry_c0 = fire(
        "PostInvocation", invocationNum=0, stepIdx=1, modelOutput="Call 0 ans."
    )
    self.assertEqual([r for r in retry_c0 if r["event_type"] == "LLM_RESPONSE"], [])
    st_after_c0 = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertFalse(st_after_c0["turn_active"])
    self.assertEqual(st_after_c0["pending_llm_call_indices"], [1])
    self.assertEqual(st_after_c0["llm_call_bounds"]["1"]["min"], 3)

    # Delayed post-Stop retry of pending Call 1 (matching recent_fallbacks)
    # re-emits idempotently with same event_id and still preserves pending=[1].
    retry_c1 = fire(
        "PostInvocation", invocationNum=1, stepIdx=3, modelOutput="Call 1 pending."
    )
    retry_c1_llms = [r for r in retry_c1 if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(retry_c1_llms), 1)
    self.assertEqual(retry_c1_llms[0]["event_id"], p1_fb["event_id"])
    st_after_c1 = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertFalse(st_after_c1["turn_active"])
    self.assertEqual(st_after_c1["pending_llm_call_indices"], [1])

    # Turn 1's late step 3 arrives at SessionStart -> MUST emit call_index=1.
    with tfile.open("a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({
              "step_index": 3,
              "type": "PLANNER_RESPONSE",
              "status": "DONE",
              "content": "Call 1 pending.",
          })
          + "\n"
      )
    ss_rows = fire("SessionStart")
    ss_llms = [r for r in ss_rows if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(ss_llms), 1)
    self.assertEqual(json.loads(str(ss_llms[0]["attributes"])).get("call_index"), 1)

  def test_record_llm_call_bound_rejects_exact_step_below_min_and_stop_execution_num_parse(
      self,
  ) -> None:
    bounds: dict[str, dict[str, int]] = {}
    hook_entrypoint._record_llm_call_bound(bounds, 0, min_step=5)
    hook_entrypoint._record_llm_call_bound(bounds, 0, exact_step=1)
    self.assertEqual(bounds, {"0": {"min": 5}})
    self.assertEqual(
        hook_entrypoint._call_step_interval(
            0, hook_entrypoint._extract_bounds_map({"llm_call_bounds": bounds})
        ),
        (5, None),
    )
    hook_entrypoint._record_llm_call_bound(bounds, 0, exact_step=5)
    self.assertEqual(bounds, {"0": {"min": 5, "exact": 5}})
    hook_entrypoint._record_llm_call_bound(bounds, 0, exact_step=7)
    self.assertEqual(bounds, {"0": {"min": 7, "exact": 7}})

    # Raising min_step above an earlier exact_step MUST clear stale exact.
    bounds_raise: dict[str, dict[str, int]] = {}
    hook_entrypoint._record_llm_call_bound(bounds_raise, 0, exact_step=3)
    hook_entrypoint._record_llm_call_bound(bounds_raise, 0, min_step=5)
    self.assertEqual(bounds_raise, {"0": {"min": 5}})
    self.assertEqual(
        hook_entrypoint._call_step_interval(
            0,
            hook_entrypoint._extract_bounds_map({"llm_call_bounds": bounds_raise}),
        ),
        (5, None),
    )
    # Lower or equal min_step MUST preserve existing exact_step.
    bounds_keep: dict[str, dict[str, int]] = {}
    hook_entrypoint._record_llm_call_bound(bounds_keep, 0, exact_step=3)
    hook_entrypoint._record_llm_call_bound(bounds_keep, 0, min_step=3)
    self.assertEqual(bounds_keep, {"0": {"min": 3, "exact": 3}})

    # _safe_nonneg_int rejects booleans, floats (inf/nan/fractional), and negatives.
    for bad_val in (
        float("inf"),
        float("-inf"),
        float("nan"),
        1.9,
        2.0,
        True,
        False,
        -1,
        "abc",
        None,
    ):
      with self.subTest(safe_nonneg_bad=bad_val):
        self.assertEqual(hook_entrypoint._safe_nonneg_int(bad_val), 0)
        self.assertEqual(hook_entrypoint._safe_nonneg_int(bad_val, 7), 7)
    self.assertEqual(hook_entrypoint._safe_nonneg_int(0, 7), 0)
    self.assertEqual(hook_entrypoint._safe_nonneg_int(2, 7), 2)
    self.assertEqual(hook_entrypoint._safe_nonneg_int("2", 7), 2)

    # Non-integer / float / boolean / negative executionNum on Stop degrades safely to 0.
    for idx, bad_exec in enumerate(
        ("abc", True, -5, None, float("inf"), float("nan"), 1.9)
    ):
      with self.subTest(bad_exec=bad_exec):
        env = self._hook_env(f"stop_bad_exec_{idx}")
        out: list[dict[str, object]] = []
        hook_entrypoint.handle_hook(
            "Stop",
            {
                "conversationId": f"conv-bad-exec-{idx}",
                "workspacePaths": [str(self.ws)],
                "executionNum": bad_exec,
                "terminationReason": "COMPLETED",
                "fullyIdle": True,
                "finalModelOutput": "ok",
            },
            env=env,
            enqueue_fn=lambda _c, r: out.extend(r),
        )
        completed = [r for r in out if r["event_type"] == "INVOCATION_COMPLETED"]
        self.assertEqual(len(completed), 1)
        self.assertEqual(
            json.loads(str(completed[0]["content"])).get("execution_num"), 0
        )

  def test_post_stop_missing_preinv_identical_or_same_length_reply_starts_fresh_turn(
      self,
  ) -> None:
    # Without stepIdx/executionId, a Turn 2 PostInvocation missing PreInvocation
    # whose reply matches Turn 1's text (full) or byte length (metadata_only)
    # MUST NOT be swallowed as a stopped-turn retry: it tails Turn 2's
    # transcript, sets turn_active=True, updates reply text, and emits under
    # a fresh Turn 2 invocation/event_id.
    for mode, t1_out, t2_out in (
        ("full", "Done.", "Done."),
        ("metadata_only", "Done.", "Sure!"),
    ):
      for turn2_flushed in (False, True):
        with self.subTest(mode=mode, turn2_flushed=turn2_flushed):
          env = self._hook_env(
              f"post_stop_nodisc_{mode}_{turn2_flushed}",
              BQAA_PRIVACY_MODE=mode,
          )
          tfile = self.root / f"post_stop_nodisc_{mode}_{turn2_flushed}.jsonl"
          tfile.write_text("", encoding="utf-8")
          conv_id = f"conv-ps-nodisc-{mode}-{turn2_flushed}"

          def fire(ev: str, **kw: object) -> list[dict[str, object]]:
            out: list[dict[str, object]] = []
            hook_entrypoint.handle_hook(
                ev,
                {
                    "conversationId": conv_id,
                    "workspacePaths": [str(self.ws)],
                    "transcriptPath": str(tfile),
                    **kw,
                },
                env=env,
                enqueue_fn=lambda _c, r: out.extend(r),
            )
            return out

          fire("PreInvocation", invocationNum=0, lastUserInput="Turn 1")
          t1_post = fire("PostInvocation", invocationNum=0, modelOutput=t1_out)
          t1_fb = [r for r in t1_post if r["event_type"] == "LLM_RESPONSE"][0]
          self.assertEqual(t1_fb["invocation_id"], f"{conv_id}:inv-1")
          fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

          if turn2_flushed:
            tfile.write_text(
                "\n".join([
                    json.dumps({
                        "step_index": 2,
                        "type": "USER_INPUT",
                        "content": "Turn 2",
                    }),
                    json.dumps({
                        "step_index": 3,
                        "type": "PLANNER_RESPONSE",
                        "status": "DONE",
                        "content": t2_out,
                    }),
                ])
                + "\n",
                encoding="utf-8",
            )

          t2_post = fire("PostInvocation", invocationNum=0, modelOutput=t2_out)
          t2_llms = [r for r in t2_post if r["event_type"] == "LLM_RESPONSE"]
          self.assertEqual(len(t2_llms), 1)
          self.assertEqual(t2_llms[0]["invocation_id"], f"{conv_id}:inv-2")
          self.assertNotEqual(t2_llms[0]["event_id"], t1_fb["event_id"])
          st_t2 = json.loads(self._state_file(env).read_text(encoding="utf-8"))
          self.assertTrue(st_t2["turn_active"])
          self.assertEqual(st_t2["invocation_id"], f"{conv_id}:inv-2")
          if mode == "full":
            self.assertEqual(st_t2["last_assistant_text"], t2_out)
          else:
            self.assertEqual(st_t2["last_assistant_text"], "")
            self.assertEqual(
                st_t2["last_assistant_text_bytes"],
                len(t2_out.encode("utf-8")),
            )
          if turn2_flushed:
            t2_umrs = [
                r for r in t2_post if r["event_type"] == "USER_MESSAGE_RECEIVED"
            ]
            self.assertEqual(len(t2_umrs), 1)
            self.assertEqual(t2_umrs[0]["invocation_id"], f"{conv_id}:inv-2")
            t2_attrs = json.loads(str(t2_llms[0]["attributes"]))
            self.assertEqual(t2_attrs.get("step_index"), 3)
            self.assertNotEqual(t2_attrs.get("source"), "hook")
          else:
            t2_attrs = json.loads(str(t2_llms[0]["attributes"]))
            self.assertEqual(t2_attrs.get("source"), "hook")
            t2_stop = fire(
                "Stop", executionNum=2, terminationReason="COMPLETED", fullyIdle=True
            )
            t2_ars = [r for r in t2_stop if r["event_type"] == "AGENT_RESPONSE"]
            self.assertEqual(len(t2_ars), 1)
            self.assertEqual(t2_ars[0]["invocation_id"], f"{conv_id}:inv-2")

    # Positive control: with executionId present, a post-Stop retry of Turn 1
    # STILL routes as a stopped-turn retry (same inv-1, same event_id, turn_active=False).
    env_exec = self._hook_env("post_stop_with_exec_id_retry")
    conv_exec = "conv-ps-exec-retry"

    def fire_exec(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {"conversationId": conv_exec, "workspacePaths": [str(self.ws)], **kw},
          env=env_exec,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire_exec("PreInvocation", invocationNum=0, lastUserInput="T1")
    t1_exec = [
        r
        for r in fire_exec(
            "PostInvocation",
            invocationNum=0,
            executionId="exec-1",
            modelOutput="Done.",
        )
        if r["event_type"] == "LLM_RESPONSE"
    ][0]
    fire_exec("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
    retry_exec = [
        r
        for r in fire_exec(
            "PostInvocation",
            invocationNum=0,
            executionId="exec-1",
            modelOutput="Done.",
        )
        if r["event_type"] == "LLM_RESPONSE"
    ]
    self.assertEqual(len(retry_exec), 1)
    self.assertEqual(retry_exec[0]["invocation_id"], f"{conv_exec}:inv-1")
    self.assertEqual(retry_exec[0]["event_id"], t1_exec["event_id"])
    st_exec = json.loads(self._state_file(env_exec).read_text(encoding="utf-8"))
    self.assertFalse(st_exec["turn_active"])
    self.assertEqual(st_exec["invocation_id"], f"{conv_exec}:inv-1")

  def test_resumed_stop_without_workspace_context_preserves_metadata_only_policy_across_retry(
      self,
  ) -> None:
    meta_ws = self.root / "meta_only_ws_stop_retry"
    (meta_ws / ".agents").mkdir(parents=True)
    (meta_ws / ".agents" / "bqaa.json").write_text(
        json.dumps({"privacy_mode": "metadata_only"}), encoding="utf-8"
    )
    for via_ttl_replay in (False, True):
      with self.subTest(via_ttl_replay=via_ttl_replay):
        env = self._hook_env(f"resumed_stop_no_ws_{via_ttl_replay}")
        # Global default is full (no BQAA_PRIVACY_MODE override).
        env.pop("BQAA_PRIVACY_MODE", None)
        conv_id = f"conv-resumed-stop-nows-{via_ttl_replay}"
        hook_entrypoint.handle_hook(
            "PreInvocation",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(meta_ws)],
                "invocationNum": 0,
                "lastUserInput": "Secret prompt",
            },
            env=env,
            enqueue_fn=lambda _c, _r: None,
        )
        hook_entrypoint.handle_hook(
            "PostInvocation",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(meta_ws)],
                "invocationNum": 0,
                "modelOutput": "Secret draft",
            },
            env=env,
            enqueue_fn=lambda _c, _r: None,
        )
        if via_ttl_replay:
          st_file = self._state_file(env)
          old_ts = time.time() - 7200
          os.utime(st_file, (old_ts, old_ts))
          lock_file = st_file.with_suffix(".lock")
          if lock_file.exists():
            os.utime(lock_file, (old_ts, old_ts))
          state.cleanup_stale_states(
              env["BQAA_STATE_DIR"], ttl_s=60, privacy_mode="full"
          )
          self.assertFalse(st_file.exists())

        # Resumed Stop carries conversationId and finalModelOutput, but NEITHER
        # workspacePaths NOR cwd, and enqueue fails.
        first_rows: list[dict[str, object]] = []

        def _capture_and_fail(_cfg: object, r: list[dict[str, object]]) -> None:
          first_rows.extend(r)
          raise OSError("spool write failed")

        with self.assertRaises(OSError):
          hook_entrypoint.handle_hook(
              "Stop",
              {
                  "conversationId": conv_id,
                  "executionNum": 1,
                  "terminationReason": "COMPLETED",
                  "fullyIdle": True,
                  "finalModelOutput": "Confidential workspace reply",
              },
              env=env,
              enqueue_fn=_capture_and_fail,
          )
        ar1 = [r for r in first_rows if r["event_type"] == "AGENT_RESPONSE"][0]
        ar1_content = json.loads(str(ar1["content"]))
        self.assertEqual(ar1_content.get("response", ""), "")
        self.assertNotIn("Confidential", str(ar1))

        st_after_fail = json.loads(self._state_file(env).read_text(encoding="utf-8"))
        self.assertEqual(st_after_fail["privacy_mode"], "metadata_only")
        self.assertEqual(st_after_fail["last_assistant_text"], "")
        self.assertEqual(
            st_after_fail["stop_retry_replies"].get(f"{conv_id}:inv-1:exec-1"),
            {
                "text": "",
                "bytes": len("Confidential workspace reply"),
                "truncated": False,
            },
        )

        # Retry Stop without finalModelOutput (still without workspacePaths/cwd)
        # MUST remain metadata_only and NEVER emit the full reply text.
        retry_rows: list[dict[str, object]] = []
        hook_entrypoint.handle_hook(
            "Stop",
            {
                "conversationId": conv_id,
                "executionNum": 1,
                "terminationReason": "COMPLETED",
                "fullyIdle": True,
            },
            env=env,
            enqueue_fn=lambda _c, r: retry_rows.extend(r),
        )
        ar2 = [r for r in retry_rows if r["event_type"] == "AGENT_RESPONSE"][0]
        ar2_content = json.loads(str(ar2["content"]))
        self.assertEqual(ar2_content.get("response", ""), "")
        self.assertEqual(
            ar2_content.get("response_bytes"), len("Confidential workspace reply")
        )
        self.assertNotIn("Confidential", str(ar2))

  def test_post_stop_replayed_completed_call_does_not_duplicate_and_new_turn_mints_fresh_invocation(
      self,
  ) -> None:
    # (a) Turn 1 completes cleanly (transcript flushed, pending=[] at Stop so
    #     Stop clears call maps). Delayed PostInvocation replays carrying either
    #     stepIdx OR executionId MUST NOT duplicate LLM_RESPONSE or reactivate
    #     the old turn.
    env_a = self._hook_env("post_stop_replay_completed_empty_pending")
    tf_a = self.root / "post_stop_replay_completed.jsonl"
    tf_a.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "T1"}),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "T1 flushed answer",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    conv_a = "conv-post-stop-replay-completed"

    def fire_a(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_a,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tf_a),
              **kw,
          },
          env=env_a,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire_a(
        "PreInvocation",
        invocationNum=0,
        initialNumSteps=1,
        executionId="exec-t1",
        lastUserInput="T1",
    )
    fire_a(
        "PostInvocation",
        invocationNum=0,
        stepIdx=1,
        executionId="exec-t1",
        modelOutput="T1 flushed answer",
    )
    fire_a("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    replay_step = fire_a(
        "PostInvocation",
        invocationNum=0,
        stepIdx=1,
        modelOutput="T1 flushed answer",
    )
    self.assertEqual([r for r in replay_step if r["event_type"] == "LLM_RESPONSE"], [])
    replay_exec = fire_a(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-t1",
        modelOutput="T1 flushed answer",
    )
    self.assertEqual([r for r in replay_exec if r["event_type"] == "LLM_RESPONSE"], [])
    st_a = json.loads(self._state_file(env_a).read_text(encoding="utf-8"))
    self.assertFalse(st_a["turn_active"])
    self.assertEqual(st_a["invocation_id"], f"{conv_a}:inv-1")

    # (b) Real Turn 2 missing PreInvocation MUST mint fresh inv-2 and trace_id
    #     so later calls and final AGENT_RESPONSE attach to Turn 2, not Turn 1.
    t1_trace_id = st_a["trace_id"]
    t2_post0 = fire_a(
        "PostInvocation",
        invocationNum=0,
        modelOutput="Turn 2 call 0",
    )
    t2_llm0 = [r for r in t2_post0 if r["event_type"] == "LLM_RESPONSE"][0]
    self.assertEqual(t2_llm0["invocation_id"], f"{conv_a}:inv-2")
    self.assertNotEqual(t2_llm0["trace_id"], t1_trace_id)
    t2_trace_id = t2_llm0["trace_id"]

    fire_a("PreInvocation", invocationNum=1, lastUserInput="T2")
    t2_post1 = fire_a(
        "PostInvocation",
        invocationNum=1,
        modelOutput="Turn 2 final answer",
    )
    t2_llm1 = [r for r in t2_post1 if r["event_type"] == "LLM_RESPONSE"][0]
    self.assertEqual(t2_llm1["invocation_id"], f"{conv_a}:inv-2")
    self.assertEqual(t2_llm1["trace_id"], t2_trace_id)

    t2_stop = fire_a(
        "Stop", executionNum=2, terminationReason="COMPLETED", fullyIdle=True
    )
    t2_ar = [r for r in t2_stop if r["event_type"] == "AGENT_RESPONSE"][0]
    t2_ic = [r for r in t2_stop if r["event_type"] == "INVOCATION_COMPLETED"][0]
    self.assertEqual(t2_ar["invocation_id"], f"{conv_a}:inv-2")
    self.assertEqual(t2_ar["trace_id"], t2_trace_id)
    self.assertEqual(t2_ic["invocation_id"], f"{conv_a}:inv-2")
    self.assertEqual(t2_ic["trace_id"], t2_trace_id)
    self.assertEqual(
        json.loads(str(t2_ar["content"]))["response"], "Turn 2 final answer"
    )

  def test_rotated_live_transcript_without_last_user_input_stays_on_live_invocation_and_keeps_stop_reply(
      self,
  ) -> None:
    for user_step_idx, planner_step_idx in ((0, 1), (5, 6)):
      with self.subTest(
          rotated_user_step=user_step_idx, rotated_planner_step=planner_step_idx
      ):
        env = self._hook_env(f"rot_live_no_lui_{user_step_idx}")
        tf1 = self.root / f"rot_live_no_lui_{user_step_idx}_1.jsonl"
        tf2 = self.root / f"rot_live_no_lui_{user_step_idx}_2.jsonl"
        tf1.write_text(
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Fix bug"})
            + "\n",
            encoding="utf-8",
        )
        conv_id = f"conv-rot-live-no-lui-{user_step_idx}"
        hook_entrypoint.handle_hook(
            "PreInvocation",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tf1),
                "invocationNum": 0,
                "lastUserInput": "Fix bug",
            },
            env=env,
            enqueue_fn=lambda _c, _r: None,
        )
        tf2.write_text(
            "\n".join([
                json.dumps({
                    "step_index": user_step_idx,
                    "type": "USER_INPUT",
                    "content": "Fix bug",
                }),
                json.dumps({
                    "step_index": planner_step_idx,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "content": "Answer in rotated transcript",
                }),
            ])
            + "\n",
            encoding="utf-8",
        )
        ss_rows: list[dict[str, object]] = []
        hook_entrypoint.handle_hook(
            "SessionStart",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tf2),
            },
            env=env,
            enqueue_fn=lambda _c, r: ss_rows.extend(r),
        )
        ss_llms = [r for r in ss_rows if r["event_type"] == "LLM_RESPONSE"]
        self.assertEqual(len(ss_llms), 1)
        self.assertEqual(ss_llms[0]["invocation_id"], f"{conv_id}:inv-1")
        self.assertEqual(
            [r for r in ss_rows if r["event_type"] == "USER_MESSAGE_RECEIVED"], []
        )

        # Later Stop without finalModelOutput MUST still emit the answer on inv-1.
        stop_rows: list[dict[str, object]] = []
        hook_entrypoint.handle_hook(
            "Stop",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tf2),
                "executionNum": 1,
                "terminationReason": "COMPLETED",
                "fullyIdle": True,
            },
            env=env,
            enqueue_fn=lambda _c, r: stop_rows.extend(r),
        )
        ars = [r for r in stop_rows if r["event_type"] == "AGENT_RESPONSE"]
        self.assertEqual(len(ars), 1)
        self.assertEqual(ars[0]["invocation_id"], f"{conv_id}:inv-1")
        self.assertEqual(
            json.loads(str(ars[0]["content"]))["response"],
            "Answer in rotated transcript",
        )

  def test_mid_tool_loop_upgrade_from_pre_v2_state_with_empty_call_maps_preserves_call1_fallback(
      self,
  ) -> None:
    env = self._hook_env("upgrade_mid_tool_loop_empty_maps")
    tfile = self.root / "upgrade_mid_tool_loop.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-upgrade-mid-tool-loop"
    st_dir = Path(env["BQAA_STATE_DIR"])
    st_dir.mkdir(parents=True, mode=0o700)
    st_path = st_dir / f"{state._state_prefix(conv_id)}.json"
    # Matches pre-upgrade v2 state mid tool loop (empty call maps, no call_tracking_v2).
    pre_upgrade_state = {
        "version": 2,
        "conversation_id": conv_id,
        "invocation_num": 1,
        "max_invocation_num": 1,
        "invocation_id": f"{conv_id}:inv-1",
        "trace_id": "a" * 32,
        "invocation_span_id": "b" * 16,
        "turn_active": True,
        "pre_inv_step_baseline": 0,
        "emitted_steps": [0, 1, 2],
        "emitted_planner_steps": [1],
        "pending_llm_call_indices": [],
        "llm_call_bounds": {},
        "emitted_planner_call_indices": [],
        "emitted_planner_step_calls": {},
    }
    st_path.write_text(json.dumps(pre_upgrade_state), encoding="utf-8")

    out: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 1,
            "modelOutput": "Real Call 1 answer after upgrade",
        },
        env=env,
        enqueue_fn=lambda _c, r: out.extend(r),
    )
    fbs = [
        r
        for r in out
        if r["event_type"] == "LLM_RESPONSE"
        and json.loads(str(r["attributes"])).get("source") == "hook"
    ]
    self.assertEqual(len(fbs), 1)
    self.assertEqual(json.loads(str(fbs[0]["attributes"])).get("call_index"), 1)
    self.assertEqual(
        json.loads(str(fbs[0]["content"])).get("content"),
        "Real Call 1 answer after upgrade",
    )

  def test_failed_stop_retry_reply_isolated_by_execution_num_against_cancelled_execution(
      self,
  ) -> None:
    env = self._hook_env("stop_retry_isolated_by_exec")
    conv_id = "conv-stop-retry-exec-iso"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "invocationNum": 0,
            "lastUserInput": "Run work",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "invocationNum": 0,
            "modelOutput": "Interim exec 1 reply",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )

    failed_exec1_rows: list[dict[str, object]] = []

    def _capture_and_fail(_cfg: object, r: list[dict[str, object]]) -> None:
      failed_exec1_rows.extend(r)
      raise OSError("spool fail exec 1")

    with self.assertRaises(OSError):
      hook_entrypoint.handle_hook(
          "Stop",
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "executionNum": 1,
              "continuationActive": True,
          },
          env=env,
          enqueue_fn=_capture_and_fail,
      )
    ar_exec1_first = [
        r for r in failed_exec1_rows if r["event_type"] == "AGENT_RESPONSE"
    ][0]

    # Cancelled execution 2 arrives without finalModelOutput: MUST NOT emit
    # exec 1's interim reply or clear exec 1's saved retry backup.
    exec2_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "executionNum": 2,
            "terminationReason": "CANCELLED_ERROR",
            "fullyIdle": True,
        },
        env=env,
        enqueue_fn=lambda _c, r: exec2_rows.extend(r),
    )
    self.assertEqual([r for r in exec2_rows if r["event_type"] == "AGENT_RESPONSE"], [])

    # Original execution 1 retries without finalModelOutput: MUST still recover
    # its saved reply with the exact same deterministic event_id.
    exec1_retry_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "executionNum": 1,
            "continuationActive": True,
        },
        env=env,
        enqueue_fn=lambda _c, r: exec1_retry_rows.extend(r),
    )
    ar_exec1_retry = [
        r for r in exec1_retry_rows if r["event_type"] == "AGENT_RESPONSE"
    ]
    self.assertEqual(len(ar_exec1_retry), 1)
    self.assertEqual(ar_exec1_retry[0]["event_id"], ar_exec1_first["event_id"])
    self.assertEqual(
        json.loads(str(ar_exec1_retry[0]["content"]))["response"],
        "Interim exec 1 reply",
    )

  def test_failed_model_stream_error_message_suppresses_spurious_ok_llm_response(
      self,
  ) -> None:
    for inv_num in (0, None):
      with self.subTest(invocation_num=inv_num):
        env = self._hook_env(f"failed_stream_err_{inv_num}")
        tfile = self.root / f"failed_stream_err_{inv_num}.jsonl"
        conv_id = f"conv-failed-stream-{inv_num}"
        pre_payload: dict[str, object] = {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "lastUserInput": "Explain",
        }
        if inv_num is not None:
          pre_payload["invocationNum"] = inv_num
          pre_payload["initialNumSteps"] = 1
        hook_entrypoint.handle_hook(
            "PreInvocation",
            pre_payload,
            env=env,
            enqueue_fn=lambda _c, _r: None,
        )
        tfile.write_text(
            "\n".join([
                json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Explain"}),
                json.dumps({
                    "step_index": 1,
                    "type": "ERROR_MESSAGE",
                    "error": "Model stream terminated unexpectedly",
                }),
            ])
            + "\n",
            encoding="utf-8",
        )
        post_payload: dict[str, object] = {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "modelOutput": "Partial streamed tokens before crash...",
        }
        if inv_num is not None:
          post_payload["invocationNum"] = inv_num
        out: list[dict[str, object]] = []
        hook_entrypoint.handle_hook(
            "PostInvocation",
            post_payload,
            env=env,
            enqueue_fn=lambda _c, r: out.extend(r),
        )
        self.assertEqual(len([r for r in out if r["event_type"] == "LLM_ERROR"]), 1)
        self.assertEqual([r for r in out if r["event_type"] == "LLM_RESPONSE"], [])

        # Retry of the same PostInvocation also MUST NOT emit a spurious OK LLM_RESPONSE.
        retry_out: list[dict[str, object]] = []
        hook_entrypoint.handle_hook(
            "PostInvocation",
            post_payload,
            env=env,
            enqueue_fn=lambda _c, r: retry_out.extend(r),
        )
        self.assertEqual([r for r in retry_out if r["event_type"] == "LLM_RESPONSE"], [])

    # Contrast: denied tool ERROR_MESSAGE (TOOL_COMPLETED) MUST NOT suppress a
    # legitimate PostInvocation LLM_RESPONSE fallback.
    env_d = self._hook_env("denied_tool_err_does_not_suppress_llm")
    tf_d = self.root / "denied_tool_err.jsonl"
    conv_d = "conv-denied-tool-err"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_d,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_d),
            "invocationNum": 0,
            "initialNumSteps": 1,
            "lastUserInput": "Run blocked command",
        },
        env=env_d,
        enqueue_fn=lambda _c, _r: None,
    )
    tf_d.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Run blocked command"}),
            json.dumps({
                "step_index": 1,
                "type": "ERROR_MESSAGE",
                "error": "Tool call denied by user policy",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    out_d: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_d,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_d),
            "invocationNum": 0,
            "modelOutput": "I cannot run that command.",
        },
        env=env_d,
        enqueue_fn=lambda _c, r: out_d.extend(r),
    )
    self.assertEqual(len([r for r in out_d if r["event_type"] == "TOOL_COMPLETED"]), 1)
    self.assertEqual(len([r for r in out_d if r["event_type"] == "LLM_RESPONSE"]), 1)

  def test_nested_subdir_cwd_stop_failure_and_retry_preserves_workspace_metadata_only(
      self,
  ) -> None:
    ws_root = self.root / "meta_ws_root"
    pkg_dir = ws_root / "packages" / "pkg_a"
    sibling_dir = self.root / "meta_ws_root_sibling"
    (ws_root / ".agents").mkdir(parents=True)
    pkg_dir.mkdir(parents=True)
    sibling_dir.mkdir(parents=True)
    (ws_root / ".agents" / "bqaa.json").write_text(
        json.dumps({"privacy_mode": "metadata_only"}), encoding="utf-8"
    )
    secret_reply = "Top secret nested workspace answer"
    for label, stop_cwd in (("child_subdir", pkg_dir), ("sibling_prefix", sibling_dir)):
      with self.subTest(cwd_case=label):
        env = self._hook_env(f"nested_cwd_meta_{label}")
        env.pop("BQAA_PRIVACY_MODE", None)
        conv_id = f"conv-nested-cwd-meta-{label}"
        hook_entrypoint.handle_hook(
            "PreInvocation",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(ws_root)],
                "invocationNum": 0,
                "lastUserInput": "Handle secret",
            },
            env=env,
            enqueue_fn=lambda _c, _r: None,
        )
        hook_entrypoint.handle_hook(
            "PostInvocation",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(ws_root)],
                "invocationNum": 0,
                "modelOutput": "Secret draft",
            },
            env=env,
            enqueue_fn=lambda _c, _r: None,
        )
        first_rows: list[dict[str, object]] = []

        def _capture_fail(_cfg: object, r: list[dict[str, object]]) -> None:
          first_rows.extend(r)
          raise OSError("temporary spool failure")

        # Stop runs from nested subdir (or sibling prefix) with no workspacePaths
        # and hits a temporary spool failure.
        with self.assertRaises(OSError):
          hook_entrypoint.handle_hook(
              "Stop",
              {
                  "conversationId": conv_id,
                  "cwd": str(stop_cwd),
                  "executionNum": 1,
                  "terminationReason": "COMPLETED",
                  "fullyIdle": True,
                  "finalModelOutput": secret_reply,
              },
              env=env,
              enqueue_fn=_capture_fail,
          )
        self.assertNotIn(secret_reply, json.dumps(first_rows))
        st_raw = self._state_file(env).read_text(encoding="utf-8")
        self.assertNotIn(secret_reply, st_raw)
        st_doc = json.loads(st_raw)
        self.assertEqual(st_doc["privacy_mode"], "metadata_only")
        self.assertEqual(st_doc["last_assistant_text"], "")
        self.assertEqual(
            st_doc["stop_retry_replies"].get(f"{conv_id}:inv-1:exec-1"),
            {"text": "", "bytes": len(secret_reply), "truncated": False},
        )

        # Later Stop retry without workspace fields MUST NOT emit reply text.
        delivered: list[dict[str, object]] = []
        hook_entrypoint.handle_hook(
            "Stop",
            {
                "conversationId": conv_id,
                "executionNum": 1,
                "terminationReason": "COMPLETED",
                "fullyIdle": True,
            },
            env=env,
            enqueue_fn=lambda _c, r: delivered.extend(r),
        )
        self.assertNotIn(secret_reply, json.dumps(delivered))
        ars = [r for r in delivered if r["event_type"] == "AGENT_RESPONSE"]
        self.assertEqual(len(ars), 1)
        ar_content = json.loads(str(ars[0]["content"]))
        self.assertEqual(ar_content.get("response", ""), "")
        self.assertEqual(ar_content.get("response_bytes"), len(secret_reply))

    # Also verify child cwd resolves against saved workspace root when policy
    # is tightened from full -> metadata_only mid-turn (stored_pm was full).
    ws_tight = self.root / "meta_ws_tighten_child"
    pkg_tight = ws_tight / "packages" / "pkg_b"
    (ws_tight / ".agents").mkdir(parents=True)
    pkg_tight.mkdir(parents=True)
    pol_tight = ws_tight / ".agents" / "bqaa.json"
    pol_tight.write_text(json.dumps({"privacy_mode": "full"}), encoding="utf-8")
    env_t = self._hook_env("nested_cwd_tighten_mid_turn")
    env_t.pop("BQAA_PRIVACY_MODE", None)
    conv_t = "conv-nested-cwd-tighten-mid"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_t,
            "workspacePaths": [str(ws_tight)],
            "invocationNum": 0,
            "lastUserInput": "Start full",
        },
        env=env_t,
        enqueue_fn=lambda _c, _r: None,
    )
    pol_tight.write_text(
        json.dumps({"privacy_mode": "metadata_only"}), encoding="utf-8"
    )
    tight_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_t,
            "cwd": str(pkg_tight),
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
            "finalModelOutput": secret_reply,
        },
        env=env_t,
        enqueue_fn=lambda _c, r: tight_rows.extend(r),
    )
    self.assertNotIn(secret_reply, json.dumps(tight_rows))
    st_t = json.loads(self._state_file(env_t).read_text(encoding="utf-8"))
    self.assertEqual(st_t["privacy_mode"], "metadata_only")

  def test_same_workspace_tightened_to_metadata_only_drops_paused_reply_on_sweep_and_resumed_stop(
      self,
  ) -> None:
    for via_sweep in (True, False):
      with self.subTest(via_sweep=via_sweep):
        ws = self.root / f"ws_tighten_policy_{via_sweep}"
        (ws / ".agents").mkdir(parents=True)
        policy_file = ws / ".agents" / "bqaa.json"
        policy_file.write_text(
            json.dumps({"privacy_mode": "full"}), encoding="utf-8"
        )
        env = self._hook_env(f"same_ws_tighten_{via_sweep}")
        env.pop("BQAA_PRIVACY_MODE", None)
        conv_paused = f"conv-paused-tighten-{via_sweep}"
        conv_sweeper = f"conv-sweeper-tighten-{via_sweep}"
        secret_reply = "Old full reply before policy tightening"

        hook_entrypoint.handle_hook(
            "PreInvocation",
            {
                "conversationId": conv_paused,
                "workspacePaths": [str(ws)],
                "invocationNum": 0,
                "lastUserInput": "Pause work",
            },
            env=env,
            enqueue_fn=lambda _c, _r: None,
        )
        hook_entrypoint.handle_hook(
            "PostInvocation",
            {
                "conversationId": conv_paused,
                "workspacePaths": [str(ws)],
                "invocationNum": 0,
                "modelOutput": secret_reply,
            },
            env=env,
            enqueue_fn=lambda _c, _r: None,
        )

        # Team switches this workspace to metadata_only while conv_paused is paused.
        policy_file.write_text(
            json.dumps({"privacy_mode": "metadata_only"}), encoding="utf-8"
        )
        if via_sweep:
          st_dir = Path(env["BQAA_STATE_DIR"])
          paused_prefix = state._state_prefix(conv_paused)
          paused_digest = paused_prefix[len("conv-") :]
          old_mtime = time.time() - (8 * 86_400)
          os.utime(st_dir / f"{paused_prefix}.json", (old_mtime, old_mtime))
          os.utime(st_dir / f"{paused_prefix}.lock", (old_mtime, old_mtime))

          # A second conversation in the SAME workspace runs Stop and sweeps stale state.
          hook_entrypoint.handle_hook(
              "Stop",
              {
                  "conversationId": conv_sweeper,
                  "workspacePaths": [str(ws)],
                  "executionNum": 1,
                  "terminationReason": "COMPLETED",
                  "fullyIdle": True,
              },
              env=env,
              enqueue_fn=lambda _c, _r: None,
          )
          replay_path = st_dir / f"replay-{paused_digest}.json"
          self.assertTrue(replay_path.exists())
          replay_raw = replay_path.read_text(encoding="utf-8")
          self.assertNotIn(secret_reply, replay_raw)
          replay_doc = json.loads(replay_raw)
          self.assertEqual(replay_doc.get("privacy_mode"), "metadata_only")
          self.assertNotIn("last_assistant_text", replay_doc)

        # Resumed Stop without workspace fields MUST NOT emit the old reply text.
        resumed_rows: list[dict[str, object]] = []
        hook_entrypoint.handle_hook(
            "Stop",
            {
                "conversationId": conv_paused,
                "executionNum": 1,
                "terminationReason": "COMPLETED",
                "fullyIdle": True,
            },
            env=env,
            enqueue_fn=lambda _c, r: resumed_rows.extend(r),
        )
        self.assertNotIn(secret_reply, json.dumps(resumed_rows))
        ars = [r for r in resumed_rows if r["event_type"] == "AGENT_RESPONSE"]
        self.assertEqual(len(ars), 1)
        ar_content = json.loads(str(ars[0]["content"]))
        self.assertEqual(ar_content.get("response", ""), "")
        self.assertEqual(ar_content.get("response_bytes"), len(secret_reply))

  def test_replayed_post_invocation_after_stop_without_discriminators_does_not_count_second_call(
      self,
  ) -> None:
    for flushed_at in ("PostInvocation", "Stop"):
      with self.subTest(flushed_at=flushed_at):
        env = self._hook_env(f"replayed_post_after_stop_{flushed_at}")
        tfile = self.root / f"replayed_post_after_stop_{flushed_at}.jsonl"
        tfile.write_text("", encoding="utf-8")
        conv_id = f"conv-replayed-post-stop-{flushed_at}"

        def fire(ev: str, **kw: object) -> list[dict[str, object]]:
          out: list[dict[str, object]] = []
          hook_entrypoint.handle_hook(
              ev,
              {
                  "conversationId": conv_id,
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tfile),
                  **kw,
              },
              env=env,
              enqueue_fn=lambda _c, r: out.extend(r),
          )
          return out

        fire("PreInvocation", invocationNum=0, initialNumSteps=1, lastUserInput="Hi")
        tx_lines = (
            "\n".join([
                json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Hi"}),
                json.dumps({
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "content": "Completed Turn 1 answer",
                }),
            ])
            + "\n"
        )
        if flushed_at == "PostInvocation":
          tfile.write_text(tx_lines, encoding="utf-8")
        fire("PostInvocation", invocationNum=0, modelOutput="Completed Turn 1 answer")
        if flushed_at == "Stop":
          tfile.write_text(tx_lines, encoding="utf-8")
        fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

        # Replayed PostInvocation without executionId or stepIdx MUST NOT
        # allocate inv-2 or emit a duplicate LLM_RESPONSE.
        replay = fire(
            "PostInvocation",
            invocationNum=0,
            modelOutput="Completed Turn 1 answer",
        )
        self.assertEqual([r for r in replay if r["event_type"] == "LLM_RESPONSE"], [])
        st = json.loads(self._state_file(env).read_text(encoding="utf-8"))
        self.assertEqual(st["invocation_id"], f"{conv_id}:inv-1")
        self.assertFalse(st["turn_active"])

  def test_rotation_between_prompt_and_planner_response_keeps_live_invocation_and_stop_reply(
      self,
  ) -> None:
    for with_post_step_idx in (True, False):
      with self.subTest(with_post_step_idx=with_post_step_idx):
        env = self._hook_env(f"rot_between_prompt_resp_{with_post_step_idx}")
        tf1 = self.root / f"rot_between_1_{with_post_step_idx}.jsonl"
        tf2 = self.root / f"rot_between_2_{with_post_step_idx}.jsonl"
        tf1.write_text(
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Solve it"})
            + "\n",
            encoding="utf-8",
        )
        conv_id = f"conv-rot-between-{with_post_step_idx}"
        hook_entrypoint.handle_hook(
            "PreInvocation",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tf1),
                "invocationNum": 0,
                "initialNumSteps": 1,
                "lastUserInput": "Solve it",
            },
            env=env,
            enqueue_fn=lambda _c, _r: None,
        )
        if with_post_step_idx:
          hook_entrypoint.handle_hook(
              "PostInvocation",
              {
                  "conversationId": conv_id,
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tf1),
                  "invocationNum": 0,
                  "stepIdx": 1,
                  "modelOutput": "Interim draft",
              },
              env=env,
              enqueue_fn=lambda _c, _r: None,
          )
        # Transcript rotates between prompt and planner response (no repeated USER_INPUT).
        tf2.write_text(
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Final answer after rotation",
            })
            + "\n",
            encoding="utf-8",
        )
        ss_rows: list[dict[str, object]] = []
        hook_entrypoint.handle_hook(
            "SessionStart",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tf2),
            },
            env=env,
            enqueue_fn=lambda _c, r: ss_rows.extend(r),
        )
        ss_llms = [r for r in ss_rows if r["event_type"] == "LLM_RESPONSE"]
        self.assertEqual(len(ss_llms), 1)
        self.assertEqual(ss_llms[0]["invocation_id"], f"{conv_id}:inv-1")
        if with_post_step_idx:
          self.assertEqual(
              json.loads(str(ss_llms[0]["attributes"])).get("call_index"), 0
          )

        stop_rows: list[dict[str, object]] = []
        hook_entrypoint.handle_hook(
            "Stop",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tf2),
                "executionNum": 1,
                "terminationReason": "COMPLETED",
                "fullyIdle": True,
            },
            env=env,
            enqueue_fn=lambda _c, r: stop_rows.extend(r),
        )
        ars = [r for r in stop_rows if r["event_type"] == "AGENT_RESPONSE"]
        self.assertEqual(len(ars), 1)
        self.assertEqual(ars[0]["invocation_id"], f"{conv_id}:inv-1")
        self.assertEqual(
            json.loads(str(ars[0]["content"]))["response"],
            "Final answer after rotation",
        )

  def test_initially_empty_replacement_transcript_clears_stopped_call_index_before_next_file(
      self,
  ) -> None:
    env = self._hook_env("empty_rot_clears_call_index")
    tf1 = self.root / "empty_rot_1.jsonl"
    tf2 = self.root / "empty_rot_2.jsonl"
    tf1.write_text(
        json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Old"}) + "\n",
        encoding="utf-8",
    )
    # Replacement file is initially empty on a distinct inode.
    tf2.write_text("", encoding="utf-8")
    conv_id = "conv-empty-rot-clear-ci"
    with state.locked_conversation_state(env["BQAA_STATE_DIR"], conv_id) as st_init:
      st_init["invocation_num"] = 1
      st_init["max_invocation_num"] = 1
      st_init["trace_id"] = "a" * 32
      st_init["invocation_id"] = f"{conv_id}:inv-1"
      st_init["invocation_span_id"] = "b" * 16
      st_init["turn_active"] = False
      st_init["current_call_index"] = 2
      st_init["transcript_path"] = str(tf1)
      st_init["transcript_path_hash"] = state.path_hash(str(tf1))
      st_init["transcript_inode"] = os.lstat(tf1).st_ino

    # First SessionStart sees the empty replacement file and records its inode.
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf2),
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    st_mid = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertIsNone(st_mid["current_call_index"])

    # Next SessionStart reads the first planner step from tf2: MUST NOT inherit
    # stale stopped call_index=2.
    tf2.write_text(
        json.dumps({
            "step_index": 0,
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "content": "Next file planner step",
        })
        + "\n",
        encoding="utf-8",
    )
    ss_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf2),
        },
        env=env,
        enqueue_fn=lambda _c, r: ss_rows.extend(r),
    )
    llms = [r for r in ss_rows if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(llms), 1)
    self.assertIsNone(json.loads(str(llms[0]["attributes"])).get("call_index"))

  def test_legacy_v1_state_upgrade_mid_tool_loop_does_not_swallow_call1_first_delivery(
      self,
  ) -> None:
    cases = (
        ("single_turn_baseline0", 0, [0, 1, 2], [1]),
        ("single_turn_baseline1", 1, [0, 1, 2], [1]),
        ("multi_turn_tool_after_call0", 3, [0, 1, 2, 3, 4], [1, 3]),
    )
    for label, baseline_val, emitted_s, emitted_p in cases:
      with self.subTest(case=label):
        env = self._hook_env(f"legacy_v1_mid_loop_{label}")
        tfile = self.root / f"legacy_v1_mid_loop_{label}.jsonl"
        tfile.write_text("", encoding="utf-8")
        conv_id = f"conv-legacy-v1-mid-{label}"
        st_dir = Path(env["BQAA_STATE_DIR"])
        st_dir.mkdir(parents=True, mode=0o700)
        st_path = st_dir / f"{state._state_prefix(conv_id)}.json"
        legacy_v1 = {
            "version": 1,
            "conversation_id": conv_id,
            "invocation_num": 1,
            "max_invocation_num": 1,
            "invocation_id": f"{conv_id}:inv-1",
            "trace_id": "a" * 32,
            "invocation_span_id": "b" * 16,
            "turn_active": True,
            "pre_inv_step_baseline": baseline_val,
            "emitted_steps": emitted_s,
            "emitted_planner_steps": emitted_p,
        }
        st_path.write_text(json.dumps(legacy_v1), encoding="utf-8")

        out: list[dict[str, object]] = []
        hook_entrypoint.handle_hook(
            "PostInvocation",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tfile),
                "invocationNum": 1,
                "modelOutput": "Call 1 first delivery",
            },
            env=env,
            enqueue_fn=lambda _c, r: out.extend(r),
        )
        fbs = [
            r
            for r in out
            if r["event_type"] == "LLM_RESPONSE"
            and json.loads(str(r["attributes"])).get("source") == "hook"
        ]
        self.assertEqual(len(fbs), 1)
        self.assertEqual(json.loads(str(fbs[0]["attributes"])).get("call_index"), 1)
        self.assertEqual(
            json.loads(str(fbs[0]["content"])).get("content"),
            "Call 1 first delivery",
        )

  def test_late_call0_error_message_with_explicit_call_index_does_not_suppress_call1_response(
      self,
  ) -> None:
    env = self._hook_env("late_call0_err_keeps_call1")
    tfile = self.root / "late_call0_err_keeps_call1.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-late-call0-err"

    def fire(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **kw,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire("PreInvocation", invocationNum=0, lastUserInput="Retry work")
    fire("PostInvocation", invocationNum=0, modelOutput="Call 0 partial")
    fire("PreInvocation", invocationNum=1, lastUserInput="Retry work")

    # Late Call 0 ERROR_MESSAGE with explicit call_index=0 flushes during Call 1.
    tfile.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Retry work"}),
            json.dumps({
                "step_index": 1,
                "type": "ERROR_MESSAGE",
                "call_index": 0,
                "error": "Call 0 stream error",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    out = fire("PostInvocation", invocationNum=1, modelOutput="Call 1 succeeded")
    errs = [r for r in out if r["event_type"] == "LLM_ERROR"]
    resps = [r for r in out if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(errs), 1)
    self.assertEqual(json.loads(str(errs[0]["attributes"])).get("call_index"), 0)
    self.assertEqual(len(resps), 1)
    self.assertEqual(json.loads(str(resps[0]["attributes"])).get("call_index"), 1)
    self.assertEqual(
        json.loads(str(resps[0]["content"])).get("content"), "Call 1 succeeded"
    )

  def test_global_project_prefix_subdir_inherits_root_metadata_only_and_opt_out(
      self,
  ) -> None:
    repo_root = self.root / "proj_prefix_repo"
    sub_dir = repo_root / "packages" / "sub"
    sub_dir.mkdir(parents=True)
    global_cfg = self.root / "global_proj_prefix.json"
    st_dir_a = self.root / "st_proj_prefix_meta"
    sp_dir_a = self.root / "sp_proj_prefix_meta"
    global_cfg.write_text(
        json.dumps({
            "defaults": {
                "enabled": False,
                "gcp_project": "demo-p",
                "state_dir": str(st_dir_a),
                "spool_dir": str(sp_dir_a),
            },
            "projects": {
                str(repo_root): {
                    "enabled": True,
                    "privacy_mode": "full",
                }
            },
        }),
        encoding="utf-8",
    )
    policy_path = repo_root / ".bqaa.json"
    policy_path.write_text(
        json.dumps({"privacy_mode": "metadata_only"}), encoding="utf-8"
    )
    env_a = {"BQAA_NO_SPAWN_DRAINER": "1"}
    conv_a = "conv-proj-prefix-meta"

    # (a) Root saves metadata_only; subsequent hook with workspacePaths=[sub_dir]
    #     matching global:project: prefix MUST NOT widen to full or overwrite root.
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_a,
            "workspacePaths": [str(repo_root)],
            "invocationNum": 0,
            "lastUserInput": "Secret",
        },
        env=env_a,
        config_path=str(global_cfg),
        enqueue_fn=lambda _c, _r: None,
    )
    rows_sub: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_a,
            "workspacePaths": [str(sub_dir)],
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
            "finalModelOutput": "Confidential project reply",
        },
        env=env_a,
        config_path=str(global_cfg),
        enqueue_fn=lambda _c, r: rows_sub.extend(r),
    )
    self.assertNotIn("Confidential project reply", json.dumps(rows_sub))
    st_a = json.loads(
        (st_dir_a / f"{state._state_prefix(conv_a)}.json").read_text(encoding="utf-8")
    )
    self.assertEqual(st_a["privacy_mode"], "metadata_only")
    self.assertEqual(st_a["workspace_root"], "")
    self.assertEqual(
        st_a["workspace_root_hash"],
        state.path_hash(os.path.realpath(str(repo_root))),
    )

    # (b) Root switches to enabled=false; subsequent hook with cwd=sub_dir
    #     matching global:project: prefix MUST propagate enabled=false and emit nothing.
    policy_path.write_text(json.dumps({"enabled": False}), encoding="utf-8")
    rows_optout: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_a,
            "cwd": str(sub_dir),
            "executionNum": 2,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
            "finalModelOutput": "Must not emit when root opted out",
        },
        env=env_a,
        config_path=str(global_cfg),
        enqueue_fn=lambda _c, r: rows_optout.extend(r),
    )
    self.assertEqual(rows_optout, [])

  def test_bare_cwd_in_unrelated_full_workspace_never_relaxes_paused_metadata_only_conversation(
      self,
  ) -> None:
    ws_restricted = self.root / "ws_restricted_owner"
    ws_other = self.root / "ws_other_full_policy"
    ws_restricted.mkdir(parents=True)
    ws_other.mkdir(parents=True)
    (ws_restricted / ".bqaa.json").write_text(
        json.dumps({"privacy_mode": "metadata_only"}), encoding="utf-8"
    )
    (ws_other / ".bqaa.json").write_text(
        json.dumps({"privacy_mode": "full"}), encoding="utf-8"
    )
    env = self._hook_env("bare_cwd_unrelated_full")
    env.pop("BQAA_PRIVACY_MODE", None)
    conv_id = "conv-bare-cwd-unrelated-full"
    secret = "Restricted workspace secret answer"

    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(ws_restricted)],
            "invocationNum": 0,
            "lastUserInput": "Handle restricted work",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(ws_restricted)],
            "invocationNum": 0,
            "modelOutput": "Restricted draft",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )

    out_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_id,
            "cwd": str(ws_other),
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
            "finalModelOutput": secret,
        },
        env=env,
        enqueue_fn=lambda _c, r: out_rows.extend(r),
    )
    self.assertNotIn(secret, json.dumps(out_rows))
    st_doc = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertEqual(st_doc["privacy_mode"], "metadata_only")
    self.assertEqual(st_doc["workspace_root"], "")
    self.assertEqual(
        st_doc["workspace_root_hash"],
        state.path_hash(os.path.realpath(str(ws_restricted))),
    )

  def test_legacy_v1_turn2_upgrade_ignores_prior_turn_planner_steps_when_checking_call1(
      self,
  ) -> None:
    # Turn 2 legacy v1 state: Turn 1 emitted step 1; Turn 2 (baseline=4) only
    # emitted Call 0 at step 5 (no tool step emitted yet). Call 1 MUST NOT count
    # Turn 1's step 1 as Call 0 proof and swallow Call 1's first delivery.
    env = self._hook_env("legacy_v1_turn2_prior_step_guard")
    tfile = self.root / "legacy_v1_turn2_prior_step.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-legacy-v1-t2-guard"
    st_dir = Path(env["BQAA_STATE_DIR"])
    st_dir.mkdir(parents=True, mode=0o700)
    st_path = st_dir / f"{state._state_prefix(conv_id)}.json"
    st_path.write_text(
        json.dumps({
            "version": 1,
            "conversation_id": conv_id,
            "invocation_num": 2,
            "max_invocation_num": 2,
            "invocation_id": f"{conv_id}:inv-2",
            "trace_id": "a" * 32,
            "invocation_span_id": "b" * 16,
            "turn_active": True,
            "pre_inv_step_baseline": 4,
            "emitted_steps": [0, 1, 4, 5],
            "emitted_planner_steps": [1, 5],
        }),
        encoding="utf-8",
    )
    out: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 1,
            "modelOutput": "Turn 2 Call 1 first delivery",
        },
        env=env,
        enqueue_fn=lambda _c, r: out.extend(r),
    )
    fbs = [
        r
        for r in out
        if r["event_type"] == "LLM_RESPONSE"
        and json.loads(str(r["attributes"])).get("source") == "hook"
    ]
    self.assertEqual(len(fbs), 1)
    self.assertEqual(json.loads(str(fbs[0]["attributes"])).get("call_index"), 1)

    # Contrast: when Turn 2 ALREADY emitted both Call 0 (step 5) and Call 1
    # (step 7), a replayed PostInvocation(1) still suppresses duplicate fallback.
    env_r = self._hook_env("legacy_v1_turn2_both_calls_emitted")
    conv_r = "conv-legacy-v1-t2-both"
    st_dir_r = Path(env_r["BQAA_STATE_DIR"])
    st_dir_r.mkdir(parents=True, mode=0o700)
    (st_dir_r / f"{state._state_prefix(conv_r)}.json").write_text(
        json.dumps({
            "version": 1,
            "conversation_id": conv_r,
            "invocation_num": 2,
            "max_invocation_num": 2,
            "invocation_id": f"{conv_r}:inv-2",
            "trace_id": "c" * 32,
            "invocation_span_id": "d" * 16,
            "turn_active": True,
            "pre_inv_step_baseline": 4,
            "emitted_steps": [0, 1, 4, 5, 6, 7],
            "emitted_planner_steps": [1, 5, 7],
        }),
        encoding="utf-8",
    )
    out_r: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_r,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 1,
            "modelOutput": "Already emitted Turn 2 Call 1",
        },
        env=env_r,
        enqueue_fn=lambda _c, r: out_r.extend(r),
    )
    self.assertEqual([r for r in out_r if r["event_type"] == "LLM_RESPONSE"], [])

  def test_rotation_between_prompt_and_planner_response_without_post_step_idx_stays_on_live_invocation(
      self,
  ) -> None:
    env = self._hook_env("rot_pending_no_step_idx")
    tf1 = self.root / "rot_pending_no_step_idx_1.jsonl"
    tf2 = self.root / "rot_pending_no_step_idx_2.jsonl"
    tf1.write_text(
        json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Solve it"})
        + "\n",
        encoding="utf-8",
    )
    conv_id = "conv-rot-pending-no-stepidx"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf1),
            "invocationNum": 0,
            "initialNumSteps": 1,
            "lastUserInput": "Solve it",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    # PostInvocation omits stepIdx, leaving Call 0 pending with min=1 and no exact.
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf1),
            "invocationNum": 0,
            "modelOutput": "Interim draft",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    tf2.write_text(
        json.dumps({
            "step_index": 1,
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "content": "Final answer after rotation",
        })
        + "\n",
        encoding="utf-8",
    )
    ss_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf2),
        },
        env=env,
        enqueue_fn=lambda _c, r: ss_rows.extend(r),
    )
    ss_llms = [r for r in ss_rows if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(ss_llms), 1)
    self.assertEqual(ss_llms[0]["invocation_id"], f"{conv_id}:inv-1")
    self.assertEqual(json.loads(str(ss_llms[0]["attributes"])).get("call_index"), 0)

    stop_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf2),
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env,
        enqueue_fn=lambda _c, r: stop_rows.extend(r),
    )
    ars = [r for r in stop_rows if r["event_type"] == "AGENT_RESPONSE"]
    self.assertEqual(len(ars), 1)
    self.assertEqual(ars[0]["invocation_id"], f"{conv_id}:inv-1")
    self.assertEqual(
        json.loads(str(ars[0]["content"]))["response"],
        "Final answer after rotation",
    )

  def test_metadata_only_consumed_replay_telemetry_distinguishes_same_length_new_turn_without_content_hashes(
      self,
  ) -> None:
    env = self._hook_env("meta_replay_telemetry", BQAA_PRIVACY_MODE="metadata_only")
    tfile = self.root / "meta_replay_telemetry.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-meta-replay-telemetry"

    def fire(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **kw,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire("PreInvocation", invocationNum=0, initialNumSteps=1, lastUserInput="T1")
    tfile.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "T1"}),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Done",
                "model": "gemini-2.5-flash",
                "input_tokens": 50,
                "output_tokens": 4,
                "tool_calls": [],
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire(
        "PostInvocation",
        invocationNum=0,
        modelName="gemini-2.5-flash",
        modelOutput="Done",
    )
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    st_raw = self._state_file(env).read_text(encoding="utf-8")
    st_doc = json.loads(st_raw)
    self.assertNotIn("Done", st_raw)
    self.assertEqual(
        st_doc["last_turn_completed_calls"],
        [{
            "c": 0,
            "f": "bytes:4:0",
            "o": "bytes:4:0",
            "m": "gemini-2.5-flash",
            "in": 50,
            "out": 4,
            "tc": 0,
            "p": 1,
        }],
    )

    # Real replay with matching model and token usage telemetry is suppressed.
    replay = fire(
        "PostInvocation",
        invocationNum=0,
        modelName="gemini-2.5-flash",
        modelOutput="Done",
        inputTokens=50,
        outputTokens=4,
    )
    self.assertEqual([r for r in replay if r["event_type"] == "LLM_RESPONSE"], [])

    # Turn 2 missing PreInvocation with same-length reply "Exit" and distinct
    # non-text telemetry (different model) is NOT swallowed -> mints inv-2.
    t2_rows = fire(
        "PostInvocation",
        invocationNum=0,
        modelName="gemini-2.5-pro",
        modelOutput="Exit",
    )
    t2_llms = [r for r in t2_rows if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(t2_llms), 1)
    self.assertEqual(t2_llms[0]["invocation_id"], f"{conv_id}:inv-2")

  def test_child_workspace_with_own_policy_preserves_ancestor_owner_root_across_multi_event_turn(
      self,
  ) -> None:
    repo_root = self.root / "ancestor_root_ws"
    sub_dir = repo_root / "packages" / "sub"
    sub_dir.mkdir(parents=True)
    root_pol = repo_root / ".bqaa.json"
    sub_pol = sub_dir / ".bqaa.json"
    root_pol.write_text(
        json.dumps({"privacy_mode": "metadata_only"}), encoding="utf-8"
    )
    sub_pol.write_text(
        json.dumps({"privacy_mode": "full", "tags": {"team": "sub"}}),
        encoding="utf-8",
    )
    env = self._hook_env("child_policy_keeps_ancestor_root")
    env.pop("BQAA_PRIVACY_MODE", None)
    conv_id = "conv-child-policy-keeps-anc"

    # Turn 1 establishes ancestor root with metadata_only.
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(repo_root)],
            "invocationNum": 0,
            "lastUserInput": "Turn 1",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(repo_root)],
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )

    # Turn 2 runs PreInvocation + PostInvocation + Stop all targeting sub_dir
    # (which has its own .bqaa.json). ALL events MUST remain metadata_only and
    # keep repo_root as workspace_root while child tags still apply.
    t2_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(sub_dir)],
            "invocationNum": 0,
            "lastUserInput": "Turn 2 secret prompt",
        },
        env=env,
        enqueue_fn=lambda _c, r: t2_rows.extend(r),
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(sub_dir)],
            "invocationNum": 0,
            "modelOutput": "Turn 2 secret answer",
        },
        env=env,
        enqueue_fn=lambda _c, r: t2_rows.extend(r),
    )
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(sub_dir)],
            "executionNum": 2,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
            "finalModelOutput": "Turn 2 secret final",
        },
        env=env,
        enqueue_fn=lambda _c, r: t2_rows.extend(r),
    )
    t2_dump = json.dumps(t2_rows)
    self.assertNotIn("Turn 2 secret", t2_dump)
    self.assertTrue(
        any(
            json.loads(str(r["attributes"])).get("tags", {}).get("team") == "sub"
            for r in t2_rows
        )
    )
    st_after = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertEqual(st_after["privacy_mode"], "metadata_only")
    self.assertEqual(st_after["workspace_root"], "")
    self.assertEqual(
        st_after["workspace_root_hash"],
        state.path_hash(os.path.realpath(str(repo_root))),
    )

    # Later root opt-out (enabled=false) MUST still disable sub_dir hooks.
    root_pol.write_text(json.dumps({"enabled": False}), encoding="utf-8")
    t3_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(sub_dir)],
            "executionNum": 3,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
            "finalModelOutput": "Must stay disabled",
        },
        env=env,
        enqueue_fn=lambda _c, r: t3_rows.extend(r),
    )
    self.assertEqual(t3_rows, [])

    # Child tightening from full root -> metadata_only still tightens state
    # while keeping root as owner.
    root_pol.write_text(json.dumps({"privacy_mode": "full"}), encoding="utf-8")
    sub_pol.write_text(
        json.dumps({"privacy_mode": "metadata_only", "tags": {"team": "sub"}}),
        encoding="utf-8",
    )
    env_t = self._hook_env("child_tightens_full_root")
    env_t.pop("BQAA_PRIVACY_MODE", None)
    conv_t = "conv-child-tightens-root"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_t,
            "workspacePaths": [str(repo_root)],
            "invocationNum": 0,
            "lastUserInput": "Root full",
        },
        env=env_t,
        enqueue_fn=lambda _c, _r: None,
    )
    tight_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_t,
            "workspacePaths": [str(sub_dir)],
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
            "finalModelOutput": "Child metadata_only secret",
        },
        env=env_t,
        enqueue_fn=lambda _c, r: tight_rows.extend(r),
    )
    self.assertNotIn("Child metadata_only secret", json.dumps(tight_rows))
    st_t = json.loads(self._state_file(env_t).read_text(encoding="utf-8"))
    self.assertEqual(st_t["privacy_mode"], "metadata_only")
    self.assertEqual(st_t["workspace_root"], "")
    self.assertEqual(
        st_t["workspace_root_hash"],
        state.path_hash(os.path.realpath(str(repo_root))),
    )

  def test_usage_metadata_prompt_token_count_normalizes_cached_tokens_for_consumed_replay(
      self,
  ) -> None:
    # Non-string truthy model/modelName MUST be ignored by _extract_call_telemetry.
    self.assertNotIn(
        "m",
        hook_entrypoint._extract_call_telemetry({"model": True, "modelName": 123}),
    )

    env = self._hook_env("usage_meta_cached_norm", BQAA_PRIVACY_MODE="metadata_only")
    tfile = self.root / "usage_meta_cached_norm.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-usage-meta-cached-norm"

    def fire(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **kw,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire("PreInvocation", invocationNum=0, initialNumSteps=1, lastUserInput="T1")
    tfile.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "T1"}),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Done",
                "model": "gemini-2.5-pro",
                "input_tokens": 100,
                "cache_read_tokens": 400,
                "output_tokens": 12,
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire("PostInvocation", invocationNum=0, modelName="gemini-2.5-pro", modelOutput="Done")
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    # Replayed PostInvocation with total promptTokenCount=500 (100 uncached +
    # 400 cached) MUST match the consumed call and MUST NOT allocate inv-2.
    replay = fire(
        "PostInvocation",
        invocationNum=0,
        modelName="gemini-2.5-pro",
        modelOutput="Done",
        usageMetadata={
            "promptTokenCount": 500,
            "cachedContentTokenCount": 400,
            "candidatesTokenCount": 12,
        },
    )
    self.assertEqual([r for r in replay if r["event_type"] == "LLM_RESPONSE"], [])
    st = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertEqual(st["invocation_id"], f"{conv_id}:inv-1")

  def test_nested_subproject_more_specific_global_project_rule_preserves_metadata_only_and_dry_run(
      self,
  ) -> None:
    repo_root = self.root / "monorepo_proj_rule"
    sub_dir = repo_root / "packages" / "subproj"
    sub_dir.mkdir(parents=True)
    for via_key in ("workspacePaths", "cwd"):
      with self.subTest(via=via_key):
        st_dir = self.root / f"st_subproj_{via_key}"
        sp_dir = self.root / f"sp_subproj_{via_key}"
        global_cfg = self.root / f"global_subproj_{via_key}.json"
        global_cfg.write_text(
            json.dumps({
                "defaults": {
                    "enabled": False,
                    "gcp_project": "demo-p",
                    "state_dir": str(st_dir),
                    "spool_dir": str(sp_dir),
                },
                "projects": {
                    str(repo_root): {
                        "enabled": True,
                        "privacy_mode": "full",
                        "dry_run": False,
                    },
                    str(sub_dir): {
                        "enabled": True,
                        "privacy_mode": "metadata_only",
                        "dry_run": True,
                    },
                },
            }),
            encoding="utf-8",
        )
        env = {"BQAA_NO_SPAWN_DRAINER": "1"}
        conv_id = f"conv-subproj-rule-{via_key}"
        hook_entrypoint.handle_hook(
            "PreInvocation",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(repo_root)],
                "invocationNum": 0,
                "lastUserInput": "Start at repo root",
            },
            env=env,
            config_path=str(global_cfg),
            enqueue_fn=lambda _c, _r: None,
        )
        seen_cfgs: list[object] = []
        seen_rows: list[dict[str, object]] = []
        stop_payload: dict[str, object] = {
            "conversationId": conv_id,
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
            "finalModelOutput": "Subproject secret answer",
        }
        if via_key == "workspacePaths":
          stop_payload["workspacePaths"] = [str(sub_dir)]
        else:
          stop_payload["cwd"] = str(sub_dir)
        hook_entrypoint.handle_hook(
            "Stop",
            stop_payload,
            env=env,
            config_path=str(global_cfg),
            enqueue_fn=lambda c, r: (seen_cfgs.append(c), seen_rows.extend(r)),
        )
        self.assertEqual(len(seen_cfgs), 1)
        self.assertEqual(getattr(seen_cfgs[0], "privacy_mode"), "metadata_only")
        self.assertTrue(getattr(seen_cfgs[0], "dry_run"))
        self.assertNotIn("Subproject secret answer", json.dumps(seen_rows))

  def test_upgrade_mid_turn_from_previous_build_empty_call_maps_suppresses_duplicate_replayed_post(
      self,
  ) -> None:
    env = self._hook_env("prev_build_empty_maps_replay")
    tfile = self.root / "prev_build_empty_maps_replay.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-prev-build-empty-maps"
    st_dir = Path(env["BQAA_STATE_DIR"])
    st_dir.mkdir(parents=True, mode=0o700)
    st_path = st_dir / f"{state._state_prefix(conv_id)}.json"
    # Real previous-build state shape: all empty call-map keys present,
    # call_tracking_v2 absent, Call 1 already emitted at step 3.
    st_path.write_text(
        json.dumps({
            "version": 2,
            "conversation_id": conv_id,
            "invocation_num": 1,
            "max_invocation_num": 1,
            "invocation_id": f"{conv_id}:inv-1",
            "trace_id": "a" * 32,
            "invocation_span_id": "b" * 16,
            "turn_active": True,
            "pre_inv_step_baseline": 3,
            "emitted_steps": [0, 1, 2, 3],
            "emitted_planner_steps": [1, 3],
            "pending_llm_call_indices": [],
            "llm_call_bounds": {},
            "emitted_planner_call_indices": [],
            "emitted_planner_step_calls": {},
        }),
        encoding="utf-8",
    )
    out: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 1,
            "modelOutput": "Already emitted Call 1",
        },
        env=env,
        enqueue_fn=lambda _c, r: out.extend(r),
    )
    self.assertEqual([r for r in out if r["event_type"] == "LLM_RESPONSE"], [])

  def test_swept_full_replay_checkpoint_rechecks_owner_root_on_disk_when_switched_to_metadata_only(
      self,
  ) -> None:
    ws = self.root / "swept_full_recheck_ws"
    ws.mkdir(parents=True)
    pol = ws / ".bqaa.json"
    pol.write_text(json.dumps({"privacy_mode": "full"}), encoding="utf-8")
    env = self._hook_env("swept_full_recheck_owner")
    env.pop("BQAA_PRIVACY_MODE", None)
    conv_id = "conv-swept-full-recheck"
    secret = "Paused reply before post-sweep policy tightening"

    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(ws)],
            "invocationNum": 0,
            "lastUserInput": "Pause",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(ws)],
            "invocationNum": 0,
            "modelOutput": secret,
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )

    # Sweep into .replay.json while workspace is still full (unrelated sweeper).
    st_dir = Path(env["BQAA_STATE_DIR"])
    prefix = state._state_prefix(conv_id)
    digest = prefix[len("conv-") :]
    old_mtime = time.time() - (8 * 86_400)
    os.utime(st_dir / f"{prefix}.json", (old_mtime, old_mtime))
    os.utime(st_dir / f"{prefix}.lock", (old_mtime, old_mtime))
    state.cleanup_stale_states(st_dir)
    replay_path = st_dir / f"replay-{digest}.json"
    self.assertTrue(replay_path.exists())
    replay_doc = json.loads(replay_path.read_text(encoding="utf-8"))
    self.assertEqual(replay_doc.get("workspace_root"), os.path.realpath(str(ws)))

    # Switch workspace to metadata_only AFTER sweep; resumed Stop without
    # workspace fields MUST re-check disk policy and strip the paused reply.
    pol.write_text(json.dumps({"privacy_mode": "metadata_only"}), encoding="utf-8")
    resumed: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_id,
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env,
        enqueue_fn=lambda _c, r: resumed.extend(r),
    )
    self.assertNotIn(secret, json.dumps(resumed))
    ars = [r for r in resumed if r["event_type"] == "AGENT_RESPONSE"]
    self.assertEqual(len(ars), 1)
    self.assertEqual(json.loads(str(ars[0]["content"])).get("response", ""), "")

    # Contrast: metadata_only replay checkpoint MUST NOT store plaintext workspace_root.
    env_m = self._hook_env("swept_meta_no_ws_path")
    env_m.pop("BQAA_PRIVACY_MODE", None)
    conv_m = "conv-swept-meta-no-path"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_m,
            "workspacePaths": [str(ws)],
            "invocationNum": 0,
            "lastUserInput": "Meta",
        },
        env=env_m,
        enqueue_fn=lambda _c, _r: None,
    )
    st_dir_m = Path(env_m["BQAA_STATE_DIR"])
    prefix_m = state._state_prefix(conv_m)
    digest_m = prefix_m[len("conv-") :]
    os.utime(st_dir_m / f"{prefix_m}.json", (old_mtime, old_mtime))
    os.utime(st_dir_m / f"{prefix_m}.lock", (old_mtime, old_mtime))
    state.cleanup_stale_states(st_dir_m)
    replay_m = json.loads(
        (st_dir_m / f"replay-{digest_m}.json").read_text(encoding="utf-8")
    )
    self.assertNotIn("workspace_root", replay_m)
    self.assertEqual(
        replay_m.get("workspace_root_hash"),
        state.path_hash(os.path.realpath(str(ws))),
    )

  def test_rotated_transcript_starting_at_pending_second_call_min_bound_stays_on_live_invocation(
      self,
  ) -> None:
    env = self._hook_env("rot_pending_call1_min_bound")
    tf1 = self.root / "rot_pending_call1_1.jsonl"
    tf2 = self.root / "rot_pending_call1_2.jsonl"
    tf1.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Run"}),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Calling tool",
                "tool_calls": [{"name": "bash", "id": "tc-rot-c1"}],
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    conv_id = "conv-rot-pending-call1-min"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf1),
            "invocationNum": 0,
            "initialNumSteps": 1,
            "lastUserInput": "Run",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    # Call 0 records exact stepIdx=1.
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf1),
            "invocationNum": 0,
            "stepIdx": 1,
            "modelOutput": "Calling tool",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    # Call 1 starts with initialNumSteps=3 (min=3) and PostInvocation(1) omits stepIdx.
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf1),
            "invocationNum": 1,
            "initialNumSteps": 3,
            "lastUserInput": "Run",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf1),
            "invocationNum": 1,
            "modelOutput": "Call 1 draft",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    # Replacement transcript starts right at Call 1's lower bound (step_index=3).
    tf2.write_text(
        json.dumps({
            "step_index": 3,
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "content": "Final rotated Call 1 answer",
        })
        + "\n",
        encoding="utf-8",
    )
    ss_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf2),
        },
        env=env,
        enqueue_fn=lambda _c, r: ss_rows.extend(r),
    )
    llms = [r for r in ss_rows if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(llms), 1)
    self.assertEqual(llms[0]["invocation_id"], f"{conv_id}:inv-1")
    self.assertEqual(json.loads(str(llms[0]["attributes"])).get("call_index"), 1)

    stop_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf2),
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env,
        enqueue_fn=lambda _c, r: stop_rows.extend(r),
    )
    ars = [r for r in stop_rows if r["event_type"] == "AGENT_RESPONSE"]
    self.assertEqual(len(ars), 1)
    self.assertEqual(ars[0]["invocation_id"], f"{conv_id}:inv-1")
    self.assertEqual(
        json.loads(str(ars[0]["content"]))["response"],
        "Final rotated Call 1 answer",
    )

  def test_late_planner_flush_after_stop_and_redelivered_post_invocation_stays_on_inv1(
      self,
  ) -> None:
    for mode, via_session_start in (
        ("full", False),
        ("full", True),
        ("metadata_only", True),
    ):
      with self.subTest(mode=mode, via_session_start=via_session_start):
        env = self._hook_env(
            f"late_planner_post_stop_{mode}_{via_session_start}",
            BQAA_PRIVACY_MODE=mode,
        )
        tfile = self.root / f"late_planner_post_stop_{mode}_{via_session_start}.jsonl"
        tfile.write_text(
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Hi"})
            + "\n",
            encoding="utf-8",
        )
        conv_id = f"conv-late-planner-ps-{mode}-{via_session_start}"

        def fire(ev: str, **kw: object) -> list[dict[str, object]]:
          out: list[dict[str, object]] = []
          hook_entrypoint.handle_hook(
              ev,
              {
                  "conversationId": conv_id,
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tfile),
                  **kw,
              },
              env=env,
              enqueue_fn=lambda _c, r: out.extend(r),
          )
          return out

        fire("PreInvocation", invocationNum=0, initialNumSteps=1, lastUserInput="Hi")
        fire("PostInvocation", invocationNum=0, modelOutput="Late answer")
        fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

        # Late Turn 1 planner flushes to transcript AFTER Stop.
        late_step: dict[str, object] = {
            "step_index": 1,
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "content": "Late answer",
        }
        if mode == "metadata_only":
          late_step["input_tokens"] = 40
          late_step["output_tokens"] = 5
        with tfile.open("a", encoding="utf-8") as fh:
          fh.write(json.dumps(late_step) + "\n")
        if via_session_start:
          ss_rows = fire("SessionStart")
          ss_llms = [r for r in ss_rows if r["event_type"] == "LLM_RESPONSE"]
          self.assertEqual(len(ss_llms), 1)
          self.assertEqual(ss_llms[0]["invocation_id"], f"{conv_id}:inv-1")

        # Identical PostInvocation redelivered without executionId or stepIdx
        # MUST NOT allocate phantom inv-2 or emit a duplicate hook fallback.
        redeliv_kw: dict[str, object] = {
            "invocationNum": 0,
            "modelOutput": "Late answer",
        }
        if mode == "metadata_only":
          redeliv_kw["inputTokens"] = 40
          redeliv_kw["outputTokens"] = 5
        redeliv = fire("PostInvocation", **redeliv_kw)
        redeliv_llms = [r for r in redeliv if r["event_type"] == "LLM_RESPONSE"]
        if via_session_start:
          self.assertEqual(redeliv_llms, [])
        else:
          self.assertEqual(len(redeliv_llms), 1)
          self.assertEqual(redeliv_llms[0]["invocation_id"], f"{conv_id}:inv-1")
          self.assertNotEqual(
              json.loads(str(redeliv_llms[0]["attributes"])).get("source"), "hook"
          )
        st = json.loads(self._state_file(env).read_text(encoding="utf-8"))
        self.assertEqual(st["invocation_id"], f"{conv_id}:inv-1")
        self.assertFalse(st["turn_active"])

  def test_metadata_only_same_byte_length_new_post_stop_call_is_not_dropped(
      self,
  ) -> None:
    env = self._hook_env("meta_same_len_up_go", BQAA_PRIVACY_MODE="metadata_only")
    tfile = self.root / "meta_same_len_up_go.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-meta-up-go"

    def fire(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **kw,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire("PreInvocation", invocationNum=0, initialNumSteps=1, lastUserInput="T1")
    tfile.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "T1"}),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "up",
                "model": "gemini-2.5-pro",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire("PostInvocation", invocationNum=0, modelName="gemini-2.5-pro", modelOutput="up")
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    # New post-Stop call "go" has identical byte length (2 bytes) and same model
    # under metadata_only -> MUST NOT be swallowed as a consumed replay.
    t2_post = fire(
        "PostInvocation", invocationNum=0, modelName="gemini-2.5-pro", modelOutput="go"
    )
    t2_llms = [r for r in t2_post if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(t2_llms), 1)
    self.assertEqual(t2_llms[0]["invocation_id"], f"{conv_id}:inv-2")
    t2_stop = fire(
        "Stop", executionNum=2, terminationReason="COMPLETED", fullyIdle=True
    )
    t2_ars = [r for r in t2_stop if r["event_type"] == "AGENT_RESPONSE"]
    self.assertEqual(len(t2_ars), 1)
    self.assertEqual(t2_ars[0]["invocation_id"], f"{conv_id}:inv-2")
    self.assertEqual(json.loads(str(t2_ars[0]["content"])).get("response_bytes"), 2)

  def test_identified_call_retry_keeps_deterministic_insert_id_across_policy_change_and_omitted_thinking(
      self,
  ) -> None:
    ws = self.root / "stable_insert_id_ws"
    ws.mkdir(parents=True)
    pol = ws / ".bqaa.json"
    pol.write_text(json.dumps({"privacy_mode": "full"}), encoding="utf-8")
    env = self._hook_env("stable_insert_id_retry")
    env.pop("BQAA_PRIVACY_MODE", None)
    conv_id = "conv-stable-insert-id"

    def fire(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {"conversationId": conv_id, "workspacePaths": [str(ws)], **kw},
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire("PreInvocation", invocationNum=0, lastUserInput="T1")
    # Disambiguate same-turn entry: prior exec-old arrives, then real exec-cur.
    fire(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-old",
        modelOutput="Stale",
    )
    first_cur = fire(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-cur",
        modelOutput="Real answer",
        modelThinking="Internal chain of thought",
    )
    id_first = [r["event_id"] for r in first_cur if r["event_type"] == "LLM_RESPONSE"][0]

    # Tighten policy to metadata_only AND omit modelThinking on retry ->
    # MUST keep the exact same deterministic insertId!
    pol.write_text(json.dumps({"privacy_mode": "metadata_only"}), encoding="utf-8")
    retry_cur = fire(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-cur",
        modelOutput="Real answer",
    )
    id_retry = [r["event_id"] for r in retry_cur if r["event_type"] == "LLM_RESPONSE"][0]
    self.assertEqual(id_first, id_retry)

    # Also verify first-in-turn identified call (uses base inv:call-0 key) keeps
    # the exact same event_id across policy tightening + omitted thinking.
    pol.write_text(json.dumps({"privacy_mode": "full"}), encoding="utf-8")
    env2 = self._hook_env("stable_insert_id_first_in_turn")
    env2.pop("BQAA_PRIVACY_MODE", None)
    conv2 = "conv-stable-id-first"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv2,
            "workspacePaths": [str(ws)],
            "invocationNum": 0,
            "lastUserInput": "T1",
        },
        env=env2,
        enqueue_fn=lambda _c, _r: None,
    )
    first_only: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv2,
            "workspacePaths": [str(ws)],
            "invocationNum": 0,
            "stepIdx": 1,
            "modelOutput": "Primary reply",
            "modelThinking": "Chain of thought",
        },
        env=env2,
        enqueue_fn=lambda _c, r: first_only.extend(r),
    )
    pol.write_text(json.dumps({"privacy_mode": "metadata_only"}), encoding="utf-8")
    retry_only: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv2,
            "workspacePaths": [str(ws)],
            "invocationNum": 0,
            "stepIdx": 1,
            "modelOutput": "Primary reply",
        },
        env=env2,
        enqueue_fn=lambda _c, r: retry_only.extend(r),
    )
    self.assertEqual(
        [r["event_id"] for r in first_only if r["event_type"] == "LLM_RESPONSE"],
        [r["event_id"] for r in retry_only if r["event_type"] == "LLM_RESPONSE"],
    )

  def test_explicit_workspace_paths_never_widens_saved_metadata_only_conversation_to_full(
      self,
  ) -> None:
    ws = self.root / "ratchet_explicit_ws"
    ws.mkdir(parents=True)
    pol = ws / ".bqaa.json"
    pol.write_text(json.dumps({"privacy_mode": "metadata_only"}), encoding="utf-8")
    env = self._hook_env("ratchet_explicit_ws")
    env.pop("BQAA_PRIVACY_MODE", None)
    conv_id = "conv-ratchet-explicit-ws"
    secret = "Must never widen back to full"

    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(ws)],
            "invocationNum": 0,
            "lastUserInput": "Restricted start",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    # Policy is loosened from metadata_only -> full mid-conversation.
    pol.write_text(json.dumps({"privacy_mode": "full"}), encoding="utf-8")
    out_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(ws)],
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
            "finalModelOutput": secret,
        },
        env=env,
        enqueue_fn=lambda _c, r: out_rows.extend(r),
    )
    self.assertNotIn(secret, json.dumps(out_rows))
    st = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertEqual(st["privacy_mode"], "metadata_only")

  def test_cross_turn_prior_fallback_does_not_hijack_rotated_step_idx_or_reused_execution_id(
      self,
  ) -> None:
    # Verify _canonical_workspace_path honors env["HOME"] for ~ expansion.
    fake_home = self.root / "custom_home_env"
    (fake_home / "proj").mkdir(parents=True)
    self.assertEqual(
        hook_entrypoint._canonical_workspace_path(
            "~/proj", env={"HOME": str(fake_home)}
        ),
        os.path.realpath(str(fake_home / "proj")),
    )

    # (a) Rotated stepIdx=1 with different output on Turn 2 MUST NOT be hijacked
    #     onto Turn 1's inv-1 and event_id via content-blind stable_id_match.
    env_a = self._hook_env("cross_turn_rotated_step_idx")
    conv_a = "conv-cross-turn-rot-stepidx"

    def fire_a(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {"conversationId": conv_a, "workspacePaths": [str(self.ws)], **kw},
          env=env_a,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire_a("PreInvocation", invocationNum=0, lastUserInput="Turn 1")
    t1_a = [
        r
        for r in fire_a("PostInvocation", invocationNum=0, stepIdx=1, modelOutput="Yes")
        if r["event_type"] == "LLM_RESPONSE"
    ][0]
    fire_a("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
    fire_a("PreInvocation", invocationNum=0, lastUserInput="Turn 2")
    t2_a = [
        r
        for r in fire_a("PostInvocation", invocationNum=0, stepIdx=1, modelOutput="No")
        if r["event_type"] == "LLM_RESPONSE"
    ]
    self.assertEqual(len(t2_a), 1)
    self.assertEqual(t2_a[0]["invocation_id"], f"{conv_a}:inv-2")
    self.assertNotEqual(t2_a[0]["event_id"], t1_a["event_id"])

    # (b) Reused executionId across turns:
    #     - when Turn 2 PreInvocation declares executionId="exec-shared" with
    #       identical output "Same", AND
    #     - when Turn 2 omits executionId on PreInvocation with different output "No".
    for label, pre2_exec, t2_out in (
        ("same_output_pre_exec", "exec-shared", "Same"),
        ("diff_output_no_pre_exec", None, "Different"),
    ):
      with self.subTest(reused_exec_case=label):
        env_b = self._hook_env(f"cross_turn_reused_exec_{label}")
        conv_b = f"conv-cross-turn-reused-exec-{label}"

        def fire_b(ev: str, **kw: object) -> list[dict[str, object]]:
          out: list[dict[str, object]] = []
          hook_entrypoint.handle_hook(
              ev,
              {"conversationId": conv_b, "workspacePaths": [str(self.ws)], **kw},
              env=env_b,
              enqueue_fn=lambda _c, r: out.extend(r),
          )
          return out

        fire_b(
            "PreInvocation",
            invocationNum=0,
            executionId="exec-shared",
            lastUserInput="T1",
        )
        t1_b = [
            r
            for r in fire_b(
                "PostInvocation",
                invocationNum=0,
                executionId="exec-shared",
                modelOutput="Same",
            )
            if r["event_type"] == "LLM_RESPONSE"
        ][0]
        fire_b("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
        pre2_kw: dict[str, object] = {"invocationNum": 0, "lastUserInput": "T2"}
        if pre2_exec is not None:
          pre2_kw["executionId"] = pre2_exec
        fire_b("PreInvocation", **pre2_kw)
        t2_b = [
            r
            for r in fire_b(
                "PostInvocation",
                invocationNum=0,
                executionId="exec-shared",
                modelOutput=t2_out,
            )
            if r["event_type"] == "LLM_RESPONSE"
        ]
        self.assertEqual(len(t2_b), 1)
        self.assertEqual(t2_b[0]["invocation_id"], f"{conv_b}:inv-2")
        self.assertNotEqual(t2_b[0]["event_id"], t1_b["event_id"])

  def test_unidentified_post_stop_delivery_tails_new_turn_and_avoids_metadata_only_byte_collision(
      self,
  ) -> None:
    # (a) metadata_only: Turn 1 emits fallback ("up"), flushes transcript after
    #     Stop via SessionStart (putting 0 in emitted_planner_call_indices), then
    #     Turn 2 PostInvocation ("go", 2 bytes, no stepIdx/executionId/tokens)
    #     arrives -> MUST NOT short-circuit and drop Turn 2!
    for turn2_in_tx in (False, True):
      with self.subTest(metadata_only_turn2_in_tx=turn2_in_tx):
        env = self._hook_env(
            f"unid_post_stop_meta_{turn2_in_tx}",
            BQAA_PRIVACY_MODE="metadata_only",
        )
        tfile = self.root / f"unid_post_stop_meta_{turn2_in_tx}.jsonl"
        tfile.write_text(
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "T1"})
            + "\n",
            encoding="utf-8",
        )
        conv_id = f"conv-unid-ps-meta-{turn2_in_tx}"

        def fire(ev: str, **kw: object) -> list[dict[str, object]]:
          out: list[dict[str, object]] = []
          hook_entrypoint.handle_hook(
              ev,
              {
                  "conversationId": conv_id,
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tfile),
                  **kw,
              },
              env=env,
              enqueue_fn=lambda _c, r: out.extend(r),
          )
          return out

        fire("PreInvocation", invocationNum=0, initialNumSteps=1, lastUserInput="T1")
        fire("PostInvocation", invocationNum=0, modelOutput="up")
        fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
        with tfile.open("a", encoding="utf-8") as fh:
          fh.write(
              json.dumps({
                  "step_index": 1,
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "content": "up",
              })
              + "\n"
          )
        # SessionStart flushes Turn 1's late planner -> emitted_planner_call_indices={0}.
        fire("SessionStart")

        if turn2_in_tx:
          with tfile.open("a", encoding="utf-8") as fh:
            fh.write(
                "\n".join([
                    json.dumps({"step_index": 2, "type": "USER_INPUT", "content": "T2"}),
                    json.dumps({
                        "step_index": 3,
                        "type": "PLANNER_RESPONSE",
                        "status": "DONE",
                        "content": "go",
                    }),
                ])
                + "\n"
            )
        t2_post = fire("PostInvocation", invocationNum=0, modelOutput="go")
        t2_llms = [r for r in t2_post if r["event_type"] == "LLM_RESPONSE"]
        self.assertEqual(len(t2_llms), 1)
        self.assertEqual(t2_llms[0]["invocation_id"], f"{conv_id}:inv-2")
        if turn2_in_tx:
          self.assertEqual(
              len([r for r in t2_post if r["event_type"] == "USER_MESSAGE_RECEIVED"]),
              1,
          )
        t2_stop = fire(
            "Stop", executionNum=2, terminationReason="COMPLETED", fullyIdle=True
        )
        t2_ars = [r for r in t2_stop if r["event_type"] == "AGENT_RESPONSE"]
        self.assertEqual(len(t2_ars), 1)
        self.assertEqual(t2_ars[0]["invocation_id"], f"{conv_id}:inv-2")

    # (b) full mode: Turn 1 fallback + late flush ("ok") + Turn 2 writes new
    #     USER_INPUT + PLANNER_RESPONSE ("ok") -> Turn 2 PostInvocation(0, "ok")
    #     without PreInvocation MUST tail Turn 2 transcript and emit under inv-2.
    env_f = self._hook_env("unid_post_stop_full_new_turn")
    tf_f = self.root / "unid_post_stop_full_new_turn.jsonl"
    tf_f.write_text(
        json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "T1"}) + "\n",
        encoding="utf-8",
    )
    conv_f = "conv-unid-ps-full-t2"

    def fire_f(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_f,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tf_f),
              **kw,
          },
          env=env_f,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire_f("PreInvocation", invocationNum=0, initialNumSteps=1, lastUserInput="T1")
    fire_f("PostInvocation", invocationNum=0, modelOutput="ok")
    fire_f("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
    with tf_f.open("a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({
              "step_index": 1,
              "type": "PLANNER_RESPONSE",
              "status": "DONE",
              "content": "ok",
          })
          + "\n"
      )
    fire_f("SessionStart")
    with tf_f.open("a", encoding="utf-8") as fh:
      fh.write(
          "\n".join([
              json.dumps({"step_index": 2, "type": "USER_INPUT", "content": "T2"}),
              json.dumps({
                  "step_index": 3,
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "content": "ok",
              }),
          ])
          + "\n"
      )
    t2_f = fire_f("PostInvocation", invocationNum=0, modelOutput="ok")
    self.assertEqual(
        [r["invocation_id"] for r in t2_f if r["event_type"] == "USER_MESSAGE_RECEIVED"],
        [f"{conv_f}:inv-2"],
    )
    self.assertEqual(
        [r["invocation_id"] for r in t2_f if r["event_type"] == "LLM_RESPONSE"],
        [f"{conv_f}:inv-2"],
    )

  def test_session_start_new_invocation_clears_turn_execution_id_for_late_prior_retry(
      self,
  ) -> None:
    # Turn 1 ends WITHOUT Stop (holding turn_execution_id="exec-t1"), then
    # SessionStart pre-seeds Turn 2 (inv-2) or emits a backlog turn -> MUST
    # clear turn_execution_id so a late Turn 1 PostInvocation redelivery with
    # executionId="exec-t1" still routes via matched_prior_turn_fb to inv-1.
    for mode in ("preseed", "backlog"):
      with self.subTest(session_start_mode=mode):
        env = self._hook_env(f"ss_clear_turn_exec_{mode}")
        tfile = self.root / f"ss_clear_turn_exec_{mode}.jsonl"
        tfile.write_text("", encoding="utf-8")
        conv_id = f"conv-ss-clear-exec-{mode}"

        def fire(ev: str, **kw: object) -> list[dict[str, object]]:
          out: list[dict[str, object]] = []
          hook_entrypoint.handle_hook(
              ev,
              {
                  "conversationId": conv_id,
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tfile),
                  **kw,
              },
              env=env,
              enqueue_fn=lambda _c, r: out.extend(r),
          )
          return out

        fire(
            "PreInvocation",
            invocationNum=0,
            executionId="exec-t1",
            lastUserInput="Turn 1",
        )
        t1_post = fire(
            "PostInvocation",
            invocationNum=0,
            executionId="exec-t1",
            modelOutput="Turn 1 answer",
        )
        t1_fb = [r for r in t1_post if r["event_type"] == "LLM_RESPONSE"][0]

        # Simulate missed Stop + SessionStart allocating inv-2.
        if mode == "preseed":
          tfile.write_text(
              "\n".join([
                  json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Turn 1"}),
                  json.dumps({
                      "step_index": 1,
                      "type": "PLANNER_RESPONSE",
                      "status": "DONE",
                      "content": "Turn 1 answer",
                  }),
                  json.dumps({"step_index": 2, "type": "USER_INPUT", "content": "Turn 2"}),
              ])
              + "\n",
              encoding="utf-8",
          )
          fire("SessionStart", lastUserInput="Turn 2")
        else:
          tfile.write_text(
              "\n".join([
                  json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Turn 1"}),
                  json.dumps({
                      "step_index": 1,
                      "type": "PLANNER_RESPONSE",
                      "status": "DONE",
                      "content": "Turn 1 answer",
                  }),
                  json.dumps({"step_index": 2, "type": "USER_INPUT", "content": "Old B"}),
                  json.dumps({
                      "step_index": 3,
                      "type": "PLANNER_RESPONSE",
                      "status": "DONE",
                      "content": "Old B answer",
                  }),
              ])
              + "\n",
              encoding="utf-8",
          )
          fire("SessionStart", lastUserInput="Turn 3")

        st_mid = json.loads(self._state_file(env).read_text(encoding="utf-8"))
        self.assertEqual(st_mid["invocation_id"], f"{conv_id}:inv-2")
        self.assertEqual(st_mid["turn_execution_id"], "")

        # Late Turn 1 PostInvocation redelivery MUST match matched_prior_turn_fb
        # and route back to inv-1 with Turn 1's exact event_id.
        late = fire(
            "PostInvocation",
            invocationNum=0,
            executionId="exec-t1",
            modelOutput="Turn 1 answer",
        )
        late_llms = [r for r in late if r["event_type"] == "LLM_RESPONSE"]
        self.assertEqual(len(late_llms), 1)
        self.assertEqual(late_llms[0]["invocation_id"], f"{conv_id}:inv-1")
        self.assertEqual(late_llms[0]["event_id"], t1_fb["event_id"])

  def test_replay_checkpoint_preserves_turn_execution_id_for_reused_execution_id(
      self,
  ) -> None:
    env = self._hook_env("replay_preserves_turn_exec_id")
    conv_id = "conv-replay-turn-exec-id"

    def fire(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {"conversationId": conv_id, "workspacePaths": [str(self.ws)], **kw},
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire("PreInvocation", invocationNum=0, executionId="exec-shared", lastUserInput="T1")
    t1_fb = [
        r
        for r in fire(
            "PostInvocation",
            invocationNum=0,
            executionId="exec-shared",
            modelOutput="Same",
        )
        if r["event_type"] == "LLM_RESPONSE"
    ][0]
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    # Turn 2 starts with reused executionId="exec-shared", then ages past TTL
    # into a replay checkpoint before Turn 2's PostInvocation arrives.
    fire("PreInvocation", invocationNum=0, executionId="exec-shared", lastUserInput="T2")
    st_dir = Path(env["BQAA_STATE_DIR"])
    prefix = state._state_prefix(conv_id)
    old_mtime = time.time() - (8 * 86_400)
    os.utime(st_dir / f"{prefix}.json", (old_mtime, old_mtime))
    os.utime(st_dir / f"{prefix}.lock", (old_mtime, old_mtime))
    state.cleanup_stale_states(st_dir)
    self.assertFalse((st_dir / f"{prefix}.json").exists())

    t2_rows = fire(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-shared",
        modelOutput="Same",
    )
    t2_llms = [r for r in t2_rows if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(t2_llms), 1)
    self.assertEqual(t2_llms[0]["invocation_id"], f"{conv_id}:inv-2")
    self.assertNotEqual(t2_llms[0]["event_id"], t1_fb["event_id"])

  def test_reused_execution_id_after_transcript_completion_does_not_drop_turn2_response(
      self,
  ) -> None:
    env = self._hook_env("reused_exec_id_transcript_comp")
    tfile = self.root / "reused_exec_id_transcript_comp.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-reused-exec-tx-comp"

    def fire(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **kw,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    # Turn 1 completes via transcript with executionId="exec-1", call=0.
    fire(
        "PreInvocation",
        invocationNum=0,
        initialNumSteps=1,
        executionId="exec-1",
        lastUserInput="Turn 1",
    )
    tfile.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Turn 1"}),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Turn 1 answer",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-1",
        modelOutput="Turn 1 answer",
    )
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    # Turn 2 reuses executionId="exec-1" and restarts at call=0 BEFORE Turn 2's
    # transcript flushes -> Turn 2's LLM_RESPONSE and AGENT_RESPONSE MUST emit.
    fire(
        "PreInvocation",
        invocationNum=0,
        executionId="exec-1",
        lastUserInput="Turn 2",
    )
    t2_post = fire(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-1",
        modelOutput="Turn 2 answer",
    )
    t2_llms = [r for r in t2_post if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(t2_llms), 1)
    self.assertEqual(t2_llms[0]["invocation_id"], f"{conv_id}:inv-2")
    self.assertEqual(
        json.loads(str(t2_llms[0]["content"])).get("content"), "Turn 2 answer"
    )
    t2_stop = fire(
        "Stop", executionNum=2, terminationReason="COMPLETED", fullyIdle=True
    )
    t2_ars = [r for r in t2_stop if r["event_type"] == "AGENT_RESPONSE"]
    self.assertEqual(len(t2_ars), 1)
    self.assertEqual(t2_ars[0]["invocation_id"], f"{conv_id}:inv-2")
    self.assertEqual(
        json.loads(str(t2_ars[0]["content"])).get("response"), "Turn 2 answer"
    )

  def test_dry_run_stop_retry_without_workspace_fields_never_queues_for_live_upload(
      self,
  ) -> None:
    ws_dry = self.root / "dry_run_stop_retry_ws"
    ws_dry.mkdir(parents=True)
    pol = ws_dry / ".bqaa.json"
    pol.write_text(json.dumps({"dry_run": True}), encoding="utf-8")
    env = self._hook_env("dry_run_stop_retry")
    env.pop("BQAA_DRY_RUN", None)
    conv_id = "conv-dry-run-stop-retry"

    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(ws_dry)],
            "invocationNum": 0,
            "lastUserInput": "Preview prompt",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(ws_dry)],
            "invocationNum": 0,
            "modelOutput": "Dry run preview answer",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )

    # First Stop hits transient spool failure.
    with self.assertRaises(OSError):
      hook_entrypoint.handle_hook(
          "Stop",
          {
              "conversationId": conv_id,
              "workspacePaths": [str(ws_dry)],
              "executionNum": 1,
              "terminationReason": "COMPLETED",
              "fullyIdle": True,
          },
          env=env,
          enqueue_fn=lambda _c, _r: (_ for _ in ()).throw(
              OSError("transient spool failure")
          ),
      )

    # Redelivered Stop WITHOUT workspacePaths/cwd (even if policy later flips
    # dry_run->false) MUST remain dry_run=True and never queue for live upload.
    pol.write_text(json.dumps({"dry_run": False}), encoding="utf-8")
    retry_cfgs: list[object] = []
    retry_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_id,
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env,
        enqueue_fn=lambda c, r: (retry_cfgs.append(c), retry_rows.extend(r)),
    )
    self.assertEqual(len(retry_cfgs), 1)
    self.assertTrue(getattr(retry_cfgs[0], "dry_run"))
    ars = [r for r in retry_rows if r["event_type"] == "AGENT_RESPONSE"]
    self.assertEqual(len(ars), 1)
    self.assertEqual(
        json.loads(str(ars[0]["content"])).get("response"),
        "Dry run preview answer",
    )

  def test_cross_workspace_sweep_resolves_current_child_and_parent_disk_policies_independently(
      self,
  ) -> None:
    repo = self.root / "sweep_parent_repo"
    sub = repo / "packages" / "sub"
    other = self.root / "sweep_unrelated_ws"
    sub.mkdir(parents=True)
    other.mkdir(parents=True)
    repo_pol = repo / ".bqaa.json"
    sub_pol = sub / ".bqaa.json"
    other_pol = other / ".bqaa.json"
    repo_pol.write_text(json.dumps({"privacy_mode": "full"}), encoding="utf-8")
    sub_pol.write_text(json.dumps({"privacy_mode": "full"}), encoding="utf-8")
    other_pol.write_text(json.dumps({"privacy_mode": "full"}), encoding="utf-8")

    # (a) Direction 1: Child subproject starts full (under parent repo), pauses,
    #     tightens to metadata_only, then an unrelated workspace sweeps ->
    #     checkpoint MUST strip child's paused reply and resumed Stop emits "".
    env_d1 = self._hook_env("sweep_child_tighten_other_sweeper")
    env_d1.pop("BQAA_PRIVACY_MODE", None)
    conv_child = "conv-sweep-child-tighten"
    child_secret = "Child paused secret before tighten"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_child,
            "workspacePaths": [str(repo)],
            "invocationNum": 0,
            "lastUserInput": "Start in repo",
        },
        env=env_d1,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_child,
            "workspacePaths": [str(sub)],
            "invocationNum": 0,
            "modelOutput": child_secret,
        },
        env=env_d1,
        enqueue_fn=lambda _c, _r: None,
    )
    sub_pol.write_text(
        json.dumps({"privacy_mode": "metadata_only"}), encoding="utf-8"
    )
    st_dir_d1 = Path(env_d1["BQAA_STATE_DIR"])
    prefix_c = state._state_prefix(conv_child)
    digest_c = prefix_c[len("conv-") :]
    old_mtime = time.time() - (8 * 86_400)
    os.utime(st_dir_d1 / f"{prefix_c}.json", (old_mtime, old_mtime))
    os.utime(st_dir_d1 / f"{prefix_c}.lock", (old_mtime, old_mtime))

    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": "conv-unrelated-sweeper",
            "workspacePaths": [str(other)],
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env_d1,
        enqueue_fn=lambda _c, _r: None,
    )
    replay_c = st_dir_d1 / f"replay-{digest_c}.json"
    self.assertTrue(replay_c.exists())
    replay_c_raw = replay_c.read_text(encoding="utf-8")
    self.assertNotIn(child_secret, replay_c_raw)
    self.assertEqual(json.loads(replay_c_raw).get("privacy_mode"), "metadata_only")

    resumed_c: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_child,
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env_d1,
        enqueue_fn=lambda _c, r: resumed_c.extend(r),
    )
    self.assertNotIn(child_secret, json.dumps(resumed_c))

    # (b) Direction 2: Parent workspace is full and pauses; a metadata_only
    #     child subproject sweeps -> MUST NOT strip parent's paused reply or
    #     mark parent as metadata_only.
    env_d2 = self._hook_env("sweep_parent_full_child_meta")
    env_d2.pop("BQAA_PRIVACY_MODE", None)
    conv_parent = "conv-sweep-parent-full"
    parent_reply = "Parent full paused reply"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_parent,
            "workspacePaths": [str(repo)],
            "invocationNum": 0,
            "lastUserInput": "Parent task",
        },
        env=env_d2,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_parent,
            "workspacePaths": [str(repo)],
            "invocationNum": 0,
            "modelOutput": parent_reply,
        },
        env=env_d2,
        enqueue_fn=lambda _c, _r: None,
    )
    st_dir_d2 = Path(env_d2["BQAA_STATE_DIR"])
    prefix_p = state._state_prefix(conv_parent)
    digest_p = prefix_p[len("conv-") :]
    os.utime(st_dir_d2 / f"{prefix_p}.json", (old_mtime, old_mtime))
    os.utime(st_dir_d2 / f"{prefix_p}.lock", (old_mtime, old_mtime))

    # Child conversation started in repo then moved to metadata_only sub sweeps.
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": "conv-child-meta-sweeper",
            "workspacePaths": [str(repo)],
            "invocationNum": 0,
            "lastUserInput": "Child task",
        },
        env=env_d2,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": "conv-child-meta-sweeper",
            "workspacePaths": [str(sub)],
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env_d2,
        enqueue_fn=lambda _c, _r: None,
    )
    replay_p = st_dir_d2 / f"replay-{digest_p}.json"
    self.assertTrue(replay_p.exists())
    replay_p_doc = json.loads(replay_p.read_text(encoding="utf-8"))
    self.assertEqual(replay_p_doc.get("privacy_mode"), "full")
    self.assertEqual(replay_p_doc.get("last_assistant_text"), parent_reply)

    resumed_p: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_parent,
            "workspacePaths": [str(repo)],
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env_d2,
        enqueue_fn=lambda _c, r: resumed_p.extend(r),
    )
    ars_p = [r for r in resumed_p if r["event_type"] == "AGENT_RESPONSE"]
    self.assertEqual(len(ars_p), 1)
    self.assertEqual(json.loads(str(ars_p[0]["content"])).get("response"), parent_reply)

  def test_completed_turn_sig_tracks_execution_id_and_step_index_to_avoid_dropping_new_one_token_answer(
      self,
  ) -> None:
    env = self._hook_env("completed_sig_exec_step_distinct")
    tfile = self.root / "completed_sig_exec_step.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-comp-sig-exec-step"

    def fire(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **kw,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire(
        "PreInvocation",
        invocationNum=0,
        initialNumSteps=1,
        executionId="exec-1",
        lastUserInput="Turn 1",
    )
    tfile.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Turn 1"}),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "ok",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-1",
        stepIdx=1,
        modelOutput="ok",
    )
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    # Turn 2 missing PreInvocation produces the same one-token "ok" with a
    # distinct executionId and stepIdx -> MUST NOT be treated as a replay.
    t2_rows = fire(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-2",
        stepIdx=3,
        modelOutput="ok",
    )
    t2_llms = [r for r in t2_rows if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(t2_llms), 1)
    self.assertEqual(t2_llms[0]["invocation_id"], f"{conv_id}:inv-2")

  def test_rotated_session_start_before_second_post_invocation_keeps_call_on_live_turn_without_duplicate(
      self,
  ) -> None:
    env = self._hook_env("rot_ss_before_second_post")
    tf1 = self.root / "rot_ss_before_2nd_1.jsonl"
    tf2 = self.root / "rot_ss_before_2nd_2.jsonl"
    tf1.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Work"}),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Running tool",
                "tool_calls": [{"name": "bash", "id": "tc-rot-2nd"}],
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    conv_id = "conv-rot-ss-before-2nd"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf1),
            "invocationNum": 0,
            "initialNumSteps": 1,
            "lastUserInput": "Work",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf1),
            "invocationNum": 0,
            "stepIdx": 1,
            "modelOutput": "Running tool",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    # Call 1 starts (PreInvocation(1, initialNumSteps=3)), NO PostInvocation(1) yet!
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf1),
            "invocationNum": 1,
            "initialNumSteps": 3,
            "lastUserInput": "Work",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )

    # Transcript rotates to tf2 with Call 1's planner step 3, and SessionStart
    # reads tf2 BEFORE PostInvocation(1) arrives.
    tf2.write_text(
        json.dumps({
            "step_index": 3,
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "content": "Call 1 rotated answer",
        })
        + "\n",
        encoding="utf-8",
    )
    ss_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf2),
        },
        env=env,
        enqueue_fn=lambda _c, r: ss_rows.extend(r),
    )
    ss_llms = [r for r in ss_rows if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(ss_llms), 1)
    self.assertEqual(ss_llms[0]["invocation_id"], f"{conv_id}:inv-1")
    self.assertEqual(json.loads(str(ss_llms[0]["attributes"])).get("call_index"), 1)

    # Subsequent PostInvocation(1) MUST NOT emit a duplicate LLM_RESPONSE.
    post1_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf2),
            "invocationNum": 1,
            "modelOutput": "Call 1 rotated answer",
        },
        env=env,
        enqueue_fn=lambda _c, r: post1_rows.extend(r),
    )
    self.assertEqual([r for r in post1_rows if r["event_type"] == "LLM_RESPONSE"], [])

    # Stop without finalModelOutput still emits Call 1's answer on inv-1.
    stop_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf2),
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env,
        enqueue_fn=lambda _c, r: stop_rows.extend(r),
    )
    ars = [r for r in stop_rows if r["event_type"] == "AGENT_RESPONSE"]
    self.assertEqual(len(ars), 1)
    self.assertEqual(ars[0]["invocation_id"], f"{conv_id}:inv-1")
    self.assertEqual(
        json.loads(str(ars[0]["content"])).get("response"),
        "Call 1 rotated answer",
    )

    # Also verify when Call 0's exact step 1 is still pending (so pending_exact_steps
    # is non-empty) and Call 1 has PreInvocation(1, initialNumSteps=3) before
    # PostInvocation(1): active cur_call=1 min bound (3) still matches tf2!
    env_p = self._hook_env("rot_ss_before_2nd_post_with_pending_c0")
    tfp1 = self.root / "rot_ss_p1.jsonl"
    tfp2 = self.root / "rot_ss_p2.jsonl"
    tfp1.write_text(
        json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Work"}) + "\n",
        encoding="utf-8",
    )
    conv_p = "conv-rot-ss-pending-c0"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_p,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfp1),
            "invocationNum": 0,
            "initialNumSteps": 1,
            "lastUserInput": "Work",
        },
        env=env_p,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_p,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfp1),
            "invocationNum": 0,
            "stepIdx": 1,
            "modelOutput": "Call 0 still pending",
        },
        env=env_p,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_p,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfp1),
            "invocationNum": 1,
            "initialNumSteps": 3,
            "lastUserInput": "Work",
        },
        env=env_p,
        enqueue_fn=lambda _c, _r: None,
    )
    tfp2.write_text(
        json.dumps({
            "step_index": 3,
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "content": "Call 1 active min match",
        })
        + "\n",
        encoding="utf-8",
    )
    ss_p: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_p,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfp2),
        },
        env=env_p,
        enqueue_fn=lambda _c, r: ss_p.extend(r),
    )
    ss_p_llms = [r for r in ss_p if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(ss_p_llms), 1)
    self.assertEqual(ss_p_llms[0]["invocation_id"], f"{conv_p}:inv-1")
    self.assertEqual(json.loads(str(ss_p_llms[0]["attributes"])).get("call_index"), 1)

  def test_delayed_prior_turn_exec_post_invocation_during_active_turn2_emits_zero_duplicate(
      self,
  ) -> None:
    for turn2_exec in ("exec-2", None):
      with self.subTest(turn2_exec=turn2_exec):
        env = self._hook_env(f"delayed_prior_exec_in_t2_{turn2_exec}")
        tfile = self.root / f"delayed_prior_exec_in_t2_{turn2_exec}.jsonl"
        tfile.write_text("", encoding="utf-8")
        conv_id = f"conv-delayed-prior-exec-{turn2_exec}"

        def fire(ev: str, **kw: object) -> list[dict[str, object]]:
          out: list[dict[str, object]] = []
          hook_entrypoint.handle_hook(
              ev,
              {
                  "conversationId": conv_id,
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tfile),
                  **kw,
              },
              env=env,
              enqueue_fn=lambda _c, r: out.extend(r),
          )
          return out

        fire(
            "PreInvocation",
            invocationNum=0,
            initialNumSteps=1,
            executionId="exec-1",
            lastUserInput="Turn 1",
        )
        tfile.write_text(
            "\n".join([
                json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Turn 1"}),
                json.dumps({
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "content": "Turn 1 flushed reply",
                }),
            ])
            + "\n",
            encoding="utf-8",
        )
        fire(
            "PostInvocation",
            invocationNum=0,
            executionId="exec-1",
            modelOutput="Turn 1 flushed reply",
        )
        fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

        pre2_kw: dict[str, object] = {
            "invocationNum": 0,
            "lastUserInput": "Turn 2",
        }
        if turn2_exec is not None:
          pre2_kw["executionId"] = turn2_exec
        fire("PreInvocation", **pre2_kw)

        # Delayed Turn 1 PostInvocation(exec-1) arrives during active Turn 2 ->
        # MUST NOT emit a duplicate LLM_RESPONSE on inv-2.
        delayed = fire(
            "PostInvocation",
            invocationNum=0,
            executionId="exec-1",
            modelOutput="Turn 1 flushed reply",
        )
        self.assertEqual(delayed, [])

  def test_child_dry_run_preserved_when_parent_workspace_runs_stop(
      self,
  ) -> None:
    repo = self.root / "parent_live_child_dry_repo"
    sub = repo / "packages" / "sub"
    sub.mkdir(parents=True)
    (repo / ".bqaa.json").write_text(
        json.dumps({"dry_run": False}), encoding="utf-8"
    )
    (sub / ".bqaa.json").write_text(
        json.dumps({"dry_run": True}), encoding="utf-8"
    )
    env = self._hook_env("child_dry_run_parent_stop")
    env.pop("BQAA_DRY_RUN", None)
    conv_id = "conv-child-dry-parent-stop"

    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(repo)],
            "invocationNum": 0,
            "lastUserInput": "Start at parent",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(sub)],
            "invocationNum": 0,
            "modelOutput": "Child dry-run answer",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    seen_cfgs: list[object] = []
    seen_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(repo)],
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env,
        enqueue_fn=lambda c, r: (seen_cfgs.append(c), seen_rows.extend(r)),
    )
    self.assertEqual(len(seen_cfgs), 1)
    self.assertTrue(getattr(seen_cfgs[0], "dry_run"))
    st_doc = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertTrue(st_doc["dry_run"])

  def test_workspaceless_metadata_only_persists_ratchet_across_global_config_switch(
      self,
  ) -> None:
    st_dir = self.root / "st_wsless_meta_ratchet"
    sp_dir = self.root / "sp_wsless_meta_ratchet"
    global_cfg = self.root / "global_wsless_meta_ratchet.json"
    global_cfg.write_text(
        json.dumps({
            "defaults": {
                "enabled": True,
                "gcp_project": "demo-p",
                "privacy_mode": "metadata_only",
                "state_dir": str(st_dir),
                "spool_dir": str(sp_dir),
            }
        }),
        encoding="utf-8",
    )
    env = {"BQAA_NO_SPAWN_DRAINER": "1"}
    conv_id = "conv-wsless-meta-ratchet"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "invocationNum": 0,
            "lastUserInput": "Secret prompt",
        },
        env=env,
        config_path=str(global_cfg),
        enqueue_fn=lambda _c, _r: None,
    )
    # Switch global config from metadata_only -> full mid-conversation.
    global_cfg.write_text(
        json.dumps({
            "defaults": {
                "enabled": True,
                "gcp_project": "demo-p",
                "privacy_mode": "full",
                "state_dir": str(st_dir),
                "spool_dir": str(sp_dir),
            }
        }),
        encoding="utf-8",
    )
    out: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "invocationNum": 0,
            "modelOutput": "Secret answer",
        },
        env=env,
        config_path=str(global_cfg),
        enqueue_fn=lambda _c, r: out.extend(r),
    )
    self.assertNotIn("Secret answer", json.dumps(out))
    st_doc = json.loads(
        (st_dir / f"{state._state_prefix(conv_id)}.json").read_text(encoding="utf-8")
    )
    self.assertEqual(st_doc["privacy_mode"], "metadata_only")

  def test_opted_out_workspace_strips_paused_reply_during_stale_sweep(
      self,
  ) -> None:
    ws = self.root / "ws_optout_sweep_strip"
    ws.mkdir(parents=True)
    pol = ws / ".bqaa.json"
    pol.write_text(json.dumps({"privacy_mode": "full"}), encoding="utf-8")
    env = self._hook_env("ws_optout_sweep_strip")
    env.pop("BQAA_PRIVACY_MODE", None)
    conv_id = "conv-ws-optout-sweep"
    secret = "Paused secret before workspace opt-out"

    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(ws)],
            "invocationNum": 0,
            "lastUserInput": "Work",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(ws)],
            "invocationNum": 0,
            "modelOutput": secret,
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    # Switch workspace to enabled=false (without setting privacy_mode).
    pol.write_text(json.dumps({"enabled": False}), encoding="utf-8")

    st_dir = Path(env["BQAA_STATE_DIR"])
    prefix = state._state_prefix(conv_id)
    digest = prefix[len("conv-") :]
    old_mtime = time.time() - (8 * 86_400)
    os.utime(st_dir / f"{prefix}.json", (old_mtime, old_mtime))
    os.utime(st_dir / f"{prefix}.lock", (old_mtime, old_mtime))

    state.cleanup_stale_states(st_dir)
    replay_path = st_dir / f"replay-{digest}.json"
    self.assertTrue(replay_path.exists())
    replay_raw = replay_path.read_text(encoding="utf-8")
    self.assertNotIn(secret, replay_raw)
    self.assertNotIn("last_assistant_text", json.loads(replay_raw))

  def test_trailing_checkpoint_after_stop_still_dedups_replayed_post_invocation(
      self,
  ) -> None:
    env = self._hook_env("trailing_ckpt_after_stop_dedup")
    tfile = self.root / "trailing_ckpt_after_stop_dedup.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-trailing-ckpt-dedup"

    def fire(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **kw,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire("PreInvocation", invocationNum=0, initialNumSteps=1, lastUserInput="Hi")
    tfile.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Hi"}),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Done",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire("PostInvocation", invocationNum=0, modelOutput="Done")
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    # Append a non-planner CHECKPOINT step after Stop, then replay PostInvocation.
    with tfile.open("a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({"step_index": 2, "type": "CHECKPOINT", "content": "ckpt"})
          + "\n"
      )
    replay = fire("PostInvocation", invocationNum=0, modelOutput="Done")
    self.assertEqual([r for r in replay if r["event_type"] == "LLM_RESPONSE"], [])
    st_doc = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertEqual(st_doc["invocation_id"], f"{conv_id}:inv-1")

  def test_stale_sweep_fails_closed_on_global_defaults_disabled_and_malformed_saved_config(
      self,
  ) -> None:
    for case_name, updated_cfg_text in (
        (
            "global_defaults_disabled",
            json.dumps({
                "defaults": {
                    "enabled": False,
                    "gcp_project": "demo-p",
                    "privacy_mode": "full",
                }
            }),
        ),
        ("malformed_json", "{not valid json"),
        ("non_dict_json", json.dumps(["unexpected", "list"])),
    ):
      with self.subTest(case=case_name):
        ws = self.root / f"ws_global_fail_closed_{case_name}"
        ws.mkdir(parents=True)
        st_dir = self.root / f"st_global_fail_closed_{case_name}"
        sp_dir = self.root / f"sp_global_fail_closed_{case_name}"
        cfg_file = self.root / f"global_fail_closed_{case_name}.json"
        cfg_file.write_text(
            json.dumps({
                "defaults": {
                    "enabled": True,
                    "gcp_project": "demo-p",
                    "privacy_mode": "full",
                    "state_dir": str(st_dir),
                    "spool_dir": str(sp_dir),
                }
            }),
            encoding="utf-8",
        )
        env = {"BQAA_NO_SPAWN_DRAINER": "1"}
        conv_id = f"conv-global-fc-{case_name}"
        secret = f"Paused secret reply for {case_name}"

        hook_entrypoint.handle_hook(
            "PreInvocation",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(ws)],
                "invocationNum": 0,
                "lastUserInput": "Work",
            },
            env=env,
            config_path=str(cfg_file),
            enqueue_fn=lambda _c, _r: None,
        )
        hook_entrypoint.handle_hook(
            "PostInvocation",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(ws)],
                "invocationNum": 0,
                "modelOutput": secret,
            },
            env=env,
            config_path=str(cfg_file),
            enqueue_fn=lambda _c, _r: None,
        )

        # Mutate global config (disable globally or corrupt JSON), then sweep
        # with env=None -> MUST fail closed and strip last_assistant_text.
        cfg_file.write_text(updated_cfg_text, encoding="utf-8")
        prefix = state._state_prefix(conv_id)
        digest = prefix[len("conv-") :]
        old_mtime = time.time() - (8 * 86_400)
        os.utime(st_dir / f"{prefix}.json", (old_mtime, old_mtime))
        os.utime(st_dir / f"{prefix}.lock", (old_mtime, old_mtime))

        state.cleanup_stale_states(st_dir)
        replay_path = st_dir / f"replay-{digest}.json"
        self.assertTrue(replay_path.exists())
        replay_raw = replay_path.read_text(encoding="utf-8")
        self.assertNotIn(secret, replay_raw)
        replay_doc = json.loads(replay_raw)
        self.assertNotIn("last_assistant_text", replay_doc)
        self.assertEqual(replay_doc.get("privacy_mode"), "metadata_only")

  def test_completed_exec_calls_dedups_after_turn2_stop_and_avoids_pipe_suffix_collision(
      self,
  ) -> None:
    # (a) Turn 1 completes exec-1:0, Turn 2 runs with exec-2 and stops
    #     (is_stopped_state=True, inv-2), then delayed Turn 1 PostInvocation(exec-1)
    #     arrives -> MUST emit zero duplicate rows and MUST NOT allocate inv-3.
    env_a = self._hook_env("delayed_t1_after_t2_stop")
    tf_a = self.root / "delayed_t1_after_t2_stop.jsonl"
    tf_a.write_text("", encoding="utf-8")
    conv_a = "conv-delayed-t1-after-t2-stop"

    def fire_a(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_a,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tf_a),
              **kw,
          },
          env=env_a,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire_a(
        "PreInvocation",
        invocationNum=0,
        initialNumSteps=1,
        executionId="exec-1",
        lastUserInput="Turn 1",
    )
    tf_a.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Turn 1"}),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Turn 1 answer",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire_a(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-1",
        modelOutput="Turn 1 answer",
    )
    fire_a("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    fire_a(
        "PreInvocation",
        invocationNum=0,
        initialNumSteps=3,
        executionId="exec-2",
        lastUserInput="Turn 2",
    )
    with tf_a.open("a", encoding="utf-8") as fh:
      fh.write(
          "\n".join([
              json.dumps({"step_index": 2, "type": "USER_INPUT", "content": "Turn 2"}),
              json.dumps({
                  "step_index": 3,
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "content": "Turn 2 answer",
              }),
          ])
          + "\n"
      )
    fire_a(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-2",
        modelOutput="Turn 2 answer",
    )
    fire_a("Stop", executionNum=2, terminationReason="COMPLETED", fullyIdle=True)

    delayed_t1 = fire_a(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-1",
        modelOutput="Turn 1 answer",
    )
    self.assertEqual(delayed_t1, [])
    st_a = json.loads(self._state_file(env_a).read_text(encoding="utf-8"))
    self.assertEqual(st_a["invocation_id"], f"{conv_a}:inv-2")
    self.assertFalse(st_a["turn_active"])

    # (b) Pipe-containing executionId="a|1" in Turn 1 MUST NOT falsely match
    #     legitimate Turn 2 executionId="1" via suffix collision.
    env_b = self._hook_env("pipe_exec_id_no_suffix_collision")
    tf_b = self.root / "pipe_exec_id_no_suffix_collision.jsonl"
    tf_b.write_text("", encoding="utf-8")
    conv_b = "conv|pipe:inv-99"

    def fire_b(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_b,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tf_b),
              **kw,
          },
          env=env_b,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire_b(
        "PreInvocation",
        invocationNum=0,
        initialNumSteps=1,
        executionId="a|1",
        lastUserInput="Turn 1",
    )
    tf_b.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Turn 1"}),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Turn 1 pipe answer",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire_b(
        "PostInvocation",
        invocationNum=0,
        executionId="a|1",
        modelOutput="Turn 1 pipe answer",
    )
    fire_b("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    fire_b("PreInvocation", invocationNum=0, lastUserInput="Turn 2")
    t2_pipe = fire_b(
        "PostInvocation",
        invocationNum=0,
        executionId="1",
        modelOutput="Legitimate Turn 2 answer",
    )
    t2_llms = [r for r in t2_pipe if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(t2_llms), 1)
    self.assertEqual(t2_llms[0]["invocation_id"], f"{conv_b}:inv-2")
    self.assertEqual(
        json.loads(str(t2_llms[0]["content"])).get("content"),
        "Legitimate Turn 2 answer",
    )

  def test_replayed_post_invocation_after_stop_preserves_unemitted_late_tool_step(
      self,
  ) -> None:
    # Variant A: PostInvocation replay without executionId after a late
    # RUN_COMMAND step appended post-Stop MUST rewind so next Stop emits it.
    env_a = self._hook_env("post_stop_replay_keeps_late_tool_a")
    tf_a = self.root / "post_stop_replay_keeps_late_tool_a.jsonl"
    tf_a.write_text("", encoding="utf-8")
    conv_a = "conv-ps-replay-late-tool-a"

    def fire_a(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_a,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tf_a),
              **kw,
          },
          env=env_a,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire_a("PreInvocation", invocationNum=0, initialNumSteps=1, lastUserInput="T1")
    tf_a.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "T1"}),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Done A",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire_a("PostInvocation", invocationNum=0, modelOutput="Done A")
    fire_a("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    with tf_a.open("a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({
              "step_index": 2,
              "type": "RUN_COMMAND",
              "status": "DONE",
              "content": "Exit code: 0\nlate tool output A",
          })
          + "\n"
      )
    replay_a = fire_a("PostInvocation", invocationNum=0, modelOutput="Done A")
    self.assertEqual([r for r in replay_a if r["event_type"] == "LLM_RESPONSE"], [])

    stop_a2 = fire_a(
        "Stop", executionNum=2, terminationReason="COMPLETED", fullyIdle=True
    )
    tool_rows_a = [r for r in stop_a2 if r["event_type"] == "TOOL_COMPLETED"]
    self.assertEqual(len(tool_rows_a), 1)
    self.assertEqual(
        json.loads(str(tool_rows_a[0]["attributes"])).get("step_index"), 2
    )

    # Variant B: Turn 1 Stop -> Turn 2 Stop -> late RUN_COMMAND -> delayed Turn 1
    # PostInvocation(exec-1) -> subsequent Stop MUST still emit the late tool step.
    env_b = self._hook_env("post_stop_replay_keeps_late_tool_b")
    tf_b = self.root / "post_stop_replay_keeps_late_tool_b.jsonl"
    tf_b.write_text("", encoding="utf-8")
    conv_b = "conv-ps-replay-late-tool-b"

    def fire_b(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_b,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tf_b),
              **kw,
          },
          env=env_b,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire_b(
        "PreInvocation",
        invocationNum=0,
        initialNumSteps=1,
        executionId="exec-1",
        lastUserInput="T1",
    )
    tf_b.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "T1"}),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "T1 ans",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire_b(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-1",
        modelOutput="T1 ans",
    )
    fire_b("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
    fire_b(
        "PreInvocation",
        invocationNum=0,
        initialNumSteps=3,
        executionId="exec-2",
        lastUserInput="T2",
    )
    with tf_b.open("a", encoding="utf-8") as fh:
      fh.write(
          "\n".join([
              json.dumps({"step_index": 2, "type": "USER_INPUT", "content": "T2"}),
              json.dumps({
                  "step_index": 3,
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "content": "T2 ans",
              }),
          ])
          + "\n"
      )
    fire_b(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-2",
        modelOutput="T2 ans",
    )
    fire_b("Stop", executionNum=2, terminationReason="COMPLETED", fullyIdle=True)

    with tf_b.open("a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({
              "step_index": 4,
              "type": "RUN_COMMAND",
              "status": "DONE",
              "content": "Exit code: 0\nlate tool output B",
          })
          + "\n"
      )
    delayed_b = fire_b(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-1",
        modelOutput="T1 ans",
    )
    self.assertEqual(delayed_b, [])

    stop_b3 = fire_b(
        "Stop", executionNum=3, terminationReason="COMPLETED", fullyIdle=True
    )
    tool_rows_b = [r for r in stop_b3 if r["event_type"] == "TOOL_COMPLETED"]
    self.assertEqual(len(tool_rows_b), 1)
    self.assertEqual(
        json.loads(str(tool_rows_b[0]["attributes"])).get("step_index"), 4
    )

  def test_stop_posttool_and_preinv_flushed_planner_dedups_delayed_prior_turn_post_invocation(
      self,
  ) -> None:
    for flusher in ("Stop", "PostToolUse", "PreInvocation"):
      with self.subTest(flusher=flusher):
        env = self._hook_env(f"non_post_flusher_exec_dedup_{flusher}")
        tfile = self.root / f"non_post_flusher_exec_dedup_{flusher}.jsonl"
        tfile.write_text("", encoding="utf-8")
        conv_id = f"conv-non-post-flusher-{flusher}"

        def fire(ev: str, **kw: object) -> list[dict[str, object]]:
          out: list[dict[str, object]] = []
          hook_entrypoint.handle_hook(
              ev,
              {
                  "conversationId": conv_id,
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tfile),
                  **kw,
              },
              env=env,
              enqueue_fn=lambda _c, r: out.extend(r),
          )
          return out

        fire(
            "PreInvocation",
            invocationNum=0,
            initialNumSteps=1,
            executionId="exec-1",
            lastUserInput="Turn 1",
        )
        tfile.write_text(
            "\n".join([
                json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Turn 1"}),
                json.dumps({
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "content": "Turn 1 flushed reply",
                    "tool_calls": [{"name": "bash", "id": "tc-npf"}],
                }),
            ])
            + "\n",
            encoding="utf-8",
        )
        if flusher == "PostToolUse":
          fire(
              "PostToolUse",
              stepIdx=2,
              toolCall={"name": "bash", "id": "tc-npf"},
              error="",
          )
          fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
        elif flusher == "PreInvocation":
          fire(
              "PreInvocation",
              invocationNum=1,
              initialNumSteps=3,
              executionId="exec-1",
              lastUserInput="Turn 1",
          )
          fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
        else:
          fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

        # Turn 2 starts with exec-2 and sets its own reply text.
        fire(
            "PreInvocation",
            invocationNum=0,
            executionId="exec-2",
            lastUserInput="Turn 2",
        )
        fire(
            "PostInvocation",
            invocationNum=0,
            executionId="exec-2",
            modelOutput="Turn 2 real reply",
        )

        # Delayed Turn 1 PostInvocation(exec-1) arrives during Turn 2 ->
        # MUST emit [] and MUST NOT clobber Turn 2's last_assistant_text.
        delayed = fire(
            "PostInvocation",
            invocationNum=0,
            executionId="exec-1",
            modelOutput="Turn 1 flushed reply",
        )
        self.assertEqual(delayed, [])
        st_doc = json.loads(self._state_file(env).read_text(encoding="utf-8"))
        self.assertEqual(st_doc["last_assistant_text"], "Turn 2 real reply")

  def test_stale_sweep_enforces_global_and_symlink_policies_when_workspace_absent_deleted_or_symlinked(
      self,
  ) -> None:
    old_mtime = time.time() - (8 * 86_400)

    # (a) Workspace-less conversation paused in full -> global config switches
    #     to metadata_only / defaults.enabled=false / malformed JSON -> stripped.
    for case_name, updated_cfg in (
        (
            "wsless_meta",
            json.dumps({
                "defaults": {
                    "enabled": True,
                    "gcp_project": "demo-p",
                    "privacy_mode": "metadata_only",
                }
            }),
        ),
        (
            "wsless_disabled",
            json.dumps({
                "defaults": {
                    "enabled": False,
                    "gcp_project": "demo-p",
                    "privacy_mode": "full",
                }
            }),
        ),
        ("wsless_malformed", "{corrupt"),
    ):
      with self.subTest(case=case_name):
        st_dir = self.root / f"st_{case_name}"
        sp_dir = self.root / f"sp_{case_name}"
        cfg_file = self.root / f"cfg_{case_name}.json"
        cfg_file.write_text(
            json.dumps({
                "defaults": {
                    "enabled": True,
                    "gcp_project": "demo-p",
                    "privacy_mode": "full",
                    "state_dir": str(st_dir),
                    "spool_dir": str(sp_dir),
                }
            }),
            encoding="utf-8",
        )
        conv_id = f"conv-{case_name}"
        secret = f"Secret for {case_name}"
        env = {"BQAA_NO_SPAWN_DRAINER": "1"}
        hook_entrypoint.handle_hook(
            "PreInvocation",
            {"conversationId": conv_id, "invocationNum": 0, "lastUserInput": "Hi"},
            env=env,
            config_path=str(cfg_file),
            enqueue_fn=lambda _c, _r: None,
        )
        hook_entrypoint.handle_hook(
            "PostInvocation",
            {"conversationId": conv_id, "invocationNum": 0, "modelOutput": secret},
            env=env,
            config_path=str(cfg_file),
            enqueue_fn=lambda _c, _r: None,
        )
        cfg_file.write_text(updated_cfg, encoding="utf-8")
        prefix = state._state_prefix(conv_id)
        digest = prefix[len("conv-") :]
        os.utime(st_dir / f"{prefix}.json", (old_mtime, old_mtime))
        os.utime(st_dir / f"{prefix}.lock", (old_mtime, old_mtime))
        state.cleanup_stale_states(st_dir)
        replay_raw = (st_dir / f"replay-{digest}.json").read_text(encoding="utf-8")
        self.assertNotIn(secret, replay_raw)
        self.assertNotIn("last_assistant_text", json.loads(replay_raw))

    # (b) Deleted workspace directory: global policy switch still strips reply.
    del_ws = self.root / "deleted_ws_sweep"
    del_ws.mkdir(parents=True)
    st_del = self.root / "st_deleted_ws_sweep"
    sp_del = self.root / "sp_deleted_ws_sweep"
    cfg_del = self.root / "cfg_deleted_ws_sweep.json"
    cfg_del.write_text(
        json.dumps({
            "defaults": {
                "enabled": True,
                "gcp_project": "demo-p",
                "privacy_mode": "full",
                "state_dir": str(st_del),
                "spool_dir": str(sp_del),
            }
        }),
        encoding="utf-8",
    )
    conv_del = "conv-deleted-ws-sweep"
    secret_del = "Secret in deleted workspace"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_del,
            "workspacePaths": [str(del_ws)],
            "invocationNum": 0,
            "lastUserInput": "Hi",
        },
        env={"BQAA_NO_SPAWN_DRAINER": "1"},
        config_path=str(cfg_del),
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_del,
            "workspacePaths": [str(del_ws)],
            "invocationNum": 0,
            "modelOutput": secret_del,
        },
        env={"BQAA_NO_SPAWN_DRAINER": "1"},
        config_path=str(cfg_del),
        enqueue_fn=lambda _c, _r: None,
    )
    del_ws.rmdir()
    cfg_del.write_text(
        json.dumps({
            "defaults": {
                "enabled": True,
                "gcp_project": "demo-p",
                "privacy_mode": "metadata_only",
            }
        }),
        encoding="utf-8",
    )
    prefix_del = state._state_prefix(conv_del)
    digest_del = prefix_del[len("conv-") :]
    os.utime(st_del / f"{prefix_del}.json", (old_mtime, old_mtime))
    os.utime(st_del / f"{prefix_del}.lock", (old_mtime, old_mtime))
    state.cleanup_stale_states(st_del)
    replay_del_raw = (st_del / f"replay-{digest_del}.json").read_text(encoding="utf-8")
    self.assertNotIn(secret_del, replay_del_raw)
    self.assertNotIn("last_assistant_text", json.loads(replay_del_raw))

    # (c) Symlinked saved workspace root: fails closed to metadata_only on sweep
    #     even when global config is explicitly full + enabled.
    real_ws = self.root / "real_target_for_symlink_ws"
    real_ws.mkdir(parents=True)
    link_ws = self.root / "symlinked_saved_ws"
    os.symlink(real_ws, link_ws)
    st_sym = self.root / "st_symlink_ws_sweep"
    st_sym.mkdir(parents=True, mode=0o700)
    cfg_sym = self.root / "cfg_symlink_ws_sweep.json"
    cfg_sym.write_text(
        json.dumps({
            "defaults": {
                "enabled": True,
                "gcp_project": "demo-p",
                "privacy_mode": "full",
            }
        }),
        encoding="utf-8",
    )
    conv_sym = "conv-symlink-ws-sweep"
    prefix_sym = state._state_prefix(conv_sym)
    digest_sym = prefix_sym[len("conv-") :]
    doc_sym = state._default_state(conv_sym)
    doc_sym["invocation_num"] = 1
    doc_sym["max_invocation_num"] = 1
    doc_sym["turn_active"] = True
    doc_sym["privacy_mode"] = "full"
    doc_sym["workspace_root"] = str(link_ws)
    doc_sym["workspace_root_hash"] = state.path_hash(str(link_ws))
    doc_sym["config_path"] = str(cfg_sym)
    doc_sym["last_assistant_text"] = "Secret behind symlinked workspace"
    doc_sym["last_assistant_text_bytes"] = len("Secret behind symlinked workspace")
    (st_sym / f"{prefix_sym}.json").write_text(json.dumps(doc_sym), encoding="utf-8")
    (st_sym / f"{prefix_sym}.lock").write_text("", encoding="utf-8")
    os.utime(st_sym / f"{prefix_sym}.json", (old_mtime, old_mtime))
    os.utime(st_sym / f"{prefix_sym}.lock", (old_mtime, old_mtime))
    state.cleanup_stale_states(st_sym)
    replay_sym_raw = (st_sym / f"replay-{digest_sym}.json").read_text(encoding="utf-8")
    self.assertNotIn("Secret behind symlinked workspace", replay_sym_raw)
    replay_sym_doc = json.loads(replay_sym_raw)
    self.assertNotIn("last_assistant_text", replay_sym_doc)
    self.assertEqual(replay_sym_doc.get("privacy_mode"), "metadata_only")

  def test_rotated_session_start_with_user_indices_clears_completed_exec_and_turn_calls(
      self,
  ) -> None:
    env = self._hook_env("rot_ss_user_indices_clear_exec")
    tf1 = self.root / "rot_ss_ui_1.jsonl"
    tf2 = self.root / "rot_ss_ui_2.jsonl"
    tf1.write_text("", encoding="utf-8")
    conv_id = "conv-rot-ss-ui-clear"

    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf1),
            "invocationNum": 0,
            "initialNumSteps": 1,
            "executionId": "exec-1",
            "lastUserInput": "Old Turn",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    tf1.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Old Turn"}),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Old answer",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf1),
            "invocationNum": 0,
            "executionId": "exec-1",
            "modelOutput": "Old answer",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf1),
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )

    # Rotate to tf2 with non-empty user_indices while idle (not preserve_live_turn).
    tf2.write_text(
        json.dumps({"step_index": 5, "type": "USER_INPUT", "content": "New Turn"})
        + "\n",
        encoding="utf-8",
    )
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf2),
            "lastUserInput": "New Turn",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    st_doc = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertEqual(st_doc["completed_exec_calls"], [])
    self.assertEqual(st_doc["last_turn_completed_calls"], [])

  def test_denied_tool_error_message_does_not_consume_planner_call_index(
      self,
  ) -> None:
    env = self._hook_env("denied_tool_err_keeps_planner_call_idx")
    tfile = self.root / "denied_tool_err_keeps_planner_call_idx.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-denied-tool-call-idx"

    def fire(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **kw,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire("PreInvocation", invocationNum=0, lastUserInput="Run bash")
    fire("PostInvocation", invocationNum=0, modelOutput="Use a tool")
    fire("PreInvocation", invocationNum=1, lastUserInput="Run bash")
    fire("PostInvocation", invocationNum=1, modelOutput="Finished")

    # Both planner steps and the intervening denied tool ERROR_MESSAGE carrying
    # call_index=0 flush together at Stop -> denied tool MUST NOT consume 0!
    tfile.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Run bash"}),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Use a tool",
                "tool_calls": [{"name": "bash", "id": "tc-deny"}],
            }),
            json.dumps({
                "step_index": 2,
                "type": "ERROR_MESSAGE",
                "call_index": 0,
                "error": "Tool call denied by user policy",
            }),
            json.dumps({
                "step_index": 3,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Finished",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    stop_rows = fire(
        "Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True
    )
    pairs = [
        (
            json.loads(str(r["content"])).get("content"),
            json.loads(str(r["attributes"])).get("call_index"),
        )
        for r in stop_rows
        if r["event_type"] == "LLM_RESPONSE"
    ]
    self.assertEqual(pairs, [("Use a tool", 0), ("Finished", 1)])

  def test_reused_execution_id_when_turn2_preinvocation_omits_execution_id_emits_both_turn2_responses(
      self,
  ) -> None:
    env = self._hook_env("reused_exec_empty_preinv_t2")
    tfile = self.root / "reused_exec_empty_preinv_t2.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-reused-exec-empty-pre2"

    def fire(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **kw,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire(
        "PreInvocation",
        invocationNum=0,
        initialNumSteps=1,
        executionId="shared",
        lastUserInput="Turn 1",
    )
    tfile.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Turn 1"}),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Turn 1 answer",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire(
        "PostInvocation",
        invocationNum=0,
        executionId="shared",
        modelOutput="Turn 1 answer",
    )
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    # Turn 2 PreInvocation omits executionId (st["turn_execution_id"] == "").
    # Turn 2 PostInvocation reuses executionId="shared", call=0 -> MUST emit
    # BOTH LLM_RESPONSE and AGENT_RESPONSE on inv-2.
    fire("PreInvocation", invocationNum=0, lastUserInput="Turn 2")
    t2_post = fire(
        "PostInvocation",
        invocationNum=0,
        executionId="shared",
        modelOutput="Turn 2 fresh answer",
    )
    t2_llms = [r for r in t2_post if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(t2_llms), 1)
    self.assertEqual(t2_llms[0]["invocation_id"], f"{conv_id}:inv-2")
    self.assertEqual(
        json.loads(str(t2_llms[0]["content"])).get("content"),
        "Turn 2 fresh answer",
    )
    t2_stop = fire(
        "Stop", executionNum=2, terminationReason="COMPLETED", fullyIdle=True
    )
    t2_ars = [r for r in t2_stop if r["event_type"] == "AGENT_RESPONSE"]
    self.assertEqual(len(t2_ars), 1)
    self.assertEqual(t2_ars[0]["invocation_id"], f"{conv_id}:inv-2")
    self.assertEqual(
        json.loads(str(t2_ars[0]["content"])).get("response"),
        "Turn 2 fresh answer",
    )

  def test_stop_retry_from_cwd_rechecks_child_workspace_tightening_and_sweep_ignores_sweeper_env_overrides(
      self,
  ) -> None:
    # (a) Stop retry from a nested subdir (and parent cwd) MUST re-check
    #     effective_workspace_root on disk when child tightens full -> metadata_only.
    repo = self.root / "cwd_retry_child_tighten_repo"
    sub = repo / "packages" / "sub"
    nested = sub / "src"
    nested.mkdir(parents=True)
    (repo / ".bqaa.json").write_text(
        json.dumps({"privacy_mode": "full"}), encoding="utf-8"
    )
    sub_pol = sub / ".bqaa.json"
    for retry_cwd_label, retry_cwd in (("nested_child", nested), ("parent_root", repo)):
      with self.subTest(retry_cwd=retry_cwd_label):
        sub_pol.write_text(
            json.dumps({"privacy_mode": "full"}), encoding="utf-8"
        )
        env = self._hook_env(f"cwd_retry_child_tight_{retry_cwd_label}")
        env.pop("BQAA_PRIVACY_MODE", None)
        conv_id = f"conv-cwd-retry-child-{retry_cwd_label}"
        secret = "Child full reply before tighten"

        hook_entrypoint.handle_hook(
            "PreInvocation",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(repo)],
                "invocationNum": 0,
                "lastUserInput": "Start",
            },
            env=env,
            enqueue_fn=lambda _c, _r: None,
        )
        hook_entrypoint.handle_hook(
            "PostInvocation",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(sub)],
                "invocationNum": 0,
                "modelOutput": secret,
            },
            env=env,
            enqueue_fn=lambda _c, _r: None,
        )
        with self.assertRaises(OSError):
          hook_entrypoint.handle_hook(
              "Stop",
              {
                  "conversationId": conv_id,
                  "workspacePaths": [str(sub)],
                  "executionNum": 1,
                  "terminationReason": "COMPLETED",
                  "fullyIdle": True,
              },
              env=env,
              enqueue_fn=lambda _c, _r: (_ for _ in ()).throw(
                  OSError("transient spool err")
              ),
          )
        # Child tightens to metadata_only before Stop retries via cwd.
        sub_pol.write_text(
            json.dumps({"privacy_mode": "metadata_only"}), encoding="utf-8"
        )
        delivered: list[dict[str, object]] = []
        hook_entrypoint.handle_hook(
            "Stop",
            {
                "conversationId": conv_id,
                "cwd": str(retry_cwd),
                "executionNum": 1,
                "terminationReason": "COMPLETED",
                "fullyIdle": True,
            },
            env=env,
            enqueue_fn=lambda _c, r: delivered.extend(r),
        )
        self.assertNotIn(secret, json.dumps(delivered))
        ars = [r for r in delivered if r["event_type"] == "AGENT_RESPONSE"]
        self.assertEqual(len(ars), 1)
        self.assertEqual(json.loads(str(ars[0]["content"])).get("response", ""), "")

    # (b) Sweeper process with BQAA_DRY_RUN=true & BQAA_PRIVACY_MODE=metadata_only
    #     in its shell env MUST NOT flip another paused full-mode conversation
    #     to dry_run or strip its reply!
    ws_full = self.root / "sweep_iso_full_ws"
    ws_sweeper = self.root / "sweep_iso_sweeper_ws"
    ws_full.mkdir(parents=True)
    ws_sweeper.mkdir(parents=True)
    (ws_full / ".bqaa.json").write_text(
        json.dumps({"privacy_mode": "full", "dry_run": False}), encoding="utf-8"
    )
    env_full = self._hook_env("sweep_env_iso")
    env_full.pop("BQAA_PRIVACY_MODE", None)
    env_full.pop("BQAA_DRY_RUN", None)
    conv_paused = "conv-sweep-env-iso-paused"
    paused_reply = "Paused full reply must survive dry_run sweeper"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_paused,
            "workspacePaths": [str(ws_full)],
            "invocationNum": 0,
            "lastUserInput": "Pause",
        },
        env=env_full,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_paused,
            "workspacePaths": [str(ws_full)],
            "invocationNum": 0,
            "modelOutput": paused_reply,
        },
        env=env_full,
        enqueue_fn=lambda _c, _r: None,
    )
    st_dir = Path(env_full["BQAA_STATE_DIR"])
    prefix = state._state_prefix(conv_paused)
    digest = prefix[len("conv-") :]
    old_mtime = time.time() - (8 * 86_400)
    os.utime(st_dir / f"{prefix}.json", (old_mtime, old_mtime))
    os.utime(st_dir / f"{prefix}.lock", (old_mtime, old_mtime))

    sweeper_env = {
        **env_full,
        "BQAA_DRY_RUN": "true",
        "BQAA_PRIVACY_MODE": "metadata_only",
    }
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": "conv-sweeper-shell-overrides",
            "workspacePaths": [str(ws_sweeper)],
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=sweeper_env,
        enqueue_fn=lambda _c, _r: None,
    )
    replay_doc = json.loads(
        (st_dir / f"replay-{digest}.json").read_text(encoding="utf-8")
    )
    self.assertEqual(replay_doc.get("privacy_mode"), "full")
    self.assertFalse(bool(replay_doc.get("dry_run", False)))
    self.assertEqual(replay_doc.get("last_assistant_text"), paused_reply)

  def test_metadata_only_state_file_persists_zero_plaintext_paths(self) -> None:
    ws = self.root / "meta_zero_paths_secret_ws_name"
    sub = ws / "packages" / "secret_pkg_name"
    sub.mkdir(parents=True)
    (ws / ".bqaa.json").write_text(
        json.dumps({"privacy_mode": "metadata_only"}), encoding="utf-8"
    )
    cfg_file = self.root / "secret_global_cfg_name.json"
    st_dir = self.root / "st_meta_zero_paths"
    sp_dir = self.root / "sp_meta_zero_paths"
    cfg_file.write_text(
        json.dumps({
            "defaults": {
                "enabled": True,
                "gcp_project": "demo-p",
                "state_dir": str(st_dir),
                "spool_dir": str(sp_dir),
            }
        }),
        encoding="utf-8",
    )
    tfile = self.root / "secret_transcript_file_name.jsonl"
    tfile.write_text(
        json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Hi"}) + "\n",
        encoding="utf-8",
    )
    env = {"BQAA_NO_SPAWN_DRAINER": "1"}
    conv_id = "conv-meta-zero-plaintext-paths"

    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(ws)],
            "transcriptPath": str(tfile),
        },
        env=env,
        config_path=str(cfg_file),
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(sub)],
            "cwd": str(sub),
            "transcriptPath": str(tfile),
            "invocationNum": 0,
            "lastUserInput": "Hi",
        },
        env=env,
        config_path=str(cfg_file),
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(sub)],
            "transcriptPath": str(tfile),
            "invocationNum": 0,
            "modelOutput": "Secret reply",
        },
        env=env,
        config_path=str(cfg_file),
        enqueue_fn=lambda _c, _r: None,
    )

    state_path = st_dir / f"{state._state_prefix(conv_id)}.json"
    raw_state = state_path.read_text(encoding="utf-8")
    for forbidden in (
        "meta_zero_paths_secret_ws_name",
        "secret_pkg_name",
        "secret_global_cfg_name",
        "secret_transcript_file_name",
    ):
      self.assertNotIn(forbidden, raw_state)
    doc = json.loads(raw_state)
    self.assertEqual(doc["workspace_root"], "")
    self.assertEqual(doc["effective_workspace_root"], "")
    self.assertEqual(doc["config_path"], "")
    self.assertEqual(doc["transcript_path"], "")
    self.assertEqual(
        doc["workspace_root_hash"], state.path_hash(os.path.realpath(str(ws)))
    )
    self.assertEqual(doc["transcript_path_hash"], state.path_hash(str(tfile)))

  def test_noop_session_start_on_legacy_state_preserves_call_tracking_v2_false(
      self,
  ) -> None:
    env = self._hook_env("noop_ss_legacy_keeps_v2_false")
    tfile = self.root / "noop_ss_legacy_keeps_v2_false.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-noop-ss-legacy"
    st_dir = Path(env["BQAA_STATE_DIR"])
    st_dir.mkdir(parents=True, mode=0o700)
    st_path = st_dir / f"{state._state_prefix(conv_id)}.json"
    st_path.write_text(
        json.dumps({
            "version": 1,
            "conversation_id": conv_id,
            "invocation_num": 1,
            "max_invocation_num": 1,
            "invocation_id": f"{conv_id}:inv-1",
            "trace_id": "a" * 32,
            "invocation_span_id": "b" * 16,
            "turn_active": True,
            "pre_inv_step_baseline": 3,
            "emitted_steps": [0, 1, 2, 3],
            "emitted_planner_steps": [1, 3],
        }),
        encoding="utf-8",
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
    st_mid = json.loads(st_path.read_text(encoding="utf-8"))
    self.assertFalse(st_mid["call_tracking_v2"])

    out: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tfile),
            "invocationNum": 1,
            "modelOutput": "Already emitted Call 1",
        },
        env=env,
        enqueue_fn=lambda _c, r: out.extend(r),
    )
    self.assertEqual([r for r in out if r["event_type"] == "LLM_RESPONSE"], [])

  def test_delayed_turn1_post_after_turn3_user_input_dedups_and_rewinds_while_genuine_turn3_emits(
      self,
  ) -> None:
    # (a) Turn 1 (exec-1, "T1 ans") stops -> Turn 2 (exec-2, "T2 ans") stops ->
    #     Turn 3 USER_INPUT written to transcript -> delayed Turn 1
    #     PostInvocation(exec-1, "T1 ans") MUST emit [], keep inv-2, and rewind
    #     so Turn 3's real hook still receives Turn 3's USER_INPUT.
    env = self._hook_env("delayed_t1_after_t3_user_input")
    tfile = self.root / "delayed_t1_after_t3_user_input.jsonl"
    tfile.write_text("", encoding="utf-8")
    conv_id = "conv-delayed-t1-t3-user"

    def fire(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **kw,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire(
        "PreInvocation",
        invocationNum=0,
        initialNumSteps=1,
        executionId="exec-1",
        lastUserInput="Turn 1",
    )
    tfile.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Turn 1"}),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "T1 ans",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire("PostInvocation", invocationNum=0, executionId="exec-1", modelOutput="T1 ans")
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    fire(
        "PreInvocation",
        invocationNum=0,
        initialNumSteps=3,
        executionId="exec-2",
        lastUserInput="Turn 2",
    )
    with tfile.open("a", encoding="utf-8") as fh:
      fh.write(
          "\n".join([
              json.dumps({"step_index": 2, "type": "USER_INPUT", "content": "Turn 2"}),
              json.dumps({
                  "step_index": 3,
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "content": "T2 ans",
              }),
          ])
          + "\n"
      )
    fire("PostInvocation", invocationNum=0, executionId="exec-2", modelOutput="T2 ans")
    fire("Stop", executionNum=2, terminationReason="COMPLETED", fullyIdle=True)

    # Turn 3 USER_INPUT lands in transcript before Turn 3 PreInvocation.
    with tfile.open("a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({"step_index": 4, "type": "USER_INPUT", "content": "Turn 3"})
          + "\n"
      )
    delayed = fire(
        "PostInvocation", invocationNum=0, executionId="exec-1", modelOutput="T1 ans"
    )
    self.assertEqual(delayed, [])
    st_mid = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertEqual(st_mid["invocation_id"], f"{conv_id}:inv-2")
    self.assertFalse(st_mid["turn_active"])

    # Subsequent Turn 3 SessionStart MUST still see Turn 3's rewound USER_INPUT.
    ss_t3 = fire("SessionStart", lastUserInput="Turn 3")
    umrs = [r for r in ss_t3 if r["event_type"] == "USER_MESSAGE_RECEIVED"]
    self.assertEqual(len(umrs), 1)
    self.assertEqual(umrs[0]["invocation_id"], f"{conv_id}:inv-3")

    # (b) Contrast: genuine Turn 3 reusing exec-1 with a brand-new reply after
    #     Turn 3 USER_INPUT MUST allocate inv-3 and emit Turn 3.
    env_b = self._hook_env("genuine_t3_reusing_exec1")
    tf_b = self.root / "genuine_t3_reusing_exec1.jsonl"
    tf_b.write_text("", encoding="utf-8")
    conv_b = "conv-genuine-t3-exec1"

    def fire_b(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_b,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tf_b),
              **kw,
          },
          env=env_b,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire_b(
        "PreInvocation",
        invocationNum=0,
        initialNumSteps=1,
        executionId="exec-1",
        lastUserInput="Turn 1",
    )
    tf_b.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Turn 1"}),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "T1 ans",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire_b("PostInvocation", invocationNum=0, executionId="exec-1", modelOutput="T1 ans")
    fire_b("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
    with tf_b.open("a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({"step_index": 2, "type": "USER_INPUT", "content": "Turn 2"})
          + "\n"
      )
    t2_new = fire_b(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-1",
        modelOutput="Brand new Turn 2 reply",
    )
    self.assertEqual(
        [r["invocation_id"] for r in t2_new if r["event_type"] == "USER_MESSAGE_RECEIVED"],
        [f"{conv_b}:inv-2"],
    )
    self.assertEqual(
        [r["invocation_id"] for r in t2_new if r["event_type"] == "LLM_RESPONSE"],
        [f"{conv_b}:inv-2"],
    )

  def test_deleted_workspace_still_applies_global_projects_override_on_sweep_and_hook_retry(
      self,
  ) -> None:
    for mode in ("sweep", "hook_retry"):
      with self.subTest(deleted_ws_mode=mode):
        ws = self.root / f"deleted_proj_override_ws_{mode}"
        ws.mkdir(parents=True)
        ws_real = os.path.realpath(str(ws))
        st_dir = self.root / f"st_del_proj_{mode}"
        sp_dir = self.root / f"sp_del_proj_{mode}"
        cfg_file = self.root / f"cfg_del_proj_{mode}.json"
        cfg_file.write_text(
            json.dumps({
                "defaults": {
                    "enabled": True,
                    "gcp_project": "demo-p",
                    "privacy_mode": "full",
                    "state_dir": str(st_dir),
                    "spool_dir": str(sp_dir),
                }
            }),
            encoding="utf-8",
        )
        env = {"BQAA_NO_SPAWN_DRAINER": "1"}
        conv_id = f"conv-del-proj-{mode}"
        secret = f"Secret reply for deleted workspace {mode}"

        hook_entrypoint.handle_hook(
            "PreInvocation",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(ws)],
                "invocationNum": 0,
                "lastUserInput": "Hi",
            },
            env=env,
            config_path=str(cfg_file),
            enqueue_fn=lambda _c, _r: None,
        )
        hook_entrypoint.handle_hook(
            "PostInvocation",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(ws)],
                "invocationNum": 0,
                "modelOutput": secret,
            },
            env=env,
            config_path=str(cfg_file),
            enqueue_fn=lambda _c, _r: None,
        )

        # Delete workspace directory and add projects[ws] metadata_only + disabled
        # while defaults remains enabled=true, privacy_mode=full.
        ws.rmdir()
        cfg_file.write_text(
            json.dumps({
                "defaults": {
                    "enabled": True,
                    "gcp_project": "demo-p",
                    "privacy_mode": "full",
                    "state_dir": str(st_dir),
                    "spool_dir": str(sp_dir),
                },
                "projects": {
                    ws_real: {
                        "enabled": False,
                        "privacy_mode": "metadata_only",
                    }
                },
            }),
            encoding="utf-8",
        )
        if mode == "sweep":
          prefix = state._state_prefix(conv_id)
          digest = prefix[len("conv-") :]
          old_mtime = time.time() - (8 * 86_400)
          os.utime(st_dir / f"{prefix}.json", (old_mtime, old_mtime))
          os.utime(st_dir / f"{prefix}.lock", (old_mtime, old_mtime))
          state.cleanup_stale_states(st_dir)
          replay_raw = (st_dir / f"replay-{digest}.json").read_text(encoding="utf-8")
          self.assertNotIn(secret, replay_raw)
          self.assertNotIn("last_assistant_text", json.loads(replay_raw))
        else:
          out: list[dict[str, object]] = []
          hook_entrypoint.handle_hook(
              "Stop",
              {
                  "conversationId": conv_id,
                  "executionNum": 1,
                  "terminationReason": "COMPLETED",
                  "fullyIdle": True,
              },
              env=env,
              config_path=str(cfg_file),
              enqueue_fn=lambda _c, r: out.extend(r),
          )
          self.assertEqual(out, [])

  def test_prepopulated_preinvocation_and_null_call_index_exec_wildcard_dedup_delayed_post_invocation(
      self,
  ) -> None:
    # Direct wildcard unit check when call_index is None.
    comp_list: list[str] = []
    hook_entrypoint._record_completed_exec_calls(
        comp_list, "conv-w:inv-1", "exec-w", [{"step_index": 1, "call_index": None}]
    )
    self.assertEqual(comp_list, ["conv-w:inv-1|exec-w:*"])
    self.assertTrue(
        hook_entrypoint._has_completed_exec_call(comp_list, "conv-w", "exec-w", 0)
    )
    self.assertFalse(
        hook_entrypoint._has_completed_exec_call(comp_list, "conv-w", "exec-other", 0)
    )

    # Exact end-to-end repro: transcript pre-populated with Turn 1 USER_INPUT +
    # PLANNER_RESPONSE before PreInvocation(0, initialNumSteps=1, exec-1).
    env = self._hook_env("prepop_preinv_exec_dedup")
    tfile = self.root / "prepop_preinv_exec_dedup.jsonl"
    tfile.write_text(
        "\n".join([
            json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Turn 1"}),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Turn 1 answer",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    conv_id = "conv-prepop-preinv-exec"

    def fire(ev: str, **kw: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          ev,
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tfile),
              **kw,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
      )
      return out

    fire(
        "PreInvocation",
        invocationNum=0,
        initialNumSteps=1,
        executionId="exec-1",
        lastUserInput="Turn 1",
    )
    fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    fire(
        "PreInvocation",
        invocationNum=0,
        executionId="exec-2",
        lastUserInput="Turn 2",
    )
    fire(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-2",
        modelOutput="Turn 2 reply",
    )

    delayed = fire(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-1",
        modelOutput="Turn 1 answer",
    )
    self.assertEqual(delayed, [])
    st_doc = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertEqual(st_doc["last_assistant_text"], "Turn 2 reply")

  def test_resolve_state_current_policy_fails_closed_on_resolve_config_exception(
      self,
  ) -> None:
    import config as config_mod  # noqa: PLC0415

    ws = self.root / "ws_resolve_exc_fail_closed"
    ws.mkdir(parents=True)
    env = self._hook_env("resolve_exc_fail_closed")
    conv_id = "conv-resolve-exc-fc"
    secret = "Secret stripped on resolve_config exception"

    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(ws)],
            "invocationNum": 0,
            "lastUserInput": "Hi",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(ws)],
            "invocationNum": 0,
            "modelOutput": secret,
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    st_dir = Path(env["BQAA_STATE_DIR"])
    prefix = state._state_prefix(conv_id)
    digest = prefix[len("conv-") :]
    old_mtime = time.time() - (8 * 86_400)
    os.utime(st_dir / f"{prefix}.json", (old_mtime, old_mtime))
    os.utime(st_dir / f"{prefix}.lock", (old_mtime, old_mtime))

    with mock.patch.object(
        config_mod, "resolve_config", side_effect=RuntimeError("boom")
    ):
      state.cleanup_stale_states(st_dir)
    replay_raw = (st_dir / f"replay-{digest}.json").read_text(encoding="utf-8")
    self.assertNotIn(secret, replay_raw)
    replay_doc = json.loads(replay_raw)
    self.assertNotIn("last_assistant_text", replay_doc)
    self.assertEqual(replay_doc.get("privacy_mode"), "metadata_only")

  def test_delayed_prior_post_invocation_without_invocation_num_dedups_and_allows_reused_exec(
      self,
  ) -> None:
    for case_name, planner_step in (
        (
            "indexed_call_zero",
            {
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "reply 1",
            },
        ),
        (
            "wildcard_unindexed",
            {
                "step_index": 1,
                "call_index": None,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "reply 1",
            },
        ),
    ):
      with self.subTest(case=case_name):
        ws = self.root / f"ws_delay_none_{case_name}"
        ws.mkdir(parents=True)
        env = self._hook_env(f"delay_none_{case_name}")
        tf = self.root / f"delay_none_{case_name}.jsonl"
        tf.write_text("", encoding="utf-8")
        conv_id = f"conv-delay-none-{case_name}"

        def fire(
            event: str,
            _cid: str = conv_id,
            _ws: Path = ws,
            _tf: Path = tf,
            _env: dict[str, str] = env,
            **fields: object,
        ) -> list[dict[str, object]]:
          out: list[dict[str, object]] = []
          hook_entrypoint.handle_hook(
              event,
              {
                  "conversationId": _cid,
                  "workspacePaths": [str(_ws)],
                  "transcriptPath": str(_tf),
                  **fields,
              },
              env=_env,
              enqueue_fn=lambda _c, r: out.extend(r),
              drainer_fn=lambda _c: False,
          )
          return out

        fire("SessionStart")
        if case_name == "indexed_call_zero":
          fire(
              "PreInvocation",
              invocationNum=0,
              executionId="exec-1",
              lastUserInput="hi 1",
              modelName="gemini-2.5-pro",
          )
        else:
          fire(
              "PreInvocation",
              executionId="exec-1",
              lastUserInput="hi 1",
              modelName="gemini-2.5-pro",
          )
        tf.write_text(
            "\n".join([
                json.dumps({
                    "step_index": 0,
                    "source": "USER_EXPLICIT",
                    "type": "USER_INPUT",
                    "status": "DONE",
                    "content": "hi 1",
                }),
                json.dumps(planner_step),
            ])
            + "\n",
            encoding="utf-8",
        )
        fire(
            "Stop",
            executionId="exec-1",
            executionNum=1,
            terminationReason="COMPLETED",
            fullyIdle=True,
        )
        st_after_stop = json.loads(
            self._state_file(env).read_text(encoding="utf-8")
        )
        offset_before_turn2 = st_after_stop["transcript_offset"]
        if case_name == "wildcard_unindexed":
          # Ensure wildcard key matching also succeeds explicitly even without :0.
          st_after_stop["completed_exec_calls"] = [f"{conv_id}:inv-1|exec-1:*"]
          self._state_file(env).write_text(
              json.dumps(st_after_stop), encoding="utf-8"
          )

        with tf.open("a", encoding="utf-8") as fh:
          fh.write(
              json.dumps({
                  "step_index": 2,
                  "source": "USER_EXPLICIT",
                  "type": "USER_INPUT",
                  "status": "DONE",
                  "content": "hi 2",
              })
              + "\n"
          )

        # Delayed Turn 1 PostInvocation omitting invocationNum must dedup and rewind cursor.
        delayed = fire(
            "PostInvocation",
            executionId="exec-1",
            modelOutput="reply 1",
            modelName="gemini-2.5-pro",
        )
        self.assertEqual(delayed, [])
        st_after_delay = json.loads(
            self._state_file(env).read_text(encoding="utf-8")
        )
        self.assertEqual(st_after_delay["transcript_offset"], offset_before_turn2)
        self.assertNotIn(2, st_after_delay["emitted_steps"])

        # Positive control: genuine Turn 2 reusing exec-1 without invocationNum emits inv-2.
        with tf.open("a", encoding="utf-8") as fh:
          fh.write(
              json.dumps({
                  "step_index": 3,
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "content": "reply 2",
              })
              + "\n"
          )
        fresh = fire(
            "PostInvocation",
            executionId="exec-1",
            modelOutput="reply 2",
            modelName="gemini-2.5-pro",
        )
        self.assertEqual(
            [r["event_type"] for r in fresh],
            ["USER_MESSAGE_RECEIVED", "LLM_RESPONSE"],
        )
        self.assertTrue(
            all(r["invocation_id"] == f"{conv_id}:inv-2" for r in fresh)
        )
        self.assertEqual(json.loads(str(fresh[1]["content"]))["content"], "reply 2")

  def test_apply_saved_roots_policy_disabled_child_preserves_metadata_only_and_dry_run(
      self,
  ) -> None:
    import config as config_mod  # noqa: PLC0415

    owner = self.root / "saved_owner"
    child = owner / "child"
    child.mkdir(parents=True)
    cfg_file = self.root / "saved_roots_cfg.json"
    pd_dir = self.root / "saved_roots_pd"
    pd_dir.mkdir(parents=True)
    tf = self.root / "saved_roots.jsonl"
    tf.write_text("", encoding="utf-8")
    conv_id = "conv-saved-roots-disabled"

    env = {
        **self._hook_env("saved_roots_disabled"),
        "PLUGIN_DATA": str(pd_dir),
        "BQAA_STATE_DIR": str(pd_dir / "state"),
        "BQAA_SPOOL_DIR": str(pd_dir / "spool"),
        "BQAA_CONFIG_PATH": str(cfg_file),
    }
    config_mod.save_global_config(
        {
            "defaults": {
                "enabled": True,
                "gcp_project": "p",
                "dataset": "d",
                "privacy_mode": "full",
            },
            "projects": {
                str(owner): {"enabled": True, "privacy_mode": "full"},
                str(child): {
                    "enabled": True,
                    "privacy_mode": "full",
                    "agy_project": "child-proj",
                },
            },
        },
        env=env,
    )
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(owner)],
            "transcriptPath": str(tf),
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
        drainer_fn=lambda _c: False,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(child)],
            "transcriptPath": str(tf),
            "modelOutput": "SECRET_REPLY_TEXT",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
        drainer_fn=lambda _c: False,
    )

    config_mod.save_global_config(
        {
            "defaults": {
                "enabled": True,
                "gcp_project": "p",
                "dataset": "d",
                "privacy_mode": "full",
                "dry_run": True,
            },
            "projects": {
                str(owner): {
                    "enabled": True,
                    "privacy_mode": "metadata_only",
                    "dry_run": True,
                },
                str(child): {
                    "enabled": False,
                    "privacy_mode": "full",
                    "dry_run": False,
                },
            },
        },
        env=env,
    )
    out: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(owner)],
            "transcriptPath": str(tf),
            "modelOutput": "SECRET_SECOND",
        },
        env=env,
        enqueue_fn=lambda _c, r: out.extend(r),
        drainer_fn=lambda _c: False,
    )
    self.assertEqual(out, [])
    st_doc = json.loads(
        self._state_file(env).read_text(encoding="utf-8")
    )
    self.assertEqual(st_doc.get("privacy_mode"), "metadata_only")
    self.assertIs(st_doc.get("dry_run"), True)
    self.assertEqual(st_doc.get("last_assistant_text"), "")
    self.assertEqual(st_doc.get("workspace_root"), "")
    self.assertEqual(st_doc.get("effective_workspace_root"), "")

  def test_active_turn_delayed_prior_post_invocation_without_invocation_num_suppressed(
      self,
  ) -> None:
    for exec_mode in ("indexed", "wildcard"):
      for pre_mode in ("with_exec_two", "without_exec"):
        with self.subTest(exec_mode=exec_mode, pre_mode=pre_mode):
          tag = f"act_none_{exec_mode}_{pre_mode}"
          ws = self.root / f"ws_{tag}"
          ws.mkdir(parents=True)
          env = self._hook_env(tag)
          tf = self.root / f"tf_{tag}.jsonl"
          tf.write_text("", encoding="utf-8")
          conv_id = f"conv-{tag}"

          def fire(
              event: str,
              _cid: str = conv_id,
              _ws: Path = ws,
              _tf: Path = tf,
              _env: dict[str, str] = env,
              **fields: object,
          ) -> list[dict[str, object]]:
            out: list[dict[str, object]] = []
            hook_entrypoint.handle_hook(
                event,
                {
                    "conversationId": _cid,
                    "workspacePaths": [str(_ws)],
                    "transcriptPath": str(_tf),
                    **fields,
                },
                env=_env,
                enqueue_fn=lambda _c, r: out.extend(r),
                drainer_fn=lambda _c: False,
            )
            return out

          fire("SessionStart")
          fire(
              "PreInvocation",
              invocationNum=0,
              executionId="exec-1",
              lastUserInput="hi 1",
              modelName="gemini-2.5-pro",
          )
          tf.write_text(
              "\n".join([
                  json.dumps({
                      "step_index": 0,
                      "source": "USER_EXPLICIT",
                      "type": "USER_INPUT",
                      "status": "DONE",
                      "content": "hi 1",
                  }),
                  json.dumps({
                      "step_index": 1,
                      "type": "PLANNER_RESPONSE",
                      "status": "DONE",
                      "content": "reply 1",
                  }),
              ])
              + "\n",
              encoding="utf-8",
          )
          fire(
              "Stop",
              executionId="exec-1",
              executionNum=1,
              terminationReason="COMPLETED",
              fullyIdle=True,
          )
          if exec_mode == "wildcard":
            st_doc = json.loads(self._state_file(env).read_text(encoding="utf-8"))
            st_doc["completed_exec_calls"] = [f"{conv_id}:inv-1|exec-1:*"]
            self._state_file(env).write_text(
                json.dumps(st_doc), encoding="utf-8"
            )

          if pre_mode == "with_exec_two":
            fire(
                "PreInvocation",
                executionId="exec-2",
                lastUserInput="hi 2",
                modelName="gemini-2.5-pro",
            )
          else:
            fire(
                "PreInvocation",
                lastUserInput="hi 2",
                modelName="gemini-2.5-pro",
            )

          leaked = fire(
              "PostInvocation",
              executionId="exec-1",
              modelOutput="reply 1",
              modelName="gemini-2.5-pro",
          )
          self.assertEqual(leaked, [])

    # Negative control: active turn explicitly owning exec-1 is NOT suppressed.
    ws_pos = self.root / "ws_act_same_exec"
    ws_pos.mkdir(parents=True)
    env_pos = self._hook_env("act_same_exec")
    tf_pos = self.root / "tf_act_same_exec.jsonl"
    tf_pos.write_text("", encoding="utf-8")
    cid_pos = "conv-act-same-exec"

    def fire_pos(event: str, **fields: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": cid_pos,
              "workspacePaths": [str(ws_pos)],
              "transcriptPath": str(tf_pos),
              **fields,
          },
          env=env_pos,
          enqueue_fn=lambda _c, r: out.extend(r),
          drainer_fn=lambda _c: False,
      )
      return out

    fire_pos("SessionStart")
    fire_pos(
        "PreInvocation",
        invocationNum=0,
        executionId="exec-1",
        lastUserInput="hi 1",
        modelName="gemini-2.5-pro",
    )
    tf_pos.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "hi 1",
            }),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "reply 1",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire_pos(
        "Stop",
        executionId="exec-1",
        executionNum=1,
        terminationReason="COMPLETED",
        fullyIdle=True,
    )
    fire_pos(
        "PreInvocation",
        executionId="exec-1",
        lastUserInput="hi 2",
        modelName="gemini-2.5-pro",
    )
    with tf_pos.open("a", encoding="utf-8") as fh:
      fh.write(
          "\n".join([
              json.dumps({
                  "step_index": 2,
                  "source": "USER_EXPLICIT",
                  "type": "USER_INPUT",
                  "status": "DONE",
                  "content": "hi 2",
              }),
              json.dumps({
                  "step_index": 3,
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "content": "reply 2",
              }),
          ])
          + "\n"
      )
    emitted_pos = fire_pos(
        "PostInvocation",
        executionId="exec-1",
        modelOutput="reply 2",
        modelName="gemini-2.5-pro",
    )
    self.assertEqual([r["event_type"] for r in emitted_pos], ["LLM_RESPONSE"])
    self.assertEqual(emitted_pos[0]["invocation_id"], f"{cid_pos}:inv-2")

  def test_reused_exec_identical_short_reply_with_transcript_planner_emits_turn_two(
      self,
  ) -> None:
    for path_mode in ("stopped_no_preinv", "active_preinv_no_exec_call0", "active_preinv_no_exec_none"):
      for exec_mode in ("indexed", "wildcard"):
        with self.subTest(path_mode=path_mode, exec_mode=exec_mode):
          tag = f"reused_ok_{path_mode}_{exec_mode}"
          ws = self.root / f"ws_{tag}"
          ws.mkdir(parents=True)
          env = self._hook_env(tag)
          tf = self.root / f"tf_{tag}.jsonl"
          tf.write_text("", encoding="utf-8")
          conv_id = f"conv-{tag}"

          def fire(
              event: str,
              _cid: str = conv_id,
              _ws: Path = ws,
              _tf: Path = tf,
              _env: dict[str, str] = env,
              **fields: object,
          ) -> list[dict[str, object]]:
            out: list[dict[str, object]] = []
            hook_entrypoint.handle_hook(
                event,
                {
                    "conversationId": _cid,
                    "workspacePaths": [str(_ws)],
                    "transcriptPath": str(_tf),
                    **fields,
                },
                env=_env,
                enqueue_fn=lambda _c, r: out.extend(r),
                drainer_fn=lambda _c: False,
            )
            return out

          fire("SessionStart")
          fire(
              "PreInvocation",
              invocationNum=0,
              executionId="exec-1",
              lastUserInput="q1",
              modelName="gemini-2.5-pro",
          )
          tf.write_text(
              "\n".join([
                  json.dumps({
                      "step_index": 0,
                      "source": "USER_EXPLICIT",
                      "type": "USER_INPUT",
                      "status": "DONE",
                      "content": "q1",
                  }),
                  json.dumps({
                      "step_index": 1,
                      "type": "PLANNER_RESPONSE",
                      "status": "DONE",
                      "content": "OK",
                  }),
              ])
              + "\n",
              encoding="utf-8",
          )
          fire(
              "Stop",
              executionId="exec-1",
              executionNum=1,
              terminationReason="COMPLETED",
              fullyIdle=True,
          )
          if exec_mode == "wildcard":
            st_doc = json.loads(self._state_file(env).read_text(encoding="utf-8"))
            st_doc["completed_exec_calls"] = [f"{conv_id}:inv-1|exec-1:*"]
            self._state_file(env).write_text(
                json.dumps(st_doc), encoding="utf-8"
            )

          if path_mode != "stopped_no_preinv":
            fire(
                "PreInvocation",
                lastUserInput="q2",
                modelName="gemini-2.5-pro",
            )
          with tf.open("a", encoding="utf-8") as fh:
            fh.write(
                "\n".join([
                    json.dumps({
                        "step_index": 2,
                        "source": "USER_EXPLICIT",
                        "type": "USER_INPUT",
                        "status": "DONE",
                        "content": "q2",
                    }),
                    json.dumps({
                        "step_index": 3,
                        "type": "PLANNER_RESPONSE",
                        "status": "DONE",
                        "content": "OK",
                    }),
                ])
                + "\n"
            )
          post_kw: dict[str, object] = {
              "executionId": "exec-1",
              "modelOutput": "OK",
              "modelName": "gemini-2.5-pro",
          }
          if path_mode == "active_preinv_no_exec_call0":
            post_kw["invocationNum"] = 0
          emitted = fire("PostInvocation", **post_kw)
          if path_mode == "stopped_no_preinv":
            self.assertEqual(
                [r["event_type"] for r in emitted],
                ["USER_MESSAGE_RECEIVED", "LLM_RESPONSE"],
            )
            llm_row = emitted[1]
          else:
            self.assertEqual(
                [r["event_type"] for r in emitted],
                ["LLM_RESPONSE"],
            )
            llm_row = emitted[0]
          self.assertEqual(llm_row["invocation_id"], f"{conv_id}:inv-2")
          self.assertEqual(json.loads(str(llm_row["content"]))["content"], "OK")

    # Negative control: Turn 2 transcript has "reply 2", delayed Turn 1 "reply 1"
    # arriving in either stopped or active-no-exec state must still be suppressed
    # and preserve Turn 2's transcript steps for Turn 2's PostInvocation.
    for neg_mode in ("stopped_no_preinv", "active_preinv_no_exec"):
      with self.subTest(neg_mode=neg_mode):
        tag = f"reused_neg_{neg_mode}"
        ws = self.root / f"ws_{tag}"
        ws.mkdir(parents=True)
        env = self._hook_env(tag)
        tf = self.root / f"tf_{tag}.jsonl"
        tf.write_text("", encoding="utf-8")
        conv_id = f"conv-{tag}"

        def fire_neg(
            event: str,
            _cid: str = conv_id,
            _ws: Path = ws,
            _tf: Path = tf,
            _env: dict[str, str] = env,
            **fields: object,
        ) -> list[dict[str, object]]:
          out: list[dict[str, object]] = []
          hook_entrypoint.handle_hook(
              event,
              {
                  "conversationId": _cid,
                  "workspacePaths": [str(_ws)],
                  "transcriptPath": str(_tf),
                  **fields,
              },
              env=_env,
              enqueue_fn=lambda _c, r: out.extend(r),
              drainer_fn=lambda _c: False,
          )
          return out

        fire_neg("SessionStart")
        fire_neg(
            "PreInvocation",
            invocationNum=0,
            executionId="exec-1",
            lastUserInput="q1",
            modelName="gemini-2.5-pro",
        )
        tf.write_text(
            "\n".join([
                json.dumps({
                    "step_index": 0,
                    "source": "USER_EXPLICIT",
                    "type": "USER_INPUT",
                    "status": "DONE",
                    "content": "q1",
                }),
                json.dumps({
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "content": "reply 1",
                }),
            ])
            + "\n",
            encoding="utf-8",
        )
        fire_neg(
            "Stop",
            executionId="exec-1",
            executionNum=1,
            terminationReason="COMPLETED",
            fullyIdle=True,
        )
        st_stop = json.loads(self._state_file(env).read_text(encoding="utf-8"))
        saved_offset = st_stop["transcript_offset"]
        if neg_mode == "active_preinv_no_exec":
          fire_neg(
              "PreInvocation",
              lastUserInput="q2",
              modelName="gemini-2.5-pro",
          )
        with tf.open("a", encoding="utf-8") as fh:
          fh.write(
              "\n".join([
                  json.dumps({
                      "step_index": 2,
                      "source": "USER_EXPLICIT",
                      "type": "USER_INPUT",
                      "status": "DONE",
                      "content": "q2",
                  }),
                  json.dumps({
                      "step_index": 3,
                      "type": "PLANNER_RESPONSE",
                      "status": "DONE",
                      "content": "reply 2",
                  }),
              ])
              + "\n"
          )
        delayed = fire_neg(
            "PostInvocation",
            executionId="exec-1",
            modelOutput="reply 1",
            modelName="gemini-2.5-pro",
        )
        self.assertEqual(delayed, [])
        st_mid = json.loads(self._state_file(env).read_text(encoding="utf-8"))
        self.assertEqual(st_mid["transcript_offset"], saved_offset)
        turn2 = fire_neg(
            "PostInvocation",
            executionId="exec-1",
            modelOutput="reply 2",
            modelName="gemini-2.5-pro",
        )
        llm_rows = [r for r in turn2 if r["event_type"] == "LLM_RESPONSE"]
        self.assertEqual(len(llm_rows), 1)
        self.assertEqual(llm_rows[0]["invocation_id"], f"{conv_id}:inv-2")
        self.assertEqual(
            json.loads(str(llm_rows[0]["content"]))["content"], "reply 2"
        )

  def test_merge_child_with_owner_policy_disabled_owner_tightens_privacy_and_dry_run(
      self,
  ) -> None:
    import dataclasses  # noqa: PLC0415
    import config as config_mod  # noqa: PLC0415

    owner = self.root / "merge_dis_owner"
    child = owner / "child"
    child.mkdir(parents=True)
    cfg_file = self.root / "merge_dis_cfg.json"
    pd_dir = self.root / "merge_dis_pd"
    pd_dir.mkdir(parents=True)
    tf = self.root / "merge_dis.jsonl"
    tf.write_text("", encoding="utf-8")
    conv_id = "conv-merge-disabled-owner"

    env = {
        **self._hook_env("merge_dis_owner"),
        "PLUGIN_DATA": str(pd_dir),
        "BQAA_STATE_DIR": str(pd_dir / "state"),
        "BQAA_SPOOL_DIR": str(pd_dir / "spool"),
        "BQAA_CONFIG_PATH": str(cfg_file),
    }
    base_cfg = config_mod.resolve_config(
        workspace_paths=[str(child)], env=env, config_path=str(cfg_file)
    )
    owner_dis = dataclasses.replace(
        base_cfg,
        enabled=False,
        privacy_mode="full",
        dry_run=False,
        source_chain=[f"global:project:{owner}"],
    )
    child_dr = dataclasses.replace(
        base_cfg,
        enabled=True,
        privacy_mode="full",
        dry_run=True,
        source_chain=[f"global:project:{child}"],
    )
    merged = hook_entrypoint._merge_child_with_owner_policy(
        child_dr, owner_dis, has_workspace_policy=True, env=env
    )
    self.assertFalse(merged.enabled)
    self.assertEqual(merged.privacy_mode, "metadata_only")
    self.assertTrue(merged.dry_run)

    config_mod.save_global_config(
        {
            "defaults": {
                "enabled": True,
                "gcp_project": "p",
                "dataset": "d",
                "privacy_mode": "full",
            },
            "projects": {
                str(owner): {"enabled": True, "privacy_mode": "full"},
                str(child): {
                    "enabled": True,
                    "privacy_mode": "full",
                    "dry_run": True,
                },
            },
        },
        env=env,
    )
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(owner)],
            "transcriptPath": str(tf),
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
        drainer_fn=lambda _c: False,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(owner)],
            "transcriptPath": str(tf),
            "modelOutput": "SECRET_REPLY_TEXT",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
        drainer_fn=lambda _c: False,
    )

    config_mod.save_global_config(
        {
            "defaults": {
                "enabled": True,
                "gcp_project": "p",
                "dataset": "d",
                "privacy_mode": "full",
            },
            "projects": {
                str(owner): {
                    "enabled": False,
                    "privacy_mode": "full",
                    "dry_run": False,
                },
                str(child): {
                    "enabled": True,
                    "privacy_mode": "full",
                    "dry_run": True,
                },
            },
        },
        env=env,
    )
    out: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(child)],
            "transcriptPath": str(tf),
            "modelOutput": "SECRET_SECOND",
        },
        env=env,
        enqueue_fn=lambda _c, r: out.extend(r),
        drainer_fn=lambda _c: False,
    )
    self.assertEqual(out, [])
    st_doc = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertEqual(st_doc.get("privacy_mode"), "metadata_only")
    self.assertIs(st_doc.get("dry_run"), True)
    self.assertEqual(st_doc.get("last_assistant_text"), "")
    self.assertEqual(st_doc.get("workspace_root"), "")
    self.assertEqual(st_doc.get("effective_workspace_root"), "")

  def test_has_completed_exec_call_exact_colon_prefix_matching(self) -> None:
    self.assertFalse(
        hook_entrypoint._has_completed_exec_call(
            ["c1:inv-1|exec:x:0"],
            "c1",
            "exec",
            None,
            allow_any_call_when_none=True,
        )
    )
    self.assertTrue(
        hook_entrypoint._has_completed_exec_call(
            ["c1:inv-1|exec:x:0"],
            "c1",
            "exec:x",
            None,
            allow_any_call_when_none=True,
        )
    )
    self.assertFalse(
        hook_entrypoint._has_completed_exec_call(
            ["exec:x:0"],
            "c1",
            "exec",
            None,
            allow_any_call_when_none=True,
        )
    )
    self.assertTrue(
        hook_entrypoint._has_completed_exec_call(
            ["exec:x:0"],
            "c1",
            "exec:x",
            None,
            allow_any_call_when_none=True,
        )
    )
    self.assertTrue(
        hook_entrypoint._has_completed_exec_call(
            ["c1:inv-1|exec:*"],
            "c1",
            "exec",
            None,
            allow_any_call_when_none=True,
        )
    )

  def test_global_projects_cwd_only_records_owner_root_and_enforces_sweep_privacy(
      self,
  ) -> None:
    import config as config_mod  # noqa: PLC0415

    for cwd_mode in ("exact_root", "nested_subdir"):
      for flow_mode in ("direct_metadata_only", "tightened_before_sweep"):
        with self.subTest(cwd_mode=cwd_mode, flow_mode=flow_mode):
          tag = f"proj_cwd_{cwd_mode}_{flow_mode}"
          proj_root = self.root / f"proj_{tag}"
          nested_sub = proj_root / "packages" / "sub"
          nested_sub.mkdir(parents=True)
          other_ws = self.root / f"other_{tag}"
          other_ws.mkdir(parents=True)
          pd_dir = self.root / f"pd_{tag}"
          pd_dir.mkdir(parents=True)
          cfg_file = self.root / f"cfg_{tag}.json"
          tf = self.root / f"tf_{tag}.jsonl"
          tf.write_text("", encoding="utf-8")
          conv_id = f"conv-{tag}"

          env = {
              **self._hook_env(tag),
              "PLUGIN_DATA": str(pd_dir),
              "BQAA_STATE_DIR": str(pd_dir / "state"),
              "BQAA_SPOOL_DIR": str(pd_dir / "spool"),
              "BQAA_CONFIG_PATH": str(cfg_file),
          }
          init_pm = (
              "metadata_only"
              if flow_mode == "direct_metadata_only"
              else "full"
          )
          config_mod.save_global_config(
              {
                  "defaults": {
                      "enabled": True,
                      "gcp_project": "p",
                      "dataset": "d",
                      "privacy_mode": "full",
                  },
                  "projects": {
                      str(proj_root): {
                          "enabled": True,
                          "privacy_mode": init_pm,
                      },
                  },
              },
              env=env,
          )
          cwd_target = (
              proj_root if cwd_mode == "exact_root" else nested_sub
          )
          hook_entrypoint.handle_hook(
              "PreInvocation",
              {
                  "conversationId": conv_id,
                  "cwd": str(cwd_target),
                  "transcriptPath": str(tf),
                  "invocationNum": 0,
                  "lastUserInput": "q1",
              },
              env=env,
              enqueue_fn=lambda _c, _r: None,
              drainer_fn=lambda _c: False,
          )
          hook_entrypoint.handle_hook(
              "PostInvocation",
              {
                  "conversationId": conv_id,
                  "cwd": str(cwd_target),
                  "transcriptPath": str(tf),
                  "invocationNum": 0,
                  "modelOutput": "SECRET_CWD_PROJECT_REPLY",
              },
              env=env,
              enqueue_fn=lambda _c, _r: None,
              drainer_fn=lambda _c: False,
          )
          expected_hash = state.path_hash(os.path.realpath(str(proj_root)))
          sf = self._state_file(env)
          st_doc = json.loads(sf.read_text(encoding="utf-8"))
          self.assertEqual(st_doc.get("workspace_root_hash"), expected_hash)
          if flow_mode == "direct_metadata_only":
            self.assertEqual(st_doc.get("privacy_mode"), "metadata_only")
            self.assertEqual(st_doc.get("workspace_root"), "")
            self.assertEqual(st_doc.get("effective_workspace_root"), "")
            self.assertEqual(st_doc.get("config_path"), "")
          else:
            self.assertEqual(
                st_doc.get("workspace_root"), os.path.realpath(str(proj_root))
            )
            config_mod.save_global_config(
                {
                    "defaults": {
                        "enabled": True,
                        "gcp_project": "p",
                        "dataset": "d",
                        "privacy_mode": "full",
                    },
                    "projects": {
                        str(proj_root): {
                            "enabled": True,
                            "privacy_mode": "metadata_only",
                        },
                    },
                },
                env=env,
            )

          # Age state/lock files and run a stale sweep from another workspace.
          stale_ts = time.time() - 7200
          for st_item in (pd_dir / "state").glob("conv-*"):
            os.utime(st_item, (stale_ts, stale_ts))
          removed = state.cleanup_stale_states(
              str(pd_dir / "state"),
              ttl_s=60,
              privacy_mode="full",
              owner_workspace_hash=state.path_hash(
                  os.path.realpath(str(other_ws))
              ),
              env=env,
              config_path=str(cfg_file),
          )
          self.assertEqual(removed, 2)
          replay_files = list((pd_dir / "state").glob("replay-*.json"))
          self.assertEqual(len(replay_files), 1)
          replay_doc = json.loads(replay_files[0].read_text(encoding="utf-8"))
          self.assertEqual(replay_doc.get("privacy_mode"), "metadata_only")
          self.assertNotIn("workspace_root", replay_doc)
          self.assertNotIn("effective_workspace_root", replay_doc)
          self.assertNotIn("config_path", replay_doc)
          self.assertEqual(replay_doc.get("workspace_root_hash"), expected_hash)
          self.assertNotIn("last_assistant_text", replay_doc)

  def test_parent_stop_preserves_child_root_and_hashed_policy_reresolution(
      self,
  ) -> None:
    import config as config_mod  # noqa: PLC0415

    # (a) global.projects child policy: parent Stop preserves effective_workspace_root
    # and effective_workspace_root_hash; under metadata_only, plaintext paths are
    # stripped while hashed re-resolution still detects child dry_run / enabled=False.
    owner = self.root / "pstop_owner"
    child = owner / "child"
    child.mkdir(parents=True)
    pd_dir = self.root / "pstop_pd"
    pd_dir.mkdir(parents=True)
    cfg_file = self.root / "pstop_cfg.json"
    tf = self.root / "pstop.jsonl"
    tf.write_text("", encoding="utf-8")
    conv_id = "conv-parent-stop-preserve"
    env = {
        **self._hook_env("parent_stop_preserve"),
        "PLUGIN_DATA": str(pd_dir),
        "BQAA_STATE_DIR": str(pd_dir / "state"),
        "BQAA_SPOOL_DIR": str(pd_dir / "spool"),
        "BQAA_CONFIG_PATH": str(cfg_file),
    }
    config_mod.save_global_config(
        {
            "defaults": {
                "enabled": True,
                "gcp_project": "p",
                "dataset": "d",
                "privacy_mode": "full",
            },
            "projects": {
                str(owner): {"enabled": True, "privacy_mode": "full"},
                str(child): {"enabled": True, "privacy_mode": "full"},
            },
        },
        env=env,
    )
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(owner)],
            "transcriptPath": str(tf),
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
        drainer_fn=lambda _c: False,
    )
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(child)],
            "transcriptPath": str(tf),
            "invocationNum": 0,
            "lastUserInput": "child prompt",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
        drainer_fn=lambda _c: False,
    )
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(owner)],
            "transcriptPath": str(tf),
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
            "finalModelOutput": "child reply",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
        drainer_fn=lambda _c: False,
    )
    expected_owner_hash = state.path_hash(os.path.realpath(str(owner)))
    expected_child_hash = state.path_hash(os.path.realpath(str(child)))
    st_stop = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertEqual(
        st_stop.get("effective_workspace_root"), os.path.realpath(str(child))
    )
    self.assertEqual(
        st_stop.get("effective_workspace_root_hash"), expected_child_hash
    )

    # Tighten child to metadata_only + dry_run=True -> subsequent parent hook MUST
    # enforce metadata_only + dry_run=True and strip all plaintext paths.
    config_mod.save_global_config(
        {
            "defaults": {
                "enabled": True,
                "gcp_project": "p",
                "dataset": "d",
                "privacy_mode": "full",
            },
            "projects": {
                str(owner): {"enabled": True, "privacy_mode": "full"},
                str(child): {
                    "enabled": True,
                    "privacy_mode": "metadata_only",
                    "dry_run": True,
                },
            },
        },
        env=env,
    )
    rows_after: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(owner)],
            "transcriptPath": str(tf),
            "executionId": "exec-child-2",
            "modelOutput": "SECRET_SHOULD_REDACT",
        },
        env=env,
        enqueue_fn=lambda _c, r: rows_after.extend(r),
        drainer_fn=lambda _c: False,
    )
    self.assertNotIn("SECRET_SHOULD_REDACT", json.dumps(rows_after))
    st_meta = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertEqual(st_meta.get("privacy_mode"), "metadata_only")
    self.assertIs(st_meta.get("dry_run"), True)
    self.assertEqual(st_meta.get("workspace_root"), "")
    self.assertEqual(st_meta.get("effective_workspace_root"), "")
    self.assertEqual(st_meta.get("config_path"), "")
    self.assertEqual(st_meta.get("workspace_root_hash"), expected_owner_hash)
    self.assertEqual(
        st_meta.get("effective_workspace_root_hash"), expected_child_hash
    )

    # Without any plaintext paths on disk, child dry_run=True / enabled=False
    # in global.projects must still be detected via effective_workspace_root_hash.
    config_mod.save_global_config(
        {
            "defaults": {
                "enabled": True,
                "gcp_project": "p",
                "dataset": "d",
                "privacy_mode": "full",
            },
            "projects": {
                str(owner): {"enabled": True, "privacy_mode": "full"},
                str(child): {
                    "enabled": True,
                    "privacy_mode": "full",
                    "dry_run": True,
                },
            },
        },
        env=env,
    )
    pm_dr, dr_sweep_on = state._resolve_state_current_policy(
        {**st_meta, "dry_run": False}, env=env, config_path=str(cfg_file)
    )
    self.assertTrue(dr_sweep_on)
    self.assertNotEqual(pm_dr, "error")

    config_mod.save_global_config(
        {
            "defaults": {
                "enabled": True,
                "gcp_project": "p",
                "dataset": "d",
                "privacy_mode": "full",
            },
            "projects": {
                str(owner): {"enabled": True, "privacy_mode": "full"},
                str(child): {
                    "enabled": False,
                    "privacy_mode": "full",
                    "dry_run": False,
                },
            },
        },
        env=env,
    )
    pm_sweep, dr_sweep = state._resolve_state_current_policy(
        st_meta, env=env, config_path=str(cfg_file)
    )
    self.assertEqual(pm_sweep, "metadata_only")
    self.assertTrue(dr_sweep is False)
    disabled_out: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(owner)],
            "transcriptPath": str(tf),
            "invocationNum": 0,
            "lastUserInput": "blocked by hashed child opt-out",
        },
        env=env,
        enqueue_fn=lambda _c, r: disabled_out.extend(r),
        drainer_fn=lambda _c: False,
    )
    self.assertEqual(disabled_out, [])

  def test_post_invocation_after_stop_with_empty_transcript_attaches_to_stopped_inv(
      self,
  ) -> None:
    for neg_mode in ("new_exec_id", "new_user_input_reusing_exec"):
      for omit_call_idx_on_dup in (False, True):
        with self.subTest(
            neg_mode=neg_mode, omit_call_idx_on_dup=omit_call_idx_on_dup
        ):
          tag = f"post_stop_empty_{neg_mode}_{omit_call_idx_on_dup}"
          ws = self.root / f"ws_{tag}"
          ws.mkdir(parents=True)
          env = self._hook_env(tag)
          tf = self.root / f"tf_{tag}.jsonl"
          tf.write_text("", encoding="utf-8")
          conv_id = f"conv-{tag}"

          def fire(
              event: str,
              _cid: str = conv_id,
              _ws: Path = ws,
              _tf: Path = tf,
              _env: dict[str, str] = env,
              **fields: object,
          ) -> list[dict[str, object]]:
            out: list[dict[str, object]] = []
            hook_entrypoint.handle_hook(
                event,
                {
                    "conversationId": _cid,
                    "workspacePaths": [str(_ws)],
                    "transcriptPath": str(_tf),
                    **fields,
                },
                env=_env,
                enqueue_fn=lambda _c, r: out.extend(r),
                drainer_fn=lambda _c: False,
            )
            return out

          fire("SessionStart")
          pre1 = fire(
              "PreInvocation",
              executionId="exec-1",
              lastUserInput="q1",
              modelName="gemini-2.5-pro",
          )
          self.assertEqual(
              [r["event_type"] for r in pre1],
              ["USER_MESSAGE_RECEIVED", "INVOCATION_STARTING"],
          )
          self.assertTrue(
              all(r["invocation_id"] == f"{conv_id}:inv-1" for r in pre1)
          )

          stop1 = fire(
              "Stop",
              executionId="exec-1",
              executionNum=1,
              terminationReason="COMPLETED",
              fullyIdle=True,
              finalModelOutput="Done",
              modelName="gemini-2.5-pro",
          )
          self.assertEqual(
              [r["event_type"] for r in stop1],
              ["AGENT_RESPONSE", "INVOCATION_COMPLETED"],
          )
          self.assertTrue(
              all(r["invocation_id"] == f"{conv_id}:inv-1" for r in stop1)
          )

          # Delayed PostInvocation after Stop while transcript is still empty
          # MUST attach to inv-1 rather than allocating inv-2.
          post1 = fire(
              "PostInvocation",
              executionId="exec-1",
              invocationNum=0,
              modelOutput="Done",
              modelName="gemini-2.5-pro",
          )
          self.assertEqual([r["event_type"] for r in post1], ["LLM_RESPONSE"])
          self.assertEqual(post1[0]["invocation_id"], f"{conv_id}:inv-1")
          self.assertEqual(
              post1[0]["parent_span_id"], stop1[0]["parent_span_id"]
          )
          st_mid = json.loads(self._state_file(env).read_text(encoding="utf-8"))
          self.assertIs(st_mid.get("turn_active"), False)
          self.assertEqual(st_mid.get("invocation_num"), 1)

          # Second duplicate delayed PostInvocation MUST reuse same event_id on inv-1.
          dup_kw: dict[str, object] = {
              "executionId": "exec-1",
              "modelOutput": "Done",
              "modelName": "gemini-2.5-pro",
          }
          if not omit_call_idx_on_dup:
            dup_kw["invocationNum"] = 0
          post1_dup = fire("PostInvocation", **dup_kw)
          self.assertEqual(
              [r["event_type"] for r in post1_dup], ["LLM_RESPONSE"]
          )
          self.assertEqual(post1_dup[0]["invocation_id"], f"{conv_id}:inv-1")
          self.assertEqual(post1_dup[0]["event_id"], post1[0]["event_id"])
          st_dup = json.loads(self._state_file(env).read_text(encoding="utf-8"))
          self.assertIs(st_dup.get("turn_active"), False)
          self.assertEqual(st_dup.get("invocation_num"), 1)

          # Negative controls: genuinely new Turn 2 without PreInvocation (different
          # executionId OR new transcript USER_INPUT) MUST allocate inv-2.
          if neg_mode == "new_exec_id":
            turn2 = fire(
                "PostInvocation",
                executionId="exec-2",
                invocationNum=0,
                modelOutput="Turn 2 answer",
                modelName="gemini-2.5-pro",
            )
            self.assertEqual([r["event_type"] for r in turn2], ["LLM_RESPONSE"])
            self.assertEqual(turn2[0]["invocation_id"], f"{conv_id}:inv-2")
          else:
            tf.write_text(
                "\n".join([
                    json.dumps({
                        "step_index": 0,
                        "source": "USER_EXPLICIT",
                        "type": "USER_INPUT",
                        "status": "DONE",
                        "content": "q2",
                    }),
                    json.dumps({
                        "step_index": 1,
                        "type": "PLANNER_RESPONSE",
                        "status": "DONE",
                        "content": "Done",
                    }),
                ])
                + "\n",
                encoding="utf-8",
            )
            turn2 = fire(
                "PostInvocation",
                executionId="exec-1",
                invocationNum=0,
                modelOutput="Done",
                modelName="gemini-2.5-pro",
            )
            self.assertEqual(
                [r["event_type"] for r in turn2],
                ["USER_MESSAGE_RECEIVED", "LLM_RESPONSE"],
            )
            self.assertTrue(
                all(r["invocation_id"] == f"{conv_id}:inv-2" for r in turn2)
            )

  def test_post_stop_empty_transcript_no_exec_id_distinguishes_distinct_turn_two(
      self,
  ) -> None:
    for stop_final in ("", "Answer 1"):
      with self.subTest(stop_final=stop_final):
        tag = f"post_stop_distinct_{'with_final' if stop_final else 'empty_final'}"
        ws = self.root / f"ws_{tag}"
        ws.mkdir(parents=True)
        env = self._hook_env(tag)
        tf = self.root / f"tf_{tag}.jsonl"
        tf.write_text("", encoding="utf-8")
        conv_id = f"conv-{tag}"

        def fire(
            event: str,
            _cid: str = conv_id,
            _ws: Path = ws,
            _tf: Path = tf,
            _env: dict[str, str] = env,
            **fields: object,
        ) -> list[dict[str, object]]:
          out: list[dict[str, object]] = []
          hook_entrypoint.handle_hook(
              event,
              {
                  "conversationId": _cid,
                  "workspacePaths": [str(_ws)],
                  "transcriptPath": str(_tf),
                  **fields,
              },
              env=_env,
              enqueue_fn=lambda _c, r: out.extend(r),
              drainer_fn=lambda _c: False,
          )
          return out

        fire("SessionStart")
        fire(
            "PreInvocation",
            lastUserInput="q1",
            modelName="gemini-2.5-pro",
        )
        stop_kw: dict[str, object] = {
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
            "modelName": "gemini-2.5-pro",
        }
        if stop_final:
          stop_kw["finalModelOutput"] = stop_final
        fire("Stop", **stop_kw)

        post1 = fire(
            "PostInvocation",
            modelOutput="Answer 1",
            modelName="gemini-2.5-pro",
        )
        self.assertEqual([r["event_type"] for r in post1], ["LLM_RESPONSE"])
        self.assertEqual(post1[0]["invocation_id"], f"{conv_id}:inv-1")

        post2_dup = fire(
            "PostInvocation",
            modelOutput="Answer 1",
            modelName="gemini-2.5-pro",
        )
        self.assertEqual(
            [r["event_type"] for r in post2_dup], ["LLM_RESPONSE"]
        )
        self.assertEqual(post2_dup[0]["invocation_id"], f"{conv_id}:inv-1")
        self.assertEqual(post2_dup[0]["event_id"], post1[0]["event_id"])

        post3_distinct = fire(
            "PostInvocation",
            modelOutput="Completely Different Answer 2",
            modelName="gemini-2.5-pro",
        )
        self.assertEqual(
            [r["event_type"] for r in post3_distinct], ["LLM_RESPONSE"]
        )
        self.assertEqual(
            post3_distinct[0]["invocation_id"], f"{conv_id}:inv-2"
        )
        self.assertNotEqual(
            post3_distinct[0]["event_id"], post1[0]["event_id"]
        )

  def test_symlinked_global_project_rule_enforces_disabled_and_dry_run_via_realpath(
      self,
  ) -> None:
    import config as config_mod  # noqa: PLC0415

    pd_dir = self.root / "sym_proj_pd"
    pd_dir.mkdir(parents=True)
    real_p = self.root / "sym_real_p"
    real_p.mkdir(parents=True)
    link_p = self.root / "sym_link_p"
    link_p.symlink_to(real_p)
    cfg_file = self.root / "sym_proj_cfg.json"
    tf = self.root / "sym_proj.jsonl"
    tf.write_text("", encoding="utf-8")
    conv_id = "conv-sym-global-project"

    env = {
        **self._hook_env("sym_global_proj"),
        "PLUGIN_DATA": str(pd_dir),
        "BQAA_STATE_DIR": str(pd_dir / "state"),
        "BQAA_SPOOL_DIR": str(pd_dir / "spool"),
        "BQAA_CONFIG_PATH": str(cfg_file),
    }
    config_mod.save_global_config(
        {
            "defaults": {
                "enabled": True,
                "gcp_project": "p",
                "dataset": "d",
                "privacy_mode": "full",
            },
            "projects": {
                str(link_p): {"enabled": True, "privacy_mode": "metadata_only"},
            },
        },
        env=env,
    )
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(link_p)],
            "transcriptPath": str(tf),
            "invocationNum": 0,
            "lastUserInput": "q1",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
        drainer_fn=lambda _c: False,
    )

    # Switch symlinked project rule to enabled=False and dry_run=True.
    config_mod.save_global_config(
        {
            "defaults": {
                "enabled": True,
                "gcp_project": "p",
                "dataset": "d",
                "privacy_mode": "full",
            },
            "projects": {
                str(link_p): {
                    "enabled": False,
                    "privacy_mode": "full",
                    "dry_run": True,
                },
            },
        },
        env=env,
    )
    stop_rows: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_id,
            "transcriptPath": str(tf),
            "finalModelOutput": "must not emit",
        },
        env=env,
        enqueue_fn=lambda _c, r: stop_rows.extend(r),
        drainer_fn=lambda _c: False,
    )
    self.assertEqual(stop_rows, [])
    st_doc = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    pm, dr = state._resolve_state_current_policy(
        st_doc, env=env, config_path=str(cfg_file)
    )
    self.assertEqual(pm, "metadata_only")
    self.assertTrue(dr)

    # Also verify stale sweep writes replay checkpoint with dry_run=True + metadata_only.
    config_mod.save_global_config(
        {
            "defaults": {
                "enabled": True,
                "gcp_project": "p",
                "dataset": "d",
                "privacy_mode": "full",
            },
            "projects": {
                str(link_p): {
                    "enabled": True,
                    "privacy_mode": "full",
                    "dry_run": True,
                },
            },
        },
        env=env,
    )
    stale_ts = time.time() - 800_000
    for st_item in (pd_dir / "state").glob("conv-*"):
      os.utime(st_item, (stale_ts, stale_ts))
    state.cleanup_stale_states(
        str(pd_dir / "state"),
        ttl_s=60,
        privacy_mode="full",
        env=env,
        config_path=str(cfg_file),
    )
    replays = list((pd_dir / "state").glob("replay-*.json"))
    self.assertEqual(len(replays), 1)
    rep_doc = json.loads(replays[0].read_text(encoding="utf-8"))
    self.assertEqual(rep_doc.get("privacy_mode"), "metadata_only")
    self.assertIs(rep_doc.get("dry_run"), True)

  def test_stop_sweep_forwards_env_bqaa_config_path_under_metadata_only(
      self,
  ) -> None:
    import config as config_mod  # noqa: PLC0415

    pd_dir = self.root / "env_cfg_sweep_pd"
    pd_dir.mkdir(parents=True)
    ws_stale = self.root / "env_cfg_stale"
    ws_stale.mkdir(parents=True)
    ws_sweeper = self.root / "env_cfg_sweeper"
    ws_sweeper.mkdir(parents=True)
    custom_cfg = self.root / "custom_env_bqaa.json"
    tf = self.root / "env_cfg_sweep.jsonl"
    tf.write_text("", encoding="utf-8")

    env = {
        **self._hook_env("env_cfg_sweep"),
        "PLUGIN_DATA": str(pd_dir),
        "BQAA_STATE_DIR": str(pd_dir / "state"),
        "BQAA_SPOOL_DIR": str(pd_dir / "spool"),
        "BQAA_CONFIG_PATH": str(custom_cfg),
    }
    config_mod.save_global_config(
        {
            "defaults": {
                "enabled": True,
                "gcp_project": "p",
                "dataset": "d",
                "privacy_mode": "full",
            },
            "projects": {
                str(ws_stale): {
                    "enabled": True,
                    "privacy_mode": "metadata_only",
                },
                str(ws_sweeper): {"enabled": True, "privacy_mode": "full"},
            },
        },
        env=env,
    )
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": "conv-env-cfg-stale",
            "workspacePaths": [str(ws_stale)],
            "transcriptPath": str(tf),
            "invocationNum": 0,
            "lastUserInput": "q1",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
        drainer_fn=lambda _c: False,
    )
    # Tighten custom env-only config to dry_run=True without updating HOME config.
    config_mod.save_global_config(
        {
            "defaults": {
                "enabled": True,
                "gcp_project": "p",
                "dataset": "d",
                "privacy_mode": "full",
            },
            "projects": {
                str(ws_stale): {
                    "enabled": True,
                    "privacy_mode": "metadata_only",
                    "dry_run": True,
                },
                str(ws_sweeper): {"enabled": True, "privacy_mode": "full"},
            },
        },
        env=env,
    )
    stale_ts = time.time() - 800_000
    for st_item in (pd_dir / "state").glob("conv-*"):
      os.utime(st_item, (stale_ts, stale_ts))

    # Run sweeper Stop (with config_path=None; relies solely on BQAA_CONFIG_PATH).
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": "conv-env-cfg-sweeper",
            "workspacePaths": [str(ws_sweeper)],
            "transcriptPath": str(tf),
            "finalModelOutput": "sweep trigger",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
        drainer_fn=lambda _c: False,
    )
    replays = list((pd_dir / "state").glob("replay-*.json"))
    self.assertEqual(len(replays), 1)
    rep_doc = json.loads(replays[0].read_text(encoding="utf-8"))
    self.assertEqual(rep_doc.get("privacy_mode"), "metadata_only")
    self.assertIs(rep_doc.get("dry_run"), True)

  def test_post_stop_empty_transcript_multi_call_shared_exec_distinct_event_ids(
      self,
  ) -> None:
    for call_mode in ("indexed", "unindexed"):
      with self.subTest(call_mode=call_mode):
        tag = f"post_stop_multicall_{call_mode}"
        ws = self.root / f"ws_{tag}"
        ws.mkdir(parents=True)
        env = self._hook_env(tag)
        tf = self.root / f"tf_{tag}.jsonl"
        tf.write_text("", encoding="utf-8")
        conv_id = f"conv-{tag}"

        def fire(
            event: str,
            _cid: str = conv_id,
            _ws: Path = ws,
            _tf: Path = tf,
            _env: dict[str, str] = env,
            **fields: object,
        ) -> list[dict[str, object]]:
          out: list[dict[str, object]] = []
          hook_entrypoint.handle_hook(
              event,
              {
                  "conversationId": _cid,
                  "workspacePaths": [str(_ws)],
                  "transcriptPath": str(_tf),
                  **fields,
              },
              env=_env,
              enqueue_fn=lambda _c, r: out.extend(r),
              drainer_fn=lambda _c: False,
          )
          return out

        fire("SessionStart")
        fire(
            "PreInvocation",
            executionId="exec-1",
            lastUserInput="q1",
            modelName="gemini-2.5-pro",
        )
        fire(
            "Stop",
            executionId="exec-1",
            executionNum=1,
            terminationReason="COMPLETED",
            fullyIdle=True,
            modelName="gemini-2.5-pro",
        )

        if call_mode == "indexed":
          p0 = fire(
              "PostInvocation",
              executionId="exec-1",
              invocationNum=0,
              modelOutput="Call 0",
              modelName="gemini-2.5-pro",
          )
          p1 = fire(
              "PostInvocation",
              executionId="exec-1",
              invocationNum=1,
              modelOutput="Call 1",
              modelName="gemini-2.5-pro",
          )
          r0 = fire(
              "PostInvocation",
              executionId="exec-1",
              invocationNum=0,
              modelOutput="Call 0",
              modelName="gemini-2.5-pro",
          )
          r1 = fire(
              "PostInvocation",
              executionId="exec-1",
              invocationNum=1,
              modelOutput="Call 1",
              modelName="gemini-2.5-pro",
          )
        else:
          p0 = fire(
              "PostInvocation",
              executionId="exec-1",
              modelOutput="Alpha unindexed",
              modelName="gemini-2.5-pro",
          )
          p1 = fire(
              "PostInvocation",
              executionId="exec-1",
              modelOutput="Beta unindexed",
              modelName="gemini-2.5-pro",
          )
          r0 = fire(
              "PostInvocation",
              executionId="exec-1",
              modelOutput="Alpha unindexed",
              modelName="gemini-2.5-pro",
          )
          r1 = fire(
              "PostInvocation",
              executionId="exec-1",
              modelOutput="Beta unindexed",
              modelName="gemini-2.5-pro",
          )

        for rows_grp in (p0, p1, r0, r1):
          self.assertEqual([r["event_type"] for r in rows_grp], ["LLM_RESPONSE"])
          self.assertEqual(rows_grp[0]["invocation_id"], f"{conv_id}:inv-1")
        self.assertNotEqual(p0[0]["event_id"], p1[0]["event_id"])
        self.assertEqual(r0[0]["event_id"], p0[0]["event_id"])
        self.assertEqual(r1[0]["event_id"], p1[0]["event_id"])

  def test_metadata_only_bytes_out_think_signatures_distinguish_post_stop_calls(
      self,
  ) -> None:
    # (a) Shared executionId, unindexed under metadata_only: thinking="12345"
    #     (bytes:0:5) vs output="ABCDE" (bytes:5:0) share rb==5 but have distinct
    #     bytes:out:think signatures and must receive distinct event_ids on inv-1.
    ws_a = self.root / "ws_meta_bytes_shared"
    ws_a.mkdir(parents=True)
    env_a = self._hook_env("meta_bytes_shared", BQAA_PRIVACY_MODE="metadata_only")
    tf_a = self.root / "tf_meta_bytes_shared.jsonl"
    tf_a.write_text("", encoding="utf-8")
    cid_a = "conv-meta-bytes-shared"

    def fire_a(event: str, **fields: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": cid_a,
              "workspacePaths": [str(ws_a)],
              "transcriptPath": str(tf_a),
              **fields,
          },
          env=env_a,
          enqueue_fn=lambda _c, r: out.extend(r),
          drainer_fn=lambda _c: False,
      )
      return out

    fire_a("SessionStart")
    fire_a(
        "PreInvocation",
        executionId="exec-1",
        lastUserInput="q1",
        modelName="gemini-2.5-pro",
    )
    fire_a(
        "Stop",
        executionId="exec-1",
        executionNum=1,
        terminationReason="COMPLETED",
        fullyIdle=True,
        modelName="gemini-2.5-pro",
    )
    same_usage = {"promptTokenCount": 10, "candidatesTokenCount": 5}
    p1 = fire_a(
        "PostInvocation",
        executionId="exec-1",
        modelThinking="12345",
        usageMetadata=same_usage,
        modelName="gemini-2.5-pro",
    )
    p2 = fire_a(
        "PostInvocation",
        executionId="exec-1",
        modelOutput="ABCDE",
        usageMetadata=same_usage,
        modelName="gemini-2.5-pro",
    )
    self.assertEqual([r["event_type"] for r in p1], ["LLM_RESPONSE"])
    self.assertEqual([r["event_type"] for r in p2], ["LLM_RESPONSE"])
    self.assertEqual(p1[0]["invocation_id"], f"{cid_a}:inv-1")
    self.assertEqual(p2[0]["invocation_id"], f"{cid_a}:inv-1")
    self.assertNotEqual(p1[0]["event_id"], p2[0]["event_id"])

    st_a = json.loads(self._state_file(env_a).read_text(encoding="utf-8"))
    unidx_rhs = [
        entry.get("rh")
        for entry in st_a.get("last_stopped_turn", {}).get("unindexed_fbs", [])
    ]
    self.assertEqual(unidx_rhs, ["bytes:0:5", "bytes:5:0"])

    r1 = fire_a(
        "PostInvocation",
        executionId="exec-1",
        modelThinking="12345",
        usageMetadata=same_usage,
        modelName="gemini-2.5-pro",
    )
    r2 = fire_a(
        "PostInvocation",
        executionId="exec-1",
        modelOutput="ABCDE",
        usageMetadata=same_usage,
        modelName="gemini-2.5-pro",
    )
    self.assertEqual(r1[0]["event_id"], p1[0]["event_id"])
    self.assertEqual(r2[0]["event_id"], p2[0]["event_id"])

    # (b) Missing executionId under metadata_only: thinking="12345" attaches to
    #     inv-1 (and duplicate retry reuses E1), while output="ABCDE" (bytes:5:0)
    #     must NOT collide on rb==5 and cleanly allocates inv-2.
    ws_b = self.root / "ws_meta_bytes_noexec"
    ws_b.mkdir(parents=True)
    env_b = self._hook_env("meta_bytes_noexec", BQAA_PRIVACY_MODE="metadata_only")
    tf_b = self.root / "tf_meta_bytes_noexec.jsonl"
    tf_b.write_text("", encoding="utf-8")
    cid_b = "conv-meta-bytes-noexec"

    def fire_b(event: str, **fields: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": cid_b,
              "workspacePaths": [str(ws_b)],
              "transcriptPath": str(tf_b),
              **fields,
          },
          env=env_b,
          enqueue_fn=lambda _c, r: out.extend(r),
          drainer_fn=lambda _c: False,
      )
      return out

    fire_b("SessionStart")
    fire_b("PreInvocation", lastUserInput="q1", modelName="gemini-2.5-pro")
    fire_b(
        "Stop",
        executionNum=1,
        terminationReason="COMPLETED",
        fullyIdle=True,
        modelName="gemini-2.5-pro",
    )
    same_usage_b = {"promptTokenCount": 10, "candidatesTokenCount": 5}
    b1 = fire_b(
        "PostInvocation",
        modelThinking="12345",
        usageMetadata=same_usage_b,
        modelName="gemini-2.5-pro",
    )
    b1_dup = fire_b(
        "PostInvocation",
        modelThinking="12345",
        usageMetadata=same_usage_b,
        modelName="gemini-2.5-pro",
    )
    b2 = fire_b(
        "PostInvocation",
        modelOutput="ABCDE",
        usageMetadata=same_usage_b,
        modelName="gemini-2.5-pro",
    )
    self.assertEqual(b1[0]["invocation_id"], f"{cid_b}:inv-1")
    self.assertEqual(b1_dup[0]["invocation_id"], f"{cid_b}:inv-1")
    self.assertEqual(b1_dup[0]["event_id"], b1[0]["event_id"])
    self.assertEqual(b2[0]["invocation_id"], f"{cid_b}:inv-2")
    self.assertNotEqual(b2[0]["event_id"], b1[0]["event_id"])

  def test_stop_unindexed_transcript_planner_marks_nonempty_and_dedups_late_post(
      self,
  ) -> None:
    ws = self.root / "ws_unidx_stop"
    ws.mkdir(parents=True)
    env = self._hook_env("unidx_stop")
    tf = self.root / "tf_unidx_stop.jsonl"
    tf.write_text("", encoding="utf-8")
    cid = "conv-unidx-stop"

    def fire(event: str, **fields: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": cid,
              "workspacePaths": [str(ws)],
              "transcriptPath": str(tf),
              **fields,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
          drainer_fn=lambda _c: False,
      )
      return out

    fire("SessionStart")
    fire("PreInvocation", lastUserInput="Hi", modelName="gemini-2.5-pro")
    tf.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "Hi",
            }),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Reply 1",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    stop_rows = fire(
        "Stop",
        executionNum=1,
        terminationReason="COMPLETED",
        fullyIdle=True,
        modelName="gemini-2.5-pro",
    )
    self.assertEqual(
        len([r for r in stop_rows if r["event_type"] == "LLM_RESPONSE"]), 1
    )
    st_stop = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertIs(st_stop["last_stopped_turn"]["empty_tx"], False)
    self.assertIs(st_stop["turn_had_tx_planner"], False)
    self.assertNotIn("i", st_stop["last_turn_completed_calls"][0])
    late_rows = fire(
        "PostInvocation", modelOutput="Reply 1", modelName="gemini-2.5-pro"
    )
    self.assertEqual(late_rows, [])

    # Also verify pre-Stop unindexed transcript emission (during PostToolUse)
    # sets turn_had_tx_planner=True so an empty-new-steps Stop still sets
    # empty_tx=False and deduplicates a subsequent PostInvocation.
    tf_pre = self.root / "tf_unidx_pre_stop.jsonl"
    tf_pre.write_text("", encoding="utf-8")
    env_pre = self._hook_env("unidx_pre_stop")
    cid_pre = "conv-unidx-pre-stop"

    def fire_pre(event: str, **fields: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": cid_pre,
              "workspacePaths": [str(ws)],
              "transcriptPath": str(tf_pre),
              **fields,
          },
          env=env_pre,
          enqueue_fn=lambda _c, r: out.extend(r),
          drainer_fn=lambda _c: False,
      )
      return out

    fire_pre("SessionStart")
    fire_pre("PreInvocation", lastUserInput="Hi 2", modelName="gemini-2.5-pro")
    tf_pre.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "Hi 2",
            }),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Reply 2",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    pt_rows = fire_pre("PostToolUse", toolName="read_file")
    self.assertEqual(
        len([r for r in pt_rows if r["event_type"] == "LLM_RESPONSE"]), 1
    )
    fire_pre(
        "Stop",
        executionNum=1,
        terminationReason="COMPLETED",
        fullyIdle=True,
        modelName="gemini-2.5-pro",
    )
    st_pre_stop = json.loads(
        self._state_file(env_pre).read_text(encoding="utf-8")
    )
    self.assertIs(st_pre_stop["last_stopped_turn"]["empty_tx"], False)
    late_pre = fire_pre(
        "PostInvocation", modelOutput="Reply 2", modelName="gemini-2.5-pro"
    )
    self.assertEqual(late_pre, [])

  def test_stopped_attach_completed_call_persists_call_index_across_reload(
      self,
  ) -> None:
    ws = self.root / "ws_attach_reload"
    ws.mkdir(parents=True)
    env = self._hook_env("attach_reload")
    tf = self.root / "tf_attach_reload.jsonl"
    tf.write_text("", encoding="utf-8")
    cid = "conv-attach-reload"

    def fire(event: str, **fields: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": cid,
              "workspacePaths": [str(ws)],
              "transcriptPath": str(tf),
              **fields,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
          drainer_fn=lambda _c: False,
      )
      return out

    fire("SessionStart")
    fire(
        "PreInvocation",
        executionId="exec-1",
        lastUserInput="T1",
        modelName="gemini-2.5-pro",
    )
    fire("Stop", executionId="exec-1", executionNum=1, modelName="gemini-2.5-pro")
    attach_rows = fire(
        "PostInvocation",
        executionId="exec-1",
        modelOutput="T1 reply",
        modelName="gemini-2.5-pro",
    )
    self.assertEqual(len(attach_rows), 1)
    self.assertEqual(attach_rows[0]["invocation_id"], f"{cid}:inv-1")

    fire("PreInvocation", lastUserInput="T2", modelName="gemini-2.5-pro")
    st_after_pre = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertEqual(len(st_after_pre["last_turn_completed_calls"]), 1)
    self.assertEqual(st_after_pre["last_turn_completed_calls"][0]["c"], -1)

    dup_rows = fire(
        "PostInvocation",
        executionId="exec-1",
        modelOutput="T1 reply",
        modelName="gemini-2.5-pro",
    )
    self.assertEqual(dup_rows, [])

    # Also verify post-Stop Turn 2 without PreInvocation retains Turn 1 exec entry
    # and suppresses delayed Turn 1 retry while Turn 2 active turn has no execId.
    fire("Stop", executionNum=2, modelName="gemini-2.5-pro")
    fire("PostInvocation", modelOutput="T2 ans", modelName="gemini-2.5-pro")
    dup_after_no_pre = fire(
        "PostInvocation",
        executionId="exec-1",
        modelOutput="T1 reply",
        modelName="gemini-2.5-pro",
    )
    self.assertEqual(dup_after_no_pre, [])

  def test_stopped_attached_fallback_with_turn2_user_input_dedups_retry_and_allows_turn2(
      self,
  ) -> None:
    ws = self.root / "ws_fb_t2_user"
    ws.mkdir(parents=True)
    env = self._hook_env("fb_t2_user")
    tf = self.root / "tf_fb_t2_user.jsonl"
    tf.write_text("", encoding="utf-8")
    cid = "conv-fb-t2-user"

    def fire(event: str, **fields: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": cid,
              "workspacePaths": [str(ws)],
              "transcriptPath": str(tf),
              **fields,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
          drainer_fn=lambda _c: False,
      )
      return out

    fire("SessionStart")
    fire(
        "PreInvocation",
        invocationNum=0,
        executionId="exec-1",
        lastUserInput="T1",
        modelName="gemini-2.5-pro",
    )
    fire("Stop", executionId="exec-1", executionNum=1, modelName="gemini-2.5-pro")
    fire(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-1",
        modelOutput="T1 ans",
        modelName="gemini-2.5-pro",
    )
    st_mid = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    saved_offset = st_mid["transcript_offset"]

    # Turn 2 USER_INPUT arrives in transcript before delayed Turn 1 retry.
    tf.write_text(
        json.dumps({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "content": "T2",
        })
        + "\n",
        encoding="utf-8",
    )
    delayed = fire(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-1",
        modelOutput="T1 ans",
        modelName="gemini-2.5-pro",
    )
    self.assertEqual(delayed, [])
    st_after_delay = json.loads(
        self._state_file(env).read_text(encoding="utf-8")
    )
    self.assertEqual(st_after_delay["transcript_offset"], saved_offset)
    self.assertEqual(st_after_delay["invocation_num"], 1)

    # Genuine Turn 2 without PreInvocation emits on inv-2 and reads T2 prompt.
    with tf.open("a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({
              "step_index": 1,
              "type": "PLANNER_RESPONSE",
              "status": "DONE",
              "content": "T2 ans",
          })
          + "\n"
      )
    turn2 = fire(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-1",
        modelOutput="T2 ans",
        modelName="gemini-2.5-pro",
    )
    self.assertEqual(
        [(r["event_type"], r["invocation_id"]) for r in turn2],
        [("USER_MESSAGE_RECEIVED", f"{cid}:inv-2"), ("LLM_RESPONSE", f"{cid}:inv-2")],
    )

  def test_wildcard_completed_exec_allows_later_distinct_call_while_deduping_retry(
      self,
  ) -> None:
    ws = self.root / "ws_wild_call1"
    ws.mkdir(parents=True)
    env = self._hook_env("wild_call1")
    tf = self.root / "tf_wild_call1.jsonl"
    tf.write_text("", encoding="utf-8")
    cid = "conv-wild-call1"

    def fire(event: str, **fields: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": cid,
              "workspacePaths": [str(ws)],
              "transcriptPath": str(tf),
              **fields,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
          drainer_fn=lambda _c: False,
      )
      return out

    fire("SessionStart")
    fire(
        "PreInvocation",
        executionId="exec-1",
        lastUserInput="T1",
        modelName="gemini-2.5-pro",
    )
    tf.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "T1",
            }),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Calling tool",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    fire(
        "PostInvocation",
        executionId="exec-1",
        modelOutput="Calling tool",
        modelName="gemini-2.5-pro",
    )
    fire("Stop", executionId="exec-1", executionNum=1, modelName="gemini-2.5-pro")

    # Exact duplicate of Call 0 is still deduped cleanly.
    dup_call0 = fire(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-1",
        modelOutput="Calling tool",
        modelName="gemini-2.5-pro",
    )
    self.assertEqual(dup_call0, [])

    # Distinct Call 1 on the same executionId must NOT be suppressed by exec-1:*.
    call1_rows = fire(
        "PostInvocation",
        invocationNum=1,
        executionId="exec-1",
        modelOutput="Call 1 final",
        modelName="gemini-2.5-pro",
    )
    self.assertEqual(
        [r["event_type"] for r in call1_rows], ["LLM_RESPONSE"]
    )
    self.assertEqual(
        json.loads(str(call1_rows[0]["content"]))["content"], "Call 1 final"
    )

  def test_replay_checkpoint_preserves_turn_had_post_inv_and_last_stopped_turn(
      self,
  ) -> None:
    # (a) Active turn with PostInvocation swept -> Stop sees turn_had_post_inv=True
    #     and sets last_stopped_turn.empty_tx=False.
    ws_a = self.root / "ws_replay_post_flag"
    ws_a.mkdir(parents=True)
    env_a = self._hook_env("replay_post_flag")
    tf_a = self.root / "tf_replay_post_flag.jsonl"
    tf_a.write_text("", encoding="utf-8")
    cid_a = "conv-replay-post-flag"

    def fire_a(event: str, **fields: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": cid_a,
              "workspacePaths": [str(ws_a)],
              "transcriptPath": str(tf_a),
              **fields,
          },
          env=env_a,
          enqueue_fn=lambda _c, r: out.extend(r),
          drainer_fn=lambda _c: False,
      )
      return out

    fire_a("SessionStart")
    fire_a("PreInvocation", lastUserInput="Hi", modelName="gemini-2.5-pro")
    fire_a(
        "PostInvocation", modelOutput="Ans 5", modelName="gemini-2.5-pro"
    )
    stale_ts = time.time() - 800_000
    for st_item in Path(env_a["BQAA_STATE_DIR"]).glob("conv-*"):
      os.utime(st_item, (stale_ts, stale_ts))
    state.cleanup_stale_states(env_a["BQAA_STATE_DIR"], ttl_s=60, env=env_a)

    fire_a("Stop", finalModelOutput="Ans 5", modelName="gemini-2.5-pro")
    st_stop = json.loads(self._state_file(env_a).read_text(encoding="utf-8"))
    self.assertIs(st_stop["last_stopped_turn"]["empty_tx"], False)
    next_rows = fire_a(
        "PostInvocation", modelOutput="Ans 5", modelName="gemini-2.5-pro"
    )
    self.assertEqual(
        [r["invocation_id"] for r in next_rows], [f"{cid_a}:inv-2"]
    )

    # (b) Stopped turn with last_stopped_turn swept -> delayed PostInvocation after
    #     replay reload still attaches to inv-1 rather than splitting into inv-2.
    ws_b = self.root / "ws_replay_lst"
    ws_b.mkdir(parents=True)
    env_b = self._hook_env("replay_lst")
    tf_b = self.root / "tf_replay_lst.jsonl"
    tf_b.write_text("", encoding="utf-8")
    cid_b = "conv-replay-lst"

    def fire_b(event: str, **fields: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": cid_b,
              "workspacePaths": [str(ws_b)],
              "transcriptPath": str(tf_b),
              **fields,
          },
          env=env_b,
          enqueue_fn=lambda _c, r: out.extend(r),
          drainer_fn=lambda _c: False,
      )
      return out

    fire_b("SessionStart")
    fire_b(
        "PreInvocation",
        executionId="exec-1",
        lastUserInput="Hi",
        modelName="gemini-2.5-pro",
    )
    fire_b("Stop", executionId="exec-1", modelName="gemini-2.5-pro")
    for st_item in Path(env_b["BQAA_STATE_DIR"]).glob("conv-*"):
      os.utime(st_item, (stale_ts, stale_ts))
    state.cleanup_stale_states(env_b["BQAA_STATE_DIR"], ttl_s=60, env=env_b)
    delayed_b = fire_b(
        "PostInvocation",
        executionId="exec-1",
        invocationNum=0,
        modelOutput="Delayed after replay",
        modelName="gemini-2.5-pro",
    )
    self.assertEqual(
        [(r["event_type"], r["invocation_id"]) for r in delayed_b],
        [("LLM_RESPONSE", f"{cid_b}:inv-1")],
    )

  def test_preseeded_unindexed_planner_adopted_by_pre_invocation_and_preseed_reset(
      self,
  ) -> None:
    # Case A: SessionStart preseeds USER_INPUT + unindexed PLANNER_RESPONSE,
    # then PreInvocation adopts inv-1 -> Stop must keep empty_tx=False and
    # deduplicate delayed PostInvocation.
    ws_a = self.root / "ws_adopt_unidx"
    ws_a.mkdir(parents=True)
    env_a = self._hook_env("adopt_unidx")
    tf_a = self.root / "tf_adopt_unidx.jsonl"
    tf_a.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "Hi adopt",
            }),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Adopted reply",
            }),
            json.dumps({
                "step_index": 2,
                "type": "VIEW_FILE",
                "status": "DONE",
                "filePath": "a.py",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    cid_a = "conv-adopt-unidx"

    def fire_a(event: str, **fields: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": cid_a,
              "workspacePaths": [str(ws_a)],
              "transcriptPath": str(tf_a),
              **fields,
          },
          env=env_a,
          enqueue_fn=lambda _c, r: out.extend(r),
          drainer_fn=lambda _c: False,
      )
      return out

    ss_rows = fire_a("SessionStart")
    self.assertEqual(
        [r["event_type"] for r in ss_rows if r["event_type"] == "LLM_RESPONSE"],
        ["LLM_RESPONSE"],
    )
    fire_a("PreInvocation", lastUserInput="Hi adopt", modelName="gemini-2.5-pro")
    fire_a(
        "Stop",
        executionNum=1,
        terminationReason="COMPLETED",
        fullyIdle=True,
        modelName="gemini-2.5-pro",
    )
    st_a = json.loads(self._state_file(env_a).read_text(encoding="utf-8"))
    self.assertIs(st_a["last_stopped_turn"]["empty_tx"], False)
    late_a = fire_a(
        "PostInvocation", modelOutput="Adopted reply", modelName="gemini-2.5-pro"
    )
    self.assertEqual(late_a, [])

    # Case B: Unstopped Turn 1 with turn_had_post_inv=True followed by
    # SessionStart preseed of Turn 2 (USER_INPUT only) -> Turn 2 Stop sets
    # empty_tx=True and delayed PostInvocation attaches onto inv-2.
    ws_b = self.root / "ws_preseed_reset"
    ws_b.mkdir(parents=True)
    env_b = self._hook_env("preseed_reset")
    tf_b = self.root / "tf_preseed_reset.jsonl"
    tf_b.write_text("", encoding="utf-8")
    cid_b = "conv-preseed-reset"

    def fire_b(event: str, **fields: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": cid_b,
              "workspacePaths": [str(ws_b)],
              "transcriptPath": str(tf_b),
              **fields,
          },
          env=env_b,
          enqueue_fn=lambda _c, r: out.extend(r),
          drainer_fn=lambda _c: False,
      )
      return out

    fire_b("SessionStart")
    fire_b("PreInvocation", lastUserInput="T1", modelName="gemini-2.5-pro")
    fire_b("PostInvocation", modelOutput="T1 ans", modelName="gemini-2.5-pro")
    with tf_b.open("a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({
              "step_index": 0,
              "source": "USER_EXPLICIT",
              "type": "USER_INPUT",
              "status": "DONE",
              "content": "T2",
          })
          + "\n"
      )
    fire_b("SessionStart", lastUserInput="T2")
    fire_b(
        "Stop",
        executionNum=1,
        terminationReason="COMPLETED",
        fullyIdle=True,
        modelName="gemini-2.5-pro",
    )
    st_b = json.loads(self._state_file(env_b).read_text(encoding="utf-8"))
    self.assertIs(st_b["last_stopped_turn"]["empty_tx"], True)
    attach_b = fire_b(
        "PostInvocation", modelOutput="T2 ans", modelName="gemini-2.5-pro"
    )
    self.assertEqual(
        [(r["event_type"], r["invocation_id"]) for r in attach_b],
        [("LLM_RESPONSE", f"{cid_b}:inv-2")],
    )

  def test_stopped_normal_fallback_peeks_turn2_user_input_and_dedups_turn1_retry(
      self,
  ) -> None:
    # (a) Turn 1 normal pre-Stop fallback + Stop -> Turn 2 USER_INPUT +
    # PLANNER_RESPONSE without PreInvocation emits Turn 2 on inv-2.
    ws_a = self.root / "ws_norm_fb_t2"
    ws_a.mkdir(parents=True)
    env_a = self._hook_env("norm_fb_t2")
    tf_a = self.root / "tf_norm_fb_t2.jsonl"
    tf_a.write_text("", encoding="utf-8")
    cid_a = "conv-norm-fb-t2"

    def fire_a(event: str, **fields: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": cid_a,
              "workspacePaths": [str(ws_a)],
              "transcriptPath": str(tf_a),
              **fields,
          },
          env=env_a,
          enqueue_fn=lambda _c, r: out.extend(r),
          drainer_fn=lambda _c: False,
      )
      return out

    fire_a("SessionStart")
    fire_a(
        "PreInvocation",
        invocationNum=0,
        executionId="exec-1",
        lastUserInput="T1",
        modelName="gemini-2.5-pro",
    )
    fire_a(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-1",
        modelOutput="T1 ans",
        modelName="gemini-2.5-pro",
    )
    fire_a("Stop", executionNum=1, modelName="gemini-2.5-pro")
    tf_a.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "T2",
            }),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "T2 ans",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    t2_rows = fire_a(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-1",
        modelOutput="T2 ans",
        modelName="gemini-2.5-pro",
    )
    self.assertEqual(
        [(r["event_type"], r["invocation_id"]) for r in t2_rows],
        [
            ("USER_MESSAGE_RECEIVED", f"{cid_a}:inv-2"),
            ("LLM_RESPONSE", f"{cid_a}:inv-2"),
        ],
    )

    # (b) Delayed Turn 1 retry after Turn 2 USER_INPUT is still deduped and
    # restores cursor so genuine Turn 2 still receives USER_MESSAGE_RECEIVED.
    ws_b = self.root / "ws_norm_fb_retry"
    ws_b.mkdir(parents=True)
    env_b = self._hook_env("norm_fb_retry")
    tf_b = self.root / "tf_norm_fb_retry.jsonl"
    tf_b.write_text("", encoding="utf-8")
    cid_b = "conv-norm-fb-retry"

    def fire_b(event: str, **fields: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": cid_b,
              "workspacePaths": [str(ws_b)],
              "transcriptPath": str(tf_b),
              **fields,
          },
          env=env_b,
          enqueue_fn=lambda _c, r: out.extend(r),
          drainer_fn=lambda _c: False,
      )
      return out

    fire_b("SessionStart")
    fire_b(
        "PreInvocation",
        invocationNum=0,
        executionId="exec-1",
        lastUserInput="T1",
        modelName="gemini-2.5-pro",
    )
    fire_b(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-1",
        modelOutput="T1 ans",
        modelName="gemini-2.5-pro",
    )
    fire_b("Stop", executionNum=1, modelName="gemini-2.5-pro")
    st_mid_b = json.loads(self._state_file(env_b).read_text(encoding="utf-8"))
    saved_offset_b = st_mid_b["transcript_offset"]

    tf_b.write_text(
        json.dumps({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "content": "T2",
        })
        + "\n",
        encoding="utf-8",
    )
    delayed_b = fire_b(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-1",
        modelOutput="T1 ans",
        modelName="gemini-2.5-pro",
    )
    self.assertEqual(delayed_b, [])
    st_after_delay_b = json.loads(
        self._state_file(env_b).read_text(encoding="utf-8")
    )
    self.assertEqual(st_after_delay_b["transcript_offset"], saved_offset_b)
    with tf_b.open("a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({
              "step_index": 1,
              "type": "PLANNER_RESPONSE",
              "status": "DONE",
              "content": "T2 ans",
          })
          + "\n"
      )
    turn2_b = fire_b(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-1",
        modelOutput="T2 ans",
        modelName="gemini-2.5-pro",
    )
    self.assertEqual(
        [(r["event_type"], r["invocation_id"]) for r in turn2_b],
        [
            ("USER_MESSAGE_RECEIVED", f"{cid_b}:inv-2"),
            ("LLM_RESPONSE", f"{cid_b}:inv-2"),
        ],
    )

  def test_cross_workspace_metadata_only_sweep_preserves_full_mode_stopped_hashes(
      self,
  ) -> None:
    ws_full = self.root / "ws_full_sweep"
    ws_meta = self.root / "ws_meta_sweep"
    ws_full.mkdir(parents=True)
    ws_meta.mkdir(parents=True)
    shared_state_dir = self.root / "shared_sweep_state"
    shared_state_dir.mkdir(parents=True)
    env_full = {
        **self._hook_env("full_sweep"),
        "BQAA_STATE_DIR": str(shared_state_dir),
        "BQAA_PRIVACY_MODE": "full",
    }
    env_meta = {
        **self._hook_env("meta_sweep"),
        "BQAA_STATE_DIR": str(shared_state_dir),
        "BQAA_PRIVACY_MODE": "metadata_only",
    }
    cid_full = "conv-full-sweep-hashes"
    cid_meta = "conv-meta-sweep-hashes"

    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": cid_full,
            "workspacePaths": [str(ws_full)],
            "lastUserInput": "Hi full",
        },
        env=env_full,
        enqueue_fn=lambda _c, _r: None,
        drainer_fn=lambda _c: False,
    )
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": cid_full,
            "workspacePaths": [str(ws_full)],
            "finalModelOutput": "Secret full reply",
        },
        env=env_full,
        enqueue_fn=lambda _c, _r: None,
        drainer_fn=lambda _c: False,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": cid_full,
            "workspacePaths": [str(ws_full)],
            "modelOutput": "Secret full reply",
        },
        env=env_full,
        enqueue_fn=lambda _c, _r: None,
        drainer_fn=lambda _c: False,
    )

    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": cid_meta,
            "workspacePaths": [str(ws_meta)],
            "lastUserInput": "Hi meta",
        },
        env=env_meta,
        enqueue_fn=lambda _c, _r: None,
        drainer_fn=lambda _c: False,
    )
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": cid_meta,
            "workspacePaths": [str(ws_meta)],
            "finalModelOutput": "Secret meta reply",
        },
        env=env_meta,
        enqueue_fn=lambda _c, _r: None,
        drainer_fn=lambda _c: False,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": cid_meta,
            "workspacePaths": [str(ws_meta)],
            "modelOutput": "Secret meta reply",
        },
        env=env_meta,
        enqueue_fn=lambda _c, _r: None,
        drainer_fn=lambda _c: False,
    )

    stale_ts = time.time() - 800_000
    for st_item in shared_state_dir.glob("conv-*"):
      os.utime(st_item, (stale_ts, stale_ts))

    state.cleanup_stale_states(
        shared_state_dir,
        ttl_s=60,
        privacy_mode="metadata_only",
        owner_workspace_hash=state.path_hash(str(ws_meta)),
        env=env_meta,
    )

    full_digest = state._state_prefix(cid_full)[len("conv-"):]
    meta_digest = state._state_prefix(cid_meta)[len("conv-"):]
    full_replay = shared_state_dir / f"replay-{full_digest}.json"
    meta_replay = shared_state_dir / f"replay-{meta_digest}.json"
    full_ckpt = json.loads(full_replay.read_text(encoding="utf-8"))
    meta_ckpt = json.loads(meta_replay.read_text(encoding="utf-8"))

    self.assertTrue(full_ckpt["last_stopped_turn"]["rh"])
    self.assertFalse(full_ckpt["last_stopped_turn"]["rh"].startswith("bytes:"))
    self.assertTrue(full_ckpt["last_stopped_turn"]["unindexed_fbs"][0]["rh"])
    self.assertFalse(
        full_ckpt["last_stopped_turn"]["unindexed_fbs"][0]["rh"].startswith(
            "bytes:"
        )
    )
    self.assertTrue(
        meta_ckpt["last_stopped_turn"]["rh"].startswith("bytes:")
    )
    self.assertTrue(
        meta_ckpt["last_stopped_turn"]["unindexed_fbs"][0]["rh"].startswith(
            "bytes:"
        )
    )

  def test_replay_checkpoint_scrubs_pipe_conversation_id_across_all_structures(
      self,
  ) -> None:
    env = self._hook_env("pipe_scrub")
    cid = "pipe|conv:1"
    trace_h = "a" * 32
    span_h = "b" * 16
    fp_h = "c" * 32
    ev_h = "d" * 32
    exec_fp = "e" * 32
    raw_state = {
        **state._default_state(cid),
        "conversation_id": cid,
        "privacy_mode": "full",
        "workspace_root": str(self.ws),
        "invocation_num": 1,
        "max_invocation_num": 1,
        "trace_id": trace_h,
        "invocation_span_id": span_h,
        "invocation_id": f"{cid}:inv-1",
        "recent_fallbacks": [{
            "c": 0,
            "i": f"{cid}:inv-1",
            "t": trace_h,
            "s": span_h,
            "f": fp_h,
            "e": ev_h,
            "x": exec_fp,
        }],
        "completed_exec_calls": [f"{cid}:inv-1|exec-pipe:0"],
        "last_turn_completed_calls": [{
            "i": f"{cid}:inv-1",
            "c": 0,
            "x": exec_fp,
            "f": "f" * 32,
            "o": "1" * 32,
        }],
        "last_stopped_turn": {
            "i": f"{cid}:inv-1",
            "t": trace_h,
            "s": span_h,
            "x": exec_fp,
            "has_x": True,
            "c": 0,
            "empty_tx": False,
            "rb": 12,
            "rh": "2" * 32,
            "emitted_fb": False,
            "fb_event_id": "",
            "unindexed_fbs": [],
        },
        "completed_tool_spans": {
            "tool-call-1": {
                "span_id": span_h,
                "completed_ms": 100,
                "name": "read_file",
                "step_idx": 2,
                "trace_id": trace_h,
                "invocation_id": f"{cid}:inv-1",
                "parent_span_id": span_h,
            }
        },
    }
    ckpt = state._build_replay_checkpoint(
        raw_state,
        privacy_mode="full",
        env=env,
    )
    self.assertIsNotNone(ckpt)
    serialized = json.dumps(ckpt)
    self.assertNotIn(cid, serialized)
    self.assertNotIn("pipe|conv", serialized)

    cid_digest = state._state_prefix(cid)[len("conv-"):]
    replay_path = self.root / f"replay-{cid_digest}.json"
    replay_path.write_text(serialized, encoding="utf-8")
    loaded = state._read_replay_file(replay_path, cid, privacy_mode="full")
    self.assertEqual(loaded["recent_fallbacks"], raw_state["recent_fallbacks"])
    self.assertEqual(
        loaded["completed_exec_calls"], raw_state["completed_exec_calls"]
    )
    self.assertEqual(
        loaded["last_turn_completed_calls"],
        raw_state["last_turn_completed_calls"],
    )
    self.assertEqual(
        loaded["last_stopped_turn"], raw_state["last_stopped_turn"]
    )
    self.assertEqual(
        loaded["completed_tool_spans"], raw_state["completed_tool_spans"]
    )

  def test_metadata_only_same_byte_length_turn2_emits_and_same_usage_retry_dedups(
      self,
  ) -> None:
    # Verify both pre-Stop and post-Stop emitted_fb fallbacks in metadata_only
    # mode: Turn 1 ("OK", usage 10/1) retry dedups while Turn 2 ("No", same
    # byte length, usage 500/12) emits on inv-2 without false suppression.
    for variant in ("pre_stop", "post_stop"):
      ws = self.root / f"ws_meta_same_len_{variant}"
      ws.mkdir(parents=True)
      env = {
          **self._hook_env(f"meta_same_len_{variant}"),
          "BQAA_PRIVACY_MODE": "metadata_only",
      }
      tf = self.root / f"tf_meta_same_len_{variant}.jsonl"
      tf.write_text("", encoding="utf-8")
      cid = f"conv-meta-same-len-{variant}"

      def fire(
          event: str,
          *,
          _env: dict[str, str] = env,
          _ws: Path = ws,
          _tf: Path = tf,
          _cid: str = cid,
          **fields: object,
      ) -> list[dict[str, object]]:
        out: list[dict[str, object]] = []
        hook_entrypoint.handle_hook(
            event,
            {
                "conversationId": _cid,
                "workspacePaths": [str(_ws)],
                "transcriptPath": str(_tf),
                **fields,
            },
            env=_env,
            enqueue_fn=lambda _c, r: out.extend(r),
            drainer_fn=lambda _c: False,
        )
        return out

      fire("SessionStart")
      fire(
          "PreInvocation",
          invocationNum=0,
          executionId="exec-shared",
          lastUserInput="T1",
          modelName="gemini-2.5-pro",
      )
      t1_usage = {"promptTokenCount": 10, "candidatesTokenCount": 1}
      if variant == "pre_stop":
        fire(
            "PostInvocation",
            invocationNum=0,
            executionId="exec-shared",
            modelOutput="OK",
            usageMetadata=t1_usage,
            modelName="gemini-2.5-pro",
        )
        fire(
            "Stop",
            executionId="exec-shared",
            executionNum=1,
            modelName="gemini-2.5-pro",
        )
      else:
        fire(
            "Stop",
            executionId="exec-shared",
            executionNum=1,
            modelName="gemini-2.5-pro",
        )
        t1_att = fire(
            "PostInvocation",
            invocationNum=0,
            executionId="exec-shared",
            modelOutput="OK",
            usageMetadata=t1_usage,
            modelName="gemini-2.5-pro",
        )
        self.assertEqual(len(t1_att), 1)
        self.assertEqual(t1_att[0]["invocation_id"], f"{cid}:inv-1")

      st_mid = json.loads(self._state_file(env).read_text(encoding="utf-8"))
      saved_offset = st_mid["transcript_offset"]

      tf.write_text(
          json.dumps({
              "step_index": 0,
              "source": "USER_EXPLICIT",
              "type": "USER_INPUT",
              "status": "DONE",
              "content": "T2",
          })
          + "\n",
          encoding="utf-8",
      )
      dup_retry = fire(
          "PostInvocation",
          invocationNum=0,
          executionId="exec-shared",
          modelOutput="OK",
          usageMetadata=t1_usage,
          modelName="gemini-2.5-pro",
      )
      self.assertEqual(dup_retry, [])
      st_after_dup = json.loads(
          self._state_file(env).read_text(encoding="utf-8")
      )
      self.assertEqual(st_after_dup["transcript_offset"], saved_offset)

      t2_rows = fire(
          "PostInvocation",
          invocationNum=0,
          executionId="exec-shared",
          modelOutput="No",
          usageMetadata={"promptTokenCount": 500, "candidatesTokenCount": 12},
          modelName="gemini-2.5-pro",
      )
      self.assertEqual(
          [(r["event_type"], r["invocation_id"]) for r in t2_rows],
          [
              ("USER_MESSAGE_RECEIVED", f"{cid}:inv-2"),
              ("LLM_RESPONSE", f"{cid}:inv-2"),
          ],
      )

  def test_backlog_turn_adopted_by_pre_invocation_marks_nonempty_and_dedups_post(
      self,
  ) -> None:
    ws = self.root / "ws_backlog_adopt"
    ws.mkdir(parents=True)
    env = self._hook_env("backlog_adopt")
    tf = self.root / "tf_backlog_adopt.jsonl"
    tf.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "Hi backlog",
            }),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Backlog ans",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    cid = "conv-backlog-adopt"

    def fire(event: str, **fields: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": cid,
              "workspacePaths": [str(ws)],
              "transcriptPath": str(tf),
              **fields,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
          drainer_fn=lambda _c: False,
      )
      return out

    ss_rows = fire("SessionStart")
    self.assertEqual(
        [r["event_type"] for r in ss_rows if r["event_type"] == "LLM_RESPONSE"],
        ["LLM_RESPONSE"],
    )
    with tf.open("a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({"step_index": 2, "type": "CHECKPOINT", "status": "DONE"})
          + "\n"
      )
    fire(
        "PreInvocation",
        invocationNum=1,
        lastUserInput="Hi backlog",
        modelName="gemini-2.5-pro",
    )
    fire(
        "Stop",
        executionNum=1,
        terminationReason="COMPLETED",
        fullyIdle=True,
        modelName="gemini-2.5-pro",
    )
    st_stop = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertEqual(st_stop["last_stopped_turn"]["i"], f"{cid}:inv-1")
    self.assertIs(st_stop["last_stopped_turn"]["empty_tx"], False)
    dup_rows = fire(
        "PostInvocation", modelOutput="Backlog ans", modelName="gemini-2.5-pro"
    )
    self.assertEqual(dup_rows, [])

  def test_bare_cwd_on_global_defaults_records_owner_and_honors_paused_policy_tightening(
      self,
  ) -> None:
    # (a) Conversation starts with bare cwd on global defaults (no local
    # .bqaa.json yet), records owner cwd, and honors local tightening added
    # while paused so old secret reply is scrubbed before checkpointing/Stop.
    ws_a = self.root / "ws_global_bare_a"
    ws_a.mkdir(parents=True)
    env_a = self._hook_env("global_bare_a")
    env_a.pop("BQAA_PRIVACY_MODE", None)
    gcfg_a = config.default_global_config_path(env_a)
    gcfg_a.parent.mkdir(parents=True, exist_ok=True)
    gcfg_a.write_text(
        json.dumps({
            "defaults": {
                "enabled": True,
                "project_id": "gcp-demo",
                "dataset": "agent_analytics",
                "privacy_mode": "full",
            }
        }),
        encoding="utf-8",
    )
    cid_a = "conv-global-bare-a"
    secret_a = "Secret paused bare cwd reply"

    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": cid_a,
            "cwd": str(ws_a),
            "lastUserInput": "Hi bare",
        },
        env=env_a,
        enqueue_fn=lambda _c, _r: None,
        drainer_fn=lambda _c: False,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": cid_a,
            "cwd": str(ws_a),
            "modelOutput": secret_a,
        },
        env=env_a,
        enqueue_fn=lambda _c, _r: None,
        drainer_fn=lambda _c: False,
    )
    st_mid_a = json.loads(self._state_file(env_a).read_text(encoding="utf-8"))
    self.assertEqual(st_mid_a["workspace_root"], os.path.realpath(str(ws_a)))

    # Tighten ws_a while paused, then sweep from unrelated cwd.
    (ws_a / ".bqaa.json").write_text(
        json.dumps({"privacy_mode": "metadata_only"}), encoding="utf-8"
    )
    st_dir_a = Path(env_a["BQAA_STATE_DIR"])
    stale_ts = time.time() - 800_000
    for st_item in st_dir_a.glob("conv-*"):
      os.utime(st_item, (stale_ts, stale_ts))
    state.cleanup_stale_states(
        st_dir_a,
        ttl_s=60,
        privacy_mode="full",
        env=env_a,
    )
    replay_a = st_dir_a / f"replay-{state._state_prefix(cid_a)[len('conv-'):]}.json"
    replay_raw_a = replay_a.read_text(encoding="utf-8")
    self.assertNotIn(secret_a, replay_raw_a)
    stop_rows_a: list[dict[str, object]] = []
    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": cid_a,
            "cwd": str(ws_a),
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env_a,
        enqueue_fn=lambda _c, r: stop_rows_a.extend(r),
        drainer_fn=lambda _c: False,
    )
    self.assertNotIn(secret_a, json.dumps(stop_rows_a))

    # (b) Without a global config file, bare cwd owner running in full mode
    # preserves its paused reply even when swept by an unrelated metadata_only
    # workspace.
    ws_b_owner = self.root / "ws_noglob_owner"
    ws_b_sweeper = self.root / "ws_noglob_sweeper"
    ws_b_owner.mkdir(parents=True)
    ws_b_sweeper.mkdir(parents=True)
    (ws_b_sweeper / ".bqaa.json").write_text(
        json.dumps({"privacy_mode": "metadata_only"}), encoding="utf-8"
    )
    shared_st_b = self.root / "shared_noglob_state"
    shared_st_b.mkdir(parents=True)
    env_b_owner = {
        **self._hook_env("noglob_owner"),
        "BQAA_STATE_DIR": str(shared_st_b),
        "BQAA_PRIVACY_MODE": "full",
    }
    cid_b = "conv-noglob-bare-owner"
    keep_reply = "Full owner paused reply to keep"
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": cid_b,
            "cwd": str(ws_b_owner),
            "lastUserInput": "Hi full",
        },
        env=env_b_owner,
        enqueue_fn=lambda _c, _r: None,
        drainer_fn=lambda _c: False,
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": cid_b,
            "cwd": str(ws_b_owner),
            "modelOutput": keep_reply,
        },
        env=env_b_owner,
        enqueue_fn=lambda _c, _r: None,
        drainer_fn=lambda _c: False,
    )
    for st_item in shared_st_b.glob("conv-*"):
      os.utime(st_item, (stale_ts, stale_ts))
    env_b_sweep = {
        **self._hook_env("noglob_sweep"),
        "BQAA_STATE_DIR": str(shared_st_b),
    }
    env_b_sweep.pop("BQAA_PRIVACY_MODE", None)
    state.cleanup_stale_states(
        shared_st_b,
        ttl_s=60,
        privacy_mode="metadata_only",
        owner_workspace_hash=state.path_hash(os.path.realpath(str(ws_b_sweeper))),
        env=env_b_sweep,
    )
    replay_b = shared_st_b / f"replay-{state._state_prefix(cid_b)[len('conv-'):]}.json"
    replay_doc_b = json.loads(replay_b.read_text(encoding="utf-8"))
    self.assertIn("Full owner paused reply", replay_doc_b.get("last_assistant_text", ""))

  def test_delayed_dry_run_fallback_never_spools_to_live_destination(
      self,
  ) -> None:
    ws = self.root / "ws_dry_run_spool"
    ws.mkdir(parents=True)
    env_base = self._hook_env("dry_run_spool")
    env_base.pop("BQAA_DRY_RUN", None)
    spool_dir = Path(env_base["BQAA_SPOOL_DIR"])
    tf = self.root / "tf_dry_run_spool.jsonl"
    tf.write_text("", encoding="utf-8")
    cid = "conv-dry-run-spool"

    # Configure dry_run=True via global config so switching to live works via SessionStart.
    gcfg = config.default_global_config_path(env_base)
    gcfg.parent.mkdir(parents=True, exist_ok=True)
    gcfg.write_text(
        json.dumps({
            "defaults": {
                "enabled": True,
                "project_id": "gcp-demo",
                "dataset": "agent_analytics",
                "privacy_mode": "full",
                "dry_run": True,
            }
        }),
        encoding="utf-8",
    )

    def fire(event: str, **fields: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": cid,
              "workspacePaths": [str(ws)],
              "transcriptPath": str(tf),
              **fields,
          },
          env=env_base,
          enqueue_fn=lambda _c, r: out.extend(r),
          drainer_fn=lambda _c: False,
      )
      return out

    fire(
        "PreInvocation",
        invocationNum=0,
        executionId="exec-dr",
        lastUserInput="T1",
        modelName="gemini-2.5-pro",
    )
    fire(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-dr",
        modelOutput="Dry preview",
        modelName="gemini-2.5-pro",
    )
    fire("Stop", executionNum=1, modelName="gemini-2.5-pro")

    # Switch to live (dry_run=False) and start Turn 2 without executionId.
    gcfg.write_text(
        json.dumps({
            "defaults": {
                "enabled": True,
                "project_id": "gcp-demo",
                "dataset": "agent_analytics",
                "privacy_mode": "full",
                "dry_run": False,
            }
        }),
        encoding="utf-8",
    )
    fire("SessionStart")
    fire("PreInvocation", lastUserInput="T2", modelName="gemini-2.5-pro")
    spool_before = list(spool_dir.glob("*"))

    delayed_prior = fire(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-dr",
        modelOutput="Dry preview",
        modelName="gemini-2.5-pro",
    )
    self.assertEqual(delayed_prior, [])
    self.assertEqual(list(spool_dir.glob("*")), spool_before)

  def test_cached_fallback_never_steals_new_turn_event_id_on_reused_exec_id(
      self,
  ) -> None:
    for with_pre_inv in (True, False):
      tag = "with_pre" if with_pre_inv else "no_pre"
      ws = self.root / f"ws_no_steal_{tag}"
      ws.mkdir(parents=True)
      env = self._hook_env(f"no_steal_{tag}")
      tf = self.root / f"tf_no_steal_{tag}.jsonl"
      tf.write_text("", encoding="utf-8")
      cid = f"conv-no-steal-{tag}"

      def fire(
          event: str,
          *,
          _env: dict[str, str] = env,
          _ws: Path = ws,
          _tf: Path = tf,
          _cid: str = cid,
          **fields: object,
      ) -> list[dict[str, object]]:
        out: list[dict[str, object]] = []
        hook_entrypoint.handle_hook(
            event,
            {
                "conversationId": _cid,
                "workspacePaths": [str(_ws)],
                "transcriptPath": str(_tf),
                **fields,
            },
            env=_env,
            enqueue_fn=lambda _c, r: out.extend(r),
            drainer_fn=lambda _c: False,
        )
        return out

      fire("SessionStart")
      fire(
          "PreInvocation",
          invocationNum=0,
          executionId="exec-1",
          lastUserInput="T1",
          modelName="gemini-2.5-pro",
      )
      t1_rows = fire(
          "PostInvocation",
          invocationNum=0,
          executionId="exec-1",
          modelOutput="OK",
          modelName="gemini-2.5-pro",
      )
      t1_eid = [r["event_id"] for r in t1_rows if r["event_type"] == "LLM_RESPONSE"][0]
      fire("Stop", executionNum=1, modelName="gemini-2.5-pro")

      if with_pre_inv:
        fire("PreInvocation", lastUserInput="T2", modelName="gemini-2.5-pro")
      tf.write_text(
          "\n".join([
              json.dumps({
                  "step_index": 0,
                  "source": "USER_EXPLICIT",
                  "type": "USER_INPUT",
                  "status": "DONE",
                  "content": "T2",
              }),
              json.dumps({
                  "step_index": 1,
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "content": "OK",
              }),
          ])
          + "\n",
          encoding="utf-8",
      )
      t2_rows = fire(
          "PostInvocation",
          invocationNum=0,
          executionId="exec-1",
          modelOutput="OK",
          modelName="gemini-2.5-pro",
      )
      t2_llms = [r for r in t2_rows if r["event_type"] == "LLM_RESPONSE"]
      self.assertEqual(len(t2_llms), 1)
      self.assertEqual(t2_llms[0]["invocation_id"], f"{cid}:inv-2")
      self.assertNotEqual(t2_llms[0]["event_id"], t1_eid)

  def test_active_turn_post_invocation_updates_truncated_transcript_reply_without_dup(
      self,
  ) -> None:
    ws = self.root / "ws_trunc_reply"
    ws.mkdir(parents=True)
    env = self._hook_env("trunc_reply")
    tf = self.root / "tf_trunc_reply.jsonl"
    tf.write_text("", encoding="utf-8")
    cid = "conv-trunc-reply"

    def fire(event: str, **fields: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": cid,
              "workspacePaths": [str(ws)],
              "transcriptPath": str(tf),
              **fields,
          },
          env=env,
          enqueue_fn=lambda _c, r: out.extend(r),
          drainer_fn=lambda _c: False,
      )
      return out

    fire("SessionStart")
    fire(
        "PreInvocation",
        invocationNum=0,
        executionId="exec-1",
        lastUserInput="Q",
        modelName="gemini-2.5-pro",
    )
    tf.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "Q",
            }),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Short...",
            }),
            json.dumps({
                "step_index": 2,
                "type": "VIEW_FILE",
                "status": "DONE",
                "filePath": "a.py",
            }),
        ])
        + "\n",
        encoding="utf-8",
    )
    # SessionStart tails truncated PLANNER_RESPONSE before PostInvocation sends full reply.
    ss_rows = fire("SessionStart", lastUserInput="Q")
    self.assertEqual(
        [r["event_type"] for r in ss_rows if r["event_type"] == "LLM_RESPONSE"],
        ["LLM_RESPONSE"],
    )
    full_reply = "Short... full complete answer!"
    post_rows = fire(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-1",
        modelOutput=full_reply,
        modelName="gemini-2.5-pro",
    )
    self.assertEqual(
        [r for r in post_rows if r["event_type"] == "LLM_RESPONSE"], []
    )
    st_after = json.loads(self._state_file(env).read_text(encoding="utf-8"))
    self.assertEqual(st_after["last_assistant_text"], full_reply)
    stop_rows = fire(
        "Stop",
        executionNum=1,
        terminationReason="COMPLETED",
        fullyIdle=True,
        modelName="gemini-2.5-pro",
    )
    agent_rows = [r for r in stop_rows if r["event_type"] == "AGENT_RESPONSE"]
    self.assertEqual(len(agent_rows), 1)
    self.assertEqual(
        json.loads(str(agent_rows[0]["content"]))["response"], full_reply
    )

  def test_post_stop_unindexed_metadata_only_steps_and_omitted_call_index_no_id_collision(
      self,
  ) -> None:
    # (a) metadata_only: two 3-byte post-Stop unindexed replies at steps 1 and 3
    # MUST get distinct event_ids, while retrying step 1 reuses step 1's event_id.
    ws_a = self.root / "ws_unidx_meta_steps"
    ws_a.mkdir(parents=True)
    env_a = {
        **self._hook_env("unidx_meta_steps"),
        "BQAA_PRIVACY_MODE": "metadata_only",
    }
    tf_a = self.root / "tf_unidx_meta_steps.jsonl"
    tf_a.write_text("", encoding="utf-8")
    cid_a = "conv-unidx-meta-steps"

    def fire_a(event: str, **fields: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": cid_a,
              "workspacePaths": [str(ws_a)],
              "transcriptPath": str(tf_a),
              **fields,
          },
          env=env_a,
          enqueue_fn=lambda _c, r: out.extend(r),
          drainer_fn=lambda _c: False,
      )
      return out

    fire_a("SessionStart")
    fire_a("PreInvocation", lastUserInput="Hi", modelName="gemini-2.5-pro")
    fire_a("Stop", executionNum=1, modelName="gemini-2.5-pro")

    r_step1 = fire_a(
        "PostInvocation",
        stepIdx=1,
        modelOutput="Yes",
        modelName="gemini-2.5-pro",
    )
    r_step3 = fire_a(
        "PostInvocation",
        stepIdx=3,
        modelOutput="Foo",
        modelName="gemini-2.5-pro",
    )
    r_step1_retry = fire_a(
        "PostInvocation",
        stepIdx=1,
        modelOutput="Yes",
        modelName="gemini-2.5-pro",
    )
    eid1 = r_step1[0]["event_id"]
    eid3 = r_step3[0]["event_id"]
    self.assertNotEqual(eid1, eid3)
    self.assertEqual(r_step1_retry[0]["event_id"], eid1)

    # (b) An unindexed retry (call_index omitted) after indexed Call 0 + Call 1
    # MUST NOT pick up Call 1's event_id.
    ws_b = self.root / "ws_omit_call_idx"
    ws_b.mkdir(parents=True)
    env_b = self._hook_env("omit_call_idx")
    tf_b = self.root / "tf_omit_call_idx.jsonl"
    tf_b.write_text("", encoding="utf-8")
    cid_b = "conv-omit-call-idx"

    def fire_b(event: str, **fields: object) -> list[dict[str, object]]:
      out: list[dict[str, object]] = []
      hook_entrypoint.handle_hook(
          event,
          {
              "conversationId": cid_b,
              "workspacePaths": [str(ws_b)],
              "transcriptPath": str(tf_b),
              **fields,
          },
          env=env_b,
          enqueue_fn=lambda _c, r: out.extend(r),
          drainer_fn=lambda _c: False,
      )
      return out

    fire_b("SessionStart")
    fire_b(
        "PreInvocation",
        executionId="exec-1",
        lastUserInput="Q",
        modelName="gemini-2.5-pro",
    )
    fire_b(
        "Stop",
        executionId="exec-1",
        executionNum=1,
        modelName="gemini-2.5-pro",
    )

    c0_rows = fire_b(
        "PostInvocation",
        invocationNum=0,
        executionId="exec-1",
        modelOutput="Call 0 reply",
        modelName="gemini-2.5-pro",
    )
    c1_rows = fire_b(
        "PostInvocation",
        invocationNum=1,
        executionId="exec-1",
        modelOutput="Call 1 reply",
        modelName="gemini-2.5-pro",
    )
    c0_eid = c0_rows[0]["event_id"]
    c1_eid = c1_rows[0]["event_id"]
    self.assertNotEqual(c0_eid, c1_eid)

    omitted_rows = fire_b(
        "PostInvocation",
        executionId="exec-1",
        modelOutput="Call 0 reply",
        modelName="gemini-2.5-pro",
    )
    self.assertNotEqual(omitted_rows[0]["event_id"], c1_eid)
    self.assertEqual(omitted_rows[0]["event_id"], c0_eid)

  def test_post_stop_dry_run_unindexed_and_indexed_retries_emit_zero_live_rows(
      self,
  ) -> None:
    for mode in ("unindexed", "indexed"):
      ws = self.root / f"ws_post_stop_dr_{mode}"
      ws.mkdir(parents=True)
      env = self._hook_env(f"post_stop_dr_{mode}")
      env.pop("BQAA_DRY_RUN", None)
      gcfg = config.default_global_config_path(env)
      gcfg.parent.mkdir(parents=True, exist_ok=True)
      gcfg.write_text(
          json.dumps({
              "defaults": {
                  "enabled": True,
                  "project_id": "gcp-demo",
                  "dataset": "agent_analytics",
                  "privacy_mode": "full",
                  "dry_run": True,
              }
          }),
          encoding="utf-8",
      )
      tf = self.root / f"tf_post_stop_dr_{mode}.jsonl"
      tf.write_text("", encoding="utf-8")
      cid = f"conv-post-stop-dr-{mode}"
      spool_dir = Path(env["BQAA_SPOOL_DIR"])

      def fire(
          event: str,
          *,
          _env: dict[str, str] = env,
          _ws: Path = ws,
          _tf: Path = tf,
          _cid: str = cid,
          **fields: object,
      ) -> list[dict[str, object]]:
        out: list[dict[str, object]] = []
        hook_entrypoint.handle_hook(
            event,
            {
                "conversationId": _cid,
                "workspacePaths": [str(_ws)],
                "transcriptPath": str(_tf),
                **fields,
            },
            env=_env,
            enqueue_fn=lambda _c, r: out.extend(r),
            drainer_fn=lambda _c: False,
        )
        return out

      fire(
          "PreInvocation",
          lastUserInput="T1",
          modelName="gemini-2.5-pro",
          **({"invocationNum": 0} if mode == "indexed" else {}),
      )
      fire("Stop", executionNum=1, modelName="gemini-2.5-pro")

      gcfg.write_text(
          json.dumps({
              "defaults": {
                  "enabled": True,
                  "project_id": "gcp-demo",
                  "dataset": "agent_analytics",
                  "privacy_mode": "full",
                  "dry_run": False,
              }
          }),
          encoding="utf-8",
      )
      fire("SessionStart")
      spool_before = list(spool_dir.glob("*"))

      extra = {"invocationNum": 0} if mode == "indexed" else {}
      d1 = fire(
          "PostInvocation",
          modelOutput="Dry post-stop reply",
          modelName="gemini-2.5-pro",
          **extra,
      )
      d2 = fire(
          "PostInvocation",
          modelOutput="Dry post-stop reply",
          modelName="gemini-2.5-pro",
          **extra,
      )
      self.assertEqual(d1, [])
      self.assertEqual(d2, [])
      self.assertEqual(list(spool_dir.glob("*")), spool_before)
      if mode == "indexed":
        st_doc = json.loads(self._state_file(env).read_text(encoding="utf-8"))
        self.assertIs(st_doc["recent_fallbacks"][-1].get("dr"), True)

  def test_post_stop_unindexed_metadata_only_no_step_distinct_outputs_no_collision(
      self,
  ) -> None:
    for case_name, second_usage in (
        ("one_has_usage", {"promptTokenCount": 30, "candidatesTokenCount": 1}),
        ("neither_has_usage", None),
    ):
      ws = self.root / f"ws_unidx_nostep_{case_name}"
      ws.mkdir(parents=True)
      env = {
          **self._hook_env(f"unidx_nostep_{case_name}"),
          "BQAA_PRIVACY_MODE": "metadata_only",
      }
      tf = self.root / f"tf_unidx_nostep_{case_name}.jsonl"
      tf.write_text("", encoding="utf-8")
      cid = f"conv-unidx-nostep-{case_name}"

      def fire(
          event: str,
          *,
          _env: dict[str, str] = env,
          _ws: Path = ws,
          _tf: Path = tf,
          _cid: str = cid,
          **fields: object,
      ) -> list[dict[str, object]]:
        out: list[dict[str, object]] = []
        hook_entrypoint.handle_hook(
            event,
            {
                "conversationId": _cid,
                "workspacePaths": [str(_ws)],
                "transcriptPath": str(_tf),
                **fields,
            },
            env=_env,
            enqueue_fn=lambda _c, r: out.extend(r),
            drainer_fn=lambda _c: False,
        )
        return out

      fire("SessionStart")
      fire(
          "PreInvocation",
          executionId="exec-1",
          lastUserInput="Hi",
          modelName="gemini-2.5-pro",
      )
      fire("Stop", executionId="exec-1", executionNum=1, modelName="gemini-2.5-pro")

      r_foo = fire(
          "PostInvocation",
          executionId="exec-1",
          modelOutput="foo",
          modelName="gemini-2.5-pro",
      )
      kw_bar: dict[str, object] = {
          "executionId": "exec-1",
          "modelOutput": "bar",
          "modelName": "gemini-2.5-pro",
      }
      if second_usage is not None:
        kw_bar["usageMetadata"] = second_usage
      r_bar = fire("PostInvocation", **kw_bar)
      self.assertNotEqual(r_foo[0]["event_id"], r_bar[0]["event_id"])


if __name__ == "__main__":
  unittest.main()
