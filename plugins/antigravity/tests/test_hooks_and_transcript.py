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
    st_mid = json.loads(self._state_file(env_a).read_text(encoding="utf-8"))
    self.assertEqual(st_mid["pending_hook_user_hashes"], [])
    self.assertTrue(st_mid["turn_active"])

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

  def _patch_spool_fsync(self, spool_mod: object, side_effect: object) -> object:
    """Patches os.fsync only while the current thread is inside spool.enqueue_rows."""
    import contextlib  # noqa: PLC0415
    import threading  # noqa: PLC0415

    real_enqueue = spool_mod.enqueue_rows
    real_fsync = spool_mod.os.fsync
    tls = threading.local()

    def _wrapped_enqueue(*args: object, **kwargs: object) -> object:
      prev = getattr(tls, "active", False)
      tls.active = True
      try:
        return real_enqueue(*args, **kwargs)
      finally:
        tls.active = prev

    def _scoped_fsync(fd: int) -> None:
      if getattr(tls, "active", False):
        if callable(side_effect):
          side_effect(fd)
          return
        raise side_effect  # type: ignore[misc]
      real_fsync(fd)

    @contextlib.contextmanager
    def _cm() -> object:
      with mock.patch.object(
          spool_mod, "enqueue_rows", side_effect=_wrapped_enqueue
      ):
        with mock.patch.object(
            spool_mod.os, "fsync", side_effect=_scoped_fsync
        ):
          yield

    return _cm()

  def test_parallel_pretool_hooks_both_record_under_slow_spool_sync(
      self,
  ) -> None:
    """Slow spool fsync in one PreToolUse must not block a concurrent PreToolUse."""
    import spool  # noqa: PLC0415
    import threading  # noqa: PLC0415

    env = self._hook_env("parallel_slow_fsync")
    conv_id = "conv-parallel-slow-fsync"
    tf = self.root / "parallel_slow_fsync.jsonl"
    tf.write_text("", encoding="utf-8")
    cfg = config.resolve_config(
        workspace_paths=[str(self.ws)], cwd=str(self.ws), env=env
    )
    dest = spool.destination_dir(cfg)
    dest.mkdir(parents=True, mode=0o700)

    real_fsync = spool.os.fsync
    slow_once = [False]
    slow_started = threading.Event()
    errors: list[BaseException] = []

    def _slow_first_fsync(fd: int) -> None:
      if stat.S_ISREG(os.fstat(fd).st_mode) and not slow_once[0]:
        slow_once[0] = True
        slow_started.set()
        time.sleep(0.35)
      real_fsync(fd)

    def _fire_tool(tool_name: str) -> None:
      try:
        resp, _ = hook_entrypoint.handle_hook(
            "PreToolUse",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tf),
                "hookEventName": "PreToolUse",
                "toolCall": {
                    "id": f"tc-{tool_name}",
                    "name": f"tool_{tool_name}",
                    "args": {},
                },
            },
            env=env,
        )
        self.assertEqual(resp, {"decision": "allow"})
      except BaseException as exc:  # noqa: BLE001
        errors.append(exc)

    with self._patch_spool_fsync(spool, _slow_first_fsync):
      t_a = threading.Thread(target=_fire_tool, args=("a",))
      t_a.start()
      self.assertTrue(slow_started.wait(timeout=3.0))
      t_b = threading.Thread(target=_fire_tool, args=("b",))
      t_b.start()
      t_a.join(timeout=5.0)
      t_b.join(timeout=5.0)

    self.assertEqual(errors, [], f"Concurrent PreToolUse raised: {errors}")
    tools_recorded: list[str] = []
    trace_ids: set[str] = set()
    inv_ids: set[str] = set()
    for p in spool.list_pending_files(dest):
      for row in spool.read_envelope(p).get("rows", []):
        if row["event_type"] == "TOOL_STARTING":
          attrs = json.loads(str(row["attributes"]))
          tools_recorded.append(str(attrs.get("tool_name") or ""))
          trace_ids.add(str(row.get("trace_id") or ""))
          inv_ids.add(str(row.get("invocation_id") or ""))
    self.assertEqual(sorted(tools_recorded), ["tool_a", "tool_b"])
    self.assertEqual(len(trace_ids), 1)
    self.assertEqual(len(inv_ids), 1)

  def test_hook_post_rename_dir_fsync_failure_preserves_batches_and_checkpoint(
      self,
  ) -> None:
    if os.name != "posix":
      self.skipTest("POSIX mode-0300 / directory fsync semantics")

    import spool  # noqa: PLC0415

    def _write_201_step_transcript(path: Path, start_idx: int = 0) -> None:
      lines: list[str] = []
      lines.append(json.dumps({
          "step_index": start_idx,
          "source": "USER_EXPLICIT",
          "type": "USER_INPUT",
          "status": "DONE",
          "created_at": "2026-12-01T08:00:00Z",
          "content": "Run full build",
      }))
      for offset in range(1, 200):
        lines.append(json.dumps({
            "step_index": start_idx + offset,
            "source": "MODEL",
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "created_at": "2026-12-01T08:00:01Z",
            "model": "gemini-2.5-pro",
            "content": f"step-{offset}",
        }))
      lines.append(json.dumps({
          "step_index": start_idx + 200,
          "source": "MODEL",
          "type": "RUN_COMMAND",
          "status": "DONE",
          "created_at": "2026-12-01T08:00:02Z",
          "content": "Command exited with code 0",
      }))
      path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def _collect_pending_rows(dest_dir: Path) -> list[dict]:
      collected: list[dict] = []
      for p in spool.list_pending_files(dest_dir):
        env_doc = spool.read_envelope(p)
        collected.extend(env_doc.get("rows") or [])
      return collected

    # (a) Mode-0300 queue directory + 201-step transcript (202 rows, crossing
    # the 200-row batch limit): post-rename dir fsync EACCES is best-effort so
    # both batches land with exact 202 raw rows and checkpoint commits once.
    if getattr(os, "geteuid", lambda: 0)() != 0:
      env_perm = self._hook_env("resumed_0300_201")
      conv_perm = "conv-resumed-0300-201"
      tf_perm = self.root / "resumed_0300_201.jsonl"
      _write_201_step_transcript(tf_perm)
      cfg_perm = config.resolve_config(
          workspace_paths=[str(self.ws)], cwd=str(self.ws), env=env_perm
      )
      dest_perm = spool.destination_dir(cfg_perm)
      dest_perm.mkdir(parents=True, mode=0o700)
      payload_perm = {
          "conversationId": conv_perm,
          "workspacePaths": [str(self.ws)],
          "transcriptPath": str(tf_perm),
          "hookEventName": "SessionStart",
          "cwd": str(self.ws),
      }
      os.chmod(dest_perm, 0o300)
      try:
        resp1, rows1 = hook_entrypoint.handle_hook(
            "SessionStart", payload_perm, env=env_perm
        )
      finally:
        os.chmod(dest_perm, 0o700)

      self.assertEqual(resp1, {})
      self.assertEqual(len(rows1), 202)
      all_rows = _collect_pending_rows(dest_perm)
      self.assertEqual(len(all_rows), 202)
      self.assertEqual(len({r["event_id"] for r in all_rows}), 202)
      event_types = [r["event_type"] for r in all_rows]
      self.assertIn("TOOL_COMPLETED", event_types)
      self.assertIn("STATE_DELTA", event_types)
      self.assertEqual(len(list(Path(env_perm["BQAA_STATE_DIR"]).glob("conv-*.json"))), 1)

      # Subsequent hook run does not re-emit the 201 transcript steps.
      _, rows2 = hook_entrypoint.handle_hook(
          "SessionStart", payload_perm, env=env_perm
      )
      self.assertEqual([r["event_type"] for r in rows2], ["STATE_DELTA"])

    # (b) Post-rename dir fsync EIO on a 202-row SessionStart followed by a
    # PreToolUse continuation: all 202 raw rows land once (no 402-row bloat),
    # and the continuation does NOT create a second INVOCATION_STARTING.
    env_eio = self._hook_env("resumed_eio_201")
    conv_eio = "conv-resumed-eio-201"
    tf_eio = self.root / "resumed_eio_201.jsonl"
    _write_201_step_transcript(tf_eio)
    cfg_eio = config.resolve_config(
        workspace_paths=[str(self.ws)], cwd=str(self.ws), env=env_eio
    )
    dest_eio = spool.destination_dir(cfg_eio)
    dest_eio.mkdir(parents=True, mode=0o700)
    payload_eio = {
        "conversationId": conv_eio,
        "workspacePaths": [str(self.ws)],
        "transcriptPath": str(tf_eio),
        "hookEventName": "SessionStart",
        "cwd": str(self.ws),
    }
    real_fsync = spool.os.fsync

    def _dir_eio_fsync(fd: int) -> None:
      if stat.S_ISDIR(os.fstat(fd).st_mode):
        raise OSError(errno.EIO, "dir fsync I/O error")
      real_fsync(fd)

    with mock.patch.object(spool.os, "fsync", side_effect=_dir_eio_fsync):
      resp_eio, rows_eio = hook_entrypoint.handle_hook(
          "SessionStart", payload_eio, env=env_eio
      )
    self.assertEqual(resp_eio, {})
    self.assertEqual(len(rows_eio), 202)
    after_rows = _collect_pending_rows(dest_eio)
    # Exact raw row count equals distinct event_ids (202, not 402).
    self.assertEqual(len(after_rows), 202)
    self.assertEqual(len({r["event_id"] for r in after_rows}), 202)
    self.assertIn("TOOL_COMPLETED", [r["event_type"] for r in after_rows])
    self.assertIn("STATE_DELTA", [r["event_type"] for r in after_rows])

    # A PreToolUse continuation in the same conversation must not emit a second
    # INVOCATION_STARTING for the same invocation.
    _, cont_rows = hook_entrypoint.handle_hook(
        "PreToolUse",
        {
            "conversationId": conv_eio,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_eio),
            "hookEventName": "PreToolUse",
            "toolCall": {"id": "tc-cont", "name": "read_file", "args": {}},
        },
        env=env_eio,
    )
    self.assertEqual([r["event_type"] for r in cont_rows], ["TOOL_STARTING"])
    all_eio_rows = _collect_pending_rows(dest_eio)
    self.assertEqual(len(all_eio_rows), 203)
    inv_starts = [r for r in all_eio_rows if r["event_type"] == "INVOCATION_STARTING"]
    self.assertLessEqual(len(inv_starts), 1)

    # (c) Pre-rename file fsync EIO during SessionStart leaves checkpoint
    # uncommitted (nothing queued, no conv-*.json created), so clearing the
    # fault and retrying SessionStart recovers ALL prompt, model, tool, and
    # STATE_DELTA rows rather than emitting STATE_DELTA alone.
    env_pre = self._hook_env("pre_rename_file_eio")
    conv_pre = "conv-pre-eio"
    tf_pre = self.root / "pre_rename_file_eio.jsonl"
    tf_pre.write_text(
        "\n".join([
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "created_at": "2026-12-01T08:00:00Z",
                "content": "Summarize failures",
            }),
            json.dumps({
                "step_index": 1,
                "source": "MODEL",
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "created_at": "2026-12-01T08:00:01Z",
                "model": "gemini-2.5-pro",
                "content": "Checking logs now",
            }),
            json.dumps({
                "step_index": 2,
                "source": "MODEL",
                "type": "RUN_COMMAND",
                "status": "DONE",
                "created_at": "2026-12-01T08:00:02Z",
                "content": "Command exited with code 0",
            }),
        ]) + "\n",
        encoding="utf-8",
    )
    cfg_pre = config.resolve_config(
        workspace_paths=[str(self.ws)], cwd=str(self.ws), env=env_pre
    )
    dest_pre = spool.destination_dir(cfg_pre)
    dest_pre.mkdir(parents=True, mode=0o700)
    payload_pre = {
        "conversationId": conv_pre,
        "workspacePaths": [str(self.ws)],
        "transcriptPath": str(tf_pre),
        "hookEventName": "SessionStart",
        "cwd": str(self.ws),
    }

    def _file_eio_fsync(fd: int) -> None:
      if stat.S_ISREG(os.fstat(fd).st_mode):
        raise OSError(errno.EIO, "file fsync I/O error")
      real_fsync(fd)

    with self._patch_spool_fsync(spool, _file_eio_fsync):
      resp_pre, rows_pre = hook_entrypoint.handle_hook(
          "SessionStart", payload_pre, env=env_pre
      )
    self.assertEqual(resp_pre, {})
    self.assertEqual(rows_pre, [])
    self.assertEqual(spool.list_pending_files(dest_pre), [])
    self.assertEqual(list(Path(env_pre["BQAA_STATE_DIR"]).glob("conv-*.json")), [])
    err_log = Path(env_pre["BQAA_STATE_DIR"]) / "errors.log"
    self.assertTrue(err_log.is_file())
    self.assertIn("Spool enqueue error", err_log.read_text(encoding="utf-8"))

    # Fault cleared: retrying SessionStart recovers prompt + model + tool + STATE_DELTA.
    resp_rec, rows_rec = hook_entrypoint.handle_hook(
        "SessionStart", payload_pre, env=env_pre
    )
    self.assertEqual(resp_rec, {})
    rec_types = [r["event_type"] for r in rows_rec]
    self.assertIn("USER_MESSAGE_RECEIVED", rec_types)
    self.assertIn("LLM_RESPONSE", rec_types)
    self.assertIn("TOOL_COMPLETED", rec_types)
    self.assertIn("STATE_DELTA", rec_types)
    queued_rec = _collect_pending_rows(dest_pre)
    self.assertEqual(len(queued_rec), len(rows_rec))
    self.assertEqual(len(list(Path(env_pre["BQAA_STATE_DIR"]).glob("conv-*.json"))), 1)

    # Checkpoint is now committed: third run emits only STATE_DELTA.
    _, rows_after = hook_entrypoint.handle_hook(
        "SessionStart", payload_pre, env=env_pre
    )
    self.assertEqual([r["event_type"] for r in rows_after], ["STATE_DELTA"])

    # (d) Resumed session with replay-<digest>.json preserves the replay file
    # on pre-rename file fsync EIO, then recovers all new steps and unlinks
    # replay-<digest>.json once retry succeeds.
    env_rp = self._hook_env("pre_rename_replay_ckpt")
    conv_rp = "conv-pre-replay-ckpt"
    tf_rp = self.root / "pre_rename_replay_ckpt.jsonl"
    prior_line = json.dumps({
        "step_index": 0,
        "source": "USER_EXPLICIT",
        "type": "USER_INPUT",
        "status": "DONE",
        "created_at": "2026-12-01T07:59:00Z",
        "content": "Earlier turn",
    }) + "\n"
    tf_rp.write_text(prior_line, encoding="utf-8")
    prior_offset = len(prior_line.encode("utf-8"))
    prior_inode = int(os.stat(tf_rp).st_ino)
    with open(tf_rp, "a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({
              "step_index": 1,
              "source": "USER_EXPLICIT",
              "type": "USER_INPUT",
              "status": "DONE",
              "created_at": "2026-12-01T08:00:00Z",
              "content": "Resumed prompt",
          }) + "\n" + json.dumps({
              "step_index": 2,
              "source": "MODEL",
              "type": "PLANNER_RESPONSE",
              "status": "DONE",
              "created_at": "2026-12-01T08:00:01Z",
              "model": "gemini-2.5-pro",
              "content": "Resumed reply",
          }) + "\n"
      )
    st_dir_rp = Path(env_rp["BQAA_STATE_DIR"])
    st_dir_rp.mkdir(parents=True, mode=0o700)
    digest_rp = state._conv_digest(conv_rp)
    replay_path = st_dir_rp / f"replay-{digest_rp}.json"
    replay_path.write_text(
        json.dumps({
            "version": 1,
            "transcript_offset": prior_offset,
            "transcript_inode": prior_inode,
            "transcript_path_hash": state.path_hash(str(tf_rp)),
            "invocation_num": 1,
            "max_invocation_num": 1,
            "emitted_steps": [0],
        }),
        encoding="utf-8",
    )
    cfg_rp = config.resolve_config(
        workspace_paths=[str(self.ws)], cwd=str(self.ws), env=env_rp
    )
    dest_rp = spool.destination_dir(cfg_rp)
    dest_rp.mkdir(parents=True, mode=0o700)
    payload_rp = {
        "conversationId": conv_rp,
        "workspacePaths": [str(self.ws)],
        "transcriptPath": str(tf_rp),
        "hookEventName": "SessionStart",
        "cwd": str(self.ws),
    }

    with self._patch_spool_fsync(spool, _file_eio_fsync):
      _, rows_rp_fail = hook_entrypoint.handle_hook(
          "SessionStart", payload_rp, env=env_rp
      )
    self.assertEqual(rows_rp_fail, [])
    self.assertTrue(replay_path.exists())
    self.assertFalse((st_dir_rp / f"conv-{digest_rp}.json").exists())

    _, rows_rp_ok = hook_entrypoint.handle_hook(
        "SessionStart", payload_rp, env=env_rp
    )
    rp_types = [r["event_type"] for r in rows_rp_ok]
    self.assertIn("USER_MESSAGE_RECEIVED", rp_types)
    self.assertIn("LLM_RESPONSE", rp_types)
    self.assertFalse(replay_path.exists())
    self.assertTrue((st_dir_rp / f"conv-{digest_rp}.json").exists())

  def test_failed_preinvocation_on_existing_state_never_persists_partial_turn(
      self,
  ) -> None:
    if os.name != "posix":
      self.skipTest("POSIX file fsync semantics")

    import spool  # noqa: PLC0415

    env = self._hook_env("preinv_existing_fail")
    conv_id = "conv-preinv-existing-fail"
    tf = self.root / "preinv_existing_fail.jsonl"
    tf.write_text("", encoding="utf-8")

    # Seed existing conv-*.json via SessionStart.
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf),
            "hookEventName": "SessionStart",
            "cwd": str(self.ws),
        },
        env=env,
    )
    st_file = next(Path(env["BQAA_STATE_DIR"]).glob("conv-*.json"))
    before_doc = json.loads(st_file.read_text(encoding="utf-8"))

    # Write a USER_INPUT step so PreInvocation advances the transcript checkpoint.
    tf.write_text(
        json.dumps({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "created_at": "2026-12-01T08:00:00Z",
            "content": "Fix flaky build",
        }) + "\n",
        encoding="utf-8",
    )
    preinv_payload = {
        "conversationId": conv_id,
        "workspacePaths": [str(self.ws)],
        "transcriptPath": str(tf),
        "hookEventName": "PreInvocation",
        "invocationNum": 1,
        "lastUserInput": "Fix flaky build",
        "cwd": str(self.ws),
    }

    real_fsync = spool.os.fsync

    def _file_eio(fd: int) -> None:
      if stat.S_ISREG(os.fstat(fd).st_mode):
        raise OSError(errno.EIO, "file fsync error")
      real_fsync(fd)

    with self._patch_spool_fsync(spool, _file_eio):
      _, rows_fail = hook_entrypoint.handle_hook(
          "PreInvocation", preinv_payload, env=env
      )
    self.assertEqual(rows_fail, [])

    # Disk state must remain completely untouched (no leaked turn_active,
    # invocation_id, pending_hook_user_hashes, or advanced offset).
    after_fail_doc = json.loads(st_file.read_text(encoding="utf-8"))
    self.assertFalse(after_fail_doc.get("turn_active"))
    self.assertEqual(after_fail_doc.get("invocation_id"), before_doc.get("invocation_id"))
    self.assertEqual(after_fail_doc.get("pending_hook_user_hashes"), [])
    self.assertEqual(after_fail_doc.get("transcript_offset"), before_doc.get("transcript_offset"))

    # Retrying after the fault clears emits BOTH USER_MESSAGE_RECEIVED and
    # INVOCATION_STARTING cleanly.
    _, rows_retry = hook_entrypoint.handle_hook(
        "PreInvocation", preinv_payload, env=env
    )
    retry_types = [r["event_type"] for r in rows_retry]
    self.assertIn("USER_MESSAGE_RECEIVED", retry_types)
    self.assertIn("INVOCATION_STARTING", retry_types)

  def test_overlapping_postinvocation_and_scrubbed_stop_preserves_final_response(
      self,
  ) -> None:
    import threading  # noqa: PLC0415

    env = self._hook_env("overlap_post_stop_reply")
    conv_id = "conv-overlap-post-stop-reply"
    tf = self.root / "overlap_post_stop_reply.jsonl"
    tf.write_text("", encoding="utf-8")

    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf),
            "invocationNum": 0,
            "lastUserInput": "Explain lock serialization",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )

    post_in_enqueue = threading.Event()
    errors: list[BaseException] = []
    stop_rows_out: list[dict[str, object]] = []

    def _slow_post_enqueue(_cfg: object, _rows: object) -> None:
      post_in_enqueue.set()
      time.sleep(0.15)

    def _run_post() -> None:
      try:
        hook_entrypoint.handle_hook(
            "PostInvocation",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tf),
                "invocationNum": 0,
                "modelOutput": "Here is the final answer.",
                "modelName": "gemini-2.5-pro",
            },
            env=env,
            enqueue_fn=_slow_post_enqueue,
        )
      except BaseException as exc:  # noqa: BLE001
        errors.append(exc)

    t_post = threading.Thread(target=_run_post)
    t_post.start()
    self.assertTrue(post_in_enqueue.wait(timeout=3.0))

    # Scrubbed Stop arrives while PostInvocation is still enqueueing: lock
    # serialization guarantees Stop reads the saved final reply and queues
    # AGENT_RESPONSE instead of dropping it.
    _, stop_rows = hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf),
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    stop_rows_out.extend(stop_rows)
    t_post.join(timeout=5.0)
    self.assertEqual(errors, [])

    agent_resps = [
        r for r in stop_rows_out if r.get("event_type") == "AGENT_RESPONSE"
    ]
    self.assertEqual(len(agent_resps), 1)
    content = json.loads(str(agent_resps[0]["content"]))
    self.assertEqual(content.get("response"), "Here is the final answer.")

  def test_overlapping_postinvocation_and_stop_with_transcript_reply_emits_step_once(
      self,
  ) -> None:
    import threading  # noqa: PLC0415

    env = self._hook_env("overlap_post_stop_tx")
    conv_id = "conv-overlap-post-stop-tx"
    tf = self.root / "overlap_post_stop_tx.jsonl"
    tf.write_text("", encoding="utf-8")

    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf),
            "invocationNum": 0,
            "lastUserInput": "Summarize",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )

    tf.write_text(
        json.dumps({
            "step_index": 1,
            "source": "MODEL",
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "created_at": "2026-12-01T08:00:01Z",
            "model": "gemini-2.5-pro",
            "content": "Transcript reply body",
        }) + "\n",
        encoding="utf-8",
    )

    post_in_enqueue = threading.Event()
    all_rows: list[dict[str, object]] = []
    rows_lock = threading.Lock()
    errors: list[BaseException] = []

    def _slow_post_enqueue(_cfg: object, rows: list[dict[str, object]]) -> None:
      with rows_lock:
        all_rows.extend(rows)
      post_in_enqueue.set()
      time.sleep(0.15)

    def _collect_enqueue(_cfg: object, rows: list[dict[str, object]]) -> None:
      with rows_lock:
        all_rows.extend(rows)

    def _run_post() -> None:
      try:
        hook_entrypoint.handle_hook(
            "PostInvocation",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tf),
                "invocationNum": 0,
                "modelOutput": "Transcript reply body",
                "modelName": "gemini-2.5-pro",
            },
            env=env,
            enqueue_fn=_slow_post_enqueue,
        )
      except BaseException as exc:  # noqa: BLE001
        errors.append(exc)

    t_post = threading.Thread(target=_run_post)
    t_post.start()
    self.assertTrue(post_in_enqueue.wait(timeout=3.0))

    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf),
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env,
        enqueue_fn=_collect_enqueue,
    )
    t_post.join(timeout=5.0)
    self.assertEqual(errors, [])

    llm_resps = [r for r in all_rows if r.get("event_type") == "LLM_RESPONSE"]
    self.assertEqual(len(llm_resps), 1)
    agent_resps = [
        r for r in all_rows if r.get("event_type") == "AGENT_RESPONSE"
    ]
    self.assertEqual(len(agent_resps), 1)

  def test_pretool_and_posttool_overlapping_stop_preserve_latency_and_close_span(
      self,
  ) -> None:
    import threading  # noqa: PLC0415

    # (a) PreToolUse in slow enqueue overlapping Stop must keep tc-pre open so
    # subsequent PostToolUse records non-null latency_ms and closes tc-pre.
    env_a = self._hook_env("pretool_overlap_stop")
    conv_a = "conv-pretool-overlap-stop"
    tf_a = self.root / "pretool_overlap_stop.jsonl"
    tf_a.write_text("", encoding="utf-8")

    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_a,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_a),
            "invocationNum": 0,
            "lastUserInput": "Run tool",
        },
        env=env_a,
        enqueue_fn=lambda _c, _r: None,
    )

    pre_in_enqueue = threading.Event()
    errors_a: list[BaseException] = []

    def _slow_pre_enq(_cfg: object, _rows: object) -> None:
      pre_in_enqueue.set()
      time.sleep(0.15)

    def _run_pre_a() -> None:
      try:
        hook_entrypoint.handle_hook(
            "PreToolUse",
            {
                "conversationId": conv_a,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tf_a),
                "toolCall": {"id": "tc-pre", "name": "read_file", "args": {}},
            },
            env=env_a,
            enqueue_fn=_slow_pre_enq,
        )
      except BaseException as exc:  # noqa: BLE001
        errors_a.append(exc)

    t_pre_a = threading.Thread(target=_run_pre_a)
    t_pre_a.start()
    self.assertTrue(pre_in_enqueue.wait(timeout=3.0))

    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_a,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_a),
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env_a,
        enqueue_fn=lambda _c, _r: None,
    )
    t_pre_a.join(timeout=5.0)
    self.assertEqual(errors_a, [])

    _, post_rows_a = hook_entrypoint.handle_hook(
        "PostToolUse",
        {
            "conversationId": conv_a,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_a),
            "toolCall": {"id": "tc-pre", "name": "read_file", "args": {}},
            "result": "ok",
        },
        env=env_a,
        enqueue_fn=lambda _c, _r: None,
    )
    tool_done_a = [
        r for r in post_rows_a if r.get("event_type") == "TOOL_COMPLETED"
    ]
    self.assertEqual(len(tool_done_a), 1)
    self.assertIsNotNone(tool_done_a[0].get("latency_ms"))
    st_file_a = next(Path(env_a["BQAA_STATE_DIR"]).glob("conv-*.json"))
    st_a = json.loads(st_file_a.read_text(encoding="utf-8"))
    self.assertNotIn("tc-pre", st_a.get("open_tool_spans", {}))

    # (b) PostToolUse in slow enqueue overlapping Stop must cleanly remove
    # tc-open from open_tool_spans rather than leaving it stuck open.
    env_b = self._hook_env("posttool_overlap_stop")
    conv_b = "conv-posttool-overlap-stop"
    tf_b = self.root / "posttool_overlap_stop.jsonl"
    tf_b.write_text("", encoding="utf-8")

    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_b,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_b),
            "invocationNum": 0,
            "lastUserInput": "Run tool",
        },
        env=env_b,
        enqueue_fn=lambda _c, _r: None,
    )
    hook_entrypoint.handle_hook(
        "PreToolUse",
        {
            "conversationId": conv_b,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_b),
            "toolCall": {"id": "tc-open", "name": "read_file", "args": {}},
        },
        env=env_b,
        enqueue_fn=lambda _c, _r: None,
    )

    post_b_in_enqueue = threading.Event()
    errors_b: list[BaseException] = []
    post_rows_b: list[dict[str, object]] = []

    def _slow_post_b(_cfg: object, _rows: object) -> None:
      post_b_in_enqueue.set()
      time.sleep(0.15)

    def _run_post_b() -> None:
      try:
        _, rows_b = hook_entrypoint.handle_hook(
            "PostToolUse",
            {
                "conversationId": conv_b,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tf_b),
                "toolCall": {"id": "tc-open", "name": "read_file", "args": {}},
                "result": "done",
            },
            env=env_b,
            enqueue_fn=_slow_post_b,
        )
        post_rows_b.extend(rows_b)
      except BaseException as exc:  # noqa: BLE001
        errors_b.append(exc)

    t_post_b = threading.Thread(target=_run_post_b)
    t_post_b.start()
    self.assertTrue(post_b_in_enqueue.wait(timeout=3.0))

    hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_b,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf_b),
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env_b,
        enqueue_fn=lambda _c, _r: None,
    )
    t_post_b.join(timeout=5.0)
    self.assertEqual(errors_b, [])
    tool_done_b = [
        r for r in post_rows_b if r.get("event_type") == "TOOL_COMPLETED"
    ]
    self.assertEqual(len(tool_done_b), 1)
    self.assertIsNotNone(tool_done_b[0].get("latency_ms"))
    st_file_b = next(Path(env_b["BQAA_STATE_DIR"]).glob("conv-*.json"))
    st_b = json.loads(st_file_b.read_text(encoding="utf-8"))
    self.assertNotIn("tc-open", st_b.get("open_tool_spans", {}))

  def test_overlapping_stop_and_next_turn_preinvocation_serialize_cleanly(
      self,
  ) -> None:
    import threading  # noqa: PLC0415

    env = self._hook_env("stop_vs_turn2")
    conv_id = "conv-stop-vs-turn2"
    tf = self.root / "stop_vs_turn2.jsonl"
    tf.write_text("", encoding="utf-8")

    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf),
            "invocationNum": 0,
            "lastUserInput": "Turn 1 prompt",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )

    stop_in_enqueue = threading.Event()
    errors: list[BaseException] = []

    def _slow_stop_enq(_cfg: object, _rows: object) -> None:
      stop_in_enqueue.set()
      time.sleep(0.15)

    def _run_stop() -> None:
      try:
        hook_entrypoint.handle_hook(
            "Stop",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tf),
                "executionNum": 1,
                "terminationReason": "COMPLETED",
                "fullyIdle": True,
            },
            env=env,
            enqueue_fn=_slow_stop_enq,
        )
      except BaseException as exc:  # noqa: BLE001
        errors.append(exc)

    t_stop = threading.Thread(target=_run_stop)
    t_stop.start()
    self.assertTrue(stop_in_enqueue.wait(timeout=3.0))

    hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf),
            "invocationNum": 0,
            "lastUserInput": "Turn 2 prompt",
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    t_stop.join(timeout=5.0)
    self.assertEqual(errors, [])

    st_file = next(Path(env["BQAA_STATE_DIR"]).glob("conv-*.json"))
    final_st = json.loads(st_file.read_text(encoding="utf-8"))
    self.assertTrue(final_st.get("turn_active"))
    self.assertEqual(final_st.get("invocation_num"), 2)
    self.assertEqual(final_st.get("invocation_id"), f"{conv_id}:inv-2")

  def test_multibatch_hook_enospc_on_second_fsync_retry_has_zero_duplicate_rows(
      self,
  ) -> None:
    if os.name != "posix":
      self.skipTest("POSIX file fsync semantics")

    import errno  # noqa: PLC0415
    import spool  # noqa: PLC0415

    env = self._hook_env("multibatch_enospc")
    conv_id = "conv-multibatch-enospc"
    tf = self.root / "multibatch_enospc.jsonl"
    lines: list[str] = [
        json.dumps({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "created_at": "2026-12-01T08:00:00Z",
            "content": "Large backlog prompt",
        })
    ]
    for idx in range(1, 201):
      lines.append(
          json.dumps({
              "step_index": idx,
              "source": "MODEL",
              "type": "PLANNER_RESPONSE",
              "status": "DONE",
              "created_at": "2026-12-01T08:00:01Z",
              "model": "gemini-2.5-pro",
              "content": f"reply-{idx}",
          })
      )
    tf.write_text("\n".join(lines) + "\n", encoding="utf-8")

    cfg = config.resolve_config(
        workspace_paths=[str(self.ws)], cwd=str(self.ws), env=env
    )
    dest = spool.destination_dir(cfg)

    real_fsync = spool.os.fsync
    reg_fsyncs = [0]

    def _enospc_on_second_reg_fsync(fd: int) -> None:
      if stat.S_ISREG(os.fstat(fd).st_mode):
        reg_fsyncs[0] += 1
        if reg_fsyncs[0] == 2:
          raise OSError(errno.ENOSPC, "No space left on device")
      real_fsync(fd)

    # First attempt: 201+ rows span 2 batches; 2nd file fsync fails with ENOSPC.
    # Two-phase enqueue must publish ZERO batches and leave state unadvanced.
    with self._patch_spool_fsync(spool, _enospc_on_second_reg_fsync):
      _, failed_rows = hook_entrypoint.handle_hook(
          "SessionStart",
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tf),
          },
          env=env,
      )
    self.assertEqual(failed_rows, [])
    self.assertEqual(reg_fsyncs[0], 2)
    self.assertEqual(spool.list_pending_files(dest), [])
    tmp_leftovers = [p for p in dest.iterdir() if p.name.endswith(".tmp")]
    self.assertEqual(tmp_leftovers, [])

    # Retry succeeds: every row is published exactly once (zero duplicates).
    _, ok_rows = hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf),
        },
        env=env,
    )
    self.assertGreaterEqual(len(ok_rows), 201)
    spooled_ids: list[str] = []
    for p in spool.list_pending_files(dest):
      for row in spool.read_envelope(p).get("rows", []):
        spooled_ids.append(str(row.get("event_id") or ""))
    self.assertEqual(len(spooled_ids), len(ok_rows))
    self.assertEqual(len(spooled_ids), len(set(spooled_ids)))

  def test_hook_first_preinvocation_eio_with_unchanged_checkpoint_never_suppresses_transcript_user_message(
      self,
  ) -> None:
    if os.name != "posix":
      self.skipTest("POSIX file fsync semantics")

    import errno  # noqa: PLC0415
    import spool  # noqa: PLC0415

    env = self._hook_env("hook_first_eio")
    conv_id = "conv-hook-first-eio"
    tf = self.root / "hook_first_eio.jsonl"
    tf.write_text("", encoding="utf-8")

    # Establish state file with transcript identity already recorded so the next
    # hook-first PreInvocation on the still-empty transcript changes ZERO
    # transcript checkpoint fields.
    hook_entrypoint.handle_hook(
        "SessionStart",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf),
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    st_file = next(Path(env["BQAA_STATE_DIR"]).glob("conv-*.json"))
    before_st = json.loads(st_file.read_text(encoding="utf-8"))
    self.assertFalse(before_st.get("turn_active"))
    self.assertEqual(before_st.get("invocation_num"), 0)
    self.assertEqual(before_st.get("pending_hook_user_hashes", []), [])

    # Hook-first PreInvocation fails spool fsync (EIO): disk state must remain
    # completely unchanged (no turn_active=True, no pending_hook_user_hashes).
    with self._patch_spool_fsync(
        spool, OSError(errno.EIO, "disk I/O error")
    ):
      _, failed_rows = hook_entrypoint.handle_hook(
          "PreInvocation",
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tf),
              "invocationNum": 0,
              "lastUserInput": "Hello world",
          },
          env=env,
      )
    self.assertEqual(failed_rows, [])
    after_eio_st = json.loads(st_file.read_text(encoding="utf-8"))
    self.assertFalse(after_eio_st.get("turn_active"))
    self.assertEqual(after_eio_st.get("invocation_num"), 0)
    self.assertEqual(after_eio_st.get("pending_hook_user_hashes", []), [])

    # When the transcript later flushes the USER_INPUT step and a subsequent
    # hook succeeds, USER_MESSAGE_RECEIVED must NOT have been suppressed.
    tf.write_text(
        json.dumps({
            "step_index": 0,
            "source": "USER",
            "type": "USER_INPUT",
            "status": "DONE",
            "created_at": "2026-12-01T08:00:00Z",
            "content": "Hello world",
        }) + "\n",
        encoding="utf-8",
    )
    _, recovered_rows = hook_entrypoint.handle_hook(
        "Stop",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf),
            "executionNum": 1,
            "terminationReason": "COMPLETED",
            "fullyIdle": True,
        },
        env=env,
        enqueue_fn=lambda _c, _r: None,
    )
    user_rows = [
        r for r in recovered_rows if r.get("event_type") == "USER_MESSAGE_RECEIVED"
    ]
    self.assertEqual(len(user_rows), 1)

  def test_slow_posttool_fsync_never_blocks_parallel_pretool_start(
      self,
  ) -> None:
    if os.name != "posix":
      self.skipTest("POSIX file fsync semantics")

    import spool  # noqa: PLC0415
    import threading  # noqa: PLC0415

    env = self._hook_env("slow_posttool_parallel_pretool")
    conv_id = "conv-slow-posttool-parallel-pretool"
    tf = self.root / "slow_posttool_parallel_pretool.jsonl"
    tf.write_text("", encoding="utf-8")
    cfg = config.resolve_config(
        workspace_paths=[str(self.ws)], cwd=str(self.ws), env=env
    )
    dest = spool.destination_dir(cfg)

    # Start tool_1 first.
    hook_entrypoint.handle_hook(
        "PreToolUse",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf),
            "toolCall": {"id": "tc-1", "name": "tool_1", "args": {}},
        },
        env=env,
    )

    real_fsync = spool.os.fsync
    fsync_entered = threading.Event()
    allow_fsync_finish = threading.Event()
    slow_once = [False]
    errors: list[BaseException] = []
    barrier_released_cleanly = [False]

    def _barrier_posttool_fsync(fd: int) -> None:
      if stat.S_ISREG(os.fstat(fd).st_mode) and not slow_once[0]:
        slow_once[0] = True
        fsync_entered.set()
        barrier_released_cleanly[0] = allow_fsync_finish.wait(timeout=5.0)
      real_fsync(fd)

    def _finish_tool_1() -> None:
      try:
        hook_entrypoint.handle_hook(
            "PostToolUse",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tf),
                "toolCall": {"id": "tc-1", "name": "tool_1", "args": {}},
                "result": "ok",
            },
            env=env,
        )
      except BaseException as exc:  # noqa: BLE001
        errors.append(exc)

    with self._patch_spool_fsync(spool, _barrier_posttool_fsync):
      t_post = threading.Thread(target=_finish_tool_1)
      t_post.start()
      self.assertTrue(fsync_entered.wait(timeout=3.0))
      # Parallel tool_2 starts while tool_1's PostToolUse is blocked on the
      # spool fsync barrier; PreToolUse MUST acquire conv_lock and complete
      # BEFORE allow_fsync_finish is set (proving conv_lock was released).
      try:
        resp, pre2_rows = hook_entrypoint.handle_hook(
            "PreToolUse",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tf),
                "toolCall": {"id": "tc-2", "name": "tool_2", "args": {}},
            },
            env=env,
        )
        self.assertTrue(t_post.is_alive())
      finally:
        allow_fsync_finish.set()
      t_post.join(timeout=5.0)

    self.assertTrue(barrier_released_cleanly[0])
    self.assertEqual(errors, [])
    self.assertEqual(resp, {"decision": "allow"})
    self.assertEqual(len(pre2_rows), 1)
    started_tools: list[str] = []
    trace_ids: set[str] = set()
    for p in spool.list_pending_files(dest):
      for row in spool.read_envelope(p).get("rows", []):
        if row.get("event_type") == "TOOL_STARTING":
          attrs = json.loads(str(row["attributes"]))
          started_tools.append(str(attrs.get("tool_name") or ""))
          trace_ids.add(str(row.get("trace_id") or ""))
    self.assertEqual(sorted(started_tools), ["tool_1", "tool_2"])
    self.assertEqual(len(trace_ids), 1)

  def test_overlapping_hooks_preserve_state_under_windows_lockless_fallback(
      self,
  ) -> None:
    import state as state_mod  # noqa: PLC0415

    # Patch state.fcntl = None to exercise the Windows lockless fallback path
    # across all overlapping hook concurrency scenarios.
    with mock.patch.object(state_mod, "fcntl", None):
      self.test_overlapping_postinvocation_and_scrubbed_stop_preserves_final_response()
      self.test_overlapping_postinvocation_and_stop_with_transcript_reply_emits_step_once()
      self.test_pretool_and_posttool_overlapping_stop_preserve_latency_and_close_span()
      self.test_overlapping_stop_and_next_turn_preinvocation_serialize_cleanly()

  def test_failed_state_write_never_publishes_rows_without_dedup(self) -> None:
    import errno  # noqa: PLC0415
    import spool  # noqa: PLC0415
    import state as state_mod  # noqa: PLC0415

    env = self._hook_env("failed_state_write")
    conv_id = "conv-failed-state-write"
    tf = self.root / "failed_state_write.jsonl"
    tf.write_text("", encoding="utf-8")
    cfg = config.resolve_config(
        workspace_paths=[str(self.ws)], cwd=str(self.ws), env=env
    )
    dest = spool.destination_dir(cfg)

    with mock.patch.object(
        state_mod,
        "_write_state_atomic",
        side_effect=OSError(errno.ENOSPC, "state volume full"),
    ):
      with self.assertRaises(OSError):
        hook_entrypoint.handle_hook(
            "PreInvocation",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tf),
                "invocationNum": 0,
                "lastUserInput": "Do not duplicate prompt",
            },
            env=env,
        )
    # State write failed BEFORE enqueue: zero pending files published to spool.
    self.assertEqual(spool.list_pending_files(dest), [])

    # Subsequent healthy PreInvocation publishes the prompt exactly once.
    _, ok_rows = hook_entrypoint.handle_hook(
        "PreInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf),
            "invocationNum": 0,
            "lastUserInput": "Do not duplicate prompt",
        },
        env=env,
    )
    user_rows = [
        r for r in ok_rows if r.get("event_type") == "USER_MESSAGE_RECEIVED"
    ]
    self.assertEqual(len(user_rows), 1)
    spooled_user_rows = [
        r
        for p in spool.list_pending_files(dest)
        for r in spool.read_envelope(p).get("rows", [])
        if r.get("event_type") == "USER_MESSAGE_RECEIVED"
    ]
    self.assertEqual(len(spooled_user_rows), 1)

    # Rollback guard: if another hook advanced conv-*.json after our commit,
    # rollback_locked_state must refuse to overwrite the newer state.
    st_file = next(Path(env["BQAA_STATE_DIR"]).glob("conv-*.json"))
    newer_bytes = st_file.read_bytes()
    rolled_back = state_mod.rollback_locked_state(
        env["BQAA_STATE_DIR"],
        conv_id,
        expected_bytes=b'{"stale":true}\n',
        previous_raw_bytes=None,
    )
    self.assertFalse(rolled_back)
    self.assertEqual(st_file.read_bytes(), newer_bytes)

  def test_overlapping_pretool_with_failing_posttool_spool_recovers_via_outbox(
      self,
  ) -> None:
    import errno  # noqa: PLC0415
    import spool  # noqa: PLC0415
    import state as state_mod  # noqa: PLC0415
    import threading  # noqa: PLC0415

    for lockless in (False, True):
      label = "lockless" if lockless else "posix"
      env = self._hook_env(f"overlap_fail_outbox_{label}")
      conv_id = f"conv-overlap-fail-outbox-{label}"
      tf = self.root / f"overlap_fail_outbox_{label}.jsonl"
      tf.write_text("", encoding="utf-8")
      cfg = config.resolve_config(
          workspace_paths=[str(self.ws)], cwd=str(self.ws), env=env
      )
      dest = spool.destination_dir(cfg)
      state_dir = Path(env["BQAA_STATE_DIR"])

      fcntl_patch = (
          mock.patch.object(state_mod, "fcntl", None)
          if lockless
          else mock.patch.object(state_mod, "fcntl", state_mod.fcntl)
      )
      with fcntl_patch:
        hook_entrypoint.handle_hook(
            "PreInvocation",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tf),
                "invocationNum": 0,
                "lastUserInput": "Run overlapping tools",
            },
            env=env,
        )
        hook_entrypoint.handle_hook(
            "PreToolUse",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tf),
                "toolCall": {"id": "tc-1", "name": "tool_1", "args": {}},
            },
            env=env,
        )

        # Flush a new transcript step so PostToolUse advances transcript_offset
        # and emitted_steps in conv-*.json alongside TOOL_COMPLETED.
        tf.write_text(
            json.dumps({
                "step_index": 0,
                "source": "MODEL",
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "created_at": "2026-12-01T08:00:01Z",
                "model": "gemini-2.5-pro",
                "content": "Running tool 1 and tool 2",
            }) + "\n",
            encoding="utf-8",
        )

        real_enqueue = spool.enqueue_rows
        post_in_enqueue = threading.Event()
        release_post_failure = threading.Event()
        post_result: list[list[dict[str, object]]] = []
        post_errors: list[BaseException] = []

        def _intercept_enqueue(
            c: object,
            rows: list[dict[str, object]],
            *,
            batch_id: str | None = None,
        ) -> list[Path]:
          has_tool_completed = any(
              r.get("event_type") == "TOOL_COMPLETED" for r in rows
          )
          if has_tool_completed:
            post_in_enqueue.set()
            release_post_failure.wait(timeout=5.0)
            raise OSError(errno.ENOSPC, "No space left on device")
          return real_enqueue(c, rows, batch_id=batch_id)

        def _run_failing_post() -> None:
          try:
            _, r = hook_entrypoint.handle_hook(
                "PostToolUse",
                {
                    "conversationId": conv_id,
                    "workspacePaths": [str(self.ws)],
                    "transcriptPath": str(tf),
                    "toolCall": {"id": "tc-1", "name": "tool_1", "args": {}},
                    "result": "tool-1-result",
                },
                env=env,
            )
            post_result.append(r)
          except BaseException as exc:  # noqa: BLE001
            post_errors.append(exc)

        with mock.patch.object(
            spool, "enqueue_rows", side_effect=_intercept_enqueue
        ):
          t_post = threading.Thread(target=_run_failing_post)
          t_post.start()
          self.assertTrue(post_in_enqueue.wait(timeout=3.0))

          # Parallel PreToolUse advances conv-*.json while PostToolUse is stuck
          # in spool enqueue, then PostToolUse fails with ENOSPC.
          resp, pre2_rows = hook_entrypoint.handle_hook(
              "PreToolUse",
              {
                  "conversationId": conv_id,
                  "workspacePaths": [str(self.ws)],
                  "transcriptPath": str(tf),
                  "toolCall": {"id": "tc-2", "name": "tool_2", "args": {}},
              },
              env=env,
          )
          self.assertEqual(resp, {"decision": "allow"})
          self.assertEqual(len(pre2_rows), 1)

          release_post_failure.set()
          t_post.join(timeout=5.0)

        self.assertEqual(post_errors, [])
        self.assertEqual(post_result, [[]])

        # CAS rollback did NOT clobber tc-2, and PostToolUse promoted a durable
        # outbox batch in state_dir.
        st_file = next(state_dir.glob("conv-*.json"))
        cur_st = json.loads(st_file.read_text(encoding="utf-8"))
        self.assertIn("tc-2", cur_st.get("open_tool_spans", {}))
        self.assertNotIn("tc-1", cur_st.get("open_tool_spans", {}))
        promoted = [
            p
            for p in state_dir.iterdir()
            if p.name.startswith("outbox-")
            and p.name.endswith(".json")
            and not p.name.endswith(".inflight.json")
        ]
        self.assertEqual(len(promoted), 1)

        # Once spool recovers, the next hook drains the promoted outbox cleanly
        # with zero lost events and zero duplicate event_ids.
        _, stop_rows = hook_entrypoint.handle_hook(
            "Stop",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tf),
                "executionNum": 1,
                "terminationReason": "COMPLETED",
                "fullyIdle": True,
            },
            env=env,
        )
        self.assertTrue(stop_rows)

        remaining_outbox = [
            p for p in state_dir.iterdir() if p.name.startswith("outbox-")
        ]
        self.assertEqual(remaining_outbox, [])

        all_spooled_rows: list[dict[str, object]] = []
        for p in spool.list_pending_files(dest):
          all_spooled_rows.extend(spool.read_envelope(p).get("rows", []))

        event_ids = [str(r.get("event_id") or "") for r in all_spooled_rows]
        self.assertEqual(len(event_ids), len(set(event_ids)))
        event_types = [str(r.get("event_type") or "") for r in all_spooled_rows]
        self.assertIn("TOOL_COMPLETED", event_types)
        self.assertIn("LLM_RESPONSE", event_types)
        self.assertIn("INVOCATION_COMPLETED", event_types)
        started_tools = [
            json.loads(str(r["attributes"])).get("tool_name")
            for r in all_spooled_rows
            if r.get("event_type") == "TOOL_STARTING"
        ]
        self.assertEqual(sorted(started_tools), ["tool_1", "tool_2"])

  def test_outbox_recovery_via_cli_flush_backfill_and_metadata_only_scrub(
      self,
  ) -> None:
    import argparse  # noqa: PLC0415
    import bqaa_agy  # noqa: PLC0415
    import contextlib  # noqa: PLC0415
    import errno  # noqa: PLC0415
    import io  # noqa: PLC0415
    import spool  # noqa: PLC0415
    import threading  # noqa: PLC0415

    def _create_promoted_outbox(
        tag: str, secret_result: str
    ) -> tuple[dict[str, str], object, Path, Path]:
      env = self._hook_env(tag)
      conv_id = f"conv-{tag}"
      tf = self.root / f"{tag}.jsonl"
      tf.write_text("", encoding="utf-8")
      cfg = config.resolve_config(
          workspace_paths=[str(self.ws)], cwd=str(self.ws), env=env
      )
      dest = spool.destination_dir(cfg)
      state_dir = Path(env["BQAA_STATE_DIR"])

      hook_entrypoint.handle_hook(
          "PreToolUse",
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tf),
              "toolCall": {"id": "tc-1", "name": "tool_1", "args": {}},
          },
          env=env,
      )
      real_enqueue = spool.enqueue_rows
      post_in_enqueue = threading.Event()
      release_fail = threading.Event()

      def _fail_post(
          c: object,
          rows: list[dict[str, object]],
          *,
          batch_id: str | None = None,
      ) -> list[Path]:
        if any(r.get("event_type") == "TOOL_COMPLETED" for r in rows):
          post_in_enqueue.set()
          release_fail.wait(timeout=5.0)
          raise OSError(errno.ENOSPC, "No space left on device")
        return real_enqueue(c, rows, batch_id=batch_id)

      with mock.patch.object(spool, "enqueue_rows", side_effect=_fail_post):
        t = threading.Thread(
            target=hook_entrypoint.handle_hook,
            args=(
                "PostToolUse",
                {
                    "conversationId": conv_id,
                    "workspacePaths": [str(self.ws)],
                    "transcriptPath": str(tf),
                    "toolCall": {"id": "tc-1", "name": "tool_1", "args": {}},
                    "result": secret_result,
                },
            ),
            kwargs={"env": env},
        )
        t.start()
        self.assertTrue(post_in_enqueue.wait(timeout=3.0))
        hook_entrypoint.handle_hook(
            "PreToolUse",
            {
                "conversationId": conv_id,
                "workspacePaths": [str(self.ws)],
                "transcriptPath": str(tf),
                "toolCall": {"id": "tc-2", "name": "tool_2", "args": {}},
            },
            env=env,
        )
        release_fail.set()
        t.join(timeout=5.0)
      return env, cfg, dest, state_dir

    # (a) bqaa_agy._cmd_flush recovers promoted outbox batches into spool
    # before draining the destination.
    _, cfg_flush, dest_flush, state_flush = _create_promoted_outbox(
        "outbox_cli_flush", "flush-recovered-payload"
    )
    seen_event_types: list[str] = []

    def _fake_drain(dest_dir: Path, *_args: object, **_kwargs: object) -> dict[str, object]:
      for p in spool.list_pending_files(dest_dir):
        for r in spool.read_envelope(p).get("rows", []):
          seen_event_types.append(str(r.get("event_type") or ""))
      return {
          "outcome": "drained",
          "rows_sent": len(seen_event_types),
          "rows_dead_lettered": 0,
          "files_retried": 0,
          "pending_remaining": 0,
      }

    flush_args = argparse.Namespace(
        workspace=str(self.ws),
        config=None,
        all=False,
        timeout=10.0,
        json=True,
    )
    out_flush = io.StringIO()
    with mock.patch.object(
        bqaa_agy, "_get_resolved_config", return_value=cfg_flush
    ):
      with mock.patch.object(
          bqaa_agy._drainer, "drain_destination", side_effect=_fake_drain
      ):
        with contextlib.redirect_stdout(out_flush):
          rc_flush = bqaa_agy._cmd_flush(flush_args)
    self.assertEqual(rc_flush, 0)
    flush_payload = json.loads(out_flush.getvalue())
    self.assertTrue(flush_payload["ok"])
    self.assertEqual(flush_payload["outbox"]["recovered_files"], 1)
    self.assertIn("TOOL_COMPLETED", seen_event_types)
    self.assertEqual(
        [p for p in state_flush.iterdir() if p.name.startswith("outbox-")], []
    )

    # (b) bqaa_agy._cmd_backfill recovers promoted outbox batches and scrubs
    # full-mode rows if active privacy_mode switched to metadata_only.
    env_bf, _, dest_bf, state_bf = _create_promoted_outbox(
        "outbox_cli_backfill", "TOP_SECRET_TOOL_RESULT_98765"
    )
    env_bf_meta = dict(env_bf)
    env_bf_meta["BQAA_PRIVACY_MODE"] = "metadata_only"
    cfg_bf_meta = config.resolve_config(
        workspace_paths=[str(self.ws)], cwd=str(self.ws), env=env_bf_meta
    )
    bf_args = argparse.Namespace(
        workspace=str(self.ws),
        config=None,
        no_flush=True,
        timeout=10.0,
        json=True,
    )
    out_bf = io.StringIO()
    with mock.patch.object(
        bqaa_agy, "_get_resolved_config", return_value=cfg_bf_meta
    ):
      with contextlib.redirect_stdout(out_bf):
        rc_bf = bqaa_agy._cmd_backfill(bf_args)
    self.assertEqual(rc_bf, 0)
    bf_payload = json.loads(out_bf.getvalue())
    self.assertTrue(bf_payload["ok"])
    self.assertEqual(bf_payload["outbox"]["recovered_files"], 1)
    self.assertEqual(
        [p for p in state_bf.iterdir() if p.name.startswith("outbox-")], []
    )
    recovered_rows = [
        r
        for p in spool.list_pending_files(dest_bf)
        for r in spool.read_envelope(p).get("rows", [])
        if r.get("event_type") == "TOOL_COMPLETED"
    ]
    self.assertEqual(len(recovered_rows), 1)
    row_json = json.dumps(recovered_rows[0])
    self.assertNotIn("TOP_SECRET_TOOL_RESULT_98765", row_json)
    self.assertEqual(
        json.loads(str(recovered_rows[0]["attributes"])).get("privacy_mode"),
        "metadata_only",
    )

  def test_metadata_only_rollback_on_unwritable_spool_never_restores_full_reply_text(
      self,
  ) -> None:
    import errno  # noqa: PLC0415
    import spool  # noqa: PLC0415

    env_full = self._hook_env("meta_rollback_privacy")
    conv_id = "conv-meta-rollback-privacy"
    tf = self.root / "meta_rollback_privacy.jsonl"
    secret_reply = "CONFIDENTIAL_FULL_MODE_REPLY_XYZ_12345"
    tf.write_text(
        json.dumps({
            "step_index": 0,
            "source": "MODEL",
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "created_at": "2026-12-01T08:00:01Z",
            "model": "gemini-2.5-pro",
            "content": secret_reply,
        }) + "\n",
        encoding="utf-8",
    )

    # First run in full mode stores redacted reply text in conv-*.json.
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            "conversationId": conv_id,
            "workspacePaths": [str(self.ws)],
            "transcriptPath": str(tf),
            "invocationNum": 0,
        },
        env=env_full,
    )
    state_dir = Path(env_full["BQAA_STATE_DIR"])
    st_file = next(state_dir.glob("conv-*.json"))
    before_raw = st_file.read_text(encoding="utf-8")
    self.assertIn(secret_reply, before_raw)

    # Switch to metadata_only while spool is unwritable (EACCES/ENOSPC).
    env_meta = dict(env_full)
    env_meta["BQAA_PRIVACY_MODE"] = "metadata_only"
    with mock.patch.object(
        spool,
        "enqueue_rows",
        side_effect=PermissionError(errno.EACCES, "spool unwritable"),
    ):
      _, failed_rows = hook_entrypoint.handle_hook(
          "PreToolUse",
          {
              "conversationId": conv_id,
              "workspacePaths": [str(self.ws)],
              "transcriptPath": str(tf),
              "toolCall": {"id": "tc-meta-rb", "name": "read_file", "args": {}},
          },
          env=env_meta,
      )
    self.assertEqual(failed_rows, [])

    # Rollback must revert tc-meta-rb WITHOUT restoring the full-mode reply
    # text, while preserving last_assistant_text_bytes and leaving zero outbox
    # files behind.
    after_raw = st_file.read_text(encoding="utf-8")
    self.assertNotIn(secret_reply, after_raw)
    after_st = json.loads(after_raw)
    self.assertNotIn("tc-meta-rb", after_st.get("open_tool_spans", {}))
    self.assertEqual(after_st.get("last_assistant_text"), "")
    self.assertFalse(after_st.get("last_assistant_text_truncated"))
    self.assertEqual(
        after_st.get("last_assistant_text_bytes"),
        len(secret_reply.encode("utf-8")),
    )
    self.assertEqual(
        [p for p in state_dir.iterdir() if p.name.startswith("outbox-")], []
    )

  def test_outbox_truncated_full_row_preview_scrubbed_under_metadata_only(
      self,
  ) -> None:
    import schema as schema_mod  # noqa: PLC0415
    import spool  # noqa: PLC0415
    import state as state_mod  # noqa: PLC0415

    env_full = self._hook_env("outbox_trunc_preview_scrub")
    cfg_full = config.resolve_config(
        workspace_paths=[str(self.ws)], cwd=str(self.ws), env=env_full
    )
    state_dir = Path(env_full["BQAA_STATE_DIR"])
    secret = "SECRET_TRUNC_PREVIEW"
    trunc_row = schema_mod.make_row(
        event_type="TOOL_COMPLETED",
        session_id="conv-trunc-preview",
        invocation_id="inv-1",
        trace_id="a" * 32,
        span_id="b" * 16,
        content={"result": f"{secret} " + ("body " * 200)},
        attributes={"tool_name": "read_file", "note": f"{secret} " + ("x" * 800)},
        privacy_mode="full",
        max_row_bytes=900,
    )
    self.assertIn(secret, json.dumps(trunc_row))
    self.assertIn('"preview"', str(trunc_row["content"]))

    handle = state_mod.stage_inflight_outbox(
        state_dir, "conv-trunc-preview", [trunc_row], cfg=cfg_full
    )
    state_mod.promote_inflight_outbox_to_pending(handle)

    env_meta = dict(env_full)
    env_meta["BQAA_PRIVACY_MODE"] = "metadata_only"
    cfg_meta = config.resolve_config(
        workspace_paths=[str(self.ws)], cwd=str(self.ws), env=env_meta
    )
    res = state_mod.drain_pending_outbox(
        state_dir, cfg_meta, conversation_id="conv-trunc-preview"
    )
    self.assertEqual(res["recovered_files"], 1)
    self.assertEqual(res["failed_files"], 0)
    dest = spool.destination_dir(cfg_meta)
    spooled_rows = [
        r
        for p in spool.list_pending_files(dest)
        for r in spool.read_envelope(p).get("rows", [])
    ]
    self.assertEqual(len(spooled_rows), 1)
    self.assertNotIn(secret, json.dumps(spooled_rows[0]))
    content_obj = json.loads(str(spooled_rows[0]["content"]))
    self.assertTrue(content_obj.get("truncated"))
    self.assertIn("original_chars", content_obj)
    self.assertNotIn("preview", content_obj)
    self.assertGreater(int(content_obj.get("preview_bytes") or 0), 0)
    attrs_obj = json.loads(str(spooled_rows[0]["attributes"]))
    self.assertEqual(attrs_obj.get("privacy_mode"), "metadata_only")
    self.assertNotIn("preview", attrs_obj)

  def test_outbox_oversized_and_symlink_parity_across_posix_and_lockless(
      self,
  ) -> None:
    if os.name != "posix":
      self.skipTest("POSIX symlink semantics")

    import state as state_mod  # noqa: PLC0415

    outside_dir = self.root / "outside_outbox_target"
    outside_dir.mkdir(mode=0o700)
    victim = outside_dir / "victim_outbox.json"
    victim_payload = json.dumps({
        "version": 1,
        "batch_id": "1700000000000-abcdef01",
        "conversation_id": "conv-sym",
        "privacy_mode": "full",
        "dry_run": False,
        "destination": {
            "project": "gcp-demo",
            "dataset": "agent_analytics",
            "table": "agent_events",
        },
        "rows": [{"event_id": "evt-victim-do-not-enqueue"}],
    })
    victim.write_text(victim_payload, encoding="utf-8")

    for lockless in (False, True):
      label = "lockless" if lockless else "posix"
      env = self._hook_env(f"outbox_parity_{label}")
      cfg = config.resolve_config(
          workspace_paths=[str(self.ws)], cwd=str(self.ws), env=env
      )
      state_dir = state_mod.ensure_private_dir(env["BQAA_STATE_DIR"])
      conv_id = f"conv-parity-{label}"
      digest = state_mod._conv_digest(conv_id)

      # (a) Oversized >16 MiB and corrupt JSON outbox files fail closed
      # (failed_files == 1) so flush/backfill do not exit 0 while dropping rows,
      # and are unlinked so they do not become permanent poison pills on run 2.
      big_path = state_dir / f"outbox-{digest}-1700000000001-11111111.json"
      with open(big_path, "wb") as fh:
        fh.seek(state_mod._MAX_OUTBOX_BYTES)
        fh.write(b"x" * 64)
      self.assertGreater(big_path.stat().st_size, state_mod._MAX_OUTBOX_BYTES)

      corrupt_path = state_dir / f"outbox-{digest}-1700000000001-33333333.json"
      corrupt_path.write_text("{corrupt-outbox", encoding="utf-8")

      empty_path = state_dir / f"outbox-{digest}-1700000000001-44444444.json"
      empty_path.write_text(
          json.dumps({"version": 1, "rows": []}), encoding="utf-8"
      )

      enqueued_big: list[object] = []
      fcntl_patch = (
          mock.patch.object(state_mod, "fcntl", None)
          if lockless
          else mock.patch.object(state_mod, "fcntl", state_mod.fcntl)
      )
      with fcntl_patch:
        res_big = state_mod.drain_pending_outbox(
            state_dir,
            cfg,
            conversation_id=conv_id,
            enqueue_fn=lambda _c, r: enqueued_big.extend(r),
        )
        res_big_again = state_mod.drain_pending_outbox(
            state_dir,
            cfg,
            conversation_id=conv_id,
            enqueue_fn=lambda _c, r: enqueued_big.extend(r),
        )
      self.assertEqual(res_big["failed_files"], 2, label)
      self.assertEqual(res_big["skipped_files"], 1, label)
      self.assertEqual(res_big["recovered_files"], 0, label)
      self.assertEqual(enqueued_big, [], label)
      self.assertFalse(big_path.exists(), label)
      self.assertFalse(corrupt_path.exists(), label)
      self.assertFalse(empty_path.exists(), label)
      self.assertEqual(res_big_again["skipped_files"], 0, label)
      self.assertEqual(res_big_again["failed_files"], 0, label)

      # (b) Symlink outbox file fails closed (failed_files == 1) without
      # following, enqueuing, or deleting the outside target.
      sym_path = state_dir / f"outbox-{digest}-1700000000002-22222222.json"
      os.symlink(victim, sym_path)
      enqueued_sym: list[object] = []
      with fcntl_patch:
        res_sym = state_mod.drain_pending_outbox(
            state_dir,
            cfg,
            conversation_id=conv_id,
            enqueue_fn=lambda _c, r: enqueued_sym.extend(r),
        )
      self.assertEqual(res_sym["failed_files"], 1, label)
      self.assertEqual(res_sym["skipped_files"], 0, label)
      self.assertEqual(res_sym["recovered_files"], 0, label)
      self.assertEqual(enqueued_sym, [], label)
      self.assertTrue(victim.exists(), label)
      self.assertEqual(victim.read_text(encoding="utf-8"), victim_payload, label)
      self.assertTrue(os.path.islink(sym_path), label)

  def test_lockless_stale_claim_tmp_recovered_by_drain_and_reaped_by_cleanup(
      self,
  ) -> None:
    import spool  # noqa: PLC0415
    import state as state_mod  # noqa: PLC0415

    env = self._hook_env("lockless_stale_claim")
    cfg = config.resolve_config(
        workspace_paths=[str(self.ws)], cwd=str(self.ws), env=env
    )
    state_dir = state_mod.ensure_private_dir(env["BQAA_STATE_DIR"])
    conv_id = "conv-lockless-stale-claim"
    digest = state_mod._conv_digest(conv_id)

    orig_name = f"outbox-{digest}-1700000000010-aaaa1111.json"
    claim_path = state_dir / f".claim-{orig_name}.99999.deadbeef.tmp"
    claim_env = {
        "version": 1,
        "batch_id": "1700000000010-aaaa1111",
        "conversation_id": conv_id,
        "created_at": time.time() - 120.0,
        "privacy_mode": "full",
        "dry_run": False,
        "destination": {
            "project": cfg.gcp_project,
            "dataset": cfg.dataset,
            "table": cfg.table,
            "location": cfg.location,
            "auto_create_table": True,
        },
        "rows": [{"event_id": "evt-recovered-claim", "event_type": "TOOL_COMPLETED"}],
    }
    claim_path.write_text(json.dumps(claim_env), encoding="utf-8")

    # Fresh .claim-*.tmp (active concurrent worker) is left untouched.
    with mock.patch.object(state_mod, "fcntl", None):
      res_fresh = state_mod.drain_pending_outbox(
          state_dir, cfg, conversation_id=conv_id
      )
    self.assertEqual(res_fresh["recovered_files"], 0)
    self.assertTrue(claim_path.exists())

    # Once stale past inflight_stale_s, drain_pending_outbox recovers its rows
    # into spool and removes the leaked .claim-*.tmp file.
    old_ts = time.time() - 120.0
    os.utime(claim_path, (old_ts, old_ts))
    with mock.patch.object(state_mod, "fcntl", None):
      res_stale = state_mod.drain_pending_outbox(
          state_dir, cfg, conversation_id=conv_id
      )
    self.assertEqual(res_stale["recovered_files"], 1)
    self.assertEqual(res_stale["recovered_rows"], 1)
    self.assertEqual(res_stale["failed_files"], 0)
    self.assertFalse(claim_path.exists())
    self.assertEqual(
        [p for p in state_dir.iterdir() if p.name.startswith(".claim-")], []
    )
    dest = spool.destination_dir(cfg)
    spooled_ids = [
        str(r.get("event_id") or "")
        for p in spool.list_pending_files(dest)
        for r in spool.read_envelope(p).get("rows", [])
    ]
    self.assertEqual(spooled_ids, ["evt-recovered-claim"])

    # cleanup_stale_states also reaps abandoned stale .claim-*.tmp files while
    # refusing to follow symlinks.
    abandoned_claim = (
        state_dir
        / f".claim-outbox-{digest}-1700000000011-bbbb2222.json.88888.cafebabe.tmp"
    )
    abandoned_claim.write_text(json.dumps(claim_env), encoding="utf-8")
    very_old = time.time() - 3600.0
    os.utime(abandoned_claim, (very_old, very_old))

    outside_victim = self.root / "claim_symlink_victim.txt"
    outside_victim.write_text("do-not-delete", encoding="utf-8")
    sym_claim = (
        state_dir
        / f".claim-outbox-{digest}-1700000000012-cccc3333.json.77777.12345678.tmp"
    )
    if os.name == "posix":
      os.symlink(outside_victim, sym_claim)

    with mock.patch.object(state_mod, "fcntl", None):
      removed = state_mod.cleanup_stale_states(state_dir, ttl_s=60.0)
    self.assertGreaterEqual(removed, 1)
    self.assertFalse(abandoned_claim.exists())
    self.assertTrue(outside_victim.exists())
    self.assertEqual(outside_victim.read_text(encoding="utf-8"), "do-not-delete")

  def test_stage_inflight_outbox_splits_oversized_multibatch_and_rejects_oversized_row(
      self,
  ) -> None:
    import argparse  # noqa: PLC0415
    import bqaa_agy  # noqa: PLC0415
    import contextlib  # noqa: PLC0415
    import io  # noqa: PLC0415
    import spool  # noqa: PLC0415
    import state as state_mod  # noqa: PLC0415

    env = self._hook_env("outbox_stage_split")
    cfg = config.resolve_config(
        workspace_paths=[str(self.ws)], cwd=str(self.ws), env=env
    )
    state_dir = state_mod.ensure_private_dir(env["BQAA_STATE_DIR"])
    conv_id = "conv-stage-split"
    rows = [
        {"event_id": f"evt-split-{i}", "payload": "x" * 200} for i in range(4)
    ]

    # Multi-row batch exceeding max_bytes splits cleanly into multiple handles.
    handle = state_mod.stage_inflight_outbox(
        state_dir, conv_id, rows, cfg=cfg, max_bytes=750
    )
    self.assertGreaterEqual(len(handle.extra_handles), 1)
    all_staged = handle.all_paths()
    for p in all_staged:
      self.assertTrue(p.exists())
      self.assertLessEqual(p.stat().st_size, 750)

    state_mod.promote_inflight_outbox_to_pending(handle)
    res = state_mod.drain_pending_outbox(state_dir, cfg, conversation_id=conv_id)
    self.assertEqual(res["failed_files"], 0)
    self.assertEqual(res["recovered_files"], len(all_staged))
    self.assertEqual(res["recovered_rows"], 4)
    dest = spool.destination_dir(cfg)
    spooled_ids = sorted(
        str(r.get("event_id") or "")
        for p in spool.list_pending_files(dest)
        for r in spool.read_envelope(p).get("rows", [])
    )
    self.assertEqual(
        spooled_ids, ["evt-split-0", "evt-split-1", "evt-split-2", "evt-split-3"]
    )

    # Discarding a split handle unlinks every chunk cleanly.
    handle2 = state_mod.stage_inflight_outbox(
        state_dir, conv_id, rows, cfg=cfg, max_bytes=750
    )
    self.assertGreaterEqual(len(handle2.extra_handles), 1)
    paths2 = handle2.all_paths()
    state_mod.discard_inflight_outbox(handle2)
    for p in paths2:
      self.assertFalse(p.exists())

    # Single row exceeding max_bytes fails closed before writing any file.
    with self.assertRaises(state_mod._OversizedStateFileError):
      state_mod.stage_inflight_outbox(
          state_dir,
          conv_id,
          [{"event_id": "evt-too-big", "payload": "z" * 1000}],
          cfg=cfg,
          max_bytes=500,
      )
    self.assertEqual(
        [p for p in state_dir.iterdir() if p.name.startswith("outbox-")], []
    )

    # Corrupt outbox file causes bqaa_agy._cmd_backfill to exit 1 (ok=False).
    digest = state_mod._conv_digest(conv_id)
    corrupt_ob = state_dir / f"outbox-{digest}-1700000000099-11223344.json"
    corrupt_ob.write_text("{not-json", encoding="utf-8")
    bf_args = argparse.Namespace(
        workspace=str(self.ws),
        config=None,
        no_flush=True,
        timeout=10.0,
        json=True,
    )
    out_buf = io.StringIO()
    with mock.patch.object(bqaa_agy, "_get_resolved_config", return_value=cfg):
      with contextlib.redirect_stdout(out_buf):
        rc = bqaa_agy._cmd_backfill(bf_args)
    self.assertEqual(rc, 1)
    bf_payload = json.loads(out_buf.getvalue())
    self.assertFalse(bf_payload["ok"])
    self.assertEqual(bf_payload["outbox"]["failed_files"], 1)
    self.assertIn("outbox_drain_error", bf_payload["error"])
    self.assertFalse(corrupt_ob.exists())

  def test_state_and_outbox_atomic_writes_fsync_file_replace_dir_order(
      self,
  ) -> None:
    if os.name != "posix":
      self.skipTest("POSIX file and directory fsync semantics")

    import errno  # noqa: PLC0415
    import state as state_mod  # noqa: PLC0415

    env = self._hook_env("state_fsync_durability")
    cfg = config.resolve_config(
        workspace_paths=[str(self.ws)], cwd=str(self.ws), env=env
    )
    state_dir = state_mod.ensure_private_dir(env["BQAA_STATE_DIR"])
    dir_stat = os.lstat(state_dir)
    real_fsync = state_mod.os.fsync
    real_replace = state_mod.os.replace

    # (a) _write_raw_bytes_atomic / commit_locked_state: exact order
    # ["fsync_file", "replace", "fsync_dir"].
    events_st: list[tuple[object, ...]] = []

    def _rec_fsync_st(fd: int) -> None:
      st = os.fstat(fd)
      if stat.S_ISREG(st.st_mode):
        events_st.append(("fsync_file", (st.st_dev, st.st_ino)))
      elif stat.S_ISDIR(st.st_mode):
        events_st.append(("fsync_dir", (st.st_dev, st.st_ino)))
      real_fsync(fd)

    def _rec_replace_st(src: object, dst: object) -> None:
      src_st = os.lstat(src)
      events_st.append(("replace", (src_st.st_dev, src_st.st_ino), str(dst)))
      real_replace(src, dst)

    with mock.patch.object(state_mod.os, "fsync", side_effect=_rec_fsync_st):
      with mock.patch.object(
          state_mod.os, "replace", side_effect=_rec_replace_st
      ):
        state_mod.commit_locked_state(
            state_dir,
            "conv-fsync-order",
            state_mod._default_state("conv-fsync-order"),
        )
    conv_file = next(state_dir.glob("conv-*.json"))
    conv_stat = os.lstat(conv_file)
    self.assertEqual([e[0] for e in events_st], ["fsync_file", "replace", "fsync_dir"])
    self.assertEqual(events_st[0][1], (conv_stat.st_dev, conv_stat.st_ino))
    self.assertEqual(events_st[1][1], (conv_stat.st_dev, conv_stat.st_ino))
    self.assertEqual(events_st[2][1], (dir_stat.st_dev, dir_stat.st_ino))

    # (b) stage_inflight_outbox: exact order ["fsync_file", "replace", "fsync_dir"].
    events_ob: list[tuple[object, ...]] = []

    def _rec_fsync_ob(fd: int) -> None:
      st = os.fstat(fd)
      if stat.S_ISREG(st.st_mode):
        events_ob.append(("fsync_file", (st.st_dev, st.st_ino)))
      elif stat.S_ISDIR(st.st_mode):
        events_ob.append(("fsync_dir", (st.st_dev, st.st_ino)))
      real_fsync(fd)

    def _rec_replace_ob(src: object, dst: object) -> None:
      src_st = os.lstat(src)
      events_ob.append(("replace", (src_st.st_dev, src_st.st_ino), str(dst)))
      real_replace(src, dst)

    with mock.patch.object(state_mod.os, "fsync", side_effect=_rec_fsync_ob):
      with mock.patch.object(
          state_mod.os, "replace", side_effect=_rec_replace_ob
      ):
        ob_handle = state_mod.stage_inflight_outbox(
            state_dir, "conv-fsync-order", [{"event_id": "e1"}], cfg=cfg
        )
    try:
      ob_stat = os.lstat(ob_handle.path)
      self.assertEqual(
          [e[0] for e in events_ob], ["fsync_file", "replace", "fsync_dir"]
      )
      self.assertEqual(events_ob[0][1], (ob_stat.st_dev, ob_stat.st_ino))
      self.assertEqual(events_ob[1][1], (ob_stat.st_dev, ob_stat.st_ino))
      self.assertEqual(events_ob[2][1], (dir_stat.st_dev, dir_stat.st_ino))
    finally:
      state_mod.discard_inflight_outbox(ob_handle)

    # (c) Pre-rename file fsync EIO raises and leaves zero outbox/tmp files;
    # post-rename dir fsync EIO is best-effort.
    def _file_eio(fd: int) -> None:
      if stat.S_ISREG(os.fstat(fd).st_mode):
        raise OSError(errno.EIO, "file fsync error")
      real_fsync(fd)

    with mock.patch.object(state_mod.os, "fsync", side_effect=_file_eio):
      with self.assertRaises(OSError):
        state_mod.stage_inflight_outbox(
            state_dir, "conv-fsync-fail", [{"event_id": "e2"}], cfg=cfg
        )
    self.assertEqual(
        [
            p
            for p in state_dir.iterdir()
            if p.name.startswith("outbox-") or p.name.startswith(".outbox-")
        ],
        [],
    )

    def _dir_eio(fd: int) -> None:
      if stat.S_ISDIR(os.fstat(fd).st_mode):
        raise OSError(errno.EIO, "dir fsync error")
      real_fsync(fd)

    with mock.patch.object(state_mod.os, "fsync", side_effect=_dir_eio):
      ob_dir_eio = state_mod.stage_inflight_outbox(
          state_dir, "conv-fsync-dir-eio", [{"event_id": "e3"}], cfg=cfg
      )
    try:
      self.assertTrue(ob_dir_eio.path.exists())
    finally:
      state_mod.discard_inflight_outbox(ob_dir_eio)

  def test_outbox_recovery_honors_stored_spool_dir_and_rejects_unsafe_spool_dir(
      self,
  ) -> None:
    import spool  # noqa: PLC0415
    import state as state_mod  # noqa: PLC0415

    env_a = self._hook_env("outbox_stored_spool_a")
    spool_a = self.root / "stored_spool_a"
    spool_b = self.root / "current_spool_b"
    spool_a.mkdir(mode=0o700)
    spool_b.mkdir(mode=0o700)
    env_a["BQAA_SPOOL_DIR"] = str(spool_a)
    env_b = dict(env_a)
    env_b["BQAA_SPOOL_DIR"] = str(spool_b)

    cfg_a = config.resolve_config(
        workspace_paths=[str(self.ws)], cwd=str(self.ws), env=env_a
    )
    cfg_b = config.resolve_config(
        workspace_paths=[str(self.ws)], cwd=str(self.ws), env=env_b
    )
    state_dir = state_mod.ensure_private_dir(env_a["BQAA_STATE_DIR"])
    conv_id = "conv-stored-spool"

    # Stage & promote under spool_a, then drain using cfg_b (pointing at spool_b).
    handle = state_mod.stage_inflight_outbox(
        state_dir,
        conv_id,
        [{"event_id": "evt-into-spool-a", "event_type": "TOOL_COMPLETED"}],
        cfg=cfg_a,
    )
    state_mod.promote_inflight_outbox_to_pending(handle)

    res = state_mod.drain_pending_outbox(
        state_dir, cfg_b, conversation_id=conv_id
    )
    self.assertEqual(res["recovered_files"], 1)
    self.assertEqual(res["failed_files"], 0)
    dest_a = spool.destination_dir(cfg_a)
    dest_b = spool.destination_dir(cfg_b)
    ids_a = [
        str(r.get("event_id") or "")
        for p in spool.list_pending_files(dest_a)
        for r in spool.read_envelope(p).get("rows", [])
    ]
    self.assertEqual(ids_a, ["evt-into-spool-a"])
    self.assertEqual(spool.list_pending_files(dest_b), [])

    # An outbox envelope with a tampered symlink spool_dir fails closed without
    # touching the target or redirecting into cfg_b's spool_b.
    if os.name == "posix":
      outside = self.root / "outside_spool_target"
      outside.mkdir(mode=0o700)
      sym_spool = self.root / "symlink_spool_dir"
      os.symlink(outside, sym_spool)
      digest = state_mod._conv_digest(conv_id)
      bad_ob = state_dir / f"outbox-{digest}-1700000000123-abcd1234.json"
      bad_ob.write_text(
          json.dumps({
              "version": 1,
              "batch_id": "1700000000123-abcd1234",
              "conversation_id": conv_id,
              "privacy_mode": "full",
              "dry_run": False,
              "spool_dir": str(sym_spool),
              "destination": {
                  "project": cfg_b.gcp_project,
                  "dataset": cfg_b.dataset,
                  "table": cfg_b.table,
              },
              "rows": [{"event_id": "evt-bad-spool"}],
          }),
          encoding="utf-8",
      )
      res_bad = state_mod.drain_pending_outbox(
          state_dir, cfg_b, conversation_id=conv_id
      )
      self.assertEqual(res_bad["failed_files"], 1)
      self.assertEqual(res_bad["quarantined_files"], 1)
      self.assertEqual(res_bad["recovered_files"], 0)
      self.assertEqual(list(outside.iterdir()), [])
      self.assertEqual(spool.list_pending_files(dest_b), [])
      self.assertFalse(bad_ob.exists())
      q_bad_ob = state_dir / f"quarantined-{bad_ob.name}"
      self.assertTrue(q_bad_ob.is_file())
      # Second drain skips the quarantined file cleanly (0 failed_files).
      res_bad_again = state_mod.drain_pending_outbox(
          state_dir, cfg_b, conversation_id=conv_id
      )
      self.assertEqual(res_bad_again["failed_files"], 0)
      q_bad_ob.unlink()

      # Non-existent subdirectory under a symlink parent must fail closed and
      # never create the subdirectory inside the symlink target.
      bad_sub_ob = state_dir / f"outbox-{digest}-1700000000124-abcd1235.json"
      bad_sub_ob.write_text(
          json.dumps({
              "version": 1,
              "batch_id": "1700000000124-abcd1235",
              "conversation_id": conv_id,
              "privacy_mode": "full",
              "dry_run": False,
              "spool_dir": str(sym_spool / "new_subdir"),
              "destination": {
                  "project": cfg_b.gcp_project,
                  "dataset": cfg_b.dataset,
                  "table": cfg_b.table,
              },
              "rows": [{"event_id": "evt-bad-sym-parent"}],
          }),
          encoding="utf-8",
      )
      res_sym_parent = state_mod.drain_pending_outbox(
          state_dir, cfg_b, conversation_id=conv_id
      )
      self.assertEqual(res_sym_parent["failed_files"], 1)
      self.assertEqual(res_sym_parent["quarantined_files"], 1)
      self.assertEqual(res_sym_parent["recovered_files"], 0)
      self.assertFalse((outside / "new_subdir").exists())
      self.assertEqual(spool.list_pending_files(dest_b), [])
      self.assertFalse(bad_sub_ob.exists())
      (state_dir / f"quarantined-{bad_sub_ob.name}").unlink()

      # Non-existent subdirectory under a world-writable (0o777) parent must
      # fail closed and never create the subdirectory.
      ww_parent = self.root / "ww_0777_spool_parent"
      ww_parent.mkdir(mode=0o700)
      os.chmod(ww_parent, 0o777)
      bad_ww_ob = state_dir / f"outbox-{digest}-1700000000125-abcd1236.json"
      try:
        bad_ww_ob.write_text(
            json.dumps({
                "version": 1,
                "batch_id": "1700000000125-abcd1236",
                "conversation_id": conv_id,
                "privacy_mode": "full",
                "dry_run": False,
                "spool_dir": str(ww_parent / "new_subdir"),
                "destination": {
                    "project": cfg_b.gcp_project,
                    "dataset": cfg_b.dataset,
                    "table": cfg_b.table,
                },
                "rows": [{"event_id": "evt-bad-ww-parent"}],
            }),
            encoding="utf-8",
        )
        res_ww = state_mod.drain_pending_outbox(
            state_dir, cfg_b, conversation_id=conv_id
        )
        self.assertEqual(res_ww["failed_files"], 1)
        self.assertEqual(res_ww["quarantined_files"], 1)
        self.assertEqual(res_ww["recovered_files"], 0)
        self.assertFalse((ww_parent / "new_subdir").exists())
        self.assertFalse(bad_ww_ob.exists())
        (state_dir / f"quarantined-{bad_ww_ob.name}").unlink()
      finally:
        os.chmod(ww_parent, 0o700)

      # Non-existent subdirectory under a legitimate 0o700 parent recovers cleanly.
      good_parent = self.root / "good_0700_spool_parent"
      good_parent.mkdir(mode=0o700)
      good_new_spool = good_parent / "new_nested" / "spool"
      good_ob = state_dir / f"outbox-{digest}-1700000000126-abcd1237.json"
      good_ob.write_text(
          json.dumps({
              "version": 1,
              "batch_id": "1700000000126-abcd1237",
              "conversation_id": conv_id,
              "privacy_mode": "full",
              "dry_run": False,
              "spool_dir": str(good_new_spool),
              "destination": {
                  "project": cfg_b.gcp_project,
                  "dataset": cfg_b.dataset,
                  "table": cfg_b.table,
              },
              "rows": [{"event_id": "evt-good-new-subdir"}],
          }),
          encoding="utf-8",
      )
      res_good = state_mod.drain_pending_outbox(
          state_dir, cfg_b, conversation_id=conv_id
      )
      self.assertEqual(res_good["failed_files"], 0)
      self.assertEqual(res_good["recovered_files"], 1)
      self.assertTrue(good_new_spool.is_dir())

      # Non-existent subdir under a macOS-style symlinked TMPDIR root
      # (/fake_var -> /fake_private_var) recovers cleanly.
      fake_priv = self.root / "fake_private_var"
      fake_tmp_real = fake_priv / "folders" / "T"
      fake_tmp_real.mkdir(parents=True, mode=0o700)
      fake_var = self.root / "fake_var"
      os.symlink(fake_priv, fake_var)
      run_dir = fake_var / "folders" / "T" / "run1"
      run_dir.mkdir(mode=0o700)
      mac_new_spool = run_dir / "new_spool"
      mac_ob = state_dir / f"outbox-{digest}-1700000000127-abcd1238.json"
      mac_ob.write_text(
          json.dumps({
              "version": 1,
              "batch_id": "1700000000127-abcd1238",
              "conversation_id": conv_id,
              "privacy_mode": "full",
              "dry_run": False,
              "spool_dir": str(mac_new_spool),
              "destination": {
                  "project": cfg_b.gcp_project,
                  "dataset": cfg_b.dataset,
                  "table": cfg_b.table,
              },
              "rows": [{"event_id": "evt-macos-tmp-root"}],
          }),
          encoding="utf-8",
      )
      with mock.patch.dict(
          os.environ, {"TMPDIR": str(fake_var / "folders" / "T")}, clear=False
      ):
        res_mac = state_mod.drain_pending_outbox(
            state_dir, cfg_b, conversation_id=conv_id
        )
      self.assertEqual(res_mac["failed_files"], 0)
      self.assertEqual(res_mac["recovered_files"], 1)
      self.assertTrue(mac_new_spool.is_dir())

      # Legitimate explicit cfg.spool_dir under a symlinked $HOME / parent
      # outside TMPDIR recovers cleanly when stored spool_dir matches
      # cfg.spool_dir (either exact abspath or canonical realpath match),
      # while direct leaf symlinks on cfg.spool_dir still fail closed.
      real_home = self.root / "real_home_dir"
      real_home.mkdir(mode=0o700)
      sym_home = self.root / "symlink_home_dir"
      os.symlink(real_home, sym_home)
      sym_cfg_spool = sym_home / "bqaa" / "spool"
      env_sym_home = dict(env_a)
      env_sym_home["BQAA_SPOOL_DIR"] = str(sym_cfg_spool)
      cfg_sym_home = config.resolve_config(
          workspace_paths=[str(self.ws)], cwd=str(self.ws), env=env_sym_home
      )
      handle_sym_cfg = state_mod.stage_inflight_outbox(
          state_dir,
          conv_id,
          [{"event_id": "evt-sym-home-exact", "event_type": "TOOL_COMPLETED"}],
          cfg=cfg_sym_home,
      )
      state_mod.promote_inflight_outbox_to_pending(handle_sym_cfg)
      res_sym_cfg = state_mod.drain_pending_outbox(
          state_dir, cfg_sym_home, conversation_id=conv_id
      )
      self.assertEqual(res_sym_cfg["failed_files"], 0)
      self.assertEqual(res_sym_cfg["recovered_files"], 1)
      self.assertTrue(sym_cfg_spool.is_dir())

      # Canonical realpath match (stored canonical path vs configured symlinked
      # parent) also recovers cleanly.
      canon_ob = state_dir / f"outbox-{digest}-1700000000128-abcd1239.json"
      canon_ob.write_text(
          json.dumps({
              "version": 1,
              "batch_id": "1700000000128-abcd1239",
              "conversation_id": conv_id,
              "privacy_mode": "full",
              "dry_run": False,
              "spool_dir": str(real_home / "bqaa" / "spool"),
              "destination": {
                  "project": cfg_sym_home.gcp_project,
                  "dataset": cfg_sym_home.dataset,
                  "table": cfg_sym_home.table,
              },
              "rows": [{"event_id": "evt-sym-home-realpath"}],
          }),
          encoding="utf-8",
      )
      res_canon_cfg = state_mod.drain_pending_outbox(
          state_dir, cfg_sym_home, conversation_id=conv_id
      )
      self.assertEqual(res_canon_cfg["failed_files"], 0)
      self.assertEqual(res_canon_cfg["recovered_files"], 1)
      sym_ids = sorted(
          str(r.get("event_id") or "")
          for p in spool.list_pending_files(spool.destination_dir(cfg_sym_home))
          for r in spool.read_envelope(p).get("rows", [])
      )
      self.assertEqual(
          sym_ids, ["evt-sym-home-exact", "evt-sym-home-realpath"]
      )

      # Direct leaf symlink still fails closed even if it matches cfg.spool_dir.
      env_leaf_sym = dict(env_a)
      env_leaf_sym["BQAA_SPOOL_DIR"] = str(sym_spool)
      cfg_leaf_sym = config.resolve_config(
          workspace_paths=[str(self.ws)], cwd=str(self.ws), env=env_leaf_sym
      )
      leaf_sym_ob = state_dir / f"outbox-{digest}-1700000000129-abcd1240.json"
      leaf_sym_ob.write_text(
          json.dumps({
              "version": 1,
              "batch_id": "1700000000129-abcd1240",
              "conversation_id": conv_id,
              "privacy_mode": "full",
              "dry_run": False,
              "spool_dir": str(sym_spool),
              "destination": {
                  "project": cfg_leaf_sym.gcp_project,
                  "dataset": cfg_leaf_sym.dataset,
                  "table": cfg_leaf_sym.table,
              },
              "rows": [{"event_id": "evt-leaf-sym-rejected"}],
          }),
          encoding="utf-8",
      )
      res_leaf_sym = state_mod.drain_pending_outbox(
          state_dir, cfg_leaf_sym, conversation_id=conv_id
      )
      self.assertEqual(res_leaf_sym["failed_files"], 1)
      self.assertEqual(res_leaf_sym["quarantined_files"], 0)
      self.assertEqual(res_leaf_sym["recovered_files"], 0)
      self.assertTrue(leaf_sym_ob.exists())
      leaf_sym_ob.unlink()

  def test_own_spool_dir_fixable_permission_error_not_quarantined_and_recovers_after_chmod(
      self,
  ) -> None:
    """Fixable errors on the caller's own cfg.spool_dir (e.g. 0o777) must NOT
    quarantine outboxes; once chmod 700 is applied, the next drain recovers all
    rows across both POSIX (fcntl) and non-POSIX (fcntl=None) paths."""
    if os.name != "posix":
      self.skipTest("POSIX chmod permission semantics")

    import spool  # noqa: PLC0415
    import state as state_mod  # noqa: PLC0415

    for mode_label, disable_fcntl, stored_override in (
        ("posix_exact_own_spool", False, None),
        ("posix_relative_fallback_own_spool", False, "rel_legacy_spool"),
        ("non_posix_exact_own_spool", True, None),
    ):
      with self.subTest(mode=mode_label):
        env = self._hook_env(f"own_spool_fixable_{mode_label}")
        own_spool = self.root / f"own_spool_{mode_label}"
        own_spool.mkdir(mode=0o700)
        env["BQAA_SPOOL_DIR"] = str(own_spool)
        cfg = config.resolve_config(
            workspace_paths=[str(self.ws)], cwd=str(self.ws), env=env
        )
        state_dir = state_mod.ensure_private_dir(env["BQAA_STATE_DIR"])
        conv_id = f"conv-own-{mode_label}"
        digest = state_mod._conv_digest(conv_id)
        ob_path = state_dir / f"outbox-{digest}-1700000003000-abcd1111.json"
        ob_path.write_text(
            json.dumps({
                "version": 1,
                "batch_id": "1700000003000-abcd1111",
                "conversation_id": conv_id,
                "privacy_mode": "full",
                "dry_run": False,
                "spool_dir": (
                    stored_override
                    if stored_override is not None
                    else str(own_spool)
                ),
                "destination": {
                    "project": cfg.gcp_project,
                    "dataset": cfg.dataset,
                    "table": cfg.table,
                },
                "rows": [{"event_id": f"evt-recover-{mode_label}"}],
            }),
            encoding="utf-8",
        )
        os.chmod(own_spool, 0o777)
        try:
          if disable_fcntl:
            with mock.patch.object(state_mod, "fcntl", None):
              res_fail = state_mod.drain_pending_outbox(
                  state_dir, cfg, conversation_id=conv_id
              )
          else:
            res_fail = state_mod.drain_pending_outbox(
                state_dir, cfg, conversation_id=conv_id
            )
          self.assertEqual(res_fail["failed_files"], 1)
          self.assertEqual(res_fail["quarantined_files"], 0)
          self.assertEqual(res_fail["recovered_files"], 0)
          self.assertTrue(ob_path.exists())
          self.assertFalse((state_dir / f"quarantined-{ob_path.name}").exists())
        finally:
          os.chmod(own_spool, 0o700)

        if disable_fcntl:
          with mock.patch.object(state_mod, "fcntl", None):
            res_ok = state_mod.drain_pending_outbox(
                state_dir, cfg, conversation_id=conv_id
            )
        else:
          res_ok = state_mod.drain_pending_outbox(
              state_dir, cfg, conversation_id=conv_id
          )
        self.assertEqual(res_ok["failed_files"], 0)
        self.assertEqual(res_ok["quarantined_files"], 0)
        self.assertEqual(res_ok["recovered_files"], 1)
        self.assertEqual(res_ok["recovered_rows"], 1)
        self.assertFalse(ob_path.exists())
        dest = spool.destination_dir(cfg)
        ids = [
            str(r.get("event_id") or "")
            for p in spool.list_pending_files(dest)
            for r in spool.read_envelope(p).get("rows", [])
        ]
        self.assertEqual(ids, [f"evt-recover-{mode_label}"])

  def test_legacy_relative_outbox_spool_dir_recovers_and_invalid_quarantines_in_status(
      self,
  ) -> None:
    """Legacy outboxes carrying a relative spool_dir recover into cfg.spool_dir,
    while permanently invalid spool_dir outboxes quarantine once, clear later
    drains, appear in status, and expire in cleanup_stale_states."""
    import bqaa_agy  # noqa: PLC0415
    import contextlib  # noqa: PLC0415
    import io  # noqa: PLC0415
    import spool  # noqa: PLC0415
    import state as state_mod  # noqa: PLC0415

    env = self._hook_env("legacy_rel_and_quarantine")
    cfg = config.resolve_config(
        workspace_paths=[str(self.ws)], cwd=str(self.ws), env=env
    )
    state_dir = state_mod.ensure_private_dir(env["BQAA_STATE_DIR"])
    conv_id = "conv-rel-quar"
    digest = state_mod._conv_digest(conv_id)

    # 1. Legacy relative spool_dir ("spool" and "./rel/spool") recovers into cfg.spool_dir.
    for idx, rel_spool in enumerate(("spool", "./rel/spool")):
      rel_ob = state_dir / f"outbox-{digest}-170000000100{idx}-abcd000{idx}.json"
      rel_ob.write_text(
          json.dumps({
              "version": 1,
              "batch_id": f"170000000100{idx}-abcd000{idx}",
              "conversation_id": conv_id,
              "privacy_mode": "full",
              "dry_run": False,
              "spool_dir": rel_spool,
              "destination": {
                  "project": cfg.gcp_project,
                  "dataset": cfg.dataset,
                  "table": cfg.table,
              },
              "rows": [{"event_id": f"evt-rel-{idx}"}],
          }),
          encoding="utf-8",
      )
    res_rel = state_mod.drain_pending_outbox(state_dir, cfg)
    self.assertEqual(res_rel["recovered_files"], 2)
    self.assertEqual(res_rel["failed_files"], 0)
    self.assertEqual(res_rel["quarantined_files"], 0)
    dest = spool.destination_dir(cfg)
    recovered_ids = sorted(
        str(r.get("event_id") or "")
        for p in spool.list_pending_files(dest)
        for r in spool.read_envelope(p).get("rows", [])
    )
    self.assertEqual(recovered_ids, ["evt-rel-0", "evt-rel-1"])

    # 2. Permanently invalid spool_dir (symlink) quarantines on run 1, clears on run 2,
    #    shows up in state.outbox_status + bqaa_agy status --json, and expires in cleanup.
    if os.name == "posix":
      outside = self.root / "quar_outside_target"
      outside.mkdir(mode=0o700)
      sym_dir = self.root / "quar_symlink_spool"
      os.symlink(outside, sym_dir)
      bad_ob = state_dir / f"outbox-{digest}-1700000002000-deadbeef.json"
      bad_ob.write_text(
          json.dumps({
              "version": 1,
              "batch_id": "1700000002000-deadbeef",
              "conversation_id": conv_id,
              "privacy_mode": "full",
              "dry_run": False,
              "spool_dir": str(sym_dir),
              "destination": {
                  "project": cfg.gcp_project,
                  "dataset": cfg.dataset,
                  "table": cfg.table,
              },
              "rows": [{"event_id": "evt-quarantined"}],
          }),
          encoding="utf-8",
      )
      r1 = state_mod.drain_pending_outbox(state_dir, cfg, match_all_destinations=True)
      self.assertEqual(r1["failed_files"], 1)
      self.assertEqual(r1["quarantined_files"], 1)
      q_file = state_dir / f"quarantined-{bad_ob.name}"
      self.assertFalse(bad_ob.exists())
      self.assertTrue(q_file.is_file())

      # Second drain sees zero failures.
      r2 = state_mod.drain_pending_outbox(state_dir, cfg, match_all_destinations=True)
      self.assertEqual(r2["failed_files"], 0)
      self.assertEqual(r2["quarantined_files"], 0)

      # Both state.outbox_status and bqaa_agy status --json report quarantined_files == 1.
      self.assertEqual(
          state_mod.outbox_status(state_dir),
          {"pending_files": 0, "quarantined_files": 1},
      )
      st_args = bqaa_agy.build_parser().parse_args([
          "--workspace", str(self.ws), "status", "--json",
      ])
      with mock.patch.dict(os.environ, env, clear=True):
        with contextlib.redirect_stdout(io.StringIO()) as buf:
          rc = bqaa_agy._cmd_status(st_args)
      self.assertEqual(rc, 0)
      st_payload = json.loads(buf.getvalue())
      self.assertEqual(st_payload["outbox"]["quarantined_files"], 1)

      # cleanup_stale_states reaps expired quarantined outbox files.
      old_ts = time.time() - 3600
      os.utime(q_file, (old_ts, old_ts))
      reaped = state_mod.cleanup_stale_states(state_dir, ttl_s=60)
      self.assertGreaterEqual(reaped, 1)
      self.assertFalse(q_file.exists())

  def test_stage_inflight_outbox_empty_rows_tiny_max_bytes_raises_oversized(
      self,
  ) -> None:
    """Empty rows with a max_bytes smaller than the empty envelope raises
    _OversizedStateFileError rather than IndexError."""
    import state as state_mod  # noqa: PLC0415

    env = self._hook_env("empty_rows_tiny_cap")
    cfg = config.resolve_config(
        workspace_paths=[str(self.ws)], cwd=str(self.ws), env=env
    )
    state_dir = state_mod.ensure_private_dir(env["BQAA_STATE_DIR"])
    with self.assertRaises(state_mod._OversizedStateFileError):
      state_mod.stage_inflight_outbox(
          state_dir,
          "conv-empty-oversized",
          [],
          cfg=cfg,
          max_bytes=16,
      )

  def test_outbox_matches_cfg_destination_canonicalizes_symlinked_parent_only(
      self,
  ) -> None:
    if os.name != "posix":
      self.skipTest("POSIX symlink semantics")

    import state as state_mod  # noqa: PLC0415

    real_root = self.root / "real_private_var"
    real_spool = real_root / "folders" / "spool"
    real_spool.mkdir(parents=True, mode=0o700)
    alias_root = self.root / "alias_var"
    os.symlink(real_root, alias_root)
    alias_spool = alias_root / "folders" / "spool"

    leaf_sym = self.root / "leaf_symlink_spool"
    os.symlink(real_spool, leaf_sym)

    env_cfg = self._hook_env("dest_canon_match")
    env_cfg["BQAA_SPOOL_DIR"] = str(real_spool)
    cfg = config.resolve_config(
        workspace_paths=[str(self.ws)], cwd=str(self.ws), env=env_cfg
    )
    base_dest = {
        "project": cfg.gcp_project,
        "dataset": cfg.dataset,
        "table": cfg.table,
    }

    # Symlinked ancestor (like macOS /var vs /private/var) canonicalizes and matches.
    self.assertTrue(
        state_mod._outbox_matches_cfg_destination(
            cfg,
            {
                "dry_run": False,
                "spool_dir": str(alias_spool),
                "destination": base_dest,
            },
        )
    )
    # Direct leaf symlink pointing to real_spool must NOT falsely match.
    self.assertFalse(
        state_mod._outbox_matches_cfg_destination(
            cfg,
            {
                "dry_run": False,
                "spool_dir": str(leaf_sym),
                "destination": base_dest,
            },
        )
    )

  def test_cleanup_stale_states_reaps_stale_outbox_tmp_leftovers_and_keeps_fresh(
      self,
  ) -> None:
    import state as state_mod  # noqa: PLC0415

    env = self._hook_env("cleanup_outbox_tmp")
    state_dir = state_mod.ensure_private_dir(env["BQAA_STATE_DIR"])
    digest = state_mod._conv_digest("conv-tmp-leftover")
    stale_tmp = (
        state_dir
        / f".outbox-{digest}-1700000000001-1234abcd.99999.deadbeef.tmp"
    )
    fresh_tmp = (
        state_dir
        / f".outbox-{digest}-1700000000002-5678ef01.99999.cafebabe.tmp"
    )
    stale_tmp.write_text('{"partial":true}', encoding="utf-8")
    fresh_tmp.write_text('{"fresh":true}', encoding="utf-8")
    old_ts = time.time() - 3600.0
    os.utime(stale_tmp, (old_ts, old_ts))

    victim = self.root / "outbox_tmp_symlink_victim.txt"
    victim.write_text("keep-me", encoding="utf-8")
    sym_tmp = (
        state_dir
        / f".outbox-{digest}-1700000000003-9999aaaa.99999.11223344.tmp"
    )
    if os.name == "posix":
      os.symlink(victim, sym_tmp)

    removed = state_mod.cleanup_stale_states(state_dir, ttl_s=60.0)
    self.assertGreaterEqual(removed, 1)
    self.assertFalse(stale_tmp.exists())
    self.assertTrue(fresh_tmp.exists())
    self.assertTrue(victim.exists())
    self.assertEqual(victim.read_text(encoding="utf-8"), "keep-me")

  def test_outbox_leaf_symlink_resolving_to_own_spool_is_retryable_while_foreign_quarantines(
      self,
  ) -> None:
    """A stored leaf symlink whose realpath resolves to cfg.spool_dir raises
    retryable PermissionError (unquarantined, recovers once replaced with a
    real directory), whereas a foreign leaf symlink resolving elsewhere
    quarantines immediately."""
    if os.name != "posix":
      self.skipTest("POSIX symlink semantics")

    import spool  # noqa: PLC0415
    import state as state_mod  # noqa: PLC0415
    import types  # noqa: PLC0415

    env = self._hook_env("leaf_sym_own_vs_foreign")
    own_real_spool = self.root / "own_real_spool_leaf_target"
    own_real_spool.mkdir(mode=0o700)
    env["BQAA_SPOOL_DIR"] = str(own_real_spool)
    cfg = config.resolve_config(
        workspace_paths=[str(self.ws)], cwd=str(self.ws), env=env
    )
    state_dir = state_mod.ensure_private_dir(env["BQAA_STATE_DIR"])

    # 1. Leaf symlink resolving to own_real_spool -> retryable (not quarantined).
    own_leaf_sym = self.root / "own_spool_leaf_symlink"
    os.symlink(own_real_spool, own_leaf_sym)
    conv_own = "conv-leaf-own"
    digest_own = state_mod._conv_digest(conv_own)
    own_ob = state_dir / f"outbox-{digest_own}-1700000010000-1111aaaa.json"
    own_ob.write_text(
        json.dumps({
            "version": 1,
            "batch_id": "1700000010000-1111aaaa",
            "conversation_id": conv_own,
            "privacy_mode": "full",
            "dry_run": False,
            "spool_dir": str(own_leaf_sym),
            "destination": {
                "project": cfg.gcp_project,
                "dataset": cfg.dataset,
                "table": cfg.table,
            },
            "rows": [{"event_id": "evt-own-leaf-recover"}],
        }),
        encoding="utf-8",
    )
    r_own_fail = state_mod.drain_pending_outbox(
        state_dir, cfg, conversation_id=conv_own
    )
    self.assertEqual(r_own_fail["failed_files"], 1)
    self.assertEqual(r_own_fail["quarantined_files"], 0)
    self.assertEqual(r_own_fail["recovered_files"], 0)
    self.assertTrue(own_ob.exists())
    self.assertEqual(state_mod.outbox_status(state_dir)["quarantined_files"], 0)

    # Fixing the leaf symlink (replacing with a real private directory) recovers it.
    own_leaf_sym.unlink()
    own_leaf_sym.mkdir(mode=0o700)
    r_own_ok = state_mod.drain_pending_outbox(
        state_dir, cfg, conversation_id=conv_own
    )
    self.assertEqual(r_own_ok["failed_files"], 0)
    self.assertEqual(r_own_ok["quarantined_files"], 0)
    self.assertEqual(r_own_ok["recovered_files"], 1)
    self.assertEqual(r_own_ok["recovered_rows"], 1)
    self.assertFalse(own_ob.exists())
    recovered_cfg = types.SimpleNamespace(
        gcp_project=cfg.gcp_project,
        dataset=cfg.dataset,
        table=cfg.table,
        spool_dir=str(own_leaf_sym),
        dry_run=False,
    )
    dest = spool.destination_dir(recovered_cfg)
    ids = [
        str(r.get("event_id") or "")
        for p in spool.list_pending_files(dest)
        for r in spool.read_envelope(p).get("rows", [])
    ]
    self.assertEqual(ids, ["evt-own-leaf-recover"])

    # 2. Foreign leaf symlink resolving elsewhere -> permanently quarantined.
    foreign_target = self.root / "foreign_spool_target"
    foreign_target.mkdir(mode=0o700)
    foreign_leaf_sym = self.root / "foreign_spool_leaf_symlink"
    os.symlink(foreign_target, foreign_leaf_sym)
    conv_foreign = "conv-leaf-foreign"
    digest_foreign = state_mod._conv_digest(conv_foreign)
    foreign_ob = state_dir / f"outbox-{digest_foreign}-1700000010001-2222bbbb.json"
    foreign_ob.write_text(
        json.dumps({
            "version": 1,
            "batch_id": "1700000010001-2222bbbb",
            "conversation_id": conv_foreign,
            "privacy_mode": "full",
            "dry_run": False,
            "spool_dir": str(foreign_leaf_sym),
            "destination": {
                "project": cfg.gcp_project,
                "dataset": cfg.dataset,
                "table": cfg.table,
            },
            "rows": [{"event_id": "evt-foreign-leaf-quar"}],
        }),
        encoding="utf-8",
    )
    r_foreign = state_mod.drain_pending_outbox(
        state_dir, cfg, conversation_id=conv_foreign
    )
    self.assertEqual(r_foreign["failed_files"], 1)
    self.assertEqual(r_foreign["quarantined_files"], 1)
    self.assertFalse(foreign_ob.exists())
    self.assertTrue((state_dir / f"quarantined-{foreign_ob.name}").is_file())

  def test_quarantine_outbox_never_overwrites_existing_regular_file_or_inflight(
      self,
  ) -> None:
    """Quarantining never overwrites an existing regular file (or symlink) at
    quarantined-outbox-<id>.json or .inflight.json, lands at a unique sibling
    name counted by outbox_status and reaped by cleanup_stale_states, and
    remains collision-safe on the O_CREAT|O_EXCL fallback path."""
    import errno  # noqa: PLC0415
    import state as state_mod  # noqa: PLC0415

    env = self._hook_env("quarantine_no_overwrite")
    cfg = config.resolve_config(
        workspace_paths=[str(self.ws)], cwd=str(self.ws), env=env
    )
    state_dir = state_mod.ensure_private_dir(env["BQAA_STATE_DIR"])
    conv_id = "conv-quar-collision"
    digest = state_mod._conv_digest(conv_id)

    for suffix_label, fname in (
        ("pending", f"outbox-{digest}-1700000020001-dead1111.json"),
        ("inflight", f"outbox-{digest}-1700000020002-dead2222.inflight.json"),
    ):
      with self.subTest(kind=suffix_label):
        existing_q = state_dir / f"quarantined-{fname}"
        existing_q.write_text(f'{{"preserve":"{suffix_label}"}}\n', encoding="utf-8")

        bad_ob = state_dir / fname
        bad_ob.write_text(
            json.dumps({
                "version": 1,
                "batch_id": "1700000020001-dead1111",
                "conversation_id": conv_id,
                "privacy_mode": "full",
                "dry_run": False,
                "spool_dir": "/bad/\x00/spool",
                "destination": {
                    "project": cfg.gcp_project,
                    "dataset": cfg.dataset,
                    "table": cfg.table,
                },
                "rows": [{"event_id": f"evt-new-{suffix_label}"}],
            }),
            encoding="utf-8",
        )
        res = state_mod.drain_pending_outbox(
            state_dir, cfg, match_all_destinations=True
        )
        self.assertEqual(res["quarantined_files"], 1)
        self.assertFalse(bad_ob.exists())
        # Pre-existing regular file at default quarantine name stays intact!
        self.assertEqual(
            existing_q.read_text(encoding="utf-8"),
            f'{{"preserve":"{suffix_label}"}}\n',
        )
        # Newly quarantined file exists under a distinct matching name.
        stem = fname[:-len(".inflight.json")] if fname.endswith(".inflight.json") else fname[:-len(".json")]
        ext = ".inflight.json" if fname.endswith(".inflight.json") else ".json"
        siblings = [
            p
            for p in state_dir.iterdir()
            if p.name.startswith(f"quarantined-{stem}-") and p.name.endswith(ext)
        ]
        self.assertEqual(len(siblings), 1)
        self.assertIn(f"evt-new-{suffix_label}", siblings[0].read_text(encoding="utf-8"))
        self.assertIsNotNone(state_mod._OUTBOX_QUARANTINED_FILE_RE.match(siblings[0].name))

    # outbox_status counts all 4 quarantined files (2 preserved + 2 suffixed).
    self.assertEqual(
        state_mod.outbox_status(state_dir),
        {"pending_files": 0, "quarantined_files": 4},
    )

    # Also test O_CREAT|O_EXCL copy fallback when os.link raises EXDEV,
    # verifying both collision safety and preservation of original mtime
    # (so EXDEV copy does not grant an extra cleanup TTL).
    exdev_name = f"outbox-{digest}-1700000020003-dead3333.json"
    exdev_existing = state_dir / f"quarantined-{exdev_name}"
    exdev_existing.write_text('{"preserve":"exdev"}\n', encoding="utf-8")
    exdev_src = state_dir / exdev_name
    exdev_src.write_text('{"payload":"from-exdev"}\n', encoding="utf-8")
    exdev_old_mtime = time.time() - 86400.0 * 5.0
    os.utime(exdev_src, (exdev_old_mtime, exdev_old_mtime))
    with mock.patch.object(
        state_mod.os, "link", side_effect=OSError(errno.EXDEV, "Cross-device link")
    ):
      q_exdev = state_mod._quarantine_outbox_file(state_dir, exdev_src, exdev_name)
    self.assertIsNotNone(q_exdev)
    self.assertNotEqual(q_exdev, exdev_existing)
    self.assertFalse(exdev_src.exists())
    self.assertEqual(exdev_existing.read_text(encoding="utf-8"), '{"preserve":"exdev"}\n')
    self.assertEqual(q_exdev.read_text(encoding="utf-8"), '{"payload":"from-exdev"}\n')
    self.assertLess(
        abs(os.lstat(q_exdev).st_mtime - exdev_old_mtime),
        1.0,
        "EXDEV quarantine copy must preserve original file mtime",
    )
    self.assertEqual(
        state_mod.outbox_status(state_dir),
        {"pending_files": 0, "quarantined_files": 6},
    )

    # Symlink blockers at the default quarantine path (both normal os.link and
    # EXDEV O_CREAT|O_EXCL|O_NOFOLLOW fallback) must never be overwritten or
    # followed; quarantine lands at a unique suffixed sibling instead.
    if os.name == "posix":
      sentinel_target = self.root / "quarantine_symlink_target.txt"
      sentinel_target.write_text("sentinel-do-not-clobber\n", encoding="utf-8")
      for sym_label, use_exdev, seq_suffix in (
          ("link_symlink_blocker", False, "1700000020004-dead4444"),
          ("exdev_symlink_blocker", True, "1700000020005-dead5555"),
      ):
        with self.subTest(symlink_case=sym_label):
          sym_ob_name = f"outbox-{digest}-{seq_suffix}.json"
          sym_blocker = state_dir / f"quarantined-{sym_ob_name}"
          sym_blocker.symlink_to(sentinel_target)
          sym_src = state_dir / sym_ob_name
          sym_src.write_text(f'{{"payload":"{sym_label}"}}\n', encoding="utf-8")
          if use_exdev:
            with mock.patch.object(
                state_mod.os,
                "link",
                side_effect=OSError(errno.EXDEV, "Cross-device link"),
            ):
              q_sym = state_mod._quarantine_outbox_file(state_dir, sym_src, sym_ob_name)
          else:
            q_sym = state_mod._quarantine_outbox_file(state_dir, sym_src, sym_ob_name)
          self.assertIsNotNone(q_sym)
          self.assertNotEqual(q_sym, sym_blocker)
          self.assertTrue(sym_blocker.is_symlink())
          self.assertEqual(
              sentinel_target.read_text(encoding="utf-8"),
              "sentinel-do-not-clobber\n",
          )
          self.assertFalse(sym_src.exists())
          self.assertEqual(
              q_sym.read_text(encoding="utf-8"),
              f'{{"payload":"{sym_label}"}}\n',
          )
          sym_blocker.unlink()
          q_sym.unlink()

    # cleanup_stale_states reaps expired suffixed quarantined files cleanly.
    old_ts = time.time() - 3600.0
    for p in state_dir.iterdir():
      if p.name.startswith("quarantined-outbox-"):
        os.utime(p, (old_ts, old_ts))
    reaped = state_mod.cleanup_stale_states(state_dir, ttl_s=60.0)
    self.assertEqual(reaped, 6)
    self.assertEqual(
        state_mod.outbox_status(state_dir),
        {"pending_files": 0, "quarantined_files": 0},
    )


if __name__ == "__main__":
  unittest.main()
