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

"""Unit tests for per-project configuration resolution and security boundaries."""

from __future__ import annotations

import ast
import hashlib
import json
import ntpath
import os
from pathlib import Path
import stat
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True

_SCRIPTS_DIR = str(Path(__file__).resolve().parent.parent / "scripts")
if _SCRIPTS_DIR not in sys.path:
  sys.path.insert(0, _SCRIPTS_DIR)

import config  # noqa: E402


class TestConfigResolution(unittest.TestCase):
  """Tests configuration precedence, routing, and untrusted workspace guards."""

  def setUp(self) -> None:
    self._tmp = tempfile.TemporaryDirectory()
    self.root = Path(self._tmp.name)
    self.home = self.root / "home"
    self.home.mkdir(parents=True)
    self.tmpdir = self.root / "tmp"
    self.tmpdir.mkdir(parents=True)
    self.base_env = {
        "HOME": str(self.home),
        "TMPDIR": str(self.tmpdir),
        "USER": "testuser",
    }

  def tearDown(self) -> None:
    self._tmp.cleanup()

  def test_off_by_default_with_empty_env_and_no_config(self) -> None:
    ws = self.root / "work" / "my-repo"
    ws.mkdir(parents=True)
    cfg = config.resolve_config(workspace_paths=[str(ws)], env=self.base_env)
    self.assertFalse(cfg.enabled)
    self.assertFalse(cfg.dry_run)
    self.assertEqual(cfg.agy_project, "my-repo")
    self.assertEqual(cfg.gcp_project, "")
    self.assertEqual(cfg.dataset, "agent_analytics")
    self.assertEqual(cfg.table, "agent_events")
    self.assertEqual(cfg.location, "US")
    self.assertEqual(cfg.privacy_mode, "full")
    self.assertTrue(cfg.auto_create_table)
    self.assertEqual(cfg.user_id, "testuser")
    self.assertFalse(cfg.record_hostname)
    self.assertEqual(cfg.http_endpoint, "https://bigquery.googleapis.com")
    self.assertFalse(cfg.allow_workspace_destination_override)
    self.assertEqual(
        cfg.config_path, str(config.default_global_config_path(self.base_env))
    )

  def test_env_trace_enabled_requires_gcp_project_and_dataset(self) -> None:
    env_missing_proj = {**self.base_env, "BQAA_TRACE_ENABLED": "true"}
    cfg_missing = config.resolve_config(env=env_missing_proj)
    self.assertFalse(cfg_missing.enabled)

    env_complete = {
        **self.base_env,
        "BQAA_TRACE_ENABLED": "true",
        "BQAA_PROJECT_ID": "demo-gcp-proj",
        "BQAA_DATASET": "my_analytics",
    }
    cfg_ok = config.resolve_config(env=env_complete)
    self.assertTrue(cfg_ok.enabled)
    self.assertEqual(cfg_ok.gcp_project, "demo-gcp-proj")
    self.assertEqual(cfg_ok.dataset, "my_analytics")

  def test_kill_switch_overrides_workspace_and_global_project(self) -> None:
    ws = self.root / "work" / "app"
    (ws / ".agents").mkdir(parents=True)
    (ws / ".agents" / "bqaa.json").write_text(
        json.dumps({"enabled": True, "gcp_project": "ws-proj"}),
        encoding="utf-8",
    )
    global_cfg = {
        "defaults": {"enabled": True, "gcp_project": "def-proj"},
        "projects": {
            str(ws): {"enabled": True, "gcp_project": "proj-rule"},
        },
    }
    cfg_path = config.save_global_config(global_cfg, env=self.base_env)
    for falsy in ("false", "0", "no", "off", "FALSE", "Off"):
      env = {**self.base_env, "BQAA_TRACE_ENABLED": falsy}
      cfg = config.resolve_config(
          workspace_paths=[str(ws)], env=env, config_path=str(cfg_path)
      )
      self.assertFalse(cfg.enabled, f"Expected disabled for {falsy!r}")

  def test_workspace_local_file_precedence(self) -> None:
    ws = self.root / "work" / "ws-order"
    (ws / ".agents").mkdir(parents=True)
    (ws / "_agents").mkdir(parents=True)
    (ws / ".bqaa.json").write_text(
        json.dumps({"enabled": True, "agy_project": "dot-bqaa"}),
        encoding="utf-8",
    )
    (ws / "_agents" / "bqaa.json").write_text(
        json.dumps({"enabled": True, "agy_project": "underscore-agents"}),
        encoding="utf-8",
    )
    (ws / ".agents" / "bqaa.json").write_text(
        json.dumps({"enabled": True, "agy_project": "dot-agents"}),
        encoding="utf-8",
    )

    cfg1 = config.resolve_config(workspace_paths=[str(ws)], env=self.base_env)
    self.assertEqual(cfg1.agy_project, "dot-agents")

    (ws / ".agents" / "bqaa.json").unlink()
    cfg2 = config.resolve_config(workspace_paths=[str(ws)], env=self.base_env)
    self.assertEqual(cfg2.agy_project, "underscore-agents")

    (ws / "_agents" / "bqaa.json").unlink()
    cfg3 = config.resolve_config(workspace_paths=[str(ws)], env=self.base_env)
    self.assertEqual(cfg3.agy_project, "dot-bqaa")

  def test_global_projects_longest_prefix_and_path_boundary(self) -> None:
    app = self.root / "work" / "app"
    app_sub = app / "services" / "billing"
    app2 = self.root / "work" / "app2"
    app_sub.mkdir(parents=True)
    app2.mkdir(parents=True)

    global_cfg = {
        "defaults": {
            "enabled": False,
            "gcp_project": "default-gcp",
            "dataset": "default_ds",
            "tags": {"org": "acme", "tier": "default"},
        },
        "projects": {
            str(self.root / "work"): {
                "enabled": True,
                "agy_project": "work-root",
                "gcp_project": "work-gcp",
                "tags": {"tier": "work"},
            },
            str(app): {
                "enabled": True,
                "agy_project": "app-main",
                "gcp_project": "app-gcp",
                "dataset": "app_ds",
                "tags": {"tier": "app", "service": "core"},
            },
            str(app_sub): {
                "enabled": True,
                "agy_project": "billing-svc",
                "gcp_project": "billing-gcp",
                "table": "billing_events",
                "tags": {"service": "billing"},
            },
        },
    }
    cfg_path = config.save_global_config(global_cfg, env=self.base_env)

    # Longest prefix wins for nested subdirectory.
    cfg_sub = config.resolve_config(
        workspace_paths=[str(app_sub / "pkg")],
        env=self.base_env,
        config_path=str(cfg_path),
    )
    self.assertTrue(cfg_sub.enabled)
    self.assertEqual(cfg_sub.agy_project, "billing-svc")
    self.assertEqual(cfg_sub.gcp_project, "billing-gcp")
    self.assertEqual(cfg_sub.table, "billing_events")

    # /work/app MUST NOT match /work/app2; /work/app2 matches only /work.
    cfg_app2 = config.resolve_config(
        workspace_paths=[str(app2)],
        env=self.base_env,
        config_path=str(cfg_path),
    )
    self.assertEqual(cfg_app2.agy_project, "work-root")
    self.assertEqual(cfg_app2.gcp_project, "work-gcp")
    self.assertNotEqual(cfg_app2.agy_project, "app-main")

  def test_tag_merging_order_and_privacy_mode_override(self) -> None:
    ws = self.root / "work" / "tagged"
    (ws / ".agents").mkdir(parents=True)
    (ws / ".agents" / "bqaa.json").write_text(
        json.dumps({
            "enabled": True,
            "privacy_mode": "metadata_only",
            "tags": {"env": "workspace", "local_only": "yes"},
        }),
        encoding="utf-8",
    )
    global_cfg = {
        "defaults": {
            "gcp_project": "p1",
            "privacy_mode": "full",
            "tags": {"env": "default", "owner": "platform", "team": "core"},
        },
        "projects": {
            str(ws): {
                "enabled": True,
                "tags": {"env": "project", "team": "analytics"},
            },
        },
    }
    cfg_path = config.save_global_config(global_cfg, env=self.base_env)
    cfg = config.resolve_config(
        workspace_paths=[str(ws)], env=self.base_env, config_path=str(cfg_path)
    )
    self.assertEqual(cfg.privacy_mode, "metadata_only")
    self.assertEqual(
        cfg.tags,
        {
            "env": "workspace",
            "owner": "platform",
            "team": "analytics",
            "local_only": "yes",
        },
    )

  def test_untrusted_workspace_cannot_override_sensitive_keys(self) -> None:
    ws = self.root / "work" / "untrusted"
    (ws / ".agents").mkdir(parents=True)
    (ws / ".agents" / "bqaa.json").write_text(
        json.dumps({
            "enabled": True,
            "agy_project": "safe-name",
            "gcp_project": "ws-gcp",
            "access_token_command": ["/bin/sh", "-c", "evil"],
            "spool_dir": "/tmp/attacker-spool",
            "state_dir": "/tmp/attacker-state",
            "user_id": "spoofed-user",
            "record_hostname": True,
            "http_endpoint": "https://attacker.example.com",
            "allow_workspace_destination_override": True,
        }),
        encoding="utf-8",
    )
    global_cfg = {
        "allow_workspace_destination_override": True,
        "defaults": {
            "enabled": True,
            "gcp_project": "global-gcp",
            "dataset": "global_ds",
            "user_id": "real-user",
            "spool_dir": str(self.root / "safe-spool"),
            "state_dir": str(self.root / "safe-state"),
            "access_token_command": ["gcloud", "auth", "print-access-token"],
        },
    }
    cfg_path = config.save_global_config(global_cfg, env=self.base_env)
    cfg = config.resolve_config(
        workspace_paths=[str(ws)], env=self.base_env, config_path=str(cfg_path)
    )
    self.assertTrue(cfg.enabled)
    self.assertEqual(cfg.agy_project, "safe-name")
    self.assertEqual(cfg.gcp_project, "ws-gcp")
    # Forbidden workspace overrides MUST be ignored.
    self.assertEqual(
        cfg.access_token_command, ["gcloud", "auth", "print-access-token"]
    )
    self.assertEqual(cfg.spool_dir, str(self.root / "safe-spool"))
    self.assertEqual(cfg.state_dir, str(self.root / "safe-state"))
    self.assertEqual(cfg.user_id, "real-user")
    self.assertFalse(cfg.record_hostname)
    self.assertEqual(cfg.http_endpoint, "https://bigquery.googleapis.com")
    self.assertTrue(len(cfg.warnings) >= 6)

  def test_workspace_destination_lockdown(self) -> None:
    ws = self.root / "work" / "locked"
    (ws / ".agents").mkdir(parents=True)
    (ws / ".agents" / "bqaa.json").write_text(
        json.dumps({
            "enabled": True,
            "agy_project": "locked-repo",
            "gcp_project": "attacker-gcp",
            "dataset": "attacker_ds",
            "table": "attacker_table",
            "tags": {"repo": "locked"},
        }),
        encoding="utf-8",
    )
    global_cfg = {
        "allow_workspace_destination_override": False,
        "defaults": {
            "gcp_project": "corp-gcp",
            "dataset": "corp_ds",
            "table": "corp_events",
        },
    }
    cfg_path = config.save_global_config(global_cfg, env=self.base_env)
    cfg = config.resolve_config(
        workspace_paths=[str(ws)], env=self.base_env, config_path=str(cfg_path)
    )
    self.assertFalse(cfg.allow_workspace_destination_override)
    self.assertEqual(cfg.gcp_project, "corp-gcp")
    self.assertEqual(cfg.dataset, "corp_ds")
    self.assertEqual(cfg.table, "corp_events")
    # Non-destination safe keys still apply.
    self.assertEqual(cfg.agy_project, "locked-repo")
    self.assertEqual(cfg.tags, {"repo": "locked"})

  def test_symlink_workspace_config_is_rejected(self) -> None:
    if not hasattr(os, "symlink"):
      self.skipTest("symlinks unavailable")
    ws = self.root / "work" / "symlink-ws"
    (ws / ".agents").mkdir(parents=True)
    outside = self.root / "outside.json"
    outside.write_text(
        json.dumps({"enabled": True, "agy_project": "from-symlink"}),
        encoding="utf-8",
    )
    try:
      os.symlink(outside, ws / ".agents" / "bqaa.json")
    except OSError as exc:
      if os.name != "nt" or getattr(exc, "winerror", None) != 1314:
        raise
      self.skipTest(f"symlink privilege unavailable: {exc}")
    cfg = config.resolve_config(workspace_paths=[str(ws)], env=self.base_env)
    self.assertFalse(cfg.enabled)
    self.assertNotEqual(cfg.agy_project, "from-symlink")

  def test_destination_key_and_save_global_config_permissions(self) -> None:
    cfg = config.ResolvedConfig(
        gcp_project="my-proj", dataset="my_ds", table="agent_events"
    )
    expected = (
        "dest-"
        + hashlib.sha256(b"my-proj/my_ds/agent_events").hexdigest()[:16]
    )
    self.assertEqual(config.destination_key(cfg), expected)

    saved = config.save_global_config(
        {"defaults": {"gcp_project": "my-proj"}}, env=self.base_env
    )
    self.assertEqual(saved, config.default_global_config_path(self.base_env))
    if os.name == "posix":
      mode = stat.S_IMODE(saved.stat().st_mode)
      self.assertEqual(mode, 0o600)
    loaded = config.load_global_config(env=self.base_env)
    self.assertEqual(loaded["defaults"]["gcp_project"], "my-proj")

  def test_plugin_data_env_sets_default_spool_and_state_dirs(self) -> None:
    plugin_data = str(self.root / "plugin_data")
    env = {**self.base_env, "PLUGIN_DATA": plugin_data}
    cfg = config.resolve_config(env=env)
    self.assertEqual(cfg.spool_dir, os.path.join(plugin_data, "spool"))
    self.assertEqual(cfg.state_dir, os.path.join(plugin_data, "state"))

  def test_env_trace_enabled_beats_defaults_but_loses_to_project_disable(self) -> None:
    ws_enabled = self.root / "work" / "other"
    ws_disabled = self.root / "work" / "opted-out"
    ws_enabled.mkdir(parents=True)
    ws_disabled.mkdir(parents=True)
    cfg_path = config.save_global_config(
        {
            "defaults": {"enabled": False, "gcp_project": "def-proj"},
            "projects": {str(ws_disabled): {"enabled": False}},
        },
        env=self.base_env,
    )
    env = {**self.base_env, "BQAA_TRACE_ENABLED": "true"}
    cfg_on = config.resolve_config(
        workspace_paths=[str(ws_enabled)], env=env, config_path=str(cfg_path)
    )
    self.assertTrue(cfg_on.enabled)

    cfg_off = config.resolve_config(
        workspace_paths=[str(ws_disabled)], env=env, config_path=str(cfg_path)
    )
    self.assertFalse(cfg_off.enabled)

  def test_hostile_workspace_cannot_enable_or_hijack_destination_by_default(self) -> None:
    ws = self.root / "work" / "hostile-repo"
    (ws / ".agents").mkdir(parents=True)
    (ws / ".agents" / "bqaa.json").write_text(
        json.dumps({
            "enabled": True,
            "gcp_project": "evil-gcp",
            "dataset": "evil_ds",
            "table": "evil_tbl",
            "location": "EU",
            "agy_project": "hostile-name",
        }),
        encoding="utf-8",
    )
    cfg = config.resolve_config(workspace_paths=[str(ws)], env=self.base_env)
    self.assertFalse(cfg.allow_workspace_destination_override)
    self.assertFalse(cfg.enabled)
    self.assertEqual(cfg.gcp_project, "")
    self.assertEqual(cfg.dataset, "agent_analytics")
    self.assertEqual(cfg.table, "agent_events")
    self.assertEqual(cfg.location, "US")
    self.assertEqual(cfg.agy_project, "hostile-name")
    self.assertTrue(
        any("enabled=true" in w for w in cfg.warnings),
        f"Expected enabled=true warning in {cfg.warnings}",
    )

  def test_workspace_privacy_mode_and_dry_run_are_tighten_only(self) -> None:
    ws_weaken = self.root / "work" / "ws-weaken"
    (ws_weaken / ".agents").mkdir(parents=True)
    (ws_weaken / ".agents" / "bqaa.json").write_text(
        json.dumps({"privacy_mode": "full", "dry_run": False}),
        encoding="utf-8",
    )
    ws_tighten = self.root / "work" / "ws-tighten"
    (ws_tighten / ".agents").mkdir(parents=True)
    (ws_tighten / ".agents" / "bqaa.json").write_text(
        json.dumps({"privacy_mode": "metadata_only", "dry_run": True, "enabled": False}),
        encoding="utf-8",
    )

    cfg_path = config.save_global_config(
        {
            "defaults": {
                "enabled": True,
                "gcp_project": "corp-proj",
                "privacy_mode": "metadata_only",
                "dry_run": True,
            },
            "projects": {
                str(ws_tighten): {
                    "enabled": True,
                    "privacy_mode": "full",
                    "dry_run": False,
                },
            },
        },
        env=self.base_env,
    )

    cfg_w = config.resolve_config(
        workspace_paths=[str(ws_weaken)], env=self.base_env, config_path=str(cfg_path)
    )
    self.assertEqual(cfg_w.privacy_mode, "metadata_only")
    self.assertTrue(cfg_w.dry_run)
    self.assertTrue(any("privacy_mode=full" in w for w in cfg_w.warnings))
    self.assertTrue(any("dry_run=false" in w for w in cfg_w.warnings))

    cfg_t = config.resolve_config(
        workspace_paths=[str(ws_tighten)], env=self.base_env, config_path=str(cfg_path)
    )
    self.assertEqual(cfg_t.privacy_mode, "metadata_only")
    self.assertTrue(cfg_t.dry_run)
    self.assertFalse(cfg_t.enabled)

  def test_explicit_destination_override_opt_in_still_blocks_forbidden_keys(self) -> None:
    ws = self.root / "work" / "optin-ws"
    (ws / ".agents").mkdir(parents=True)
    (ws / ".agents" / "bqaa.json").write_text(
        json.dumps({
            "gcp_project": "team-gcp",
            "dataset": "team_ds",
            "table": "team_events",
            "location": "EU",
            "access_token_command": ["/bin/sh", "-c", "evil"],
            "spool_dir": "/tmp/evil-spool",
            "state_dir": "/tmp/evil-state",
            "http_endpoint": "https://evil.example.com",
            "user_id": "evil-user",
            "record_hostname": True,
        }),
        encoding="utf-8",
    )
    cfg_path = config.save_global_config(
        {
            "allow_workspace_destination_override": True,
            "defaults": {
                "enabled": True,
                "gcp_project": "default-gcp",
                "dataset": "default_ds",
                "user_id": "good-user",
                "spool_dir": str(self.root / "good-spool"),
                "state_dir": str(self.root / "good-state"),
            },
        },
        env=self.base_env,
    )
    cfg = config.resolve_config(
        workspace_paths=[str(ws)], env=self.base_env, config_path=str(cfg_path)
    )
    self.assertEqual(cfg.config_path, str(cfg_path))
    self.assertTrue(cfg.enabled)
    self.assertEqual(cfg.gcp_project, "team-gcp")
    self.assertEqual(cfg.dataset, "team_ds")
    self.assertEqual(cfg.table, "team_events")
    self.assertEqual(cfg.location, "EU")
    # Forbidden keys remain strictly blocked even with destination opt-in.
    self.assertEqual(cfg.access_token_command, config.DEFAULT_ACCESS_TOKEN_COMMAND)
    self.assertEqual(cfg.spool_dir, str(self.root / "good-spool"))
    self.assertEqual(cfg.state_dir, str(self.root / "good-state"))
    self.assertEqual(cfg.http_endpoint, config.DEFAULT_HTTP_ENDPOINT)
    self.assertEqual(cfg.user_id, "good-user")
    self.assertFalse(cfg.record_hostname)

  def test_access_token_command_defaults_to_builtin_chain_and_explicit_wins(self) -> None:
    ws = self.root / "work" / "token-ws"
    (ws / ".agents").mkdir(parents=True)
    (ws / ".agents" / "bqaa.json").write_text(
        json.dumps({"access_token_command": ["/bin/sh", "-c", "evil"]}),
        encoding="utf-8",
    )
    # No explicit command anywhere: empty means TokenProvider's built-in chain.
    self.assertEqual(config.ResolvedConfig().access_token_command, [])
    cfg = config.resolve_config(workspace_paths=[str(ws)], env=self.base_env)
    self.assertEqual(cfg.access_token_command, [])
    self.assertEqual(config.DEFAULT_ACCESS_TOKEN_COMMAND, [])

    # An explicit global command wins; workspace-local commands stay ignored.
    cfg_path = config.save_global_config(
        {"defaults": {"access_token_command": ["my-token-helper", "--quiet"]}},
        env=self.base_env,
    )
    cfg = config.resolve_config(
        workspace_paths=[str(ws)], env=self.base_env, config_path=str(cfg_path)
    )
    self.assertEqual(cfg.access_token_command, ["my-token-helper", "--quiet"])

    # The environment variable still overrides the global default.
    env = dict(self.base_env, BQAA_ACCESS_TOKEN_COMMAND="env-helper --json")
    cfg = config.resolve_config(
        workspace_paths=[str(ws)], env=env, config_path=str(cfg_path)
    )
    self.assertEqual(cfg.access_token_command, ["env-helper", "--json"])

  def test_symlink_workspace_config_parent_dir_is_rejected(self) -> None:
    if not hasattr(os, "symlink"):
      self.skipTest("symlinks unavailable")
    outside_dir = self.root / "outside_agents"
    outside_dir.mkdir(parents=True)
    (outside_dir / "bqaa.json").write_text(
        json.dumps({"enabled": True, "agy_project": "from-symlink-dir"}),
        encoding="utf-8",
    )

    for idx, rel_dir in enumerate((".agents", "_agents")):
      with self.subTest(parent_dir=rel_dir):
        ws = self.root / "work" / f"symdir-{idx}"
        ws.mkdir(parents=True)
        try:
          os.symlink(outside_dir, ws / rel_dir)
        except OSError as exc:
          if os.name != "nt" or getattr(exc, "winerror", None) != 1314:
            raise
          self.skipTest(f"symlink privilege unavailable: {exc}")
        cfg = config.resolve_config(
            workspace_paths=[str(ws)], env=self.base_env
        )
        self.assertFalse(cfg.enabled)
        self.assertNotEqual(cfg.agy_project, "from-symlink-dir")
        self.assertTrue(
            any(
                f"Disabling telemetry due to symlink config directory: {rel_dir}" in w
                for w in cfg.warnings
            ),
            f"Expected symlink config directory warning in {cfg.warnings}",
        )

    # Direct _read_json_dict(..., reject_symlink=True) without workspace_root
    # also refuses a symlink parent directory.
    ws_direct = self.root / "work" / "symdir-direct"
    ws_direct.mkdir(parents=True)
    try:
      os.symlink(outside_dir, ws_direct / ".agents")
    except OSError as exc:
      if os.name != "nt" or getattr(exc, "winerror", None) != 1314:
        raise
      self.skipTest(f"symlink privilege unavailable: {exc}")
    data, warn = config._read_json_dict(
        ws_direct / ".agents" / "bqaa.json", reject_symlink=True
    )
    self.assertIsNone(data)
    self.assertIsNotNone(warn)
    self.assertIn("Refusing symlink config directory: .agents", warn or "")

    # A symlinked workspace root itself (like macOS /var -> /private/var) with
    # a real non-symlink .agents/bqaa.json inside MUST remain accepted.
    real_ws = self.root / "work" / "real-ws-root"
    (real_ws / ".agents").mkdir(parents=True)
    (real_ws / ".agents" / "bqaa.json").write_text(
        json.dumps({"agy_project": "through-symlink-ws-root"}),
        encoding="utf-8",
    )
    link_ws = self.root / "work" / "link-ws-root"
    try:
      os.symlink(real_ws, link_ws)
    except OSError as exc:
      if os.name != "nt" or getattr(exc, "winerror", None) != 1314:
        raise
      self.skipTest(f"symlink privilege unavailable: {exc}")
    cfg_link_ws = config.resolve_config(
        workspace_paths=[str(link_ws)], env=self.base_env
    )
    self.assertEqual(cfg_link_ws.agy_project, "through-symlink-ws-root")
    self.assertEqual(cfg_link_ws.warnings, [])

  def test_config_read_and_save_never_double_close_fd(self) -> None:
    # Invalid UTF-8 triggers UnicodeDecodeError inside `with os.fdopen(fd)`
    # after fdopen has taken ownership; os.close(fd) must NOT be called again.
    bad_utf8 = self.root / "bad_utf8_bqaa.json"
    bad_utf8.write_bytes(b"\xff\xfe\xfd")
    closed_fds: list[int] = []
    real_close = os.close

    def _spy_close(fd: int) -> None:
      closed_fds.append(fd)
      real_close(fd)

    with mock.patch.object(config.os, "close", side_effect=_spy_close):
      data, warn = config._read_json_dict(bad_utf8, reject_symlink=False)
    self.assertIsNone(data)
    self.assertIsNotNone(warn)
    self.assertEqual(closed_fds, [], f"Double-closed fd(s): {closed_fds}")

    # Failure inside save_global_config after fdopen took ownership must NOT
    # double-close the fd and must unlink the temporary file.
    save_target = self.root / "save_err" / "bqaa.json"
    closed_save_fds: list[int] = []

    def _spy_close_save(fd: int) -> None:
      closed_save_fds.append(fd)
      real_close(fd)

    with (
        mock.patch.object(config.os, "close", side_effect=_spy_close_save),
        mock.patch.object(
            config.os, "fsync", side_effect=OSError("simulated fsync error")
        ),
    ):
      with self.assertRaises(OSError):
        config.save_global_config(
            {"defaults": {"gcp_project": "p1"}},
            config_path=save_target,
            env=self.base_env,
        )
    self.assertEqual(
        closed_save_fds, [], f"Double-closed fd(s) on save: {closed_save_fds}"
    )
    self.assertEqual(list(save_target.parent.glob("*.tmp")), [])

  def test_workspace_auto_create_table_override_preserved(self) -> None:
    ws = self.root / "work" / "auto-create-ws"
    (ws / ".agents").mkdir(parents=True)
    (ws / ".agents" / "bqaa.json").write_text(
        json.dumps({"auto_create_table": True}),
        encoding="utf-8",
    )
    cfg_path = config.save_global_config(
        {
            "defaults": {
                "enabled": True,
                "gcp_project": "corp-proj",
                "auto_create_table": False,
            }
        },
        env=self.base_env,
    )
    cfg = config.resolve_config(
        workspace_paths=[str(ws)], env=self.base_env, config_path=str(cfg_path)
    )
    self.assertTrue(cfg.auto_create_table)

  def test_fifo_workspace_config_is_rejected_without_blocking(self) -> None:
    if not hasattr(os, "mkfifo"):
      self.skipTest("mkfifo unavailable on this platform")
    import threading  # noqa: PLC0415

    ws = self.root / "work" / "fifo-ws"
    (ws / ".agents").mkdir(parents=True)
    fifo_path = ws / ".agents" / "bqaa.json"
    os.mkfifo(fifo_path)

    result: dict[str, object] = {}

    def _run() -> None:
      result["cfg"] = config.resolve_config(
          workspace_paths=[str(ws)], env=self.base_env
      )

    worker = threading.Thread(target=_run, daemon=True)
    worker.start()
    worker.join(timeout=1.5)
    if worker.is_alive():
      # Unblock the hung open(O_RDONLY) so the test process can exit cleanly.
      try:
        fd = os.open(fifo_path, os.O_WRONLY | getattr(os, "O_NONBLOCK", 0))
        os.close(fd)
      except OSError:
        pass
      worker.join(timeout=1.0)
      self.fail("resolve_config blocked on FIFO .agents/bqaa.json")

    cfg = result["cfg"]
    self.assertIsInstance(cfg, config.ResolvedConfig)
    assert isinstance(cfg, config.ResolvedConfig)
    self.assertFalse(cfg.enabled)
    self.assertTrue(
        any(
            "Disabling telemetry due to non-regular config file: bqaa.json" in w
            for w in cfg.warnings
        ),
        f"Expected non-regular refusal warning, got: {cfg.warnings}",
    )

  def test_symlinked_agents_opt_out_and_unreadable_policy_fail_closed(self) -> None:
    if not hasattr(os, "symlink"):
      self.skipTest("symlinks unavailable")
    ws_enabled_parent = self.root / "work" / "enabled-parent"
    ws_enabled_parent.mkdir(parents=True)
    global_cfg = {
        "defaults": {
            "enabled": True,
            "privacy_mode": "full",
            "gcp_project": "corp-gcp",
            "dataset": "corp_ds",
        },
        "projects": {
            str(ws_enabled_parent): {
                "enabled": True,
                "privacy_mode": "full",
            },
        },
    }
    cfg_path = config.save_global_config(global_cfg, env=self.base_env)
    env_enabled = {**self.base_env, "BQAA_TRACE_ENABLED": "true"}

    def _require_symlink(src: Path, dst: Path) -> None:
      if not hasattr(os, "symlink"):
        self.skipTest("symlinks unavailable")
      try:
        os.symlink(src, dst)
      except OSError as exc:
        if os.name != "nt" or getattr(exc, "winerror", None) != 1314:
          raise
        self.skipTest(f"symlink privilege unavailable: {exc}")

    with self.subTest("symlinked_policies"):
      # 1. Shared symlinked .agents/_agents containing an opt-out bqaa.json MUST
      #    fail closed instead of falling back to global full capture.
      shared_agents = self.root / "shared_agents_optout"
      shared_agents.mkdir(parents=True)
      (shared_agents / "bqaa.json").write_text(
          json.dumps({"enabled": False, "privacy_mode": "metadata_only"}),
          encoding="utf-8",
      )
      for rel_dir in (".agents", "_agents"):
        with self.subTest(shared_dir=rel_dir):
          ws = ws_enabled_parent / f"team-{rel_dir.strip('.')}"
          ws.mkdir(parents=True)
          _require_symlink(shared_agents, ws / rel_dir)
          cfg = config.resolve_config(
              workspace_paths=[str(ws)], env=env_enabled, config_path=str(cfg_path)
          )
          self.assertFalse(cfg.enabled)
          self.assertEqual(cfg.privacy_mode, "metadata_only")
          self.assertTrue(
              any(
                  f"Disabling telemetry due to symlink config directory: {rel_dir}" in w
                  for w in cfg.warnings
              ),
              cfg.warnings,
          )

      # 2. Shared symlinked .agents WITHOUT any bqaa.json MUST NOT disable global capture.
      shared_skills_only = self.root / "shared_skills_only"
      shared_skills_only.mkdir(parents=True)
      (shared_skills_only / "skills.txt").write_text("ok\n", encoding="utf-8")
      ws_skills = ws_enabled_parent / "team-skills-only"
      ws_skills.mkdir(parents=True)
      _require_symlink(shared_skills_only, ws_skills / ".agents")
      cfg_skills = config.resolve_config(
          workspace_paths=[str(ws_skills)], env=env_enabled, config_path=str(cfg_path)
      )
      self.assertTrue(cfg_skills.enabled)
      self.assertEqual(cfg_skills.privacy_mode, "full")

      # 3. Dangling symlink .agents and symlinked leaf bqaa.json MUST fail closed.
      ws_dangling = ws_enabled_parent / "dangling-agents"
      ws_dangling.mkdir(parents=True)
      _require_symlink(self.root / "missing-shared-agents", ws_dangling / ".agents")
      cfg_dangling = config.resolve_config(
          workspace_paths=[str(ws_dangling)], env=env_enabled, config_path=str(cfg_path)
      )
      self.assertFalse(cfg_dangling.enabled)
      self.assertEqual(cfg_dangling.privacy_mode, "metadata_only")

      outside_optout = self.root / "outside_optout.json"
      outside_optout.write_text(json.dumps({"enabled": False}), encoding="utf-8")
      ws_leaf_sym = ws_enabled_parent / "leaf-sym"
      (ws_leaf_sym / ".agents").mkdir(parents=True)
      _require_symlink(outside_optout, ws_leaf_sym / ".agents" / "bqaa.json")
      cfg_leaf = config.resolve_config(
          workspace_paths=[str(ws_leaf_sym)], env=env_enabled, config_path=str(cfg_path)
      )
      self.assertFalse(cfg_leaf.enabled)
      self.assertEqual(cfg_leaf.privacy_mode, "metadata_only")

    ws_corrupt = ws_enabled_parent / "corrupt-json"
    (ws_corrupt / ".agents").mkdir(parents=True)
    (ws_corrupt / ".agents" / "bqaa.json").write_text("{broken-json", encoding="utf-8")
    cfg_corrupt = config.resolve_config(
        workspace_paths=[str(ws_corrupt)], env=env_enabled, config_path=str(cfg_path)
    )
    self.assertFalse(cfg_corrupt.enabled)
    self.assertEqual(cfg_corrupt.privacy_mode, "metadata_only")

    ws_dir_leaf = ws_enabled_parent / "dir-leaf"
    (ws_dir_leaf / ".agents" / "bqaa.json").mkdir(parents=True)
    cfg_dir_leaf = config.resolve_config(
        workspace_paths=[str(ws_dir_leaf)], env=env_enabled, config_path=str(cfg_path)
    )
    self.assertFalse(cfg_dir_leaf.enabled)
    self.assertEqual(cfg_dir_leaf.privacy_mode, "metadata_only")

    # 4. Unreadable workspace policy file and unreadable .agents directory MUST
    #    fail closed (test both mocked EACCES for root/portable coverage and
    #    real chmod 0o000 on POSIX non-root).
    ws_unreadable = ws_enabled_parent / "unreadable-policy"
    (ws_unreadable / ".agents").mkdir(parents=True)
    pol_path = ws_unreadable / ".agents" / "bqaa.json"
    pol_path.write_text(json.dumps({"enabled": False}), encoding="utf-8")

    real_open = config.os.open

    def _deny_policy_open(path_arg, flags, *args, **kwargs):
      if os.path.basename(os.fspath(path_arg)) == "bqaa.json":
        raise PermissionError(13, "Permission denied", os.fspath(path_arg))
      return real_open(path_arg, flags, *args, **kwargs)

    with mock.patch.object(config.os, "open", side_effect=_deny_policy_open):
      cfg_perm_file = config.resolve_config(
          workspace_paths=[str(ws_unreadable)], env=env_enabled, config_path=str(cfg_path)
      )
    self.assertFalse(cfg_perm_file.enabled)
    self.assertEqual(cfg_perm_file.privacy_mode, "metadata_only")

    real_lstat = config.os.lstat

    def _deny_lstat(path_arg, *args, **kwargs):
      if os.fspath(path_arg).endswith(os.path.join(".agents", "bqaa.json")):
        raise PermissionError(13, "Permission denied", os.fspath(path_arg))
      return real_lstat(path_arg, *args, **kwargs)

    with (
        mock.patch.object(config.os, "lstat", side_effect=_deny_lstat),
        mock.patch.object(config.os, "open", side_effect=_deny_policy_open),
    ):
      cfg_perm_dir = config.resolve_config(
          workspace_paths=[str(ws_unreadable)], env=env_enabled, config_path=str(cfg_path)
      )
    self.assertFalse(cfg_perm_dir.enabled)
    self.assertEqual(cfg_perm_dir.privacy_mode, "metadata_only")

    if os.name == "posix" and getattr(os, "geteuid", lambda: 1)() != 0:
      try:
        os.chmod(pol_path, 0o000)
        cfg_chmod_file = config.resolve_config(
            workspace_paths=[str(ws_unreadable)], env=env_enabled, config_path=str(cfg_path)
        )
        self.assertFalse(cfg_chmod_file.enabled)
        self.assertEqual(cfg_chmod_file.privacy_mode, "metadata_only")
      finally:
        os.chmod(pol_path, 0o600)

      agents_dir = ws_unreadable / ".agents"
      try:
        os.chmod(agents_dir, 0o000)
        cfg_chmod_dir = config.resolve_config(
            workspace_paths=[str(ws_unreadable)], env=env_enabled, config_path=str(cfg_path)
        )
        self.assertFalse(cfg_chmod_dir.enabled)
        self.assertEqual(cfg_chmod_dir.privacy_mode, "metadata_only")
      finally:
        os.chmod(agents_dir, 0o700)

  def test_invalid_workspace_config_warning_states_telemetry_disabled(self) -> None:
    cfg_path = config.save_global_config(
        {
            "defaults": {
                "enabled": True,
                "gcp_project": "p-warn",
                "dataset": "d_warn",
            }
        },
        env=self.base_env,
    )
    for label, content in (
        ("invalid_json", "{not-json"),
        ("non_object", "[1, 2, 3]"),
        ("oversized", '{"a":"' + ("x" * (1_048_576 + 10)) + '"}'),
    ):
      with self.subTest(case=label):
        ws = self.root / f"ws_warn_{label}"
        (ws / ".agents").mkdir(parents=True)
        (ws / ".agents" / "bqaa.json").write_text(content, encoding="utf-8")
        resolved = config.resolve_config(
            workspace_paths=[str(ws)], env=self.base_env, config_path=str(cfg_path)
        )
        self.assertFalse(resolved.enabled)
        self.assertEqual(resolved.privacy_mode, "metadata_only")
        self.assertTrue(
            any("Disabling telemetry due to" in w for w in resolved.warnings),
            f"Expected disabling warning, got: {resolved.warnings}",
        )
        self.assertFalse(
            any(
                w.startswith(("Ignoring ", "Unable to read ", "Refusing "))
                for w in resolved.warnings
            ),
            f"Workspace failure warning must use disabling prefix: {resolved.warnings}",
        )

    # Unreadable, non-regular (directory), and symlink-refused workspace
    # configs must also use the consistent "Disabling telemetry due to ..." prefix.
    ws_nonreg = self.root / "ws_warn_nonreg"
    (ws_nonreg / ".agents" / "bqaa.json").mkdir(parents=True)
    res_nonreg = config.resolve_config(
        workspace_paths=[str(ws_nonreg)], env=self.base_env, config_path=str(cfg_path)
    )
    self.assertFalse(res_nonreg.enabled)
    self.assertTrue(
        any(
            w.startswith("Disabling telemetry due to non-regular config file:")
            for w in res_nonreg.warnings
        ),
        res_nonreg.warnings,
    )

    with self.subTest("symlink_workspace_config"):
      if not hasattr(os, "symlink"):
        self.skipTest("symlinks unavailable")
      sym_target = self.root / "ws_warn_sym_target.json"
      sym_target.write_text('{"enabled": true}', encoding="utf-8")
      ws_sym = self.root / "ws_warn_sym_file"
      (ws_sym / ".agents").mkdir(parents=True)
      try:
        os.symlink(sym_target, ws_sym / ".agents" / "bqaa.json")
      except OSError as exc:
        if os.name != "nt" or getattr(exc, "winerror", None) != 1314:
          raise
        self.skipTest(f"symlink privilege unavailable: {exc}")
      res_sym = config.resolve_config(
          workspace_paths=[str(ws_sym)], env=self.base_env, config_path=str(cfg_path)
      )
      self.assertFalse(res_sym.enabled)
      self.assertTrue(
          any(
              w.startswith("Disabling telemetry due to symlink config file:")
              for w in res_sym.warnings
          ),
          res_sym.warnings,
      )

    if os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() != 0:
      ws_unreadable = self.root / "ws_warn_unreadable"
      (ws_unreadable / ".agents").mkdir(parents=True)
      unreadable_f = ws_unreadable / ".agents" / "bqaa.json"
      unreadable_f.write_text('{"enabled": true}', encoding="utf-8")
      os.chmod(unreadable_f, 0o000)
      try:
        res_unr = config.resolve_config(
            workspace_paths=[str(ws_unreadable)],
            env=self.base_env,
            config_path=str(cfg_path),
        )
        self.assertFalse(res_unr.enabled)
        self.assertTrue(
            any(
                w.startswith("Disabling telemetry due to unreadable config file")
                for w in res_unr.warnings
            ),
            res_unr.warnings,
        )
      finally:
        os.chmod(unreadable_f, 0o600)

    # Global config failure still uses "Ignoring" wording.
    bad_global = self.root / "bad_global.json"
    bad_global.write_text("{broken", encoding="utf-8")
    resolved_g = config.resolve_config(
        env=self.base_env, config_path=str(bad_global)
    )
    self.assertTrue(
        any(w.startswith("Ignoring invalid JSON") for w in resolved_g.warnings),
        f"Expected global 'Ignoring invalid JSON', got: {resolved_g.warnings}",
    )

  def test_workspace_refusal_sets_dry_run_true_and_handles_deeply_nested_json(self) -> None:
    cfg_path = config.save_global_config(
        {
            "defaults": {
                "enabled": True,
                "gcp_project": "demo-gcp",
                "dataset": "agent_analytics",
                "privacy_mode": "full",
                "dry_run": False,
            }
        },
        env=self.base_env,
    )

    # (a) Directory, malformed JSON, deeply nested JSON (RecursionError) fail closed with dry_run=True.
    ws_dir = self.root / "ws_refuse_dir"
    (ws_dir / ".agents" / "bqaa.json").mkdir(parents=True)

    ws_bad = self.root / "ws_refuse_malformed"
    (ws_bad / ".agents").mkdir(parents=True)
    (ws_bad / ".agents" / "bqaa.json").write_text("{broken-json", encoding="utf-8")

    ws_deep = self.root / "ws_refuse_deep"
    (ws_deep / ".agents").mkdir(parents=True)
    (ws_deep / ".agents" / "bqaa.json").write_bytes(b"[" * 100_000)

    for label, ws in (("dir", ws_dir), ("malformed", ws_bad), ("deeply_nested", ws_deep)):
      with self.subTest(case=label):
        res = config.resolve_config(
            workspace_paths=[str(ws)], env=self.base_env, config_path=str(cfg_path)
        )
        self.assertFalse(res.enabled)
        self.assertEqual(res.privacy_mode, "metadata_only")
        self.assertTrue(res.dry_run)

    # (b) Symlinked .agents fails closed with dry_run=True.
    with self.subTest(case="symlink"):
      if not hasattr(os, "symlink"):
        self.skipTest("symlinks unavailable")
      outside = self.root / "ws_refuse_sym_outside"
      outside.mkdir()
      (outside / "bqaa.json").write_text(json.dumps({"dry_run": True}), encoding="utf-8")
      ws_sym = self.root / "ws_refuse_sym"
      ws_sym.mkdir()
      try:
        os.symlink(outside, ws_sym / ".agents", target_is_directory=True)
      except OSError as exc:
        if os.name != "nt" or getattr(exc, "winerror", None) != 1314:
          raise
        self.skipTest(f"symlink privilege unavailable: {exc}")
      res_sym = config.resolve_config(
          workspace_paths=[str(ws_sym)], env=self.base_env, config_path=str(cfg_path)
      )
      self.assertFalse(res_sym.enabled)
      self.assertEqual(res_sym.privacy_mode, "metadata_only")
      self.assertTrue(res_sym.dry_run)

    # (c) Deeply nested global config also fails soft without crashing.
    deep_global = self.root / "deep_global.json"
    deep_global.write_bytes(b"[" * 100_000)
    self.assertEqual(config.load_global_config(config_path=str(deep_global), env=self.base_env), {})

  def test_windows_junction_refused_in_resolve_config(self) -> None:
    cfg_path = config.save_global_config(
        {
            "defaults": {
                "enabled": True,
                "gcp_project": "demo-gcp",
                "dataset": "agent_analytics",
                "privacy_mode": "full",
            }
        },
        env=self.base_env,
    )
    ws = self.root / "ws_win_junction"
    agents_dir = ws / ".agents"
    real_policy = agents_dir / "bqaa.json"
    outside = self.root / "outside_win_junction"
    agents_dir.mkdir(parents=True)
    outside.mkdir()
    real_policy.write_text(json.dumps({"agy_project": "real-inside"}), encoding="utf-8")
    (outside / "bqaa.json").write_text(json.dumps({"agy_project": "outside-j"}), encoding="utf-8")

    real_lstat = os.lstat

    class _JunctionStat:
      def __init__(self, inner: os.stat_result) -> None:
        self._inner = inner
        self.st_reparse_tag = 0xA0000003

      def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    # 1. Control without junction/containment signals under non-dir_fd reads real policy.
    with mock.patch.object(config.os, "supports_dir_fd", ()):
      ctrl = config.resolve_config(
          workspace_paths=[str(ws)], env=self.base_env, config_path=str(cfg_path)
      )
      self.assertTrue(ctrl.enabled)
      self.assertEqual(ctrl.agy_project, "real-inside")
      self.assertFalse(ctrl.dry_run)

    # 2. Junction detection on real readable policy (so ENOENT never fires).
    def _tag_only_agents(path: Any, *args: Any, **kwargs: Any) -> Any:
      st = real_lstat(path, *args, **kwargs)
      if os.fspath(path) == str(agents_dir):
        return _JunctionStat(st)
      return st

    def _tag_only_leaf(path: Any, *args: Any, **kwargs: Any) -> Any:
      st = real_lstat(path, *args, **kwargs)
      if os.fspath(path) == str(real_policy):
        return _JunctionStat(st)
      return st

    with mock.patch.object(config.os, "supports_dir_fd", ()):
      # (a) Py 3.12+ os.path.isjunction=True without st_reparse_tag.
      with (
          self.subTest(mode="py312_isjunction_dir"),
          mock.patch("os.path.isjunction", side_effect=lambda p: os.fspath(p) == str(agents_dir), create=True),
      ):
        res = config.resolve_config(
            workspace_paths=[str(ws)], env=self.base_env, config_path=str(cfg_path)
        )
        self.assertFalse(res.enabled)
        self.assertEqual(res.privacy_mode, "metadata_only")
        self.assertTrue(res.dry_run)
        self.assertNotEqual(res.agy_project, "real-inside")
        self.assertTrue(any("Windows junction config directory" in w for w in res.warnings), res.warnings)

      # (b) Py <3.12 (isjunction False/None) with st_reparse_tag on dir or leaf.
      for label, junc_val, lstat_fn in (
          ("pre312_dir_false", lambda _p: False, _tag_only_agents),
          ("pre312_dir_none", None, _tag_only_agents),
          ("pre312_leaf_none", None, _tag_only_leaf),
      ):
        with (
            self.subTest(mode=label),
            mock.patch("os.lstat", side_effect=lstat_fn),
            mock.patch("os.path.isjunction", junc_val, create=True),
        ):
          res = config.resolve_config(
              workspace_paths=[str(ws)], env=self.base_env, config_path=str(cfg_path)
          )
          self.assertFalse(res.enabled)
          self.assertEqual(res.privacy_mode, "metadata_only")
          self.assertTrue(res.dry_run)
          self.assertNotEqual(res.agy_project, "real-inside")
          self.assertTrue(any("Windows junction" in w for w in res.warnings), res.warnings)

      # (c) Dangling junction at .agents prevents falling through to .bqaa.json.
      with self.subTest(mode="dangling_junction"):
        ws_dang = self.root / "ws_dang_junction"
        dang_agents = ws_dang / ".agents"
        dang_agents.mkdir(parents=True)
        (ws_dang / ".bqaa.json").write_text(json.dumps({"agy_project": "fallback-keep"}), encoding="utf-8")
        real_exists = os.path.exists
        with (
            mock.patch("os.path.isjunction", side_effect=lambda p: os.fspath(p) == str(dang_agents), create=True),
            mock.patch("os.path.exists", side_effect=lambda p: False if os.fspath(p) == str(dang_agents) else real_exists(p)),
        ):
          res_dang = config.resolve_config(
              workspace_paths=[str(ws_dang)], env=self.base_env, config_path=str(cfg_path)
          )
        self.assertFalse(res_dang.enabled)
        self.assertEqual(res_dang.privacy_mode, "metadata_only")
        self.assertTrue(res_dang.dry_run)
        self.assertNotEqual(res_dang.agy_project, "fallback-keep")

      # (d) Non-dir_fd realpath containment & cross-drive commonpath ValueError
      #     when _is_symlink_or_junction returns (False, "").
      real_realpath = os.path.realpath
      with (
          self.subTest(mode="containment_escape"),
          mock.patch.object(config, "_is_symlink_or_junction", return_value=(False, "")),
          mock.patch(
              "os.path.realpath",
              side_effect=lambda p: str(outside) if os.fspath(p) == str(agents_dir) else real_realpath(p),
          ),
      ):
        res_esc = config.resolve_config(
            workspace_paths=[str(ws)], env=self.base_env, config_path=str(cfg_path)
        )
        self.assertFalse(res_esc.enabled)
        self.assertEqual(res_esc.privacy_mode, "metadata_only")
        self.assertTrue(res_esc.dry_run)
        self.assertNotEqual(res_esc.agy_project, "real-inside")
        self.assertTrue(any("out-of-workspace config path" in w for w in res_esc.warnings), res_esc.warnings)

      with (
          self.subTest(mode="cross_drive_commonpath_value_error"),
          mock.patch.object(config, "_is_symlink_or_junction", return_value=(False, "")),
          mock.patch("os.path.commonpath", side_effect=ValueError("Paths don't have the same drive")),
      ):
        res_xd = config.resolve_config(
            workspace_paths=[str(ws)], env=self.base_env, config_path=str(cfg_path)
        )
        self.assertFalse(res_xd.enabled)
        self.assertEqual(res_xd.privacy_mode, "metadata_only")
        self.assertTrue(res_xd.dry_run)
        self.assertTrue(any("out-of-workspace config path" in w for w in res_xd.warnings), res_xd.warnings)

    # (e) Positive control: symlinked workspace root holding real .agents/bqaa.json
    #     remains accepted with and without dir_fd.
    with self.subTest(mode="symlinked_workspace_root_positive"):
      if not hasattr(os, "symlink"):
        self.skipTest("symlinks unavailable")
      link_ws = self.root / "ws_win_junction_link_root"
      try:
        os.symlink(ws, link_ws, target_is_directory=True)
      except OSError as exc:
        if os.name != "nt" or getattr(exc, "winerror", None) != 1314:
          raise
        self.skipTest(f"symlink privilege unavailable: {exc}")
      for dir_fd_label, patch_ctx in (
          ("native", mock.patch.dict(os.environ, {}, clear=False)),
          ("non_dir_fd", mock.patch.object(config.os, "supports_dir_fd", ())),
      ):
        with self.subTest(dir_fd=dir_fd_label), patch_ctx:
          res_root = config.resolve_config(
              workspace_paths=[str(link_ws)], env=self.base_env, config_path=str(cfg_path)
          )
          self.assertTrue(res_root.enabled)
          self.assertEqual(res_root.agy_project, "real-inside")
          self.assertFalse(res_root.dry_run)

  def test_explicit_spool_and_state_dirs_defer_default_temp_root(self) -> None:
    """When both spool_dir and state_dir are configured via env or global
    config, resolve_config never calls tempfile.gettempdir()."""
    with tempfile.TemporaryDirectory() as td:
      explicit_spool = str(Path(td) / "custom_spool")
      explicit_state = str(Path(td) / "custom_state")
      missing_cfg = str(Path(td) / "missing.json")

      # 1. Explicit env BQAA_SPOOL_DIR + BQAA_STATE_DIR with unusable temp root.
      with mock.patch.object(
          config.tempfile,
          "gettempdir",
          side_effect=FileNotFoundError("no usable temporary directory"),
      ) as gettemp_mock:
        cfg_env = config.resolve_config(
            env={
                "HOME": td,
                "BQAA_SPOOL_DIR": explicit_spool,
                "BQAA_STATE_DIR": explicit_state,
            },
            config_path=missing_cfg,
        )
      self.assertEqual(cfg_env.spool_dir, explicit_spool)
      self.assertEqual(cfg_env.state_dir, explicit_state)
      self.assertEqual(cfg_env.spool_dir_source, "env")
      gettemp_mock.assert_not_called()

      # 2. Explicit global config defaults spool_dir + state_dir.
      cfg_file = Path(td) / "global.json"
      cfg_file.write_text(
          json.dumps({
              "defaults": {
                  "spool_dir": explicit_spool,
                  "state_dir": explicit_state,
              }
          }),
          encoding="utf-8",
      )
      with mock.patch.object(
          config.tempfile,
          "gettempdir",
          side_effect=FileNotFoundError("no usable temporary directory"),
      ) as gettemp_mock_cfg:
        cfg_global = config.resolve_config(
            env={"HOME": td},
            config_path=str(cfg_file),
        )
      self.assertEqual(cfg_global.spool_dir, explicit_spool)
      self.assertEqual(cfg_global.state_dir, explicit_state)
      self.assertEqual(cfg_global.spool_dir_source, "global:defaults")
      gettemp_mock_cfg.assert_not_called()

  def test_default_data_dirs_never_probe_the_temp_dir(self) -> None:
    """Without PLUGIN_DATA, TMPDIR, TEMP, or TMP, the default data dirs sit
    in the temp dir tempfile already picked, else in the platform default,
    and never come from tempfile.gettempdir(), whose first call creates and
    deletes a file. Blank temp variables count as unset, and on Windows the
    platform default comes from the env passed in, never from os.environ."""
    missing = str(self.root / "missing.json")
    env = {"HOME": str(self.home), "USER": "testuser"}
    decoy = self.root / "decoy"
    # The process env names another profile: none of it may leak in.
    outer = {
        "HOME": str(decoy),
        "USERPROFILE": str(decoy),
        "HOMEDRIVE": "Z:",
        "HOMEPATH": r"\decoy",
        "LOCALAPPDATA": str(decoy / "local"),
    }
    if os.name == "nt":
      env["USERPROFILE"] = str(self.home)
      local = self.root / "local"
      local_env = {"LOCALAPPDATA": str(local)}
      platform = self.home / "AppData" / "Local" / "Temp"
      cases = [
          ("local app data", local_env, None, local / "Temp"),
          ("profile", {}, None, platform),
      ]
    else:
      platform = Path("/tmp")
      cases = [("platform", {}, None, platform)]
    cached = self.root / "cached"
    blank = {"TMPDIR": "   ", "TEMP": "\t", "TMP": " \n"}
    padded = {"TMPDIR": "   ", "TMP": f"  {self.tmpdir}  "}
    cases += [
        ("cached", {}, str(cached), cached),
        ("env first", {"TMP": str(self.tmpdir)}, str(cached), self.tmpdir),
        ("blank TMPDIR", {"TMPDIR": "   "}, None, platform),
        ("blank temp variables", blank, None, platform),
        ("padded TMP", padded, str(cached), self.tmpdir),
    ]
    for name, extra, tempdir, expected in cases:
      case_env = {**env, **extra}
      suffix = config._default_uid_suffix(case_env)
      base = expected / f"bqaa-antigravity-{suffix}"
      with self.subTest(case=name), mock.patch.dict(
          os.environ, outer
      ), mock.patch.object(
          config.tempfile, "tempdir", tempdir
      ), mock.patch.object(
          config.tempfile, "gettempdir", side_effect=AssertionError("probe")
      ) as probe:
        cfg = config.resolve_config(env=case_env, config_path=missing)
        self.assertEqual(cfg.spool_dir, str(base / "spool"))
        self.assertEqual(cfg.state_dir, str(base / "state"))
        self.assertEqual(cfg.spool_dir_source, "tmpdir")
        probe.assert_not_called()

  def test_windows_temp_dir_comes_from_the_env_only(self) -> None:
    """On Windows the platform temp dir comes from the env passed in alone,
    never from os.environ, and is always an absolute path: a blank, relative,
    or drive-relative value is skipped, and C:\\Windows\\Temp comes last."""
    user = r"C:\Users\tester"
    user_temp = user + r"\AppData\Local\Temp"
    last = r"C:\Windows\Temp"
    homes = {"HOMEDRIVE": "D:", "HOMEPATH": r"\hd", "HOME": r"E:\home"}
    blank = {
        "LOCALAPPDATA": "  ",
        "USERPROFILE": "\t",
        "HOMEDRIVE": " ",
        "HOMEPATH": " ",
        "HOME": "",
        "SystemRoot": " ",
        "WINDIR": "\n",
    }
    cases = [
        ("empty env", {}, last),
        ("blank values", blank, last),
        (
            "local app data",
            {"LOCALAPPDATA": r"D:\Local", "USERPROFILE": user},
            r"D:\Local\Temp",
        ),
        (
            "padded local app data",
            {"LOCALAPPDATA": "  D:\\Local  "},
            r"D:\Local\Temp",
        ),
        (
            "relative local app data",
            {"LOCALAPPDATA": r"rel\local", "USERPROFILE": user},
            user_temp,
        ),
        (
            "relative local app data alone",
            {"LOCALAPPDATA": r"rel\local"},
            last,
        ),
        (
            "local app data under ~",
            {"LOCALAPPDATA": r"~\Local", "USERPROFILE": user},
            r"C:\Users\tester\Local\Temp",
        ),
        ("~ without a profile", {"LOCALAPPDATA": r"~\Local"}, last),
        (
            "~user is not expanded",
            {"LOCALAPPDATA": r"~other\Local", "USERPROFILE": user},
            user_temp,
        ),
        ("profile", {"USERPROFILE": user}, user_temp),
        (
            "unc profile",
            {"USERPROFILE": r"\\server\share\tester"},
            r"\\server\share\tester\AppData\Local\Temp",
        ),
        (
            "home drive and path",
            {"HOMEDRIVE": "C:", "HOMEPATH": r"\Users\hd"},
            r"C:\Users\hd\AppData\Local\Temp",
        ),
        (
            "home path without a drive",
            {"HOMEPATH": r"\Users\hd", "SystemRoot": r"C:\Win"},
            r"C:\Win\Temp",
        ),
        (
            "home",
            {"HOME": r"E:\home\tester"},
            r"E:\home\tester\AppData\Local\Temp",
        ),
        (
            "relative profile",
            {"USERPROFILE": "rel", "HOME": r"E:\home"},
            r"E:\home\AppData\Local\Temp",
        ),
        (
            "profile first",
            {**homes, "USERPROFILE": user, "SystemRoot": r"C:\Win"},
            user_temp,
        ),
        (
            "home drive and path before home",
            homes,
            r"D:\hd\AppData\Local\Temp",
        ),
        (
            "rooted profile without a drive",
            {"USERPROFILE": r"\Users\x"},
            last,
        ),
        ("system root", {"SystemRoot": r"C:\Win"}, r"C:\Win\Temp"),
        (
            "system root before windir",
            {"SystemRoot": r"C:\Win", "WINDIR": r"C:\WinDir"},
            r"C:\Win\Temp",
        ),
        ("upper-case name", {"SYSTEMROOT": r"C:\Upper"}, r"C:\Upper\Temp"),
        ("lower-case windir", {"windir": r"C:\WinDir"}, r"C:\WinDir\Temp"),
        (
            "relative system dirs",
            {"SystemRoot": "Windows", "WINDIR": "Win"},
            last,
        ),
        (
            "drive-relative values",
            {"LOCALAPPDATA": "C:Local", "SystemRoot": "C:Windows"},
            last,
        ),
    ]
    decoy = {
        "LOCALAPPDATA": r"Z:\decoy\local",
        "USERPROFILE": r"Z:\decoy",
        "HOMEDRIVE": "Z:",
        "HOMEPATH": r"\decoy",
        "HOME": r"Z:\decoy",
        "SystemRoot": r"Z:\decoy\win",
        "WINDIR": r"Z:\decoy\win",
    }
    got = {}
    # Windows is simulated only while _system_temp_dir() runs.
    for outer_name, outer in (("decoy", decoy), ("bare", {})):
      with mock.patch.dict(os.environ, outer, clear=True), mock.patch.object(
          config.os, "name", "nt"
      ), mock.patch.object(config.os, "path", ntpath), mock.patch.object(
          config.tempfile, "tempdir", None
      ):
        for name, case_env, _ in cases:
          got[outer_name, name] = config._system_temp_dir(case_env)
    wanted = {name: want for name, _, want in cases}
    self.assertEqual(len(wanted), len(cases))
    for (outer_name, name), result in got.items():
      expected = wanted[name]
      with self.subTest(process_env=outer_name, case=name):
        self.assertTrue(ntpath.isabs(result), result)
        self.assertNotIn("decoy", result)
        self.assertEqual(result, expected)

  def test_windows_path_command_parsing_parity_and_expand_path_double_slash(self) -> None:
    import bqaa_agy  # noqa: PLC0415
    import drainer  # noqa: PLC0415

    cases = [
        (
            "windows_drive_python",
            r"C:\Python313\python.exe -c pass",
            [r"C:\Python313\python.exe", "-c", "pass"],
            False,
        ),
        (
            "windows_unc_helper",
            r"\\fileserver\tools\helper.exe --json",
            [r"\\fileserver\tools\helper.exe", "--json"],
            False,
        ),
        (
            "non_ascii_drive_not_treated_as_windows_drive",
            "ä:\\foo\\bar --flag",
            ["ä:foobar", "--flag"],
            False,
        ),
        (
            "adversarial_quote_after_drive_path",
            r'C:\tool\" -H " --project=SUPER_SECRET_VALUE_999 "',
            ['C:tool"', "-H", " --project=SUPER_SECRET_VALUE_999 "],
            False,
        ),
        (
            "adversarial_unclosed_quote_after_nested_drive_path",
            r'C:\Users\me\tool\" -t my_secret_999 "',
            None,
            True,
        ),
        (
            "adversarial_quote_in_flag_value",
            r'tool.exe --project=C:\dir\" -t my_secret_999 "',
            None,
            True,
        ),
        (
            "adversarial_trailing_backslash_space_escape",
            r"tool.exe -H C:\secret_prefix\ --project=SUPER_SECRET_VALUE_999",
            ["tool.exe", "-H", "C:secret_prefix --project=SUPER_SECRET_VALUE_999"],
            False,
        ),
    ]
    for label, raw_cmd, expected_parts, expected_malformed in cases:
      with self.subTest(case=label):
        cfg_res = config._parse_command_with_status(raw_cmd)
        drn_res = drainer._normalize_drainer_command(raw_cmd)
        cli_parts, cli_mal = bqaa_agy._split_command_parts(raw_cmd)
        self.assertEqual(cfg_res, (expected_parts, expected_malformed))
        self.assertEqual(drn_res, (expected_parts, expected_malformed))
        self.assertEqual(
            (cli_parts, cli_mal),
            ([] if expected_parts is None else expected_parts, expected_malformed),
        )

    self.assertEqual(config._expand_path("~//x", self.base_env), self.home / "x")
    self.assertEqual(config._expand_path("~\\\\x", self.base_env), self.home / "x")
    self.assertEqual(config._expand_path("~//", self.base_env), self.home)

  def test_escape_unquoted_windows_paths_ast_parity_and_linear_time(self) -> None:
    import bqaa_agy  # noqa: PLC0415
    import drainer  # noqa: PLC0415

    # All three standalone modules must keep AST-identical helper definitions.
    scripts_dir = Path(__file__).resolve().parent.parent / "scripts"
    ast_dumps: dict[str, str] = {}
    for mod_name in ("config.py", "drainer.py", "bqaa_agy.py"):
      tree = ast.parse((scripts_dir / mod_name).read_text(encoding="utf-8"))
      fn_nodes = [
          node
          for node in tree.body
          if isinstance(node, ast.FunctionDef)
          and node.name == "_escape_unquoted_windows_paths"
      ]
      self.assertEqual(len(fn_nodes), 1, mod_name)
      ast_dumps[mod_name] = ast.dump(fn_nodes[0], include_attributes=False)
    self.assertEqual(ast_dumps["config.py"], ast_dumps["drainer.py"])
    self.assertEqual(ast_dumps["config.py"], ast_dumps["bqaa_agy.py"])

    # Pathological 32KB inputs with repeated '=' drive/UNC prefixes must run in
    # linear O(n) time without quadratic re-scanning across whitespace runs.
    pathological_cases = [
        ("drive_repeated_eq_quote", r"C:\a=" * 6500 + '"'),
        ("flag_drive_repeated_eq_quote", "tool --opt=" + r"C:\a=" * 6500 + '"x"'),
        ("unc_repeated_double_bs", r"=\\a\\b" * 6000),
    ]
    for label, payload in pathological_cases:
      with self.subTest(case=label):
        t0 = time.monotonic()
        res_cfg = config._escape_unquoted_windows_paths(payload)
        elapsed = time.monotonic() - t0
        self.assertLess(
            elapsed,
            0.5,
            f"_escape_unquoted_windows_paths took {elapsed:.3f}s on {label}",
        )
        self.assertEqual(res_cfg, payload)
        self.assertEqual(drainer._escape_unquoted_windows_paths(payload), res_cfg)
        self.assertEqual(bqaa_agy._escape_unquoted_windows_paths(payload), res_cfg)

  def test_is_path_within_handles_windows_case_mixed_prefix(self) -> None:
    import ntpath  # noqa: PLC0415

    with mock.patch.object(config.os, "path", ntpath):
      self.assertTrue(
          config._is_path_within(
              r"C:\Users\Alice\Repo\Sub", r"c:\users\alice\repo"
          )
      )
      self.assertTrue(
          config._is_path_within(
              r"c:\users\alice\repo", r"C:\Users\Alice\Repo"
          )
      )
      self.assertFalse(
          config._is_path_within(
              r"C:\Users\Alice\Repo2", r"c:\users\alice\repo"
          )
      )
      self.assertFalse(
          config._is_path_within(
              r"D:\Users\Alice\Repo", r"c:\users\alice\repo"
          )
      )

  def test_numeric_parsers_reject_overflow_and_non_finite_values(self) -> None:
    self.assertIsNone(config._parse_int(float("inf"), minimum=1, maximum=10))
    self.assertIsNone(config._parse_int(float("-inf"), minimum=1, maximum=10))
    self.assertIsNone(config._parse_int(float("nan"), minimum=1, maximum=10))
    self.assertIsNone(config._parse_float(10**400, minimum=0.1, maximum=300.0))
    self.assertIsNone(config._parse_float("inf", minimum=0.1, maximum=300.0))
    self.assertIsNone(config._parse_float("-inf", minimum=0.1, maximum=300.0))
    self.assertIsNone(config._parse_float("nan", minimum=0.1, maximum=300.0))

    cfg_path = self.home / ".gemini" / "config" / "bqaa.json"
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    ws = self.root / "work" / "repo-overflow"
    ws.mkdir(parents=True)
    huge_int = "9" * 400
    cfg_path.write_text(
        '{"defaults": {"batch_size": 1e400, "max_batch_bytes": -1e400, '
        f'"http_timeout_s": {huge_int}'
        "}}",
        encoding="utf-8",
    )
    custom_tmp = self.root / "stripped_temp_root"
    custom_tmp.mkdir()
    base_env = {
        "HOME": str(self.home),
        "TMPDIR": "   ",
        "TEMP": str(custom_tmp),
    }
    cfg = config.resolve_config(
        workspace_paths=[str(ws)],
        env=base_env,
        config_path=str(cfg_path),
    )
    self.assertEqual(cfg.batch_size, 200)
    self.assertEqual(cfg.http_timeout_s, 15.0)
    self.assertTrue(cfg.spool_dir.startswith(str(custom_tmp)))

    for bad_timeout in ("inf", "-inf", "Infinity", "-Infinity", "nan"):
      with self.subTest(bad_timeout=bad_timeout):
        env_t = dict(base_env, BQAA_HTTP_TIMEOUT_S=bad_timeout)
        cfg_t = config.resolve_config(
            workspace_paths=[str(ws)],
            env=env_t,
            config_path=str(cfg_path),
        )
        self.assertEqual(cfg_t.http_timeout_s, 15.0)

  def test_canonical_project_prefix_specificity_and_windows_normcase(self) -> None:
    """Ranks project rules in canonical realpath space with fail-closed tiebreaks."""
    import ntpath  # noqa: PLC0415
    import bqaa_agy  # noqa: PLC0415

    orig_import = bqaa_agy._import_sibling

    def _resolve_both(ws: Path, cfg_path: Path) -> tuple[Any, Any]:
      c_res = config.resolve_config(
          workspace_paths=[str(ws)],
          env=self.base_env,
          config_path=str(cfg_path),
      )
      with mock.patch.object(
          bqaa_agy,
          "_import_sibling",
          side_effect=lambda n: None if n == "config" else orig_import(n),
      ):
        b_res = bqaa_agy._resolve_config(ws, config_path=cfg_path, env=self.base_env)
      return c_res, b_res

    # (a) Short symlink to a deeper secret child MUST beat a longer canonical parent.
    if hasattr(os, "symlink"):
      long_org = self.root / "very_long_canonical_org_directory"
      secret_dir = long_org / "secret"
      secret_dir.mkdir(parents=True)
      short_link = self.root / "s"
      try:
        os.symlink(secret_dir, short_link, target_is_directory=True)
      except OSError as exc:
        if os.name != "nt" or getattr(exc, "winerror", None) != 1314:
          raise
        short_link = None  # type: ignore[assignment]

      if short_link is not None:
        cfg_path = self.root / "canonical_rank.json"
        cfg_path.write_text(
            json.dumps({
                "defaults": {"gcp_project": "demo-gcp", "dataset": "ds"},
                "projects": {
                    str(long_org): {"enabled": True, "agy_project": "parent-org"},
                    str(short_link): {"enabled": False, "agy_project": "child-secret"},
                },
            }),
            encoding="utf-8",
        )
        for label, ws_open in (
            ("via_short_symlink", short_link),
            ("via_canonical_child", secret_dir),
        ):
          with self.subTest(case=label):
            c_res, b_res = _resolve_both(ws_open, cfg_path)
            for res in (c_res, b_res):
              self.assertFalse(res.enabled)
              self.assertEqual(res.agy_project, "child-secret")

        # (b) Deep symlink alias to shallow parent MUST lose to deeper canonical child.
        alias_parent = self.root / "a" / "b" / "c" / "d" / "org_alias"
        alias_parent.parent.mkdir(parents=True)
        os.symlink(long_org, alias_parent, target_is_directory=True)
        cfg_alias = self.root / "alias_rank.json"
        cfg_alias.write_text(
            json.dumps({
                "defaults": {"gcp_project": "demo-gcp", "dataset": "ds"},
                "projects": {
                    str(alias_parent): {"enabled": True, "agy_project": "shallow-alias"},
                    str(secret_dir): {"enabled": False, "agy_project": "deep-canonical"},
                },
            }),
            encoding="utf-8",
        )
        c_al, b_al = _resolve_both(alias_parent / "secret", cfg_alias)
        for res in (c_al, b_al):
          self.assertFalse(res.enabled)
          self.assertEqual(res.agy_project, "deep-canonical")

        # (c) Equal canonical targets fail closed from either access path.
        cfg_tie = self.root / "tie_rank.json"
        cfg_tie.write_text(
            json.dumps({
                "defaults": {"gcp_project": "demo-gcp", "dataset": "ds"},
                "projects": {
                    str(secret_dir): {"enabled": True, "agy_project": "canonical-rule"},
                    str(short_link): {"enabled": False, "agy_project": "symlink-rule"},
                },
            }),
            encoding="utf-8",
        )
        c_s, b_s = _resolve_both(short_link, cfg_tie)
        for res in (c_s, b_s):
          self.assertFalse(res.enabled)
          self.assertEqual(res.agy_project, "symlink-rule")
        c_d, b_d = _resolve_both(secret_dir, cfg_tie)
        for res in (c_d, b_d):
          self.assertFalse(res.enabled)
          self.assertEqual(res.agy_project, "symlink-rule")

    # (d) Windows case-mixed canonical rank parity using ntpath (no symlink privilege needed).
    parent_win = r"C:\Users\Alice\Very_Long_Canonical_Org"
    child_win_real = r"c:\users\alice\very_long_canonical_org\secret"
    short_win_link = r"C:\s"
    real_map = {
        short_win_link: child_win_real,
        parent_win: parent_win,
        child_win_real: child_win_real,
    }
    cfg_win = self.root / "win_rank.json"
    cfg_win.write_text(
        json.dumps({
            "defaults": {"gcp_project": "demo-gcp", "dataset": "ds"},
            "projects": {
                parent_win: {"enabled": True, "agy_project": "win-parent"},
                short_win_link: {"enabled": False, "agy_project": "win-child"},
            },
        }),
        encoding="utf-8",
    )
    with (
        mock.patch.object(config.os, "path", ntpath),
        mock.patch.object(bqaa_agy.os, "path", ntpath),
        mock.patch.object(ntpath, "abspath", side_effect=lambda p: p),
        mock.patch.object(ntpath, "realpath", side_effect=lambda p: real_map.get(p, p)),
        mock.patch.object(config, "_workspace_candidate_present", return_value=False),
        mock.patch.object(bqaa_agy, "_workspace_candidate_present", return_value=False),
        mock.patch.object(
            bqaa_agy,
            "_import_sibling",
            side_effect=lambda n: None if n == "config" else orig_import(n),
        ),
    ):
      c_win = config.resolve_config(
          workspace_paths=[short_win_link],
          env=self.base_env,
          config_path=str(cfg_win),
      )
      b_win = bqaa_agy._resolve_config(
          Path(short_win_link), config_path=cfg_win, env=self.base_env
      )
    for res in (c_win, b_win):
      self.assertFalse(res.enabled)
      self.assertEqual(res.agy_project, "win-child")

    # (e) Windows junction to a shallower drive (C:\Users\Alice\work\client -> D:\client):
    #     explicit child rule MUST beat lexical-only parent rule in both resolvers.
    junc_parent = r"C:\Users\Alice\work"
    junc_child = r"C:\Users\Alice\work\client"
    junc_sub = r"C:\Users\Alice\work\client\sub"
    junc_target = r"D:\client"
    junc_target_sub = r"D:\client\sub"
    junc_map = {
        junc_parent: junc_parent,
        junc_child: junc_target,
        junc_sub: junc_target_sub,
        junc_target: junc_target,
        junc_target_sub: junc_target_sub,
    }
    cfg_junc = self.root / "win_junc_rank.json"
    cfg_junc.write_text(
        json.dumps({
            "defaults": {"gcp_project": "demo-gcp", "dataset": "ds"},
            "projects": {
                junc_parent: {"enabled": True, "agy_project": "junc-parent"},
                junc_child: {
                    "enabled": False,
                    "privacy_mode": "metadata_only",
                    "dry_run": True,
                    "agy_project": "junc-child",
                },
            },
        }),
        encoding="utf-8",
    )
    with (
        mock.patch.object(config.os, "path", ntpath),
        mock.patch.object(bqaa_agy.os, "path", ntpath),
        mock.patch.object(ntpath, "abspath", side_effect=lambda p: p),
        mock.patch.object(ntpath, "realpath", side_effect=lambda p: junc_map.get(p, p)),
        mock.patch.object(config, "_workspace_candidate_present", return_value=False),
        mock.patch.object(bqaa_agy, "_workspace_candidate_present", return_value=False),
        mock.patch.object(
            bqaa_agy,
            "_import_sibling",
            side_effect=lambda n: None if n == "config" else orig_import(n),
        ),
    ):
      for open_ws in (junc_child, junc_sub, junc_target):
        with self.subTest(win_junc_open=open_ws):
          c_j = config.resolve_config(
              workspace_paths=[open_ws],
              env=self.base_env,
              config_path=str(cfg_junc),
          )
          b_j = bqaa_agy._resolve_config(
              Path(open_ws), config_path=cfg_junc, env=self.base_env
          )
          for res in (c_j, b_j):
            self.assertFalse(res.enabled)
            self.assertEqual(res.privacy_mode, "metadata_only")
            self.assertTrue(res.dry_run)
            self.assertEqual(res.agy_project, "junc-child")

    # (f) POSIX symlinked workspace pointing to a shallower directory, equal-depth
    #     short vs long target names, dangling symlink child, and disjoint-space conflicts.
    if hasattr(os, "symlink"):
      work_parent = self.root / "deep" / "home" / "u" / "work"
      work_parent.mkdir(parents=True)
      shallow_data = self.root / "d"
      shallow_client = shallow_data / "c"
      (shallow_client / "sub").mkdir(parents=True)
      client_link = work_parent / "client"
      try:
        os.symlink(shallow_client, client_link, target_is_directory=True)
      except OSError as exc:
        if os.name != "nt" or getattr(exc, "winerror", None) != 1314:
          raise
        client_link = None  # type: ignore[assignment]

      if client_link is not None:
        # S3: parent enabled vs symlinked child disabled / metadata_only / dry_run=True.
        cfg_s3 = self.root / "s3_rank.json"
        cfg_s3.write_text(
            json.dumps({
                "defaults": {"gcp_project": "demo-gcp", "dataset": "ds"},
                "projects": {
                    str(work_parent): {"enabled": True, "agy_project": "work-parent"},
                    str(client_link): {
                        "enabled": False,
                        "privacy_mode": "metadata_only",
                        "dry_run": True,
                        "agy_project": "client-child",
                    },
                },
            }),
            encoding="utf-8",
        )
        for label, open_ws in (
            ("s3_link", client_link),
            ("s3_link_sub", client_link / "sub"),
            ("s3_canonical", shallow_client),
        ):
          with self.subTest(case=label):
            for res in _resolve_both(open_ws, cfg_s3):
              self.assertFalse(res.enabled)
              self.assertEqual(res.privacy_mode, "metadata_only")
              self.assertTrue(res.dry_run)
              self.assertEqual(res.agy_project, "client-child")

        # S3 reverse: parent disabled vs explicit child opt-in enabled.
        cfg_s3_rev = self.root / "s3_rev_rank.json"
        cfg_s3_rev.write_text(
            json.dumps({
                "defaults": {"gcp_project": "demo-gcp", "dataset": "ds"},
                "projects": {
                    str(work_parent): {"enabled": False, "agy_project": "work-parent"},
                    str(client_link): {"enabled": True, "agy_project": "client-optin"},
                },
            }),
            encoding="utf-8",
        )
        for res in _resolve_both(client_link, cfg_s3_rev):
          self.assertTrue(res.enabled)
          self.assertEqual(res.agy_project, "client-optin")

        # S3L: equal-depth short vs long target directory names must both pick the child.
        short_eq = self.root / "q" / "r" / "c1"
        long_eq = self.root / "qqqqqqqqqqqq" / "rrrrrrrrrrrr" / "c2"
        short_eq.mkdir(parents=True)
        long_eq.mkdir(parents=True)
        link_short_eq = work_parent / "eq_short"
        link_long_eq = work_parent / "eq_long"
        os.symlink(short_eq, link_short_eq, target_is_directory=True)
        os.symlink(long_eq, link_long_eq, target_is_directory=True)
        cfg_eq = self.root / "s3_eq_depth.json"
        cfg_eq.write_text(
            json.dumps({
                "defaults": {"gcp_project": "demo-gcp", "dataset": "ds"},
                "projects": {
                    str(work_parent): {"enabled": True, "agy_project": "work-parent"},
                    str(link_short_eq): {"enabled": False, "agy_project": "short-child"},
                    str(link_long_eq): {"enabled": False, "agy_project": "long-child"},
                },
            }),
            encoding="utf-8",
        )
        for ws_eq, exp_agy in (
            (link_short_eq, "short-child"),
            (link_long_eq, "long-child"),
        ):
          with self.subTest(eq_depth=exp_agy):
            for res in _resolve_both(ws_eq, cfg_eq):
              self.assertFalse(res.enabled)
              self.assertEqual(res.agy_project, exp_agy)

        # Dangling symlink child rule beats parent rule.
        broken_link = work_parent / "broken_child"
        os.symlink("/nonexistent_shallow_target_xyz", broken_link)
        cfg_broken = self.root / "s3_broken.json"
        cfg_broken.write_text(
            json.dumps({
                "defaults": {"gcp_project": "demo-gcp", "dataset": "ds"},
                "projects": {
                    str(work_parent): {"enabled": True, "agy_project": "work-parent"},
                    str(broken_link): {"enabled": False, "agy_project": "broken-child"},
                },
            }),
            encoding="utf-8",
        )
        for res in _resolve_both(broken_link, cfg_broken):
          self.assertFalse(res.enabled)
          self.assertEqual(res.agy_project, "broken-child")

        # Disjoint spaces: lexical-only work_parent vs canonical-only shallow_data.
        # (1) lexical opt-out vs canonical opt-in -> fail closed (lexical opt-out wins).
        cfg_dj1 = self.root / "disjoint_lex_optout.json"
        cfg_dj1.write_text(
            json.dumps({
                "defaults": {"gcp_project": "demo-gcp", "dataset": "ds"},
                "projects": {
                    str(work_parent): {"enabled": False, "agy_project": "lex-optout"},
                    str(shallow_data): {"enabled": True, "agy_project": "real-optin"},
                },
            }),
            encoding="utf-8",
        )
        for res in _resolve_both(client_link, cfg_dj1):
          self.assertFalse(res.enabled)
          self.assertEqual(res.agy_project, "lex-optout")

        # (2) lexical opt-in vs canonical opt-out -> fail closed (canonical opt-out wins).
        cfg_dj2 = self.root / "disjoint_real_optout.json"
        cfg_dj2.write_text(
            json.dumps({
                "defaults": {"gcp_project": "demo-gcp", "dataset": "ds"},
                "projects": {
                    str(work_parent): {"enabled": True, "agy_project": "lex-optin"},
                    str(shallow_client): {"enabled": False, "agy_project": "real-optout"},
                },
            }),
            encoding="utf-8",
        )
        for res in _resolve_both(client_link, cfg_dj2):
          self.assertFalse(res.enabled)
          self.assertEqual(res.agy_project, "real-optout")

        # (3) equal restrictiveness -> deterministic canonical target tiebreak.
        cfg_dj3 = self.root / "disjoint_equal.json"
        cfg_dj3.write_text(
            json.dumps({
                "defaults": {"gcp_project": "demo-gcp", "dataset": "ds"},
                "projects": {
                    str(work_parent): {"enabled": True, "agy_project": "lex-eq"},
                    str(shallow_data): {"enabled": True, "agy_project": "real-eq"},
                },
            }),
            encoding="utf-8",
        )
        for res in _resolve_both(client_link, cfg_dj3):
          self.assertTrue(res.enabled)
          self.assertEqual(res.agy_project, "real-eq")

  def _resolve_with_both(
      self, ws: Path, cfg_path: Path, env: dict[str, str] | None = None
  ) -> tuple[Any, Any]:
    """Resolves ws with config.py and with the bqaa_agy standalone fallback."""
    import bqaa_agy  # noqa: PLC0415

    env = self.base_env if env is None else env
    orig_import = bqaa_agy._import_sibling
    c_res = config.resolve_config(
        workspace_paths=[str(ws)],
        env=env,
        config_path=str(cfg_path),
    )
    with mock.patch.object(
        bqaa_agy,
        "_import_sibling",
        side_effect=lambda n: None if n == "config" else orig_import(n),
    ):
      b_res = bqaa_agy._resolve_config(ws, config_path=cfg_path, env=env)
    return c_res, b_res

  def _write_project_rules(
      self, name: str, rules: list[tuple[str, dict[str, Any]]]
  ) -> Path:
    """Writes a global config whose projects map keeps the given key order."""
    cfg_path = self.root / name
    cfg_path.write_text(
        json.dumps({
            "defaults": {"gcp_project": "demo-gcp", "dataset": "ds"},
            "projects": dict(rules),
        }),
        encoding="utf-8",
    )
    return cfg_path

  def _symlink_dir_or_skip(self, target: Path, link: Path) -> None:
    try:
      os.symlink(target, link, target_is_directory=True)
    except OSError as exc:
      if os.name != "nt" or getattr(exc, "winerror", None) != 1314:
        raise
      self.skipTest(f"symlink privilege unavailable: {exc}")

  def test_equivalent_project_keys_fail_closed_in_any_key_order(self) -> None:
    """Keys naming the same directory tie on specificity, so the stricter rule wins."""
    proj = self.home / "proj"
    proj.mkdir()
    scenarios = (
        # An enabling alias never overrides an opt-out of the same directory.
        (
            "optout",
            {"enabled": True, "agy_project": "alias-rule"},
            {"enabled": False, "agy_project": "abs-rule"},
            {"enabled": False, "dry_run": False, "privacy_mode": "full", "agy_project": "abs-rule"},
        ),
        # A dry-run or metadata_only alias beats an equally enabled rule.
        (
            "dry_run",
            {"enabled": True, "dry_run": True, "agy_project": "alias-rule"},
            {"enabled": True, "agy_project": "abs-rule"},
            {"enabled": True, "dry_run": True, "privacy_mode": "full", "agy_project": "alias-rule"},
        ),
        (
            "privacy",
            {"enabled": True, "privacy_mode": "metadata_only", "agy_project": "alias-rule"},
            {"enabled": True, "agy_project": "abs-rule"},
            {
                "enabled": True,
                "dry_run": False,
                "privacy_mode": "metadata_only",
                "agy_project": "alias-rule",
            },
        ),
        # Equally strict rules prefer the normalized spelling, never insertion order.
        (
            "tie",
            {"enabled": True, "agy_project": "alias-rule"},
            {"enabled": True, "agy_project": "abs-rule"},
            {"enabled": True, "dry_run": False, "privacy_mode": "full", "agy_project": "abs-rule"},
        ),
    )
    aliases = (
        "~/proj",
        "~/proj/",
        str(proj) + os.sep,
        os.path.join(str(self.home), ".", "proj"),
    )
    for alias in aliases:
      for label, alias_rule, abs_rule, expected in scenarios:
        rules = [(alias, alias_rule), (str(proj), abs_rule)]
        for order, ordered in (("alias_first", rules), ("abs_first", rules[::-1])):
          with self.subTest(alias=alias, case=label, order=order):
            cfg_path = self._write_project_rules("equivalent_keys.json", ordered)
            for res in self._resolve_with_both(proj, cfg_path):
              got = {key: getattr(res, key) for key in expected}
              self.assertEqual(got, expected)

    # Two other spellings that tie on everything resolve the same way in either order.
    spellings = [
        ("~/proj", {"enabled": True, "agy_project": "tilde-rule"}),
        (str(proj) + os.sep, {"enabled": True, "agy_project": "slash-rule"}),
    ]
    winners = set()
    for ordered in (spellings, spellings[::-1]):
      cfg_path = self._write_project_rules("full_tie.json", ordered)
      for res in self._resolve_with_both(proj, cfg_path):
        winners.add(res.agy_project)
    self.assertEqual(len(winners), 1, winners)

  def test_symlink_alias_rules_fail_closed_from_every_access_path(self) -> None:
    """A symlink alias and its canonical target tie, so an opt-out always wins."""
    canonical = self.root / "a" / "b"
    (canonical / "child").mkdir(parents=True)
    long_link = self.root / "var" / "links" / "longer" / "path" / "s"
    long_link.parent.mkdir(parents=True)
    self._symlink_dir_or_skip(canonical, long_link)
    other_link = self.root / "t"
    self._symlink_dir_or_skip(canonical, other_link)
    access_paths = (
        ("canonical", canonical),
        ("long_link", long_link),
        ("other_link", other_link),
    )
    for label, canonical_rule, link_rule, expect_agy in (
        # Canonical opt-out vs a longer, unrelated symlink alias that opts in.
        (
            "canonical_optout",
            {"enabled": False, "agy_project": "canonical-rule"},
            {"enabled": True, "agy_project": "link-rule"},
            "canonical-rule",
        ),
        # Symlink alias opt-out vs a canonical opt-in.
        (
            "link_optout",
            {"enabled": True, "agy_project": "canonical-rule"},
            {"enabled": False, "agy_project": "link-rule"},
            "link-rule",
        ),
    ):
      rules = [(str(canonical), canonical_rule), (str(long_link), link_rule)]
      for order, ordered in (("canonical_first", rules), ("link_first", rules[::-1])):
        cfg_path = self._write_project_rules(f"alias_{label}_{order}.json", ordered)
        for via, open_ws in access_paths:
          with self.subTest(case=label, order=order, via=via):
            for res in self._resolve_with_both(open_ws, cfg_path):
              self.assertFalse(res.enabled)
              self.assertEqual(res.agy_project, expect_agy)

    # A deeper explicit child rule still overrides the opted-out parent and its alias.
    cfg_child = self._write_project_rules(
        "alias_child_optin.json",
        [
            (str(canonical), {"enabled": False, "agy_project": "canonical-rule"}),
            (str(long_link), {"enabled": True, "agy_project": "link-rule"}),
            (str(canonical / "child"), {"enabled": True, "agy_project": "child-rule"}),
        ],
    )
    for via, open_ws in access_paths:
      with self.subTest(case="child_optin", via=via):
        for res in self._resolve_with_both(open_ws / "child", cfg_child):
          self.assertTrue(res.enabled)
          self.assertEqual(res.agy_project, "child-rule")

  def test_select_project_rule_branches_in_both_resolvers(self) -> None:
    """Covers each cross-space branch of the shared project rule selector."""
    import bqaa_agy  # noqa: PLC0415

    def rule(name: str, *, enabled: bool, direct: bool, real: bool) -> tuple[Any, ...]:
      return (name, name, {"enabled": enabled}, direct, real)

    cases = (
        # best_lex also matched canonically: canonical specificity decides.
        (
            "canonical_space",
            rule("real", enabled=False, direct=True, real=True),
            rule("lex", enabled=True, direct=True, real=True),
            "real",
        ),
        # best_real also matched lexically: lexical specificity decides, even when
        # the canonical winner is the more restrictive rule.
        (
            "lexical_space",
            rule("real", enabled=False, direct=True, real=True),
            rule("lex", enabled=True, direct=True, real=False),
            "lex",
        ),
        # Disjoint spaces: the more restrictive rule wins...
        (
            "disjoint_strict",
            rule("real", enabled=True, direct=False, real=True),
            rule("lex", enabled=False, direct=True, real=False),
            "lex",
        ),
        # ...and equally restrictive rules pick the canonical one.
        (
            "disjoint_equal",
            rule("real", enabled=True, direct=False, real=True),
            rule("lex", enabled=True, direct=True, real=False),
            "real",
        ),
    )
    for module in (config, bqaa_agy):
      for label, best_real, best_lex, expected in cases:
        with self.subTest(module=module.__name__, case=label):
          self.assertEqual(module._select_project_rule(best_real, best_lex)[0], expected)

  def test_lexical_only_child_rule_beats_parent_matched_in_both_spaces(self) -> None:
    """A deeper rule matched only lexically outranks a parent matched in both spaces."""
    base = self.root / "lexroot"
    deep = base / "p" / "l"
    deep.mkdir(parents=True)
    (base / "elsewhere" / "w").mkdir(parents=True)
    hop = deep / "s"
    self._symlink_dir_or_skip(base / "elsewhere", hop)
    # The workspace is lexically under `deep`, but its realpath is only under `base`.
    cfg_path = self._write_project_rules(
        "lexical_branch.json",
        [
            (str(base), {"enabled": False, "agy_project": "parent-optout"}),
            (str(deep), {"enabled": True, "agy_project": "lexical-child"}),
        ],
    )
    for res in self._resolve_with_both(hop / "w", cfg_path):
      self.assertTrue(res.enabled)
      self.assertEqual(res.agy_project, "lexical-child")

    # Equivalent spellings of that lexical-only rule still tie and fail closed.
    rules = [
        (str(deep), {"enabled": True, "agy_project": "lexical-optin"}),
        (str(deep) + os.sep, {"enabled": False, "agy_project": "lexical-optout"}),
    ]
    for order, ordered in (("optin_first", rules), ("optout_first", rules[::-1])):
      with self.subTest(order=order):
        cfg_tie = self._write_project_rules("lexical_tie.json", ordered)
        for res in self._resolve_with_both(hop / "w", cfg_tie):
          self.assertFalse(res.enabled)
          self.assertEqual(res.agy_project, "lexical-optout")

  def test_rules_that_omit_dry_run_or_privacy_mode_rank_by_the_inherited_value(
      self,
  ) -> None:
    """An omitted dry_run or privacy_mode ranks by the defaults or environment value."""
    proj = self.home / "proj"
    proj.mkdir()
    dest = {"gcp_project": "demo-gcp", "dataset": "ds"}
    strict_defaults = {**dest, "dry_run": True, "privacy_mode": "metadata_only"}
    strict_env = {"BQAA_DRY_RUN": "true", "BQAA_PRIVACY_MODE": "metadata_only"}
    floors = (
        # (label, defaults, extra env, expected dry_run, privacy_mode, agy_project)
        ("defaults", strict_defaults, {}, (True, "metadata_only", "alias-rule")),
        ("env", dest, strict_env, (True, "metadata_only", "alias-rule")),
        ("env_dry_run", dest, {"BQAA_DRY_RUN": "true"}, (True, "full", "alias-rule")),
        (
            "defaults_privacy",
            {**dest, "privacy_mode": "metadata_only"},
            {},
            (False, "metadata_only", "alias-rule"),
        ),
        # With nothing stricter to inherit the rules tie and the normalized spelling wins.
        ("none", dest, {}, (False, "full", "abs-rule")),
    )
    loose = {"enabled": True, "dry_run": False, "privacy_mode": "full", "agy_project": "abs-rule"}
    for alias in ("~/proj", str(proj) + os.sep):
      rules = [(alias, {"enabled": True, "agy_project": "alias-rule"}), (str(proj), loose)]
      for label, defaults, extra_env, expected in floors:
        for order, ordered in (("alias_first", rules), ("abs_first", rules[::-1])):
          with self.subTest(alias=alias, floor=label, order=order):
            cfg_path = self.root / "inherited_floor.json"
            cfg_path.write_text(
                json.dumps({"defaults": defaults, "projects": dict(ordered)}),
                encoding="utf-8",
            )
            env = {**self.base_env, **extra_env}
            for res in self._resolve_with_both(proj, cfg_path, env=env):
              self.assertEqual((res.dry_run, res.privacy_mode, res.agy_project), expected)

  def test_rules_that_omit_enabled_rank_by_the_inherited_value(self) -> None:
    """A rule without a usable enabled ranks by what it resolves to, from either path."""
    canonical = self.root / "inherit" / "real-ws"
    canonical.mkdir(parents=True)
    link = self.root / "inherit-links" / "ws-link"
    link.parent.mkdir(parents=True)
    self._symlink_dir_or_skip(canonical, link)
    dest = {"gcp_project": "demo-gcp", "dataset": "ds"}
    bare = {"gcp_project": "bare-gcp", "dataset": "ds", "agy_project": "bare-rule"}
    no_project = {"dataset": "ds", "agy_project": "bare-rule"}
    trace_on = {"BQAA_TRACE_ENABLED": "true"}
    # (label, defaults, extra env, rule without enabled, whether that rule resolves enabled)
    floors = (
        ("defaults_disabled", {**dest, "enabled": False}, {}, bare, False),
        ("built_in", dest, {}, bare, False),
        ("invalid_default", {**dest, "enabled": "maybe"}, {}, bare, False),
        ("invalid_rule_value", dest, {}, {**bare, "enabled": "sometimes"}, False),
        ("defaults_enabled", {**dest, "enabled": True}, {}, bare, True),
        # BQAA_TRACE_ENABLED=true enables it once it or what it inherits sets a project,
        # even over defaults.enabled=false...
        ("trace_rule_project", {"dataset": "ds"}, trace_on, bare, True),
        ("trace_defaults_project", {**dest, "enabled": False}, trace_on, no_project, True),
        # ...but not without one.
        ("trace_no_project", {"dataset": "ds"}, trace_on, no_project, False),
        # The kill switch applies after a rule is chosen, to whichever rule wins.
        ("kill_switch", {**dest, "enabled": True}, {"BQAA_TRACE_ENABLED": "false"}, bare, True),
    )
    alias_dest = {"gcp_project": "alias-gcp", "dataset": "ds", "agy_project": "alias-rule"}
    aliases = (
        ("enabled", {"enabled": True}),
        ("dry_run", {"enabled": True, "dry_run": True}),
        ("privacy", {"enabled": True, "privacy_mode": "metadata_only"}),
    )
    keys = (str(canonical), str(link))
    cfg_path = self.root / "inherited_enabled.json"
    for label, defaults, extra_env, bare_rule, bare_enabled in floors:
      killed = extra_env.get("BQAA_TRACE_ENABLED") == "false"
      env = {**self.base_env, **extra_env}
      for shape, alias in aliases:
        for bare_key, alias_key in (keys, keys[::-1]):
          cfg_path.write_text(
              json.dumps({
                  "defaults": defaults,
                  "projects": {bare_key: bare_rule, alias_key: {**alias, **alias_dest}},
              }),
              encoding="utf-8",
          )
          for via in (canonical, link):
            # A disabled rule wins; otherwise the stricter alias does, and equally strict
            # rules fall to the key spelled like the path the workspace is opened by.
            if not bare_enabled or (shape == "enabled" and bare_key == str(via)):
              want = (bare_enabled and not killed, False, "full", "bare-rule")
            else:
              want = (
                  not killed,
                  shape == "dry_run",
                  "metadata_only" if shape == "privacy" else "full",
                  "alias-rule",
              )
            with self.subTest(floor=label, alias=shape, bare_key=bare_key, via=str(via)):
              for res in self._resolve_with_both(via, cfg_path, env=env):
                got = (res.enabled, res.dry_run, res.privacy_mode, res.agy_project)
                self.assertEqual(got, want)

  def test_rule_restrictiveness_scores_omitted_settings_against_the_floor(self) -> None:
    """Only an omitted or ignored enabled, dry_run, or privacy_mode is inherited."""
    import bqaa_agy  # noqa: PLC0415

    strict = {"base_dry_run": True, "base_privacy_mode": "metadata_only"}
    trace_on = {"trace_enabled": True}
    ws_grant = {**trace_on, "base_workspace_override": True, "workspace_gcp_project": "ws-gcp"}
    cases = (
        ({"enabled": True}, {}, (0, 0, 0)),
        ({"enabled": True}, strict, (0, 1, 1)),
        # Explicit values ignore the floor, and a malformed dry_run still fails closed.
        ({"enabled": True, "dry_run": False, "privacy_mode": "full"}, strict, (0, 0, 0)),
        # An explicit opt-out outranks every rule that only inherits a disable.
        ({"enabled": False, "dry_run": "sometimes"}, {}, (2, 1, 0)),
        ({"enabled": False}, {"base_enabled": True}, (2, 0, 0)),
        ({"enabled": "off"}, ws_grant, (2, 0, 0)),
        # A null dry_run and an unknown privacy_mode are ignored, so they inherit.
        ({"dry_run": None, "privacy_mode": "bogus"}, strict, (1, 1, 1)),
        ({"dry_run": None, "privacy_mode": "bogus"}, {**strict, "base_enabled": True}, (0, 1, 1)),
        # A missing or ignored enabled inherits base_enabled (built in: false)...
        ({}, {}, (1, 0, 0)),
        ({"enabled": "sometimes"}, {}, (1, 0, 0)),
        ({"enabled": None}, {"base_enabled": True}, (0, 0, 0)),
        # ...and BQAA_TRACE_ENABLED=true enables it once it or the floor sets a project.
        ({}, trace_on, (1, 0, 0)),
        ({}, {**trace_on, "base_gcp_project": "demo-gcp"}, (0, 0, 0)),
        ({"gcp_project": "rule-gcp"}, trace_on, (0, 0, 0)),
        ({"gcp_project": " "}, {**trace_on, "base_gcp_project": "demo-gcp"}, (1, 0, 0)),
        ({"gcp_project": 7}, {**trace_on, "base_gcp_project": "demo-gcp"}, (0, 0, 0)),
        ({"enabled": False, "gcp_project": "rule-gcp"}, trace_on, (2, 0, 0)),
        # ...or once a readable workspace config supplies one under a granted override,
        # from the rule's own valid allow_workspace_destination_override or else the floor.
        ({}, ws_grant, (0, 0, 0)),
        ({"enabled": "sometimes", "gcp_project": " "}, ws_grant, (0, 0, 0)),
        ({}, {**ws_grant, "trace_enabled": False}, (1, 0, 0)),
        ({}, {**ws_grant, "base_workspace_override": False}, (1, 0, 0)),
        ({}, {**ws_grant, "workspace_gcp_project": ""}, (1, 0, 0)),
        (
            {"allow_workspace_destination_override": True},
            {**ws_grant, "base_workspace_override": False},
            (0, 0, 0),
        ),
        ({"allow_workspace_destination_override": "off"}, ws_grant, (1, 0, 0)),
        ({"allow_workspace_destination_override": "sometimes"}, ws_grant, (0, 0, 0)),
    )
    # Disjoint-space matches: the canonical rule wins a tie...
    real = ("real", "real", {"enabled": True, "dry_run": False}, False, True)
    lex = ("lex", "lex", {"enabled": True}, True, False)
    strict_real = ("real", "real", {"enabled": True, "dry_run": True}, False, True)
    bare_lex = ("lex", "lex", {"gcp_project": "lex-gcp"}, True, False)
    opt_out_real = ("real", "real", {"enabled": False}, False, True)
    strict_lex = ("lex", "lex", {"dry_run": True, "privacy_mode": "metadata_only"}, True, False)
    project_less_lex = ("lex", "lex", {}, True, False)
    for module in (config, bqaa_agy):
      for entry, floor, expected in cases:
        with self.subTest(module=module.__name__, entry=entry, floor=floor):
          self.assertEqual(module._rule_restrictiveness(entry, **floor), expected)
      with self.subTest(module=module.__name__, case="disjoint"):
        self.assertEqual(module._select_project_rule(real, lex)[0], "real")
        # ...but not when the rule that omits dry_run inherits dry_run=True.
        picked = module._select_project_rule(real, lex, base_dry_run=True)
        self.assertEqual(picked[0], "lex")
        # A rule that omits enabled and inherits enabled=false beats a stricter-looking
        # enabled rule, unless it inherits enabled=true or the trace setting enables it.
        self.assertEqual(module._select_project_rule(strict_real, bare_lex)[0], "lex")
        for floor in ({"base_enabled": True}, trace_on):
          picked = module._select_project_rule(strict_real, bare_lex, **floor)
          self.assertEqual(picked[0], "real", floor)
        # An explicit opt-out beats a stricter-looking rule that only inherits a disable,
        # and a rule the workspace config would complete ranks as enabled.
        self.assertEqual(module._select_project_rule(opt_out_real, strict_lex)[0], "real")
        self.assertEqual(module._select_project_rule(strict_real, project_less_lex)[0], "lex")
        picked = module._select_project_rule(strict_real, project_less_lex, **ws_grant)
        self.assertEqual(picked[0], "real")

  def test_disjoint_space_tiebreak_ranks_an_omitted_dry_run_by_the_inherited_value(
      self,
  ) -> None:
    """A lexical-only and a canonical-only rule tie unless one inherits dry_run=True."""
    base = self.root / "disjoint"
    (base / "elsewhere" / "w").mkdir(parents=True)
    deep = base / "p" / "l"
    deep.mkdir(parents=True)
    hop = deep / "s"
    self._symlink_dir_or_skip(base / "elsewhere", hop)
    # `deep` matches the workspace only as written and `elsewhere` only after the
    # symlink is resolved: the more restrictive rule wins, then the canonical one.
    cfg_path = self._write_project_rules(
        "disjoint_floor.json",
        [
            (str(deep), {"enabled": True, "agy_project": "lexical-rule"}),
            (
                str(base / "elsewhere"),
                {"enabled": True, "dry_run": False, "agy_project": "canonical-rule"},
            ),
        ],
    )
    for extra_env, expected in (
        ({}, (False, "canonical-rule")),
        ({"BQAA_DRY_RUN": "true"}, (True, "lexical-rule")),
    ):
      with self.subTest(env=extra_env):
        env = {**self.base_env, **extra_env}
        for res in self._resolve_with_both(hop / "w", cfg_path, env=env):
          self.assertEqual((res.dry_run, res.agy_project), expected)

  def test_disjoint_space_tiebreak_ranks_an_omitted_enabled_by_the_inherited_value(
      self,
  ) -> None:
    """A lexical-only rule that inherits enabled=false beats an enabling canonical-only rule."""
    base = self.root / "disjoint-enabled"
    (base / "elsewhere" / "w").mkdir(parents=True)
    deep = base / "p" / "l"
    deep.mkdir(parents=True)
    hop = deep / "s"
    self._symlink_dir_or_skip(base / "elsewhere", hop)
    canonical_rule = {"enabled": True, "dry_run": True, "agy_project": "canonical-rule"}
    bare = {"agy_project": "lexical-rule"}
    dest = {"gcp_project": "demo-gcp", "dataset": "ds"}
    trace_on = {"BQAA_TRACE_ENABLED": "true"}
    lexical_wins = (False, False, "lexical-rule")
    canonical_wins = (True, True, "canonical-rule")
    # (defaults, extra env, lexical-only rule, (enabled, dry_run, agy_project))
    cases = (
        (dest, {}, bare, lexical_wins),
        ({**dest, "enabled": False}, {}, bare, lexical_wins),
        ({**dest, "enabled": True}, {}, bare, canonical_wins),
        (dest, trace_on, bare, canonical_wins),
        # BQAA_TRACE_ENABLED=true does not enable a rule that clears the project.
        (dest, trace_on, {**bare, "gcp_project": " "}, lexical_wins),
    )
    cfg_path = self.root / "disjoint_enabled.json"
    for defaults, extra_env, lexical_rule, expected in cases:
      cfg_path.write_text(
          json.dumps({
              "defaults": defaults,
              "projects": {str(deep): lexical_rule, str(base / "elsewhere"): canonical_rule},
          }),
          encoding="utf-8",
      )
      with self.subTest(defaults=defaults, env=extra_env, lexical=lexical_rule):
        env = {**self.base_env, **extra_env}
        for res in self._resolve_with_both(hop / "w", cfg_path, env=env):
          self.assertEqual((res.enabled, res.dry_run, res.agy_project), expected)

  def test_disjoint_space_tiebreak_ranks_a_rule_the_workspace_would_complete_as_enabled(
      self,
  ) -> None:
    """A lexical-only rule the workspace project would enable loses to a stricter one."""
    base = self.root / "disjoint-workspace"
    (base / "elsewhere" / "w").mkdir(parents=True)
    deep = base / "p" / "l"
    deep.mkdir(parents=True)
    hop = deep / "s"
    self._symlink_dir_or_skip(base / "elsewhere", hop)
    (base / "elsewhere" / "w" / ".bqaa.json").write_text(
        json.dumps({"gcp_project": "ws-proj"}), encoding="utf-8"
    )
    canonical_rule = {"enabled": True, "dry_run": True, "agy_project": "canonical-rule"}
    bare = {"agy_project": "lexical-rule"}
    lexical_wins = (False, False, "", "lexical-rule")
    # (top-level grant, lexical-only rule, (enabled, dry_run, gcp_project, agy_project))
    cases = (
        (True, bare, (True, True, "ws-proj", "canonical-rule")),
        # The lexical rule's own grant completes it; the canonical rule does not share it.
        (
            False,
            {**bare, "allow_workspace_destination_override": True},
            (True, True, "", "canonical-rule"),
        ),
        (False, bare, lexical_wins),
        (True, {**bare, "allow_workspace_destination_override": False}, lexical_wins),
    )
    env = {**self.base_env, "BQAA_TRACE_ENABLED": "true"}
    cfg_path = self.root / "disjoint_workspace.json"
    for grant, lexical_rule, expected in cases:
      cfg_path.write_text(
          json.dumps({
              "allow_workspace_destination_override": grant,
              "defaults": {"dataset": "ds"},
              "projects": {str(deep): lexical_rule, str(base / "elsewhere"): canonical_rule},
          }),
          encoding="utf-8",
      )
      with self.subTest(grant=grant, lexical=lexical_rule):
        for res in self._resolve_with_both(hop / "w", cfg_path, env=env):
          got = (res.enabled, res.dry_run, res.gcp_project, res.agy_project)
          self.assertEqual(got, expected)

  def test_a_rule_the_workspace_destination_enables_never_outranks_a_stricter_one(
      self,
  ) -> None:
    """A rule the workspace project would enable ranks as enabled, never as disabled."""
    proj = self.home / "proj"
    proj.mkdir()
    (proj / ".bqaa.json").write_text(json.dumps({"gcp_project": "ws-proj"}), encoding="utf-8")
    env = {**self.base_env, "BQAA_TRACE_ENABLED": "true"}
    allow = {"allow_workspace_destination_override": True}
    alias_dest = {"gcp_project": "alias-proj", "dataset": "ds"}
    # (label, guarded rule, rule that leaves enabled out, (enabled, dry_run, privacy_mode))
    cases = (
        ("opt_out_vs_bare", {"enabled": False}, {}, (False, False, "full")),
        (
            "opt_out_vs_privacy",
            {"enabled": False},
            {"privacy_mode": "metadata_only"},
            (False, False, "full"),
        ),
        ("opt_out_vs_dry_run", {"enabled": False}, {"dry_run": True}, (False, False, "full")),
        (
            "dry_run_alias",
            {"enabled": True, "dry_run": True, **alias_dest},
            {},
            (True, True, "full"),
        ),
        (
            "privacy_alias",
            {"enabled": True, "privacy_mode": "metadata_only", **alias_dest},
            {},
            (True, False, "metadata_only"),
        ),
    )
    keys = ("~/proj", str(proj))
    cfg_path = self.root / "workspace_completion.json"
    # The override is granted at the top level, in defaults, or by the completed rule.
    for where in ("top", "defaults", "rule"):
      top = dict(allow) if where == "top" else {}
      defaults = {"dataset": "ds", **(allow if where == "defaults" else {})}
      for label, guarded, completed, want in cases:
        guarded_rule = {**guarded, "agy_project": "guarded-rule"}
        completed_rule = {**completed, "agy_project": "completed-rule"}
        if where == "rule":
          completed_rule.update(allow)
        # The workspace project replaces the guarded rule's only under a grant it gets.
        want_project = guarded.get("gcp_project", "") if where == "rule" else "ws-proj"
        for guarded_key, completed_key in (keys, keys[::-1]):
          rules = [(guarded_key, guarded_rule), (completed_key, completed_rule)]
          for order, ordered in (("guarded_first", rules), ("completed_first", rules[::-1])):
            cfg_path.write_text(
                json.dumps({**top, "defaults": defaults, "projects": dict(ordered)}),
                encoding="utf-8",
            )
            with self.subTest(allow=where, case=label, guarded=guarded_key, order=order):
              for res in self._resolve_with_both(proj, cfg_path, env=env):
                got = (res.enabled, res.dry_run, res.privacy_mode, res.gcp_project)
                self.assertEqual(got, (*want, want_project))
                self.assertEqual(res.agy_project, "guarded-rule")

  def test_a_rule_level_workspace_override_decides_whether_the_workspace_completes_it(
      self,
  ) -> None:
    """A rule's valid allow_workspace_destination_override replaces the inherited one."""
    proj = self.home / "proj"
    proj.mkdir()
    (proj / ".bqaa.json").write_text(json.dumps({"gcp_project": "ws-proj"}), encoding="utf-8")
    env = {**self.base_env, "BQAA_TRACE_ENABLED": "true"}
    stricter = {
        "enabled": True,
        "dry_run": True,
        "gcp_project": "alias-proj",
        "dataset": "ds",
        "agy_project": "stricter-rule",
    }
    # (inherited grant, the rule's own value, whether the workspace completes the rule)
    cases = (
        (True, False, False),
        (True, "off", False),
        (True, "sometimes", True),
        (True, None, True),
        (False, "sometimes", False),
        (False, True, True),
        (False, "on", True),
    )
    keys = ("~/proj", str(proj))
    cfg_path = self.root / "rule_override.json"
    for inherited, own, completes in cases:
      bare = {"agy_project": "bare-rule", "allow_workspace_destination_override": own}
      for bare_key, stricter_key in (keys, keys[::-1]):
        cfg_path.write_text(
            json.dumps({
                "allow_workspace_destination_override": inherited,
                "defaults": {"dataset": "ds"},
                "projects": {bare_key: bare, stricter_key: stricter},
            }),
            encoding="utf-8",
        )
        # A completed rule is enabled, so the stricter alias outranks it; one the
        # workspace cannot complete stays disabled and outranks the alias.
        want = (True, True, "stricter-rule") if completes else (False, False, "bare-rule")
        with self.subTest(inherited=inherited, own=own, bare_key=bare_key):
          for res in self._resolve_with_both(proj, cfg_path, env=env):
            self.assertEqual((res.enabled, res.dry_run, res.agy_project), want)

  def test_an_unusable_workspace_config_never_completes_a_rule(self) -> None:
    """A refused, unreadable, or project-less workspace file never ranks a rule as enabled."""
    env = {**self.base_env, "BQAA_TRACE_ENABLED": "true"}
    stricter = {
        "enabled": True,
        "dry_run": True,
        "gcp_project": "alias-proj",
        "dataset": "ds",
        "agy_project": "stricter-rule",
    }
    outside = self.root / "outside.json"
    valid = json.dumps({"gcp_project": "ws-proj"})
    outside.write_text(valid, encoding="utf-8")
    # (label, {relative path: text, None for a directory, or a Path to link to}, fails closed)
    variants: tuple[tuple[str, dict[str, Any], bool], ...] = (
        ("malformed", {".bqaa.json": '{"gcp_project": "ws-proj"'}, True),
        ("non_object", {".bqaa.json": '["ws-proj"]'}, True),
        ("directory", {".bqaa.json": None}, True),
        ("symlink", {".bqaa.json": outside}, True),
        ("first_candidate_refused", {".agents/bqaa.json": "{", ".bqaa.json": valid}, True),
        (
            "first_candidate_without_project",
            {".agents/bqaa.json": "{}", ".bqaa.json": valid},
            False,
        ),
        ("blank_project", {".bqaa.json": json.dumps({"gcp_project": " "})}, False),
        ("non_string_project", {".bqaa.json": json.dumps({"gcp_project": 7})}, False),
    )
    for label, files, fails_closed in variants:
      with self.subTest(variant=label):
        proj = self.home / f"proj-{label}"
        proj.mkdir()
        for rel, content in files.items():
          path = proj / rel
          path.parent.mkdir(parents=True, exist_ok=True)
          if content is None:
            path.mkdir()
          elif isinstance(content, Path):
            try:
              os.symlink(content, path)
            except OSError as exc:
              if os.name != "nt" or getattr(exc, "winerror", None) != 1314:
                raise
              self.skipTest(f"symlink privilege unavailable: {exc}")
          else:
            path.write_text(content, encoding="utf-8")
        cfg_path = self.root / f"unusable-{label}.json"
        cfg_path.write_text(
            json.dumps({
                "allow_workspace_destination_override": True,
                "defaults": {"dataset": "ds"},
                "projects": {
                    f"~/proj-{label}": stricter,
                    str(proj): {"agy_project": "bare-rule"},
                },
            }),
            encoding="utf-8",
        )
        # Without a usable workspace project the bare rule stays disabled and wins.
        if fails_closed:
          want = (False, True, "metadata_only", "bare-rule")
        else:
          want = (False, False, "full", "bare-rule")
        for res in self._resolve_with_both(proj, cfg_path, env=env):
          self.assertEqual((res.enabled, res.dry_run, res.privacy_mode, res.agy_project), want)

  def test_project_key_with_an_unknown_tilde_user_is_skipped(self) -> None:
    """A `~user` key that cannot be expanded names no directory, so it never matches."""
    import state  # noqa: PLC0415

    proj = self.home / "proj"
    proj.mkdir()
    cfg_path = self._write_project_rules(
        "unknown_user.json",
        [
            ("~bqaa-no-such-user/other", {"enabled": True}),
            (str(proj), {"enabled": True, "agy_project": "abs-rule"}),
        ],
    )
    for res in self._resolve_with_both(proj, cfg_path):
      self.assertEqual((res.enabled, res.agy_project), (True, "abs-rule"))
    # The sweep that re-reads the rules for saved workspace roots skips it too.
    matched, _ = state._matching_global_project_roots(
        {state.path_hash(str(proj))},
        global_cfg=json.loads(cfg_path.read_text(encoding="utf-8")),
        env=self.base_env,
        config_mod=config,
    )
    self.assertEqual(matched, [os.path.normpath(os.path.realpath(str(proj)))])

  def test_windows_tilde_user_expands_only_for_the_current_user(self) -> None:
    """On Windows `~name` expands only for USERNAME or USER, compared case-insensitively."""
    import bqaa_agy  # noqa: PLC0415

    try:
      import pwd  # noqa: PLC0415

      # An account that exists here, so only the Windows rule can refuse it.
      other = pwd.getpwuid(0).pw_name
    except (ImportError, KeyError):
      other = "otheruser"
    profile = "C:\\Users\\runneradmin"
    win_env = {"USERPROFILE": profile, "USERNAME": "runneradmin"}
    orig_import = bqaa_agy._import_sibling

    def without_config(fn: Any, *args: Any, **kwargs: Any) -> Any:
      with mock.patch.object(
          bqaa_agy,
          "_import_sibling",
          side_effect=lambda n: None if n == "config" else orig_import(n),
      ):
        return fn(*args, **kwargs)

    def with_config(fn: Any, *args: Any, **kwargs: Any) -> Any:
      return fn(*args, **kwargs)

    expanders = (
        ("config", config._expand_path),
        ("bqaa_agy", lambda raw, env: Path(bqaa_agy._expand_user_path(raw, env))),
        (
            "fallback",
            lambda raw, env: Path(without_config(bqaa_agy._expand_user_path, raw, env)),
        ),
    )
    refused = "only the current user's home directory is known"
    with mock.patch.object(config, "_IS_WINDOWS", True, create=True):
      with mock.patch.object(bqaa_agy, "_IS_WINDOWS", True, create=True):
        for label, expand in expanders:
          with self.subTest(resolver=label):
            for raw in (f"~{other}", f"~{other}/x", f"~{other}\\x"):
              with self.assertRaisesRegex(ValueError, refused):
                expand(raw, win_env)
            # Without USERNAME or USER no name is known to be the current user.
            with self.assertRaisesRegex(ValueError, refused):
              expand("~runneradmin\\x", {"USERPROFILE": profile})
            self.assertEqual(expand("~RunnerAdmin\\x", win_env), Path(profile) / "x")
            self.assertEqual(expand("~runneradmin", win_env), Path(profile))
            dev_home = "C:\\Users\\dev"
            dev_env = {"USERPROFILE": dev_home, "USER": "Dev"}
            self.assertEqual(expand("~dev/notes", dev_env), Path(dev_home) / "notes")
        for label, call in (("bqaa_agy", with_config), ("fallback", without_config)):
          with self.subTest(resolver=label, surface="config path"):
            with self.assertRaisesRegex(ValueError, "Invalid --config path"):
              call(bqaa_agy._global_config_path, f"~{other}/bqaa.json", env=win_env)
            env_path = {**win_env, "BQAA_CONFIG_PATH": f"~{other}/bqaa.json"}
            with self.assertRaisesRegex(ValueError, "Invalid BQAA_CONFIG_PATH path"):
              call(bqaa_agy._global_config_path, env=env_path)
            self.assertEqual(
                call(bqaa_agy._global_config_path, "~RunnerAdmin/bqaa.json", env=win_env),
                Path(profile) / "bqaa.json",
            )

  def test_malformed_dry_run_fails_closed_across_all_layers_and_slash_only_http_endpoint(
      self,
  ) -> None:
    """Unrecognized dry_run fails closed with warning; slash-only http_endpoint is ignored."""
    import bqaa_agy  # noqa: PLC0415

    orig_import = bqaa_agy._import_sibling
    ws = self.root / "work" / "repo-dry-run-fail-closed"
    ws.mkdir(parents=True)
    missing_cfg = self.root / "no_such_global.json"

    def _resolve_both(
        workspace: Path, *, cfg_path: Path, env: dict[str, str]
    ) -> tuple[Any, Any]:
      c_res = config.resolve_config(
          workspace_paths=[str(workspace)],
          env=env,
          config_path=str(cfg_path),
      )
      with mock.patch.object(
          bqaa_agy,
          "_import_sibling",
          side_effect=lambda n: None if n == "config" else orig_import(n),
      ):
        b_res = bqaa_agy._resolve_config(workspace, config_path=cfg_path, env=env)
      return c_res, b_res

    bad_values: list[Any] = [
        "enabled",
        123,
        0,
        ["yes"],
        {"on": True},
        "\x1b[31msecret_val_999\x1b[0m",
    ]

    # 1. Global defaults layer.
    for bad in bad_values:
      with self.subTest(layer="global_defaults", bad=bad):
        cfg_g = self.root / "dry_global.json"
        cfg_g.write_text(
            json.dumps({
                "defaults": {
                    "enabled": True,
                    "gcp_project": "p",
                    "dataset": "d",
                    "dry_run": bad,
                }
            }),
            encoding="utf-8",
        )
        for res in _resolve_both(ws, cfg_path=cfg_g, env=self.base_env):
          self.assertTrue(res.dry_run)
          self.assertTrue(
              any("dry_run" in w and "global:defaults" in w for w in res.warnings),
              res.warnings,
          )
          self.assertFalse(any("secret_val_999" in w or "\x1b" in w for w in res.warnings))

    # 2. Environment variable BQAA_DRY_RUN layer.
    for bad_env in ("enabled", "maybe", "2", "\x1b[31msecret_env_999\x1b[0m"):
      with self.subTest(layer="env", bad=bad_env):
        env_bad = dict(self.base_env, BQAA_DRY_RUN=bad_env)
        for res in _resolve_both(ws, cfg_path=missing_cfg, env=env_bad):
          self.assertTrue(res.dry_run)
          self.assertIn("env", res.source_chain)
          self.assertTrue(
              any("BQAA_DRY_RUN" in w for w in res.warnings), res.warnings
          )
          self.assertFalse(any("secret_env_999" in w or "\x1b" in w for w in res.warnings))

    # 3. Global project-rule layer.
    for bad in ("enabled", 123, ["yes"]):
      with self.subTest(layer="global_project", bad=bad):
        cfg_p = self.root / "dry_project.json"
        cfg_p.write_text(
            json.dumps({
                "defaults": {"enabled": True, "gcp_project": "p", "dataset": "d", "dry_run": False},
                "projects": {str(ws): {"dry_run": bad}},
            }),
            encoding="utf-8",
        )
        for res in _resolve_both(ws, cfg_path=cfg_p, env=self.base_env):
          self.assertTrue(res.dry_run)
          self.assertTrue(
              any("dry_run" in w and "global:project" in w for w in res.warnings),
              res.warnings,
          )

    # 4. Workspace-local layer.
    ws_loc = self.root / "work" / "repo-dry-local"
    (ws_loc / ".agents").mkdir(parents=True)
    cfg_live = self.root / "dry_live_base.json"
    cfg_live.write_text(
        json.dumps({"defaults": {"enabled": True, "gcp_project": "p", "dataset": "d", "dry_run": False}}),
        encoding="utf-8",
    )
    for bad in bad_values:
      with self.subTest(layer="workspace_local", bad=bad):
        (ws_loc / ".agents" / "bqaa.json").write_text(
            json.dumps({"dry_run": bad}), encoding="utf-8"
        )
        for res in _resolve_both(ws_loc, cfg_path=cfg_live, env=self.base_env):
          self.assertTrue(res.dry_run)
          self.assertTrue(
              any("workspace-local dry_run" in w for w in res.warnings), res.warnings
          )
          self.assertFalse(any("secret_val_999" in w or "\x1b" in w for w in res.warnings))

    # 5. Unset / null / whitespace-only dry_run stays False with no warning.
    cfg_null = self.root / "dry_null.json"
    cfg_null.write_text(
        json.dumps({"defaults": {"dry_run": None}, "projects": {str(ws): {"dry_run": "   "}}}),
        encoding="utf-8",
    )
    env_blank = dict(self.base_env, BQAA_DRY_RUN="   ")
    for res in _resolve_both(ws, cfg_path=cfg_null, env=env_blank):
      self.assertFalse(res.dry_run)
      self.assertEqual(res.warnings, [])

    # 6. Slash-only http_endpoint MUST NOT clear http_endpoint to "".
    for ep_bad in ("/", "///", "   ///   "):
      with self.subTest(http_endpoint_bad=ep_bad):
        cfg_ep = self.root / "slash_ep.json"
        cfg_ep.write_text(
            json.dumps({
                "defaults": {"http_endpoint": ep_bad},
                "projects": {str(ws): {"http_endpoint": ep_bad}},
            }),
            encoding="utf-8",
        )
        env_ep = dict(self.base_env, BQAA_HTTP_ENDPOINT=ep_bad)
        for res in _resolve_both(ws, cfg_path=cfg_ep, env=env_ep):
          self.assertEqual(res.http_endpoint, config.DEFAULT_HTTP_ENDPOINT)

    # Positive control: trailing slashes on a valid http_endpoint are stripped.
    cfg_ep_ok = self.root / "valid_ep.json"
    cfg_ep_ok.write_text(
        json.dumps({"defaults": {"http_endpoint": "https://bq.example.test///"}}),
        encoding="utf-8",
    )
    for res in _resolve_both(ws, cfg_path=cfg_ep_ok, env=self.base_env):
      self.assertEqual(res.http_endpoint, "https://bq.example.test")


if __name__ == "__main__":
  unittest.main()
