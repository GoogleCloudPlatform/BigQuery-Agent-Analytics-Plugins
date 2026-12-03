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

import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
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
    ws = self.root / "work" / "symlink-ws"
    (ws / ".agents").mkdir(parents=True)
    outside = self.root / "outside.json"
    outside.write_text(
        json.dumps({"enabled": True, "agy_project": "from-symlink"}),
        encoding="utf-8",
    )
    os.symlink(outside, ws / ".agents" / "bqaa.json")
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
        os.symlink(outside_dir, ws / rel_dir)
        cfg = config.resolve_config(
            workspace_paths=[str(ws)], env=self.base_env
        )
        self.assertFalse(cfg.enabled)
        self.assertNotEqual(cfg.agy_project, "from-symlink-dir")
        self.assertTrue(
            any(
                f"Refusing symlink config directory: {rel_dir}" in w
                for w in cfg.warnings
            ),
            f"Expected symlink config directory warning in {cfg.warnings}",
        )

    # Direct _read_json_dict(..., reject_symlink=True) without workspace_root
    # also refuses a symlink parent directory.
    ws_direct = self.root / "work" / "symdir-direct"
    ws_direct.mkdir(parents=True)
    os.symlink(outside_dir, ws_direct / ".agents")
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
    os.symlink(real_ws, link_ws)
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
        any("Refusing non-regular config file: bqaa.json" in w for w in cfg.warnings),
        f"Expected non-regular refusal warning, got: {cfg.warnings}",
    )


if __name__ == "__main__":
  unittest.main()
