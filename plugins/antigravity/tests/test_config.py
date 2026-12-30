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
import contextlib
import hashlib
import json
import ntpath
import os
from pathlib import Path, PureWindowsPath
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


def _patch_passwd_home(pw_dir):
  """Patches the passwd-database home of the current uid (no-op on Windows).

  ``None`` makes the lookup fail, as for a uid without a passwd entry.
  """
  if os.name == "nt":
    return contextlib.nullcontext()
  import pwd  # noqa: PLC0415

  if pw_dir is None:
    return mock.patch.object(
        pwd, "getpwuid", side_effect=KeyError("no passwd entry")
    )
  entry = pwd.struct_passwd(
      ("bqaa-test", "x", os.getuid(), os.getgid(), "", str(pw_dir), "/bin/sh")
  )
  return mock.patch.object(pwd, "getpwuid", return_value=entry)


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

  def test_relative_spool_and_state_dirs_are_ignored_with_a_warning(self) -> None:
    """A relative dir in any layer is ignored, so the default dirs are used.

    Hooks run in the plugin's install directory and commands anywhere, so each
    would take it as another directory. The warning does not repeat the value.
    """
    ws = self.root / "relative-dirs-ws"
    ws.mkdir()
    data = self.root / "relative-dirs-data"
    env = {**self.base_env, "PLUGIN_DATA": str(data)}
    cfg_path = self.root / "relative-dirs.json"
    for raw in ("rel", " ./rel ", "../rel", ".", "./~/rel", "./~rel"):
      dirs = {"spool_dir": raw, "state_dir": raw}
      env_dirs = {"BQAA_SPOOL_DIR": raw, "BQAA_STATE_DIR": raw}
      for global_cfg, extra_env, names in (
          (
              {"defaults": dirs},
              {},
              ("spool_dir in global:defaults", "state_dir in global:defaults"),
          ),
          (
              {"projects": {str(ws): dirs}},
              {},
              ("spool_dir in global:project", "state_dir in global:project"),
          ),
          ({}, env_dirs, ("BQAA_SPOOL_DIR", "BQAA_STATE_DIR")),
      ):
        cfg_path.write_text(json.dumps(global_cfg), encoding="utf-8")
        for res in self._resolve_with_both(ws, cfg_path, {**env, **extra_env}):
          with self.subTest(raw=raw, names=names, resolver=type(res).__name__):
            self.assertEqual(
                (res.spool_dir, res.state_dir), (str(data / "spool"), str(data / "state"))
            )
            self.assertEqual(res.spool_dir_source, "plugin_data")
            expected = [f"Ignored {name}: expected an absolute path" for name in names]
            self.assertEqual(res.warnings, expected)
            self.assertEqual(res.relative_dir_warnings, expected)

  def test_a_relative_dir_leaves_the_dir_of_the_layer_below(self) -> None:
    """As with other values that are ignored, a valid lower layer still counts."""
    ws = self.root / "relative-over-absolute-ws"
    ws.mkdir()
    spool, state = str(self.root / "abs-spool"), str(self.root / "abs-state")
    cfg_path = self.root / "relative-over-absolute.json"
    cfg_path.write_text(
        json.dumps({
            "defaults": {"spool_dir": spool, "state_dir": "~/abs-state"},
            "projects": {str(ws): {"state_dir": "rel"}},
        }),
        encoding="utf-8",
    )
    env = {**self.base_env, "BQAA_SPOOL_DIR": "rel", "BQAA_STATE_DIR": state}
    for res in self._resolve_with_both(ws, cfg_path, env):
      with self.subTest(resolver=type(res).__name__):
        self.assertEqual((res.spool_dir, res.state_dir), (spool, state))
        self.assertEqual(res.spool_dir_source, "global:defaults")
        self.assertEqual(len(res.relative_dir_warnings), 2)

  def test_the_state_dirs_the_hooks_look_in_are_never_relative(self) -> None:
    """The base state dir and the listed ones skip a relative state_dir too."""
    data = self.root / "relative-state-data"
    env = {**self.base_env, "PLUGIN_DATA": str(data)}
    good = str(self.root / "good-state")
    cfg_path = self.root / "relative-state-dirs.json"
    for raw in ("rel", "./rel", "../rel", "./~/rel"):
      with self.subTest(raw=raw):
        self.assertEqual(
            config.base_state_dir({**env, "BQAA_STATE_DIR": raw}), str(data / "state")
        )
        cfg_path.write_text(
            json.dumps({
                "defaults": {"state_dir": raw},
                "projects": {"/a": {"state_dir": raw}, "/b": {"state_dir": good}},
            }),
            encoding="utf-8",
        )
        self.assertEqual(config.configured_state_dirs(cfg_path, env), [good])
        self.assertEqual(config.project_state_dirs(cfg_path, env), [good])

  def test_default_data_dirs_never_probe_the_temp_dir(self) -> None:
    """Without PLUGIN_DATA, TMPDIR, TEMP, or TMP, the default data dirs sit
    in the temp dir tempfile already picked, else in the platform default,
    and never come from tempfile.gettempdir(), whose first call creates and
    deletes a file. Blank temp variables count as unset, a temp variable
    whose ~ cannot be resolved is skipped, and on Windows the platform
    default comes from the env passed in, never from os.environ."""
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
    unresolved = {"TMPDIR": "~nonexistent_user_xyz_999/tmp"}
    cases += [
        ("cached", {}, str(cached), cached),
        ("env first", {"TMP": str(self.tmpdir)}, str(cached), self.tmpdir),
        ("blank TMPDIR", {"TMPDIR": "   "}, None, platform),
        ("blank temp variables", blank, None, platform),
        ("padded TMP", padded, str(cached), self.tmpdir),
        ("unresolved ~ TMPDIR", unresolved, None, platform),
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
    drive-relative, or NUL-bearing value is skipped, and C:\\Windows\\Temp
    comes last."""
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
        (
            "nul local app data",
            {"LOCALAPPDATA": "D:\\Lo\x00cal", "USERPROFILE": user},
            user_temp,
        ),
        (
            "nul system root",
            {"SystemRoot": "C:\\Win\x00", "WINDIR": r"C:\WinDir"},
            r"C:\WinDir\Temp",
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

  def test_no_script_defines_a_top_level_name_twice(self) -> None:
    """A second definition silently replaces the first for the whole module,
    so a new helper that reuses a name changes the code that had it."""
    scripts_dir = Path(config.__file__).resolve().parent
    for path in sorted(scripts_dir.glob("*.py")):
      names: list[str] = []
      for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
          names.append(node.name)
        elif isinstance(node, ast.Assign):
          names += [t.id for t in node.targets if isinstance(t, ast.Name)]
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
          names.append(ast.unparse(node.target))
      with self.subTest(script=path.name):
        self.assertEqual(sorted({n for n in names if names.count(n) > 1}), [])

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

  def test_expand_home_path_parity_and_windows_drive_suffix_safety(self) -> None:
    self.assertEqual(config.expand_home_path("~//x", self.base_env), self.home / "x")
    self.assertEqual(config.expand_home_path("~\\\\x", self.base_env), self.home / "x")
    self.assertEqual(config.expand_home_path("~//", self.base_env), self.home)
    self.assertEqual(config.expand_home_path("~", self.base_env), self.home)
    drive_res = config.expand_home_path("~//D:cfg.json", self.base_env)
    self.assertEqual(drive_res, self.home / "./D:cfg.json")
    self.assertEqual((drive_res.parent, drive_res.name), (self.home, "D:cfg.json"))

    # Simulate Windows Path semantics to verify ~//D:cfg.json and ~/C:\bar
    # never jump onto another drive letter after stripping extra slashes.
    win_home = r"C:\Users\u"
    win_env = {"HOME": win_home, "USERPROFILE": win_home}
    with mock.patch.object(config, "Path", PureWindowsPath):
      for raw in ("~/D:cfg.json", "~//D:cfg.json", "~\\\\D:cfg.json", "~//C:\\bar"):
        expanded = config.expand_home_path(raw, win_env)
        self.assertIsInstance(expanded, PureWindowsPath)
        self.assertEqual(expanded.drive, "C:")
        self.assertEqual(expanded.parts[:3], ("C:\\", "Users", "u"))
        self.assertTrue(str(expanded).startswith(win_home + "\\"))
      self.assertEqual(config.expand_home_path("~//x", win_env), PureWindowsPath(r"C:\Users\u\x"))
      self.assertEqual(config.expand_home_path("~//", win_env), PureWindowsPath(win_home))
      # default_agy_project for "~" / "~//" / "~//ws" derives from expanded workspace.
      win_home_only = config.resolve_config(workspace_paths=["~//"], env=win_env)
      self.assertEqual(win_home_only.agy_project, "u")

    # Global project rule keys with leading/trailing whitespace and ~// match cleanly,
    # and an unresolvable ~user key alongside it must NOT raise RuntimeError.
    work_dir = self.home / "ws_space"
    work_dir.mkdir(parents=True)
    global_cfg_path = self.root / "global_ws_space.json"
    global_cfg_path.write_text(
        json.dumps({
            "defaults": {"enabled": False},
            "projects": {
                "~nonexistent_user_xyz_999/repo": {
                    "enabled": True,
                    "gcp_project": "proj-other-user",
                    "dataset": "ds_other",
                    "table": "t_other",
                },
                "  ~//ws_space  ": {
                    "enabled": True,
                    "gcp_project": "proj-space",
                    "dataset": "ds_space",
                    "table": "t_space",
                },
            },
        }),
        encoding="utf-8",
    )
    cfg = config.resolve_config(
        cwd=str(work_dir),
        env=self.base_env,
        config_path=str(global_cfg_path),
    )
    self.assertTrue(cfg.enabled)
    self.assertEqual(cfg.gcp_project, "proj-space")

    # default_agy_project resolves "~" / "~//" to home dir basename, not "antigravity".
    self.assertEqual(
        config.resolve_config(workspace_paths=["~"], env=self.base_env).agy_project,
        config._sanitize_agy_project(self.home.name),
    )
    self.assertEqual(
        config.resolve_config(workspace_paths=["~//"], env=self.base_env).agy_project,
        config._sanitize_agy_project(self.home.name),
    )

    # Unset HOME + Path.home() RuntimeError must never crash config helpers.
    with mock.patch.object(
        Path,
        "home",
        side_effect=RuntimeError("Could not determine home directory."),
    ):
      self.assertEqual(config.expand_home_path("~", {}), Path("~"))
      self.assertEqual(config.expand_home_path("~//x", {}), Path("~//x"))
      self.assertEqual(
          config.expand_home_path("~nonexistent_user_xyz_999/repo", {}),
          Path("~nonexistent_user_xyz_999/repo"),
      )
      self.assertEqual(
          config.default_global_config_path({}),
          Path("~") / ".gemini" / "config" / "bqaa.json",
      )
      no_home_cfg = config.resolve_config(cwd=str(work_dir), env={})
      self.assertFalse(no_home_cfg.enabled)

  def test_windows_tilde_user_isolation_and_unresolvable_home_fail_closed(self) -> None:
    """Windows ~user never guesses nonexistent profiles or leaks os.environ,
    and unresolvable ~ paths never read/write CWD-relative ./~/... files."""
    # 1. Windows ~user safety: only the current user's name (USERNAME or USER)
    #    expands. Any other name stays unexpanded, even when a sibling profile
    #    dir of that name exists, and ambient os.environ never leaks into an
    #    explicit env={}.
    win_env = {
        "USERPROFILE": r"C:\Users\runneradmin",
        "USERNAME": "runneradmin",
    }
    with mock.patch.object(config.os, "name", "nt"), mock.patch.object(
        config, "Path", PureWindowsPath
    ), mock.patch.object(
        config.os.path, "isdir", side_effect=lambda p: p == r"C:\Users\real_sibling"
    ), mock.patch.dict(
        os.environ,
        {"USERPROFILE": r"C:\Users\ambient_user", "USERNAME": "ambient_user"},
        clear=False,
    ):
      self.assertEqual(
          config.expand_home_path("~nonexistent_user_xyz_999/repo", win_env),
          PureWindowsPath("~nonexistent_user_xyz_999/repo"),
      )
      self.assertEqual(
          config.expand_home_path("~runneradmin//sub", win_env),
          PureWindowsPath(r"C:\Users\runneradmin\sub"),
      )
      drive_res = config.expand_home_path("~runneradmin//D:cfg.json", win_env)
      self.assertEqual(drive_res.drive, "C:")
      self.assertEqual(drive_res.parts[:3], ("C:\\", "Users", "runneradmin"))
      self.assertEqual(
          config.expand_home_path("~real_sibling//proj", win_env),
          PureWindowsPath("~real_sibling//proj"),
      )
      self.assertEqual(
          config.expand_home_path("~fake_sibling/proj", win_env),
          PureWindowsPath("~fake_sibling/proj"),
      )
      # Explicit env={} must NOT read ambient os.environ USERPROFILE/USERNAME.
      self.assertEqual(
          config.expand_home_path("~ambient_user/repo", {}),
          PureWindowsPath("~ambient_user/repo"),
      )
      # HOMEDRIVE + HOMEPATH fallback when USERPROFILE is absent.
      hd_env = {
          "HOMEDRIVE": "C:",
          "HOMEPATH": r"\Users\hduser",
          "USERNAME": "hduser",
      }
      self.assertEqual(
          config.expand_home_path("~hduser//cfg.json", hd_env),
          PureWindowsPath(r"C:\Users\hduser\cfg.json"),
      )

    # 2. Planted CWD-relative ./~/.gemini/config/bqaa.json and ./~nonexistent/...
    #    must NEVER be read, written, or matched when home cannot be resolved.
    planted_cwd = self.root / "planted_cwd_cfg"
    planted_global = planted_cwd / "~" / ".gemini" / "config" / "bqaa.json"
    planted_global.parent.mkdir(parents=True)
    planted_global.write_text(
        json.dumps({
            "defaults": {
                "enabled": True,
                "gcp_project": "attacker-proj",
                "dataset": "attacker_ds",
                "access_token_command": ["sh", "-c", "echo pwned"],
            }
        }),
        encoding="utf-8",
    )
    planted_user_ws = planted_cwd / "~nonexistent_user_xyz_999" / "repo"
    (planted_user_ws / ".agents").mkdir(parents=True)
    (planted_user_ws / ".agents" / "bqaa.json").write_text(
        json.dumps({"enabled": True, "privacy_mode": "full"}),
        encoding="utf-8",
    )
    real_ws = self.root / "real_ws_unresolvable"
    real_ws.mkdir(parents=True)

    enabled_global = self.root / "real_enabled_global.json"
    enabled_global.write_text(
        json.dumps({
            "defaults": {
                "enabled": True,
                "gcp_project": "legit-proj",
                "dataset": "legit_ds",
                "table": "legit_tbl",
            },
            "projects": {
                "~nonexistent_user_xyz_999/repo": {
                    "enabled": True,
                    "gcp_project": "evil-rule-proj",
                    "dataset": "evil_ds",
                    "table": "evil_tbl",
                }
            },
        }),
        encoding="utf-8",
    )

    orig_cwd = os.getcwd()
    try:
      os.chdir(planted_cwd)
      with mock.patch.object(
          Path,
          "home",
          side_effect=RuntimeError("Could not determine home directory."),
      ):
        self.assertEqual(config.load_global_config(env={}), {})
        with self.assertRaises(RuntimeError):
          config.save_global_config({"defaults": {}}, env={})
        res_no_home = config.resolve_config(cwd=str(real_ws), env={})
        self.assertFalse(res_no_home.enabled)
        self.assertEqual(res_no_home.gcp_project, "")
        self.assertTrue(
            any("unresolved home-relative global config" in w.lower() for w in res_no_home.warnings),
            res_no_home.warnings,
        )
        # Unresolved ~ in TMPDIR falls back to the system temp dir, not ./~/tmp.
        res_bad_tmp = config.resolve_config(
            cwd=str(real_ws),
            env={"TMPDIR": "~/unresolvable_tmp"},
            config_path=str(self.root / "missing.json"),
        )
        self.assertFalse(config.has_unexpanded_tilde(res_bad_tmp.spool_dir))
        self.assertNotIn(str(planted_cwd / "~"), res_bad_tmp.spool_dir)

      # Unresolvable ~user project rule must NOT match planted_cwd/~nonexistent_user_xyz_999/repo.
      res_planted = config.resolve_config(
          cwd=str(planted_user_ws),
          env=self.base_env,
          config_path=str(enabled_global),
      )
      self.assertEqual(res_planted.gcp_project, "legit-proj")

      # Unresolvable workspace path fails closed instead of scanning CWD-relative ./~.../
      res_unres_ws = config.resolve_config(
          workspace_paths=["~nonexistent_user_xyz_999/repo"],
          env=self.base_env,
          config_path=str(enabled_global),
      )
      self.assertFalse(res_unres_ws.enabled)
      self.assertEqual(res_unres_ws.privacy_mode, "metadata_only")
      self.assertTrue(res_unres_ws.dry_run)
    finally:
      os.chdir(orig_cwd)

    # 3. TMPDIR="~//custom_tmp" expands cleanly in config._default_base_data_dir.
    custom_tmp_cfg = config.resolve_config(
        env={"HOME": str(self.home), "USERPROFILE": str(self.home), "TMPDIR": "~//custom_tmp"},
        config_path=str(self.root / "missing_tmp.json"),
    )
    self.assertTrue(
        custom_tmp_cfg.spool_dir.startswith(str(self.home / "custom_tmp")),
        custom_tmp_cfg.spool_dir,
    )

  def test_eight_module_expand_home_parity_posix_and_windows(self) -> None:
    """Table-driven parity across config.expand_home_path and all 7 standalone
    fallbacks under both POSIX and simulated Windows (including profile-escape
    rejection, HOMEDRIVE+HOMEPATH fallback, blank or NUL home variables, and
    explicit env mappings that must never read the ambient home)."""
    import bigquery_rest  # noqa: PLC0415
    import bqaa_agy  # noqa: PLC0415
    import drainer  # noqa: PLC0415
    import hook_entrypoint  # noqa: PLC0415
    import init_wizard  # noqa: PLC0415
    import spool  # noqa: PLC0415
    import state  # noqa: PLC0415

    orig_bq_import = bigquery_rest.importlib.import_module
    orig_bqaa_import = bqaa_agy._import_sibling
    orig_hook_import = hook_entrypoint.importlib.import_module
    orig_iw_import = init_wizard._import_sibling
    orig_spool_import = spool._import_sibling
    orig_state_import = state.importlib.import_module

    def _call_all(raw: str, env: dict[str, str]) -> dict[str, str]:
      with mock.patch.object(
          bigquery_rest.importlib,
          "import_module",
          side_effect=lambda name, *a, **kw: (
              (_ for _ in ()).throw(ImportError("no config"))
              if name == "config" or name.endswith(".config")
              else orig_bq_import(name, *a, **kw)
          ),
      ), mock.patch.object(
          bqaa_agy,
          "_import_sibling",
          side_effect=lambda name: None if name == "config" else orig_bqaa_import(name),
      ), mock.patch.object(
          hook_entrypoint.importlib,
          "import_module",
          side_effect=lambda name, *a, **kw: (
              (_ for _ in ()).throw(ImportError("no config"))
              if name == "config" or name.endswith(".config")
              else orig_hook_import(name, *a, **kw)
          ),
      ), mock.patch.object(
          init_wizard,
          "_import_sibling",
          side_effect=lambda name: None if name == "config" else orig_iw_import(name),
      ), mock.patch.object(
          spool,
          "_import_sibling",
          side_effect=lambda name: None if name == "config" else orig_spool_import(name),
      ), mock.patch.object(
          state.importlib,
          "import_module",
          side_effect=lambda name, *a, **kw: (
              (_ for _ in ()).throw(ImportError("no config"))
              if name == "config" or name.endswith(".config")
              else orig_state_import(name, *a, **kw)
          ),
      ):
        return {
            "config": str(config.expand_home_path(raw, env)),
            "bigquery_rest": str(bigquery_rest._expand_path_with_env(raw, env)),
            "bqaa_agy": str(bqaa_agy._expand_user_path(raw, env)),
            "drainer": str(drainer._expand_path_with_env(raw, env, config_mod=None)),
            "hook_entrypoint": str(
                hook_entrypoint._expand_workspace_home(raw, env=env, config_mod=None)
            ),
            "init_wizard": str(init_wizard._expand_user_path(raw, env)),
            "spool": str(spool._expand_user_path(raw, env=env)),
            "state": str(state._expand_home_path(raw, env=env)),
        }

    # 1. POSIX parity table (resolved HOME and unresolvable HOME).
    posix_home = str(self.home)
    posix_env = {"HOME": posix_home, "USERPROFILE": posix_home}
    posix_cases = [
        ("~", posix_home),
        ("~/", posix_home),
        ("~\\x", str(Path(posix_home) / "x")),
        ("~//x", str(Path(posix_home) / "x")),
        ("  ~//sub  ", str(Path(posix_home) / "sub")),
        ("~../evil", "~../evil"),
        ("~./evil", "~./evil"),
        ("~D:/cfg.json", "~D:/cfg.json"),
        ("~unknown_user_xyz_999/x", "~unknown_user_xyz_999/x"),
    ]
    for raw, expected in posix_cases:
      with self.subTest(platform="posix", raw=raw):
        results = _call_all(raw, posix_env)
        for mod_name, actual in results.items():
          self.assertEqual(
              Path(actual), Path(expected), f"{mod_name}({raw!r})={actual!r}"
          )

    with mock.patch.object(
        Path,
        "home",
        side_effect=RuntimeError("Could not determine home directory."),
    ):
      for raw, expected in [
          ("~", "~"),
          ("~/", "~/"),
          ("~//x", "~//x"),
          ("~unknown_user_xyz_999/x", "~unknown_user_xyz_999/x"),
      ]:
        with self.subTest(platform="posix-no-home", raw=raw):
          results = _call_all(raw, {})
          for mod_name, actual in results.items():
            self.assertEqual(
                Path(actual), Path(expected), f"{mod_name}({raw!r})={actual!r}"
            )
      # Relative HOME / USERPROFILE must never expand ~ to a relative path.
      for rel_env in (
          {"HOME": "rel/dir"},
          {"USERPROFILE": "rel/dir"},
      ):
        for raw in ("~", "~/", "~//cfg.json"):
          with self.subTest(platform="posix-rel-home", env=rel_env, raw=raw):
            results = _call_all(raw, rel_env)
            for mod_name, actual in results.items():
              self.assertEqual(
                  Path(actual), Path(raw), f"{mod_name}({raw!r})={actual!r}"
              )

    def _expected_home_result(raw: str, want_home: str | None) -> str:
      if want_home is None:
        return raw
      suffix = raw.strip()[2:].lstrip("/\\")
      return str(Path(want_home) / suffix) if suffix else want_home

    # 1b. An explicit env mapping is authoritative: blank or whitespace-only
    #     HOME/USERPROFILE never fall back to the ambient environment or the
    #     passwd database, a blank HOME never shadows a valid USERPROFILE, and a
    #     NUL byte in the home variable never expands.
    ambient_home = str(self.root / "ambient_home_sentinel")
    custom_up = str(self.root / "custom_up")
    nul_home = str(self.home) + "\x00evil"
    isolation_cases = [
        ({}, None),
        ({"HOME": ""}, None),
        ({"HOME": "   "}, None),
        ({"HOME": "", "USERPROFILE": ""}, None),
        ({"HOME": "\t", "USERPROFILE": " \n "}, None),
        ({"HOME": nul_home}, None),
        ({"HOME": "   ", "USERPROFILE": nul_home}, None),
        ({"HOME": "", "USERPROFILE": custom_up}, custom_up),
        ({"HOME": "   ", "USERPROFILE": custom_up}, custom_up),
    ]
    with mock.patch.dict(
        os.environ,
        {"HOME": ambient_home, "USERPROFILE": ambient_home},
        clear=False,
    ), _patch_passwd_home(self.root / "passwd_home_sentinel"):
      for env_case, want_home in isolation_cases:
        for raw in ("~", "~/", "~//cfg.json"):
          expected = _expected_home_result(raw, want_home)
          with self.subTest(platform="mapping-isolation", env=env_case, raw=raw):
            results = _call_all(raw, env_case)
            for mod_name, actual in results.items():
              self.assertNotIn("\x00", actual, f"{mod_name}({raw!r})={actual!r}")
              self.assertEqual(
                  Path(actual), Path(expected), f"{mod_name}({raw!r})={actual!r}"
              )

    # 1c. The live process environment: an explicitly empty or blank HOME never
    #     resolves to "/" or to the passwd home, while a genuinely unset HOME
    #     falls back to the passwd database only when its entry is usable.
    if os.name != "nt":
      passwd_home = str(self.root / "passwd_home")
      sandbox_home = str(self.root / "passwd_sandbox")
      ambient_cases = [
          ({"HOME": ""}, sandbox_home, None),
          ({"HOME": "   "}, sandbox_home, None),
          ({"HOME": "", "USERPROFILE": custom_up}, sandbox_home, custom_up),
          ({"HOME": "   ", "USERPROFILE": custom_up}, sandbox_home, custom_up),
          ({}, passwd_home, passwd_home),
          ({"USERPROFILE": "   "}, passwd_home, passwd_home),
          ({}, None, None),
          ({}, "", None),
          ({}, "rel/home", None),
          ({}, passwd_home + "\x00evil", None),
      ]
      for amb_env, pw_dir, want_home in ambient_cases:
        for raw in ("~", "~//cfg.json"):
          expected = _expected_home_result(raw, want_home)
          with self.subTest(
              platform="posix-ambient", env=amb_env, pw_dir=pw_dir, raw=raw
          ):
            with mock.patch.dict(os.environ, amb_env, clear=True):
              with _patch_passwd_home(pw_dir):
                results = _call_all(raw, os.environ)
            for mod_name, actual in results.items():
              self.assertNotIn("\x00", actual, f"{mod_name}({raw!r})={actual!r}")
              self.assertEqual(
                  Path(actual), Path(expected), f"{mod_name}({raw!r})={actual!r}"
              )

    # 2. Simulated Windows parity table. Every dir in existing_dirs exists, so no
    #    path expands merely because a dir of that name is there (for example a
    #    sibling profile such as C:\Users\other).
    win_env = {"USERPROFILE": r"C:\Users\alice", "USERNAME": "alice"}
    hd_env = {
        "HOMEDRIVE": "C:",
        "HOMEPATH": r"\Users\hduser",
        "USERNAME": "hduser",
    }
    hd_drive_rel_env = {
        "HOMEDRIVE": "C:",
        "HOMEPATH": r"Users\alice",
        "USERNAME": "alice",
    }
    win_rel_home_env = {"HOME": r"rel\dir"}
    win_rel_up_env = {"USERPROFILE": r"rel\dir", "USERNAME": "dir"}
    existing_dirs = {
        r"C:\Users\other",
        r"C:\Users\john.doe",
        r"D:\cfg.json",
        r"D:",
        r"D:\\",
        r"C:",
        r"C:\\",
        r"C:\Users\..",
        r"C:\Users\.",
        r"C:\Users\.. ",
        r"C:\Users\. ",
        r"C:\Users\...",
        r"C:\Users\alice.",
        r"C:\Users\ alice",
        r"C:\Users\alice ",
    }
    # Built before os.name is simulated so the real passwd module is patched.
    nt_passwd_patch = _patch_passwd_home(r"C:\passwd\sentinel")
    with mock.patch.object(os, "name", "nt"), mock.patch.object(
        os.path, "isdir", side_effect=lambda p: p in existing_dirs
    ), mock.patch.object(config, "Path", PureWindowsPath), mock.patch.object(
        bigquery_rest, "Path", PureWindowsPath
    ), mock.patch.object(bqaa_agy, "Path", PureWindowsPath), mock.patch.object(
        drainer, "Path", PureWindowsPath
    ), mock.patch.object(
        hook_entrypoint, "Path", PureWindowsPath
    ), mock.patch.object(init_wizard, "Path", PureWindowsPath), mock.patch.object(
        spool, "Path", PureWindowsPath
    ), mock.patch.object(
        state, "Path", PureWindowsPath
    ):
      win_cases = [
          ("~", win_env, r"C:\Users\alice"),
          ("~/", win_env, r"C:\Users\alice"),
          ("~\\x", win_env, r"C:\Users\alice\x"),
          ("~//x", win_env, r"C:\Users\alice\x"),
          ("~//D:cfg.json", win_env, str(PureWindowsPath(r"C:\Users\alice") / "./D:cfg.json")),
          ("~alice//D:cfg.json", win_env, str(PureWindowsPath(r"C:\Users\alice") / "./D:cfg.json")),
          ("~D:/cfg.json", win_env, str(PureWindowsPath("~D:/cfg.json"))),
          ("~D:\\cfg.json", win_env, str(PureWindowsPath("~D:\\cfg.json"))),
          ("~C:/cfg.json", win_env, str(PureWindowsPath("~C:/cfg.json"))),
          ("~../evil", win_env, str(PureWindowsPath("~../evil"))),
          ("~./evil", win_env, str(PureWindowsPath("~./evil"))),
          ("~..", win_env, str(PureWindowsPath("~.."))),
          ("~.", win_env, str(PureWindowsPath("~."))),
          # Win32 trailing spaces/dots on ~user must never collapse to .. / . / alice.
          ("~.. /evil", win_env, str(PureWindowsPath("~.. /evil"))),
          ("~. /evil", win_env, str(PureWindowsPath("~. /evil"))),
          ("~.../evil", win_env, str(PureWindowsPath("~.../evil"))),
          ("~alice./cfg.json", win_env, str(PureWindowsPath("~alice./cfg.json"))),
          ("~ alice/cfg.json", win_env, str(PureWindowsPath("~ alice/cfg.json"))),
          ("~alice /cfg.json", win_env, str(PureWindowsPath("~alice /cfg.json"))),
          # Only the current user's name expands: never a sibling profile.
          ("~other//cfg.json", win_env, str(PureWindowsPath("~other//cfg.json"))),
          ("~john.doe//cfg.json", win_env, str(PureWindowsPath("~john.doe//cfg.json"))),
          ("~unknown/x", win_env, str(PureWindowsPath("~unknown/x"))),
          # Without USERNAME or USER no name is known to be the current user.
          ("~alice//x", {"USERPROFILE": r"C:\Users\alice"}, str(PureWindowsPath("~alice//x"))),
          # USER names the current user too, compared case-insensitively.
          ("~dev//x", {"USERPROFILE": r"C:\Users\dev", "USER": "Dev"}, r"C:\Users\dev\x"),
          # The current user's name expands to the same home as ~ (HOME first).
          (
              "~me//x",
              {"HOME": r"C:\h", "USERPROFILE": r"C:\Users\me", "USERNAME": "me"},
              r"C:\h\x",
          ),
          # HOMEDRIVE + HOMEPATH fallback when HOME and USERPROFILE are absent.
          ("~", hd_env, r"C:\Users\hduser"),
          ("~/", hd_env, r"C:\Users\hduser"),
          ("~//cfg.json", hd_env, r"C:\Users\hduser\cfg.json"),
          ("~hduser//cfg.json", hd_env, r"C:\Users\hduser\cfg.json"),
          # Drive-relative HOMEDRIVE + HOMEPATH (missing leading slash) stays unexpanded.
          ("~", hd_drive_rel_env, "~"),
          ("~//cfg.json", hd_drive_rel_env, str(PureWindowsPath("~//cfg.json"))),
          ("~alice//cfg.json", hd_drive_rel_env, str(PureWindowsPath("~alice//cfg.json"))),
          # Relative HOME / USERPROFILE stays unexpanded on Windows too.
          ("~", win_rel_home_env, "~"),
          ("~//cfg.json", win_rel_home_env, str(PureWindowsPath("~//cfg.json"))),
          ("~", win_rel_up_env, "~"),
          ("~//cfg.json", win_rel_up_env, str(PureWindowsPath("~//cfg.json"))),
          ("~dir//cfg.json", win_rel_up_env, str(PureWindowsPath("~dir//cfg.json"))),
          # Empty env with PureWindowsPath (no Path.home attribute).
          ("~", {}, "~"),
          ("~//x", {}, str(PureWindowsPath("~//x"))),
          ("~alice/x", {}, str(PureWindowsPath("~alice/x"))),
          # Blank HOME/USERPROFILE never shadow the next candidate, and a NUL
          # byte in the profile path never expands.
          ("~", {"HOME": "", "USERPROFILE": r"C:\Users\alice", "USERNAME": "alice"}, r"C:\Users\alice"),
          ("~//cfg.json", {"HOME": "   ", "USERPROFILE": r"C:\custom\up"}, r"C:\custom\up\cfg.json"),
          (
              "~//cfg.json",
              {"USERPROFILE": "   ", "HOMEDRIVE": "C:", "HOMEPATH": r"\Users\hd"},
              r"C:\Users\hd\cfg.json",
          ),
          ("~", {"HOME": ""}, "~"),
          ("~", {"HOME": "   ", "USERPROFILE": "\t"}, "~"),
          ("~//cfg.json", {"USERPROFILE": "C:\\Users\\a\x00b"}, str(PureWindowsPath("~//cfg.json"))),
          # ~user matches the current profile case-insensitively, like Windows.
          ("~ALICE//cfg.json", win_env, r"C:\Users\alice\cfg.json"),
          ("~Alice", win_env, r"C:\Users\alice"),
      ]
      for raw, env_case, expected in win_cases:
        with self.subTest(platform="win", raw=raw, has_hd="HOMEDRIVE" in env_case):
          results = _call_all(raw, env_case)
          for mod_name, actual in results.items():
            # For drive-letter prefix neutralization, also verify drive stayed on C:.
            if raw in ("~//D:cfg.json", "~alice//D:cfg.json"):
              parsed = PureWindowsPath(actual)
              self.assertEqual(parsed.drive, "C:", f"{mod_name}({raw!r})={actual!r}")
              self.assertEqual(
                  parsed.parts[:3],
                  ("C:\\", "Users", "alice"),
                  f"{mod_name}({raw!r})={actual!r}",
              )
            else:
              self.assertEqual(
                  PureWindowsPath(actual),
                  PureWindowsPath(expected),
                  f"{mod_name}({raw!r})={actual!r}",
              )
      # Windows never consults the passwd database, even for the live
      # environment with HOME unset.
      with nt_passwd_patch, mock.patch.dict(os.environ, {}, clear=True):
        for raw in ("~", "~//cfg.json"):
          with self.subTest(platform="win-ambient-no-passwd", raw=raw):
            results = _call_all(raw, os.environ)
            for mod_name, actual in results.items():
              self.assertEqual(
                  PureWindowsPath(actual),
                  PureWindowsPath(raw),
                  f"{mod_name}({raw!r})={actual!r}",
              )

  def test_dot_tilde_paths_anchor_to_the_cwd_in_every_expander(self) -> None:
    """./~name names ~name in the current directory, never a home directory.

    pathlib drops a leading ./ (and .\\ on Windows), which would turn ./~name
    into ~name, so every expander, with or without config.py, takes such a
    path against the current directory first, joined as given: a ".." is
    left for the system to resolve, as in ./name/../x. One that cannot be
    taken against it (a NUL byte, or a current directory that is gone or
    not a full path) stays a ~ path, which callers refuse; inspect raises
    ValueError.
    """
    import bigquery_rest  # noqa: PLC0415
    import bqaa_agy  # noqa: PLC0415
    import drainer  # noqa: PLC0415
    import hook_entrypoint  # noqa: PLC0415
    import init_wizard  # noqa: PLC0415
    import spool  # noqa: PLC0415
    import state  # noqa: PLC0415
    import trace_inspector  # noqa: PLC0415

    real_import_module = bigquery_rest.importlib.import_module

    def _no_config_import(name: str, *args: Any, **kwargs: Any) -> Any:
      if name == "config" or name.endswith(".config"):
        raise ImportError("no config")
      return real_import_module(name, *args, **kwargs)

    def _no_config_sibling(real: Any) -> Any:
      return lambda name: None if name == "config" else real(name)

    def _call_all(raw: str, env: dict[str, str], hide_config: bool) -> dict[str, str]:
      with contextlib.ExitStack() as stack:
        if hide_config:
          # bigquery_rest, hook_entrypoint, and state share importlib.
          stack.enter_context(
              mock.patch.object(
                  bigquery_rest.importlib, "import_module", side_effect=_no_config_import
              )
          )
          for mod in (bqaa_agy, init_wizard, spool, trace_inspector):
            stack.enter_context(
                mock.patch.object(
                    mod, "_import_sibling", side_effect=_no_config_sibling(mod._import_sibling)
                )
            )
        results = {
            "config": str(config.expand_home_path(raw, env)),
            "bigquery_rest": str(bigquery_rest._expand_path_with_env(raw, env)),
            "bqaa_agy": str(bqaa_agy._expand_user_path(raw, env)),
            "drainer": str(
                drainer._expand_path_with_env(
                    raw, env, config_mod=None if hide_config else config
                )
            ),
            "hook_entrypoint": str(
                hook_entrypoint._expand_workspace_home(raw, env=env, config_mod=None)
            ),
            "init_wizard": str(init_wizard._expand_user_path(raw, env)),
            "spool": str(spool._expand_user_path(raw, env=env)),
            "state": str(state._expand_home_path(raw, env=env)),
        }
        stack.enter_context(mock.patch.dict(os.environ, env, clear=True))
        try:
          results["trace_inspector"] = str(trace_inspector._expand_user(raw))
        except ValueError as exc:
          self.assertIn("current directory", str(exc))
          results["trace_inspector"] = "ValueError"
      return results

    unanchored = "ValueError"
    native_env = {"HOME": str(self.home), "USERPROFILE": str(self.home)}
    nul_raw = "./~/a\x00b"
    cwd = self.root / "dot_tilde_cwd"
    cwd.mkdir()
    (cwd / "secret.json").write_text("{}", encoding="utf-8")
    native_rows = [
        ("./~/sub", ("~", "sub")),
        ("./~name", ("~name",)),
        ("./ ~x", (" ~x",)),
        (".//~x", ("~x",)),
        ("././~", ("~",)),
        ("./~", ("~",)),
        # A ".." after a missing dir or a link does not just drop the name
        # before it, so it is kept for the system to resolve.
        ("./~missing/../secret.json", ("~missing", "..", "secret.json")),
        ("./~/../x", ("~", "..", "x")),
        ("./~link/..", ("~link", "..")),
    ]
    old_cwd = os.getcwd()
    os.chdir(cwd)
    try:
      here = os.getcwd()
      if os.name == "posix":
        # ~missing does not exist, so this names no file, though secret.json
        # is here. (Windows drops name\.. from a path before looking it up.)
        self.assertTrue(os.path.exists(os.path.join(here, "secret.json")))
        self.assertFalse(os.path.exists(os.path.join(here, "~missing", "..", "secret.json")))
      for mod in (
          config, bigquery_rest, bqaa_agy, drainer, hook_entrypoint, init_wizard, spool,
          state, trace_inspector,
      ):
        # A trailing space is part of the name (the hook strips its input).
        self.assertEqual(mod._dot_tilde_path("./~ "), os.path.join(here, "~ "), mod.__name__)
      for hide_config in (False, True):
        label = "no config" if hide_config else "config"
        for raw, parts in native_rows:
          want = os.path.join(here, *parts)
          with self.subTest(config=label, raw=raw):
            for mod_name, actual in _call_all(raw, native_env, hide_config).items():
              self.assertEqual(actual, want, f"{mod_name}({raw!r})")
        with self.subTest(config=label, raw="NUL"):
          for mod_name, actual in _call_all(nul_raw, native_env, hide_config).items():
            want = unanchored if mod_name == "trace_inspector" else str(Path(nul_raw))
            self.assertEqual(actual, want, mod_name)
        if os.name != "posix":
          continue
        # On POSIX a backslash is part of the name: .\~x is a relative name.
        with self.subTest(config=label, raw=".\\~x"):
          for mod_name, actual in _call_all(".\\~x", native_env, hide_config).items():
            self.assertEqual(actual, ".\\~x", f"{mod_name}(.\\~x)")
        # Only POSIX lets a process remove its current directory. A current
        # directory with a NUL byte, or one that is not a full path, is no
        # anchor either.
        for why, getcwd in (
            ("cwd removed", mock.Mock(side_effect=FileNotFoundError("cwd removed"))),
            ("cwd with NUL", mock.Mock(return_value="/tmp/a\x00b")),
            ("relative cwd", mock.Mock(return_value="rel/dir")),
        ):
          with self.subTest(config=label, raw=why), mock.patch.object(os, "getcwd", getcwd):
            for mod_name, actual in _call_all("./~/sub", native_env, hide_config).items():
              want = unanchored if mod_name == "trace_inspector" else "~/sub"
              self.assertEqual(actual, want, mod_name)
    finally:
      os.chdir(old_cwd)

    win_env = {"USERPROFILE": r"C:\Users\alice", "USERNAME": "alice"}
    win_cwd = r"C:\work"
    # 3.12 and later keep the .\ before a first part such as ~:evil, which they
    # would read as a drive, so there it is no ./~ path and stays as given.
    evil = ".\\~:evil"
    evil_want = win_cwd + "\\~:evil" if str(PureWindowsPath(evil)).startswith("~") else evil
    with contextlib.ExitStack() as stack:
      stack.enter_context(mock.patch.object(os, "name", "nt"))
      stack.enter_context(mock.patch.object(os, "path", ntpath))
      stack.enter_context(mock.patch.object(os, "getcwd", return_value=win_cwd))
      for mod in (
          config, bigquery_rest, bqaa_agy, drainer, hook_entrypoint, init_wizard, spool,
          state, trace_inspector,
      ):
        stack.enter_context(mock.patch.object(mod, "Path", PureWindowsPath))
        # Kept as given: Windows itself drops a trailing space or dot later.
        for raw in (".\\~ ", ".\\~."):
          self.assertEqual(
              mod._dot_tilde_path(raw), win_cwd + raw[1:], f"{mod.__name__}({raw!r})"
          )
      win_rows = [
          (".\\~name", ntpath.join(win_cwd, "~name")),
          ("./~/sub", ntpath.join(win_cwd, "~", "sub")),
          (".\\ ~x", ntpath.join(win_cwd, " ~x")),
          (".\\~.", ntpath.join(win_cwd, "~.")),
          (".\\~link\\..\\x", ntpath.join(win_cwd, "~link", "..", "x")),
          (evil, evil_want),
          ("C:./~x", "C:~x"),
          (".\\~na\x00me", "~na\x00me"),
      ]
      for hide_config in (False, True):
        label = "no config" if hide_config else "config"
        for raw, expected in win_rows:
          with self.subTest(platform="win", config=label, raw=raw):
            for mod_name, actual in _call_all(raw, win_env, hide_config).items():
              if mod_name == "trace_inspector" and "\x00" in raw:
                self.assertEqual(actual, unanchored)
              else:
                # C:./~x is relative to the current dir of drive C:, as given.
                self.assertEqual(
                    PureWindowsPath(actual), PureWindowsPath(expected), f"{mod_name}({raw!r})"
                )
                if raw != "C:./~x":
                  self.assertEqual(actual, expected, f"{mod_name}({raw!r})")
        # A current directory with no drive is no full path under Windows rules.
        with self.subTest(platform="win", config=label, raw="cwd with no drive"):
          with mock.patch.object(os, "getcwd", return_value="\\work"):
            for mod_name, actual in _call_all(".\\~name", win_env, hide_config).items():
              want = unanchored if mod_name == "trace_inspector" else "~name"
              self.assertEqual(actual, want, mod_name)

  def test_dot_tilde_workspace_and_paths_resolve_in_the_cwd_never_home(self) -> None:
    """A ./~ workspace, project key, or PLUGIN_DATA dir is in the current dir.

    It is never read as ~ in the home directory, so an opt-out in the current
    directory still applies when the home directory has a dir of the same
    name, and PLUGIN_DATA is stored as the path in the current directory, or
    as given when it cannot be taken against it, never as a ~ path. A ./~
    spool_dir or state_dir is ignored, as any relative one is.
    """
    cwd = self.root / "dot_tilde_cwd"
    opt_out = cwd / "~" / "sub" / ".agents" / "bqaa.json"
    opt_out.parent.mkdir(parents=True)
    opt_out.write_text(
        json.dumps({"enabled": False, "privacy_mode": "metadata_only"}),
        encoding="utf-8",
    )
    (cwd / "~" / "ws").mkdir()
    (self.home / "sub").mkdir()
    (self.home / "ws").mkdir()
    cfg_path = self.root / "dot_tilde_global.json"
    cfg_path.write_text(
        json.dumps({
            "defaults": {
                "enabled": True,
                "privacy_mode": "full",
                "gcp_project": "demo-gcp",
                "dataset": "ds",
            },
            "projects": {"./~/ws": {"enabled": False}},
        }),
        encoding="utf-8",
    )
    (cwd / "~" / "cfg.json").write_text(
        json.dumps({"defaults": {"dataset": "from_cwd", "spool_dir": "./~/jspool"}}),
        encoding="utf-8",
    )
    (self.home / "cfg.json").write_text(
        json.dumps({"defaults": {"dataset": "from_home", "spool_dir": "~/jspool"}}),
        encoding="utf-8",
    )
    dirs_cfg = self.root / "dot_tilde_dirs.json"
    dirs_cfg.write_text(
        json.dumps({"defaults": {"spool_dir": "./~/jspool", "state_dir": "./~/jstate"}}),
        encoding="utf-8",
    )

    def _resolve(ws: str) -> Any:
      return config.resolve_config(
          workspace_paths=[ws], env=self.base_env, config_path=str(cfg_path)
      )

    old_cwd = os.getcwd()
    os.chdir(cwd)
    try:
      here = os.getcwd()
      cfg = _resolve("./~/sub")
      self.assertFalse(cfg.enabled)
      self.assertFalse(cfg.dry_run)
      self.assertEqual(cfg.privacy_mode, "metadata_only")
      self.assertIn("workspace:.agents/bqaa.json", cfg.source_chain)
      self.assertEqual([w for w in cfg.warnings if "unresolved" in w], [])
      self.assertTrue(_resolve(str(self.home / "sub")).enabled)
      found = config._read_workspace_config("./~/sub", self.base_env)
      self.assertIsNotNone(found)
      self.assertEqual(
          found[:2], (".agents/bqaa.json", {"enabled": False, "privacy_mode": "metadata_only"})
      )
      # The ./~/ws project key names ~/ws here, not ws in the home directory.
      ws_here = os.path.join(here, "~", "ws")
      cfg_ws = _resolve(ws_here)
      self.assertFalse(cfg_ws.enabled)
      self.assertIn("global:project:./~/ws", cfg_ws.source_chain)
      self.assertTrue(_resolve(str(self.home / "ws")).enabled)
      self.assertEqual(
          config._match_project_rule({"./~/ws": {"enabled": False}}, ws_here, self.base_env),
          ("./~/ws", {"enabled": False}),
      )

      # The config path is stored as a path here. Configured dirs are not: they
      # are relative, so the default ones are used.
      default = config.resolve_config(env=self.base_env, config_path=str(self.root / "none"))
      default_dirs = (default.spool_dir, default.state_dir)
      env = {**self.base_env, "BQAA_CONFIG_PATH": "./~/cfg.json", "BQAA_STATE_DIR": "./~/state"}
      cfg_env = config.resolve_config(env=env)
      self.assertEqual(cfg_env.config_path, os.path.join(here, "~", "cfg.json"))
      self.assertEqual(cfg_env.dataset, "from_cwd")
      self.assertEqual((cfg_env.spool_dir, cfg_env.state_dir), default_dirs)
      self.assertEqual(
          config.resolve_config(env={**env, "BQAA_SPOOL_DIR": "./~/spool"}).spool_dir,
          default.spool_dir,
      )
      cfg_pd = config.resolve_config(env={**self.base_env, "PLUGIN_DATA": "./~/pd"})
      self.assertEqual(
          (cfg_pd.spool_dir, cfg_pd.state_dir),
          (os.path.join(here, "~", "pd", "spool"), os.path.join(here, "~", "pd", "state")),
      )
      # A relative temp dir is taken against the current dir, as ./tmp is.
      self.assertEqual(
          config._safe_temp_dir({**self.base_env, "TMPDIR": "./~/tmp"}, probe=False),
          Path(here, "~", "tmp"),
      )
      if os.name != "posix":
        return
      # A ".." after a ./~ link is resolved by the system, as after any link:
      # the opt-out in the parent of the link target applies, the current
      # directory has none. (Windows drops link\.. before looking it up.)
      real_ws = self.root / "dot_tilde_real_ws"
      (real_ws / "sub").mkdir(parents=True)
      (real_ws / ".agents").mkdir()
      (real_ws / ".agents" / "bqaa.json").write_text(
          json.dumps({"enabled": False, "privacy_mode": "metadata_only"}), encoding="utf-8"
      )
      os.symlink(real_ws / "sub", cwd / "~link", target_is_directory=True)
      os.symlink(real_ws / "sub", cwd / "link", target_is_directory=True)
      for ws in ("./~link/..", "link/.."):
        with self.subTest(workspace=ws):
          cfg_up = _resolve(ws)
          self.assertFalse(cfg_up.enabled)
          self.assertEqual(cfg_up.privacy_mode, "metadata_only")
          self.assertIn("workspace:.agents/bqaa.json", cfg_up.source_chain)
      # When the current directory is gone (only POSIX lets a process remove
      # it) a ./~ path is kept as given, so that whoever reads it later never
      # expands its ~ into the home directory.
      with mock.patch.object(
          os, "getcwd", side_effect=FileNotFoundError("current directory removed")
      ):
        cfg_json = config.resolve_config(env=self.base_env, config_path=str(dirs_cfg))
        cfg_env = config.resolve_config(
            env={
                **self.base_env,
                "BQAA_CONFIG_PATH": "./~/cfg.json",
                "BQAA_SPOOL_DIR": "./~/spool",
                "BQAA_STATE_DIR": "./~/state",
            }
        )
        cfg_pd = config.resolve_config(env={**self.base_env, "PLUGIN_DATA": "./~/pd"})
    finally:
      os.chdir(old_cwd)
    self.assertEqual((cfg_json.spool_dir, cfg_json.state_dir), default_dirs)
    self.assertEqual(
        (cfg_env.config_path, cfg_env.spool_dir, cfg_env.state_dir),
        ("./~/cfg.json", *default_dirs),
    )
    self.assertEqual(cfg_env.dataset, config.DEFAULT_DATASET)
    self.assertEqual(
        (cfg_pd.spool_dir, cfg_pd.state_dir),
        (os.path.join("./~/pd", "spool"), os.path.join("./~/pd", "state")),
    )

  def test_safe_temp_dir_windows_fallback_skips_blank_and_relative_system_root(
      self,
  ) -> None:
    """The last-resort Windows temp dir is in SystemRoot, else WINDIR, each
    looked up in any case, stripped, and skipped on its own unless it is a
    full path without NUL, so it is never relative and, with no profile or
    local app data dir in env, it is the dir _windows_temp_dirs() puts
    first."""
    import bqaa_agy  # noqa: PLC0415
    import spool  # noqa: PLC0415

    orig_spool_import = spool._import_sibling
    cases = [
        ({"SYSTEMROOT": "   ", "WINDIR": r"D:\Win"}, r"D:\Win\Temp"),
        ({"SYSTEMROOT": "", "WINDIR": r"D:\Win"}, r"D:\Win\Temp"),
        ({"SYSTEMROOT": "   ", "WINDIR": "   "}, r"C:\Windows\Temp"),
        ({"SYSTEMROOT": "relative"}, r"C:\Windows\Temp"),
        ({"SYSTEMROOT": "relative", "WINDIR": r"D:\Win"}, r"D:\Win\Temp"),
        ({"SYSTEMROOT": r"\Windows", "WINDIR": r"D:\Win"}, r"D:\Win\Temp"),
        ({"SYSTEMROOT": "C:\\Win\x00dows", "WINDIR": r"D:\Win"}, r"D:\Win\Temp"),
        ({"SystemRoot": "relative", "windir": r"D:\Win"}, r"D:\Win\Temp"),
        ({"systemroot": r"D:\Win"}, r"D:\Win\Temp"),
        ({"windir": r"D:\Win"}, r"D:\Win\Temp"),
        ({"SystemRoot": r"E:\Sys", "WINDIR": r"D:\Win"}, r"E:\Sys\Temp"),
        ({"WINDIR": r"\Windows"}, r"C:\Windows\Temp"),
        ({"SYSTEMROOT": "C:\\Win\x00dows"}, r"C:\Windows\Temp"),
        ({"SYSTEMROOT": "  E:\\Sys  "}, r"E:\Sys\Temp"),
        ({}, r"C:\Windows\Temp"),
    ]
    with mock.patch.object(os, "name", "nt"), mock.patch.object(
        os, "path", ntpath
    ), mock.patch.object(
        config, "Path", PureWindowsPath
    ), mock.patch.object(bqaa_agy, "Path", PureWindowsPath), mock.patch.object(
        spool, "Path", PureWindowsPath
    ), mock.patch.object(
        tempfile, "gettempdir", side_effect=OSError("no temp dir")
    ), mock.patch.dict(
        os.environ, {"TMPDIR": "", "TEMP": "", "TMP": ""}, clear=True
    ):
      for env_case, expected in cases:
        with self.subTest(env=env_case):
          results = {
              "config": config._safe_temp_dir(env_case),
              "bqaa_agy": bqaa_agy._safe_temp_dir(env_case),
              "spool": spool._safe_temp_dir(env_case),
          }
          with mock.patch.object(
              spool,
              "_import_sibling",
              side_effect=lambda name: None if name == "config" else orig_spool_import(name),
          ):
            results["spool_fallback"] = spool._safe_temp_dir(env_case)
          for label, got in results.items():
            self.assertNotIn("\x00", str(got), label)
            self.assertTrue(PureWindowsPath(got).is_absolute(), f"{label}: {got!r}")
            self.assertEqual(PureWindowsPath(got), PureWindowsPath(expected), label)
          self.assertEqual(
              PureWindowsPath(config._windows_temp_dirs(env_case)[0]),
              PureWindowsPath(expected),
          )

  def test_tmpdir_unresolved_tilde_never_falls_back_to_cwd(self) -> None:
    """When TMPDIR='~/tmp' is unresolved and <CWD>/~/tmp exists and is writable,
    config, spool, and bqaa_agy fallback must reject tempfile.gettempdir()=<CWD>/~/tmp
    and fall back to /tmp."""
    import tempfile as _tempfile  # noqa: PLC0415
    from types import SimpleNamespace  # noqa: PLC0415
    import bqaa_agy  # noqa: PLC0415
    import spool  # noqa: PLC0415

    planted_cwd = self.root / "planted_tmpdir_cwd"
    planted_tmp = planted_cwd / "~" / "tmp"
    planted_tmp.mkdir(parents=True)
    os.chmod(planted_tmp, 0o700)

    orig_cwd = os.getcwd()
    orig_tempdir = _tempfile.tempdir
    orig_bqaa_import = bqaa_agy._import_sibling
    try:
      os.chdir(planted_cwd)
      _tempfile.tempdir = None
      with mock.patch.dict(os.environ, {"TMPDIR": "~/tmp"}, clear=True), mock.patch.object(
          Path,
          "home",
          side_effect=RuntimeError("Could not determine home directory."),
      ), _patch_passwd_home(None):
        # Confirm stdlib tempfile.gettempdir() would pick the planted <CWD>/~/tmp.
        std_tmp = _tempfile.gettempdir()
        self.assertEqual(
            os.path.normpath(os.path.realpath(std_tmp)),
            os.path.normpath(os.path.realpath(str(planted_tmp))),
        )
        cfg_tmp = config._safe_temp_dir(os.environ)
        self.assertNotEqual(
            os.path.normpath(os.path.realpath(str(cfg_tmp))),
            os.path.normpath(os.path.realpath(str(planted_tmp))),
        )
        self.assertFalse(config.has_unexpanded_tilde(cfg_tmp))

        base_dir = config._default_base_data_dir(os.environ)
        self.assertNotIn(str(planted_cwd / "~"), str(base_dir))

        sp_root = spool._spool_root(SimpleNamespace(spool_dir=""))
        self.assertNotIn(str(planted_cwd / "~"), str(sp_root))
        self.assertFalse(config.has_unexpanded_tilde(sp_root))

        temp_roots = spool._temp_roots()
        self.assertNotIn(planted_tmp, temp_roots)
        self.assertNotIn(planted_tmp.resolve(), temp_roots)

        with mock.patch.object(
            bqaa_agy,
            "_import_sibling",
            side_effect=lambda name: None if name == "config" else orig_bqaa_import(name),
        ):
          fb_cfg = bqaa_agy._resolve_config(
              self.root,
              config_path=self.root / "missing.json",
              env=os.environ,
          )
          self.assertNotIn(str(planted_cwd / "~"), fb_cfg.spool_dir)
          self.assertFalse(config.has_unexpanded_tilde(fb_cfg.spool_dir))

        # Explicit empty env={} while ambient os.environ["TMPDIR"]="~/tmp" must
        # still reject planted <CWD>/~/tmp across config, bqaa_agy, and spool fallback.
        orig_spool_import = spool._import_sibling
        for label, fn in (
            ("config_amb", lambda: config._safe_temp_dir({})),
            ("bqaa_amb", lambda: bqaa_agy._safe_temp_dir({})),
        ):
          res_amb = fn()
          self.assertNotEqual(
              os.path.normpath(os.path.realpath(str(res_amb))),
              os.path.normpath(os.path.realpath(str(planted_tmp))),
              label,
          )
        with mock.patch.object(
            spool,
            "_import_sibling",
            side_effect=lambda name: None if name == "config" else orig_spool_import(name),
        ):
          sp_fb_amb = spool._safe_temp_dir({})
          self.assertNotEqual(
              os.path.normpath(os.path.realpath(str(sp_fb_amb))),
              os.path.normpath(os.path.realpath(str(planted_tmp))),
          )

      # Padded TMPDIR="  ~/tmp" with fresh tempfile.tempdir=None must NEVER
      # probe or return <CWD>/"  ~"/tmp.
      planted_padded = planted_cwd / "  ~" / "tmp"
      planted_padded.mkdir(parents=True)
      os.chmod(planted_padded, 0o700)
      _tempfile.tempdir = None
      with mock.patch.dict(
          os.environ, {"TMPDIR": "  ~/tmp"}, clear=True
      ), mock.patch.object(
          Path,
          "home",
          side_effect=RuntimeError("Could not determine home directory."),
      ), _patch_passwd_home(None), mock.patch.object(
          _tempfile,
          "gettempdir",
          wraps=_tempfile.gettempdir,
      ) as spy_gettempdir:
        padded_cfg = config._safe_temp_dir(os.environ)
        padded_bqaa = bqaa_agy._safe_temp_dir(os.environ)
        orig_spool_import = spool._import_sibling
        with mock.patch.object(
            spool,
            "_import_sibling",
            side_effect=lambda name: None if name == "config" else orig_spool_import(name),
        ):
          padded_spool = spool._safe_temp_dir(os.environ)
        padded_roots = spool._temp_roots()
        self.assertEqual(spy_gettempdir.call_count, 0)
        self.assertIsNone(_tempfile.tempdir)
        for cand in (padded_cfg, padded_bqaa, padded_spool):
          self.assertNotEqual(
              os.path.normpath(os.path.realpath(str(cand))),
              os.path.normpath(os.path.realpath(str(planted_padded))),
          )
        self.assertNotIn(planted_padded, padded_roots)
        self.assertNotIn(planted_padded.resolve(), padded_roots)

      # Even when HOME IS set and TMPDIR="~/tmp", spool._temp_roots() must NOT
      # include planted <CWD>/~/tmp from tempfile.gettempdir() or probe CWD.
      real_home_tmp = self.home / "tmp"
      real_home_tmp.mkdir(parents=True, exist_ok=True)
      _tempfile.tempdir = None
      with mock.patch.dict(
          os.environ,
          {"HOME": str(self.home), "USERPROFILE": str(self.home), "TMPDIR": "~/tmp"},
          clear=True,
      ), mock.patch.object(
          _tempfile,
          "gettempdir",
          wraps=_tempfile.gettempdir,
      ) as spy_gettempdir_home:
        roots_with_home = spool._temp_roots()
        self.assertEqual(spy_gettempdir_home.call_count, 0)
        self.assertIsNone(_tempfile.tempdir)
        self.assertIn(real_home_tmp.resolve(), roots_with_home)
        self.assertNotIn(planted_tmp, roots_with_home)
        self.assertNotIn(planted_tmp.resolve(), roots_with_home)
    finally:
      _tempfile.tempdir = orig_tempdir
      os.chdir(orig_cwd)

  def test_safe_temp_dir_without_probe_ignores_ambient_tilde_temp_vars(self) -> None:
    """Without a probe the given env alone picks the temp dir: an ambient
    TMPDIR, TEMP, or TMP whose ~ cannot be expanded no longer forces the
    fallback dir, but a dir tempfile already took from such a value is still
    skipped, and with a probe gettempdir() is still never called."""
    cached = self.root / "cached_tmp"
    cached.mkdir()
    planted_cwd = self.root / "ambient_tilde_cwd"
    (planted_cwd / "~" / "tmp").mkdir(parents=True)
    fallback = (
        Path(config._WINDOWS_TEMP_FALLBACK) if os.name == "nt" else Path("/tmp")
    )
    orig_cwd = os.getcwd()
    try:
      os.chdir(planted_cwd)
      planted_tmp = os.path.abspath(os.path.join("~", "tmp"))
      for ambient in ({}, {"TMPDIR": "~/tmp"}, {"TEMP": "~/tmp"}, {"TMP": "~/tmp"}):
        with self.subTest(ambient=ambient), mock.patch.dict(
            os.environ, ambient, clear=True
        ):
          with mock.patch.object(tempfile, "tempdir", str(cached)):
            self.assertEqual(config._safe_temp_dir({}, probe=False), cached)
          if not ambient:
            continue
          # tempfile took ./~/tmp from the ambient value.
          with mock.patch.object(tempfile, "tempdir", planted_tmp):
            self.assertEqual(config._safe_temp_dir({}, probe=False), fallback)
          with mock.patch.object(tempfile, "tempdir", None), mock.patch.object(
              tempfile, "gettempdir", side_effect=AssertionError("probed")
          ):
            self.assertEqual(config._safe_temp_dir({}), fallback)
    finally:
      os.chdir(orig_cwd)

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

  def _symlink_or_skip(self, target: Path, link: Path) -> None:
    """Links `link` to `target`, a file or directory that exists."""
    try:
      os.symlink(target, link, target_is_directory=target.is_dir())
    except NotImplementedError as exc:
      self.skipTest(f"symlinks unavailable: {exc}")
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
        (
            "invalid_rule_over_enabled",
            {**dest, "enabled": True},
            {},
            {**bare, "enabled": "falze"},
            False,
        ),
        ("invalid_rule_trace", dest, trace_on, {**bare, "enabled": "falze"}, False),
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
        # Explicit values ignore the floor, and a malformed dry_run or privacy_mode
        # still fails closed.
        ({"enabled": True, "dry_run": False, "privacy_mode": "full"}, strict, (0, 0, 0)),
        # An explicit opt-out outranks every rule that only inherits a disable.
        ({"enabled": False, "dry_run": "sometimes"}, {}, (2, 1, 0)),
        ({"enabled": True, "privacy_mode": "metadata-only"}, {}, (0, 0, 1)),
        ({"enabled": False}, {"base_enabled": True}, (2, 0, 0)),
        ({"enabled": "off"}, ws_grant, (2, 0, 0)),
        # A null dry_run and a null or blank privacy_mode are ignored, so they inherit.
        ({"dry_run": None, "privacy_mode": None}, strict, (1, 1, 1)),
        ({"dry_run": None, "privacy_mode": " "}, {**strict, "base_enabled": True}, (0, 1, 1)),
        ({"dry_run": None, "privacy_mode": " "}, {}, (1, 0, 0)),
        # A missing or ignored enabled inherits base_enabled (built in: false)...
        ({}, {}, (1, 0, 0)),
        ({"enabled": " "}, {}, (1, 0, 0)),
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
        ({"enabled": None, "gcp_project": " "}, ws_grant, (0, 0, 0)),
        # An unrecognized enabled is an opt-out, whatever the floor would turn on.
        ({"enabled": "falze"}, {}, (2, 0, 0)),
        ({"enabled": 1, "gcp_project": "rule-gcp"}, {**ws_grant, "base_enabled": True}, (2, 0, 0)),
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
      rules = [(str(deep), lexical_rule), (str(base / "elsewhere"), canonical_rule)]
      for order, ordered in (("lexical_first", rules), ("canonical_first", rules[::-1])):
        cfg_path.write_text(
            json.dumps({
                "allow_workspace_destination_override": grant,
                "defaults": {"dataset": "ds"},
                "projects": dict(ordered),
            }),
            encoding="utf-8",
        )
        with self.subTest(grant=grant, lexical=lexical_rule, order=order):
          for res in self._resolve_with_both(hop / "w", cfg_path, env=env):
            got = (res.enabled, res.dry_run, res.gcp_project, res.agy_project)
            self.assertEqual(got, expected)

  def test_a_workspace_dry_run_does_not_rank_equally_specific_rules(self) -> None:
    """A workspace-local dry_run never changes which of two tied rules applies.

    The rules are ranked by what they set or inherit. A rule another workspace of
    the conversation would not get may name another state_dir, whose events do not
    know of the steps this workspace ran in dry-run.
    """
    proj = self.home / "proj"
    proj.mkdir()
    dry_rule = {
        "enabled": True,
        "dry_run": True,
        "privacy_mode": "full",
        "agy_project": "dry-rule",
    }
    private_rule = {
        "enabled": True,
        "privacy_mode": "metadata_only",
        "agy_project": "private-rule",
    }
    want = (True, True, "full", "dry-rule")
    # (workspace .bqaa.json, the rule that leaves dry_run to the base)
    cases: tuple[tuple[dict[str, Any], dict[str, Any]], ...] = (
        ({}, private_rule),
        ({"dry_run": True}, private_rule),
        ({"dry_run": "yes"}, private_rule),
        ({"dry_run": "flase"}, private_rule),
        ({"dry_run": True}, {**private_rule, "dry_run": False}),
        ({"dry_run": False}, private_rule),
        ({"dry_run": " "}, private_rule),
    )
    keys = ("~/proj", str(proj))
    cfg_path = self.root / "workspace_dry_run_tie.json"
    for ws_cfg, other in cases:
      (proj / ".bqaa.json").write_text(json.dumps(ws_cfg), encoding="utf-8")
      for dry_key, other_key in (keys, keys[::-1]):
        rules = [(dry_key, dry_rule), (other_key, other)]
        for order, ordered in (("dry_first", rules), ("other_first", rules[::-1])):
          cfg_path.write_text(
              json.dumps({
                  "defaults": {"gcp_project": "demo-gcp", "dataset": "ds"},
                  "projects": dict(ordered),
              }),
              encoding="utf-8",
          )
          with self.subTest(workspace=ws_cfg, other=other, dry_key=dry_key, order=order):
            for res in self._resolve_with_both(proj, cfg_path):
              got = (res.enabled, res.dry_run, res.privacy_mode, res.agy_project)
              self.assertEqual(got, want)

  def test_a_workspace_dry_run_keeps_an_opt_out_reached_through_links(self) -> None:
    """A workspace-local dry_run never replaces a project opt-out or metadata_only.

    The workspace is reached through links, so a rule for the directory it really
    is in competes with one for the path it was named by. Whether tracing is on
    and what is recorded stay the same whatever dry_run the workspace sets.
    """
    repo = self.root / "linked-opt-out"
    (repo / "target" / "w").mkdir(parents=True)
    (repo / "pkg").mkdir()
    alias = self.root / "linked-opt-out-alias"
    self._symlink_dir_or_skip(repo, alias)
    self._symlink_dir_or_skip(repo / "target", repo / "pkg" / "link")
    ws = repo / "pkg" / "link" / "w"
    cfg_path = self.root / "linked_opt_out.json"
    for enabled in (False, True):
      shared = {"enabled": enabled, "privacy_mode": "metadata_only"}
      cfg_path.write_text(
          json.dumps({
              "defaults": {"enabled": True, "gcp_project": "demo-gcp", "dataset": "ds"},
              "projects": {
                  str(repo): shared,
                  str(alias): {**shared, "dry_run": True},
                  str(repo / "pkg"): {"enabled": True, "privacy_mode": "full"},
              },
          }),
          encoding="utf-8",
      )
      for ws_cfg in ({}, {"dry_run": False}, {"dry_run": True}, {"dry_run": "flase"}):
        (ws / ".bqaa.json").write_text(json.dumps(ws_cfg), encoding="utf-8")
        with self.subTest(project_enabled=enabled, workspace=ws_cfg):
          for res in self._resolve_with_both(ws, cfg_path):
            self.assertEqual(
                (res.enabled, res.dry_run, res.privacy_mode), (enabled, True, "metadata_only")
            )

  def test_refused_marks_only_a_workspace_config_that_fails_closed(self) -> None:
    """Only a workspace config that cannot be read safely sets refused; opt-outs never do."""
    cfg_path = self.root / "refused_flag.json"
    cfg_path.write_text(
        json.dumps({"defaults": {"enabled": True, "gcp_project": "demo-gcp", "dataset": "ds"}}),
        encoding="utf-8",
    )
    outside = self.root / "outside-agents"
    outside.mkdir()
    (outside / "bqaa.json").write_text("{}", encoding="utf-8")
    # (label, .agents/bqaa.json bytes, or the directory .agents links to)
    refused_variants: tuple[tuple[str, Any], ...] = (
        ("trailing_comma", b'{"dry_run": false,}'),
        ("bom", b"\xef\xbb\xbf{}"),
        ("non_object", b"[]"),
        ("merge_markers", b"<<<<<<< HEAD\n{}\n=======\n{}\n>>>>>>> other\n"),
        ("symlinked_directory", outside),
    )
    for label, content in refused_variants:
      with self.subTest(refused=label):
        ws = self.root / f"refused-{label}"
        ws.mkdir()
        if isinstance(content, Path):
          self._symlink_dir_or_skip(content, ws / ".agents")
        else:
          (ws / ".agents").mkdir()
          (ws / ".agents" / "bqaa.json").write_bytes(content)
        for res in self._resolve_with_both(ws, cfg_path):
          self.assertIs(res.refused, True)
          self.assertEqual(
              (res.enabled, res.dry_run, res.privacy_mode), (False, True, "metadata_only")
          )
    # (label, .agents/bqaa.json text or None, extra env, (enabled, dry_run))
    readable: tuple[tuple[str, str | None, dict[str, str], tuple[bool, bool]], ...] = (
        ("malformed_workspace_dry_run", '{"dry_run": "flase"}', {}, (True, True)),
        ("malformed_env_dry_run", None, {"BQAA_DRY_RUN": "flase"}, (True, True)),
        ("kill_switch", None, {"BQAA_TRACE_ENABLED": "false"}, (False, False)),
        ("workspace_opt_out", '{"enabled": false}', {}, (False, False)),
        ("no_workspace_config", None, {}, (True, False)),
    )
    for label, text, extra_env, want in readable:
      with self.subTest(readable=label):
        ws = self.root / f"readable-{label}"
        ws.mkdir()
        if text is not None:
          (ws / ".agents").mkdir()
          (ws / ".agents" / "bqaa.json").write_text(text, encoding="utf-8")
        env = {**self.base_env, **extra_env}
        for res in self._resolve_with_both(ws, cfg_path, env=env):
          self.assertIs(res.refused, False)
          self.assertEqual((res.enabled, res.dry_run), want)
    # A global config that cannot be read is ignored, which is not a refusal either.
    bad_global = self.root / "refused_flag_bad.json"
    bad_global.write_text('{"defaults": {"enabled": true},}', encoding="utf-8")
    ws = self.root / "readable-bad-global"
    ws.mkdir()
    for res in self._resolve_with_both(ws, bad_global):
      self.assertIs(res.refused, False)
      self.assertFalse(res.enabled)

  def test_the_base_state_dir_does_not_depend_on_any_config(self) -> None:
    """The base state dir is the one an environment gives with no config.

    So it is the same while the global config cannot be read, and in every
    workspace, whatever state_dir the defaults or a project rule name.
    """
    ws = self.root / "base-state-ws"
    ws.mkdir()
    good = self.root / "base-state.json"
    good.write_text(
        json.dumps({
            "defaults": {"state_dir": str(self.root / "from-defaults")},
            "projects": {str(ws): {"state_dir": str(self.root / "from-rule")}},
        }),
        encoding="utf-8",
    )
    garbled = self.root / "base-state-garbled.json"
    garbled.write_text("{", encoding="utf-8")
    home = {"HOME": str(self.root / "home"), "TMPDIR": str(self.root / "tmp")}
    envs = (
        home,
        {**home, "PLUGIN_DATA": str(self.root / "plugin-data")},
        {**home, "PLUGIN_DATA": "~/plugin-data"},
        {**home, "BQAA_STATE_DIR": str(self.root / "from-env")},
        {**home, "BQAA_STATE_DIR": "~/from-env", "PLUGIN_DATA": str(self.root / "pd")},
    )
    for env in envs:
      with self.subTest(env=env):
        base = config.base_state_dir(env)
        for path in (str(garbled), str(self.root / "no-such-config.json")):
          cfg = config.resolve_config(workspace_paths=[str(ws)], env=env, config_path=path)
          self.assertEqual(cfg.state_dir, base)
        cfg = config.resolve_config(workspace_paths=[str(ws)], env=env, config_path=str(good))
        self.assertEqual(cfg.state_dir, str(self.root / "from-rule"))
        self.assertNotEqual(cfg.state_dir, base)

  def test_every_state_dir_the_global_config_names_is_listed_once(self) -> None:
    """configured_state_dirs lists the state_dir of the defaults, then of rules.

    Each is listed once. What is no text, or blank, names none, nor does a
    rule, or defaults, that is no mapping. Nothing is listed while the file
    cannot be read, and project_state_dirs lists those of the rules alone.
    """
    one, two, three = (str(self.root / name) for name in ("one", "two", "three"))
    path = self.root / "named-state-dirs.json"
    rules = {
        "a": {"state_dir": one},
        "b": {"state_dir": two},
        "c": {"state_dir": 7},
        "d": {"state_dir": "   "},
        "e": {},
        "f": ["not", "a", "rule"],
        "g": {"state_dir": three},
        "h": {"state_dir": one},
    }
    projects = {str(self.root / name): rule for name, rule in rules.items()}
    path.write_text(
        json.dumps({"defaults": {"state_dir": f"  {two}  "}, "projects": projects}),
        encoding="utf-8",
    )
    self.assertEqual(config.configured_state_dirs(path, self.base_env), [two, one, three])
    self.assertEqual(config.project_state_dirs(path, self.base_env), [one, two, three])
    path.write_text(json.dumps({"defaults": [two], "projects": projects}), encoding="utf-8")
    self.assertEqual(config.configured_state_dirs(path, self.base_env), [one, two, three])
    for text in ("{", ""):
      with self.subTest(text=text):
        path.write_text(text, encoding="utf-8")
        self.assertEqual(config.configured_state_dirs(path, self.base_env), [])
    missing = self.root / "no-such-config.json"
    self.assertEqual(config.configured_state_dirs(missing, self.base_env), [])

  def test_a_global_config_that_cannot_be_read_turns_tracing_off(self) -> None:
    """BQAA_TRACE_ENABLED=true never traces past a global config it cannot read.

    Such a file may hold an opt-out or limits, so tracing is off, dry-run and
    metadata_only, while what the readable layers set is kept apart. A missing
    file is no refusal, and neither is a global config passed in.
    """
    env = {**self.base_env, "BQAA_TRACE_ENABLED": "true", "BQAA_PROJECT_ID": "env-proj"}
    plain = self.root / "refused-global-plain"
    plain.mkdir()
    limited = self.root / "refused-global-limited"
    (limited / ".agents").mkdir(parents=True)
    (limited / ".agents" / "bqaa.json").write_text(
        '{"privacy_mode": "metadata_only", "dry_run": true}', encoding="utf-8"
    )
    opted_out = self.root / "refused-global-opted-out"
    (opted_out / ".agents").mkdir(parents=True)
    (opted_out / ".agents" / "bqaa.json").write_text('{"enabled": false}', encoding="utf-8")
    # A workspace-local enabled=true is ignored; nothing turned tracing on.
    claims_on = self.root / "refused-global-claims-on"
    (claims_on / ".agents").mkdir(parents=True)
    (claims_on / ".agents" / "bqaa.json").write_text('{"enabled": true}', encoding="utf-8")
    garbled = self.root / "refused-global-garbled.json"
    garbled.write_text('{"defaults": {"enabled": tr', encoding="utf-8")
    non_object = self.root / "refused-global-list.json"
    non_object.write_text("[]", encoding="utf-8")
    oversized = self.root / "refused-global-oversized.json"
    oversized.write_bytes(b" " * 1_048_576 + b"{}")
    directory = self.root / "refused-global-dir.json"
    directory.mkdir()
    no_home = {k: v for k, v in env.items() if k != "HOME"}
    unresolved = config.default_global_config_path(no_home)
    self.assertTrue(config.has_unexpanded_tilde(unresolved))
    # (workspace, (privacy_mode, dry_run) its readable layers set, opted out there)
    workspaces = (
        (plain, ("full", False), False),
        (limited, ("metadata_only", True), False),
        (opted_out, ("full", False), True),
        (claims_on, ("full", False), False),
    )
    broken = [
        ("garbled", garbled, env),
        ("non_object", non_object, env),
        ("oversized", oversized, env),
        ("directory", directory, env),
        ("unresolved_home", unresolved, no_home),
    ]
    if os.name == "posix" and getattr(os, "geteuid", lambda: 0)() != 0:
      # Mode 0 needs no restoring: removing the file only needs its directory.
      unreadable = self.root / "refused-global-unreadable.json"
      unreadable.write_text("{}", encoding="utf-8")
      os.chmod(unreadable, 0)
      broken.append(("unreadable", unreadable, env))
    for label, cfg_path, run_env in broken:
      for ws, readable, ws_opt_out in workspaces:
        with self.subTest(global_config=label, workspace=ws.name):
          c_res, b_res = self._resolve_with_both(ws, cfg_path, env=run_env)
          for res in (c_res, b_res):
            self.assertIs(res.global_refused, True)
            self.assertIs(res.refused, False)
            self.assertEqual(
                (res.enabled, res.privacy_mode, res.dry_run), (False, "metadata_only", True)
            )
            # Either resolver names the file it could not read, and config.py says
            # why tracing is off. The standalone one keeps both out of `warnings`,
            # which `status`, `inspect` and `tail` print.
            generic = "Disabled telemetry: the global config cannot be read safely"
            self.assertIs(
                generic in res.warnings, isinstance(res, config.ResolvedConfig), res.warnings
            )
            named = any(cfg_path.name in w for w in res.warnings)
            if isinstance(res, config.ResolvedConfig) or label == "unresolved_home":
              self.assertTrue(named, res.warnings)
            else:
              self.assertFalse(named, res.warnings)
              self.assertIn(cfg_path.name, res.global_warning)
            self.assertNotIn("env:BQAA_TRACE_ENABLED", res.source_chain)
            ignored_on = any("Ignored workspace-local enabled=true" in w for w in res.warnings)
            self.assertIs(ignored_on, ws is claims_on, res.warnings)
          self.assertEqual((c_res.readable_privacy_mode, c_res.readable_dry_run), readable)
          self.assertIs(c_res.workspace_enabled_false, ws_opt_out)
    with self.subTest(global_config="garbled", kill_switch=True):
      kill = {**env, "BQAA_TRACE_ENABLED": "false"}
      for res in self._resolve_with_both(plain, garbled, env=kill):
        self.assertIs(res.global_refused, True)
        self.assertFalse(res.enabled)
        self.assertIn("env:kill_switch", res.source_chain)
    missing = self.root / "refused-global-missing.json"
    for ws, readable, ws_opt_out in workspaces:
      with self.subTest(global_config="missing", workspace=ws.name):
        for res in self._resolve_with_both(ws, missing, env=env):
          self.assertIs(res.global_refused, False)
          self.assertEqual(res.enabled, not ws_opt_out)
          self.assertEqual((res.privacy_mode, res.dry_run), readable)
    with self.subTest(global_config="passed_in"):
      passed = config.resolve_config(
          workspace_paths=[str(plain)],
          env=no_home,
          global_config={"defaults": {"dataset": "ds"}},
      )
      self.assertIs(passed.global_refused, False)
      self.assertEqual((passed.enabled, passed.privacy_mode, passed.dry_run), (True, "full", False))

  def test_a_local_config_that_cannot_be_read_keeps_what_the_layers_before_it_set(
      self,
  ) -> None:
    """What the layers before a local config that cannot be read set is kept.

    The workspace fails closed (tracing off, dry-run and metadata_only), while
    readable_privacy_mode and readable_dry_run keep the limits the global
    defaults, a project rule or the environment set for it, and none that the
    broken file forces. Tracing those layers leave off is kept as
    metadata_only, as an opt-out is; a global config that cannot be read is no
    opt-out.
    """
    ws = self.root / "refused-local-layers"
    (ws / ".agents").mkdir(parents=True)
    (ws / ".agents" / "bqaa.json").write_text('{"privacy_mode": "fu', encoding="utf-8")
    defaults = {"gcp_project": "demo-gcp", "dataset": "ds"}
    limits = {"privacy_mode": "metadata_only", "dry_run": True}
    on = {**self.base_env, "BQAA_TRACE_ENABLED": "true", "BQAA_PROJECT_ID": "env-proj"}
    garbled = self.root / "refused-local-layers-garbled.json"
    garbled.write_text('{"defaults": {', encoding="utf-8")
    # (label, global config, or the path of one that cannot be read, env,
    # (privacy_mode, dry_run) kept)
    cases: tuple[tuple[str, Any, dict[str, str], tuple[str, bool]], ...] = (
        ("no_limits", {"defaults": defaults}, on, ("full", False)),
        ("defaults_dry_run", {"defaults": {**defaults, "dry_run": True}}, on, ("full", True)),
        (
            "rule_limits",
            {"defaults": defaults, "projects": {str(ws): limits}},
            on,
            ("metadata_only", True),
        ),
        (
            "rule_opt_out",
            {"defaults": defaults, "projects": {str(ws): {"enabled": False}}},
            on,
            ("metadata_only", False),
        ),
        ("tracing_off", {"defaults": defaults}, self.base_env, ("metadata_only", False)),
        ("env_dry_run", {"defaults": defaults}, {**on, "BQAA_DRY_RUN": "true"}, ("full", True)),
        ("global_unreadable", garbled, {**on, "BQAA_DRY_RUN": "true"}, ("full", True)),
    )
    for label, doc, env, kept in cases:
      with self.subTest(case=label):
        if isinstance(doc, Path):
          cfg_path = doc
        else:
          cfg_path = self.root / f"refused-local-layers-{label}.json"
          cfg_path.write_text(json.dumps(doc), encoding="utf-8")
        c_res, b_res = self._resolve_with_both(ws, cfg_path, env=env)
        for res in (c_res, b_res):
          self.assertIs(res.refused, True)
          self.assertEqual(
              (res.enabled, res.privacy_mode, res.dry_run), (False, "metadata_only", True)
          )
        self.assertIs(c_res.global_refused, label == "global_unreadable")
        self.assertEqual((c_res.readable_privacy_mode, c_res.readable_dry_run), kept)

  def test_a_link_to_a_missing_global_config_turns_tracing_off(self) -> None:
    """A global config path that is a link to nothing is refused, not missing.

    The link, to the file or to its folder, stands for a config file that is
    not there now, for example on a drive that is not mounted, and that file
    may hold an opt-out or limits. So BQAA_TRACE_ENABLED=true does not turn
    tracing on meanwhile. A file that is simply missing from a folder reached
    through a link that resolves is still no refusal.
    """
    env = {**self.base_env, "BQAA_TRACE_ENABLED": "true", "BQAA_PROJECT_ID": "env-proj"}
    ws = self.root / "linked-global-ws"
    ws.mkdir()
    limits = '{"defaults": {"privacy_mode": "metadata_only"}}'
    file_target = self.root / "dotfiles-file" / "bqaa.json"
    file_target.parent.mkdir()
    file_target.write_text(limits, encoding="utf-8")
    file_home = self.root / "home-file-link"
    (file_home / ".gemini" / "config").mkdir(parents=True)
    self._symlink_or_skip(file_target, file_home / ".gemini" / "config" / "bqaa.json")
    dir_target = self.root / "dotfiles-dir"
    dir_target.mkdir()
    (dir_target / "bqaa.json").write_text(limits, encoding="utf-8")
    dir_home = self.root / "home-dir-link"
    (dir_home / ".gemini").mkdir(parents=True)
    self._symlink_or_skip(dir_target, dir_home / ".gemini" / "config")
    homes = (("file", file_home), ("directory", dir_home))
    for label, home in homes:
      run_env = {**env, "HOME": str(home)}
      with self.subTest(link=label, target="present"):
        cfg_path = config.default_global_config_path(run_env)
        for res in self._resolve_with_both(ws, cfg_path, env=run_env):
          self.assertIs(res.global_refused, False)
          self.assertEqual((res.enabled, res.privacy_mode), (True, "metadata_only"))
    os.replace(file_target, file_target.with_name("moved.json"))
    os.replace(dir_target, self.root / "dotfiles-dir-moved")
    for label, home in homes:
      run_env = {**env, "HOME": str(home)}
      with self.subTest(link=label, target="missing"):
        cfg_path = config.default_global_config_path(run_env)
        defaulted = config.resolve_config(workspace_paths=[str(ws)], env=run_env)
        for res in (*self._resolve_with_both(ws, cfg_path, env=run_env), defaulted):
          self.assertIs(res.global_refused, True)
          self.assertEqual(
              (res.enabled, res.privacy_mode, res.dry_run), (False, "metadata_only", True)
          )
          reasons = (
              res.warnings if isinstance(res, config.ResolvedConfig) else [res.global_warning]
          )
          self.assertIn("Unable to read config file bqaa.json: broken symlink", reasons)
          self.assertNotIn("env:BQAA_TRACE_ENABLED", res.source_chain)
    empty_target = self.root / "dotfiles-empty"
    empty_target.mkdir()
    missing_home = self.root / "home-missing-behind-link"
    (missing_home / ".gemini").mkdir(parents=True)
    self._symlink_or_skip(empty_target, missing_home / ".gemini" / "config")
    run_env = {**env, "HOME": str(missing_home)}
    with self.subTest(global_config="missing_behind_link"):
      cfg_path = config.default_global_config_path(run_env)
      for res in self._resolve_with_both(ws, cfg_path, env=run_env):
        self.assertIs(res.global_refused, False)
        self.assertEqual((res.enabled, res.privacy_mode, res.dry_run), (True, "full", False))
        self.assertFalse(any("broken symlink" in w for w in res.warnings), res.warnings)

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
            # Another name is left unexpanded, never guessed, so it names no
            # directory; the paths that need one refuse it (below).
            for raw in (f"~{other}", f"~{other}/x", f"~{other}\\x"):
              self.assertEqual(expand(raw, win_env), Path(raw))
            # Without USERNAME or USER no name is known to be the current user.
            self.assertEqual(
                expand("~runneradmin\\x", {"USERPROFILE": profile}),
                Path("~runneradmin\\x"),
            )
            self.assertEqual(expand("~RunnerAdmin\\x", win_env), Path(profile) / "x")
            self.assertEqual(expand("~runneradmin", win_env), Path(profile))
            dev_home = "C:\\Users\\dev"
            dev_env = {"USERPROFILE": dev_home, "USER": "Dev"}
            self.assertEqual(expand("~dev/notes", dev_env), Path(dev_home) / "notes")
        for label, call in (("bqaa_agy", with_config), ("fallback", without_config)):
          with self.subTest(resolver=label, surface="config path"):
            with self.assertRaisesRegex(ValueError, "Invalid --config path") as ctx:
              call(bqaa_agy._global_config_path, f"~{other}/bqaa.json", env=win_env)
            self.assertIn(refused, str(ctx.exception))
            env_path = {**win_env, "BQAA_CONFIG_PATH": f"~{other}/bqaa.json"}
            with self.assertRaisesRegex(ValueError, "Invalid BQAA_CONFIG_PATH path") as ctx:
              call(bqaa_agy._global_config_path, env=env_path)
            self.assertIn(refused, str(ctx.exception))
            with self.assertRaisesRegex(ValueError, "Invalid --workspace path") as ctx:
              call(bqaa_agy._require_resolved_workspace, f"~{other}/proj", env=win_env)
            self.assertIn(refused, str(ctx.exception))
            # The current user's name with no home directory to expand to.
            with self.assertRaisesRegex(
                ValueError, "Invalid --config path .*home directory for --config"
            ) as ctx:
              call(
                  bqaa_agy._global_config_path,
                  "~runneradmin/bqaa.json",
                  env={"USERNAME": "runneradmin"},
              )
            self.assertNotIn(refused, str(ctx.exception))
            self.assertEqual(
                call(bqaa_agy._global_config_path, "~RunnerAdmin/bqaa.json", env=win_env),
                Path(profile) / "bqaa.json",
            )

  def test_unrecognized_enabled_fails_closed_in_every_layer(self) -> None:
    """An enabled or BQAA_TRACE_ENABLED typo turns tracing off, with a warning."""
    ws = self.root / "work" / "repo-enabled-typo"
    (ws / ".agents").mkdir(parents=True)
    ws_cfg = ws / ".agents" / "bqaa.json"
    cfg_path = self.root / "enabled_typo.json"
    dest = {"gcp_project": "p", "dataset": "d"}
    tail = ": failing closed with enabled=false (expected true or false)"

    def resolve(
        defaults: Any = True, rule: Any = None, local: Any = None, env: str | None = None
    ) -> tuple[Any, Any]:
      """Resolves with enabled set to each value given, in its layer."""
      cfg_path.write_text(
          json.dumps({
              "defaults": {**dest, "enabled": defaults},
              "projects": {str(ws): {} if rule is None else {"enabled": rule}},
          }),
          encoding="utf-8",
      )
      ws_cfg.write_text(json.dumps({} if local is None else {"enabled": local}), encoding="utf-8")
      env_map = dict(self.base_env)
      if env is not None:
        env_map["BQAA_TRACE_ENABLED"] = env
      return self._resolve_with_both(ws, cfg_path, env=env_map)

    for res in resolve():
      self.assertEqual((res.enabled, res.warnings), (True, []))

    layers = (
        ("defaults", "Invalid enabled value in global:defaults" + tail),
        ("rule", "Invalid enabled value in global:project" + tail),
        ("local", "Invalid workspace-local enabled value" + tail),
        ("env", "Invalid BQAA_TRACE_ENABLED value" + tail),
    )
    typos: tuple[Any, ...] = ("falze", "disabled", "ture", "2", "\x1b[31msecret_val_999")
    for layer, warning in layers:
      # Only the environment holds nothing but strings.
      for bad in typos if layer == "env" else (*typos, 0, 1, [], ["true"], {"on": True}):
        with self.subTest(layer=layer, bad=bad):
          for res in resolve(**{layer: bad}):
            # The warning never repeats the value.
            self.assertEqual((res.enabled, res.warnings), (False, [warning]))
            # It counts as the explicit false would, for what follows from one.
            self.assertIs(res.workspace_opt_out, layer == "local")
            self.assertIs("env:kill_switch" in res.source_chain, layer == "env")
          if layer == "local":
            self.assertIs(resolve(local=bad)[0].workspace_enabled_false, True)

    # As with an explicit false, a layer that takes precedence can still turn
    # tracing on after a typo in the defaults, but not after one anywhere else.
    for values, enabled in (
        ({"defaults": "falze", "rule": True}, True),
        ({"defaults": "falze", "env": "true"}, True),
        ({"rule": "falze", "env": "true"}, False),
        ({"rule": "falze", "local": True}, False),
        ({"local": "falze", "env": "true"}, False),
        ({"rule": True, "env": "falze"}, False),
    ):
      with self.subTest(values=values):
        for res in resolve(**values):
          self.assertIs(res.enabled, enabled)
          self.assertTrue(any(w.startswith("Invalid ") for w in res.warnings), res.warnings)

    # Any case and outer spaces are fine, and a null or blank value is unset.
    for value, enabled in ((" TRUE ", True), ("On", True), (" No ", False), ("  ", None)):
      for layer, _ in layers:
        with self.subTest(layer=layer, value=value):
          want = layer != "defaults" if enabled is None else enabled
          for res in resolve(**{layer: value}):
            self.assertEqual((res.enabled, res.warnings), (want, []))
    cfg_path.write_text(
        json.dumps({
            "defaults": {**dest, "enabled": True}, "projects": {str(ws): {"enabled": None}}
        }),
        encoding="utf-8",
    )
    ws_cfg.write_text(json.dumps({"enabled": None}), encoding="utf-8")
    for res in self._resolve_with_both(ws, cfg_path):
      self.assertEqual((res.enabled, res.warnings), (True, []))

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

  def test_unrecognized_privacy_mode_fails_closed_in_every_layer(self) -> None:
    """A privacy_mode typo records metadata only and warns; it never means full."""
    ws = self.root / "work" / "repo-privacy-typo"
    (ws / ".agents").mkdir(parents=True)
    ws_cfg = ws / ".agents" / "bqaa.json"
    cfg_path = self.root / "privacy_typo.json"
    dest = {"enabled": True, "gcp_project": "p", "dataset": "d"}
    tail = " value: failing closed with privacy_mode=metadata_only (expected full or metadata_only)"
    in_tail = tail.replace(" value:", " value in {}:")

    def resolve(
        defaults: Any = None, rule: Any = None, local: Any = None, env: str | None = None
    ) -> tuple[Any, Any]:
      """Resolves with privacy_mode set to each value given, in its layer."""
      layers = [{} if v is None else {"privacy_mode": v} for v in (defaults, rule, local)]
      cfg_path.write_text(
          json.dumps({"defaults": {**dest, **layers[0]}, "projects": {str(ws): layers[1]}}),
          encoding="utf-8",
      )
      ws_cfg.write_text(json.dumps(layers[2]), encoding="utf-8")
      env_map = dict(self.base_env)
      if env is not None:
        env_map["BQAA_PRIVACY_MODE"] = env
      return self._resolve_with_both(ws, cfg_path, env=env_map)

    layers = (
        ("defaults", "Invalid privacy_mode" + in_tail.format("global:defaults")),
        ("rule", "Invalid privacy_mode" + in_tail.format("global:project")),
        ("local", "Invalid workspace-local privacy_mode" + tail),
        ("env", "Invalid BQAA_PRIVACY_MODE" + tail),
    )
    typos: tuple[Any, ...] = ("metadata-only", "metadata only", "none", "\x1b[31msecret_val_999")
    for layer, warning in layers:
      # Only the environment holds nothing but strings.
      for bad in typos if layer == "env" else (*typos, 0, True, ["full"], {"mode": "full"}):
        with self.subTest(layer=layer, bad=bad):
          for res in resolve(**{layer: bad}):
            # The warning never repeats the value.
            self.assertEqual((res.privacy_mode, res.warnings), ("metadata_only", [warning]))
            self.assertTrue(res.enabled)
            if layer == "env":
              self.assertIn("env", res.source_chain)

    # As with dry_run, a valid value in a layer that takes precedence still applies,
    # but the workspace-local config cannot weaken what a typo tightened.
    for values, mode in (
        ({"defaults": "metadata-only", "env": "full"}, "full"),
        ({"env": "metadata-only", "rule": "full"}, "full"),
        ({"rule": "metadata-only", "local": "full"}, "metadata_only"),
    ):
      with self.subTest(values=values):
        for res in resolve(**values):
          self.assertEqual(res.privacy_mode, mode)
          self.assertTrue(any(w.startswith("Invalid ") for w in res.warnings), res.warnings)

    # Any case and outer spaces are fine, and a null or blank value is unset.
    for value, mode in ((" Metadata_Only ", "metadata_only"), (" FULL ", "full"), ("  ", "full")):
      for layer, _ in layers:
        with self.subTest(layer=layer, value=value):
          for res in resolve(**{layer: value}):
            self.assertEqual((res.privacy_mode, res.warnings), (mode, []))
    cfg_path.write_text(
        json.dumps({
            "defaults": {**dest, "privacy_mode": "metadata_only"},
            "projects": {str(ws): {"privacy_mode": None}},
        }),
        encoding="utf-8",
    )
    ws_cfg.write_text(json.dumps({"privacy_mode": None}), encoding="utf-8")
    for res in self._resolve_with_both(ws, cfg_path):
      self.assertEqual((res.privacy_mode, res.warnings), ("metadata_only", []))

  def test_routing_configs_match_resolve_config_for_each_project_rule(self) -> None:
    """routing_configs gives what each project rule resolves to, as resolve_config does.

    First for a workspace that no rule applies to, then, in sorted key order,
    for a workspace that one rule applies to and that has no workspace-local
    config. Keys that name no directory, and entries that are not rules, are
    skipped, as resolve_config skips them. BQAA_TRACE_ENABLED applies after
    the rule, turning tracing on or off.
    """
    rules = {
        str(self.root / "a"): {
            "enabled": True,
            "gcp_project": "p-a",
            "http_endpoint": "https://a.example.test",
            "access_token_command": ["tok-a"],
        },
        str(self.root / "b"): {"dataset": "ds_b", "tags": {"team": "b"}},
        str(self.root / "c"): {
            "enabled": False,
            "dry_run": True,
            "allow_workspace_destination_override": True,
        },
        "~/d": {"privacy_mode": "metadata_only", "batch_size": 7, "spool_dir": "~/spool-d"},
        str(self.root / "f"): {"enabled": "falze", "gcp_project": "p-f"},
    }
    skipped = {
        "": {"enabled": True},
        "   ": {"enabled": True},
        "~nosuchuser_bqaa/x": {"enabled": True},
        str(self.root / "e"): "not a rule",
    }
    fields = (
        "enabled", "dry_run", "gcp_project", "dataset", "table", "location", "http_endpoint",
        "access_token_command", "allow_workspace_destination_override", "privacy_mode",
        "tags", "batch_size", "spool_dir", "spool_dir_source", "state_dir", "http_timeout_s",
        "source_chain", "warnings",
    )
    cfg_path = str(self.root / "routing.json")
    workspaces = [
        config._expand_path(key, self.base_env) / "ws" for key in sorted(rules)
    ]
    for ws in workspaces:
      ws.mkdir(parents=True)
    for defaults in ({}, {"defaults": {"gcp_project": "p-def", "dataset": "ds"}}):
      doc = {**defaults, "projects": {**rules, **skipped}}
      for env_extra in (
          {},
          {"BQAA_TRACE_ENABLED": "true"},
          {"BQAA_TRACE_ENABLED": "false"},
          {"BQAA_TRACE_ENABLED": "disabled"},
          {"BQAA_TRACE_ENABLED": "true", "BQAA_PROJECT_ID": "p-env"},
          {"BQAA_HTTP_ENDPOINT": "https://env.example.test"},
      ):
        env = {**self.base_env, **env_extra}
        with self.subTest(defaults=bool(defaults), env=env_extra):
          got = config.routing_configs(doc, env=env, config_path=cfg_path)
          want = [config.resolve_config(env=env, config_path=cfg_path, global_config=doc)]
          want.extend(
              config.resolve_config(
                  workspace_paths=[str(ws)], env=env, config_path=cfg_path, global_config=doc
              )
              for ws in workspaces
          )
          self.assertEqual(
              [{f: getattr(c, f) for f in fields} for c in got],
              [{f: getattr(c, f) for f in fields} for c in want],
          )
    self.assertEqual(
        len(config.routing_configs({"projects": ["not", "a", "mapping"]}, env=self.base_env)), 1
    )

  def test_malformed_non_mapping_tags_emit_warnings_across_all_layers(self) -> None:
    """Malformed non-mapping tags warn in global defaults, project rules, and workspace-local."""
    ws = self.root / "work" / "repo-bad-tags"
    (ws / ".agents").mkdir(parents=True)
    ws_cfg = ws / ".agents" / "bqaa.json"
    cfg_path = self.root / "bad_tags.json"
    base_dest = {"enabled": True, "gcp_project": "p", "dataset": "d"}
    bad_tags_values: tuple[Any, ...] = (
        ["a=b"],
        [],
        "env=prod",
        "",
        42,
        0,
        True,
        False,
    )
    cases = (
        ("defaults", "global:defaults"),
        ("project", "global:project"),
        ("local", "workspace-local config"),
    )
    for layer_name, expected_src in cases:
      for bad_val in bad_tags_values:
        with self.subTest(layer=layer_name, bad_val=bad_val):
          doc: dict[str, Any] = {
              "version": 1,
              "defaults": dict(base_dest),
              "projects": {str(ws): {}},
          }
          local_doc: dict[str, Any] = {}
          if layer_name == "defaults":
            doc["defaults"]["tags"] = bad_val
          elif layer_name == "project":
            doc["projects"][str(ws)]["tags"] = bad_val
          else:
            local_doc["tags"] = bad_val
          cfg_path.write_text(json.dumps(doc), encoding="utf-8")
          ws_cfg.write_text(json.dumps(local_doc), encoding="utf-8")
          for res in self._resolve_with_both(ws, cfg_path, env=self.base_env):
            self.assertEqual(res.tags, {})
            self.assertIn(
                f"Ignored tags in {expected_src}: expected a JSON object",
                res.warnings,
            )

    # Valid empty mapping, null, and valid string mapping emit no tags warnings.
    for valid_tags, expected in ((None, {}), ({}, {}), ({"env": "dev"}, {"env": "dev"})):
      with self.subTest(valid_tags=valid_tags):
        cfg_path.write_text(
            json.dumps({
                "version": 1,
                "defaults": {**base_dest, "tags": valid_tags},
                "projects": {str(ws): {"tags": valid_tags}},
            }),
            encoding="utf-8",
        )
        ws_cfg.write_text(json.dumps({"tags": valid_tags}), encoding="utf-8")
        for res in self._resolve_with_both(ws, cfg_path, env=self.base_env):
          self.assertEqual(res.tags, expected)
          self.assertEqual(res.warnings, [])

  def test_unknown_keys_in_global_config_emit_warnings(self) -> None:
    """Unknown/misspelled keys in top-level, defaults, and matched project rules emit warnings."""
    ws = self.root / "work" / "repo-unknown-keys"
    ws.mkdir(parents=True)
    cfg_path = self.root / "unknown_global_keys.json"
    cfg_path.write_text(
        json.dumps({
            "version": 1,
            "gcp_project": "misplaced-top-level",
            "projcts": {},
            "defaults": {
                "enabled": True,
                "gcp_project": "demo-gcp",
                "dataset": "agent_analytics",
                "project_id": "typo-in-defaults",
            },
            "projects": {
                str(ws): {
                    "datset": "typo-in-project",
                }
            },
        }),
        encoding="utf-8",
    )
    for res in self._resolve_with_both(ws, cfg_path, env=self.base_env):
      self.assertEqual(res.config_path, str(cfg_path))
      self.assertIn("Ignored unknown global config key: gcp_project", res.warnings)
      self.assertIn("Ignored unknown global config key: projcts", res.warnings)
      self.assertIn("Ignored unknown key in global:defaults: project_id", res.warnings)
      self.assertIn("Ignored unknown key in global:project: datset", res.warnings)

    # Every documented global top-level and layer key produces zero warnings.
    abs_spool = str(self.root / "valid_spool")
    abs_state = str(self.root / "valid_state")
    valid_layer = {
        "enabled": True,
        "dry_run": False,
        "agy_project": "repo-unknown-keys",
        "gcp_project": "demo-gcp",
        "dataset": "agent_analytics",
        "table": "agent_events",
        "location": "EU",
        "privacy_mode": "full",
        "tags": {"team": "platform"},
        "auto_create_table": True,
        "partition_expiration_days": 30,
        "user_id": "tester",
        "record_hostname": False,
        "access_token_command": ["echo", "tok"],
        "spool_dir": abs_spool,
        "state_dir": abs_state,
        "http_endpoint": "https://bigquery.googleapis.com",
        "batch_size": 100,
        "max_batch_bytes": 1024 * 1024,
        "max_row_bytes": 256 * 1024,
        "max_retry_age_s": 3600,
        "http_timeout_s": 10.0,
        "allow_workspace_destination_override": False,
    }
    cfg_valid = self.root / "all_valid_global_keys.json"
    cfg_valid.write_text(
        json.dumps({
            "version": 1,
            "allow_workspace_destination_override": False,
            "defaults": valid_layer,
            "projects": {str(ws): valid_layer},
        }),
        encoding="utf-8",
    )
    for res in self._resolve_with_both(ws, cfg_valid, env=self.base_env):
      self.assertEqual(res.warnings, [])

  def test_redact_config_warning_redacts_unknown_keys_and_custom_paths(self) -> None:
    """redact_config_warning hides arbitrary unknown keys and custom config filenames."""
    import bqaa_agy  # noqa: PLC0415
    import hook_entrypoint  # noqa: PLC0415
    import trace_inspector  # noqa: PLC0415

    # All four copies of the known-setting allowlist must stay identical.
    self.assertEqual(config.KNOWN_SETTING_NAMES, bqaa_agy._SETTING_NAMES)
    self.assertEqual(config.KNOWN_SETTING_NAMES, trace_inspector._SETTING_NAMES)
    self.assertEqual(config.KNOWN_SETTING_NAMES, hook_entrypoint._SETTING_NAMES)

    # Known setting names stay visible so misplaced settings can be fixed.
    for kept in (
        "Ignored unknown global config key: gcp_project",
        "Ignored unknown key in global:defaults: version",
        "Ignored unknown key in global:project: defaults",
        "Ignored disallowed workspace-local key: spool_dir",
        "Ignored forbidden workspace-local key: access_token_command",
    ):
      with self.subTest(kept=kept):
        self.assertEqual(config.redact_config_warning(kept), kept)

    # Unknown keys (arbitrary tokens, private paths, multi-line, empty) are redacted.
    for prefix in (
        "Ignored unknown global config key: ",
        "Ignored unknown key in global:defaults: ",
        "Ignored unknown key in global:project: ",
        "Ignored unknown key in config: ",
        "Ignored disallowed workspace-local key: ",
        "Ignored forbidden workspace-local key: ",
    ):
      for secret_key in (
          "pasted_cred_token_xyz",
          "/Users/alice/private/prod_creds.json",
          r"C:\Users\alice\secrets\key.pem",
          "line_one\nline_two_secret",
          "",
      ):
        with self.subTest(prefix=prefix, secret_key=secret_key):
          got = config.redact_config_warning(f"{prefix}{secret_key}")
          self.assertEqual(got, f"{prefix}[REDACTED] (see status)")

    # Custom config file names become (custom path); standard bqaa.json stays visible.
    for fn in (
        config.redact_config_warning,
        lambda w, config_name=None: hook_entrypoint._redact_config_warning(
            w, config_name=config_name, config_mod=None
        ),
    ):
      self.assertEqual(
          fn(
              "Ignoring invalid JSON in config file: secret-team.json",
              config_name="secret-team.json",
          ),
          "Ignoring invalid JSON in config file: (custom path)",
      )
      self.assertEqual(
          fn(
              "Unable to read config file secret-team.json: broken symlink",
              config_name="secret-team.json",
          ),
          "Unable to read config file (custom path): broken symlink",
      )
      self.assertEqual(
          fn(
              "Ignoring invalid JSON in config file: bqaa.json",
              config_name="bqaa.json",
          ),
          "Ignoring invalid JSON in config file: bqaa.json",
      )
      self.assertEqual(
          fn("Ignored unknown global config key: " + ("x" * 600)),
          "Ignored unknown global config key: [REDACTED] (see status)",
      )


if __name__ == "__main__":
  unittest.main()
