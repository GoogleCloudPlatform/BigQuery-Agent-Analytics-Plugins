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
    # 1. Windows ntpath.expanduser safety: nonexistent ~user stays unexpanded,
    #    ambient os.environ never leaks into explicit env={}, and sibling profiles
    #    only expand when os.path.isdir(str(guessed)) is True.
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
          PureWindowsPath(r"C:\Users\real_sibling\proj"),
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

    # 2. Simulated Windows parity table (adversarial isdir=True for escape paths).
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
          ("~other//cfg.json", win_env, r"C:\Users\other\cfg.json"),
          ("~john.doe//cfg.json", win_env, r"C:\Users\john.doe\cfg.json"),
          ("~unknown/x", win_env, str(PureWindowsPath("~unknown/x"))),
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


if __name__ == "__main__":
  unittest.main()
