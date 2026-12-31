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

"""Unit and E2E tests for bqaa_agy.py init wizard and partition retention."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import contextlib
import copy
import gc
import http.server
import io
import json
import os
import stat
import subprocess
import tempfile
import threading
import types
import unittest
import weakref
from pathlib import Path
from typing import Any
from unittest import mock

_TESTS_DIR = Path(__file__).resolve().parent
_PLUGIN_ROOT = _TESTS_DIR.parent
_SCRIPTS_DIR = _PLUGIN_ROOT / "scripts"
_CLI_PATH = _SCRIPTS_DIR / "bqaa_agy.py"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import bigquery_rest  # noqa: E402
import bqaa_agy  # noqa: E402
import config  # noqa: E402
import drainer  # noqa: E402
import init_wizard  # noqa: E402
import spool  # noqa: E402
import state  # noqa: E402


class MockBigQueryServer:
    """Loopback BigQuery REST v2 server recording GET/POST requests and payloads."""

    def __init__(self) -> None:
        self.dataset_status = 200
        self.table_status = 200
        self.create_table_status = 200
        self.insert_status = 200
        self.insert_status_queue: list[tuple[int, str]] = []
        self.insert_body: Any = {}
        self.requests: list[tuple[str, str, dict[str, Any] | None]] = []
        self.created_tables: list[dict[str, Any]] = []
        self.inserted_rows: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), self._make_handler()
        )
        # A short poll interval keeps shutdown() in tearDown from waiting up to
        # the default 0.5s for the serve loop to notice.
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.01},
            daemon=True,
        )
        self._thread.start()

    @property
    def base_url(self) -> str:
        host, port = self._server.server_address
        return f"http://{host}:{port}/bigquery/v2"

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)

    def _make_handler(self) -> type[http.server.BaseHTTPRequestHandler]:
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                with parent._lock:
                    parent.requests.append(("GET", self.path, None))
                    if "/tables/" in self.path:
                        status = parent.table_status
                        msg = "Not found: Table p:d.t"
                    else:
                        status = parent.dataset_status
                        msg = "Not found: Dataset p:d"
                body = (
                    b"{}"
                    if 200 <= status < 300
                    else json.dumps({"error": {"code": status, "message": msg}}).encode("utf-8")
                )
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length) if length > 0 else b""
                parsed = json.loads(raw.decode("utf-8")) if raw else {}
                with parent._lock:
                    parent.requests.append(("POST", self.path, parsed))
                    if self.path.endswith("/insertAll"):
                        if parent.insert_status_queue:
                            status, err_msg = parent.insert_status_queue.pop(0)
                        else:
                            status, err_msg = parent.insert_status, f"Insert failed HTTP {parent.insert_status}"
                        if status == 200:
                            for entry in parsed.get("rows", []):
                                parent.inserted_rows.append(entry)
                            resp_body = parent.insert_body
                        else:
                            resp_body = {
                                "error": {
                                    "code": status,
                                    "message": err_msg,
                                }
                            }
                    elif self.path.endswith("/tables"):
                        status = parent.create_table_status
                        if 200 <= status < 300:
                            parent.created_tables.append(parsed)
                            parent.table_status = 200
                            resp_body = parsed
                        else:
                            resp_body = {
                                "error": {
                                    "code": status,
                                    "message": f"Create table failed HTTP {status}",
                                }
                            }
                    else:
                        status = 404
                        resp_body = {"error": {"code": 404, "message": "Unknown path"}}
                body = json.dumps(resp_body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        return Handler


def _windows_env_passthrough(target: dict[str, str]) -> None:
    if os.name != "nt":
        return
    present_lower = {k.lower() for k in target}
    for key in (
        "SYSTEMROOT",
        "SYSTEMDRIVE",
        "COMSPEC",
        "PATHEXT",
        "WINDIR",
        "TEMP",
        "TMP",
    ):
        for orig_k, orig_v in os.environ.items():
            if orig_k.lower() == key.lower() and orig_k.lower() not in present_lower:
                target[orig_k] = orig_v
                present_lower.add(orig_k.lower())
                break


class TestInitWizard(unittest.TestCase):
    """Tests bqaa_agy.py init wizard, retention config, REST payload, and SKILL.md."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.home = self.root / "home"
        self.home.mkdir(parents=True)
        self.workspace = self.root / "work" / "payments-service"
        self.workspace.mkdir(parents=True)
        self.config_path = self.home / ".gemini" / "config" / "bqaa.json"
        self.spool_dir = self.root / "spool"
        self.state_dir = self.root / "state"
        self.server = MockBigQueryServer()
        self.fake_token = "test-loopback-smoke-token-secret-12345"
        self.base_env: dict[str, str] = {
            "HOME": str(self.home),
            "USERPROFILE": str(self.home),
            "TMPDIR": str(self.root),
            "TEMP": str(self.root),
            "TMP": str(self.root),
            "BQAA_SPOOL_DIR": str(self.spool_dir),
            "BQAA_STATE_DIR": str(self.state_dir),
            "BQAA_BIGQUERY_API_BASE": self.server.base_url,
            "BQAA_ACCESS_TOKEN": self.fake_token,
            "PYTHONDONTWRITEBYTECODE": "1",
            "PATH": os.environ.get("PATH", ""),
        }
        _windows_env_passthrough(self.base_env)
        if self._testMethodName != "test_write_init_config_fsyncs_directory_after_rename_best_effort":
            for patcher in (
                mock.patch.object(os, "fsync", lambda _fd: None),
                mock.patch.object(init_wizard, "_fsync_dir_best_effort", lambda **_kw: None),
                mock.patch.object(state, "_fsync_dir", lambda _path: None),
                mock.patch.object(spool, "_fsync_dir", lambda _path: None),
            ):
                patcher.start()
                self.addCleanup(patcher.stop)

    def tearDown(self) -> None:
        self.server.close()
        self._tmp.cleanup()

    def _run_cli(
        self,
        args: list[str],
        *,
        env: dict[str, str] | None = None,
        stdin_text: str | None = None,
        in_process: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        run_env = dict(self.base_env if env is None else env)
        if not in_process or stdin_text is not None or not self.workspace.is_dir():
            return subprocess.run(
                [sys.executable, "-B", str(_CLI_PATH), *args],
                cwd=str(self.workspace),
                env=run_env,
                input=stdin_text,
                capture_output=True,
                text=True,
                timeout=30,
            )
        prev_cwd = os.getcwd()
        out, err = io.StringIO(), io.StringIO()
        try:
            os.chdir(str(self.workspace))
            with (
                mock.patch.dict(os.environ, run_env, clear=True),
                mock.patch.object(sys, "argv", [str(_CLI_PATH), *args]),
                mock.patch("sys.stdout", out),
                mock.patch("sys.stderr", err),
            ):
                try:
                    rc = int(bqaa_agy.main(list(args)))
                except SystemExit as exc:
                    if exc.code is None:
                        rc = 0
                    elif isinstance(exc.code, int):
                        rc = exc.code
                    else:
                        err.write(f"{exc.code}\n")
                        rc = 1
        finally:
            os.chdir(prev_cwd)
        return subprocess.CompletedProcess(
            [sys.executable, "-B", str(_CLI_PATH), *args],
            rc,
            out.getvalue(),
            err.getvalue(),
        )

    def test_strict_validators_accept_valid_and_reject_invalid_inputs(self) -> None:
        # Valid inputs.
        self.assertEqual(init_wizard.validate_gcp_project("my-gcp-project-1"), "my-gcp-project-1")
        self.assertEqual(
            init_wizard.validate_gcp_project("example.com:legacy-proj"),
            "example.com:legacy-proj",
        )
        self.assertEqual(init_wizard.validate_dataset_id("agent_analytics_v2"), "agent_analytics_v2")
        self.assertEqual(init_wizard.validate_table_id("agent_events-v2"), "agent_events-v2")
        self.assertEqual(init_wizard.validate_agy_project("payments.service_1"), "payments.service_1")
        self.assertEqual(init_wizard.validate_privacy_mode("FULL"), "full")
        self.assertEqual(init_wizard.validate_privacy_mode(" metadata_only "), "metadata_only")
        self.assertIsNone(init_wizard.validate_partition_expiration_days(None))
        self.assertIsNone(init_wizard.validate_partition_expiration_days(""))
        self.assertIsNone(init_wizard.validate_partition_expiration_days("   "))
        self.assertEqual(init_wizard.validate_partition_expiration_days(1), 1)
        self.assertEqual(init_wizard.validate_partition_expiration_days("90"), 90)
        self.assertEqual(init_wizard.validate_partition_expiration_days(36_500), 36_500)

        # Invalid GCP project IDs.
        for bad_proj in (
            "",
            "   ",
            "abc",
            "UpperCase-Proj",
            "123starts-with-digit",
            "ends-with-hyphen-",
            "has space",
            "../escape",
            "a" * 31,
            "example..com:proj",
            123,
        ):
            with self.subTest(bad_project=bad_proj):
                with self.assertRaises(ValueError):
                    init_wizard.validate_gcp_project(bad_proj)

        # Invalid dataset IDs.
        for bad_ds in ("", "has-hyphen", "has space", "a.b", "../ds", "a" * 1025, 42):
            with self.subTest(bad_dataset=bad_ds):
                with self.assertRaises(ValueError):
                    init_wizard.validate_dataset_id(bad_ds)

        # Invalid table IDs.
        for bad_tbl in ("", "has space", "tbl.dot", "tbl$20260101", "../tbl", "t" * 1025, None):
            with self.subTest(bad_table=bad_tbl):
                with self.assertRaises(ValueError):
                    init_wizard.validate_table_id(bad_tbl)

        # Invalid agy_project labels.
        for bad_agy in ("", "-leading-dash", ".leading-dot", "bad/slash", "has space", "a" * 129, 99):
            with self.subTest(bad_agy_project=bad_agy):
                with self.assertRaises(ValueError):
                    init_wizard.validate_agy_project(bad_agy)

        # Invalid privacy_mode values.
        for bad_pm in ("", "partial", "none", "off", True, 1, None):
            with self.subTest(bad_privacy_mode=bad_pm):
                with self.assertRaises(ValueError):
                    init_wizard.validate_privacy_mode(bad_pm)

        # Invalid partition_expiration_days values.
        for bad_exp in (
            0,
            -1,
            -90,
            True,
            False,
            1.5,
            "0",
            "-1",
            "abc",
            "3.5",
            "True",
            36_501,
            "36501",
            10**20,
            "9" * 5000,
            ["90"],
            {"days": 90},
        ):
            with self.subTest(bad_partition_expiration_days=repr(bad_exp)[:40]):
                with self.assertRaises(ValueError):
                    init_wizard.validate_partition_expiration_days(bad_exp)

    def test_init_flags_an_unrecognized_enabled_as_doctor_does(self) -> None:
        """init warns about an enabled typo it leaves in place, and checks it as doctor.

        A new project entry turns tracing on over a typo in the defaults, which
        `doctor` fails, so init fails too and sends no smoke event. A typo that
        keeps tracing off is only a warning in both.
        """
        dest = {"gcp_project": "demo-gcp-proj", "dataset": "agent_analytics"}
        on, typo = {**dest, "enabled": True}, {**dest, "enabled": "falze"}
        tail = ": failing closed with enabled=false (expected true or false)"
        in_defaults = "Invalid enabled value in global:defaults" + tail
        in_workspace = "Invalid workspace-local enabled value" + tail
        in_env = "Invalid BQAA_TRACE_ENABLED value" + tail
        trace_typo = {"BQAA_TRACE_ENABLED": "disabled"}
        # (label, defaults, workspace-local config, environment, init flags, warnings about
        #  a typo, tracing on)
        cases: tuple[tuple[str, dict, dict, dict, list[str], list[str], bool], ...] = (
            ("defaults", typo, {}, {}, [], [in_defaults], True),
            ("defaults, preview", typo, {}, {}, ["--dry-run"], [in_defaults], True),
            ("defaults, no doctor", typo, {}, {}, ["--skip-doctor"], [in_defaults], True),
            ("workspace", on, {"enabled": "falze"}, {}, [], [in_workspace], False),
            ("environment", on, {}, trace_typo, [], [in_env], False),
            ("all", typo, {"enabled": 1}, trace_typo, [], [in_defaults, in_workspace, in_env], False),
            # --global replaces the typo in the defaults, and valid values add nothing.
            ("defaults, replaced", typo, {}, {}, ["--global"], [], True),
            ("no typo", on, {}, {}, [], [], True),
            ("opt-out", on, {"enabled": False}, {}, [], [], False),
        )
        local = self.workspace / ".agents" / "bqaa.json"
        local.parent.mkdir()
        self.config_path.parent.mkdir(parents=True)
        where = ["--workspace", str(self.workspace), "--config", str(self.config_path)]
        for label, defaults, ws_layer, extra_env, flags, invalid, enabled in cases:
            with self.subTest(label):
                self.server.inserted_rows.clear()
                self.config_path.write_text(json.dumps({"defaults": defaults}), encoding="utf-8")
                local.write_text(json.dumps(ws_layer), encoding="utf-8")
                env = {**self.base_env, **extra_env}
                init = ["init", "--non-interactive", *where, "--project", "demo-gcp-proj", *flags]
                proc = self._run_cli([*init, "--json"], env=env)
                payload = json.loads(proc.stdout)
                self.assertIs(payload["effective"]["enabled"], enabled)
                self.assertEqual(
                    [w for w in payload["warnings"] if w.startswith("Invalid ")], invalid
                )
                # What `doctor` says about the config that init wrote.
                doctor = self._run_cli(["doctor", *where, "--json"], env=env)
                want = [c for c in json.loads(doctor.stdout)["checks"] if c["name"] == "enabled"]
                if "--dry-run" in flags:
                    # A preview saves nothing, so `doctor` still sees tracing off.
                    self.assertEqual([c["advisory"] for c in want], [True])
                    want = [{**c, "advisory": False} for c in want]
                elif "--skip-doctor" not in flags:
                    self.assertEqual(proc.returncode, doctor.returncode, proc.stdout)
                self.assertEqual(
                    [(c["ok"], c["advisory"], c["detail"]) for c in want],
                    [(False, not enabled, "; ".join(invalid))] if invalid else [],
                )
                if "--skip-doctor" in flags:
                    self.assertEqual(payload["doctor"]["checks"], [])
                    continue
                got = [c for c in payload["doctor"]["checks"] if c["name"] == "enabled"]
                self.assertEqual(got, want)
                failed = bool(invalid) and enabled
                self.assertEqual((proc.returncode, payload["ok"]), (int(failed), not failed))
                sent = enabled and not failed
                self.assertEqual(len(self.server.inserted_rows), int(sent))
                text = self._run_cli(init, env=env).stdout
                for warning in invalid:
                    self.assertIn(f"  Warning: {warning}\n", text)
                if invalid:
                    marker = "FAIL" if enabled else "WARN"
                    self.assertIn(f"    [{marker}] enabled: {'; '.join(invalid)}\n", text)

    def test_config_partition_expiration_days_precedence_and_workspace_boundary(self) -> None:
        # Global defaults -> env -> project rule (and null clears default).
        cfg_path = config.save_global_config(
            {
                "defaults": {
                    "enabled": True,
                    "gcp_project": "demo-gcp-proj",
                    "partition_expiration_days": 90,
                },
                "projects": {
                    str(self.workspace): {
                        "partition_expiration_days": 30,
                    },
                },
            },
            config_path=self.config_path,
            env=self.base_env,
        )
        resolved = config.resolve_config(
            workspace_paths=[str(self.workspace)],
            env=self.base_env,
            config_path=str(cfg_path),
        )
        self.assertEqual(resolved.partition_expiration_days, 30)
        self.assertEqual(resolved.warnings, [])

        # Env BQAA_PARTITION_EXPIRATION_DAYS applies when project rule does not override.
        other_ws = self.root / "work" / "other-ws"
        other_ws.mkdir(parents=True)
        env_with_exp = {**self.base_env, "BQAA_PARTITION_EXPIRATION_DAYS": "180"}
        resolved_env = config.resolve_config(
            workspace_paths=[str(other_ws)],
            env=env_with_exp,
            config_path=str(cfg_path),
        )
        self.assertEqual(resolved_env.partition_expiration_days, 180)

        # Invalid env value emits warning and leaves valid default intact.
        env_bad_exp = {**self.base_env, "BQAA_PARTITION_EXPIRATION_DAYS": "-5"}
        resolved_bad_env = config.resolve_config(
            workspace_paths=[str(other_ws)],
            env=env_bad_exp,
            config_path=str(cfg_path),
        )
        self.assertEqual(resolved_bad_env.partition_expiration_days, 90)
        self.assertTrue(
            any("BQAA_PARTITION_EXPIRATION_DAYS" in w for w in resolved_bad_env.warnings),
            resolved_bad_env.warnings,
        )

        # Project rule with null clears global default.
        config.save_global_config(
            {
                "defaults": {
                    "enabled": True,
                    "gcp_project": "demo-gcp-proj",
                    "partition_expiration_days": 90,
                },
                "projects": {
                    str(self.workspace): {
                        "partition_expiration_days": None,
                    },
                },
            },
            config_path=self.config_path,
            env=self.base_env,
        )
        resolved_null = config.resolve_config(
            workspace_paths=[str(self.workspace)],
            env=self.base_env,
            config_path=str(cfg_path),
        )
        self.assertIsNone(resolved_null.partition_expiration_days)

        # Workspace-local config cannot set partition_expiration_days.
        (other_ws / ".agents").mkdir(parents=True)
        (other_ws / ".agents" / "bqaa.json").write_text(
            json.dumps({"partition_expiration_days": 7}),
            encoding="utf-8",
        )
        resolved_ws = config.resolve_config(
            workspace_paths=[str(other_ws)],
            env=self.base_env,
            config_path=str(cfg_path),
        )
        self.assertEqual(resolved_ws.partition_expiration_days, 90)
        self.assertTrue(
            any(
                "Ignored disallowed workspace-local key: partition_expiration_days" in w
                for w in resolved_ws.warnings
            ),
            resolved_ws.warnings,
        )

    def test_ensure_table_and_create_body_emit_or_omit_expiration_ms(self) -> None:
        # Without partition_expiration_days -> omit expirationMs.
        body_no_exp = json.loads(
            bigquery_rest.build_create_table_body(
                "demo-gcp-proj", "agent_analytics", "agent_events"
            ).decode("utf-8")
        )
        self.assertEqual(
            body_no_exp["timePartitioning"],
            {"type": "DAY", "field": "timestamp"},
        )
        self.assertNotIn("expirationMs", body_no_exp["timePartitioning"])

        # With partition_expiration_days=90 -> string int64 milliseconds.
        body_90d = json.loads(
            bigquery_rest.build_create_table_body(
                "demo-gcp-proj",
                "agent_analytics",
                "agent_events",
                partition_expiration_days=90,
            ).decode("utf-8")
        )
        self.assertEqual(
            body_90d["timePartitioning"],
            {
                "type": "DAY",
                "field": "timestamp",
                "expirationMs": str(90 * 86_400_000),
            },
        )
        self.assertIsInstance(body_90d["timePartitioning"]["expirationMs"], str)

        # Reject invalid values fail-closed.
        for bad in (0, -1, True, False, 36_501, "90"):
            with self.subTest(bad_rest_exp=bad):
                with self.assertRaises(ValueError):
                    bigquery_rest.build_create_table_body(
                        "demo-gcp-proj",
                        "agent_analytics",
                        "agent_events",
                        partition_expiration_days=bad,  # type: ignore[arg-type]
                    )

        # ensure_table live against MockBigQueryServer with & without expiration.
        client_with_exp = bigquery_rest.BigQueryRestClient(
            api_base=self.server.base_url,
            env=self.base_env,
            partition_expiration_days=45,
        )
        outcome1 = client_with_exp.ensure_table(
            "demo-gcp-proj", "agent_analytics", "agent_events"
        )
        self.assertEqual(outcome1.kind, "ok")
        self.assertEqual(len(self.server.created_tables), 1)
        self.assertEqual(
            self.server.created_tables[0]["timePartitioning"]["expirationMs"],
            str(45 * 86_400_000),
        )

        client_no_exp = bigquery_rest.BigQueryRestClient(
            api_base=self.server.base_url,
            env=self.base_env,
        )
        outcome2 = client_no_exp.ensure_table(
            "demo-gcp-proj", "agent_analytics", "agent_events_no_exp"
        )
        self.assertEqual(outcome2.kind, "ok")
        self.assertEqual(len(self.server.created_tables), 2)
        self.assertNotIn(
            "expirationMs",
            self.server.created_tables[1]["timePartitioning"],
        )

    def test_config_merge_preserves_unrelated_fields_sets_0600_and_refuses_symlinks(
        self,
    ) -> None:
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        existing_doc = {
            "version": 1,
            "allow_workspace_destination_override": True,
            "custom_top_level": {"keep": "me"},
            "defaults": {
                "enabled": False,
                "location": "EU",
                "tags": {"org": "data"},
            },
            "projects": {
                "/other/workspace": {
                    "enabled": True,
                    "gcp_project": "other-gcp-proj",
                    "dataset": "other_ds",
                },
                str(self.workspace): {
                    "tags": {"tier": "prod"},
                },
            },
        }
        self.config_path.write_text(json.dumps(existing_doc), encoding="utf-8")

        scope, entry, full = init_wizard.write_init_config(
            self.config_path,
            workspace=self.workspace,
            is_global=False,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            agy_project="payments-service",
            privacy_mode="metadata_only",
            partition_expiration_days=90,
        )
        self.assertEqual(scope, "project")
        self.assertEqual(entry["partition_expiration_days"], 90)
        self.assertEqual(entry["tags"], {"tier": "prod"})
        on_disk = json.loads(self.config_path.read_text(encoding="utf-8"))
        self.assertEqual(on_disk, full)
        self.assertTrue(on_disk["allow_workspace_destination_override"])
        self.assertEqual(on_disk["custom_top_level"], {"keep": "me"})
        self.assertEqual(on_disk["defaults"], existing_doc["defaults"])
        self.assertEqual(
            on_disk["projects"]["/other/workspace"],
            existing_doc["projects"]["/other/workspace"],
        )

        if os.name != "nt":
            mode = stat.S_IMODE(os.lstat(self.config_path).st_mode)
            self.assertEqual(mode, 0o600)

        # Corrupt existing JSON must fail closed rather than clobbering.
        bad_json_path = self.root / "corrupt" / "bqaa.json"
        bad_json_path.parent.mkdir(parents=True, exist_ok=True)
        bad_json_path.write_text("{not valid json", encoding="utf-8")
        with self.assertRaises(ValueError):
            init_wizard.write_init_config(
                bad_json_path,
                workspace=self.workspace,
                is_global=False,
                gcp_project="demo-gcp-proj",
                dataset="agent_analytics",
                table="agent_events",
                agy_project="payments-service",
                privacy_mode="full",
                partition_expiration_days=None,
            )

        # Symlink target file and symlink parent dir must be refused.
        if hasattr(os, "symlink"):
            with self.subTest(symlink_case="leaf_symlink"):
                outside_file = self.root / "outside_target.json"
                outside_file.write_text('{"sentinel": true}\n', encoding="utf-8")
                sym_cfg = self.root / "sym_leaf_dir" / "bqaa.json"
                sym_cfg.parent.mkdir(parents=True, exist_ok=True)
                try:
                    os.symlink(outside_file, sym_cfg)
                except OSError as exc:
                    if os.name != "nt" or getattr(exc, "winerror", None) != 1314:
                        raise
                    self.skipTest(f"symlink privilege unavailable: {exc}")
                with self.assertRaises(OSError):
                    init_wizard.write_init_config(
                        sym_cfg,
                        workspace=self.workspace,
                        is_global=False,
                        gcp_project="demo-gcp-proj",
                        dataset="agent_analytics",
                        table="agent_events",
                        agy_project="payments-service",
                        privacy_mode="full",
                        partition_expiration_days=None,
                    )
                self.assertEqual(
                    outside_file.read_text(encoding="utf-8"),
                    '{"sentinel": true}\n',
                )

            with self.subTest(symlink_case="parent_symlink"):
                outside_dir = self.root / "outside_cfg_dir"
                outside_dir.mkdir(parents=True, exist_ok=True)
                sym_parent = self.root / "sym_parent_home" / ".gemini" / "config"
                sym_parent.parent.mkdir(parents=True, exist_ok=True)
                try:
                    os.symlink(outside_dir, sym_parent)
                except OSError as exc:
                    if os.name != "nt" or getattr(exc, "winerror", None) != 1314:
                        raise
                    self.skipTest(f"symlink privilege unavailable: {exc}")
                with self.assertRaises(OSError):
                    init_wizard.write_init_config(
                        sym_parent / "bqaa.json",
                        workspace=self.workspace,
                        is_global=False,
                        gcp_project="demo-gcp-proj",
                        dataset="agent_analytics",
                        table="agent_events",
                        agy_project="payments-service",
                        privacy_mode="full",
                        partition_expiration_days=None,
                    )
                self.assertFalse((outside_dir / "bqaa.json").exists())

    def test_interactive_prompt_walkthrough_with_retry_and_live_smoke(self) -> None:
        # First answer for GCP project is invalid -> retries and accepts valid answer.
        # Empty answers for dataset/table/location/agy_project accept defaults; privacy=metadata_only; retention=60.
        stdin_buf = io.StringIO(
            "BAD_PROJ\n"
            "my-gcp-project-1\n"
            "\n"
            "\n"
            "\n"
            "\n"
            "metadata_only\n"
            "60\n"
        )
        prompt_buf = io.StringIO()
        self.server.table_status = 404  # Force ensure_table with 60d expirationMs.

        rc, payload, lines = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=self.config_path,
            plugin_root=_PLUGIN_ROOT,
            non_interactive=False,
            as_json=False,
            stdin=stdin_buf,
            stdout=prompt_buf,
            prompt_out=prompt_buf,
            env=self.base_env,
        )
        self.assertEqual(rc, 0, payload)
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["config_written"])
        self.assertEqual(payload["effective"]["gcp_project"], "my-gcp-project-1")
        self.assertEqual(payload["effective"]["dataset"], "agent_analytics")
        self.assertEqual(payload["effective"]["table"], "agent_events")
        self.assertEqual(payload["effective"]["agy_project"], "payments-service")
        self.assertEqual(payload["effective"]["privacy_mode"], "metadata_only")
        self.assertEqual(payload["effective"]["partition_expiration_days"], 60)
        self.assertIn("invalid input:", prompt_buf.getvalue())

        # Verify table was auto-created with 60d expirationMs and smoke event arrived.
        self.assertEqual(len(self.server.created_tables), 1)
        self.assertEqual(
            self.server.created_tables[0]["timePartitioning"]["expirationMs"],
            str(60 * 86_400_000),
        )
        self.assertEqual(len(self.server.inserted_rows), 1)
        inserted = self.server.inserted_rows[0]["json"]
        self.assertEqual(inserted["event_type"], "AGENT_STARTING")
        self.assertEqual(inserted["agent"], "payments-service")
        # metadata_only strips free-text content and keeps only byte counts.
        self.assertNotIn("bqaa init synthetic smoke event", inserted["content"] or "")
        self.assertEqual(json.loads(inserted["content"]), {"text_bytes": 31})
        attrs = json.loads(inserted["attributes"])
        self.assertTrue(attrs["smoke"])
        self.assertTrue(attrs["synthetic"])
        self.assertTrue(payload["smoke"]["ok"])
        self.assertTrue(payload["smoke"]["sent"])
        self.assertTrue(payload["smoke"]["table_created"])
        # Secret token must never appear in text or JSON output.
        rendered = json.dumps(payload) + "\n" + "\n".join(lines)
        self.assertNotIn(self.fake_token, rendered)

        # EOF on a required prompt (with no default project) fails closed.
        empty_cfg_path = self.root / "eof_home" / ".gemini" / "config" / "bqaa.json"
        with self.assertRaises(ValueError):
            init_wizard.run_init_wizard(
                workspace=self.workspace,
                config_path=empty_cfg_path,
                plugin_root=_PLUGIN_ROOT,
                non_interactive=False,
                stdin=io.StringIO(""),
                stdout=io.StringIO(),
                prompt_out=io.StringIO(),
                env={
                    k: v
                    for k, v in self.base_env.items()
                    if k not in ("BQAA_PROJECT_ID", "GCP_PROJECT_ID", "GOOGLE_CLOUD_PROJECT")
                },
            )

    def test_smoke_event_type_is_agent_starting_with_and_without_schema_module(self) -> None:
        cfg = config.ResolvedConfig(
            enabled=True,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
        )

        def smoke_event_type() -> str:
            return init_wizard.build_smoke_event_row(
                cfg, agy_project="payments-service", privacy_mode="full"
            )["event_type"]

        with self.subTest(row_builder="schema.make_row"):
            self.assertEqual(smoke_event_type(), "AGENT_STARTING")
        with self.subTest(row_builder="standalone fallback"), mock.patch.object(
            init_wizard, "_import_sibling", return_value=None
        ):
            self.assertEqual(smoke_event_type(), "AGENT_STARTING")

    def test_non_interactive_cli_live_success_failure_and_dry_run_zero_network(self) -> None:
        # 1. --dry-run must make ZERO HTTP calls, ZERO token calls, and NOT write config.
        with mock.patch.object(
            bigquery_rest.TokenProvider,
            "get_token",
            side_effect=AssertionError("dry-run must not fetch OAuth tokens"),
        ), mock.patch.object(
            bigquery_rest,
            "http_request",
            side_effect=AssertionError("dry-run must not perform HTTP requests"),
        ):
            rc_dry, payload_dry, _ = init_wizard.run_init_wizard(
                workspace=self.workspace,
                config_path=self.config_path,
                plugin_root=_PLUGIN_ROOT,
                gcp_project="demo-gcp-proj",
                dataset="agent_analytics",
                table="agent_events",
                agy_project="payments-service",
                privacy_mode="full",
                partition_expiration_days=90,
                non_interactive=True,
                dry_run=True,
                as_json=True,
                env=self.base_env,
            )
        self.assertEqual(rc_dry, 0, payload_dry)
        self.assertTrue(payload_dry["ok"])
        self.assertTrue(payload_dry["dry_run"])
        self.assertFalse(payload_dry["config_written"])
        self.assertFalse(self.config_path.exists())
        self.assertTrue(payload_dry["doctor"]["live_skipped"])
        self.assertTrue(payload_dry["smoke"]["dry_run"])
        self.assertFalse(payload_dry["smoke"]["sent"])
        self.assertEqual(self.server.requests, [])

        # 2. Subprocess CLI --non-interactive --json live success.
        proc = self._run_cli([
            "init",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
            "--project", "demo-gcp-proj",
            "--dataset", "agent_analytics",
            "--table", "agent_events",
            "--agy-project", "payments-service",
            "--privacy-mode", "full",
            "--partition-expiration-days", "30",
            "--non-interactive",
            "--json",
        ], in_process=False)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        cli_payload = json.loads(proc.stdout)
        self.assertTrue(cli_payload["ok"])
        self.assertTrue(cli_payload["config_written"])
        self.assertTrue(cli_payload["doctor"]["ok"])
        self.assertTrue(cli_payload["smoke"]["ok"])
        self.assertTrue(cli_payload["smoke"]["sent"])
        self.assertEqual(len(self.server.inserted_rows), 1)
        self.assertNotIn(self.fake_token, proc.stdout + proc.stderr)

        # 3. Live error fail-closed: missing dataset (HTTP 404) fails doctor and skips smoke.
        self.server.dataset_status = 404
        proc_fail_ds = self._run_cli([
            "init",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
            "--project", "demo-gcp-proj",
            "--dataset", "agent_analytics",
            "--non-interactive",
            "--json",
        ])
        self.assertEqual(proc_fail_ds.returncode, 1)
        fail_ds_payload = json.loads(proc_fail_ds.stdout)
        self.assertFalse(fail_ds_payload["ok"])
        self.assertFalse(fail_ds_payload["doctor"]["ok"])
        self.assertFalse(fail_ds_payload["smoke"]["ok"])
        self.assertEqual(fail_ds_payload["smoke"]["reason"], "doctor_failed")

        # 4. Live smoke failure fail-closed: insertAll returns HTTP 403.
        self.server.dataset_status = 200
        self.server.table_status = 200
        self.server.insert_status = 403
        proc_fail_smoke = self._run_cli([
            "init",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
            "--project", "demo-gcp-proj",
            "--dataset", "agent_analytics",
            "--non-interactive",
            "--json",
        ])
        self.assertEqual(proc_fail_smoke.returncode, 1)
        fail_smoke_payload = json.loads(proc_fail_smoke.stdout)
        self.assertFalse(fail_smoke_payload["ok"])
        self.assertTrue(fail_smoke_payload["doctor"]["ok"])
        self.assertFalse(fail_smoke_payload["smoke"]["ok"])
        self.assertEqual(fail_smoke_payload["smoke"]["status_code"], 403)

        # 5. Invalid CLI --partition-expiration-days returns exit 1 and JSON error.
        proc_bad_exp = self._run_cli([
            "init",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
            "--project", "demo-gcp-proj",
            "--partition-expiration-days", "-1",
            "--non-interactive",
            "--json",
        ])
        self.assertEqual(proc_bad_exp.returncode, 1)
        bad_exp_payload = json.loads(proc_bad_exp.stdout)
        self.assertFalse(bad_exp_payload["ok"])
        self.assertIn("partition_expiration_days", bad_exp_payload["error"])

        # 6. --skip-doctor and --skip-smoke succeed without hitting BigQuery.
        reqs_before = len(self.server.requests)
        proc_skip = self._run_cli([
            "init",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
            "--project", "demo-gcp-proj",
            "--skip-doctor",
            "--skip-smoke",
            "--non-interactive",
            "--json",
        ])
        self.assertEqual(proc_skip.returncode, 0, proc_skip.stderr + proc_skip.stdout)
        skip_payload = json.loads(proc_skip.stdout)
        self.assertTrue(skip_payload["ok"])
        self.assertTrue(skip_payload["doctor"]["skipped"])
        self.assertTrue(skip_payload["smoke"]["skipped"])
        self.assertEqual(len(self.server.requests), reqs_before)

    def test_skill_md_documents_init_wizard_flags_and_matches_cli_parser(self) -> None:
        skill_path = _PLUGIN_ROOT / "skills" / "bqaa-setup" / "SKILL.md"
        skill_text = skill_path.read_text(encoding="utf-8")

        required_tokens = (
            "bqaa_agy.py init",
            "--project",
            "--dataset",
            "--table",
            "--agy-project",
            "--privacy-mode",
            "--partition-expiration-days",
            "--non-interactive",
            "--dry-run",
            "--skip-doctor",
            "--skip-smoke",
            "--json",
            "BQAA_PARTITION_EXPIRATION_DAYS",
        )
        for token in required_tokens:
            with self.subTest(skill_token=token):
                self.assertIn(token, skill_text)

        # Verify parser accepts every documented init flag cleanly.
        parser = bqaa_agy.build_parser()
        parsed = parser.parse_args([
            "init",
            "--workspace", str(self.workspace),
            "--project", "demo-gcp-proj",
            "--dataset", "agent_analytics",
            "--table", "agent_events",
            "--agy-project", "payments-service",
            "--privacy-mode", "metadata_only",
            "--partition-expiration-days", "90",
            "--non-interactive",
            "--skip-doctor",
            "--skip-smoke",
            "--dry-run",
            "--json",
        ])
        self.assertEqual(parsed.command, "init")
        self.assertEqual(parsed.gcp_project, "demo-gcp-proj")
        self.assertEqual(parsed.partition_expiration_days, "90")
        self.assertTrue(parsed.non_interactive)
        self.assertTrue(parsed.skip_doctor)
        self.assertTrue(parsed.skip_smoke)
        self.assertTrue(parsed.dry_run)
        self.assertTrue(parsed.json)

    def test_drainer_preserves_project_scoped_partition_expiration_days_e2e(self) -> None:
        import drainer  # noqa: PLC0415
        import spool  # noqa: PLC0415

        # 1. init --non-interactive --partition-expiration-days 30 (project-scoped)
        proc = self._run_cli([
            "init",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
            "--project", "demo-gcp-proj",
            "--dataset", "agent_analytics",
            "--table", "agent_events",
            "--agy-project", "payments-service",
            "--partition-expiration-days", "30",
            "--non-interactive",
            "--skip-doctor",
            "--skip-smoke",
            "--json",
        ])
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        ws_cfg = config.resolve_config(
            workspace_paths=[str(self.workspace)],
            env=self.base_env,
            config_path=str(self.config_path),
        )
        self.assertEqual(ws_cfg.partition_expiration_days, 30)

        # Hook-style enqueue records resolved retention in envelope destination metadata.
        row = init_wizard.build_smoke_event_row(
            ws_cfg, agy_project="payments-service", privacy_mode="full"
        )
        enqueued = spool.enqueue_rows(ws_cfg, [row])
        self.assertEqual(len(enqueued), 1)
        dest_dir = spool.destination_dir(ws_cfg)

        # Spawn drainer.py --dest-dir ... --config ... WITHOUT --workspace or retention env!
        self.server.table_status = 404
        self.server.insert_status_queue = [(404, "Not found: Table demo-gcp-proj:agent_analytics.agent_events")]
        drainer_env = dict(self.base_env)
        drainer_env.pop("BQAA_PARTITION_EXPIRATION_DAYS", None)
        drain_proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(_SCRIPTS_DIR / "drainer.py"),
                "--dest-dir",
                str(dest_dir),
                "--config",
                str(self.config_path),
                "--once",
            ],
            env=drainer_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(drain_proc.returncode, 0, drain_proc.stderr + drain_proc.stdout)
        self.assertEqual(len(self.server.created_tables), 1)
        self.assertEqual(
            self.server.created_tables[0]["timePartitioning"].get("expirationMs"),
            str(30 * 86_400_000),
        )
        self.assertEqual(len(self.server.inserted_rows), 1)

        # 2. Inverse: defaults=90, project clears to null -> drainer creates table with NO expirationMs.
        ws2 = self.root / "work" / "no-retention-service"
        ws2.mkdir(parents=True)
        cfg2_path = self.root / "cfg2" / "bqaa.json"
        cfg2_path.parent.mkdir(parents=True)
        cfg2_path.write_text(
            json.dumps({
                "version": 1,
                "defaults": {
                    "enabled": True,
                    "gcp_project": "demo-gcp-proj",
                    "dataset": "agent_analytics",
                    "table": "agent_events_unbounded",
                    "partition_expiration_days": 90,
                },
                "projects": {
                    str(ws2): {
                        "enabled": True,
                        "gcp_project": "demo-gcp-proj",
                        "dataset": "agent_analytics",
                        "table": "agent_events_unbounded",
                        "partition_expiration_days": None,
                    }
                },
            }),
            encoding="utf-8",
        )
        ws2_cfg = config.resolve_config(
            workspace_paths=[str(ws2)],
            env=self.base_env,
            config_path=str(cfg2_path),
        )
        self.assertIsNone(ws2_cfg.partition_expiration_days)
        row2 = init_wizard.build_smoke_event_row(
            ws2_cfg, agy_project="no-retention-service", privacy_mode="full"
        )
        spool.enqueue_rows(ws2_cfg, [row2])
        dest_dir2 = spool.destination_dir(ws2_cfg)
        self.server.created_tables.clear()
        self.server.insert_status_queue = [(404, "Not found: Table demo-gcp-proj:agent_analytics.agent_events_unbounded")]
        drain_proc2 = subprocess.run(
            [
                sys.executable,
                "-B",
                str(_SCRIPTS_DIR / "drainer.py"),
                "--dest-dir",
                str(dest_dir2),
                "--config",
                str(cfg2_path),
                "--once",
            ],
            env=drainer_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(drain_proc2.returncode, 0, drain_proc2.stderr + drain_proc2.stdout)
        self.assertEqual(len(self.server.created_tables), 1)
        self.assertNotIn("expirationMs", self.server.created_tables[0]["timePartitioning"])
        self.assertTrue(callable(drainer.ensure_drainer))

    def test_clear_partition_expiration_days_cli_interactive_and_defaults_override(self) -> None:
        # 1. Set project retention to 90, then clear via CLI --partition-expiration-days "".
        rc1, _, _ = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=self.config_path,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            agy_project="payments-service",
            privacy_mode="full",
            partition_expiration_days="90",
            non_interactive=True,
            skip_doctor=True,
            skip_smoke=True,
            env=self.base_env,
        )
        self.assertEqual(rc1, 0)
        self.server.table_status = 404
        rc2, payload2, lines2 = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=self.config_path,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            agy_project="payments-service",
            privacy_mode="full",
            partition_expiration_days="",
            non_interactive=True,
            env=self.base_env,
        )
        self.assertEqual(rc2, 0, lines2)
        self.assertIn("partition_expiration_days", payload2["entry"])
        self.assertIsNone(payload2["entry"]["partition_expiration_days"])
        self.assertIsNone(payload2["effective"]["partition_expiration_days"])
        self.assertEqual(len(self.server.created_tables), 1)
        self.assertNotIn("expirationMs", self.server.created_tables[0]["timePartitioning"])
        on_disk = json.loads(self.config_path.read_text(encoding="utf-8"))
        self.assertIn("partition_expiration_days", on_disk["projects"][str(self.workspace)])
        self.assertIsNone(on_disk["projects"][str(self.workspace)]["partition_expiration_days"])

        # 2. Set retention to 45, then clear interactively by typing 'none'.
        rc3, _, _ = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=self.config_path,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            partition_expiration_days="45",
            non_interactive=True,
            skip_doctor=True,
            skip_smoke=True,
            env=self.base_env,
        )
        self.assertEqual(rc3, 0)
        prompts = io.StringIO()
        rc4, payload4, _ = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=self.config_path,
            plugin_root=_PLUGIN_ROOT,
            non_interactive=False,
            skip_doctor=True,
            skip_smoke=True,
            stdin=io.StringIO("\n\n\n\n\n\nnone\n"),
            stdout=io.StringIO(),
            prompt_out=prompts,
            env=self.base_env,
        )
        self.assertEqual(rc4, 0)
        self.assertIn("Enter to keep 45, or 'none' to clear", prompts.getvalue())
        self.assertIn("partition_expiration_days", payload4["entry"])
        self.assertIsNone(payload4["entry"]["partition_expiration_days"])
        self.assertIsNone(payload4["effective"]["partition_expiration_days"])

        # 3. defaults sets 90; project-scoped clear writes explicit null so defaults is overridden.
        rc_g, _, _ = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=self.config_path,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            partition_expiration_days="90",
            is_global=True,
            non_interactive=True,
            skip_doctor=True,
            skip_smoke=True,
            env=self.base_env,
        )
        self.assertEqual(rc_g, 0)
        rc_p, payload_p, _ = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=self.config_path,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            partition_expiration_days="off",
            is_global=False,
            non_interactive=True,
            skip_doctor=True,
            skip_smoke=True,
            env=self.base_env,
        )
        self.assertEqual(rc_p, 0)
        self.assertIn("partition_expiration_days", payload_p["entry"])
        self.assertIsNone(payload_p["entry"]["partition_expiration_days"])
        self.assertIsNone(payload_p["effective"]["partition_expiration_days"])

        # 4. Env BQAA_PARTITION_EXPIRATION_DAYS=14 must NOT bake 14 into file when flag omitted.
        fresh_cfg = self.root / "env_no_bake" / "bqaa.json"
        env_with_exp = dict(self.base_env, BQAA_PARTITION_EXPIRATION_DAYS="14")
        rc_e, payload_e, _ = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=fresh_cfg,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            non_interactive=True,
            skip_doctor=True,
            skip_smoke=True,
            env=env_with_exp,
        )
        self.assertEqual(rc_e, 0)
        self.assertNotIn("partition_expiration_days", payload_e["entry"])
        self.assertEqual(payload_e["effective"]["partition_expiration_days"], 14)
        self.assertTrue(any("partition_expiration_days" in w for w in payload_e["warnings"]))

    def test_global_mode_override_warnings_tighten_only_workspace_and_dry_run_truthfulness(self) -> None:
        # 1. --global overridden by env vars reports resolved values and warns clearly.
        global_cfg_path = self.root / "global_override" / "bqaa.json"
        env_override = dict(
            self.base_env,
            GOOGLE_CLOUD_PROJECT="env-proj-999",
            BQAA_PARTITION_EXPIRATION_DAYS="7",
        )
        self.server.table_status = 404
        rc_g, payload_g, lines_g = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=global_cfg_path,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="wiz-proj-123",
            dataset="agent_analytics",
            table="agent_events",
            partition_expiration_days="90",
            is_global=True,
            non_interactive=True,
            env=env_override,
        )
        self.assertEqual(rc_g, 0, lines_g)
        self.assertEqual(payload_g["scope"], "global")
        self.assertEqual(payload_g["entry"]["gcp_project"], "wiz-proj-123")
        self.assertEqual(payload_g["entry"]["partition_expiration_days"], 90)
        self.assertEqual(payload_g["effective"]["gcp_project"], "env-proj-999")
        self.assertEqual(payload_g["effective"]["partition_expiration_days"], 7)
        self.assertTrue(any("env-proj-999" in w for w in payload_g["warnings"]))
        self.assertTrue(any("partition_expiration_days" in w for w in payload_g["warnings"]))
        self.assertEqual(len(self.server.created_tables), 1)
        self.assertEqual(
            self.server.created_tables[0]["tableReference"]["projectId"],
            "env-proj-999",
        )
        self.assertEqual(
            self.server.created_tables[0]["timePartitioning"].get("expirationMs"),
            str(7 * 86_400_000),
        )

        # 2. Tighten-only .agents/bqaa.json with enabled=false & metadata_only blocks smoke & reports truthfully.
        ws_tight = self.root / "work" / "tight-ws"
        (ws_tight / ".agents").mkdir(parents=True)
        (ws_tight / ".agents" / "bqaa.json").write_text(
            json.dumps({"enabled": False, "privacy_mode": "metadata_only"}),
            encoding="utf-8",
        )
        tight_cfg = self.root / "tight_cfg" / "bqaa.json"
        self.server.requests.clear()
        self.server.inserted_rows.clear()
        self.server.created_tables.clear()
        # Dry-run also honors tighten-only workspace policy.
        rc_td, payload_td, _ = init_wizard.run_init_wizard(
            workspace=ws_tight,
            config_path=tight_cfg,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            privacy_mode="full",
            non_interactive=True,
            dry_run=True,
            env=self.base_env,
        )
        self.assertEqual(rc_td, 0)
        self.assertFalse(payload_td["effective"]["enabled"])
        self.assertEqual(payload_td["effective"]["privacy_mode"], "metadata_only")
        self.assertFalse(tight_cfg.exists())

        # Live init with workspace enabled=false skips smoke (0 inserts/creates).
        rc_tl, payload_tl, _ = init_wizard.run_init_wizard(
            workspace=ws_tight,
            config_path=tight_cfg,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            privacy_mode="full",
            non_interactive=True,
            env=self.base_env,
        )
        self.assertEqual(rc_tl, 0)
        self.assertFalse(payload_tl["effective"]["enabled"])
        self.assertEqual(payload_tl["effective"]["privacy_mode"], "metadata_only")
        self.assertTrue(payload_tl["smoke"]["skipped"])
        self.assertEqual(payload_tl["smoke"]["reason"], "disabled_by_workspace_policy")
        self.assertEqual(len(self.server.inserted_rows), 0)
        self.assertEqual(len(self.server.created_tables), 0)

        # 3. Tighten-only metadata_only (enabled still true) streams metadata_only smoke row.
        (ws_tight / ".agents" / "bqaa.json").write_text(
            json.dumps({"privacy_mode": "metadata_only"}),
            encoding="utf-8",
        )
        self.server.table_status = 200
        rc_tm, payload_tm, _ = init_wizard.run_init_wizard(
            workspace=ws_tight,
            config_path=tight_cfg,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            privacy_mode="full",
            non_interactive=True,
            env=self.base_env,
        )
        self.assertEqual(rc_tm, 0)
        self.assertEqual(payload_tm["effective"]["privacy_mode"], "metadata_only")
        self.assertEqual(len(self.server.inserted_rows), 1)
        row_json = self.server.inserted_rows[0]["json"]
        self.assertNotIn("bqaa init synthetic smoke event", row_json["content"] or "")
        self.assertEqual(json.loads(row_json["content"]), {"text_bytes": 31})

        # 4. BQAA_TRACE_ENABLED=false kill switch skips live smoke, and so does a value
        # that is not recognized, which the warning does not call false.
        for trace_value, invalid in (("false", 0), ("ture", 1)):
            with self.subTest(BQAA_TRACE_ENABLED=trace_value):
                self.server.inserted_rows.clear()
                rc_ks, payload_ks, _ = init_wizard.run_init_wizard(
                    workspace=self.workspace,
                    config_path=self.config_path,
                    plugin_root=_PLUGIN_ROOT,
                    gcp_project="demo-gcp-proj",
                    dataset="agent_analytics",
                    table="agent_events",
                    non_interactive=True,
                    env=dict(self.base_env, BQAA_TRACE_ENABLED=trace_value),
                )
                self.assertEqual(rc_ks, 0)
                self.assertFalse(payload_ks["effective"]["enabled"])
                self.assertTrue(payload_ks["smoke"]["skipped"])
                self.assertEqual(payload_ks["smoke"]["reason"], "disabled_by_env_kill_switch")
                self.assertEqual(len(self.server.inserted_rows), 0)
                told = [w for w in payload_ks["warnings"] if "BQAA_TRACE_ENABLED" in w]
                self.assertEqual(len(told), 1 + invalid, payload_ks["warnings"])
                self.assertIn("unrecognized", told[-1])

        # 5. BQAA_DRY_RUN=true without --dry-run writes config and does NOT claim "Init preview (dry-run)".
        dr_cfg = self.root / "env_dry_run" / "bqaa.json"
        rc_dr, payload_dr, lines_dr = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=dr_cfg,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            non_interactive=True,
            dry_run=False,
            env=dict(self.base_env, BQAA_DRY_RUN="true"),
        )
        self.assertEqual(rc_dr, 0)
        self.assertTrue(payload_dr["config_written"])
        self.assertTrue(payload_dr["effective"]["dry_run"])
        self.assertNotIn("Init preview (dry-run)", lines_dr[0])
        self.assertIn("live delivery suppressed by dry_run", lines_dr[0])

        # 6. Stale dry_run: true in existing entry is cleared by live init.
        stale_cfg = self.root / "stale_dry_run" / "bqaa.json"
        stale_cfg.parent.mkdir(parents=True)
        stale_cfg.write_text(
            json.dumps({
                "version": 1,
                "defaults": {},
                "projects": {str(self.workspace): {"enabled": True, "dry_run": True}},
            }),
            encoding="utf-8",
        )
        rc_st, payload_st, _ = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=stale_cfg,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            non_interactive=True,
            dry_run=False,
            skip_doctor=True,
            skip_smoke=True,
            env=self.base_env,
        )
        self.assertEqual(rc_st, 0)
        self.assertNotIn("dry_run", payload_st["entry"])
        self.assertFalse(payload_st["effective"]["dry_run"])

    def test_posix_dir_fd_active_ancestor_symlink_1mib_cap_recursion_error_and_sigint(self) -> None:
        if os.name != "nt":
            self.assertTrue(
                init_wizard._supports_dir_fd_atomic(),
                "Hardened POSIX dir_fd atomic write path must be active on POSIX",
            )

        # 1. Existing config > 1 MiB is rejected cleanly without modification.
        big_cfg = self.root / "oversized" / "bqaa.json"
        big_cfg.parent.mkdir(parents=True)
        big_payload = '{"defaults":{"pad":"' + ("x" * (1_048_576 + 100)) + '"}}'
        big_cfg.write_text(big_payload, encoding="utf-8")
        with self.assertRaises(ValueError):
            init_wizard.write_init_config(
                big_cfg,
                workspace=self.workspace,
                is_global=False,
                gcp_project="demo-gcp-proj",
                dataset="agent_analytics",
                table="agent_events",
                agy_project="payments-service",
                privacy_mode="full",
                partition_expiration_days=None,
                env=self.base_env,
            )
        self.assertEqual(big_cfg.stat().st_size, len(big_payload))

        # 2. Symlinked ancestor directory (with existing subdir) refused cleanly.
        outside = self.root / "outside_ancestor"
        (outside / "profiles").mkdir(parents=True)
        sym_gemini = self.root / "sym_home" / ".gemini"
        sym_gemini.parent.mkdir(parents=True)
        try:
            os.symlink(outside, sym_gemini, target_is_directory=True)
        except OSError as exc:
            if getattr(exc, "winerror", None) == 1314:
                self.skipTest("Windows symlink creation requires Developer Mode / privilege")
            raise
        with self.assertRaises(OSError):
            init_wizard.write_init_config(
                sym_gemini / "profiles" / "bqaa.json",
                workspace=self.workspace,
                is_global=False,
                gcp_project="demo-gcp-proj",
                dataset="agent_analytics",
                table="agent_events",
                agy_project="payments-service",
                privacy_mode="full",
                partition_expiration_days=None,
                env=dict(self.base_env, HOME=str(sym_gemini.parent)),
            )
        self.assertFalse((outside / "profiles" / "bqaa.json").exists())

        # 3. Deeply nested JSON (RecursionError) fails closed with valid --json output.
        nested_cfg = self.root / "nested" / "bqaa.json"
        nested_cfg.parent.mkdir(parents=True)
        nested_cfg.write_text("[" * 20_000 + "]" * 20_000, encoding="utf-8")
        proc_nested = self._run_cli([
            "init",
            "--config", str(nested_cfg),
            "--workspace", str(self.workspace),
            "--project", "demo-gcp-proj",
            "--dataset", "agent_analytics",
            "--non-interactive",
            "--json",
        ])
        self.assertEqual(proc_nested.returncode, 1)
        nested_out = json.loads(proc_nested.stdout)
        self.assertFalse(nested_out["ok"])
        self.assertIn("invalid JSON", nested_out["error"])

        # 4. KeyboardInterrupt inside bqaa_agy.main returns 130 cleanly (no traceback).
        buf = io.StringIO()
        with mock.patch.object(
            init_wizard, "run_init_wizard", side_effect=KeyboardInterrupt()
        ), mock.patch.object(sys, "stdout", buf):
            rc_sig = bqaa_agy.main([
                "init",
                "--config", str(self.config_path),
                "--workspace", str(self.workspace),
                "--json",
            ])
        self.assertEqual(rc_sig, 130)
        sig_out = json.loads(buf.getvalue())
        self.assertFalse(sig_out["ok"])
        self.assertIn("interrupted", sig_out["error"])

    def test_doctor_plugin_manifest_offline_creds_state_perms_and_no_self_redaction(self) -> None:
        # 1. Broken plugin.json fails init doctor even in --dry-run.
        bad_plugin = self.root / "bad_plugin"
        bad_plugin.mkdir(parents=True)
        (bad_plugin / "plugin.json").write_text("{not valid json", encoding="utf-8")
        (bad_plugin / "hooks.json").write_text(
            (_PLUGIN_ROOT / "hooks.json").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        rc_bad, payload_bad, _ = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=self.config_path,
            plugin_root=bad_plugin,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            non_interactive=True,
            dry_run=True,
            env=self.base_env,
        )
        self.assertEqual(rc_bad, 1)
        by_name = {c["name"]: c for c in payload_bad["doctor"]["checks"]}
        self.assertIn("plugin_manifest", by_name)
        self.assertFalse(by_name["plugin_manifest"]["ok"])
        self.assertIn("python_version", by_name)
        self.assertIn("hooks_config", by_name)
        self.assertIn("config_resolution", by_name)
        self.assertIn("spool_permissions", by_name)
        self.assertIn("state_permissions", by_name)

        # 2. Offline credentials_detected fails on unresolvable access_token_command
        #    and does NOT self-redact boolean diagnostic flags.
        bad_cmd_env = dict(
            self.base_env,
            BQAA_ACCESS_TOKEN="",
            BQAA_ACCESS_TOKEN_COMMAND="nonexistent_bqaa_token_helper_xyz",
        )
        rc_cred, payload_cred, _ = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=self.config_path,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            non_interactive=True,
            dry_run=True,
            env=bad_cmd_env,
        )
        self.assertEqual(rc_cred, 1)
        cred_chk = {c["name"]: c for c in payload_cred["doctor"]["checks"]}["credentials_detected"]
        self.assertFalse(cred_chk["ok"])
        self.assertIn("bqaa_env_set=False", cred_chk["detail"])
        self.assertNotIn("[REDACTED]", cred_chk["detail"])

        # 3. Live doctor preserves token_ok=True without self-redaction.
        self.server.table_status = 200
        rc_live, payload_live, _ = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=self.config_path,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            non_interactive=True,
            skip_smoke=True,
            env=self.base_env,
        )
        self.assertEqual(rc_live, 0)
        live_chk = {c["name"]: c for c in payload_live["doctor"]["checks"]}["live_bigquery"]
        self.assertTrue(live_chk["ok"])
        self.assertIn("token_ok=True", live_chk["detail"])
        self.assertNotIn("[REDACTED]", live_chk["detail"])

    def test_init_fails_doctor_on_a_relative_spool_dir_or_state_dir_as_doctor_does(self) -> None:
        """init reports the data_dirs failure of `doctor`, and never the relative value."""
        both = {"spool_dir": "./rel-private", "state_dir": "./rel-private"}
        unset = {"BQAA_SPOOL_DIR": "", "BQAA_STATE_DIR": ""}
        cases = (
            (both, unset, ("spool_dir in global:defaults", "state_dir in global:defaults")),
            ({}, {"BQAA_SPOOL_DIR": "rel-private"}, ("BQAA_SPOOL_DIR",)),
            ({}, {"BQAA_STATE_DIR": "rel-private"}, ("BQAA_STATE_DIR",)),
        )
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        for defaults, extra_env, settings in cases:
            env = {**self.base_env, **extra_env}
            expected = [f"Ignored {name}: expected an absolute path" for name in settings]
            self.config_path.write_text(
                json.dumps({"version": 1, "defaults": defaults, "projects": {}}), encoding="utf-8"
            )
            for dry_run in (True, False):
                with self.subTest(settings=settings, dry_run=dry_run):
                    rc, payload, lines = init_wizard.run_init_wizard(
                        workspace=self.workspace,
                        config_path=self.config_path,
                        plugin_root=_PLUGIN_ROOT,
                        gcp_project="demo-gcp-proj",
                        dataset="agent_analytics",
                        table="agent_events",
                        non_interactive=True,
                        dry_run=dry_run,
                        env=env,
                    )
                    self.assertEqual(rc, 1, lines)
                    self.assertFalse(payload["ok"])
                    self.assertFalse(payload["doctor"]["ok"])
                    failed = [c for c in payload["doctor"]["checks"] if not c["ok"]]
                    self.assertEqual([c["name"] for c in failed], ["data_dirs"])
                    self.assertFalse(failed[0]["advisory"])
                    self.assertEqual(failed[0]["detail"], "; ".join(expected))
                    self.assertEqual(payload["warnings"], expected)
                    self.assertFalse(payload["smoke"]["sent"])
                    self.assertEqual(self.server.inserted_rows, [])
                    self.assertNotIn("rel-private", json.dumps(payload) + "\n".join(lines))
            # `doctor` on the config init saved fails the same check in the same words.
            cli = self._run_cli(["doctor", "--json"], env=env)
            self.assertEqual(cli.returncode, 1, cli.stdout + cli.stderr)
            self.assertEqual([c for c in json.loads(cli.stdout)["checks"] if not c["ok"]], failed)

    def test_smoke_post_create_404_streaming_lag_backoff_retries(self) -> None:
        # 1. Table created (404 on doctor GET), then 3 lagging 404s on insertAll -> succeeds!
        self.server.table_status = 404
        self.server.insert_status_queue = [
            (404, "Not found: Table demo-gcp-proj:agent_analytics.agent_events"),
            (404, "Not found: Table demo-gcp-proj:agent_analytics.agent_events"),
            (404, "Not found: Table demo-gcp-proj:agent_analytics.agent_events"),
        ]
        sleeps: list[float] = []
        rc, payload, lines = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=self.config_path,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            partition_expiration_days="30",
            non_interactive=True,
            env=self.base_env,
            sleep_fn=sleeps.append,
        )
        self.assertEqual(rc, 0, lines)
        self.assertTrue(payload["smoke"]["ok"])
        self.assertTrue(payload["smoke"]["sent"])
        self.assertTrue(payload["smoke"]["table_created"])
        self.assertGreaterEqual(len(sleeps), 1)
        self.assertEqual(len(self.server.inserted_rows), 1)

        # 2. Persistent 404s beyond retry cap fail cleanly with bounded backoff.
        self.server.table_status = 404
        self.server.insert_status = 404
        self.server.insert_status_queue = []
        sleeps_fail: list[float] = []
        rc_fail, payload_fail, _ = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=self.config_path,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            non_interactive=True,
            env=self.base_env,
            sleep_fn=sleeps_fail.append,
        )
        self.assertEqual(rc_fail, 1)
        self.assertFalse(payload_fail["smoke"]["ok"])
        self.assertEqual(len(sleeps_fail), 4)

    def test_validator_and_cli_error_messages_redact_pasted_secrets(self) -> None:
        pasted_secret = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.secretSignature999"
        with self.assertRaises(ValueError) as ctx:
            init_wizard.validate_gcp_project(pasted_secret)
        self.assertNotIn("secretSignature999", str(ctx.exception))

        proc = self._run_cli([
            "init",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
            "--project", pasted_secret,
            "--dataset", "agent_analytics",
            "--non-interactive",
            "--json",
        ])
        self.assertEqual(proc.returncode, 1)
        self.assertNotIn("secretSignature999", proc.stdout + proc.stderr)
        parsed = json.loads(proc.stdout)
        self.assertFalse(parsed["ok"])
        self.assertNotIn("secretSignature999", parsed["error"])

    def test_drainer_backward_compatible_with_legacy_insert_rows_fake(self) -> None:
        spool_root = self.root / "legacy_fake_spool"
        cfg = config.ResolvedConfig(
            enabled=True,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            spool_dir=str(spool_root),
            partition_expiration_days=30,
        )
        spool.enqueue_rows(cfg, [{"event_id": "evt-legacy-1", "event_type": "AGENT_START"}])
        dest_dir = spool.destination_dir(cfg)
        seen_ids: list[str] = []

        class _LegacyFakeClient:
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
                    seen_ids.append(str(row["event_id"]))
                return bigquery_rest.InsertOutcome(kind="ok", status_code=200)

        stats = drainer.drain_destination(
            dest_dir, cfg, client=_LegacyFakeClient(), ignore_backoff=True, idle_exit_s=0.0
        )
        self.assertEqual(stats["rows_sent"], 1)
        self.assertEqual(seen_ids, ["evt-legacy-1"])

    def test_outbox_crash_recovery_preserves_partition_expiration_days(self) -> None:
        # Case 1: Project-scoped retention (30d) survives outbox recovery even when
        # the draining cfg has partition_expiration_days=None.
        state_dir_1 = self.root / "outbox_state_1"
        spool_dir_1 = self.root / "outbox_spool_1"
        proj_cfg = config.ResolvedConfig(
            enabled=True,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            spool_dir=str(spool_dir_1),
            state_dir=str(state_dir_1),
            auto_create_table=True,
            partition_expiration_days=30,
        )
        handle1 = state.stage_inflight_outbox(
            state_dir_1,
            "conv-outbox-proj",
            [{"event_id": "evt-outbox-1", "event_type": "AGENT_START"}],
            cfg=proj_cfg,
        )
        state.promote_inflight_outbox_to_pending(handle1)

        # Drain outbox with a recovery cfg that has NO partition_expiration_days set.
        recovery_cfg_1 = config.ResolvedConfig(
            enabled=True,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            spool_dir=str(spool_dir_1),
            state_dir=str(state_dir_1),
            auto_create_table=True,
            partition_expiration_days=None,
        )
        summary1 = state.drain_pending_outbox(state_dir_1, recovery_cfg_1)
        self.assertEqual(summary1["recovered_rows"], 1)

        self.server.table_status = 404
        self.server.insert_status_queue = [
            (404, "Not found: Table demo-gcp-proj:agent_analytics.agent_events")
        ]
        self.server.created_tables.clear()
        self.server.inserted_rows.clear()
        client = bigquery_rest.BigQueryRestClient(
            api_base=self.server.base_url,
            env=self.base_env,
        )
        dest1 = spool.destination_dir(recovery_cfg_1)
        # idle_exit_s=0.0: return as soon as the queue is empty instead of
        # idling like the background worker does.
        drain1 = drainer.drain_destination(
            dest1, recovery_cfg_1, client=client, ignore_backoff=True, idle_exit_s=0.0
        )
        self.assertEqual(drain1["rows_sent"], 1)
        self.assertEqual(len(self.server.created_tables), 1)
        self.assertEqual(
            self.server.created_tables[0]["timePartitioning"]["expirationMs"],
            str(30 * 86_400_000),
        )

        # Case 2: Explicit project null override (partition_expiration_days=None)
        # survives outbox recovery and is NOT overwritten by a defaults-only 90d drainer cfg.
        state_dir_2 = self.root / "outbox_state_2"
        spool_dir_2 = self.root / "outbox_spool_2"
        null_cfg = config.ResolvedConfig(
            enabled=True,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            spool_dir=str(spool_dir_2),
            state_dir=str(state_dir_2),
            auto_create_table=True,
            partition_expiration_days=None,
        )
        handle2 = state.stage_inflight_outbox(
            state_dir_2,
            "conv-outbox-null",
            [{"event_id": "evt-outbox-2", "event_type": "AGENT_START"}],
            cfg=null_cfg,
        )
        state.promote_inflight_outbox_to_pending(handle2)
        drainer_default_90 = config.ResolvedConfig(
            enabled=True,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            spool_dir=str(spool_dir_2),
            state_dir=str(state_dir_2),
            auto_create_table=True,
            partition_expiration_days=90,
        )
        summary2 = state.drain_pending_outbox(state_dir_2, drainer_default_90)
        self.assertEqual(summary2["recovered_rows"], 1)

        self.server.table_status = 404
        self.server.insert_status_queue = [
            (404, "Not found: Table demo-gcp-proj:agent_analytics.agent_events")
        ]
        self.server.created_tables.clear()
        self.server.inserted_rows.clear()
        client2 = bigquery_rest.BigQueryRestClient(
            api_base=self.server.base_url,
            env=self.base_env,
        )
        dest2 = spool.destination_dir(drainer_default_90)
        drain2 = drainer.drain_destination(
            dest2, drainer_default_90, client=client2, ignore_backoff=True, idle_exit_s=0.0
        )
        self.assertEqual(drain2["rows_sent"], 1)
        self.assertEqual(len(self.server.created_tables), 1)
        self.assertNotIn("expirationMs", self.server.created_tables[0]["timePartitioning"])

        # Case 2b: Legacy outbox envelope without partition_expiration_days falls back
        # to current defaults-only cfg (45d) rather than nulling it out.
        state_dir_2b = self.root / "outbox_state_2b"
        spool_dir_2b = self.root / "outbox_spool_2b"
        legacy_cfg = config.ResolvedConfig(
            enabled=True,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            spool_dir=str(spool_dir_2b),
            state_dir=str(state_dir_2b),
            auto_create_table=True,
            partition_expiration_days=45,
        )
        handle2b = state.stage_inflight_outbox(
            state_dir_2b,
            "conv-outbox-legacy",
            [{"event_id": "evt-outbox-2b", "event_type": "AGENT_START"}],
            cfg=legacy_cfg,
        )
        pending_2b = state.promote_inflight_outbox_to_pending(handle2b)
        raw_legacy = json.loads(pending_2b.read_text(encoding="utf-8"))
        raw_legacy["destination"].pop("partition_expiration_days", None)
        pending_2b.write_text(json.dumps(raw_legacy), encoding="utf-8")

        summary2b = state.drain_pending_outbox(state_dir_2b, legacy_cfg)
        self.assertEqual(summary2b["recovered_rows"], 1)
        self.server.table_status = 404
        self.server.insert_status_queue = [
            (404, "Not found: Table demo-gcp-proj:agent_analytics.agent_events")
        ]
        self.server.created_tables.clear()
        self.server.inserted_rows.clear()
        client2b = bigquery_rest.BigQueryRestClient(
            api_base=self.server.base_url,
            env=self.base_env,
        )
        dest2b = spool.destination_dir(legacy_cfg)
        drain2b = drainer.drain_destination(
            dest2b, legacy_cfg, client=client2b, ignore_backoff=True, idle_exit_s=0.0
        )
        self.assertEqual(drain2b["rows_sent"], 1)
        self.assertEqual(len(self.server.created_tables), 1)
        self.assertEqual(
            self.server.created_tables[0]["timePartitioning"]["expirationMs"],
            str(45 * 86_400_000),
        )

        # Case 3: Minimal SimpleNamespace without partition_expiration_days omits
        # the key from spool destination metadata so drainer falls back to cfg.
        import types as _types

        spool_dir_3 = self.root / "outbox_spool_3"
        minimal_cfg = _types.SimpleNamespace(
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            location="US",
            auto_create_table=True,
            dry_run=False,
            spool_dir=str(spool_dir_3),
        )
        paths = spool.enqueue_rows(
            minimal_cfg, [{"event_id": "evt-minimal-1", "event_type": "AGENT_START"}]
        )
        env_data = spool.read_envelope(paths[0])
        self.assertNotIn("partition_expiration_days", env_data["destination"])

    def test_refuses_parent_traversal_symlink_config_path(self) -> None:
        outside = self.root / "outside_escape"
        outside.mkdir()
        sandbox = self.root / "sandbox_escape"
        sandbox.mkdir()
        sym = sandbox / "sym_to_outside"
        try:
            os.symlink(str(outside), str(sym))
        except OSError as exc:
            if getattr(exc, "winerror", None) == 1314:
                self.skipTest("Windows symlink creation requires Developer Mode / privilege")
            raise

        traversal_path = Path(f"{sym}/../target/bqaa.json")
        with self.assertRaises(ValueError) as ctx:
            init_wizard.write_init_config(
                traversal_path,
                workspace=self.workspace,
                is_global=False,
                gcp_project="demo-gcp-proj",
                dataset="agent_analytics",
                table="agent_events",
                agy_project="demo-ws",
                privacy_mode="full",
                partition_expiration_days=None,
                env=self.base_env,
            )
        self.assertIn("..", str(ctx.exception))
        self.assertFalse((sandbox / "target" / "bqaa.json").exists())
        self.assertFalse((outside / "target" / "bqaa.json").exists())

        proc = self._run_cli([
            "init",
            "--config", str(traversal_path),
            "--workspace", str(self.workspace),
            "--project", "demo-gcp-proj",
            "--dataset", "agent_analytics",
            "--non-interactive",
            "--skip-doctor",
            "--skip-smoke",
            "--json",
        ])
        self.assertEqual(proc.returncode, 1)
        self.assertFalse((sandbox / "target" / "bqaa.json").exists())
        self.assertFalse((outside / "target" / "bqaa.json").exists())

        # Symlinked ancestor without '..' also includes actionable --config hint.
        with self.assertRaises(OSError) as sym_ctx:
            init_wizard.write_init_config(
                sym / "sub" / "bqaa.json",
                workspace=self.workspace,
                is_global=False,
                gcp_project="demo-gcp-proj",
                dataset="agent_analytics",
                table="agent_events",
                agy_project="demo-ws",
                privacy_mode="full",
                partition_expiration_days=None,
                env=self.base_env,
            )
        self.assertIn("--config", str(sym_ctx.exception))

    def test_read_bounded_fd_closes_once_without_ebadf_on_growth_or_read_error(self) -> None:
        import errno as _errno

        oversized = self.root / "growing_bqaa.json"
        oversized.write_bytes(b"{" + (b" " * (init_wizard._MAX_CONFIG_BYTES + 32)) + b"}")

        real_fstat = os.fstat

        def _fake_small_fstat(fd: int) -> os.stat_result:
            st = real_fstat(fd)
            fields = list(st)
            fields[stat.ST_SIZE] = 16
            return os.stat_result(fields)

        dir_fd_modes = (
            (True, False) if init_wizard._supports_dir_fd_atomic() else (False,)
        )
        for use_dir_fd in dir_fd_modes:
            with mock.patch.object(
                init_wizard, "_supports_dir_fd_atomic", return_value=use_dir_fd
            ):
                # 1. File grows past 1 MiB after fstat -> clean ValueError, never EBADF.
                with mock.patch.object(os, "fstat", side_effect=_fake_small_fstat):
                    with self.assertRaises(ValueError) as ctx:
                        init_wizard._read_existing_config_safe(oversized, env=self.base_env)
                    self.assertIn("too large", str(ctx.exception))

                # 2. Read raises EIO -> propagates EIO cleanly, never EBADF double-close.
                real_fdopen = os.fdopen

                def _failing_fdopen(fd: int, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
                    fh = real_fdopen(fd, mode, *args, **kwargs)

                    class _FailReadWrapper:
                        def __enter__(self) -> "_FailReadWrapper":
                            return self

                        def __exit__(self, *exc_info: Any) -> None:
                            fh.close()

                        def read(self, _n: int = -1) -> bytes:
                            raise OSError(_errno.EIO, "simulated read I/O failure")

                    return _FailReadWrapper()

                small_cfg = self.root / "eio_bqaa.json"
                small_cfg.write_text('{"version": 1}\n', encoding="utf-8")
                with mock.patch.object(os, "fdopen", side_effect=_failing_fdopen):
                    with self.assertRaises(OSError) as io_ctx:
                        init_wizard._read_existing_config_safe(small_cfg, env=self.base_env)
                    self.assertEqual(io_ctx.exception.errno, _errno.EIO)

        # 3. Direct _read_bounded_fd error-path check: FD must be closed on early raise.
        rfd = os.open(str(oversized), os.O_RDONLY | getattr(os, "O_BINARY", 0))
        with self.assertRaises(ValueError) as direct_ctx:
            init_wizard._read_bounded_fd(rfd, oversized)
        self.assertIn("too large", str(direct_ctx.exception))
        with self.assertRaises(OSError) as closed_ctx:
            os.fstat(rfd)
        self.assertEqual(closed_ctx.exception.errno, _errno.EBADF)

    def test_init_global_isolated_from_cwd_workspace_and_skips_agy_prompt(self) -> None:
        # Workspace has tighten-only opt-out AND a stale project entry in global config.
        ws_agents = self.workspace / ".agents"
        ws_agents.mkdir(parents=True, exist_ok=True)
        (ws_agents / "bqaa.json").write_text(
            json.dumps({
                "enabled": False,
                "privacy_mode": "metadata_only",
                "agy_project": "local-ws-label",
            }),
            encoding="utf-8",
        )
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps({
                "version": 1,
                "defaults": {
                    "enabled": True,
                    "gcp_project": "global-default-proj",
                    "dataset": "global_default_ds",
                    "table": "agent_events",
                    "privacy_mode": "full",
                },
                "projects": {
                    str(self.workspace): {
                        "enabled": True,
                        "gcp_project": "stale-cwd-proj",
                        "dataset": "stale_cwd_ds",
                        "table": "stale_tbl",
                        "agy_project": "stale-agy",
                        "privacy_mode": "metadata_only",
                    }
                },
            }),
            encoding="utf-8",
        )

        # 1. Non-interactive `init --global` uses defaults, NOT $PWD project or .agents/bqaa.json.
        self.server.table_status = 200
        self.server.requests.clear()
        self.server.inserted_rows.clear()
        rc, payload, lines = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=self.config_path,
            plugin_root=_PLUGIN_ROOT,
            is_global=True,
            non_interactive=True,
            env=self.base_env,
        )
        self.assertEqual(rc, 0, lines)
        self.assertEqual(payload["scope"], "global")
        self.assertTrue(payload["effective"]["enabled"])
        self.assertEqual(payload["effective"]["gcp_project"], "global-default-proj")
        self.assertEqual(payload["effective"]["dataset"], "global_default_ds")
        self.assertEqual(payload["effective"]["privacy_mode"], "full")
        self.assertTrue(payload["smoke"]["ok"])
        self.assertTrue(payload["smoke"]["sent"])
        self.assertEqual(payload["warnings"], [])
        saved = json.loads(self.config_path.read_text(encoding="utf-8"))
        self.assertEqual(saved["defaults"]["gcp_project"], "global-default-proj")
        self.assertEqual(saved["defaults"]["privacy_mode"], "full")
        self.assertNotIn("agy_project", saved["defaults"])

        # 2. Interactive `init --global` skips agy_project prompt (only 6 prompts).
        prompt_in = io.StringIO("global-interactive-proj\nmy_global_ds\nagent_events\n\nfull\n60\n")
        prompt_out = io.StringIO()
        rc_i, payload_i, _ = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=self.config_path,
            plugin_root=_PLUGIN_ROOT,
            is_global=True,
            non_interactive=False,
            skip_doctor=True,
            skip_smoke=True,
            stdin=prompt_in,
            prompt_out=prompt_out,
            env=self.base_env,
        )
        self.assertEqual(rc_i, 0)
        self.assertNotIn("agy_project", prompt_out.getvalue())
        self.assertEqual(payload_i["effective"]["gcp_project"], "global-interactive-proj")
        self.assertEqual(payload_i["effective"]["partition_expiration_days"], 60)

        # 3. Environment variable override still warns cleanly on `init --global`.
        env_override = dict(self.base_env)
        env_override["BQAA_PROJECT_ID"] = "env-override-proj"
        rc_e, payload_e, _ = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=self.config_path,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="global-interactive-proj",
            dataset="my_global_ds",
            table="agent_events",
            is_global=True,
            non_interactive=True,
            skip_doctor=True,
            skip_smoke=True,
            env=env_override,
        )
        self.assertEqual(rc_e, 0)
        self.assertEqual(payload_e["effective"]["gcp_project"], "env-override-proj")
        self.assertTrue(any("gcp_project" in w for w in payload_e["warnings"]))

    def test_workspace_init_inheriting_defaults_retention_emits_no_spurious_warning(self) -> None:
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps({
                "version": 1,
                "defaults": {
                    "gcp_project": "demo-gcp-proj",
                    "dataset": "agent_analytics",
                    "partition_expiration_days": "90",
                },
                "projects": {},
            }),
            encoding="utf-8",
        )
        rc, payload, lines = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=self.config_path,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            non_interactive=True,
            skip_doctor=True,
            skip_smoke=True,
            env=self.base_env,
        )
        self.assertEqual(rc, 0, lines)
        self.assertEqual(payload["effective"]["partition_expiration_days"], 90)
        self.assertEqual(payload["warnings"], [])
        saved = json.loads(self.config_path.read_text(encoding="utf-8"))
        self.assertNotIn("partition_expiration_days", saved["projects"][str(self.workspace)])

    def test_ensure_drainer_env_forwarding_and_global_retention_clear(self) -> None:
        # 1. ensure_drainer forwards positive retention over stale env AND pops stale env when None.
        spool_dir = self.root / "drainer_env_spool"
        cfg_pos = config.ResolvedConfig(
            enabled=True,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            spool_dir=str(spool_dir),
            partition_expiration_days=30,
        )
        cfg_none = config.ResolvedConfig(
            enabled=True,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            spool_dir=str(spool_dir),
            partition_expiration_days=None,
        )
        captured_envs: list[dict[str, str]] = []

        def _fake_popen(_cmd: Any, **kwargs: Any) -> Any:
            captured_envs.append(dict(kwargs.get("env") or {}))
            return mock.MagicMock()

        with mock.patch.dict(os.environ, {"BQAA_PARTITION_EXPIRATION_DAYS": "7"}, clear=False):
            with mock.patch.object(drainer.subprocess, "Popen", side_effect=_fake_popen):
                self.assertTrue(drainer.ensure_drainer(cfg_pos))
                self.assertTrue(drainer.ensure_drainer(cfg_none))

        self.assertEqual(len(captured_envs), 2)
        self.assertEqual(captured_envs[0].get("BQAA_PARTITION_EXPIRATION_DAYS"), "30")
        self.assertNotIn("BQAA_PARTITION_EXPIRATION_DAYS", captured_envs[1])

        # 2. `--global --partition-expiration-days none` and `""` remove the key from `defaults`.
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        for clear_tok in ("none", ""):
            self.config_path.write_text(
                json.dumps({
                    "version": 1,
                    "defaults": {
                        "enabled": True,
                        "gcp_project": "demo-gcp-proj",
                        "dataset": "agent_analytics",
                        "table": "agent_events",
                        "partition_expiration_days": 90,
                    },
                    "projects": {},
                }),
                encoding="utf-8",
            )
            rc, payload, lines = init_wizard.run_init_wizard(
                workspace=self.workspace,
                config_path=self.config_path,
                plugin_root=_PLUGIN_ROOT,
                is_global=True,
                partition_expiration_days=clear_tok,
                non_interactive=True,
                skip_doctor=True,
                skip_smoke=True,
                env=self.base_env,
            )
            self.assertEqual(rc, 0, lines)
            self.assertIsNone(payload["effective"]["partition_expiration_days"])
            saved = json.loads(self.config_path.read_text(encoding="utf-8"))
            self.assertNotIn("partition_expiration_days", saved["defaults"])

    def test_cli_multiline_error_preserves_lines_while_redacting_secrets(self) -> None:
        secret_msg = (
            "line1: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.secretSigABC\n"
            "  - /path/one\n"
            "  - /path/two\n"
            "line4: remediation hint"
        )
        stderr_buf = io.StringIO()
        with mock.patch.object(bqaa_agy, "_cmd_init", side_effect=ValueError(secret_msg)):
            with mock.patch.object(sys, "stderr", stderr_buf):
                rc = bqaa_agy.main([
                    "init",
                    "--config", str(self.config_path),
                    "--workspace", str(self.workspace),
                    "--non-interactive",
                ])
        self.assertEqual(rc, 1)
        err_text = stderr_buf.getvalue()
        self.assertNotIn("secretSigABC", err_text)
        self.assertIn("- /path/one", err_text)
        self.assertIn("- /path/two", err_text)
        self.assertIn("line4: remediation hint", err_text)
        self.assertGreaterEqual(len(err_text.strip().splitlines()), 4)

    def _main_with_init_error(self, exc: Exception, *, as_json: bool) -> tuple[int, str, str]:
        """Runs ``bqaa_agy.main(["init", ...])`` in-process with ``_cmd_init`` raising ``exc``."""
        argv = [
            "init",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
            "--non-interactive",
        ]
        if as_json:
            argv.append("--json")
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with mock.patch.object(bqaa_agy, "_cmd_init", side_effect=exc):
            with mock.patch.object(sys, "stdout", out_buf):
                with mock.patch.object(sys, "stderr", err_buf):
                    rc = bqaa_agy.main(argv)
        return rc, out_buf.getvalue(), err_buf.getvalue()

    def test_cli_error_redacts_whole_multiline_private_key_blocks(self) -> None:
        body = (
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7keyBodyCanaryOne",
            "Zm9vYmFyYmF6cXV4keyBodyCanaryTwoQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=",
        )
        blocks = {
            "pem": (
                ["-----BEGIN PRIVATE KEY-----", *body],
                "-----END PRIVATE KEY-----",
            ),
            "pgp": (
                ["-----BEGIN PGP PRIVATE KEY BLOCK-----", "Version: keyArmorCanary", "", *body,
                 "=keyCrcCanary"],
                "-----END PGP PRIVATE KEY BLOCK-----",
            ),
        }
        for label, (head, footer) in blocks.items():
            message = "\n".join(
                ["could not load key material:", *head, footer, "hint: rotate the key"]
            )
            for as_json in (False, True):
                with self.subTest(block=label, json=as_json):
                    rc, out, err = self._main_with_init_error(
                        ValueError(message), as_json=as_json
                    )
                    self.assertEqual(rc, 1)
                    shown = json.loads(out)["error"] if as_json else err
                    for secret in (*body, "Canary", footer, "-----END"):
                        self.assertNotIn(secret, out + err)
                    self.assertIn("[REDACTED:private-key]", shown)
                    self.assertIn("could not load key material:", shown)
                    self.assertIn("hint: rotate the key", shown)
                    self.assertEqual(len(shown.strip().splitlines()), 3, shown)

    def test_cli_error_redacts_credentials_wrapped_onto_the_next_line(self) -> None:
        token = "Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1JkLmNbVcXz"
        messages = {
            "bearer": f"request failed with Bearer\n{token}\nhint: retry later",
            "api_key_flag": f"command failed: curl --api-key\n{token}\nhint: retry later",
            "token_kv": f"invalid setting token=\n{token}\nhint: retry later",
            "password_kv": f"invalid setting password:\n{token}\nhint: retry later",
        }
        for label, message in messages.items():
            for as_json in (False, True):
                with self.subTest(case=label, json=as_json):
                    rc, out, err = self._main_with_init_error(
                        ValueError(message), as_json=as_json
                    )
                    self.assertEqual(rc, 1)
                    shown = json.loads(out)["error"] if as_json else err
                    self.assertNotIn(token, out + err)
                    self.assertIn("hint: retry later", shown)
                    self.assertEqual(len(shown.strip().splitlines()), 3, shown)

    def test_cli_error_never_prints_raw_message_without_redaction_modules(self) -> None:
        body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7fallbackCanary"
        message = "\n".join([
            "could not load key material:",
            "-----BEGIN RSA PRIVATE KEY-----",
            body,
            "-----END RSA PRIVATE KEY-----",
            "Authorization: Bearer fallbackHeaderCanary0123456789",
        ])
        bq_rest = bqaa_agy._bq_rest
        real_import_sibling = bq_rest._import_sibling

        def import_without_sanitize(name: str) -> Any:
            return None if name == "sanitize" else real_import_sibling(name)

        cases = {
            "no_bigquery_rest": ({"_bq_rest": None}, 3),
            "no_sanitize": ({"_sanitize": None}, 3),
            "neither": ({"_bq_rest": None, "_sanitize": None}, 1),
        }
        for label, (missing, line_count) in cases.items():
            # bigquery_rest loads sanitize.py on its own, so hide it there as well.
            importer = import_without_sanitize if "_sanitize" in missing else real_import_sibling
            for as_json in (False, True):
                with self.subTest(case=label, json=as_json):
                    with mock.patch.multiple(bqaa_agy, **missing), mock.patch.object(
                        bq_rest, "_import_sibling", importer
                    ):
                        rc, out, err = self._main_with_init_error(
                            ValueError(message), as_json=as_json
                        )
                    self.assertEqual(rc, 1)
                    shown = json.loads(out)["error"] if as_json else err
                    for secret in (body, "Canary", "-----END"):
                        self.assertNotIn(secret, out + err)
                    self.assertEqual(len(shown.strip().splitlines()), line_count, shown)
                    if label == "neither":
                        self.assertIn("details withheld", shown)
                        self.assertIn("ValueError", shown)
                    else:
                        self.assertIn("could not load key material:", shown)
                        self.assertIn("[REDACTED:private-key]", shown)

    def test_deeply_nested_dict_config_dry_run_json_fails_closed(self) -> None:
        cases = (
            ("nested_dict", ('{"a":' * 3000) + "{}" + ("}" * 3000)),
            ("nested_list", ("[" * 2500) + ("]" * 2500)),
        )
        for label, body in cases:
            with self.subTest(label=label):
                bad_cfg = self.root / f"{label}_bqaa.json"
                bad_cfg.write_text(body, encoding="utf-8")
                proc = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(_CLI_PATH),
                        "init",
                        "--config", str(bad_cfg),
                        "--workspace", str(self.workspace),
                        "--project", "demo-gcp-proj",
                        "--dataset", "agent_analytics",
                        "--non-interactive",
                        "--dry-run",
                        "--json",
                    ],
                    capture_output=True,
                    text=True,
                    env=self.base_env,
                    timeout=30,
                )
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                self.assertNotIn("Traceback", proc.stderr)
                parsed = json.loads(proc.stdout)
                self.assertFalse(parsed["ok"])
                err_low = parsed["error"].lower()
                self.assertTrue(
                    "invalid json" in err_low or "nesting depth" in err_low,
                    parsed,
                )

    def test_project_clear_overrides_env_retention_and_preserves_parent_prefix_rule(self) -> None:
        # 1. Explicit project-scoped clear overrides BQAA_PARTITION_EXPIRATION_DAYS env var.
        self.server.table_status = 404
        self.server.created_tables.clear()
        env_with_ret = dict(self.base_env)
        env_with_ret["BQAA_PARTITION_EXPIRATION_DAYS"] = "14"
        rc, payload, lines = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=self.config_path,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            agy_project="payments-service",
            privacy_mode="full",
            partition_expiration_days="none",
            non_interactive=True,
            env=env_with_ret,
        )
        self.assertEqual(rc, 0, lines)
        self.assertIn("partition_expiration_days", payload["entry"])
        self.assertIsNone(payload["entry"]["partition_expiration_days"])
        self.assertIsNone(payload["effective"]["partition_expiration_days"])
        self.assertEqual(payload["warnings"], [])
        self.assertEqual(len(self.server.created_tables), 1)
        self.assertNotIn("expirationMs", self.server.created_tables[0]["timePartitioning"])

        # 2. Parent prefix rule with positive retention is preserved when initializing child workspace.
        parent_dir = self.root / "work_parent"
        child_dir = parent_dir / "sub_repo"
        child_dir.mkdir(parents=True, exist_ok=True)
        parent_cfg = self.root / "parent_prefix_bqaa.json"
        parent_cfg.write_text(
            json.dumps({
                "version": 1,
                "defaults": {
                    "enabled": True,
                    "gcp_project": "demo-gcp-proj",
                    "dataset": "agent_analytics",
                    "table": "agent_events",
                },
                "projects": {
                    str(parent_dir): {
                        "enabled": True,
                        "gcp_project": "demo-gcp-proj",
                        "dataset": "agent_analytics",
                        "table": "agent_events",
                        "partition_expiration_days": 60,
                    }
                },
            }),
            encoding="utf-8",
        )
        rc2, payload2, lines2 = init_wizard.run_init_wizard(
            workspace=child_dir,
            config_path=parent_cfg,
            plugin_root=_PLUGIN_ROOT,
            non_interactive=True,
            skip_doctor=True,
            skip_smoke=True,
            env=self.base_env,
        )
        self.assertEqual(rc2, 0, lines2)
        self.assertEqual(payload2["entry"].get("partition_expiration_days"), 60)
        self.assertEqual(payload2["effective"]["partition_expiration_days"], 60)

        # 3. Parent prefix rule with explicit null (overriding defaults=90) is preserved on child.
        child_dir_null = parent_dir / "sub_null_repo"
        child_dir_null.mkdir(parents=True, exist_ok=True)
        parent_null_cfg = self.root / "parent_null_bqaa.json"
        parent_null_cfg.write_text(
            json.dumps({
                "version": 1,
                "defaults": {
                    "enabled": True,
                    "gcp_project": "demo-gcp-proj",
                    "dataset": "agent_analytics",
                    "table": "agent_events",
                    "partition_expiration_days": 90,
                },
                "projects": {
                    str(parent_dir): {
                        "enabled": True,
                        "gcp_project": "demo-gcp-proj",
                        "dataset": "agent_analytics",
                        "table": "agent_events",
                        "partition_expiration_days": None,
                    }
                },
            }),
            encoding="utf-8",
        )
        rc3, payload3, lines3 = init_wizard.run_init_wizard(
            workspace=child_dir_null,
            config_path=parent_null_cfg,
            plugin_root=_PLUGIN_ROOT,
            non_interactive=True,
            skip_doctor=True,
            skip_smoke=True,
            env=self.base_env,
        )
        self.assertEqual(rc3, 0, lines3)
        self.assertIn("partition_expiration_days", payload3["entry"])
        self.assertIsNone(payload3["entry"]["partition_expiration_days"])
        self.assertIsNone(payload3["effective"]["partition_expiration_days"])

    def test_tilde_config_path_honors_explicit_env_home_and_userprofile(self) -> None:
        host_home = self.root / "sim_host_home"
        sandbox_home = self.root / "sim_sandbox_home"
        win_home = self.root / "sim_win_home"
        host_home.mkdir(parents=True, exist_ok=True)
        sandbox_home.mkdir(parents=True, exist_ok=True)
        win_home.mkdir(parents=True, exist_ok=True)

        sandbox_env = dict(self.base_env)
        sandbox_env["HOME"] = str(sandbox_home)
        sandbox_env.pop("USERPROFILE", None)

        with mock.patch.dict(os.environ, {"HOME": str(host_home)}, clear=False):
            rc, payload, lines = init_wizard.run_init_wizard(
                workspace=self.workspace,
                config_path=Path("~/.gemini/config/bqaa.json"),
                plugin_root=_PLUGIN_ROOT,
                gcp_project="demo-gcp-proj",
                dataset="agent_analytics",
                table="agent_events",
                non_interactive=True,
                skip_doctor=True,
                skip_smoke=True,
                env=sandbox_env,
            )
            self.assertEqual(rc, 0, lines)
            expected_sandbox_cfg = sandbox_home / ".gemini" / "config" / "bqaa.json"
            self.assertTrue(expected_sandbox_cfg.is_file())
            self.assertEqual(Path(payload["config_file"]), expected_sandbox_cfg)
            self.assertFalse((host_home / ".gemini").exists())

            # Verify bqaa_agy._global_config_path honors explicit USERPROFILE env.
            win_cfg = bqaa_agy._global_config_path(
                None, env={"USERPROFILE": str(win_home)}
            )
            self.assertEqual(win_cfg, win_home / ".gemini" / "config" / "bqaa.json")
            tilde_cfg = bqaa_agy._global_config_path(
                "~/custom/bqaa.json", env={"USERPROFILE": str(win_home)}
            )
            self.assertEqual(tilde_cfg, win_home / "custom" / "bqaa.json")

    def test_invalid_override_values_fail_closed_with_redacted_sanitized_errors(self) -> None:
        tok_prefix = "ya" + "29."
        tok_env = tok_prefix + "a0AfH6SMCsecretTokenValueForTesting999999"
        tok_ws = tok_prefix + "a0AfH6SMCwsSecretTokenValueForTesting8888"
        osc52 = "\x1b]52;c;ZXZpbA==\x07"
        csi_clear = "\x1b[2J"

        # Workspace-local override with allow_workspace_destination_override=true + hostile dataset.
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps({
                "version": 1,
                "allow_workspace_destination_override": True,
                "defaults": {},
                "projects": {},
            }),
            encoding="utf-8",
        )
        original_bytes = self.config_path.read_bytes()
        ws_agents = self.workspace / ".agents"
        ws_agents.mkdir(parents=True, exist_ok=True)
        (ws_agents / "bqaa.json").write_text(
            json.dumps({
                "dataset": f"{tok_ws}{osc52}{csi_clear}",
            }),
            encoding="utf-8",
        )

        hostile_env = dict(self.base_env)
        hostile_env["BQAA_PROJECT_ID"] = f"{tok_env}{osc52}{csi_clear}"

        def _assert_clean(surface_name: str, text: str) -> None:
            for needle in ("ya29.", "TokenValueForTesting", "\x1b", "\x07", "\\u001b", "\\u0007"):
                self.assertNotIn(needle, text, surface_name)

        # 1. Global scope: the invalid environment project overrides --project, so the
        #    effective destination is unusable and init fails before any write or HTTP.
        # 2. Project scope: the hostile workspace-local dataset overrides the entry.
        for scope_name, is_global, run_env, field in (
            ("global", True, hostile_env, "gcp_project"),
            ("project", False, self.base_env, "dataset"),
        ):
            for dry_run in (True, False):
                with self.subTest(scope=scope_name, dry_run=dry_run):
                    with self.assertRaises(ValueError) as ctx:
                        init_wizard.run_init_wizard(
                            workspace=self.workspace,
                            config_path=self.config_path,
                            plugin_root=_PLUGIN_ROOT,
                            gcp_project="demo-gcp-proj",
                            dataset="agent_analytics",
                            table="agent_events",
                            is_global=is_global,
                            non_interactive=True,
                            dry_run=dry_run,
                            env=run_env,
                        )
                    message = str(ctx.exception)
                    self.assertIn(f"Effective {field}", message)
                    _assert_clean(f"{scope_name} error", message)
                    _assert_clean(f"{scope_name} error repr", repr(ctx.exception))
                    self.assertEqual(self.config_path.read_bytes(), original_bytes)
                    self.assertEqual(self.server.requests, [])

        # 3. CLI: exit code 1 with a redacted JSON error and nothing written or sent.
        proc = self._run_cli(
            [
                "init",
                "--global",
                "--project", "demo-gcp-proj",
                "--dataset", "agent_analytics",
                "--table", "agent_events",
                "--non-interactive",
                "--workspace", str(self.workspace),
                "--json",
            ],
            env=hostile_env,
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        cli_payload = json.loads(proc.stdout)
        self.assertFalse(cli_payload["ok"])
        self.assertIn("Effective gcp_project", cli_payload["error"])
        _assert_clean("cli stdout", proc.stdout)
        _assert_clean("cli stderr", proc.stderr)
        self.assertEqual(self.config_path.read_bytes(), original_bytes)
        self.assertEqual(self.server.requests, [])

    def test_global_agy_project_flag_persists_and_invalid_env_agy_does_not_fail_init(self) -> None:
        # 1. `init --global --agy-project team-x` persists defaults["agy_project"].
        rc, payload, lines = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=self.config_path,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            agy_project="team-x",
            is_global=True,
            non_interactive=True,
            skip_doctor=True,
            skip_smoke=True,
            env=self.base_env,
        )
        self.assertEqual(rc, 0, lines)
        self.assertEqual(payload["entry"].get("agy_project"), "team-x")
        self.assertEqual(payload["effective"]["agy_project"], "team-x")
        saved = json.loads(self.config_path.read_text(encoding="utf-8"))
        self.assertEqual(saved["defaults"].get("agy_project"), "team-x")

        # 2. `BQAA_AGY_PROJECT=_svc` with `init --global` (no --agy-project) succeeds without writing _svc.
        env_bad_agy = dict(self.base_env)
        env_bad_agy["BQAA_AGY_PROJECT"] = "_svc"
        cfg_g = self.root / "global_bad_env_agy.json"
        rc2, payload2, lines2 = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=cfg_g,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            is_global=True,
            non_interactive=True,
            skip_doctor=True,
            skip_smoke=True,
            env=env_bad_agy,
        )
        self.assertEqual(rc2, 0, lines2)
        self.assertNotIn("agy_project", payload2["entry"])

        # 3. `BQAA_AGY_PROJECT=_svc` with project-scoped `init` (no --agy-project) falls back cleanly.
        cfg_p = self.root / "proj_bad_env_agy.json"
        rc3, payload3, lines3 = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=cfg_p,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            is_global=False,
            non_interactive=True,
            skip_doctor=True,
            skip_smoke=True,
            env=env_bad_agy,
        )
        self.assertEqual(rc3, 0, lines3)
        self.assertEqual(
            payload3["entry"]["agy_project"],
            init_wizard._default_agy_project_for_workspace(self.workspace),
        )

    def test_state_retention_parser_rejects_unicode_digits_and_huge_strings_without_stranding_outbox(self) -> None:
        self.assertIsNone(state._parse_optional_retention_days("\u00b2"))
        self.assertIsNone(state._parse_optional_retention_days("\u0666\u0660"))
        self.assertIsNone(state._parse_optional_retention_days("9" * 5000))
        self.assertEqual(state._parse_optional_retention_days("90"), 90)
        self.assertEqual(state._parse_optional_retention_days(30), 30)

        # 1. stage_inflight_outbox with Unicode superscript '\u00b2' must not crash.
        state_dir = self.root / "outbox_unicode_state"
        spool_dir = self.root / "outbox_unicode_spool"
        state_dir.mkdir(parents=True, exist_ok=True)
        spool_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(state_dir, 0o700)
        os.chmod(spool_dir, 0o700)
        bad_cfg = config.ResolvedConfig(
            enabled=True,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            spool_dir=str(spool_dir),
            state_dir=str(state_dir),
            partition_expiration_days="\u00b2",  # type: ignore[arg-type]
        )
        row = {
            "event_id": "evt-unicode-1",
            "event_type": "AGENT_START",
            "timestamp": "2026-12-16T00:00:00Z",
        }
        handle = state.stage_inflight_outbox(state_dir, "conv-u2", [row], cfg=bad_cfg)
        pending_path = state.promote_inflight_outbox_to_pending(handle)
        self.assertIsNotNone(pending_path)
        assert pending_path is not None

        # 2. Inject raw '\u00b2' into on-disk pending outbox file -> drain recovers row cleanly.
        env_obj = json.loads(pending_path.read_text(encoding="utf-8"))
        self.assertIsNone(env_obj["destination"]["partition_expiration_days"])
        env_obj["destination"]["partition_expiration_days"] = "\u00b2"
        pending_path.write_text(json.dumps(env_obj) + "\n", encoding="utf-8")

        good_cfg = config.ResolvedConfig(
            enabled=True,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            spool_dir=str(spool_dir),
            state_dir=str(state_dir),
            partition_expiration_days=None,
        )
        enqueued: list[tuple[Any, list[dict[str, Any]]]] = []
        summary = state.drain_pending_outbox(
            state_dir,
            good_cfg,
            enqueue_fn=lambda tcfg, rows: enqueued.append((tcfg, list(rows))),
        )
        self.assertEqual(summary["recovered_files"], 1, summary)
        self.assertEqual(summary["recovered_rows"], 1, summary)
        self.assertEqual(summary["failed_files"], 0, summary)
        self.assertEqual(summary["quarantined_files"], 0, summary)
        self.assertEqual(len(enqueued), 1)
        self.assertIsNone(enqueued[0][0].partition_expiration_days)
        self.assertEqual(enqueued[0][1][0]["event_id"], "evt-unicode-1")

    def test_drainer_accepts_partition_expiration_handles_deferred_annotation_nameerror(self) -> None:
        class _ClientWithDeferredAnnotation:
            def ensure_table(self, *args: Any, **kwargs: Any) -> None:
                pass

            def insert_rows(
                self,
                rows: Any,
                *,
                partition_expiration_days: Any = None,
                **kwargs: Any,
            ) -> None:
                pass

        class _PassThroughClient:
            def ensure_table(self, *args: Any, **kwargs: Any) -> None:
                pass

            def insert_rows(self, *args: Any, **kwargs: Any) -> None:
                pass

        with mock.patch.object(
            drainer.inspect, "signature", side_effect=NameError("deferred annotation")
        ):
            # The code object still shows the named parameter.
            self.assertTrue(
                drainer._client_accepts_partition_expiration(
                    _ClientWithDeferredAnnotation()
                )
            )
            # A bare **kwargs does not show that the keyword is understood.
            self.assertFalse(
                drainer._client_accepts_partition_expiration(_PassThroughClient())
            )
        self.assertTrue(
            drainer._client_accepts_partition_expiration(_ClientWithDeferredAnnotation())
        )
        self.assertFalse(drainer._client_accepts_partition_expiration(_PassThroughClient()))

    def test_drainer_caches_retention_support_per_function_without_strong_refs(self) -> None:
        def make_client_class() -> type:
            class _Client:
                def insert_rows(
                    self,
                    project: str,
                    dataset: str,
                    table: str,
                    rows: Any,
                    *,
                    auto_create_table: bool = True,
                    partition_expiration_days: int | None = None,
                ) -> None:
                    pass

            return _Client

        client_cls = make_client_class()
        with mock.patch.object(
            drainer.inspect, "signature", wraps=drainer.inspect.signature
        ) as signature:
            for _ in range(3):
                self.assertTrue(drainer._client_accepts_partition_expiration(client_cls()))
            self.assertEqual(signature.call_count, 1)
            signature.reset_mock()
        func_ref = weakref.ref(vars(client_cls)["insert_rows"])
        class_ref = weakref.ref(client_cls)
        del client_cls, signature
        gc.collect()
        self.assertIsNone(func_ref(), "the cache must hold insert_rows functions weakly")
        self.assertIsNone(class_ref(), "the cache must not keep client classes alive")

        class _SlotsCallable:
            __slots__ = ()

            def __call__(self, project: str, *, partition_expiration_days: Any = None) -> None:
                pass

        class _UnhashableCallable:
            __hash__ = None  # type: ignore[assignment]

            def __call__(self, project: str, *, partition_expiration_days: Any = None) -> None:
                pass

        for insert_rows in (_SlotsCallable(), _UnhashableCallable()):
            with self.subTest(callable=type(insert_rows).__name__):
                holder = types.SimpleNamespace(insert_rows=insert_rows)
                self.assertTrue(drainer._client_accepts_partition_expiration(holder))
                self.assertTrue(drainer._client_accepts_partition_expiration(holder))

    def test_interactive_eof_fails_closed_even_when_defaults_exist(self) -> None:
        env_with_proj = dict(self.base_env, GOOGLE_CLOUD_PROJECT="corp-default-proj")

        # 1. Immediate EOF (Ctrl-D / /dev/null) with GOOGLE_CLOUD_PROJECT set must fail closed.
        eof_cfg_1 = self.root / "eof_immediate" / "bqaa.json"
        self.server.requests.clear()
        with self.assertRaises(ValueError) as ctx1:
            init_wizard.run_init_wizard(
                workspace=self.workspace,
                config_path=eof_cfg_1,
                plugin_root=_PLUGIN_ROOT,
                non_interactive=False,
                stdin=io.StringIO(""),
                stdout=io.StringIO(),
                prompt_out=io.StringIO(),
                env=env_with_proj,
            )
        self.assertIn("EOF while prompting", str(ctx1.exception))
        self.assertFalse(eof_cfg_1.exists())
        self.assertEqual(self.server.requests, [])

        proc_eof1 = subprocess.run(
            [
                sys.executable,
                "-B",
                str(_CLI_PATH),
                "init",
                "--config", str(eof_cfg_1),
                "--workspace", str(self.workspace),
                "--json",
            ],
            input="",
            capture_output=True,
            text=True,
            env=env_with_proj,
            timeout=30,
        )
        self.assertEqual(proc_eof1.returncode, 1, proc_eof1.stdout + proc_eof1.stderr)
        parsed1 = json.loads(proc_eof1.stdout)
        self.assertFalse(parsed1["ok"])
        self.assertIn("EOF", parsed1["error"])
        self.assertFalse(eof_cfg_1.exists())
        self.assertEqual(self.server.requests, [])

        # 2. Mid-wizard EOF (after prompt 1, before privacy_mode) must also fail closed.
        eof_cfg_2 = self.root / "eof_mid" / "bqaa.json"
        env_no_proj = {
            k: v
            for k, v in self.base_env.items()
            if k not in ("BQAA_PROJECT_ID", "GCP_PROJECT_ID", "GOOGLE_CLOUD_PROJECT")
        }
        self.server.requests.clear()
        with self.assertRaises(ValueError) as ctx2:
            init_wizard.run_init_wizard(
                workspace=self.workspace,
                config_path=eof_cfg_2,
                plugin_root=_PLUGIN_ROOT,
                non_interactive=False,
                stdin=io.StringIO("my-gcp-project-1\n"),
                stdout=io.StringIO(),
                prompt_out=io.StringIO(),
                env=env_no_proj,
            )
        self.assertIn("EOF while prompting", str(ctx2.exception))
        self.assertFalse(eof_cfg_2.exists())
        self.assertEqual(self.server.requests, [])

        proc_eof2 = subprocess.run(
            [
                sys.executable,
                "-B",
                str(_CLI_PATH),
                "init",
                "--config", str(eof_cfg_2),
                "--workspace", str(self.workspace),
                "--json",
            ],
            input="my-gcp-project-1\n",
            capture_output=True,
            text=True,
            env=env_no_proj,
            timeout=30,
        )
        self.assertEqual(proc_eof2.returncode, 1, proc_eof2.stdout + proc_eof2.stderr)
        parsed2 = json.loads(proc_eof2.stdout)
        self.assertFalse(parsed2["ok"])
        self.assertIn("EOF", parsed2["error"])
        self.assertFalse(eof_cfg_2.exists())
        self.assertEqual(self.server.requests, [])

        # 3. Blank newline-terminated lines ("\n" / "\r\n") still accept saved values
        # cleanly; the GOOGLE_CLOUD_PROJECT override is never offered or saved.
        enter_cfg = self.root / "enter_defaults" / "bqaa.json"
        enter_cfg.parent.mkdir(parents=True)
        enter_cfg.write_text(
            json.dumps({
                "version": 1,
                "defaults": {"gcp_project": "corp-saved-proj"},
                "projects": {},
            }),
            encoding="utf-8",
        )
        rc_ok, payload_ok, lines_ok = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=enter_cfg,
            plugin_root=_PLUGIN_ROOT,
            non_interactive=False,
            skip_doctor=True,
            skip_smoke=True,
            stdin=io.StringIO("\n\r\n\n\n\n\n\n"),
            stdout=io.StringIO(),
            prompt_out=io.StringIO(),
            env=env_with_proj,
        )
        self.assertEqual(rc_ok, 0, lines_ok)
        self.assertEqual(payload_ok["entry"]["gcp_project"], "corp-saved-proj")
        self.assertNotIn("corp-default-proj", enter_cfg.read_text(encoding="utf-8"))

    def test_invalid_persisted_retention_never_converted_to_explicit_null(self) -> None:
        invalid_values: tuple[Any, ...] = (
            "30d",
            0,
            True,
            1.5,
            99999,
            -7,
            [30],
            "9" * 5000,
        )
        # 1. Exact workspace entry with invalid retention preserves lower defaults=90 and warns.
        for idx, bad_val in enumerate(invalid_values):
            with self.subTest(exact_bad_val=repr(bad_val)[:24]):
                cfg_file = self.root / f"invalid_exact_{idx}" / "bqaa.json"
                cfg_file.parent.mkdir(parents=True, exist_ok=True)
                cfg_file.write_text(
                    json.dumps({
                        "version": 1,
                        "defaults": {
                            "enabled": True,
                            "gcp_project": "demo-gcp-proj",
                            "dataset": "agent_analytics",
                            "table": "agent_events",
                            "partition_expiration_days": 90,
                        },
                        "projects": {
                            str(self.workspace): {
                                "enabled": True,
                                "gcp_project": "demo-gcp-proj",
                                "dataset": "agent_analytics",
                                "table": "agent_events",
                                "partition_expiration_days": bad_val,
                            }
                        },
                    }),
                    encoding="utf-8",
                )
                rc, payload, lines = init_wizard.run_init_wizard(
                    workspace=self.workspace,
                    config_path=cfg_file,
                    plugin_root=_PLUGIN_ROOT,
                    gcp_project="demo-gcp-proj",
                    dataset="agent_analytics",
                    table="agent_events",
                    non_interactive=True,
                    skip_doctor=True,
                    skip_smoke=True,
                    env=self.base_env,
                )
                self.assertEqual(rc, 0, lines)
                self.assertEqual(payload["effective"]["partition_expiration_days"], 90)
                self.assertEqual(payload["entry"]["partition_expiration_days"], bad_val)
                self.assertTrue(
                    any("partition_expiration_days" in w for w in payload["warnings"]),
                    payload["warnings"],
                )
                saved = json.loads(cfg_file.read_text(encoding="utf-8"))
                self.assertEqual(
                    saved["projects"][str(self.workspace)]["partition_expiration_days"],
                    bad_val,
                )

        # 2. Exact entry with invalid retention + BQAA_PARTITION_EXPIRATION_DAYS=14 preserves 14.
        cfg_env = self.root / "invalid_exact_env" / "bqaa.json"
        cfg_env.parent.mkdir(parents=True, exist_ok=True)
        cfg_env.write_text(
            json.dumps({
                "version": 1,
                "defaults": {},
                "projects": {
                    str(self.workspace): {
                        "enabled": True,
                        "gcp_project": "demo-gcp-proj",
                        "dataset": "agent_analytics",
                        "table": "agent_events",
                        "partition_expiration_days": "30d",
                    }
                },
            }),
            encoding="utf-8",
        )
        rc_e, payload_e, lines_e = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=cfg_env,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            non_interactive=True,
            skip_doctor=True,
            skip_smoke=True,
            env=dict(self.base_env, BQAA_PARTITION_EXPIRATION_DAYS="14"),
        )
        self.assertEqual(rc_e, 0, lines_e)
        self.assertEqual(payload_e["effective"]["partition_expiration_days"], 14)
        self.assertEqual(payload_e["entry"]["partition_expiration_days"], "30d")
        self.assertTrue(
            any("partition_expiration_days" in w for w in payload_e["warnings"]),
            payload_e["warnings"],
        )

        # 3. Matched parent prefix rule with invalid retention falls through to defaults=90 and warns.
        parent_ws = self.root / "invalid_parent"
        child_ws = parent_ws / "child_repo"
        child_ws.mkdir(parents=True, exist_ok=True)
        cfg_parent = self.root / "invalid_parent_cfg" / "bqaa.json"
        cfg_parent.parent.mkdir(parents=True, exist_ok=True)
        cfg_parent.write_text(
            json.dumps({
                "version": 1,
                "defaults": {
                    "enabled": True,
                    "gcp_project": "demo-gcp-proj",
                    "dataset": "agent_analytics",
                    "table": "agent_events",
                    "partition_expiration_days": 90,
                },
                "projects": {
                    str(parent_ws): {
                        "enabled": True,
                        "gcp_project": "demo-gcp-proj",
                        "dataset": "agent_analytics",
                        "table": "agent_events",
                        "partition_expiration_days": "30d",
                    }
                },
            }),
            encoding="utf-8",
        )
        rc_p, payload_p, lines_p = init_wizard.run_init_wizard(
            workspace=child_ws,
            config_path=cfg_parent,
            plugin_root=_PLUGIN_ROOT,
            non_interactive=True,
            skip_doctor=True,
            skip_smoke=True,
            env=self.base_env,
        )
        self.assertEqual(rc_p, 0, lines_p)
        self.assertNotIn("partition_expiration_days", payload_p["entry"])
        self.assertEqual(payload_p["effective"]["partition_expiration_days"], 90)
        self.assertTrue(
            any("partition_expiration_days" in w for w in payload_p["warnings"]),
            payload_p["warnings"],
        )

    def test_smoke_post_create_404_backoff_issues_single_table_create(self) -> None:
        # 1. Doctor reports table missing (404), then 3 lagging insertAll 404s ->
        #    ONLY 1 POST /tables and exactly 4 POST /insertAll (no double-insert per retry).
        self.server.table_status = 404
        self.server.requests.clear()
        self.server.created_tables.clear()
        self.server.inserted_rows.clear()
        self.server.insert_status_queue = [
            (404, "Not found: Table demo-gcp-proj:agent_analytics.agent_events"),
            (404, "Not found: Table demo-gcp-proj:agent_analytics.agent_events"),
            (404, "Not found: Table demo-gcp-proj:agent_analytics.agent_events"),
        ]
        sleeps: list[float] = []
        rc, payload, lines = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=self.config_path,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            partition_expiration_days="30",
            non_interactive=True,
            env=self.base_env,
            sleep_fn=sleeps.append,
        )
        self.assertEqual(rc, 0, lines)
        self.assertTrue(payload["smoke"]["ok"])
        self.assertTrue(payload["smoke"]["table_created"])
        self.assertEqual(len(self.server.created_tables), 1)
        insert_reqs = [r for r in self.server.requests if r[0] == "POST" and r[1].endswith("/insertAll")]
        table_reqs = [r for r in self.server.requests if r[0] == "POST" and r[1].endswith("/tables")]
        self.assertEqual(len(table_reqs), 1)
        self.assertEqual(len(insert_reqs), 4)
        self.assertEqual(len(sleeps), 3)
        self.assertEqual(len(self.server.inserted_rows), 1)

        # 2. --skip-doctor (table_exists=None) + 3 lagging 404s -> insert_rows auto-creates ONCE only.
        self.server.requests.clear()
        self.server.created_tables.clear()
        self.server.inserted_rows.clear()
        self.server.insert_status_queue = [
            (404, "Not found: Table demo-gcp-proj:agent_analytics.agent_events"),
            (404, "Not found: Table demo-gcp-proj:agent_analytics.agent_events"),
            (404, "Not found: Table demo-gcp-proj:agent_analytics.agent_events"),
        ]
        sleeps_sd: list[float] = []
        rc2, payload2, lines2 = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=self.config_path,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            partition_expiration_days="30",
            non_interactive=True,
            skip_doctor=True,
            env=self.base_env,
            sleep_fn=sleeps_sd.append,
        )
        self.assertEqual(rc2, 0, lines2)
        self.assertTrue(payload2["smoke"]["ok"])
        self.assertTrue(payload2["smoke"]["table_created"])
        self.assertEqual(len(self.server.created_tables), 1)
        table_reqs2 = [r for r in self.server.requests if r[0] == "POST" and r[1].endswith("/tables")]
        insert_reqs2 = [r for r in self.server.requests if r[0] == "POST" and r[1].endswith("/insertAll")]
        self.assertEqual(len(table_reqs2), 1)
        self.assertEqual(len(insert_reqs2), 4)
        self.assertEqual(len(sleeps_sd), 2)
        self.assertEqual(len(self.server.inserted_rows), 1)

        # 3. --skip-doctor + dataset-missing 404 fails fast with 0 sleeps and 0 POST /tables.
        self.server.requests.clear()
        self.server.created_tables.clear()
        self.server.inserted_rows.clear()
        self.server.insert_status_queue = [
            (404, "Not found: Dataset demo-gcp-proj:agent_analytics"),
        ]
        sleeps_ds: list[float] = []
        rc3, payload3, _ = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=self.config_path,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            partition_expiration_days="30",
            non_interactive=True,
            skip_doctor=True,
            env=self.base_env,
            sleep_fn=sleeps_ds.append,
        )
        self.assertNotEqual(rc3, 0)
        self.assertFalse(payload3["smoke"]["ok"])
        self.assertEqual(len(self.server.created_tables), 0)
        self.assertEqual(sleeps_ds, [])

    def test_json_depth_boundary_drainer_non_ascii_and_post_write_non_regular_refusal(self) -> None:
        # 1. Exact depth boundary: 64 accepted, 65 rejected (dict and list).
        def _nested_dict_bytes(depth: int) -> bytes:
            inner = "{}"
            for _ in range(depth - 1):
                inner = '{"a":' + inner + "}"
            return inner.encode("utf-8")

        def _nested_list_in_dict_bytes(depth: int) -> bytes:
            # Outer dict is depth 1; list chain adds (depth - 1) container levels.
            inner = "[" * (depth - 1) + "]" * (depth - 1)
            return ('{"a":' + inner + "}").encode("utf-8")

        cfg_p = self.root / "depth_boundary.json"
        self.assertIsInstance(
            init_wizard._parse_existing_config_bytes(_nested_dict_bytes(64), cfg_p),
            dict,
        )
        self.assertIsInstance(
            init_wizard._parse_existing_config_bytes(_nested_list_in_dict_bytes(64), cfg_p),
            dict,
        )
        for bad_raw in (_nested_dict_bytes(65), _nested_list_in_dict_bytes(65)):
            with self.assertRaises(ValueError) as depth_ctx:
                init_wizard._parse_existing_config_bytes(bad_raw, cfg_p)
            self.assertIn("maximum nesting depth exceeded", str(depth_ctx.exception))

        # 2. drainer._parse_optional_retention_days rejects non-ASCII digits & huge strings.
        self.assertIsNone(drainer._parse_optional_retention_days("\u00b2"))
        self.assertIsNone(drainer._parse_optional_retention_days("\u0666\u0660"))
        self.assertIsNone(drainer._parse_optional_retention_days("9" * 5000))
        self.assertEqual(drainer._parse_optional_retention_days("30"), 30)

        # 3. Pre-rename st_post refuses non-regular file (e.g. raced FIFO) on both write paths.
        fifo_stat = os.stat_result((stat.S_IFIFO | 0o600, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        dir_fd_modes = (
            (True, False) if init_wizard._supports_dir_fd_atomic() else (False,)
        )
        for use_dir_fd in dir_fd_modes:
            with self.subTest(use_dir_fd=use_dir_fd):
                race_cfg = self.root / f"race_fifo_{use_dir_fd}" / "bqaa.json"
                if use_dir_fd:
                    real_stat = os.stat
                    calls = {"leaf": 0}

                    def _raced_dir_fd_stat(path: Any, *args: Any, **kwargs: Any) -> Any:
                        if path == race_cfg.name and "dir_fd" in kwargs:
                            calls["leaf"] += 1
                            if calls["leaf"] == 1:
                                raise FileNotFoundError(path)
                            return fifo_stat
                        return real_stat(path, *args, **kwargs)

                    with mock.patch.object(
                        init_wizard, "_supports_dir_fd_atomic", return_value=True
                    ), mock.patch.object(
                        os, "stat", side_effect=_raced_dir_fd_stat
                    ), mock.patch.object(
                        os, "rename", side_effect=AssertionError("must not rename over non-regular file")
                    ):
                        with self.assertRaises(OSError) as fifo_ctx:
                            init_wizard.write_init_config(
                                race_cfg,
                                workspace=self.workspace,
                                is_global=False,
                                gcp_project="demo-gcp-proj",
                                dataset="agent_analytics",
                                table="agent_events",
                                agy_project="payments-service",
                                privacy_mode="full",
                                partition_expiration_days=None,
                                env=self.base_env,
                            )
                        self.assertIn("non-regular", str(fifo_ctx.exception))
                else:
                    real_lstat = os.lstat
                    calls_l = {"leaf": 0}

                    def _raced_lstat(path: Any, *args: Any, **kwargs: Any) -> Any:
                        if str(path) == str(race_cfg):
                            calls_l["leaf"] += 1
                            if calls_l["leaf"] == 1:
                                raise FileNotFoundError(path)
                            return fifo_stat
                        return real_lstat(path, *args, **kwargs)

                    with mock.patch.object(
                        init_wizard, "_supports_dir_fd_atomic", return_value=False
                    ), mock.patch.object(
                        os, "lstat", side_effect=_raced_lstat
                    ), mock.patch.object(
                        os, "replace", side_effect=AssertionError("must not replace non-regular file")
                    ):
                        with self.assertRaises(OSError) as fifo_ctx2:
                            init_wizard.write_init_config(
                                race_cfg,
                                workspace=self.workspace,
                                is_global=False,
                                gcp_project="demo-gcp-proj",
                                dataset="agent_analytics",
                                table="agent_events",
                                agy_project="payments-service",
                                privacy_mode="full",
                                partition_expiration_days=None,
                                env=self.base_env,
                            )
                        self.assertIn("non-regular", str(fifo_ctx2.exception))

    def test_json_entry_never_echoes_credential_commands_or_private_fields(self) -> None:
        canaries = ("CANARY-TOKEN-CMD-7f3a", "CANARY-TAG-55e2", "CANARY-PROJ-CMD-91bd")
        stored = {
            "version": 1,
            "defaults": {
                "enabled": True,
                "gcp_project": "demo-gcp-proj",
                "dataset": "agent_analytics",
                "access_token_command": ["printf", canaries[0]],
                "tags": {"owner": canaries[1]},
            },
            "projects": {
                str(self.workspace): {
                    "enabled": True,
                    "gcp_project": "demo-gcp-proj",
                    "dataset": "agent_analytics",
                    "access_token_command": ["printf", canaries[2]],
                    "tags": {"owner": canaries[1]},
                },
            },
        }
        legs = [
            (scope, mode, as_json)
            for scope in (([], "project"), (["--global"], "global"))
            for mode in (["--dry-run"], ["--skip-doctor", "--skip-smoke"])
            for as_json in (True, False)
        ]
        for (scope_args, scope_name), mode_args, as_json in legs:
            with self.subTest(scope=scope_name, mode=mode_args[0], as_json=as_json):
                self.config_path.parent.mkdir(parents=True, exist_ok=True)
                self.config_path.write_text(json.dumps(stored), encoding="utf-8")
                proc = self._run_cli([
                    "init",
                    *scope_args,
                    "--config", str(self.config_path),
                    "--workspace", str(self.workspace),
                    "--project", "demo-gcp-proj",
                    "--dataset", "agent_analytics",
                    "--table", "agent_events",
                    "--non-interactive",
                    *mode_args,
                    *(["--json"] if as_json else []),
                ])
                self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
                for canary in canaries:
                    self.assertNotIn(canary, proc.stdout)
                    self.assertNotIn(canary, proc.stderr)
                self.assertNotIn("access_token_command", proc.stdout)
                if as_json:
                    cli_payload = json.loads(proc.stdout)
                    public_fields = set(init_wizard._PUBLIC_ENTRY_FIELDS)
                    self.assertLessEqual(set(cli_payload["entry"]), public_fields, cli_payload["entry"])
                    self.assertNotIn("tags", cli_payload["entry"])
                else:
                    self.assertIn("Destination: demo-gcp-proj.agent_analytics.agent_events", proc.stdout)
                saved = json.loads(self.config_path.read_text(encoding="utf-8"))
                if mode_args == ["--dry-run"]:
                    self.assertEqual(saved, stored)
                else:
                    # The private settings are kept in the file, just never echoed.
                    section = (
                        saved["defaults"]
                        if scope_name == "global"
                        else saved["projects"][str(self.workspace)]
                    )
                    self.assertEqual(section["access_token_command"][0], "printf")
                    self.assertEqual(section["tags"], {"owner": canaries[1]})
                self.assertEqual(self.server.requests, [])

    def test_legacy_queued_rows_inherit_retention_only_for_their_own_destination(self) -> None:
        spool_root = self.root / "legacy_route_spool"
        cfg_a = config.ResolvedConfig(
            enabled=True,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            spool_dir=str(spool_root),
            partition_expiration_days=1,
        )

        def _legacy_cfg(table: str, root: Path) -> Any:
            # Rows queued before retention was recorded: no partition_expiration_days.
            return types.SimpleNamespace(
                gcp_project="demo-gcp-proj",
                dataset="agent_analytics",
                table=table,
                location="US",
                auto_create_table=True,
                dry_run=False,
                spool_dir=str(root),
                batch_size=200,
                max_batch_bytes=3 * 1024 * 1024,
            )

        # 1. The drainer applies its retention to its own table only.
        for table, expected_ms in (("archive_events", None), ("agent_events", "86400000")):
            with self.subTest(table=table):
                legacy = _legacy_cfg(table, spool_root)
                written = spool.enqueue_rows(
                    legacy, [{"event_id": f"evt-legacy-{table}", "event_type": "AGENT_START"}]
                )
                self.assertEqual(len(written), 1)
                envelope = json.loads(written[0].read_text(encoding="utf-8"))
                self.assertNotIn("partition_expiration_days", envelope["destination"])
                self.server.requests.clear()
                self.server.created_tables.clear()
                self.server.table_status = 404
                self.server.insert_status_queue = [
                    (404, f"Not found: Table demo-gcp-proj:agent_analytics.{table}")
                ]
                stats = drainer.drain_destination(
                    spool.destination_dir(legacy),
                    cfg_a,
                    once=True,
                    client=bigquery_rest.BigQueryRestClient(
                        api_base=self.server.base_url, env=self.base_env
                    ),
                    ignore_backoff=True,
                )
                self.assertEqual(stats["rows_sent"], 1, stats)
                self.assertEqual(len(self.server.created_tables), 1)
                created = self.server.created_tables[0]
                self.assertEqual(created["tableReference"]["tableId"], table)
                self.assertEqual(created["timePartitioning"].get("expirationMs"), expected_ms)

        # 2. Outbox replay follows the same rule.
        base_dest = {
            "project": "demo-gcp-proj",
            "dataset": "agent_analytics",
            "location": "US",
            "auto_create_table": True,
        }
        other = state._build_outbox_target_cfg(
            cfg_a, {"destination": dict(base_dest, table="archive_events")}
        )
        self.assertFalse(hasattr(other, "partition_expiration_days"))
        same = state._build_outbox_target_cfg(
            cfg_a, {"destination": dict(base_dest, table="agent_events")}
        )
        self.assertEqual(same.partition_expiration_days, 1)
        explicit = state._build_outbox_target_cfg(
            cfg_a,
            {"destination": dict(base_dest, table="archive_events", partition_expiration_days=7)},
        )
        self.assertEqual(explicit.partition_expiration_days, 7)

        # 3. `flush --all` from a workspace whose project rule sets 1-day retention.
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps({
                "version": 1,
                "defaults": {},
                "projects": {
                    str(self.workspace): {
                        "enabled": True,
                        "gcp_project": "demo-gcp-proj",
                        "dataset": "agent_analytics",
                        "table": "agent_events",
                        "partition_expiration_days": 1,
                    },
                },
            }),
            encoding="utf-8",
        )
        for table in ("archive_events", "agent_events"):
            spool.enqueue_rows(
                _legacy_cfg(table, self.spool_dir),
                [{"event_id": f"evt-flush-{table}", "event_type": "AGENT_START"}],
            )
        self.server.requests.clear()
        self.server.created_tables.clear()
        self.server.table_status = 404
        # Per destination: insertAll 404, tables.insert, then insertAll 200.
        self.server.insert_status_queue = [
            (404, "Not found: Table demo-gcp-proj:agent_analytics.first"),
            (200, ""),
            (404, "Not found: Table demo-gcp-proj:agent_analytics.second"),
        ]
        proc = self._run_cli([
            "flush",
            "--all",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
            "--json",
        ])
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        created_ms = {
            t["tableReference"]["tableId"]: t["timePartitioning"].get("expirationMs")
            for t in self.server.created_tables
        }
        self.assertEqual(created_ms, {"archive_events": None, "agent_events": "86400000"})

    def test_workspace_alias_entry_updated_in_place_and_preview_matches_apply(self) -> None:
        alias_ws = self.home / "work" / "alias-svc"
        alias_ws.mkdir(parents=True)
        alias_key = "~/work/alias-svc"
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps({
                "version": 1,
                "defaults": {},
                "projects": {
                    alias_key: {
                        "enabled": True,
                        "gcp_project": "alias-proj-1",
                        "dataset": "alias_ds",
                        "table": "alias_tbl",
                        "agy_project": "alias-svc",
                        "auto_create_table": False,
                        "partition_expiration_days": 45,
                    },
                },
            }),
            encoding="utf-8",
        )

        def _run(dry_run: bool) -> dict[str, Any]:
            rc, payload, lines = init_wizard.run_init_wizard(
                workspace=alias_ws,
                config_path=self.config_path,
                plugin_root=_PLUGIN_ROOT,
                dataset="alias_ds_v2",
                non_interactive=True,
                skip_doctor=True,
                skip_smoke=True,
                dry_run=dry_run,
                env=self.base_env,
            )
            self.assertEqual(rc, 0, lines)
            self.assertFalse(
                any("copies settings" in w for w in payload["warnings"]), payload["warnings"]
            )
            return payload

        def _without_dry_run(effective: dict[str, Any]) -> dict[str, Any]:
            return {k: v for k, v in effective.items() if k != "dry_run"}

        preview = _run(True)
        self.assertFalse(preview["config_written"])
        applied = _run(False)
        self.assertTrue(applied["config_written"])
        self.assertEqual(_without_dry_run(preview["effective"]), _without_dry_run(applied["effective"]))
        self.assertEqual(preview["entry"], applied["entry"])
        self.assertIs(applied["effective"]["auto_create_table"], False)
        self.assertEqual(applied["effective"]["partition_expiration_days"], 45)
        self.assertEqual(applied["effective"]["dataset"], "alias_ds_v2")
        self.assertEqual(applied["effective"]["gcp_project"], "alias-proj-1")
        saved = json.loads(self.config_path.read_text(encoding="utf-8"))
        self.assertEqual(set(saved["projects"]), {alias_key})
        alias_entry = saved["projects"][alias_key]
        self.assertEqual(alias_entry["dataset"], "alias_ds_v2")
        self.assertIs(alias_entry["auto_create_table"], False)
        self.assertEqual(alias_entry["partition_expiration_days"], 45)

        # Re-running is idempotent and still never adds a second key.
        _run(False)
        self.assertEqual(json.loads(self.config_path.read_text(encoding="utf-8")), saved)

    def test_new_workspace_entry_under_parent_rule_copies_parent_settings_and_warns(self) -> None:
        child_ws = self.home / "work" / "child-svc"
        child_ws.mkdir(parents=True)
        parent_key = "~/work"
        canary = "CANARY-PARENT-CMD-3c9d"
        parent_rule = {
            "enabled": True,
            "gcp_project": "parent-proj-1",
            "dataset": "parent_ds",
            "auto_create_table": False,
            "access_token_command": ["printf", canary],
        }
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps({"version": 1, "defaults": {}, "projects": {parent_key: parent_rule}}),
            encoding="utf-8",
        )

        def _run(dry_run: bool) -> dict[str, Any]:
            rc, payload, lines = init_wizard.run_init_wizard(
                workspace=child_ws,
                config_path=self.config_path,
                plugin_root=_PLUGIN_ROOT,
                dataset="child_ds",
                non_interactive=True,
                skip_doctor=True,
                skip_smoke=True,
                dry_run=dry_run,
                env=self.base_env,
            )
            self.assertEqual(rc, 0, lines)
            return payload

        preview = _run(True)
        applied = _run(False)
        for payload in (preview, applied):
            self.assertIs(payload["effective"]["auto_create_table"], False)
            copy_warnings = [
                w for w in payload["warnings"] if "copies settings from parent project rule" in w
            ]
            self.assertEqual(len(copy_warnings), 1, payload["warnings"])
            self.assertIn(parent_key, copy_warnings[0])
            self.assertIn("access_token_command", copy_warnings[0])
            self.assertIn("auto_create_table", copy_warnings[0])
            self.assertNotIn(canary, json.dumps(payload))
            self.assertNotIn("access_token_command", payload["entry"])
        self.assertEqual(
            {k: v for k, v in preview["effective"].items() if k != "dry_run"},
            {k: v for k, v in applied["effective"].items() if k != "dry_run"},
        )
        saved = json.loads(self.config_path.read_text(encoding="utf-8"))
        self.assertEqual(saved["projects"][parent_key], parent_rule)
        child_entry = saved["projects"][str(child_ws)]
        self.assertEqual(child_entry["access_token_command"], ["printf", canary])
        self.assertIs(child_entry["auto_create_table"], False)
        self.assertEqual(child_entry["gcp_project"], "parent-proj-1")
        self.assertEqual(child_entry["dataset"], "child_ds")

    def test_new_entry_under_parent_rule_never_loosens_privacy_mode_and_lists_copied_mode(
        self,
    ) -> None:
        parent_key = "~/work"
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        # (parent privacy_mode, --privacy-mode, saved child value, listed as copied, warned)
        cases = (
            # The resolvers take an unrecognized value as metadata_only, so the copy says so.
            ("bogus_mode", None, "metadata_only", False, True),
            # A null or blank value sets nothing, so there is nothing to copy.
            (None, None, None, False, False),
            ("  ", None, None, False, False),
            ("metadata_only", None, "metadata_only", True, False),
            ("bogus_mode", "full", "full", False, False),
            ("metadata_only", "full", "full", False, False),
        )
        for index, (parent_mode, flag, expected, listed, warned) in enumerate(cases):
            with self.subTest(parent_mode=parent_mode, flag=flag):
                child_ws = self.home / "work" / f"privacy-child-{index}"
                child_ws.mkdir(parents=True)
                parent_rule = {
                    "enabled": True,
                    "gcp_project": "parent-proj-1",
                    "dataset": "parent_ds",
                    "privacy_mode": parent_mode,
                    "tags": {"team": "payments"},
                }
                self.config_path.write_text(
                    json.dumps(
                        {"version": 1, "defaults": {}, "projects": {parent_key: parent_rule}}
                    ),
                    encoding="utf-8",
                )
                for dry_run in (True, False):
                    rc, payload, lines = init_wizard.run_init_wizard(
                        workspace=child_ws,
                        config_path=self.config_path,
                        plugin_root=_PLUGIN_ROOT,
                        privacy_mode=flag,
                        non_interactive=True,
                        skip_doctor=True,
                        skip_smoke=True,
                        dry_run=dry_run,
                        env=self.base_env,
                    )
                    self.assertEqual(rc, 0, lines)
                    copy_warnings = [
                        w
                        for w in payload["warnings"]
                        if "copies settings from parent project rule" in w
                    ]
                    self.assertEqual(len(copy_warnings), 1, payload["warnings"])
                    self.assertIn("tags", copy_warnings[0])
                    if listed:
                        self.assertIn("privacy_mode", copy_warnings[0])
                    else:
                        self.assertNotIn("privacy_mode", copy_warnings[0])
                    invalid_warnings = [
                        w for w in payload["warnings"] if "Unrecognized privacy_mode" in w
                    ]
                    self.assertEqual(
                        len(invalid_warnings), 1 if warned else 0, payload["warnings"]
                    )
                    self.assertEqual(payload["entry"].get("privacy_mode"), expected)
                    self.assertEqual(payload["effective"]["privacy_mode"], expected or "full")
                saved = json.loads(self.config_path.read_text(encoding="utf-8"))
                self.assertEqual(saved["projects"][parent_key], parent_rule)
                child_entry = saved["projects"][str(child_ws)]
                if expected is None:
                    self.assertNotIn("privacy_mode", child_entry)
                else:
                    self.assertEqual(child_entry["privacy_mode"], expected)
                self.assertEqual(child_entry["tags"], {"team": "payments"})

    def test_init_takes_a_saved_unrecognized_privacy_mode_as_metadata_only(self) -> None:
        """The prompt offers, and the report expects, what the resolvers make of a typo."""
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        typo = {
            "enabled": True,
            "gcp_project": "typo-proj-1",
            "dataset": "typo_ds",
            "privacy_mode": "metadata-only",
        }
        key = str(self.workspace)
        cases = (
            ("defaults", True, {"defaults": typo, "projects": {}}),
            ("inherited", False, {"defaults": typo, "projects": {}}),
            ("own_entry", False, {"defaults": {}, "projects": {key: typo}}),
        )
        for label, is_global, doc in cases:
            with self.subTest(case=label):
                self.config_path.write_text(json.dumps({"version": 1, **doc}), encoding="utf-8")
                prompts = io.StringIO()
                rc, payload, lines = init_wizard.run_init_wizard(
                    workspace=self.workspace,
                    config_path=self.config_path,
                    plugin_root=_PLUGIN_ROOT,
                    is_global=is_global,
                    skip_doctor=True,
                    skip_smoke=True,
                    stdin=io.StringIO("\n" * 7),
                    prompt_out=prompts,
                    env=self.base_env,
                )
                self.assertEqual(rc, 0, lines)
                self.assertIn(
                    "Privacy mode (full / metadata_only) [metadata_only]", prompts.getvalue()
                )
                self.assertEqual(payload["effective"]["privacy_mode"], "metadata_only")
                # Nothing overrides the saved value, so no warning says that something does.
                self.assertFalse(
                    [w for w in payload["warnings"] if "Effective privacy_mode" in w],
                    payload["warnings"],
                )

    def test_init_refuses_workspace_entry_that_another_rule_would_shadow(self) -> None:
        if os.name == "nt":
            self.skipTest("uses a POSIX symlink as a project rule key")
        link = self.root / "links" / "deep" / "nested" / "work-link"
        link.parent.mkdir(parents=True)
        try:
            os.symlink(str(self.workspace), str(link), target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlinks unavailable: {exc}")
        # Both keys name the workspace. The opt-out alias is the more restrictive of
        # the equally specific pair, so it applies today and init updates it in place;
        # once enabled, the workspace's own key wins the tie and would shadow it.
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps({
                "version": 1,
                "defaults": {},
                "projects": {
                    str(self.workspace): {
                        "enabled": True,
                        "gcp_project": "exact-proj-1",
                        "dataset": "exact_ds",
                    },
                    str(link): {"enabled": False},
                },
            }),
            encoding="utf-8",
        )
        original = self.config_path.read_bytes()
        for dry_run in (True, False):
            with self.subTest(dry_run=dry_run):
                with self.assertRaises(ValueError) as ctx:
                    init_wizard.run_init_wizard(
                        workspace=self.workspace,
                        config_path=self.config_path,
                        plugin_root=_PLUGIN_ROOT,
                        gcp_project="demo-gcp-proj",
                        non_interactive=True,
                        skip_doctor=True,
                        skip_smoke=True,
                        dry_run=dry_run,
                        env=self.base_env,
                    )
                self.assertIn("would be shadowed", str(ctx.exception))
                # The message names the key being written (the alias).
                self.assertIn("work-link", str(ctx.exception))
                # Global defaults rank below every project rule, so --global is no fix.
                self.assertIn("edit or remove that rule", str(ctx.exception))
                self.assertNotIn("--global", str(ctx.exception))
                self.assertEqual(self.config_path.read_bytes(), original)
                self.assertEqual(self.server.requests, [])

    def test_new_entry_under_parent_rule_drops_a_relative_spool_dir_or_state_dir(self) -> None:
        """An ignored relative dir is not copied; an absolute or ~/ one still is."""
        parent_key = "~/work"
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        absolute = str(self.root / "abs-dir")
        cases = (
            ({"spool_dir": "./rel-private", "state_dir": absolute}, ["spool_dir"], ["state_dir"]),
            ({"spool_dir": "~/abs-dir", "state_dir": "rel-private"}, ["state_dir"], ["spool_dir"]),
            ({"spool_dir": "../rel-private", "state_dir": "./~/rel-private"},
             ["spool_dir", "state_dir"], []),
        )
        for index, (dirs, dropped, kept) in enumerate(cases):
            with self.subTest(dirs=dirs):
                child_ws = self.home / "work" / f"dirs-child-{index}"
                child_ws.mkdir(parents=True)
                parent_rule = {
                    "enabled": True,
                    "gcp_project": "parent-proj-1",
                    "dataset": "parent_ds",
                    "tags": {"team": "payments"},
                    **dirs,
                }
                self.config_path.write_text(
                    json.dumps(
                        {"version": 1, "defaults": {}, "projects": {parent_key: parent_rule}}
                    ),
                    encoding="utf-8",
                )
                for dry_run in (True, False):
                    rc, payload, lines = init_wizard.run_init_wizard(
                        workspace=child_ws,
                        config_path=self.config_path,
                        plugin_root=_PLUGIN_ROOT,
                        non_interactive=True,
                        skip_smoke=True,
                        dry_run=dry_run,
                        env=self.base_env,
                    )
                    # Nothing relative applies to this workspace any more.
                    self.assertEqual(rc, 0, lines)
                    self.assertEqual(
                        payload["warnings"],
                        [
                            f"Ignored relative {name} in matched parent project rule; it was "
                            "not copied to the new entry."
                            for name in dropped
                        ]
                        + [
                            "New entry for this workspace copies settings from parent project "
                            f"rule {parent_key!r}: {', '.join([*kept, 'tags'])}; later edits to "
                            "the parent rule will not apply to this workspace."
                        ],
                    )
                    self.assertNotIn("rel-private", json.dumps(payload) + "\n".join(lines))
                saved = json.loads(self.config_path.read_text(encoding="utf-8"))
                self.assertEqual(saved["projects"][parent_key], parent_rule)
                child_entry = saved["projects"][str(child_ws)]
                self.assertEqual(
                    {name: child_entry[name] for name in dirs if name in child_entry},
                    {name: dirs[name] for name in kept},
                )

    def test_init_updates_the_alias_rule_that_inherited_privacy_mode_selects(self) -> None:
        alias_ws = self.home / "work" / "floor-svc"
        alias_ws.mkdir(parents=True)
        alias_key = "~/work/floor-svc"
        full_key = str(alias_ws)
        # Both keys name the workspace. The "~" key leaves privacy_mode out, so it
        # inherits metadata_only from defaults and is the more restrictive of the
        # equally specific pair: the hooks apply it. init must read and update that
        # rule, not the full-path key that sets privacy_mode=full.
        full_entry = {
            "enabled": True,
            "gcp_project": "full-proj-1",
            "dataset": "full_ds",
            "privacy_mode": "full",
            "partition_expiration_days": 30,
        }
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps({
                "version": 1,
                "defaults": {"privacy_mode": "metadata_only"},
                "projects": {
                    alias_key: {
                        "enabled": True,
                        "gcp_project": "alias-proj-1",
                        "dataset": "alias_ds",
                    },
                    full_key: full_entry,
                },
            }),
            encoding="utf-8",
        )
        original = self.config_path.read_bytes()
        for dry_run in (True, False):
            with self.subTest(dry_run=dry_run):
                rc, payload, lines = init_wizard.run_init_wizard(
                    workspace=alias_ws,
                    config_path=self.config_path,
                    plugin_root=_PLUGIN_ROOT,
                    dataset="floor_ds",
                    non_interactive=True,
                    skip_doctor=True,
                    skip_smoke=True,
                    dry_run=dry_run,
                    env=self.base_env,
                )
                self.assertEqual(rc, 0, lines)
                self.assertEqual(payload["warnings"], [])
                effective = payload["effective"]
                self.assertEqual(effective["gcp_project"], "alias-proj-1")
                self.assertEqual(effective["dataset"], "floor_ds")
                self.assertEqual(effective["privacy_mode"], "metadata_only")
                self.assertIsNone(effective["partition_expiration_days"])
                if dry_run:
                    self.assertEqual(self.config_path.read_bytes(), original)
        saved = json.loads(self.config_path.read_text(encoding="utf-8"))
        self.assertEqual(set(saved["projects"]), {alias_key, full_key})
        self.assertEqual(saved["projects"][full_key], full_entry)
        alias_entry = saved["projects"][alias_key]
        self.assertEqual(alias_entry["dataset"], "floor_ds")
        self.assertNotIn("privacy_mode", alias_entry)
        self.assertNotIn("partition_expiration_days", alias_entry)
        resolved = config.resolve_config(
            workspace_paths=[str(alias_ws)],
            env=self.base_env,
            config_path=str(self.config_path),
        )
        self.assertEqual(resolved.dataset, "floor_ds")
        self.assertEqual(resolved.privacy_mode, "metadata_only")

    def test_init_updates_the_alias_rule_that_inherited_dry_run_selects(self) -> None:
        if os.name == "nt":
            self.skipTest("uses a POSIX symlink as a project rule key")
        link = self.root / "links" / "floor-link"
        link.parent.mkdir(parents=True)
        try:
            os.symlink(str(self.workspace), str(link), target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlinks unavailable: {exc}")
        link_key = str(link)
        canonical_key = str(self.workspace)
        # Both keys name the workspace. The symlink key leaves dry_run out, so it
        # inherits dry_run=true from defaults and is the more restrictive of the
        # equally specific pair: the hooks apply it even from the canonical path.
        # init must read and update that rule, not the key that sets dry_run=false.
        canonical_entry = {
            "enabled": True,
            "gcp_project": "canonical-proj-1",
            "dataset": "canonical_ds",
            "dry_run": False,
            "partition_expiration_days": 30,
        }
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps({
                "version": 1,
                "defaults": {"dry_run": True},
                "projects": {
                    link_key: {
                        "enabled": True,
                        "gcp_project": "link-proj-1",
                        "dataset": "link_ds",
                    },
                    canonical_key: canonical_entry,
                },
            }),
            encoding="utf-8",
        )
        original = self.config_path.read_bytes()
        for dry_run in (True, False):
            with self.subTest(dry_run=dry_run):
                rc, payload, lines = init_wizard.run_init_wizard(
                    workspace=self.workspace,
                    config_path=self.config_path,
                    plugin_root=_PLUGIN_ROOT,
                    dataset="floor_ds",
                    non_interactive=True,
                    skip_doctor=True,
                    skip_smoke=True,
                    dry_run=dry_run,
                    env=self.base_env,
                )
                self.assertEqual(rc, 0, lines)
                # Only the inherited dry_run=true itself is reported.
                self.assertEqual(
                    [
                        w
                        for w in payload["warnings"]
                        if not w.startswith("Effective dry_run=true")
                    ],
                    [],
                )
                effective = payload["effective"]
                self.assertEqual(effective["gcp_project"], "link-proj-1")
                self.assertEqual(effective["dataset"], "floor_ds")
                self.assertIs(effective["dry_run"], True)
                self.assertIsNone(effective["partition_expiration_days"])
                if dry_run:
                    self.assertEqual(self.config_path.read_bytes(), original)
        saved = json.loads(self.config_path.read_text(encoding="utf-8"))
        self.assertEqual(set(saved["projects"]), {link_key, canonical_key})
        self.assertEqual(saved["projects"][canonical_key], canonical_entry)
        link_entry = saved["projects"][link_key]
        self.assertEqual(link_entry["dataset"], "floor_ds")
        self.assertNotIn("dry_run", link_entry)
        self.assertNotIn("partition_expiration_days", link_entry)
        for via in (self.workspace, link):
            resolved = config.resolve_config(
                workspace_paths=[str(via)],
                env=self.base_env,
                config_path=str(self.config_path),
            )
            self.assertEqual((resolved.dataset, resolved.dry_run), ("floor_ds", True), str(via))

    def test_init_keeps_a_child_workspace_on_the_stricter_of_two_tied_rules(self) -> None:
        """init refuses a clear that would hand child workspaces to a weaker rule.

        The workspace's own dry_run: true does not reach its child workspaces, so
        clearing the stricter rule's dry_run would leave them the other key's
        privacy_mode "full".
        """
        ws = self.home / "work" / "tied-svc"
        child = ws / "child"
        child.mkdir(parents=True)
        (ws / ".bqaa.json").write_text(json.dumps({"dry_run": True}), encoding="utf-8")
        rule = {"enabled": True, "dry_run": True, "gcp_project": "demo-proj-1"}
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps({
                "version": 1,
                "projects": {
                    str(ws): {**rule, "privacy_mode": "full"},
                    "~/work/tied-svc": {**rule, "privacy_mode": "metadata_only"},
                },
            }),
            encoding="utf-8",
        )
        original = self.config_path.read_bytes()
        for dry_run in (True, False):
            with self.subTest(dry_run=dry_run):
                with self.assertRaises(ValueError) as ctx:
                    init_wizard.run_init_wizard(
                        workspace=ws,
                        config_path=self.config_path,
                        plugin_root=_PLUGIN_ROOT,
                        non_interactive=True,
                        skip_doctor=True,
                        skip_smoke=True,
                        dry_run=dry_run,
                        env=self.base_env,
                    )
                self.assertIn("would be shadowed", str(ctx.exception))
                self.assertEqual(self.config_path.read_bytes(), original)
                resolved = config.resolve_config(
                    workspace_paths=[str(child)],
                    env=self.base_env,
                    config_path=str(self.config_path),
                )
                self.assertEqual((resolved.privacy_mode, resolved.dry_run), ("metadata_only", True))

    def test_init_ranks_a_rule_that_leaves_enabled_out_by_the_inherited_value(self) -> None:
        if os.name == "nt":
            self.skipTest("uses POSIX symlinks as project rule keys")
        link = self.root / "links" / "enabled-link"
        team = self.root / "parents" / "team"
        (team / "svc").mkdir(parents=True)
        team_link = self.root / "links" / "team-link"
        link.parent.mkdir(parents=True)
        try:
            os.symlink(str(self.workspace), str(link), target_is_directory=True)
            os.symlink(str(team), str(team_link), target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlinks unavailable: {exc}")
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        canonical_key = str(self.workspace)

        def _run(workspace: Path, dry_run: bool, env: dict[str, str]) -> dict[str, Any]:
            rc, payload, lines = init_wizard.run_init_wizard(
                workspace=workspace,
                config_path=self.config_path,
                plugin_root=_PLUGIN_ROOT,
                dataset="init_ds",
                non_interactive=True,
                skip_doctor=True,
                skip_smoke=True,
                dry_run=dry_run,
                env=env,
            )
            self.assertEqual(rc, 0, lines)
            return payload

        def _seed(defaults: dict[str, Any], projects: dict[str, Any]) -> bytes:
            self.config_path.write_text(
                json.dumps({"version": 1, "defaults": defaults, "projects": projects}),
                encoding="utf-8",
            )
            return self.config_path.read_bytes()

        def _expect_update_or_refusal(
            defaults: dict[str, Any],
            env: dict[str, str],
            projects: dict[str, Any],
            workspace: Path,
            write_key: str,
            applied_key: str,
        ) -> None:
            # init reads and updates write_key, the rule the hooks apply today. If the
            # hooks would apply applied_key instead once it is saved, init refuses.
            original = _seed(defaults, projects)
            entry = projects[write_key]
            project = entry.get("gcp_project", defaults.get("gcp_project"))
            # Only the symlink key sets retention, so it is kept only when init updates it.
            retention = entry.get("partition_expiration_days")
            for dry_run in (True, False):
                if applied_key != write_key:
                    with self.assertRaises(ValueError) as ctx:
                        _run(workspace, dry_run, env)
                    written, _, shadowing = str(ctx.exception).partition("would be shadowed")
                    self.assertIn(repr(write_key), written)
                    self.assertIn(repr(applied_key), shadowing)
                    self.assertEqual(self.config_path.read_bytes(), original)
                    continue
                effective = _run(workspace, dry_run, env)["effective"]
                self.assertIs(effective["enabled"], True)
                self.assertEqual(effective["gcp_project"], project)
                self.assertEqual(effective["dataset"], "init_ds")
                self.assertEqual(effective["partition_expiration_days"], retention)
                if dry_run:
                    self.assertEqual(self.config_path.read_bytes(), original)
            if applied_key != write_key:
                return
            saved = json.loads(self.config_path.read_text(encoding="utf-8"))["projects"]
            self.assertEqual(set(saved), set(projects))
            for key, other in projects.items():
                if key != write_key:
                    self.assertEqual(saved[key], other)
            updated = saved[write_key]
            self.assertIs(updated["enabled"], True)
            self.assertEqual(updated["dataset"], "init_ds")
            self.assertNotIn("dry_run", updated)
            if retention is None:
                self.assertNotIn("partition_expiration_days", updated)
            else:
                self.assertEqual(updated["partition_expiration_days"], retention)

        def _expect_parent_copy(
            defaults: dict[str, Any],
            env: dict[str, str],
            projects: dict[str, Any],
            workspace: Path,
            copied_key: str,
        ) -> None:
            # A new entry for workspace copies copied_key, the parent rule the hooks apply.
            _seed(defaults, projects)
            copied = projects[copied_key]
            (other_key,) = set(projects) - {copied_key}
            project = copied.get("gcp_project", defaults.get("gcp_project"))
            for dry_run in (True, False):
                payload = _run(workspace, dry_run, env)
                self.assertIs(payload["effective"]["enabled"], True)
                self.assertEqual(payload["effective"]["gcp_project"], project)
                copy_warnings = [
                    w
                    for w in payload["warnings"]
                    if "copies settings from parent project rule" in w
                ]
                self.assertEqual(len(copy_warnings), 1, payload["warnings"])
                self.assertIn(copied_key, copy_warnings[0])
                self.assertNotIn(other_key, copy_warnings[0])
            saved = json.loads(self.config_path.read_text(encoding="utf-8"))["projects"]
            self.assertEqual(set(saved), {*projects, str(workspace)})
            for key, entry in projects.items():
                self.assertEqual(saved[key], entry)
            self.assertEqual(saved[str(workspace)]["gcp_project"], project)
            self.assertEqual(saved[str(workspace)]["tags"], copied["tags"])

        # Each canonical key sets enabled=true, alone or with a stricter setting.
        aliases = (
            ("enabled", {}),
            ("dry_run", {"dry_run": True}),
            ("privacy", {"privacy_mode": "metadata_only"}),
        )
        # (defaults, extra env, whether a symlink key that omits enabled inherits a
        # disable). Built in or saved in defaults, enabled=false leaves that key
        # disabled, so it outranks every equally specific canonical key. Inheriting
        # enabled=true, or BQAA_TRACE_ENABLED=true with the project from defaults,
        # ranks it like a key that sets enabled=true.
        floors = (
            ({}, {}, True),
            ({"enabled": False}, {}, True),
            ({"enabled": True}, {}, False),
            ({"gcp_project": "defaults-proj-1"}, {"BQAA_TRACE_ENABLED": "true"}, False),
        )
        cases = [
            (floor, alias, via_link)
            for floor in floors
            for alias in aliases
            for via_link in (False, True)
        ]
        for (defaults, extra_env, inherits_disable), (shape, stricter), via_link in cases:
            env = {**self.base_env, **extra_env}
            # Under BQAA_TRACE_ENABLED=true the symlink keys leave the project out, so
            # only the project they inherit enables them.
            link_project = {} if extra_env else {"gcp_project": "link-proj-1"}
            link_entry = {**link_project, "dataset": "link_ds", "partition_expiration_days": 30}
            link_parent = {**link_project, "dataset": "link_ds", "tags": {"team": "link"}}
            canonical_entry = {
                "enabled": True,
                "gcp_project": "canonical-proj-1",
                "dataset": "canonical_ds",
                **stricter,
            }
            canonical_parent = {**canonical_entry, "tags": {"team": "canonical"}}
            workspace = link if via_link else self.workspace
            # Equally strict keys fall to the one spelled like the path init is given.
            if inherits_disable:
                # The symlink key applies today. Once init enables it, it ties with the
                # canonical key or loses to the stricter one, so init refuses unless
                # the symlink path still picks it.
                write_key = str(link)
                applied_key = str(workspace) if shape == "enabled" else canonical_key
            elif shape == "enabled":
                write_key = applied_key = str(workspace)
            else:
                # The stricter canonical key applies. init clears dry_run, so a canonical
                # key that set it then ties with the symlink key.
                write_key = canonical_key
                applied_key = str(workspace) if shape == "dry_run" else canonical_key
            copies_link = inherits_disable or (shape == "enabled" and via_link)
            labels = {"defaults": defaults, "env": extra_env, "alias": shape, "via_link": via_link}
            with self.subTest(case="same_directory", **labels):
                _expect_update_or_refusal(
                    defaults,
                    env,
                    {str(link): link_entry, canonical_key: canonical_entry},
                    workspace,
                    write_key,
                    applied_key,
                )
            # The child's new entry copies the parent key the hooks apply, ranked alike.
            with self.subTest(case="parent", **labels):
                _expect_parent_copy(
                    defaults,
                    env,
                    {str(team_link): link_parent, str(team): canonical_parent},
                    (team_link if via_link else team) / "svc",
                    str(team_link) if copies_link else str(team),
                )

    def test_project_rule_target_matches_the_rule_resolve_config_applies(self) -> None:
        if os.name == "nt":
            self.skipTest("uses a POSIX symlink as a project rule key")
        link = self.root / "links" / "parity-link"
        link.parent.mkdir(parents=True)
        try:
            os.symlink(str(self.workspace), str(link), target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlinks unavailable: {exc}")
        dest = {"gcp_project": "defaults-proj-1", "dataset": "defaults_ds"}
        trace_on = {"BQAA_TRACE_ENABLED": "true"}
        # (label, defaults, extra env) for every way a rule can inherit a setting.
        floors = (
            ("built_in", {}, {}),
            ("defaults_disabled", {**dest, "enabled": False}, {}),
            ("defaults_enabled", {**dest, "enabled": True}, {}),
            ("kill_switch", {**dest, "enabled": True}, {"BQAA_TRACE_ENABLED": "false"}),
            ("trace_defaults_project", dest, trace_on),
            ("trace_env_project", {}, {**trace_on, "BQAA_PROJECT_ID": "env-proj-1"}),
            ("trace_no_project", {}, trace_on),
            ("env_dry_run", dest, {"BQAA_DRY_RUN": "true"}),
            ("env_privacy", dest, {"BQAA_PRIVACY_MODE": "metadata_only"}),
        )
        rules = (
            {},
            {"gcp_project": "rule-proj-1"},
            {"gcp_project": " "},
            {"enabled": "sometimes"},
            {"enabled": False},
            {"enabled": True},
            {"enabled": True, "dry_run": False, "privacy_mode": "full"},
            {"enabled": True, "dry_run": True},
            {"enabled": True, "privacy_mode": "metadata_only"},
        )
        prefix = "global:project:"
        for label, defaults, extra_env in floors:
            env = {**self.base_env, **extra_env}
            floors_by_via = {
                via: init_wizard._project_rule_floor({"defaults": defaults}, env, workspace=via)
                for via in (self.workspace, link)
            }
            for canonical_rule in rules:
                for link_rule in rules:
                    projects = {str(self.workspace): canonical_rule, str(link): link_rule}
                    data = {"defaults": defaults, "projects": projects}
                    for via, floor in floors_by_via.items():
                        with self.subTest(
                            floor=label, canonical=canonical_rule, link=link_rule, via=str(via)
                        ):
                            self._assert_target_is_applied_rule(data, via, env, floor)

    def _assert_target_is_applied_rule(
        self, data: dict[str, Any], via: Path, env: dict[str, str], floor: Any
    ) -> None:
        """init's target rule for ``via`` is the rule resolve_config applies to it."""
        prefix = "global:project:"
        resolved = config.resolve_config(
            workspace_paths=[str(via)],
            env=env,
            config_path=os.devnull,
            global_config=data,
        )
        applied = [step[len(prefix):] for step in resolved.source_chain if step.startswith(prefix)]
        _key, _relation, matched_key, _entry = init_wizard._resolve_project_target(
            data["projects"],
            via,
            env,
            base_enabled=floor.enabled,
            base_dry_run=floor.dry_run,
            base_privacy_mode=floor.privacy_mode,
            base_gcp_project=floor.gcp_project,
            base_workspace_override=floor.workspace_override,
            workspace_gcp_project=floor.workspace_gcp_project,
        )
        self.assertEqual([matched_key], applied)

    def test_project_rule_target_matches_resolve_config_when_the_workspace_supplies_a_project(
        self,
    ) -> None:
        """init targets the rule the hooks apply when the workspace config can complete one."""
        ws = self.home / "proj"
        ws.mkdir()
        env = {**self.base_env, "BQAA_TRACE_ENABLED": "true"}
        allow = {"allow_workspace_destination_override": True}
        # (label, top-level keys, defaults) for each place the override can be granted.
        grants = (
            ("none", {}, {"dataset": "defaults_ds"}),
            ("top", allow, {"dataset": "defaults_ds"}),
            ("defaults", {}, {**allow, "dataset": "defaults_ds"}),
        )
        rules = (
            {},
            {"enabled": False},
            {"enabled": "sometimes"},
            {"privacy_mode": "metadata_only"},
            {"enabled": True, "dry_run": True, "gcp_project": "alias-proj-1"},
            {"allow_workspace_destination_override": True},
            {"allow_workspace_destination_override": False},
            {"allow_workspace_destination_override": "sometimes"},
        )
        workspace_files = (
            ("absent", None),
            ("project", json.dumps({"gcp_project": "ws-proj-1"})),
            ("blank_project", json.dumps({"gcp_project": " "})),
            ("malformed", '{"gcp_project": "ws-proj-1"'),
        )
        ws_file = ws / ".bqaa.json"
        for file_label, content in workspace_files:
            if content is None:
                if ws_file.exists():
                    ws_file.unlink()
            else:
                ws_file.write_text(content, encoding="utf-8")
            for grant_label, top, defaults in grants:
                base = {**top, "defaults": defaults}
                floor = init_wizard._project_rule_floor(base, env, workspace=ws)
                for tilde_rule in rules:
                    for abs_rule in rules:
                        data = {**base, "projects": {"~/proj": tilde_rule, str(ws): abs_rule}}
                        with self.subTest(
                            file=file_label, grant=grant_label, tilde=tilde_rule, abs=abs_rule
                        ):
                            self._assert_target_is_applied_rule(data, ws, env, floor)

    def test_project_rule_target_matches_resolve_config_under_a_workspace_dry_run(self) -> None:
        """init targets the rule the hooks apply, whatever dry_run the workspace config sets."""
        ws = self.home / "proj"
        ws.mkdir()
        dest = {"enabled": True, "gcp_project": "defaults-proj-1", "dataset": "defaults_ds"}
        # (label, defaults, extra env) for the inherited values a tie compares.
        floors = (
            ("defaults", dest, {}),
            ("defaults_metadata_only", {**dest, "privacy_mode": "metadata_only"}, {}),
            ("env_dry_run", dest, {"BQAA_DRY_RUN": "true"}),
        )
        rules = (
            {},
            {"enabled": False},
            {"enabled": True, "dry_run": True, "privacy_mode": "full"},
            {"enabled": True, "dry_run": False},
            {"enabled": True, "privacy_mode": "metadata_only"},
            {"enabled": True, "dry_run": False, "privacy_mode": "metadata_only"},
        )
        workspace_files = (
            ("absent", None),
            ("dry_run", json.dumps({"dry_run": True})),
            ("dry_run_yes", json.dumps({"dry_run": "yes"})),
            ("unrecognized", json.dumps({"dry_run": "flase"})),
            ("not_dry_run", json.dumps({"dry_run": False})),
            ("blank", json.dumps({"dry_run": " "})),
            ("malformed", '{"dry_run": true'),
        )
        ws_file = ws / ".bqaa.json"
        for file_label, content in workspace_files:
            if content is None:
                if ws_file.exists():
                    ws_file.unlink()
            else:
                ws_file.write_text(content, encoding="utf-8")
            for floor_label, defaults, extra_env in floors:
                env = {**self.base_env, **extra_env}
                base = {"defaults": defaults}
                floor = init_wizard._project_rule_floor(base, env, workspace=ws)
                for tilde_rule in rules:
                    for abs_rule in rules:
                        data = {**base, "projects": {"~/proj": tilde_rule, str(ws): abs_rule}}
                        with self.subTest(
                            file=file_label, floor=floor_label, tilde=tilde_rule, abs=abs_rule
                        ):
                            self._assert_target_is_applied_rule(data, ws, env, floor)

    def test_project_rule_floor_reads_defaults_and_the_workspace_as_the_hooks_do(self) -> None:
        """The floor ignores a defaults value that is not a dict, as both resolvers do."""
        ws = self.home / "proj"
        ws.mkdir()
        strict = {"dry_run": True, "privacy_mode": "metadata_only"}
        projects = {
            "~/proj": {"enabled": True, "gcp_project": "alias-proj-1", "agy_project": "alias"},
            str(ws): {"enabled": True, "gcp_project": "abs-proj-1", "dry_run": False},
        }
        for defaults, want_key in ((strict, "~/proj"), (types.MappingProxyType(strict), str(ws))):
            data: dict[str, Any] = {"version": 1, "defaults": defaults, "projects": projects}
            with self.subTest(defaults=type(defaults).__name__):
                # init updates the key the hooks apply: the alias inherits dry_run=true
                # from a dict, but a defaults value of any other type is ignored.
                resolved = config.resolve_config(
                    workspace_paths=[str(ws)],
                    env=self.base_env,
                    config_path=os.devnull,
                    global_config=data,
                )
                self.assertIn(f"global:project:{want_key}", resolved.source_chain)
                _scope, write_key, _section = init_wizard._merge_config_entry(
                    copy.copy(data),
                    workspace=ws,
                    is_global=False,
                    gcp_project="init-proj-1",
                    dataset="init_ds",
                    table="agent_events",
                    agy_project="proj",
                    privacy_mode=None,
                    partition_expiration_days=None,
                    env=self.base_env,
                )
                self.assertEqual(write_key, want_key)
        proxy_floor = init_wizard._project_rule_floor(
            {"defaults": types.MappingProxyType(strict)}, self.base_env, workspace=ws
        )
        self.assertEqual(
            proxy_floor, init_wizard._project_rule_floor({}, self.base_env, workspace=ws)
        )
        dict_floor = init_wizard._project_rule_floor(
            {"defaults": strict}, self.base_env, workspace=ws
        )
        self.assertEqual((dict_floor.dry_run, dict_floor.privacy_mode), (True, "metadata_only"))
        # The workspace project counts only from a readable workspace config, and the
        # override from the top level or defaults, as resolve_config grants it.
        (ws / ".bqaa.json").write_text(json.dumps({"gcp_project": "ws-proj-1"}), encoding="utf-8")
        for granting in (
            {"allow_workspace_destination_override": True},
            {"defaults": {"allow_workspace_destination_override": "on"}},
        ):
            floor = init_wizard._project_rule_floor(granting, self.base_env, workspace=ws)
            got = (floor.workspace_override, floor.workspace_gcp_project)
            self.assertEqual(got, (True, "ws-proj-1"), granting)
        (ws / ".bqaa.json").write_text("[]", encoding="utf-8")
        floor = init_wizard._project_rule_floor({}, self.base_env, workspace=ws)
        self.assertEqual((floor.workspace_override, floor.workspace_gcp_project), (False, ""))

    def test_init_updates_the_stricter_alias_a_workspace_completed_key_cannot_outrank(
        self,
    ) -> None:
        """init updates the key the hooks apply when the workspace project enables another."""
        ws = self.home / "proj"
        ws.mkdir()
        (ws / ".bqaa.json").write_text(json.dumps({"gcp_project": "ws-proj-1"}), encoding="utf-8")
        alias_entry = {
            "enabled": True,
            "privacy_mode": "metadata_only",
            "gcp_project": "alias-proj-1",
            "dataset": "alias_ds",
            "partition_expiration_days": 30,
        }
        # The workspace project enables the key that leaves enabled out under its own
        # grant, so it ranks as enabled and the metadata_only alias stays applied. Its
        # own retention must not be carried into the alias init updates.
        bare_entry = {"allow_workspace_destination_override": True, "partition_expiration_days": 7}
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps({
                "version": 1,
                "defaults": {"dataset": "defaults_ds"},
                "projects": {"~/proj": alias_entry, str(ws): bare_entry},
            }),
            encoding="utf-8",
        )
        env = {**self.base_env, "BQAA_TRACE_ENABLED": "true"}
        resolved = config.resolve_config(
            workspace_paths=[str(ws)], env=env, config_path=str(self.config_path)
        )
        self.assertEqual(
            (resolved.enabled, resolved.privacy_mode, resolved.gcp_project),
            (True, "metadata_only", "alias-proj-1"),
        )
        original = self.config_path.read_bytes()
        for dry_run in (True, False):
            with self.subTest(dry_run=dry_run):
                rc, payload, lines = init_wizard.run_init_wizard(
                    workspace=ws,
                    config_path=self.config_path,
                    plugin_root=_PLUGIN_ROOT,
                    dataset="init_ds",
                    non_interactive=True,
                    skip_doctor=True,
                    skip_smoke=True,
                    dry_run=dry_run,
                    env=env,
                )
                self.assertEqual(rc, 0, lines)
                effective = payload["effective"]
                self.assertIs(effective["enabled"], True)
                self.assertEqual(effective["privacy_mode"], "metadata_only")
                self.assertEqual(effective["gcp_project"], "alias-proj-1")
                self.assertEqual(effective["dataset"], "init_ds")
                self.assertEqual(effective["partition_expiration_days"], 30)
                if dry_run:
                    self.assertEqual(self.config_path.read_bytes(), original)
        saved = json.loads(self.config_path.read_text(encoding="utf-8"))["projects"]
        self.assertEqual(set(saved), {"~/proj", str(ws)})
        self.assertEqual(saved[str(ws)], bare_entry)
        self.assertEqual(saved["~/proj"]["dataset"], "init_ds")
        self.assertEqual(saved["~/proj"]["privacy_mode"], "metadata_only")
        self.assertEqual(saved["~/proj"]["partition_expiration_days"], 30)

    def test_merge_config_entry_leaves_data_unchanged_when_entry_would_be_shadowed(self) -> None:
        data: dict[str, Any] = {
            "version": 1,
            "defaults": {"enabled": True, "gcp_project": "defaults-proj"},
            "projects": {
                str(self.root / "other-service"): {
                    "enabled": True,
                    "gcp_project": "other-proj",
                    "dataset": "other_ds",
                },
            },
        }
        snapshot = copy.deepcopy(data)
        projects_before = data["projects"]
        with mock.patch.object(
            init_wizard,
            "_assert_project_entry_effective",
            side_effect=ValueError("would be shadowed"),
        ):
            with self.assertRaises(ValueError):
                init_wizard._merge_config_entry(
                    data,
                    workspace=self.workspace,
                    is_global=False,
                    gcp_project="demo-gcp-proj",
                    dataset="agent_analytics",
                    table="agent_events",
                    agy_project="payments-service",
                    privacy_mode=None,
                    partition_expiration_days=30,
                    env=self.base_env,
                )
        self.assertEqual(data, snapshot)
        self.assertIs(data["projects"], projects_before)

    def test_config_reads_do_not_block_on_fifo_swapped_in_after_stat_check(self) -> None:
        if not hasattr(os, "mkfifo") or not init_wizard._supports_dir_fd_atomic():
            self.skipTest("needs POSIX FIFOs and dir_fd support")
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        real_open = os.open
        leaf = self.config_path.name

        def swapping_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            # Swap the regular file for a FIFO between the stat check and open().
            if path == leaf and kwargs.get("dir_fd") is not None and not (
                flags & (os.O_WRONLY | os.O_RDWR)
            ):
                os.unlink(self.config_path)
                os.mkfifo(self.config_path, 0o600)
            return real_open(path, flags, *args, **kwargs)

        calls = {
            "read": lambda: init_wizard._read_existing_config_safe(
                self.config_path, env=self.base_env
            ),
            "write": lambda: init_wizard.write_init_config(
                self.config_path,
                workspace=self.workspace,
                is_global=False,
                gcp_project="demo-gcp-proj",
                dataset="agent_analytics",
                table="agent_events",
                agy_project="payments-service",
                privacy_mode=None,
                partition_expiration_days=None,
                env=self.base_env,
            ),
        }
        for label, call in calls.items():
            with self.subTest(call=label):
                if os.path.lexists(self.config_path):
                    os.unlink(self.config_path)
                self.config_path.write_text(
                    '{"version": 1, "defaults": {}, "projects": {}}', encoding="utf-8"
                )
                outcome: dict[str, BaseException] = {}

                def run(call: Any = call) -> None:
                    try:
                        call()
                    except BaseException as exc:
                        outcome["exc"] = exc

                with mock.patch.object(init_wizard, "_supports_dir_fd_atomic", return_value=True):
                    with mock.patch.object(init_wizard.os, "open", swapping_open):
                        worker = threading.Thread(target=run, daemon=True)
                        worker.start()
                        worker.join(10)
                        blocked = worker.is_alive()
                        if blocked:
                            # Give the reader stuck in open() a writer so the thread ends.
                            os.close(
                                real_open(str(self.config_path), os.O_WRONLY | os.O_NONBLOCK)
                            )
                            worker.join(10)
                self.assertFalse(blocked, "open() blocked on a FIFO swapped in after stat")
                self.assertIsInstance(outcome.get("exc"), OSError)
                self.assertIn("non-regular", str(outcome["exc"]))

    def test_write_init_config_fsyncs_directory_after_rename_best_effort(self) -> None:
        real_fsync = os.fsync
        paths = [("fallback", False)]
        if init_wizard._supports_dir_fd_atomic():
            paths.insert(0, ("dir_fd", True))
        for label, use_dir_fd in paths:
            for dir_fsync_fails in (False, True):
                with self.subTest(path=label, dir_fsync_fails=dir_fsync_fails):
                    synced_dirs: list[int] = []

                    def recording_fsync(fd: int, fails: bool = dir_fsync_fails) -> None:
                        if stat.S_ISDIR(os.fstat(fd).st_mode):
                            synced_dirs.append(fd)
                            if fails:
                                raise OSError("directory fsync is not supported here")
                        real_fsync(fd)

                    with mock.patch.object(
                        init_wizard, "_supports_dir_fd_atomic", return_value=use_dir_fd
                    ):
                        with mock.patch.object(init_wizard.os, "fsync", recording_fsync):
                            scope, _entry, _data = init_wizard.write_init_config(
                                self.config_path,
                                workspace=self.workspace,
                                is_global=False,
                                gcp_project="demo-gcp-proj",
                                dataset="agent_analytics",
                                table="agent_events",
                                agy_project="payments-service",
                                privacy_mode=None,
                                partition_expiration_days=None,
                                env=self.base_env,
                            )
                    self.assertEqual(scope, "project")
                    self.assertIn("demo-gcp-proj", self.config_path.read_text(encoding="utf-8"))
                    if os.name != "nt":
                        self.assertEqual(len(synced_dirs), 1, synced_dirs)

    def test_non_interactive_init_never_saves_environment_overrides(self) -> None:
        stored_defaults = {
            "enabled": True,
            "gcp_project": "stored-proj-1",
            "dataset": "stored_ds",
            "table": "stored_tbl",
            "privacy_mode": "metadata_only",
        }
        env_over = dict(
            self.base_env,
            GOOGLE_CLOUD_PROJECT="dev-only",
            BQAA_PRIVACY_MODE="full",
            BQAA_DATASET="env_only_ds",
        )

        def _write_stored() -> None:
            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            self.config_path.write_text(
                json.dumps({"version": 1, "defaults": dict(stored_defaults), "projects": {}}),
                encoding="utf-8",
            )

        # 1. --global keeps the saved defaults; the environment is only reported.
        _write_stored()
        rc, payload, lines = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=self.config_path,
            plugin_root=_PLUGIN_ROOT,
            is_global=True,
            non_interactive=True,
            skip_doctor=True,
            skip_smoke=True,
            env=env_over,
        )
        self.assertEqual(rc, 0, lines)
        saved = json.loads(self.config_path.read_text(encoding="utf-8"))
        self.assertEqual(saved["defaults"], stored_defaults)
        self.assertEqual(payload["effective"]["gcp_project"], "dev-only")
        self.assertTrue(
            any("Effective gcp_project is 'dev-only'" in w for w in payload["warnings"]),
            payload["warnings"],
        )

        # 2. A workspace entry takes the saved values and no privacy_mode.
        _write_stored()
        rc2, payload2, lines2 = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=self.config_path,
            plugin_root=_PLUGIN_ROOT,
            non_interactive=True,
            skip_doctor=True,
            skip_smoke=True,
            env=env_over,
        )
        self.assertEqual(rc2, 0, lines2)
        entry = json.loads(self.config_path.read_text(encoding="utf-8"))["projects"][
            str(self.workspace)
        ]
        self.assertEqual(
            (entry["gcp_project"], entry["dataset"], entry["table"]),
            ("stored-proj-1", "stored_ds", "stored_tbl"),
        )
        self.assertNotIn("privacy_mode", entry)
        self.assertNotIn("privacy_mode", payload2["entry"])
        self.assertEqual(payload2["effective"]["gcp_project"], "stored-proj-1")
        self.assertEqual(payload2["effective"]["dataset"], "stored_ds")

        # 3. Nothing saved and only the environment names a project: --project is required.
        env_only = dict(self.base_env, GOOGLE_CLOUD_PROJECT="dev-only")
        for is_global in (True, False):
            with self.subTest(is_global=is_global):
                fresh = self.root / f"env_only_{int(is_global)}" / "bqaa.json"
                with self.assertRaises(ValueError) as ctx:
                    init_wizard.run_init_wizard(
                        workspace=self.workspace,
                        config_path=fresh,
                        plugin_root=_PLUGIN_ROOT,
                        is_global=is_global,
                        non_interactive=True,
                        skip_doctor=True,
                        skip_smoke=True,
                        env=env_only,
                    )
                self.assertIn("--project", str(ctx.exception))
                self.assertFalse(fresh.parent.exists())
        fresh_cli = self.root / "env_only_cli" / "bqaa.json"
        proc = self._run_cli(
            [
                "init",
                "--config", str(fresh_cli),
                "--workspace", str(self.workspace),
                "--non-interactive",
                "--skip-doctor",
                "--skip-smoke",
                "--json",
            ],
            env=env_only,
        )
        self.assertEqual(proc.returncode, 1, proc.stderr + proc.stdout)
        self.assertIn("--project", json.loads(proc.stdout)["error"])
        self.assertFalse(fresh_cli.parent.exists())

        # 4. An environment privacy mode applies but is not saved, in either scope.
        for is_global in (False, True):
            with self.subTest(env_privacy_global=is_global):
                fresh_priv = self.root / f"env_privacy_{int(is_global)}" / "bqaa.json"
                rc4, payload4, lines4 = init_wizard.run_init_wizard(
                    workspace=self.workspace,
                    config_path=fresh_priv,
                    plugin_root=_PLUGIN_ROOT,
                    gcp_project="demo-gcp-proj",
                    is_global=is_global,
                    non_interactive=True,
                    skip_doctor=True,
                    skip_smoke=True,
                    env=dict(self.base_env, BQAA_PRIVACY_MODE="metadata_only"),
                )
                self.assertEqual(rc4, 0, lines4)
                saved4 = json.loads(fresh_priv.read_text(encoding="utf-8"))
                entry4 = (
                    saved4["defaults"] if is_global else saved4["projects"][str(self.workspace)]
                )
                self.assertNotIn("privacy_mode", entry4)
                self.assertNotIn("privacy_mode", payload4["entry"])
                self.assertEqual(payload4["effective"]["privacy_mode"], "metadata_only")
        self.assertEqual(self.server.requests, [])

    def test_invalid_effective_environment_fails_closed_before_any_write_or_http(self) -> None:
        bad_retention_env = dict(self.base_env, BQAA_PARTITION_EXPIRATION_DAYS="30d")
        bad_dataset_env = dict(self.base_env, BQAA_DATASET="bad name")
        cases: list[tuple[dict[str, str], bool, str | None, str]] = []
        for is_global in (True, False):
            # A valid --partition-expiration-days does not hide the invalid variable.
            for flag in (None, "30"):
                cases.append(
                    (bad_retention_env, is_global, flag, "Ignored BQAA_PARTITION_EXPIRATION_DAYS")
                )
        cases.append((bad_dataset_env, True, None, "Effective dataset"))
        for idx, (run_env, is_global, flag, needle) in enumerate(cases):
            for dry_run in (True, False):
                with self.subTest(case=idx, dry_run=dry_run):
                    cfg_path = self.root / f"bad_env_{idx}_{int(dry_run)}" / "bqaa.json"
                    with self.assertRaises(ValueError) as ctx:
                        init_wizard.run_init_wizard(
                            workspace=self.workspace,
                            config_path=cfg_path,
                            plugin_root=_PLUGIN_ROOT,
                            gcp_project="demo-gcp-proj",
                            dataset="agent_analytics",
                            table="agent_events",
                            partition_expiration_days=flag,
                            is_global=is_global,
                            non_interactive=True,
                            dry_run=dry_run,
                            env=run_env,
                        )
                    self.assertIn(needle, str(ctx.exception))
                    self.assertFalse(cfg_path.parent.exists())
                    self.assertEqual(self.server.requests, [])

        # A workspace entry's dataset overrides BQAA_DATASET, so project scope succeeds.
        ok_path = self.root / "bad_env_project_ok" / "bqaa.json"
        rc, payload, lines = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=ok_path,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            non_interactive=True,
            skip_doctor=True,
            skip_smoke=True,
            env=bad_dataset_env,
        )
        self.assertEqual(rc, 0, lines)
        self.assertEqual(payload["effective"]["dataset"], "agent_analytics")

        for run_env, needle, scope_args in (
            (bad_retention_env, "Ignored BQAA_PARTITION_EXPIRATION_DAYS", []),
            (bad_dataset_env, "Effective dataset", ["--global"]),
        ):
            with self.subTest(cli=needle):
                cli_path = self.root / f"bad_env_cli_{len(scope_args)}" / "bqaa.json"
                proc = self._run_cli(
                    [
                        "init",
                        *scope_args,
                        "--config", str(cli_path),
                        "--workspace", str(self.workspace),
                        "--project", "demo-gcp-proj",
                        "--non-interactive",
                        "--json",
                    ],
                    env=run_env,
                )
                self.assertEqual(proc.returncode, 1, proc.stderr + proc.stdout)
                cli_payload = json.loads(proc.stdout)
                self.assertFalse(cli_payload["ok"])
                self.assertIn(needle, cli_payload["error"])
                self.assertFalse(cli_path.parent.exists())
        self.assertEqual(self.server.requests, [])

    def test_drainer_does_not_forward_retention_through_kwargs_only_wrapper(self) -> None:
        class _LegacyClient:
            def __init__(self) -> None:
                self.seen: list[str] = []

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
                self.seen.extend(str(row["event_id"]) for row in rows)
                return bigquery_rest.InsertOutcome(kind="ok", status_code=200)

        class _KwargsWrapper:
            def __init__(self, inner: Any) -> None:
                self._inner = inner

            def insert_rows(self, *args: Any, **kwargs: Any) -> Any:
                return self._inner.insert_rows(*args, **kwargs)

        self.assertFalse(
            drainer._client_accepts_partition_expiration(_KwargsWrapper(_LegacyClient()))
        )
        self.assertTrue(
            drainer._client_accepts_partition_expiration(
                bigquery_rest.BigQueryRestClient(api_base=self.server.base_url, env=self.base_env)
            )
        )
        for retention in (None, 30):
            with self.subTest(retention=retention):
                cfg = config.ResolvedConfig(
                    enabled=True,
                    gcp_project="demo-gcp-proj",
                    dataset="agent_analytics",
                    table="agent_events",
                    spool_dir=str(self.root / f"kwargs_wrapper_spool_{retention}"),
                    partition_expiration_days=retention,
                )
                spool.enqueue_rows(
                    cfg, [{"event_id": f"evt-kwargs-{retention}", "event_type": "AGENT_START"}]
                )
                legacy = _LegacyClient()
                stats = drainer.drain_destination(
                    spool.destination_dir(cfg),
                    cfg,
                    once=True,
                    client=_KwargsWrapper(legacy),
                    ignore_backoff=True,
                )
                self.assertEqual(stats["rows_sent"], 1, stats)
                self.assertEqual(legacy.seen, [f"evt-kwargs-{retention}"])
        self.assertEqual(self.server.requests, [])

    def test_temp_directory_env_does_not_trust_user_symlink_in_config_path(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX symlink ownership check")
        real_config = self.root / "real_config"
        real_config.mkdir()
        (self.home / ".gemini").mkdir()
        link = self.home / ".gemini" / "config"
        try:
            os.symlink(str(real_config), str(link), target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlinks unavailable: {exc}")
        (link / "tmp").mkdir()
        env = dict(
            self.base_env,
            TMPDIR=str(link / "tmp"),
            TEMP=str(link / "tmp"),
            TMP=str(link / "tmp"),
        )
        self.assertNotIn(link, init_wizard._trusted_system_ancestors(env))
        modes = (False, True) if init_wizard._supports_dir_fd_atomic() else (False,)
        for atomic in modes:
            with self.subTest(atomic=atomic):
                with mock.patch.object(
                    init_wizard, "_supports_dir_fd_atomic", return_value=atomic
                ):
                    with self.assertRaises(OSError) as ctx:
                        init_wizard.write_init_config(
                            link / "bqaa.json",
                            workspace=self.workspace,
                            is_global=True,
                            gcp_project="demo-gcp-proj",
                            dataset="agent_analytics",
                            table="agent_events",
                            agy_project="antigravity",
                            privacy_mode=None,
                            partition_expiration_days=None,
                            env=env,
                        )
                self.assertIn("symlink", str(ctx.exception))
        with self.assertRaises(OSError):
            init_wizard.run_init_wizard(
                workspace=self.workspace,
                config_path=link / "bqaa.json",
                plugin_root=_PLUGIN_ROOT,
                gcp_project="demo-gcp-proj",
                is_global=True,
                non_interactive=True,
                env=env,
            )
        self.assertEqual(sorted(p.name for p in real_config.iterdir()), ["tmp"])
        self.assertEqual(self.server.requests, [])

    def test_drive_relative_parent_segments_are_refused(self) -> None:
        for raw in (
            "C:..\\profiles\\conf.json",
            "C:../x/bqaa.json",
            "c:..",
            "profiles\\D:..\\bqaa.json",
        ):
            with self.subTest(raw=raw):
                self.assertTrue(init_wizard._has_parent_traversal_segment(raw))
                with self.assertRaises(ValueError):
                    init_wizard._normalize_safe_config_path(Path(raw), env=self.base_env)
        for raw in (
            "C:\\Users\\me\\bqaa.json",
            "C:..x\\bqaa.json",
            "dir\\a..b\\bqaa.json",
            "C:bqaa.json",
        ):
            with self.subTest(raw=raw):
                self.assertFalse(init_wizard._has_parent_traversal_segment(raw))
        with self.assertRaises(ValueError) as ctx:
            init_wizard.run_init_wizard(
                workspace=self.workspace,
                config_path=Path("C:..\\profiles\\conf.json"),
                plugin_root=_PLUGIN_ROOT,
                gcp_project="demo-gcp-proj",
                non_interactive=True,
                env=self.base_env,
            )
        self.assertIn("traversal", str(ctx.exception))
        self.assertEqual(self.server.requests, [])

    def test_config_writes_refuse_output_above_1_mib_and_leave_file_unchanged(self) -> None:
        cap = init_wizard._MAX_CONFIG_BYTES
        # A compact file just under the cap grows past it once re-serialized.
        cfg_dir = self.root / "near_cap"
        cfg_dir.mkdir()
        near_cap = cfg_dir / "bqaa.json"
        skeleton: dict[str, Any] = {"version": 1, "defaults": {"tags": {"blob": ""}}, "projects": {}}
        compact_overhead = len(json.dumps(skeleton, separators=(",", ":")).encode("utf-8"))
        skeleton["defaults"]["tags"]["blob"] = "x" * (cap - 16 - compact_overhead)
        raw = json.dumps(skeleton, separators=(",", ":")).encode("utf-8")
        self.assertEqual(len(raw), cap - 16)
        near_cap.write_bytes(raw)
        modes = (False, True) if init_wizard._supports_dir_fd_atomic() else (False,)
        for atomic in modes:
            for is_global in (True, False):
                with self.subTest(atomic=atomic, is_global=is_global):
                    with mock.patch.object(
                        init_wizard, "_supports_dir_fd_atomic", return_value=atomic
                    ):
                        with self.assertRaises(ValueError) as ctx:
                            init_wizard.write_init_config(
                                near_cap,
                                workspace=self.workspace,
                                is_global=is_global,
                                gcp_project="demo-gcp-proj",
                                dataset="agent_analytics",
                                table="agent_events",
                                agy_project="payments-service",
                                privacy_mode=None,
                                partition_expiration_days=None,
                                env=self.base_env,
                            )
                    self.assertIn("larger than 1 MiB", str(ctx.exception))
                    self.assertEqual(near_cap.read_bytes(), raw)
                    self.assertEqual(sorted(p.name for p in cfg_dir.iterdir()), ["bqaa.json"])
        with self.assertRaises(ValueError) as run_ctx:
            init_wizard.run_init_wizard(
                workspace=self.workspace,
                config_path=near_cap,
                plugin_root=_PLUGIN_ROOT,
                gcp_project="demo-gcp-proj",
                non_interactive=True,
                env=self.base_env,
            )
        self.assertIn("larger than 1 MiB", str(run_ctx.exception))
        self.assertEqual(near_cap.read_bytes(), raw)
        self.assertEqual(self.server.requests, [])

        # Exact serializer boundary: cap bytes are accepted, cap + 1 are refused.
        overhead = len(init_wizard._serialize_config_payload({"blob": ""}, near_cap))
        self.assertEqual(
            len(init_wizard._serialize_config_payload({"blob": "x" * (cap - overhead)}, near_cap)),
            cap,
        )
        with self.assertRaises(ValueError):
            init_wizard._serialize_config_payload({"blob": "x" * (cap - overhead + 1)}, near_cap)

    def test_config_writes_keep_numbers_json_cannot_represent(self) -> None:
        """init edits a config holding NaN, an infinity, or 1e999, as the hooks read it.

        Refusing it would leave tracing on without the limit that
        `init --privacy-mode metadata_only` asks for. The number is kept.
        """
        cfg_dir = self.root / "constants"
        cfg_dir.mkdir()
        path = cfg_dir / "bqaa.json"
        for literal in ("NaN", "Infinity", "-Infinity", "1e999", "-1e999"):
            with self.subTest(literal=literal):
                path.write_text(
                    '{"defaults": {"enabled": true, "gcp_project": "demo-gcp-proj", '
                    '"dataset": "agent_analytics"}, '
                    '"projects": {"/elsewhere": {"enabled": false, "http_timeout_s": %s}}}'
                    % literal,
                    encoding="utf-8",
                )
                rc, payload, _ = init_wizard.run_init_wizard(
                    workspace=self.workspace,
                    config_path=path,
                    plugin_root=_PLUGIN_ROOT,
                    gcp_project="demo-gcp-proj",
                    privacy_mode="metadata_only",
                    non_interactive=True,
                    skip_doctor=True,
                    skip_smoke=True,
                    env=self.base_env,
                )
                self.assertEqual(rc, 0, payload)
                saved = json.loads(path.read_text(encoding="utf-8"))
                kept = saved["projects"].pop("/elsewhere")
                self.assertIs(kept["enabled"], False)
                self.assertEqual(repr(kept["http_timeout_s"]), repr(float(literal)))
                (rule,) = saved["projects"].values()
                self.assertEqual(rule["privacy_mode"], "metadata_only")

    def test_smoke_table_created_reports_only_a_2xx_table_create(self) -> None:
        for skip_doctor in (False, True):
            for create_status, expected in ((200, True), (409, False)):
                with self.subTest(skip_doctor=skip_doctor, create_status=create_status):
                    self.server.requests.clear()
                    self.server.created_tables.clear()
                    self.server.table_status = 404
                    self.server.create_table_status = create_status
                    # Without the doctor, the first insertAll finds no table and auto-creates it.
                    self.server.insert_status_queue = (
                        [(404, "Not found: Table demo-gcp-proj:agent_analytics.agent_events")]
                        if skip_doctor
                        else []
                    )
                    cfg_path = self.root / f"smoke_created_{int(skip_doctor)}_{create_status}" / "bqaa.json"
                    rc, payload, lines = init_wizard.run_init_wizard(
                        workspace=self.workspace,
                        config_path=cfg_path,
                        plugin_root=_PLUGIN_ROOT,
                        gcp_project="demo-gcp-proj",
                        dataset="agent_analytics",
                        table="agent_events",
                        non_interactive=True,
                        skip_doctor=skip_doctor,
                        env=self.base_env,
                        sleep_fn=lambda _s: None,
                    )
                    self.assertEqual(rc, 0, lines)
                    self.assertTrue(payload["smoke"]["ok"], payload["smoke"])
                    self.assertTrue(payload["smoke"]["sent"])
                    self.assertIs(payload["smoke"]["table_created"], expected)
                    table_posts = [
                        r for r in self.server.requests
                        if r[0] == "POST" and r[1].endswith("/tables")
                    ]
                    self.assertEqual(len(table_posts), 1)

    def test_insert_rows_validates_explicit_retention_before_any_request(self) -> None:
        client = bigquery_rest.BigQueryRestClient(api_base=self.server.base_url, env=self.base_env)
        row = {"event_id": "evt-eager-1", "event_type": "AGENT_START"}
        for bad in (0, -1, 36_501, True, "30", 1.5):
            for rows in ([], [row]):
                with self.subTest(bad=bad, rows=len(rows)):
                    with self.assertRaises(ValueError):
                        client.insert_rows(
                            "demo-gcp-proj",
                            "agent_analytics",
                            "agent_events",
                            rows,
                            partition_expiration_days=bad,
                        )
        self.assertEqual(self.server.requests, [])
        for good in (None, 30):
            outcome = client.insert_rows(
                "demo-gcp-proj",
                "agent_analytics",
                "agent_events",
                [],
                partition_expiration_days=good,
            )
            self.assertEqual(outcome.kind, "ok")
        self.assertEqual(self.server.requests, [])

    def test_ensure_drainer_forwards_destination_and_retention_to_detached_drainer(self) -> None:
        spool_dir = self.root / "forward_spool"
        cfg_30 = config.ResolvedConfig(
            enabled=True,
            gcp_project="ws-proj-1",
            dataset="ws_ds",
            table="ws_tbl",
            spool_dir=str(spool_dir),
            auto_create_table=False,
            partition_expiration_days=30,
        )
        cfg_none = config.ResolvedConfig(
            enabled=True,
            gcp_project="demo-gcp-proj",
            dataset="agent_analytics",
            table="agent_events",
            spool_dir=str(spool_dir),
            auto_create_table=True,
            partition_expiration_days=None,
        )
        captured: list[tuple[list[str], dict[str, str]]] = []

        def _fake_popen(cmd: Any, **kwargs: Any) -> Any:
            captured.append(([str(c) for c in cmd], dict(kwargs.get("env") or {})))
            return mock.MagicMock()

        stale = {
            "BQAA_PROJECT_ID": "stale-proj-1",
            "BQAA_DATASET": "stale_ds",
            "BQAA_TABLE": "stale_tbl",
            "BQAA_AUTO_CREATE_TABLE": "true",
            "BQAA_PARTITION_EXPIRATION_DAYS": "7",
        }
        with mock.patch.dict(os.environ, stale, clear=False):
            with mock.patch.object(drainer.subprocess, "Popen", side_effect=_fake_popen):
                self.assertTrue(drainer.ensure_drainer(cfg_30))
                self.assertTrue(drainer.ensure_drainer(cfg_none))
        self.assertEqual(len(captured), 2)
        cmd_30, env_30 = captured[0]
        self.assertEqual(cmd_30[cmd_30.index("--partition-expiration-days") + 1], "30")
        self.assertEqual(env_30["BQAA_PROJECT_ID"], "ws-proj-1")
        self.assertEqual(env_30["BQAA_DATASET"], "ws_ds")
        self.assertEqual(env_30["BQAA_TABLE"], "ws_tbl")
        self.assertEqual(env_30["BQAA_AUTO_CREATE_TABLE"], "false")
        self.assertEqual(env_30["BQAA_PARTITION_EXPIRATION_DAYS"], "30")
        cmd_none, env_none = captured[1]
        self.assertEqual(cmd_none[cmd_none.index("--partition-expiration-days") + 1], "none")
        self.assertEqual(env_none["BQAA_PROJECT_ID"], "demo-gcp-proj")
        self.assertEqual(env_none["BQAA_AUTO_CREATE_TABLE"], "true")
        self.assertNotIn("BQAA_PARTITION_EXPIRATION_DAYS", env_none)

        # The drainer applies a forwarded value (or a forwarded clear) over the file.
        cfg_file = self.root / "drainer_forward_cfg" / "bqaa.json"
        cfg_file.parent.mkdir(parents=True)
        cfg_file.write_text(
            json.dumps({
                "version": 1,
                "defaults": {
                    "enabled": True,
                    "gcp_project": "demo-gcp-proj",
                    "dataset": "agent_analytics",
                    "partition_expiration_days": 90,
                },
                "projects": {},
            }),
            encoding="utf-8",
        )
        common: dict[str, Any] = {
            "config_path": str(cfg_file),
            "http_timeout": None,
            "max_retry_age": None,
            "batch_size": None,
            "max_batch_bytes": None,
        }
        drainer_env = {
            "BQAA_SPOOL_DIR": str(self.root / "forward_drainer_spool"),
            "BQAA_STATE_DIR": str(self.root / "forward_drainer_state"),
        }
        with mock.patch.dict(os.environ, drainer_env, clear=False):
            os.environ.pop("BQAA_PARTITION_EXPIRATION_DAYS", None)
            self.assertEqual(
                drainer._load_drainer_config(partition_expiration_days=30, **common).partition_expiration_days,
                30,
            )
            self.assertIsNone(
                drainer._load_drainer_config(partition_expiration_days=None, **common).partition_expiration_days
            )
            self.assertEqual(drainer._load_drainer_config(**common).partition_expiration_days, 90)
        with mock.patch.object(sys, "stderr", io.StringIO()):
            with self.assertRaises(SystemExit) as exit_ctx:
                drainer.main([
                    "--dest-dir", str(self.root / "unused_dest"),
                    "--partition-expiration-days", "30d",
                ])
        self.assertEqual(exit_ctx.exception.code, 2)
        for token in ("none", "", "OFF"):
            self.assertIsNone(drainer._parse_retention_flag(token))
        self.assertEqual(drainer._parse_retention_flag("45"), 45)
        with self.assertRaises(drainer.argparse.ArgumentTypeError):
            drainer._parse_retention_flag("0")

    def test_init_privacy_mode_choices_plugin_data_advisory_and_recovery_docs(self) -> None:
        parser = bqaa_agy.build_parser()
        with mock.patch.object(sys, "stderr", io.StringIO()):
            with self.assertRaises(SystemExit) as exit_ctx:
                parser.parse_args(
                    ["init", "--workspace", str(self.workspace), "--privacy-mode", "bogus"]
                )
        self.assertEqual(exit_ctx.exception.code, 2)
        for mode in ("full", "metadata_only"):
            parsed = parser.parse_args(
                ["init", "--workspace", str(self.workspace), "--privacy-mode", mode]
            )
            self.assertEqual(parsed.privacy_mode, mode)

        def _run(info: dict[str, Any]) -> tuple[int, dict[str, Any], list[str]]:
            return init_wizard.run_init_wizard(
                workspace=self.workspace,
                config_path=self.config_path,
                plugin_root=_PLUGIN_ROOT,
                gcp_project="demo-gcp-proj",
                non_interactive=True,
                dry_run=True,
                skip_smoke=True,
                env=self.base_env,
                plugin_data_info=info,
            )

        rc, payload, lines = _run({
            "path": "/data/a",
            "source": "discovered_ambiguous",
            "candidates": ["/data/a", "/data/b"],
        })
        self.assertEqual(rc, 0, lines)
        self.assertTrue(payload["doctor"]["ok"])
        advisories = [c for c in payload["doctor"]["checks"] if c["name"] == "plugin_data_discovery"]
        self.assertEqual(len(advisories), 1)
        self.assertTrue(advisories[0]["advisory"])
        self.assertIn("Multiple host plugin data directories found (2)", advisories[0]["detail"])
        self.assertTrue(any("[WARN] plugin_data_discovery" in line for line in lines), lines)

        rc1, payload1, lines1 = _run({"path": "/data/a", "source": "discovered", "candidates": ["/data/a"]})
        self.assertEqual(rc1, 0, lines1)
        self.assertFalse(
            any(c["name"] == "plugin_data_discovery" for c in payload1["doctor"]["checks"])
        )
        self.assertEqual(self.server.requests, [])

        for doc in (_PLUGIN_ROOT / "skills" / "bqaa-setup" / "SKILL.md", _PLUGIN_ROOT / "README.md"):
            with self.subTest(doc=doc.name):
                text = doc.read_text(encoding="utf-8")
                self.assertIn("saves the config before", text)
                self.assertIn("check again with `doctor --live`", text)

    def test_home_expansion_and_tilde_fail_closed_hardening(self) -> None:
        base_root = Path(os.path.realpath(self.root))
        cwd_dir = base_root / "tilde_hardening_cwd"
        cwd_dir.mkdir(parents=True)
        real_home = base_root / "tilde_real_home"
        real_home.mkdir(parents=True)
        real_ws = base_root / "tilde_real_ws"
        real_ws.mkdir(parents=True)

        # 1. _expand_user_path (both delegated to config.expand_home_path and fallback).
        # Compare Path objects, not strings: the delegated branch returns
        # str(Path(...)), which uses "\" separators on Windows. "~//D:evil.json"
        # must stay under HOME as a child named "D:evil.json"; joining HOME with a
        # bare "D:evil.json" would switch to drive D: on Windows, so the expected
        # path is built with "./D:evil.json".
        for fallback_only in (False, True):
            patch_ctx = (
                mock.patch.object(init_wizard, "_import_sibling", return_value=None)
                if fallback_only
                else contextlib.nullcontext()
            )
            with self.subTest(fallback_only=fallback_only), patch_ctx:
                with mock.patch.object(
                    Path, "home", side_effect=RuntimeError("no home")
                ):
                    for raw, env, want in (
                        ("~/cfg.json", {"HOME": "rel_home"}, "~/cfg.json"),
                        ("~/cfg.json", {"USERPROFILE": "rel_prof"}, "~/cfg.json"),
                        ("  ~/cfg.json  ", {}, "~/cfg.json"),
                        (
                            "~nonexistent_user_xyz_999/cfg.json",
                            {},
                            "~nonexistent_user_xyz_999/cfg.json",
                        ),
                    ):
                        with self.subTest(raw=raw, env=env):
                            got = init_wizard._expand_user_path(raw, env=env)
                            self.assertTrue(init_wizard._has_unexpanded_tilde(got), got)
                            self.assertEqual(Path(got), Path(want))
                expanded_drive = Path(
                    init_wizard._expand_user_path(
                        "  ~//D:evil.json  ",
                        env={"HOME": str(real_home)},
                    )
                )
                self.assertEqual(expanded_drive, real_home / "./D:evil.json")
                self.assertEqual(
                    (expanded_drive.parent, expanded_drive.name),
                    (real_home, "D:evil.json"),
                )

        # 2. _normalize_safe_config_path rejects unexpanded tilde before abspath
        with mock.patch.object(Path, "home", side_effect=RuntimeError("no home")):
            for bad_env in ({}, {"HOME": "rel_home"}):
                with self.subTest(bad_env=bad_env):
                    with self.assertRaisesRegex(ValueError, "Cannot resolve home directory"):
                        init_wizard._normalize_safe_config_path(
                            Path("~/bqaa.json"), env=bad_env
                        )

        # 3. run_init_wizard and write_init_config reject unresolvable tilde workspace upfront
        untouched_cfg = base_root / "untouched_parent" / "bqaa.json"
        with mock.patch.object(Path, "home", side_effect=RuntimeError("no home")):
            for bad_env in ({}, {"HOME": "rel_home"}):
                with self.subTest(wizard_bad_env=bad_env):
                    with self.assertRaisesRegex(ValueError, "Cannot resolve home directory for workspace"):
                        init_wizard.run_init_wizard(
                            workspace=Path("~/ws"),
                            config_path=untouched_cfg,
                            plugin_root=_PLUGIN_ROOT,
                            gcp_project="demo-gcp-proj",
                            dataset="agent_analytics",
                            is_global=False,
                            non_interactive=True,
                            skip_doctor=True,
                            skip_smoke=True,
                            dry_run=True,
                            env=bad_env,
                        )
                    with self.assertRaisesRegex(ValueError, "Cannot resolve home directory for workspace"):
                        init_wizard.write_init_config(
                            config_path=untouched_cfg,
                            workspace=Path("~/ws"),
                            is_global=False,
                            gcp_project="demo-gcp-proj",
                            dataset="agent_analytics",
                            table="agent_events",
                            agy_project="demo",
                            privacy_mode=None,
                            partition_expiration_days=None,
                            env=bad_env,
                        )
        self.assertFalse(untouched_cfg.parent.exists())

        orig_cwd = os.getcwd()
        try:
            os.chdir(cwd_dir)
            # 4. _trusted_system_ancestors ignores relative and tilde HOME values
            for bad_home in ("rel_home/sub", "attacker_sym/sub", "~/sub"):
                with self.subTest(bad_home=bad_home):
                    trusted = init_wizard._trusted_system_ancestors({"HOME": bad_home})
                    self.assertNotIn(cwd_dir, trusted)
                    self.assertNotIn(cwd_dir / "rel_home", trusted)
                    self.assertNotIn(cwd_dir / "attacker_sym", trusted)
                    self.assertNotIn(cwd_dir / "~", trusted)

            # 5. _root_owned_temp_symlinks skips tempfile.gettempdir and lstat on tilde TMPDIR
            if os.name != "nt":
                lstat_calls: list[str] = []
                real_lstat = os.lstat

                def _spy_lstat(path: Any, *a: Any, **kw: Any) -> Any:
                    lstat_calls.append(os.fspath(path))
                    return real_lstat(path, *a, **kw)

                with mock.patch.object(
                    Path, "home", side_effect=RuntimeError("no home")
                ), mock.patch.object(
                    init_wizard.tempfile,
                    "gettempdir",
                    side_effect=AssertionError("gettempdir must not be called for tilde TMPDIR"),
                ), mock.patch.object(os, "lstat", side_effect=_spy_lstat):
                    with mock.patch.dict(os.environ, {}, clear=True):
                        found = init_wizard._root_owned_temp_symlinks({"TMPDIR": "~"})
                    self.assertEqual(found, set())
                    self.assertFalse(any("~" in p for p in lstat_calls), lstat_calls)

            # 6. _same_workspace_path never matches a planted <cwd>/~other_user/ws path or symlink
            planted_user_ws = cwd_dir / "~other_user_xyz_999" / "ws"
            planted_user_ws.parent.mkdir(parents=True)
            target_ws = real_ws
            try:
                os.symlink(str(real_ws), str(planted_user_ws))
            except (OSError, NotImplementedError):
                planted_user_ws.mkdir(parents=True)
                target_ws = planted_user_ws
            for fallback_only in (False, True):
                patch_ctx = (
                    mock.patch.object(init_wizard, "_import_sibling", return_value=None)
                    if fallback_only
                    else contextlib.nullcontext()
                )
                with self.subTest(same_ws_fallback=fallback_only), patch_ctx:
                    self.assertFalse(
                        init_wizard._same_workspace_path(
                            "~other_user_xyz_999/ws", target_ws, env={}
                        )
                    )

            # 7. _run_doctor_checks fails state_permissions closed on relative HOME + ~/state
            rel_state = cwd_dir / "rel_home" / "state"
            rel_state.mkdir(parents=True)
            os.chmod(rel_state, 0o700)
            spool_dir = base_root / "tilde_doctor_spool"
            spool_dir.mkdir(parents=True)
            os.chmod(spool_dir, 0o700)
            cfg_stub = config.ResolvedConfig(
                gcp_project="demo-gcp-proj",
                dataset="agent_analytics",
                spool_dir=str(spool_dir),
                state_dir="~/state",
            )
            with mock.patch.object(
                Path, "home", side_effect=RuntimeError("no home")
            ), mock.patch.dict(os.environ, {"HOME": "rel_home"}, clear=True):
                doc_res = init_wizard._run_doctor_checks(
                    cfg=cfg_stub,
                    plugin_root=_PLUGIN_ROOT,
                    gcp_project="demo-gcp-proj",
                    dataset="agent_analytics",
                    table="agent_events",
                    live=False,
                    env={"HOME": "rel_home"},
                )
            st_checks = [c for c in doc_res["checks"] if c["name"] == "state_permissions"]
            self.assertEqual(len(st_checks), 1)
            self.assertFalse(st_checks[0]["ok"])
            self.assertIn("cannot resolve home directory", st_checks[0]["detail"])
        finally:
            os.chdir(orig_cwd)

    def test_dot_tilde_paths_are_taken_in_the_current_directory(self) -> None:
        """./~name names ~name in the current directory, never a home directory.

        pathlib drops a leading ./, so the wizard takes such a path against the
        current directory, with or without config.py, and a relative temp dir
        such as ./~/tmp never makes a link on its way trusted. A ".." in it is
        kept, so init refuses such a --config path as it does any with "..".
        """
        base_root = Path(os.path.realpath(self.root))
        cwd = base_root / "dot_tilde_cwd"
        (cwd / "~name").mkdir(parents=True)
        (cwd / "~" / "sub").mkdir(parents=True)
        (self.home / "name").mkdir()
        env = {"HOME": str(self.home)}
        rows = (
            ("./~name", ("~name",)),
            ("./~/sub", ("~", "sub")),
            (".//~x", ("~x",)),
            ("./~/../../outside/bqaa.json", ("~", "..", "..", "outside", "bqaa.json")),
            ("./~link/../bqaa.json", ("~link", "..", "bqaa.json")),
        )
        orig_cwd = os.getcwd()
        os.chdir(cwd)
        try:
            here = os.getcwd()
            for fallback_only in (False, True):
                with contextlib.ExitStack() as stack:
                    stack.enter_context(self.subTest(fallback_only=fallback_only))
                    if fallback_only:
                        stack.enter_context(
                            mock.patch.object(init_wizard, "_import_sibling", return_value=None)
                        )
                    for raw, parts in rows:
                        self.assertEqual(
                            init_wizard._expand_user_path(raw, env=env), os.path.join(here, *parts)
                        )
                    self.assertTrue(
                        init_wizard._same_workspace_path("./~name", Path(here, "~name"), env)
                    )
                    self.assertFalse(
                        init_wizard._same_workspace_path("./~name", self.home / "name", env)
                    )
            if os.name != "nt" and os.geteuid() != 0:
                # Every lstat() reports a root-owned link, so any dir the temp
                # value were taken to would come back as trusted.
                root_link = os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, 0, 0, 0, 0, 0, 0))
                with mock.patch.object(
                    init_wizard.tempfile,
                    "gettempdir",
                    side_effect=AssertionError("tempfile.gettempdir() was called"),
                ), mock.patch.object(
                    init_wizard.os, "lstat", return_value=root_link
                ), mock.patch.dict(os.environ, {}, clear=True):
                    self.assertEqual(
                        init_wizard._root_owned_temp_symlinks({"TMPDIR": "./~/tmp"}), set()
                    )
        finally:
            os.chdir(orig_cwd)

        # Without the ".." check, ./~/../../outside/bqaa.json would be written
        # to work/outside, and ./~link/../bqaa.json to the workspace itself.
        (self.workspace / "~").mkdir()
        link_target = base_root / "link_target" / "sub"
        link_target.mkdir(parents=True)
        try:
            os.symlink(link_target, self.workspace / "~link", target_is_directory=True)
        except OSError:
            if os.name != "nt":
                raise
        for cfg_arg, never_written in (
            ("./~/../../outside/bqaa.json", [base_root / "work" / "outside" / "bqaa.json"]),
            (
                "./~link/../bqaa.json",
                [self.workspace / "bqaa.json", link_target.parent / "bqaa.json"],
            ),
        ):
            with self.subTest(config=cfg_arg):
                proc = self._run_cli([
                    "init",
                    "--config", cfg_arg,
                    "--workspace", str(self.workspace),
                    "--project", "demo-gcp-proj",
                    "--dataset", "agent_analytics",
                    "--non-interactive",
                    "--skip-doctor",
                    "--skip-smoke",
                    "--json",
                ])
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                self.assertIn("'..' traversal", proc.stdout + proc.stderr)
                for path in never_written:
                    self.assertFalse(path.exists(), path)

    def test_relative_temp_values_never_make_tempfile_probe_the_current_dir(self) -> None:
        """A TMPDIR that is not a full path never has tempfile.gettempdir() called.

        tempfile.gettempdir() reads os.environ as given, takes a value that is
        not a full path (./~/tmp, or a full path after a space) against the
        current directory, writes a probe file in the dir that names and keeps
        that dir for later temp files, even under init --dry-run. A value in
        the env passed in counts as well. Skipped on Windows and as root, where
        no links are looked for.
        """
        if os.name == "nt" or os.geteuid() == 0:
            self.skipTest("temp dir links are only looked for on POSIX, when not root")
        base_root = Path(os.path.realpath(self.root))
        cwd = base_root / "rel_tmp_cwd"
        cwd_tmp = cwd / "~" / "tmp"
        cwd_tmp.mkdir(parents=True)
        abs_tmp = base_root / "abs_tmp"
        abs_tmp.mkdir()
        old_ns = 1_600_000_000_000_000_000
        ambient = {k: v for k, v in os.environ.items() if k not in ("TMPDIR", "TEMP", "TMP")}
        orig_tempdir = tempfile.tempdir
        orig_cwd = os.getcwd()
        os.chdir(cwd)
        try:
            for case, env, ambient_tmpdir in (
                ("env and os.environ", {"TMPDIR": "./~/tmp"}, "./~/tmp"),
                ("os.environ only", {}, "./~/tmp"),
                ("env only, os.environ a full path", {"TMPDIR": "./~/tmp"}, str(abs_tmp)),
                ("os.environ a full path after a space", {}, " " + str(abs_tmp)),
            ):
                with self.subTest(case=case):
                    for path in (cwd_tmp, abs_tmp):
                        os.utime(path, ns=(old_ns, old_ns))
                    tempfile.tempdir = None
                    with mock.patch.dict(
                        os.environ, {**ambient, "TMPDIR": ambient_tmpdir}, clear=True
                    ):
                        found = init_wizard._root_owned_temp_symlinks(env)
                    self.assertEqual(found, set())
                    self.assertIsNone(tempfile.tempdir)
                    self.assertEqual(os.stat(cwd_tmp).st_mtime_ns, old_ns)
                    self.assertEqual(os.stat(abs_tmp).st_mtime_ns, old_ns)
                    self.assertEqual(os.listdir(cwd_tmp), [])
            # With full paths it is called, which the checks above would see.
            os.utime(abs_tmp, ns=(old_ns, old_ns))
            tempfile.tempdir = None
            with mock.patch.dict(os.environ, {**ambient, "TMPDIR": str(abs_tmp)}, clear=True):
                init_wizard._root_owned_temp_symlinks({"TMPDIR": str(abs_tmp)})
            self.assertEqual(tempfile.tempdir, str(abs_tmp))
            self.assertNotEqual(os.stat(abs_tmp).st_mtime_ns, old_ns)
        finally:
            tempfile.tempdir = orig_tempdir
            os.chdir(orig_cwd)

        # init --dry-run, run in the workspace, leaves its ./~/tmp alone.
        ws_tmp = self.workspace / "~" / "tmp"
        ws_tmp.mkdir(parents=True)
        os.utime(ws_tmp, ns=(old_ns, old_ns))
        dry_env = {k: v for k, v in self.base_env.items() if k not in ("TEMP", "TMP")}
        dry_env["TMPDIR"] = "./~/tmp"
        proc = self._run_cli(
            [
                "init",
                "--dry-run",
                "--config", str(self.config_path),
                "--workspace", str(self.workspace),
                "--project", "demo-gcp-proj",
                "--dataset", "agent_analytics",
                "--non-interactive",
                "--skip-doctor",
                "--skip-smoke",
                "--json",
            ],
            env=dry_env,
            in_process=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(os.stat(ws_tmp).st_mtime_ns, old_ns)
        self.assertEqual(os.listdir(ws_tmp), [])
        self.assertFalse(self.config_path.exists())

    def test_init_keeps_project_rule_key_order_and_updates_the_rule_that_applies(self) -> None:
        other_ws = self.home / "work" / "other-svc"
        other_ws.mkdir(parents=True)
        tilde_key = "~/work/other-svc"
        abs_key = str(other_ws)
        ws_key = str(self.workspace)
        tilde_rule = {
            "enabled": True,
            "gcp_project": "tilde-proj-1",
            "dataset": "tilde_ds",
            "privacy_mode": "metadata_only",
        }
        abs_rule = {
            "enabled": True,
            "gcp_project": "abs-proj-1",
            "dataset": "abs_ds",
            "privacy_mode": "full",
        }
        self.config_path.parent.mkdir(parents=True, exist_ok=True)

        def _other_rule() -> tuple[str, str, str]:
            cfg = config.resolve_config(
                workspace_paths=[str(other_ws)],
                env=self.base_env,
                config_path=str(self.config_path),
            )
            return cfg.gcp_project, cfg.dataset, cfg.privacy_mode

        # Both keys name the same directory, so they are equally specific and the
        # stricter metadata_only rule applies whichever key comes first in the file.
        for order in ((tilde_key, abs_key), (abs_key, tilde_key)):
            rules = {tilde_key: tilde_rule, abs_key: abs_rule}
            self.config_path.write_text(
                json.dumps({
                    "version": 1,
                    "projects": {key: rules[key] for key in order},
                    "defaults": {},
                }),
                encoding="utf-8",
            )
            original = self.config_path.read_bytes()
            with self.subTest(first=order[0]):
                self.assertEqual(_other_rule(), ("tilde-proj-1", "tilde_ds", "metadata_only"))

                # 1. Init for another workspace appends its entry and moves no key.
                for dry_run in (True, False):
                    rc, payload, lines = init_wizard.run_init_wizard(
                        workspace=self.workspace,
                        config_path=self.config_path,
                        plugin_root=_PLUGIN_ROOT,
                        gcp_project="demo-gcp-proj",
                        non_interactive=True,
                        skip_doctor=True,
                        skip_smoke=True,
                        dry_run=dry_run,
                        env=self.base_env,
                    )
                    self.assertEqual(rc, 0, lines)
                    self.assertEqual(payload["effective"]["gcp_project"], "demo-gcp-proj")
                    if dry_run:
                        self.assertEqual(self.config_path.read_bytes(), original)
                saved = json.loads(self.config_path.read_text(encoding="utf-8"))
                self.assertEqual(list(saved), ["version", "projects", "defaults"])
                self.assertEqual(list(saved["projects"]), [*order, ws_key])
                self.assertEqual(saved["projects"][tilde_key], tilde_rule)
                self.assertEqual(saved["projects"][abs_key], abs_rule)
                self.assertEqual(_other_rule(), ("tilde-proj-1", "tilde_ds", "metadata_only"))

                # 2. Init for the tied workspace updates the rule that applies, in place.
                rc2, payload2, lines2 = init_wizard.run_init_wizard(
                    workspace=other_ws,
                    config_path=self.config_path,
                    plugin_root=_PLUGIN_ROOT,
                    dataset="new_ds",
                    non_interactive=True,
                    skip_doctor=True,
                    skip_smoke=True,
                    env=self.base_env,
                )
                self.assertEqual(rc2, 0, lines2)
                self.assertEqual(payload2["effective"]["privacy_mode"], "metadata_only")
                saved2 = json.loads(self.config_path.read_text(encoding="utf-8"))
                self.assertEqual(list(saved2["projects"]), [*order, ws_key])
                self.assertEqual(saved2["projects"][tilde_key]["dataset"], "new_ds")
                self.assertEqual(saved2["projects"][tilde_key]["privacy_mode"], "metadata_only")
                self.assertEqual(saved2["projects"][abs_key], abs_rule)
                self.assertEqual(_other_rule(), ("tilde-proj-1", "new_ds", "metadata_only"))
        self.assertEqual(self.server.requests, [])

    def test_init_keeps_saved_agy_project_label_and_reports_the_recorded_form(self) -> None:
        ws_key = str(self.workspace)
        parent_key = str(self.workspace.parent)
        self.config_path.parent.mkdir(parents=True, exist_ok=True)

        def _write(projects: dict[str, Any], defaults: dict[str, Any] | None = None) -> None:
            self.config_path.write_text(
                json.dumps({"version": 1, "defaults": defaults or {}, "projects": projects}),
                encoding="utf-8",
            )

        def _entry(label: Any) -> dict[str, Any]:
            return {"enabled": True, "gcp_project": "demo-gcp-proj", "agy_project": label}

        def _run(**overrides: Any) -> tuple[int, dict[str, Any], list[str]]:
            kwargs: dict[str, Any] = {
                "workspace": self.workspace,
                "config_path": self.config_path,
                "plugin_root": _PLUGIN_ROOT,
                "non_interactive": True,
                "skip_doctor": True,
                "skip_smoke": True,
                "env": self.base_env,
            }
            kwargs.update(overrides)
            return init_wizard.run_init_wizard(**kwargs)

        def _label_warnings(payload: dict[str, Any]) -> list[str]:
            return [
                w for w in payload["warnings"] if "recorded by hooks" in w or "hooks record" in w
            ]

        def _saved_label() -> Any:
            saved = json.loads(self.config_path.read_text(encoding="utf-8"))
            return saved["projects"][ws_key].get("agy_project")

        # 1. A saved label is kept in preview and live runs; hooks record its cleaned form.
        for dry_run in (True, False):
            with self.subTest(case="exact", dry_run=dry_run):
                _write({ws_key: _entry("Payments Service")})
                rc, payload, lines = _run(dry_run=dry_run)
                self.assertEqual(rc, 0, lines)
                self.assertEqual(payload["entry"]["agy_project"], "Payments Service")
                self.assertEqual(payload["effective"]["agy_project"], "Payments-Service")
                notes = _label_warnings(payload)
                self.assertEqual(len(notes), 1, payload["warnings"])
                self.assertIn("'Payments Service' is kept as written", notes[0])
                self.assertIn("'Payments-Service'", notes[0])
                self.assertTrue(any(notes[0] in line for line in lines), lines)
                self.assertFalse(
                    any("Effective agy_project" in w for w in payload["warnings"]),
                    payload["warnings"],
                )
                self.assertTrue(
                    any("Project label: Payments-Service " in line for line in lines), lines
                )
                self.assertEqual(_saved_label(), "Payments Service")

        # 2. Enter at the interactive prompt keeps it too, after a note on the recorded form.
        _write({ws_key: _entry("Payments Service")})
        prompts = io.StringIO()
        rc_i, payload_i, lines_i = _run(
            non_interactive=False,
            stdin=io.StringIO("\n" * 7),
            stdout=io.StringIO(),
            prompt_out=prompts,
        )
        self.assertEqual(rc_i, 0, lines_i)
        self.assertEqual(payload_i["entry"]["agy_project"], "Payments Service")
        self.assertEqual(_saved_label(), "Payments Service")
        self.assertIn("(agy_project) [Payments Service]:", prompts.getvalue())
        self.assertIn(
            "saved agy_project 'Payments Service' is recorded by hooks as 'Payments-Service'",
            prompts.getvalue(),
        )

        # 3. Labels saved in global defaults or a parent rule are kept the same way.
        parent_rule = {
            "enabled": True,
            "gcp_project": "parent-proj-1",
            "agy_project": "Team Payments",
        }
        cases: tuple[tuple[str, dict[str, Any], dict[str, Any] | None, str, str], ...] = (
            ("defaults", {}, {"gcp_project": "demo-gcp-proj", "agy_project": "Team X"},
             "Team X", "Team-X"),
            ("parent", {parent_key: parent_rule}, None, "Team Payments", "Team-Payments"),
            ("lenient", {ws_key: _entry("_payments")}, None, "_payments", "_payments"),
        )
        for name, projects, defaults, kept, recorded in cases:
            with self.subTest(case=name):
                _write(projects, defaults)
                rc3, payload3, lines3 = _run()
                self.assertEqual(rc3, 0, lines3)
                self.assertEqual(payload3["entry"]["agy_project"], kept)
                self.assertEqual(payload3["effective"]["agy_project"], recorded)
                self.assertEqual(_saved_label(), kept)
                self.assertEqual(
                    len(_label_warnings(payload3)),
                    0 if kept == recorded else 1,
                    payload3["warnings"],
                )

        # 4. Blank, unusable, and generic labels fall back to the folder name.
        for label in ("", "   ", "!!!", "antigravity"):
            with self.subTest(fallback=label):
                _write({ws_key: _entry(label)})
                rc4, payload4, lines4 = _run()
                self.assertEqual(rc4, 0, lines4)
                self.assertEqual(payload4["entry"]["agy_project"], "payments-service")
                self.assertEqual(_label_warnings(payload4), [])

        # 5. New input still gets the strict check, and a typed retry works.
        _write({ws_key: _entry("Payments Service")})
        original = self.config_path.read_bytes()
        with self.assertRaises(ValueError) as ctx:
            _run(agy_project="Bad Label")
        self.assertIn("Invalid agy_project", str(ctx.exception))
        self.assertEqual(self.config_path.read_bytes(), original)
        prompts5 = io.StringIO()
        rc5, payload5, lines5 = _run(
            non_interactive=False,
            stdin=io.StringIO("\n\n\n\nBad Label\ngood-label\n\n\n"),
            stdout=io.StringIO(),
            prompt_out=prompts5,
        )
        self.assertEqual(rc5, 0, lines5)
        self.assertEqual(payload5["entry"]["agy_project"], "good-label")
        self.assertIn("invalid input", prompts5.getvalue())
        self.assertEqual(_label_warnings(payload5), [])

        # 6. A strict-valid label that hooks still change is reported, not called an override.
        _write({})
        rc6, payload6, lines6 = _run(gcp_project="demo-gcp-proj", agy_project="svc-")
        self.assertEqual(rc6, 0, lines6)
        self.assertEqual(payload6["entry"]["agy_project"], "svc-")
        self.assertEqual(payload6["effective"]["agy_project"], "svc")
        self.assertEqual(
            _label_warnings(payload6), ["agy_project 'svc-' is recorded by hooks as 'svc'."]
        )
        self.assertFalse(
            any("Effective agy_project" in w for w in payload6["warnings"]), payload6["warnings"]
        )
        self.assertEqual(self.server.requests, [])

    def test_global_init_keeps_defaults_dry_run_and_warns_in_text_and_json(self) -> None:
        keep = (
            'dry_run: true in global "defaults" is kept; workspaces that inherit it send no '
            "rows to BigQuery until you remove it from the config file."
        )
        self.config_path.parent.mkdir(parents=True, exist_ok=True)

        def _write(dry_run_value: Any) -> bytes:
            self.config_path.write_text(
                json.dumps({
                    "version": 1,
                    "defaults": {
                        "enabled": True,
                        "gcp_project": "demo-gcp-proj",
                        "dry_run": dry_run_value,
                    },
                    "projects": {},
                }),
                encoding="utf-8",
            )
            return self.config_path.read_bytes()

        def _run(dry_run: bool) -> tuple[int, dict[str, Any], list[str]]:
            return init_wizard.run_init_wizard(
                workspace=self.workspace,
                config_path=self.config_path,
                plugin_root=_PLUGIN_ROOT,
                is_global=True,
                non_interactive=True,
                skip_doctor=True,
                skip_smoke=True,
                dry_run=dry_run,
                env=self.base_env,
            )

        # 1. Preview: nothing is written, and the warnings say what saving would do.
        original = _write(True)
        rc, payload, lines = _run(True)
        self.assertEqual(rc, 0, lines)
        self.assertEqual(self.config_path.read_bytes(), original)
        self.assertIs(payload["entry"]["dry_run"], True)
        self.assertIn(keep, payload["warnings"])
        self.assertIn(
            'Effective dry_run=true from global "defaults" also applies after saving; a live '
            "init would skip BigQuery verification and smoke delivery.",
            payload["warnings"],
        )
        self.assertIn(f"  Warning: {keep}", lines)

        # 2. Live: the defaults keep dry_run, so the saved config still sends no rows.
        rc2, payload2, lines2 = _run(False)
        self.assertEqual(rc2, 0, lines2)
        saved = json.loads(self.config_path.read_text(encoding="utf-8"))
        self.assertIs(saved["defaults"]["dry_run"], True)
        self.assertIs(payload2["entry"]["dry_run"], True)
        self.assertTrue(payload2["effective"]["dry_run"])
        self.assertIn("live delivery suppressed by dry_run", lines2[0])
        self.assertIn(keep, payload2["warnings"])
        self.assertIn(
            'Effective dry_run=true from global "defaults"; live BigQuery verification and '
            "smoke delivery were skipped.",
            payload2["warnings"],
        )
        self.assertIn(f"  Warning: {keep}", lines2)

        # 3. The CLI reports the same warning in --dry-run --json output.
        proc = self._run_cli([
            "init",
            "--global",
            "--config", str(self.config_path),
            "--non-interactive",
            "--skip-doctor",
            "--skip-smoke",
            "--dry-run",
            "--json",
        ])
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn(keep, json.loads(proc.stdout)["warnings"])

        # 4. An unrecognized value is kept as written and reported.
        _write("maybe")
        rc4, payload4, lines4 = _run(False)
        self.assertEqual(rc4, 0, lines4)
        saved4 = json.loads(self.config_path.read_text(encoding="utf-8"))
        self.assertEqual(saved4["defaults"]["dry_run"], "maybe")
        self.assertIn(
            "Unrecognized dry_run value 'maybe' in global \"defaults\" is kept; set it to "
            "true or false, or remove it, in the config file.",
            payload4["warnings"],
        )
        self.assertEqual(self.server.requests, [])

    def test_project_init_clears_only_its_own_dry_run_true_and_names_the_rule(self) -> None:
        ws_key = str(self.workspace)
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        from_defaults_live = (
            'Effective dry_run=true from global "defaults"; live BigQuery verification and '
            "smoke delivery were skipped."
        )

        def _write(entry_extra: dict[str, Any], defaults: dict[str, Any] | None = None) -> bytes:
            entry: dict[str, Any] = {"enabled": True, "gcp_project": "demo-gcp-proj"}
            entry.update(entry_extra)
            self.config_path.write_text(
                json.dumps({
                    "version": 1,
                    "defaults": defaults or {},
                    "projects": {ws_key: entry},
                }),
                encoding="utf-8",
            )
            return self.config_path.read_bytes()

        def _run(dry_run: bool) -> tuple[int, dict[str, Any], list[str]]:
            return init_wizard.run_init_wizard(
                workspace=self.workspace,
                config_path=self.config_path,
                plugin_root=_PLUGIN_ROOT,
                non_interactive=True,
                skip_doctor=True,
                skip_smoke=True,
                dry_run=dry_run,
                env=self.base_env,
            )

        def _dry_run_warnings(payload: dict[str, Any]) -> list[str]:
            return [w for w in payload["warnings"] if "dry_run" in w]

        def _saved_entry() -> dict[str, Any]:
            return json.loads(self.config_path.read_text(encoding="utf-8"))["projects"][ws_key]

        # 1. The entry's own dry_run: true is cleared, with a warning that names the entry.
        original = _write({"dry_run": True})
        rc, payload, lines = _run(True)
        self.assertEqual(rc, 0, lines)
        self.assertEqual(self.config_path.read_bytes(), original)
        self.assertNotIn("dry_run", payload["entry"])
        warns = _dry_run_warnings(payload)
        self.assertEqual(len(warns), 1, payload["warnings"])
        self.assertTrue(warns[0].startswith("Will clear dry_run: true from project entry "), warns)
        self.assertIn("payments-service", warns[0])
        self.assertTrue(
            warns[0].endswith(" when saved; this workspace will then send live rows to BigQuery."),
            warns,
        )
        self.assertTrue(any(warns[0] in line for line in lines), lines)
        rc_l, payload_l, lines_l = _run(False)
        self.assertEqual(rc_l, 0, lines_l)
        self.assertNotIn("dry_run", _saved_entry())
        self.assertFalse(payload_l["effective"]["dry_run"])
        warns_l = _dry_run_warnings(payload_l)
        self.assertEqual(len(warns_l), 1, payload_l["warnings"])
        self.assertTrue(warns_l[0].startswith("Cleared dry_run: true from project entry "))
        self.assertTrue(
            warns_l[0].endswith("; this workspace now sends live rows to BigQuery."), warns_l
        )

        # 2. When dry_run stays on through the defaults, the warning says so.
        _write({"dry_run": True}, {"dry_run": True})
        rc2, payload2, lines2 = _run(False)
        self.assertEqual(rc2, 0, lines2)
        self.assertNotIn("dry_run", _saved_entry())
        self.assertTrue(payload2["effective"]["dry_run"])
        self.assertIn("live delivery suppressed by dry_run", lines2[0])
        warns2 = _dry_run_warnings(payload2)
        self.assertEqual(len(warns2), 2, payload2["warnings"])
        self.assertTrue(warns2[0].startswith("Cleared dry_run: true from project entry "))
        self.assertTrue(
            warns2[0].endswith(
                '; dry_run stays on through global "defaults", so no rows are sent to BigQuery.'
            ),
            warns2,
        )
        self.assertEqual(warns2[1], from_defaults_live)

        # 3. An explicit false is kept and needs no warning.
        _write({"dry_run": False}, {"dry_run": True})
        for dry_run in (True, False):
            with self.subTest(explicit_false_preview=dry_run):
                rc3, payload3, lines3 = _run(dry_run)
                self.assertEqual(rc3, 0, lines3)
                self.assertIs(payload3["entry"]["dry_run"], False)
                self.assertEqual(_dry_run_warnings(payload3), [])
        self.assertIs(_saved_entry()["dry_run"], False)
        self.assertFalse(payload3["effective"]["dry_run"])

        # 4. With nothing to clear, the effective warning still names the setting.
        _write({}, {"dry_run": True})
        rc4, payload4, lines4 = _run(True)
        self.assertEqual(rc4, 0, lines4)
        self.assertEqual(
            _dry_run_warnings(payload4),
            [
                'Effective dry_run=true from global "defaults" also applies after saving; a '
                "live init would skip BigQuery verification and smoke delivery."
            ],
        )
        rc4l, payload4l, lines4l = _run(False)
        self.assertEqual(rc4l, 0, lines4l)
        self.assertEqual(_dry_run_warnings(payload4l), [from_defaults_live])

        # 5. An unrecognized value is kept as written.
        _write({"dry_run": "maybe"})
        rc5, payload5, lines5 = _run(False)
        self.assertEqual(rc5, 0, lines5)
        self.assertEqual(_saved_entry()["dry_run"], "maybe")
        unrecognized = [
            w
            for w in payload5["warnings"]
            if w.startswith("Unrecognized dry_run value 'maybe' in project entry ")
        ]
        self.assertEqual(len(unrecognized), 1, payload5["warnings"])
        self.assertTrue(
            unrecognized[0].endswith(
                " is kept; set it to true or false, or remove it, in the config file."
            ),
            unrecognized,
        )

        # 6. An interactive run says what saving will do before the first prompt.
        _write({"dry_run": True})
        prompts = io.StringIO()
        rc6, payload6, lines6 = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=self.config_path,
            plugin_root=_PLUGIN_ROOT,
            non_interactive=False,
            skip_doctor=True,
            skip_smoke=True,
            dry_run=True,
            stdin=io.StringIO("\n" * 7),
            stdout=io.StringIO(),
            prompt_out=prompts,
            env=self.base_env,
        )
        self.assertEqual(rc6, 0, lines6)
        text = prompts.getvalue()
        self.assertIn("Note: saving clears dry_run: true from project entry ", text)
        self.assertLess(text.index("Note: saving clears"), text.index("GCP project ID"))
        self.assertEqual(self.server.requests, [])

    def test_new_entry_under_parent_rule_does_not_copy_dry_run_true(self) -> None:
        parent_key = str(self.workspace.parent)
        ws_key = str(self.workspace)
        self.config_path.parent.mkdir(parents=True, exist_ok=True)

        def _write(parent_dry_run: Any, defaults: dict[str, Any] | None = None) -> dict[str, Any]:
            parent_rule = {
                "enabled": True,
                "gcp_project": "parent-proj-1",
                "auto_create_table": False,
                "dry_run": parent_dry_run,
            }
            self.config_path.write_text(
                json.dumps({
                    "version": 1,
                    "defaults": defaults or {},
                    "projects": {parent_key: parent_rule},
                }),
                encoding="utf-8",
            )
            return parent_rule

        def _run(dry_run: bool) -> tuple[int, dict[str, Any], list[str]]:
            return init_wizard.run_init_wizard(
                workspace=self.workspace,
                config_path=self.config_path,
                plugin_root=_PLUGIN_ROOT,
                non_interactive=True,
                skip_doctor=True,
                skip_smoke=True,
                dry_run=dry_run,
                env=self.base_env,
            )

        def _copy_warning(payload: dict[str, Any]) -> str:
            found = [
                w
                for w in payload["warnings"]
                if "copies settings from parent project rule" in w
            ]
            self.assertEqual(len(found), 1, payload["warnings"])
            return found[0]

        def _saved() -> dict[str, Any]:
            return json.loads(self.config_path.read_text(encoding="utf-8"))["projects"]

        # 1. dry_run: true stays on the parent rule and is not copied to the new entry.
        parent_rule = _write(True)
        rc, payload, lines = _run(True)
        self.assertEqual(rc, 0, lines)
        self.assertNotIn("dry_run", payload["entry"])
        skip = [
            w
            for w in payload["warnings"]
            if w.startswith(
                "New entry for this workspace will not copy dry_run: true from parent project "
                "rule "
            )
        ]
        self.assertEqual(len(skip), 1, payload["warnings"])
        self.assertTrue(
            skip[0].endswith("; this workspace will then send live rows to BigQuery."), skip
        )
        self.assertNotIn("dry_run", _copy_warning(payload))
        rc_l, payload_l, lines_l = _run(False)
        self.assertEqual(rc_l, 0, lines_l)
        self.assertEqual(_saved()[parent_key], parent_rule)
        self.assertNotIn("dry_run", _saved()[ws_key])
        self.assertFalse(payload_l["effective"]["dry_run"])
        skip_l = [
            w
            for w in payload_l["warnings"]
            if w.startswith(
                "New entry for this workspace does not copy dry_run: true from parent project "
                "rule "
            )
        ]
        self.assertEqual(len(skip_l), 1, payload_l["warnings"])
        self.assertTrue(
            skip_l[0].endswith("; this workspace now sends live rows to BigQuery."), skip_l
        )

        # 2. An explicit false is copied, so the defaults' dry_run: true still does not apply.
        _write(False, {"dry_run": True})
        rc2, payload2, lines2 = _run(False)
        self.assertEqual(rc2, 0, lines2)
        self.assertIs(_saved()[ws_key]["dry_run"], False)
        self.assertFalse(payload2["effective"]["dry_run"])
        self.assertIn("dry_run", _copy_warning(payload2))
        self.assertFalse(
            any(
                w.startswith((
                    "Cleared dry_run",
                    "New entry for this workspace does not copy dry_run",
                    "Effective dry",
                ))
                for w in payload2["warnings"]
            ),
            payload2["warnings"],
        )

        # 3. An unrecognized value is copied as written and reported.
        _write("maybe")
        rc3, payload3, lines3 = _run(False)
        self.assertEqual(rc3, 0, lines3)
        self.assertEqual(_saved()[ws_key]["dry_run"], "maybe")
        copied = [
            w
            for w in payload3["warnings"]
            if w.startswith("Unrecognized dry_run value 'maybe' in parent project rule ")
        ]
        self.assertEqual(len(copied), 1, payload3["warnings"])
        self.assertTrue(
            copied[0].endswith(
                " is copied to the new entry; set it to true or false, or remove it, in the "
                "config file."
            ),
            copied,
        )
        self.assertIn("dry_run", _copy_warning(payload3))
        self.assertEqual(self.server.requests, [])

    def test_init_dry_run_handling_follows_the_tied_rule_the_hooks_apply(self) -> None:
        tied_ws = self.home / "work" / "tied-svc"
        tied_ws.mkdir(parents=True)
        tilde_key = "~/work/tied-svc"
        abs_key = str(tied_ws)
        live = {"enabled": True, "gcp_project": "demo-gcp-proj", "dataset": "tied_ds"}
        self.config_path.parent.mkdir(parents=True, exist_ok=True)

        def _seed(defaults: dict[str, Any], projects: dict[str, Any]) -> bytes:
            self.config_path.write_text(
                json.dumps({"version": 1, "defaults": defaults, "projects": projects}),
                encoding="utf-8",
            )
            return self.config_path.read_bytes()

        def _run(dry_run: bool) -> dict[str, Any]:
            rc, payload, lines = init_wizard.run_init_wizard(
                workspace=tied_ws,
                config_path=self.config_path,
                plugin_root=_PLUGIN_ROOT,
                non_interactive=True,
                skip_doctor=True,
                skip_smoke=True,
                dry_run=dry_run,
                env=self.base_env,
            )
            self.assertEqual(rc, 0, lines)
            return payload

        def _dry_run_warnings(payload: dict[str, Any]) -> list[str]:
            return [w for w in payload["warnings"] if "dry_run" in w]

        def _named(key: str) -> str:
            # Warnings name a rule by its key, shortened as init shortens it.
            return init_wizard._safe_repr(key, 128)

        def _applied() -> str:
            # The project rule the hooks apply to the workspace.
            cfg = config.resolve_config(
                workspace_paths=[abs_key], env=self.base_env, config_path=str(self.config_path)
            )
            prefix = "global:project:"
            (key,) = [step[len(prefix):] for step in cfg.source_chain if step.startswith(prefix)]
            return key

        def _saved() -> dict[str, Any]:
            return json.loads(self.config_path.read_text(encoding="utf-8"))["projects"]

        # Both keys name the same directory. dry_run: true makes the "~" key the more
        # restrictive one, so the hooks apply it in either key order. Without it the
        # keys tie and the absolute spelling wins, so clearing it would hand the
        # workspace to the other key: init refuses instead and changes nothing.
        for order in ((tilde_key, abs_key), (abs_key, tilde_key)):
            rules = {tilde_key: {**live, "dry_run": True}, abs_key: dict(live)}
            original = _seed({}, {key: rules[key] for key in order})
            with self.subTest(case="clear_hands_tie_to_other_key", first=order[0]):
                self.assertEqual(_applied(), tilde_key)
                for dry_run in (True, False):
                    with self.assertRaises(ValueError) as ctx:
                        _run(dry_run)
                    written, _, shadowing = str(ctx.exception).partition("would be shadowed")
                    self.assertIn(repr(tilde_key), written)
                    self.assertIn(repr(abs_key), shadowing)
                    self.assertEqual(self.config_path.read_bytes(), original)

        # When the absolute key holds dry_run: true, it still wins the tie once init
        # clears it, so the workspace goes live and the "~" key is left as it was.
        _seed({}, {tilde_key: dict(live), abs_key: {**live, "dry_run": True}})
        with self.subTest(case="clear_keeps_the_tie"):
            self.assertEqual(_applied(), abs_key)
            self.assertEqual(
                _dry_run_warnings(_run(True)),
                [
                    f"Will clear dry_run: true from project entry {_named(abs_key)} when saved; "
                    "this workspace will then send live rows to BigQuery."
                ],
            )
            payload = _run(False)
            self.assertEqual(
                _dry_run_warnings(payload),
                [
                    f"Cleared dry_run: true from project entry {_named(abs_key)}; this workspace "
                    "now sends live rows to BigQuery."
                ],
            )
            self.assertIs(payload["effective"]["dry_run"], False)
            self.assertNotIn("dry_run", _saved()[abs_key])
            self.assertEqual(_saved()[tilde_key], live)
            self.assertEqual(_applied(), abs_key)

        # A "~" key that inherits dry_run=true from defaults outranks an absolute key
        # that sets false: init updates the inheriting key, keeps the explicit false,
        # and reports only that the defaults keep dry_run on.
        _seed({"dry_run": True}, {tilde_key: dict(live), abs_key: {**live, "dry_run": False}})
        with self.subTest(case="inherited_dry_run"):
            self.assertEqual(_applied(), tilde_key)
            self.assertEqual(
                _dry_run_warnings(_run(True)),
                [
                    'Effective dry_run=true from global "defaults" also applies after saving; '
                    "a live init would skip BigQuery verification and smoke delivery."
                ],
            )
            payload = _run(False)
            self.assertEqual(
                _dry_run_warnings(payload),
                [
                    'Effective dry_run=true from global "defaults"; live BigQuery verification '
                    "and smoke delivery were skipped."
                ],
            )
            self.assertIs(payload["effective"]["dry_run"], True)
            self.assertEqual(_saved()[abs_key], {**live, "dry_run": False})
            self.assertEqual(_saved()[tilde_key]["agy_project"], "tied-svc")
            self.assertEqual(_applied(), tilde_key)

        # An unrecognized value counts as dry_run: true, so its key outranks the other
        # one and keeps doing so: init keeps the value and names it as the reason.
        _seed({}, {tilde_key: {**live, "dry_run": "maybe"}, abs_key: dict(live)})
        with self.subTest(case="unrecognized_value"):
            self.assertEqual(_applied(), tilde_key)
            payload = _run(False)
            self.assertEqual(
                _dry_run_warnings(payload),
                [
                    f"Unrecognized dry_run value 'maybe' in project entry {_named(tilde_key)} is "
                    "kept; set it to true or false, or remove it, in the config file.",
                    "Effective dry_run=true from the unrecognized dry_run value in project "
                    f"entry {_named(tilde_key)}; live BigQuery verification and smoke delivery "
                    "were skipped.",
                ],
            )
            self.assertEqual(_saved()[tilde_key]["dry_run"], "maybe")
            self.assertEqual(_saved()[abs_key], live)

        # With dry_run=true in defaults both keys are on, so they tie and the absolute
        # key applies: init updates it and leaves the other key's value alone.
        _seed({"dry_run": True}, {tilde_key: {**live, "dry_run": "maybe"}, abs_key: dict(live)})
        with self.subTest(case="unrecognized_value_in_tie"):
            self.assertEqual(_applied(), abs_key)
            payload = _run(False)
            self.assertEqual(
                _dry_run_warnings(payload),
                [
                    'Effective dry_run=true from global "defaults"; live BigQuery verification '
                    "and smoke delivery were skipped."
                ],
            )
            self.assertEqual(_saved()[tilde_key], {**live, "dry_run": "maybe"})
            self.assertEqual(_saved()[abs_key]["agy_project"], "tied-svc")
        self.assertEqual(self.server.requests, [])

    def test_new_entry_copies_the_tied_parent_rule_the_hooks_apply_but_not_dry_run(
        self,
    ) -> None:
        team = self.home / "work" / "team"
        child = team / "svc"
        child.mkdir(parents=True)
        tilde_key = "~/work/team"
        abs_key = str(team)
        strict = {
            "enabled": True,
            "gcp_project": "tilde-team-proj",
            "dry_run": True,
            "tags": {"team": "tilde"},
        }
        loose = {"enabled": True, "gcp_project": "abs-team-proj", "tags": {"team": "abs"}}
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        # Both parent keys name the same directory, and dry_run: true makes the "~" key
        # the one the hooks apply, whichever comes first. The new entry copies that
        # rule, except its dry_run: true, and the warnings name only that rule.
        for order in ((tilde_key, abs_key), (abs_key, tilde_key)):
            rules = {tilde_key: strict, abs_key: loose}
            self.config_path.write_text(
                json.dumps({
                    "version": 1,
                    "defaults": {},
                    "projects": {key: rules[key] for key in order},
                }),
                encoding="utf-8",
            )
            for dry_run in (True, False):
                with self.subTest(first=order[0], dry_run=dry_run):
                    rc, payload, lines = init_wizard.run_init_wizard(
                        workspace=child,
                        config_path=self.config_path,
                        plugin_root=_PLUGIN_ROOT,
                        non_interactive=True,
                        skip_doctor=True,
                        skip_smoke=True,
                        dry_run=dry_run,
                        env=self.base_env,
                    )
                    self.assertEqual(rc, 0, lines)
                    verb = "will not copy" if dry_run else "does not copy"
                    skip = [w for w in payload["warnings"] if "copy dry_run" in w]
                    self.assertEqual(len(skip), 1, payload["warnings"])
                    self.assertTrue(
                        skip[0].startswith(
                            f"New entry for this workspace {verb} dry_run: true from parent "
                            f"project rule {tilde_key!r};"
                        ),
                        skip,
                    )
                    self.assertFalse(
                        any(repr(abs_key) in w for w in payload["warnings"]), payload["warnings"]
                    )
                    self.assertEqual(payload["effective"]["gcp_project"], "tilde-team-proj")
                    if not dry_run:
                        self.assertIs(payload["effective"]["dry_run"], False)
            saved = json.loads(self.config_path.read_text(encoding="utf-8"))["projects"]
            self.assertEqual(list(saved), [*order, str(child)])
            self.assertEqual(saved[tilde_key], strict)
            self.assertEqual(saved[abs_key], loose)
            self.assertEqual(saved[str(child)]["tags"], {"team": "tilde"})
            self.assertNotIn("dry_run", saved[str(child)])
        self.assertEqual(self.server.requests, [])

    def test_effective_dry_run_warning_names_the_setting_that_keeps_it_on(self) -> None:
        # 1. BQAA_DRY_RUN in the environment.
        rc, payload, lines = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=self.root / "env_dry" / "bqaa.json",
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            non_interactive=True,
            skip_doctor=True,
            skip_smoke=True,
            env=dict(self.base_env, BQAA_DRY_RUN="true"),
        )
        self.assertEqual(rc, 0, lines)
        self.assertTrue(payload["effective"]["dry_run"])
        self.assertIn(
            "Effective dry_run=true from BQAA_DRY_RUN; live BigQuery verification and smoke "
            "delivery were skipped.",
            payload["warnings"],
        )

        # 2. A tighten-only workspace-local config, in preview and live runs.
        local_ws = self.root / "work" / "local-dry-svc"
        (local_ws / ".agents").mkdir(parents=True)
        (local_ws / ".agents" / "bqaa.json").write_text(
            json.dumps({"dry_run": True}), encoding="utf-8"
        )
        expected = {
            True: (
                "Effective dry_run=true from workspace-local config also applies after saving; "
                "a live init would skip BigQuery verification and smoke delivery."
            ),
            False: (
                "Effective dry_run=true from workspace-local config; live BigQuery "
                "verification and smoke delivery were skipped."
            ),
        }
        for dry_run in (True, False):
            with self.subTest(workspace_local_preview=dry_run):
                rc2, payload2, lines2 = init_wizard.run_init_wizard(
                    workspace=local_ws,
                    config_path=self.root / "local_dry" / "bqaa.json",
                    plugin_root=_PLUGIN_ROOT,
                    gcp_project="demo-gcp-proj",
                    non_interactive=True,
                    skip_doctor=True,
                    skip_smoke=True,
                    dry_run=dry_run,
                    env=self.base_env,
                )
                self.assertEqual(rc2, 0, lines2)
                self.assertIn(expected[dry_run], payload2["warnings"])

        # 3. An explicit false in a later layer outranks the defaults, so the workspace-local
        #    config is named, not the defaults.
        reset_cfg = self.root / "reset_dry" / "bqaa.json"
        reset_cfg.parent.mkdir(parents=True)
        reset_cfg.write_text(
            json.dumps({"version": 1, "defaults": {"dry_run": True}, "projects": {}}),
            encoding="utf-8",
        )
        rc3, payload3, lines3 = init_wizard.run_init_wizard(
            workspace=local_ws,
            config_path=reset_cfg,
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            non_interactive=True,
            skip_doctor=True,
            skip_smoke=True,
            env=dict(self.base_env, BQAA_DRY_RUN="false"),
        )
        self.assertEqual(rc3, 0, lines3)
        self.assertTrue(payload3["effective"]["dry_run"])
        self.assertIn(expected[False], payload3["warnings"])

        # 4. A workspace-local config that is refused (here, not a JSON object) also
        #    turns dry_run on, and is named as such.
        refused_ws = self.root / "work" / "refused-local-svc"
        (refused_ws / ".agents").mkdir(parents=True)
        (refused_ws / ".agents" / "bqaa.json").write_text("[]", encoding="utf-8")
        rc4, payload4, lines4 = init_wizard.run_init_wizard(
            workspace=refused_ws,
            config_path=self.root / "refused_dry" / "bqaa.json",
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            non_interactive=True,
            skip_doctor=True,
            skip_smoke=True,
            env=self.base_env,
        )
        self.assertEqual(rc4, 0, lines4)
        self.assertTrue(payload4["effective"]["dry_run"])
        self.assertIn(
            "Effective dry_run=true from the refused or unreadable workspace-local config; "
            "live BigQuery verification and smoke delivery were skipped.",
            payload4["warnings"],
        )

        # 5. config.py treats an unrecognized value as true, so the last setting that
        #    turns dry_run on is named, whether it is true or unrecognized.
        def _origin(
            defaults: dict[str, Any],
            env: dict[str, str],
            entry: dict[str, Any] | None = None,
            source_chain: tuple[str, ...] = (),
        ) -> str:
            return init_wizard._dry_run_origin(
                defaults=defaults,
                project_key=None if entry is None else "/p",
                project_entry=entry,
                env=env,
                source_chain=list(source_chain),
            )

        self.assertEqual(
            _origin({"dry_run": "maybe"}, {}),
            'the unrecognized dry_run value in global "defaults"',
        )
        self.assertEqual(_origin({"dry_run": "maybe"}, {"BQAA_DRY_RUN": "1"}), "BQAA_DRY_RUN")
        self.assertEqual(
            _origin({"dry_run": True}, {"BQAA_DRY_RUN": "maybe"}),
            "the unrecognized dry_run value in BQAA_DRY_RUN",
        )
        self.assertEqual(
            _origin({"dry_run": True}, {}, {"dry_run": "maybe"}),
            "the unrecognized dry_run value in project entry '/p'",
        )
        self.assertEqual(
            _origin({"dry_run": True}, {"BQAA_DRY_RUN": "off"}), "the resolved configuration"
        )
        # The workspace-local config is named only when no trusted layer turns dry_run on.
        self.assertEqual(
            _origin({"dry_run": True}, {}, None, ("workspace:.agents/bqaa.json",)),
            'global "defaults"',
        )
        self.assertEqual(
            _origin({}, {}, {"dry_run": False}, ("workspace:.agents/bqaa.json",)),
            "workspace-local config",
        )
        self.assertEqual(
            _origin({}, {}, None, ("workspace:.agents/bqaa.json:disabled",)),
            "the refused or unreadable workspace-local config",
        )
        self.assertEqual(self.server.requests, [])

    def test_dry_run_origin_names_the_setting_that_decides_it(self) -> None:
        """Setting the named value to false turns the effective dry_run off."""
        ws_key = str(self.workspace)
        prefix = "the unrecognized dry_run value in "
        values: tuple[Any, ...] = (None, True, False, "maybe")

        def _layers(
            combo: tuple[Any, Any, Any],
        ) -> tuple[dict[str, Any], dict[str, str], dict[str, Any]]:
            defaults_value, env_value, entry_value = combo
            defaults = {} if defaults_value is None else {"dry_run": defaults_value}
            env = dict(self.base_env)
            if env_value is not None:
                env["BQAA_DRY_RUN"] = str(env_value).lower()
            entry: dict[str, Any] = {"enabled": True, "gcp_project": "demo-gcp-proj"}
            if entry_value is not None:
                entry["dry_run"] = entry_value
            return defaults, env, entry

        def _resolve(combo: tuple[Any, Any, Any]) -> Any:
            defaults, env, entry = _layers(combo)
            return config.resolve_config(
                workspace_paths=[ws_key],
                env=env,
                config_path=os.devnull,
                global_config={"defaults": defaults, "projects": {ws_key: entry}},
            )

        combos = [(d, e, p) for d in values for e in values for p in values]
        decided = 0
        for combo in combos:
            cfg = _resolve(combo)
            if not cfg.dry_run:
                continue
            decided += 1
            defaults, env, entry = _layers(combo)
            origin = init_wizard._dry_run_origin(
                defaults=defaults,
                project_key=ws_key,
                project_entry=entry,
                env=env,
                source_chain=list(cfg.source_chain),
            )
            with self.subTest(defaults=combo[0], env=combo[1], entry=combo[2], origin=origin):
                name = origin[len(prefix):] if origin.startswith(prefix) else origin
                if name == 'global "defaults"':
                    index = 0
                elif name == "BQAA_DRY_RUN":
                    index = 1
                else:
                    self.assertTrue(name.startswith("project entry "), origin)
                    index = 2
                self.assertEqual(origin.startswith(prefix), combo[index] == "maybe")
                self.assertIn(combo[index], (True, "maybe"))
                fixed = list(combo)
                fixed[index] = False
                self.assertFalse(_resolve((fixed[0], fixed[1], fixed[2])).dry_run)
        self.assertGreater(decided, 0)

    def test_symlinked_home_is_trusted_but_links_below_it_are_still_refused(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX symlinked home directory")

        def _linked_home(name: str) -> tuple[Path, Path, dict[str, str]]:
            real = self.root / f"{name}-real"
            real.mkdir()
            link = self.root / f"{name}-link"
            try:
                os.symlink(str(real), str(link), target_is_directory=True)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"symlinks unavailable: {exc}")
            return real, link, dict(self.base_env, HOME=str(link), USERPROFILE=str(link))

        def _write(cfg_path: Path, env: dict[str, str]) -> None:
            init_wizard.write_init_config(
                cfg_path,
                workspace=self.workspace,
                is_global=True,
                gcp_project="demo-gcp-proj",
                dataset="agent_analytics",
                table="agent_events",
                agy_project="antigravity",
                privacy_mode=None,
                partition_expiration_days=None,
                env=env,
            )

        modes = (False, True) if init_wizard._supports_dir_fd_atomic() else (False,)

        # 1. HOME itself may be a symlink: the default config path works through it.
        real_home, link_home, env = _linked_home("home")
        self.assertIn(link_home, init_wizard._trusted_system_ancestors(env))
        real_cfg = real_home / ".gemini" / "config" / "bqaa.json"
        for atomic in modes:
            with self.subTest(atomic=atomic):
                with mock.patch.object(
                    init_wizard, "_supports_dir_fd_atomic", return_value=atomic
                ):
                    _write(link_home / ".gemini" / "config" / "bqaa.json", env)
                self.assertTrue(real_cfg.is_file())
                self.assertEqual(stat.S_IMODE(real_cfg.stat().st_mode), 0o600)
        rc, payload, lines = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=Path("~") / ".gemini" / "config" / "bqaa.json",
            plugin_root=_PLUGIN_ROOT,
            gcp_project="demo-gcp-proj",
            non_interactive=True,
            skip_doctor=True,
            skip_smoke=True,
            env=env,
        )
        self.assertEqual(rc, 0, lines)
        self.assertTrue(payload["config_written"])
        self.assertIn(
            str(self.workspace), json.loads(real_cfg.read_text(encoding="utf-8"))["projects"]
        )
        proc = self._run_cli(
            [
                "init",
                "--workspace", str(self.workspace),
                "--project", "demo-gcp-proj",
                "--dataset", "cli_ds",
                "--non-interactive",
                "--skip-doctor",
                "--skip-smoke",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertTrue(json.loads(proc.stdout)["config_written"])
        saved = json.loads(real_cfg.read_text(encoding="utf-8"))
        self.assertEqual(saved["projects"][str(self.workspace)]["dataset"], "cli_ds")

        # 2. Links below HOME are still refused, and nothing is written through them.
        target_dir = self.root / "elsewhere"
        target_dir.mkdir()
        target_file = target_dir / "bqaa.json"
        target_file.write_text("{}", encoding="utf-8")
        for case in ("gemini", "config", "file"):
            with self.subTest(refused=case):
                real, link, env_c = _linked_home(f"refuse-{case}")
                gemini = real / ".gemini"
                if case == "gemini":
                    os.symlink(str(target_dir), str(gemini), target_is_directory=True)
                else:
                    gemini.mkdir()
                    if case == "config":
                        os.symlink(
                            str(target_dir), str(gemini / "config"), target_is_directory=True
                        )
                    else:
                        (gemini / "config").mkdir()
                        os.symlink(str(target_file), str(gemini / "config" / "bqaa.json"))
                cfg_c = link / ".gemini" / "config" / "bqaa.json"
                for atomic in modes:
                    with mock.patch.object(
                        init_wizard, "_supports_dir_fd_atomic", return_value=atomic
                    ):
                        with self.assertRaises(OSError) as ctx:
                            _write(cfg_c, env_c)
                    self.assertIn("symlink", str(ctx.exception))
                with self.assertRaises((OSError, ValueError)):
                    init_wizard.run_init_wizard(
                        workspace=self.workspace,
                        config_path=cfg_c,
                        plugin_root=_PLUGIN_ROOT,
                        gcp_project="demo-gcp-proj",
                        non_interactive=True,
                        skip_doctor=True,
                        skip_smoke=True,
                        env=env_c,
                    )
        self.assertEqual(sorted(p.name for p in target_dir.iterdir()), ["bqaa.json"])
        self.assertEqual(target_file.read_text(encoding="utf-8"), "{}")
        self.assertEqual(self.server.requests, [])

    def test_interactive_init_never_offers_environment_or_workspace_values(self) -> None:
        env = dict(
            self.base_env,
            GOOGLE_CLOUD_PROJECT="env-proj-1",
            BQAA_DATASET="env_ds",
            BQAA_TABLE="env_tbl",
            BQAA_AGY_PROJECT="env-label",
        )

        def _run(**overrides: Any) -> tuple[int, dict[str, Any], list[str]]:
            kwargs: dict[str, Any] = {
                "workspace": self.workspace,
                "plugin_root": _PLUGIN_ROOT,
                "non_interactive": False,
                "skip_doctor": True,
                "skip_smoke": True,
                "stdout": io.StringIO(),
                "env": env,
            }
            kwargs.update(overrides)
            return init_wizard.run_init_wizard(**kwargs)

        # 1. With nothing saved, Enter does not accept GOOGLE_CLOUD_PROJECT.
        fresh = self.root / "env_defaults" / "bqaa.json"
        prompts = io.StringIO()
        with self.assertRaises(ValueError) as ctx:
            _run(config_path=fresh, stdin=io.StringIO("\n" * 7), prompt_out=prompts)
        self.assertIn("gcp_project is required", str(ctx.exception))
        self.assertFalse(fresh.exists())
        self.assertNotIn("env-proj-1]", prompts.getvalue())

        # 2. Typed answers and built-in defaults are saved; the overrides are only listed.
        prompts2 = io.StringIO()
        rc2, payload2, lines2 = _run(
            config_path=fresh,
            stdin=io.StringIO("typed-proj-1\n" + "\n" * 6),
            prompt_out=prompts2,
        )
        self.assertEqual(rc2, 0, lines2)
        entry2 = json.loads(fresh.read_text(encoding="utf-8"))["projects"][str(self.workspace)]
        self.assertEqual(
            (entry2["gcp_project"], entry2["dataset"], entry2["table"], entry2["agy_project"]),
            ("typed-proj-1", "agent_analytics", "agent_events", "payments-service"),
        )
        text2 = prompts2.getvalue()
        self.assertIn("Note: environment overrides are set (", text2)
        for name in ("GOOGLE_CLOUD_PROJECT", "BQAA_DATASET", "BQAA_TABLE", "BQAA_AGY_PROJECT"):
            self.assertIn(name, text2)
        self.assertLess(text2.index("Note: environment overrides"), text2.index("GCP project ID"))
        for value in ("[env-proj-1]", "[env_ds]", "[env_tbl]", "[env-label]"):
            self.assertNotIn(value, text2)

        # 3. Workspace-local destination values are never offered for the trusted file.
        local_ws = self.root / "work" / "local-dest-svc"
        (local_ws / ".agents").mkdir(parents=True)
        (local_ws / ".agents" / "bqaa.json").write_text(
            json.dumps({"gcp_project": "repo-proj-1", "dataset": "repo_ds"}), encoding="utf-8"
        )
        cfg3 = self.root / "local_dest" / "bqaa.json"
        cfg3.parent.mkdir(parents=True)
        cfg3.write_text(
            json.dumps({
                "version": 1,
                "defaults": {"allow_workspace_destination_override": True},
                "projects": {},
            }),
            encoding="utf-8",
        )
        prompts3 = io.StringIO()
        rc3, payload3, lines3 = _run(
            workspace=local_ws,
            config_path=cfg3,
            stdin=io.StringIO("typed-proj-2\n" + "\n" * 6),
            prompt_out=prompts3,
            env=self.base_env,
        )
        self.assertEqual(rc3, 0, lines3)
        entry3 = json.loads(cfg3.read_text(encoding="utf-8"))["projects"][str(local_ws)]
        self.assertEqual(
            (entry3["gcp_project"], entry3["dataset"]), ("typed-proj-2", "agent_analytics")
        )
        self.assertNotIn("repo-proj-1", prompts3.getvalue())
        self.assertNotIn("repo_ds", prompts3.getvalue())
        self.assertEqual(self.server.requests, [])

    def test_partition_expiration_bounds_come_from_config(self) -> None:
        self.assertEqual(config.MIN_PARTITION_EXPIRATION_DAYS, 1)
        self.assertEqual(config.MAX_PARTITION_EXPIRATION_DAYS, 36_500)
        self.assertEqual(
            init_wizard.MIN_PARTITION_EXPIRATION_DAYS, config.MIN_PARTITION_EXPIRATION_DAYS
        )
        self.assertEqual(
            init_wizard.MAX_PARTITION_EXPIRATION_DAYS, config.MAX_PARTITION_EXPIRATION_DAYS
        )
        missing = str(self.root / "missing" / "bqaa.json")

        # 1. config.py checks and messages follow its constants.
        with mock.patch.object(config, "MIN_PARTITION_EXPIRATION_DAYS", 7), mock.patch.object(
            config, "MAX_PARTITION_EXPIRATION_DAYS", 30
        ):
            self.assertEqual(config.parse_partition_expiration_days(7), (7, False))
            self.assertEqual(config.parse_partition_expiration_days("30"), (30, False))
            self.assertEqual(config.parse_partition_expiration_days(6), (None, True))
            self.assertEqual(config.parse_partition_expiration_days("31"), (None, True))
            from_env = config.resolve_config(
                workspace_paths=[str(self.workspace)],
                env=dict(self.base_env, BQAA_PARTITION_EXPIRATION_DAYS="31"),
                config_path=missing,
            )
            self.assertTrue(any("7..30" in w for w in from_env.warnings), from_env.warnings)
            from_defaults = config.resolve_config(
                workspace_paths=[str(self.workspace)],
                env=self.base_env,
                config_path=missing,
                global_config={"version": 1, "defaults": {"partition_expiration_days": 6}},
            )
            self.assertIsNone(from_defaults.partition_expiration_days)
            self.assertTrue(
                any("7..30" in w for w in from_defaults.warnings), from_defaults.warnings
            )

        # 2. init_wizard's standalone fallback follows its own copies of the bounds.
        with mock.patch.object(init_wizard, "_import_sibling", return_value=None):
            self.assertEqual(init_wizard._config_bound("MIN_PARTITION_EXPIRATION_DAYS", 1), 1)
            with mock.patch.object(
                init_wizard, "MIN_PARTITION_EXPIRATION_DAYS", 7
            ), mock.patch.object(init_wizard, "MAX_PARTITION_EXPIRATION_DAYS", 30):
                self.assertEqual(init_wizard.validate_partition_expiration_days("30"), 30)
                self.assertEqual(init_wizard.validate_partition_expiration_days(7), 7)
                for bad in (6, "31", 31):
                    with self.subTest(bad=bad):
                        with self.assertRaises(ValueError) as ctx:
                            init_wizard.validate_partition_expiration_days(bad)
                        self.assertIn("7..30", str(ctx.exception))
                self.assertEqual(init_wizard._parse_persisted_retention_value(30), (30, False))
                self.assertEqual(init_wizard._parse_persisted_retention_value(31), (None, True))
                self.assertEqual(init_wizard._parse_persisted_retention_value("6"), (None, True))
        fake_config = types.SimpleNamespace(
            MIN_PARTITION_EXPIRATION_DAYS=True, MAX_PARTITION_EXPIRATION_DAYS=400
        )
        with mock.patch.object(init_wizard, "_import_sibling", return_value=fake_config):
            # A boolean is not a usable bound, so the fallback applies.
            self.assertEqual(init_wizard._config_bound("MIN_PARTITION_EXPIRATION_DAYS", 5), 5)
            self.assertEqual(
                init_wizard._config_bound("MAX_PARTITION_EXPIRATION_DAYS", 36_500), 400
            )

        # 3. The retention prompt shows the same bounds.
        with mock.patch.object(init_wizard, "MIN_PARTITION_EXPIRATION_DAYS", 2), mock.patch.object(
            init_wizard, "MAX_PARTITION_EXPIRATION_DAYS", 400
        ):
            prompts = io.StringIO()
            rc, payload, lines = init_wizard.run_init_wizard(
                workspace=self.workspace,
                config_path=self.root / "bounds" / "bqaa.json",
                plugin_root=_PLUGIN_ROOT,
                gcp_project="demo-gcp-proj",
                non_interactive=False,
                skip_doctor=True,
                skip_smoke=True,
                dry_run=True,
                stdin=io.StringIO("\n" * 6),
                stdout=io.StringIO(),
                prompt_out=prompts,
                env=self.base_env,
            )
            self.assertEqual(rc, 0, lines)
            self.assertIn("(2-400, blank or 'none' for no expiration)", prompts.getvalue())

    def test_init_location_flag_prompt_validation_and_env_override(self) -> None:
        # 1. CLI `init --location EU` persists and reports EU in JSON and text.
        cli_cfg = self.root / "init_loc_cli" / "bqaa.json"
        proc = self._run_cli([
            "init",
            "--config", str(cli_cfg),
            "--workspace", str(self.workspace),
            "--project", "demo-gcp-proj",
            "--dataset", "agent_analytics",
            "--table", "agent_events",
            "--location", "EU",
            "--non-interactive",
            "--skip-doctor",
            "--skip-smoke",
            "--json",
        ])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        cli_payload = json.loads(proc.stdout)
        self.assertTrue(cli_payload["ok"])
        self.assertEqual(cli_payload["entry"].get("location"), "EU")
        self.assertEqual(cli_payload["effective"].get("location"), "EU")
        saved_cli = json.loads(cli_cfg.read_text(encoding="utf-8"))
        self.assertEqual(saved_cli["projects"][str(self.workspace)]["location"], "EU")

        # 2. Blank and invalid --location fail closed without writing config or HTTP calls.
        for bad_loc in ("", "   ", "us--east1", "bad location", "../EU", "A"):
            with self.subTest(bad_location=bad_loc):
                bad_cfg = self.root / f"bad_loc_{abs(hash(bad_loc))}" / "bqaa.json"
                with self.assertRaises(ValueError) as ctx:
                    init_wizard.run_init_wizard(
                        workspace=self.workspace,
                        config_path=bad_cfg,
                        plugin_root=_PLUGIN_ROOT,
                        gcp_project="demo-gcp-proj",
                        location=bad_loc,
                        non_interactive=True,
                        skip_doctor=True,
                        skip_smoke=True,
                        env=self.base_env,
                    )
                self.assertIn("location", str(ctx.exception).lower())
                self.assertFalse(bad_cfg.parent.exists())

        proc_blank = self._run_cli([
            "init",
            "--config", str(self.root / "blank_loc_cli" / "bqaa.json"),
            "--workspace", str(self.workspace),
            "--project", "demo-gcp-proj",
            "--location", "",
            "--non-interactive",
            "--skip-doctor",
            "--skip-smoke",
            "--json",
        ])
        self.assertEqual(proc_blank.returncode, 1, proc_blank.stdout + proc_blank.stderr)
        self.assertFalse(json.loads(proc_blank.stdout)["ok"])
        self.assertFalse((self.root / "blank_loc_cli").exists())

        # 3. Interactive prompt retries invalid location, accepts typed value, and prints it.
        inter_cfg = self.root / "inter_loc" / "bqaa.json"
        prompts = io.StringIO()
        rc_i, payload_i, lines_i = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=inter_cfg,
            plugin_root=_PLUGIN_ROOT,
            non_interactive=False,
            skip_doctor=True,
            skip_smoke=True,
            stdin=io.StringIO(
                "demo-gcp-proj\n"
                "\n"
                "\n"
                "bad loc\n"
                "europe-west1\n"
                "\n"
                "\n"
                "\n"
            ),
            stdout=io.StringIO(),
            prompt_out=prompts,
            env=self.base_env,
        )
        self.assertEqual(rc_i, 0, lines_i)
        self.assertIn("BigQuery location", prompts.getvalue())
        self.assertIn("[US]:", prompts.getvalue())
        self.assertIn("invalid input:", prompts.getvalue())
        self.assertEqual(payload_i["entry"]["location"], "europe-west1")
        self.assertEqual(payload_i["effective"]["location"], "europe-west1")
        self.assertTrue(
            any("Destination: demo-gcp-proj.agent_analytics.agent_events (europe-west1)" in ln for ln in lines_i),
            lines_i,
        )

        # 4. Pressing Enter at the interactive location prompt keeps saved value without clobbering.
        prompts_keep = io.StringIO()
        rc_k, payload_k, lines_k = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=inter_cfg,
            plugin_root=_PLUGIN_ROOT,
            non_interactive=False,
            skip_doctor=True,
            skip_smoke=True,
            stdin=io.StringIO("\n" * 7),
            stdout=io.StringIO(),
            prompt_out=prompts_keep,
            env=self.base_env,
        )
        self.assertEqual(rc_k, 0, lines_k)
        self.assertIn("[europe-west1]:", prompts_keep.getvalue())
        self.assertEqual(payload_k["entry"]["location"], "europe-west1")
        self.assertEqual(payload_k["effective"]["location"], "europe-west1")

        # 5. BQAA_LOCATION / BQ_LOCATION env override is noted, never offered/saved, and warns.
        env_loc = dict(self.base_env, BQAA_LOCATION="asia-northeast1")
        env_cfg = self.root / "env_loc" / "bqaa.json"
        prompts_env = io.StringIO()
        rc_e, payload_e, lines_e = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=env_cfg,
            plugin_root=_PLUGIN_ROOT,
            is_global=True,
            non_interactive=False,
            skip_doctor=True,
            skip_smoke=True,
            stdin=io.StringIO("demo-gcp-proj\n\n\n\n\n\n"),
            stdout=io.StringIO(),
            prompt_out=prompts_env,
            env=env_loc,
        )
        self.assertEqual(rc_e, 0, lines_e)
        self.assertIn("BQAA_LOCATION='asia-northeast1'", prompts_env.getvalue())
        self.assertNotIn("[asia-northeast1]", prompts_env.getvalue())
        self.assertNotIn("location", payload_e["entry"])
        self.assertEqual(payload_e["effective"]["location"], "asia-northeast1")
        self.assertTrue(
            any("Effective location is 'asia-northeast1'" in w for w in payload_e["warnings"]),
            payload_e["warnings"],
        )

        # 6. Invalid effective BQAA_LOCATION fails closed on --global init before any write.
        bad_env_cfg = self.root / "bad_env_loc" / "bqaa.json"
        with self.assertRaises(ValueError) as ctx_env:
            init_wizard.run_init_wizard(
                workspace=self.workspace,
                config_path=bad_env_cfg,
                plugin_root=_PLUGIN_ROOT,
                gcp_project="demo-gcp-proj",
                is_global=True,
                non_interactive=True,
                skip_doctor=True,
                skip_smoke=True,
                env=dict(self.base_env, BQAA_LOCATION="bad loc"),
            )
        self.assertIn("Effective location", str(ctx_env.exception))
        self.assertFalse(bad_env_cfg.parent.exists())

        # 7. Parent rule location is copied when omitted (and named in warning), or overridden when passed.
        parent_cfg = self.root / "parent_loc" / "bqaa.json"
        parent_cfg.parent.mkdir(parents=True)
        parent_cfg.write_text(
            json.dumps({
                "version": 1,
                "defaults": {},
                "projects": {
                    str(self.workspace.parent): {
                        "enabled": True,
                        "gcp_project": "parent-proj-1",
                        "location": "EU",
                    }
                },
            }),
            encoding="utf-8",
        )
        rc_p, payload_p, lines_p = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=parent_cfg,
            plugin_root=_PLUGIN_ROOT,
            non_interactive=True,
            skip_doctor=True,
            skip_smoke=True,
            dry_run=True,
            env=self.base_env,
        )
        self.assertEqual(rc_p, 0, lines_p)
        self.assertEqual(payload_p["entry"]["location"], "EU")
        self.assertTrue(
            any("copies settings from parent project rule" in w and "location" in w for w in payload_p["warnings"]),
            payload_p["warnings"],
        )
        rc_po, payload_po, lines_po = init_wizard.run_init_wizard(
            workspace=self.workspace,
            config_path=parent_cfg,
            plugin_root=_PLUGIN_ROOT,
            location="US",
            non_interactive=True,
            skip_doctor=True,
            skip_smoke=True,
            dry_run=True,
            env=self.base_env,
        )
        self.assertEqual(rc_po, 0, lines_po)
        self.assertEqual(payload_po["entry"]["location"], "US")
        self.assertFalse(
            any("copies settings from parent project rule" in w for w in payload_po["warnings"]),
            payload_po["warnings"],
        )
        self.assertEqual(self.server.requests, [])


if __name__ == "__main__":
    unittest.main()
