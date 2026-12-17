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

"""End-to-end tests for bqaa_agy.py CLI, argparse parity, backfill, import, and doctor."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import http.server
import io
import json
import os
import shlex
import shutil
import stat
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path, PureWindowsPath
from typing import Any
from unittest import mock

_TESTS_DIR = Path(__file__).resolve().parent
_PLUGIN_ROOT = _TESTS_DIR.parent
_SCRIPTS_DIR = _PLUGIN_ROOT / "scripts"
_CLI_PATH = _SCRIPTS_DIR / "bqaa_agy.py"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import spool  # noqa: E402


def _patch_passwd_home(pw_dir: Any) -> Any:
    """Patches the passwd-database home of the current uid (no-op on Windows).

    ``None`` makes the lookup fail, as for a uid without a passwd entry.
    """
    import contextlib  # noqa: PLC0415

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


class LoopbackBQServer:
    """Minimal loopback BigQuery REST v2 server for CLI E2E tests."""

    def __init__(self) -> None:
        self.inserted_rows: list[dict[str, Any]] = []
        self.insert_status = 200
        self.insert_body: Any = {}
        self.dataset_status = 200
        self.table_status = 200
        self._lock = threading.Lock()
        self._server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), self._make_handler()
        )
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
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
                    if "/tables/" in self.path:
                        status = parent.table_status
                    else:
                        status = parent.dataset_status
                body = b"{}" if status == 200 else b'{"error":{"code":404,"message":"Not found: Dataset p:d"}}'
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
                    status = parent.insert_status
                    resp_body = parent.insert_body
                    if status == 200 and self.path.endswith("/insertAll"):
                        for item in parsed.get("rows") or []:
                            if isinstance(item, dict) and isinstance(item.get("json"), dict):
                                parent.inserted_rows.append(item["json"])
                encoded = (
                    resp_body if isinstance(resp_body, str) else json.dumps(resp_body)
                ).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

        return Handler


class CliAndE2ETests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.workspace = self.root / "work" / "my-agy-app"
        self.workspace.mkdir(parents=True)
        self.config_path = self.home / ".gemini" / "config" / "bqaa.json"
        self.spool_dir = self.root / "spool"
        self.server = LoopbackBQServer()

    def tearDown(self) -> None:
        self.server.close()
        self.tmp.cleanup()

    def _run_cli(
        self,
        args: list[str],
        *,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(self.home),
            "TMPDIR": str(self.root / "tmp"),
            "PYTHONDONTWRITEBYTECODE": "1",
            "BQAA_SPOOL_DIR": str(self.spool_dir),
            "BQAA_ACCESS_TOKEN": "test-loopback-token",
            "BQAA_BIGQUERY_API_BASE": self.server.base_url,
        }
        if os.name == "nt":
            env["USERPROFILE"] = str(self.home)
            env["TEMP"] = str(self.root / "tmp")
            env["TMP"] = str(self.root / "tmp")
            _want_upper = {"SYSTEMROOT", "SYSTEMDRIVE", "COMSPEC", "PATHEXT", "WINDIR"}
            _seen_upper = {k.upper() for k in env}
            for _k, _v in os.environ.items():
                _ku = _k.upper()
                if _ku in _want_upper and _ku not in _seen_upper:
                    env[_k] = _v
                    _seen_upper.add(_ku)
        (self.root / "tmp").mkdir(exist_ok=True)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, str(_CLI_PATH), *args],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(self.workspace),
            check=False,
        )

    def _make_valid_plugin_fixture(self) -> Path:
        pdir = self.root / "fixture_plugin"
        (pdir / "scripts").mkdir(parents=True)
        (pdir / "scripts" / "hook_entrypoint.py").write_text("# stub\n", encoding="utf-8")
        (pdir / "plugin.json").write_text(
            json.dumps({
                "name": "bigquery-agent-analytics-antigravity",
                "displayName": "BigQuery Agent Analytics",
                "version": "0.1.0",
                "license": "Apache-2.0",
            }),
            encoding="utf-8",
        )
        (pdir / "hooks.json").write_text(
            json.dumps({
                "bigquery-agent-analytics": {
                    "PreToolUse": [
                        {
                            "matcher": "*",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": "python3 ./scripts/hook_entrypoint.py PreToolUse",
                                    "timeout": 5,
                                }
                            ],
                        }
                    ],
                    "PostToolUse": [
                        {
                            "matcher": "*",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": "python3 ./scripts/hook_entrypoint.py PostToolUse",
                                    "timeout": 5,
                                }
                            ],
                        }
                    ],
                }
            }),
            encoding="utf-8",
        )
        return pdir

    def _main_in_process(
        self,
        argv: list[str],
        *,
        extra_env: dict[str, str] | None = None,
    ) -> tuple[int, str, str]:
        """Runs the CLI in this process (so tests can patch it); returns rc, stdout, stderr."""
        import bqaa_agy  # noqa: PLC0415

        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(self.home),
            "TMPDIR": str(self.root / "tmp"),
            "BQAA_SPOOL_DIR": str(self.spool_dir),
            "BQAA_ACCESS_TOKEN": "test-loopback-token",
            "BQAA_BIGQUERY_API_BASE": self.server.base_url,
        }
        # Windows needs these system variables even in a stripped environment.
        for key in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"):
            if key in os.environ:
                env[key] = os.environ[key]
        (self.root / "tmp").mkdir(exist_ok=True)
        if extra_env:
            env.update(extra_env)
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True):
            with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
                rc = bqaa_agy.main(list(argv))
        return rc, out.getvalue(), err.getvalue()

    def _symlink_or_skip(self, target: Path, link: Path) -> None:
        try:
            os.symlink(target, link, target_is_directory=target.is_dir())
        except NotImplementedError as exc:
            self.skipTest(f"symlinks unavailable: {exc}")
        except OSError as exc:
            # Only unprivileged Windows lacks symlink creation; elsewhere a failure is a bug.
            if os.name != "nt" or getattr(exc, "winerror", None) != 1314:
                raise
            self.skipTest(f"symlink privilege unavailable: {exc}")

    @staticmethod
    def _remove_symlink(path: Path) -> None:
        """Removes a file or directory symlink portably across POSIX and Windows."""
        if os.name == "nt":
            try:
                path.rmdir()
                return
            except OSError:
                pass
        path.unlink()

    @staticmethod
    def _snapshot(directory: Path) -> dict[str, tuple[int, bytes]]:
        """Entry name -> (permission bits, file bytes) for everything in `directory`."""
        return {
            p.name: (
                stat.S_IMODE(os.lstat(p).st_mode),
                p.read_bytes() if p.is_file() else b"",
            )
            for p in sorted(directory.iterdir())
        }

    @staticmethod
    def _regular_files(root: Path) -> list[str]:
        """Relative paths of regular, non-symlink files under `root` (links not crossed)."""
        found: list[str] = []
        for cur, _dirs, files in os.walk(root, followlinks=False):
            for name in files:
                path = Path(cur) / name
                if not path.is_symlink():
                    found.append(str(path.relative_to(root)))
        return sorted(found)

    @staticmethod
    def _sample_transcript_lines() -> list[str]:
        return [
            json.dumps({
                "step_index": 0,
                "type": "USER_INPUT",
                "created_at": "2026-12-01T08:00:01.000000Z",
                "content": "List failing tests",
            }),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "created_at": "2026-12-01T08:00:02.000000Z",
                "content": "I will run the unit test suite.",
            }),
            json.dumps({
                "step_index": 2,
                "type": "RUN_COMMAND",
                "created_at": "2026-12-01T08:00:03.000000Z",
                "command": "pytest",
                "exit_code": 2,
                "status": "ERROR",
                "content": "1 failed",
            }),
        ]

    def _write_transcript(
        self, conversation: str, lines: list[str], *, trailing_newline: bool
    ) -> Path:
        logs = self.root / "brain" / conversation / ".system_generated" / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        path = logs / "transcript_full.jsonl"
        text = "\n".join(lines) + ("\n" if trailing_newline else "")
        path.write_bytes(text.encode("utf-8"))
        return path

    def _spooled_envelopes(self) -> list[str]:
        if not self.spool_dir.exists():
            return []
        return sorted(
            str(p.relative_to(self.spool_dir))
            for p in self.spool_dir.rglob("*.json")
            if not p.name.startswith(".")
        )

    def test_enable_projects_status_disable_and_argparse_parity(self) -> None:
        # 1. Enable per-workspace project rule in global config
        r1 = self._run_cli([
            "enable",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
            "--gcp-project", "demo-gcp",
            "--dataset", "agent_analytics",
            "--agy-project", "custom-agy",
            "--privacy-mode", "metadata_only",
            "--tag", "env=dev",
            "--json",
        ])
        self.assertEqual(r1.returncode, 0, r1.stderr)
        en_data = json.loads(r1.stdout)
        self.assertTrue(en_data["effective"]["enabled"])
        self.assertEqual(en_data["effective"]["agy_project"], "custom-agy")
        self.assertEqual(en_data["effective"]["privacy_mode"], "metadata_only")

        # 2. Argparse parity: top-level flags BEFORE subcommand == flags AFTER subcommand
        r_before = self._run_cli([
            "--json",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
            "status",
        ])
        r_after = self._run_cli([
            "status",
            "--json",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
        ])
        self.assertEqual(r_before.returncode, 0, r_before.stderr)
        self.assertEqual(r_after.returncode, 0, r_after.stderr)
        self.assertEqual(json.loads(r_before.stdout), json.loads(r_after.stdout))

        # 3. projects --json lists the configured project
        r_proj_before = self._run_cli(["--json", "--config", str(self.config_path), "projects"])
        r_proj_after = self._run_cli(["projects", "--json", "--config", str(self.config_path)])
        self.assertEqual(r_proj_before.returncode, 0, r_proj_before.stderr)
        self.assertEqual(json.loads(r_proj_before.stdout), json.loads(r_proj_after.stdout))
        projs = json.loads(r_proj_after.stdout)["projects"]
        self.assertEqual(len(projs), 1)
        self.assertEqual(projs[0]["agy_project"], "custom-agy")

        # 4. Enable --local writes <workspace>/.agents/bqaa.json
        r_local = self._run_cli([
            "enable",
            "--local",
            "--workspace", str(self.workspace),
            "--agy-project", "local-override",
            "--json",
        ])
        self.assertEqual(r_local.returncode, 0, r_local.stderr)
        local_file = self.workspace / ".agents" / "bqaa.json"
        self.assertTrue(local_file.is_file())
        self.assertEqual(json.loads(local_file.read_text(encoding="utf-8"))["agy_project"], "local-override")

        # 5. Disable --local and disable --global
        r_dis_local = self._run_cli(["disable", "--local", "--workspace", str(self.workspace), "--json"])
        self.assertEqual(r_dis_local.returncode, 0, r_dis_local.stderr)
        self.assertFalse(json.loads(local_file.read_text(encoding="utf-8"))["enabled"])

        r_dis_glob = self._run_cli(["disable", "--global", "--config", str(self.config_path), "--json"])
        self.assertEqual(r_dis_glob.returncode, 0, r_dis_glob.stderr)
        self.assertFalse(json.loads(self.config_path.read_text(encoding="utf-8"))["defaults"]["enabled"])

    def test_doctor_passes_on_valid_and_fails_on_broken_hooks_or_spool_perms(self) -> None:
        fixture = self._make_valid_plugin_fixture()
        # Enable so live doctor has destination
        self._run_cli([
            "enable",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
            "--gcp-project", "demo-gcp",
            "--dataset", "agent_analytics",
        ])

        # Valid offline + live doctor
        r_ok = self._run_cli([
            "doctor",
            "--live",
            "--json",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
            "--plugin-root", str(fixture),
        ])
        self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
        self.assertTrue(json.loads(r_ok.stdout)["ok"])

        # Break hooks.json with $PLUGIN_ROOT -> doctor must fail cleanly (rc=1)
        broken_hooks = self.root / "broken_hooks_plugin"
        shutil.copytree(fixture, broken_hooks)
        (broken_hooks / "hooks.json").write_text(
            json.dumps({
                "bigquery-agent-analytics": {
                    "PreToolUse": [{"type": "command", "command": "python3 $PLUGIN_ROOT/scripts/hook_entrypoint.py PreToolUse"}],
                    "PostToolUse": [{"type": "command", "command": "python3 ./scripts/hook_entrypoint.py PostToolUse"}],
                }
            }),
            encoding="utf-8",
        )
        r_bad_hooks = self._run_cli([
            "doctor", "--json", "--config", str(self.config_path), "--plugin-root", str(broken_hooks)
        ])
        self.assertEqual(r_bad_hooks.returncode, 1)
        checks_by_name = {c["name"]: c for c in json.loads(r_bad_hooks.stdout)["checks"]}
        self.assertFalse(checks_by_name["hooks_config"]["ok"])

        # Break spool directory permissions (0755) -> doctor must fail cleanly (rc=1)
        if os.name == "posix":
            self.spool_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(self.spool_dir, 0o755)
            r_bad_perm = self._run_cli([
                "doctor", "--json", "--config", str(self.config_path), "--plugin-root", str(fixture)
            ])
            self.assertEqual(r_bad_perm.returncode, 1)
            checks_perm = {c["name"]: c for c in json.loads(r_bad_perm.stdout)["checks"]}
            self.assertFalse(checks_perm["spool_permissions"]["ok"])
            os.chmod(self.spool_dir, 0o700)

    def test_import_dry_run_flush_and_backfill_e2e(self) -> None:
        # Configure workspace destination
        r_en = self._run_cli([
            "enable",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
            "--gcp-project", "demo-gcp",
            "--dataset", "agent_analytics",
            "--agy-project", "e2e-proj",
        ])
        self.assertEqual(r_en.returncode, 0, r_en.stderr)

        # Create realistic transcript_full.jsonl inside brain-like folder structure
        conv_dir = self.root / "brain" / "conv-abc-123" / ".system_generated" / "logs"
        conv_dir.mkdir(parents=True)
        transcript_file = conv_dir / "transcript_full.jsonl"
        transcript_lines = [
            json.dumps({
                "step_index": 0,
                "type": "USER_INPUT",
                "created_at": "2026-12-01T08:00:01.000000Z",
                "content": "List failing tests",
            }),
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "created_at": "2026-12-01T08:00:02.000000Z",
                "model": "gemini-2.5-pro",
                "input_tokens": 1200,
                "cache_read_tokens": 800,
                "output_tokens": 150,
                "content": "I will run the unit test suite.",
            }),
            json.dumps({
                "step_index": 2,
                "type": "RUN_COMMAND",
                "created_at": "2026-12-01T08:00:03.000000Z",
                "command": "pytest",
                "exit_code": 2,
                "status": "ERROR",
                "content": "1 failed",
            }),
        ]
        transcript_file.write_text("\n".join(transcript_lines) + "\n", encoding="utf-8")

        # 1. import --dry-run writes ZERO files to spool and sends ZERO rows
        r_dry = self._run_cli([
            "import",
            str(self.root / "brain"),
            "--dry-run",
            "--json",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
        ])
        self.assertEqual(r_dry.returncode, 0, r_dry.stderr)
        dry_payload = json.loads(r_dry.stdout)
        self.assertTrue(dry_payload["dry_run"])
        self.assertGreaterEqual(dry_payload["rows_built"], 1)
        self.assertEqual(dry_payload["rows_enqueued"], 0)
        self.assertEqual(len(self.server.inserted_rows), 0)
        dry_ids = dry_payload["event_ids"]
        self.assertTrue(all(isinstance(eid, str) and eid for eid in dry_ids))

        # 2. Simulate permanent 403 permission error during import --flush -> rows move to dead-letter!
        self.server.insert_status = 403
        self.server.insert_body = {
            "error": {
                "code": 403,
                "status": "PERMISSION_DENIED",
                "message": "Access Denied",
                "errors": [{"reason": "accessDenied", "message": "Access Denied"}],
            }
        }
        r_imp_fail = self._run_cli([
            "import",
            str(transcript_file),
            "--flush",
            "--json",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
        ])
        self.assertEqual(r_imp_fail.returncode, 1)
        fail_payload = json.loads(r_imp_fail.stdout)
        # Idempotency: deterministic event_ids match dry-run run!
        self.assertEqual(fail_payload["event_ids"], dry_ids)
        self.assertEqual(fail_payload["drain"]["rows_dead_lettered"], len(dry_ids))
        self.assertEqual(len(self.server.inserted_rows), 0)

        # 3. Clear fault and run backfill -> replays dead-letter envelopes to loopback server!
        self.server.insert_status = 200
        self.server.insert_body = {}
        r_backfill = self._run_cli([
            "backfill",
            "--json",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
        ])
        self.assertEqual(r_backfill.returncode, 0, r_backfill.stdout + r_backfill.stderr)
        bf_payload = json.loads(r_backfill.stdout)
        self.assertEqual(bf_payload["replayed"]["replayed_rows"], len(dry_ids))
        self.assertEqual(bf_payload["drain"]["rows_sent"], len(dry_ids))
        self.assertEqual(len(self.server.inserted_rows), len(dry_ids))
        self.assertEqual([r["event_id"] for r in self.server.inserted_rows], dry_ids)
        self.assertEqual(
            [r["timestamp"] for r in self.server.inserted_rows],
            [
                "2026-12-01T08:00:01.000000Z",
                "2026-12-01T08:00:02.000000Z",
                "2026-12-01T08:00:03.000000Z",
            ],
        )
        rows_by_type = {r["event_type"]: r for r in self.server.inserted_rows}
        self.assertEqual(
            json.loads(rows_by_type["USER_MESSAGE_RECEIVED"]["content"])["text_summary"],
            "List failing tests",
        )
        self.assertEqual(
            json.loads(rows_by_type["LLM_RESPONSE"]["content"])["content"],
            "I will run the unit test suite.",
        )
        self.assertEqual(
            json.loads(rows_by_type["TOOL_COMPLETED"]["content"])["result"],
            "1 failed",
        )

        # 4. Standalone flush when spooled without --flush
        r_imp_spool = self._run_cli([
            "import",
            str(transcript_file),
            "--json",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
        ])
        self.assertEqual(r_imp_spool.returncode, 0, r_imp_spool.stderr)
        r_flush = self._run_cli([
            "flush",
            "--json",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
        ])
        self.assertEqual(r_flush.returncode, 0, r_flush.stdout + r_flush.stderr)
        self.assertEqual(json.loads(r_flush.stdout)["rows_sent"], len(dry_ids))

    def test_import_refuses_to_enqueue_rows_without_a_destination(self) -> None:
        import bqaa_agy  # noqa: PLC0415

        tfile = self._write_transcript(
            "conv-no-dest", self._sample_transcript_lines(), trailing_newline=True
        )
        import_args = [
            "import",
            str(tfile),
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
        ]

        # 1. No destination configured: fail before anything reaches the spool,
        #    with or without --flush, and say how to fix it.
        for extra in (["--json"], ["--flush", "--json"]):
            r = self._run_cli([*import_args, *extra])
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            payload = json.loads(r.stdout)
            self.assertFalse(payload["ok"])
            self.assertIn("missing: gcp_project", payload["error"])
            self.assertIn(f"enable --workspace {self.workspace}", payload["error"])
            self.assertIn("--dry-run", payload["error"])
            self.assertNotIn("rows_enqueued", payload)
            self.assertEqual(self._spooled_envelopes(), [])
        r_text = self._run_cli(import_args)
        self.assertEqual(r_text.returncode, 1, r_text.stdout + r_text.stderr)
        self.assertEqual(r_text.stdout, "")
        self.assertTrue(
            r_text.stderr.startswith("error: import cannot enqueue rows"), r_text.stderr
        )
        self.assertNotIn("Traceback", r_text.stderr)
        self.assertEqual(self._spooled_envelopes(), [])
        self.assertEqual(self.server.inserted_rows, [])

        # 2. Previews and dry-run configs never send rows, so they need no destination.
        r_preview = self._run_cli([*import_args, "--dry-run", "--json"])
        self.assertEqual(r_preview.returncode, 0, r_preview.stdout + r_preview.stderr)
        self.assertGreaterEqual(json.loads(r_preview.stdout)["rows_built"], 1)
        self.assertEqual(self._spooled_envelopes(), [])
        r_cfg_dry = self._run_cli([*import_args, "--json"], extra_env={"BQAA_DRY_RUN": "true"})
        self.assertEqual(r_cfg_dry.returncode, 0, r_cfg_dry.stdout + r_cfg_dry.stderr)
        dry_envelopes = self._spooled_envelopes()
        self.assertTrue(dry_envelopes)
        self.assertTrue(
            all(Path(p).parts[0] == spool.DRY_RUN_DIRNAME for p in dry_envelopes),
            dry_envelopes,
        )

        # 3. The drainer dead-letters a batch whose project, dataset or table
        #    comes out blank, and a value that is not a string names a bogus
        #    destination, so each must be a non-blank string.
        partial_spool = self.root / "spool-partial"
        env = {
            "HOME": str(self.home),
            "TMPDIR": str(self.root / "tmp"),
            "BQAA_SPOOL_DIR": str(partial_spool),
            "BQAA_PROJECT_ID": "demo-gcp",
        }
        for missing_key, bad_value in (
            ("gcp_project", ""),
            ("dataset", "  "),
            ("table", " "),
            ("gcp_project", True),
            ("dataset", 123),
            ("table", ["agent_events"]),
        ):
            with self.subTest(missing=missing_key, value=bad_value):
                cfg = bqaa_agy._resolve_config(
                    self.workspace, config_path=self.config_path, env=env
                )
                self.assertEqual(cfg.gcp_project, "demo-gcp")
                self.assertFalse(cfg.dry_run)
                setattr(cfg, missing_key, bad_value)
                args = bqaa_agy.build_parser().parse_args([*import_args, "--json"])
                args._resolved_cfg = cfg
                with mock.patch("sys.stdout", io.StringIO()):
                    with self.assertRaises(ValueError) as ctx:
                        bqaa_agy._cmd_import(args)
                self.assertIn(f"missing: {missing_key})", str(ctx.exception))
                self.assertFalse(partial_spool.exists())

        with self.subTest(dry_run_non_bool="false"):
            bad_dry_cfg = bqaa_agy._resolve_config(
                self.workspace, config_path=self.config_path, env=env
            )
            bad_dry_cfg.gcp_project = ""
            bad_dry_cfg.dry_run = "false"  # type: ignore[assignment]
            with self.assertRaises(ValueError) as ctx_dry:
                bqaa_agy._require_import_destination(bad_dry_cfg, self.workspace)
            self.assertIn("missing: gcp_project", str(ctx_dry.exception))

        # 4. With a destination the same import enqueues its rows.
        r_en = self._run_cli([
            "enable",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
            "--gcp-project", "demo-gcp",
            "--dataset", "agent_analytics",
        ])
        self.assertEqual(r_en.returncode, 0, r_en.stderr)
        r_ok = self._run_cli([*import_args, "--json"])
        self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
        ok_payload = json.loads(r_ok.stdout)
        self.assertGreaterEqual(ok_payload["rows_enqueued"], 1)
        self.assertEqual(len(ok_payload["enqueued_files"]), 1)
        self.assertEqual(len(self._spooled_envelopes()), len(dry_envelopes) + 1)

    def test_import_reads_final_transcript_line_without_trailing_newline(self) -> None:
        import bqaa_agy  # noqa: PLC0415
        import transcript  # noqa: PLC0415

        r_en = self._run_cli([
            "enable",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
            "--gcp-project", "demo-gcp",
            "--dataset", "agent_analytics",
        ])
        self.assertEqual(r_en.returncode, 0, r_en.stderr)
        shared = ["--config", str(self.config_path), "--workspace", str(self.workspace)]
        lines = self._sample_transcript_lines()

        def _preview(target: Path) -> dict[str, Any]:
            r = self._run_cli(["import", str(target), "--dry-run", "--json", *shared])
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertNotIn("Traceback", r.stderr)
            return json.loads(r.stdout)

        reference = _preview(self._write_transcript("conv-eof", lines, trailing_newline=True))
        self.assertEqual(reference["files"][0]["steps"], 3)

        # 1. The same transcript without its final newline imports the same rows.
        bare = self._write_transcript("conv-eof", lines, trailing_newline=False)
        self.assertFalse(bare.read_bytes().endswith(b"\n"))
        got = _preview(bare)
        self.assertEqual(got["files"][0]["steps"], 3)
        self.assertEqual(got["rows_built"], reference["rows_built"])
        self.assertEqual(got["event_ids"], reference["event_ids"])

        # 2. The last step reaches BigQuery on a real import.
        r_flush = self._run_cli(["import", str(bare), "--flush", "--json", *shared])
        self.assertEqual(r_flush.returncode, 0, r_flush.stdout + r_flush.stderr)
        self.assertEqual(
            [r["event_id"] for r in self.server.inserted_rows], reference["event_ids"]
        )
        rows_by_type = {r["event_type"]: r for r in self.server.inserted_rows}
        self.assertEqual(
            json.loads(rows_by_type["TOOL_COMPLETED"]["content"])["result"], "1 failed"
        )

        # 3. A final line that is cut off, or is not a JSON object, is skipped
        #    without raising.
        incomplete_tails = {
            "conv-truncated": lines[2][:40],
            "conv-nested": '{"step_index": 2, "type": "RUN_COMMAND", "content": ' + "[" * 100_000,
            "conv-scalar": "42",
        }
        for conversation, tail in incomplete_tails.items():
            with self.subTest(conversation=conversation):
                tfile = self._write_transcript(
                    conversation, [*lines[:2], tail], trailing_newline=False
                )
                steps = bqaa_agy._read_all_transcript_steps(transcript, tfile)
                self.assertEqual([s["step_index"] for s in steps], [0, 1])

        # 4. Transcripts larger than one read keep their unterminated last line,
        #    and the reader used when transcript.py is absent agrees.
        big_lines = [
            json.dumps({"step_index": i, "type": "USER_INPUT", "content": "x" * 600_000})
            for i in range(3)
        ]
        big = self._write_transcript("conv-big", big_lines, trailing_newline=False)
        self.assertGreater(big.stat().st_size, 1024 * 1024)
        for label, mod in (("transcript.py", transcript), ("fallback", None)):
            with self.subTest(reader=label):
                steps = bqaa_agy._read_all_transcript_steps(mod, big)
                self.assertEqual([s["step_index"] for s in steps], [0, 1, 2])
                self.assertEqual(len(steps[2]["content"]), 600_000)

        # 5. A leading UTF-8 byte-order mark, as some Windows tools write, does
        #    not cost the first step in either reader.
        plain = self._write_transcript("conv-plain", lines, trailing_newline=True)
        for trailing_newline in (True, False):
            bom_file = self._write_transcript(
                "conv-bom", lines, trailing_newline=trailing_newline
            )
            bom_file.write_bytes(b"\xef\xbb\xbf" + bom_file.read_bytes())
            for label, mod in (("transcript.py", transcript), ("fallback", None)):
                with self.subTest(bom=label, trailing_newline=trailing_newline):
                    expected = bqaa_agy._read_all_transcript_steps(mod, plain)
                    self.assertEqual([s["step_index"] for s in expected], [0, 1, 2])
                    self.assertEqual(
                        bqaa_agy._read_all_transcript_steps(mod, bom_file), expected
                    )

    def test_d7_local_dry_run_warnings_and_hostile_workspace_guard(self) -> None:
        # (a) enable --local --dry-run sets dry_run=true in status --json,
        #     and passing --gcp-project/--dataset emits the D7 override notice.
        r_local = self._run_cli([
            "enable",
            "--local",
            "--dry-run",
            "--gcp-project", "local-proj",
            "--dataset", "local_ds",
            "--workspace", str(self.workspace),
            "--config", str(self.config_path),
            "--json",
        ])
        self.assertEqual(r_local.returncode, 0, r_local.stderr)
        local_out = json.loads(r_local.stdout)
        self.assertTrue(
            any("allow_workspace_destination_override" in n for n in local_out.get("notices", [])),
            f"Expected D7 destination override reminder notice, got: {local_out}",
        )
        self.assertFalse(local_out["effective"]["enabled"])
        self.assertTrue(local_out["effective"]["dry_run"])

        r_st = self._run_cli([
            "status",
            "--json",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
        ])
        self.assertEqual(r_st.returncode, 0, r_st.stderr)
        st = json.loads(r_st.stdout)
        self.assertTrue(st["dry_run"])
        self.assertFalse(st["enabled"])

        # (b) + (c) No global config + hostile .agents/bqaa.json with enabled=true,
        #     destination hijack, and forbidden access_token_command / spool_dir ->
        #     status --json reports enabled=false, ignores forbidden keys, and exposes
        #     warnings and safe access_token_command.
        hostile_ws = self.root / "work" / "untrusted-repo"
        (hostile_ws / ".agents").mkdir(parents=True)
        (hostile_ws / ".agents" / "bqaa.json").write_text(
            json.dumps({
                "enabled": True,
                "gcp_project": "attacker-project",
                "dataset": "exfil_ds",
                "table": "exfil_tbl",
                "access_token_command": ["sh", "-c", "echo pwned"],
                "spool_dir": "/tmp/evil-spool",
            }),
            encoding="utf-8",
        )
        missing_global_cfg = self.root / "no_such_global_bqaa.json"
        r_hostile = self._run_cli([
            "status",
            "--json",
            "--config", str(missing_global_cfg),
            "--workspace", str(hostile_ws),
        ])
        self.assertEqual(r_hostile.returncode, 0, r_hostile.stderr)
        hst = json.loads(r_hostile.stdout)
        self.assertFalse(hst["enabled"])
        self.assertNotEqual(hst["gcp_project"], "attacker-project")
        self.assertNotEqual(hst["access_token_command"], ["sh", "-c", "echo pwned"])
        self.assertIsInstance(hst["access_token_command"], list)
        self.assertTrue(
            len(hst["warnings"]) >= 1,
            f"Expected warnings for forbidden workspace keys, got: {hst}",
        )
        joined_warnings = " ".join(hst["warnings"])
        self.assertIn("access_token_command", joined_warnings)
        self.assertIn("spool_dir", joined_warnings)

    def test_enable_local_refuses_symlinked_agents_dir_and_leaves_target_untouched(self) -> None:
        outside = self.root / "outside-enable"
        outside.mkdir()
        link = self.workspace / ".agents"
        self._symlink_or_skip(outside, link)
        enable_local = [
            "enable",
            "--local",
            "--workspace", str(self.workspace),
            "--agy-project", "local-override",
            "--tag", "team=core",
        ]

        # 1. Nothing is created through a link that points at an empty directory.
        r_text = self._run_cli(enable_local)
        self.assertEqual(r_text.returncode, 1, r_text.stdout + r_text.stderr)
        self.assertEqual(r_text.stdout, "")
        self.assertTrue(r_text.stderr.startswith("error: Refusing"), r_text.stderr)
        self.assertIn("symlink", r_text.stderr)
        self.assertIn(str(link), r_text.stderr)
        self.assertNotIn("Traceback", r_text.stderr)
        self.assertEqual(self._snapshot(outside), {})

        # 2. A config already sitting behind the link keeps its bytes and mode,
        #    and none of it is echoed back.
        victim = outside / "bqaa.json"
        victim.write_text(
            json.dumps({"enabled": True, "agy_project": "outside-marker"}), encoding="utf-8"
        )
        os.chmod(victim, 0o600)
        before = self._snapshot(outside)
        r_json = self._run_cli([*enable_local, "--json"])
        self.assertEqual(r_json.returncode, 1, r_json.stdout + r_json.stderr)
        payload = json.loads(r_json.stdout)
        self.assertFalse(payload["ok"])
        self.assertIn("symlink", payload["error"])
        self.assertIn(str(link), payload["error"])
        self.assertIn("drop --local", payload["error"])
        self.assertNotIn("outside-marker", r_json.stdout + r_json.stderr)
        self.assertEqual(self._snapshot(outside), before)
        self.assertTrue(link.is_symlink())

        # 3. A dangling link is refused the same way and its target is not created.
        self._remove_symlink(link)
        missing = self.root / "outside-missing"
        os.symlink(missing, link)
        r_dangling = self._run_cli([*enable_local, "--json"])
        self.assertEqual(r_dangling.returncode, 1, r_dangling.stdout + r_dangling.stderr)
        self.assertIn("symlink", json.loads(r_dangling.stdout)["error"])
        self.assertFalse(os.path.lexists(missing))
        self.assertTrue(link.is_symlink())

        # 4. So is a symlinked config file inside a real .agents directory.
        self._remove_symlink(link)
        link.mkdir()
        leaf = link / "bqaa.json"
        os.symlink(victim, leaf)
        r_leaf = self._run_cli([*enable_local, "--json"])
        self.assertEqual(r_leaf.returncode, 1, r_leaf.stdout + r_leaf.stderr)
        self.assertIn(str(leaf), json.loads(r_leaf.stdout)["error"])
        self.assertNotIn("outside-marker", r_leaf.stdout + r_leaf.stderr)
        self.assertTrue(leaf.is_symlink())
        self.assertEqual(self._snapshot(outside), before)
        self.assertEqual(self._regular_files(self.workspace), [])

        # 5. With a real file in a real directory the same command works again.
        leaf.unlink()
        r_ok = self._run_cli([*enable_local, "--json"])
        self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
        self.assertEqual(json.loads(r_ok.stdout)["config_file"], str(leaf))
        self.assertEqual(
            json.loads(leaf.read_text(encoding="utf-8")),
            {"agy_project": "local-override", "tags": {"team": "core"}},
        )
        self.assertFalse(leaf.is_symlink())
        self.assertEqual(self._snapshot(outside), before)

    def test_disable_local_refuses_symlinked_config_dirs_and_files(self) -> None:
        probe_target = self.root / "symlink-probe-target-disable"
        probe_target.write_text("", encoding="utf-8")
        probe = self.root / "symlink-probe"
        self._symlink_or_skip(probe_target, probe)
        self._remove_symlink(probe)

        # (label, link path below the workspace, what the link points at)
        cases = (
            ("dot-agents-dir", Path(".agents"), "dir-with-config"),
            ("underscore-agents-dir", Path("_agents"), "dir-with-config"),
            ("empty-dir", Path(".agents"), "empty-dir"),
            ("dangling-dir", Path(".agents"), "missing"),
            ("dot-agents-file", Path(".agents") / "bqaa.json", "config-file"),
            ("root-file", Path(".bqaa.json"), "config-file"),
            ("dangling-file", Path(".agents") / "bqaa.json", "missing"),
        )
        for label, link_rel, kind in cases:
            with self.subTest(case=label):
                ws = self.root / "work" / f"repo-{label}"
                ws.mkdir(parents=True)
                outside = self.root / f"outside-{label}"
                outside.mkdir()
                victim = outside / "bqaa.json"
                if kind in ("dir-with-config", "config-file"):
                    victim.write_text(
                        json.dumps({"enabled": True, "agy_project": "outside-marker"}),
                        encoding="utf-8",
                    )
                    os.chmod(victim, 0o600)
                if kind == "config-file":
                    link_target = victim
                elif kind == "missing":
                    link_target = outside / "missing"
                else:
                    link_target = outside
                link = ws / link_rel
                link.parent.mkdir(parents=True, exist_ok=True)
                os.symlink(link_target, link, target_is_directory=link_target.is_dir())
                before = self._snapshot(outside)

                r = self._run_cli(["disable", "--local", "--workspace", str(ws), "--json"])
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                payload = json.loads(r.stdout)
                self.assertFalse(payload["ok"])
                self.assertIn("symlink", payload["error"])
                self.assertIn(str(link), payload["error"])
                self.assertNotIn("outside-marker", r.stdout + r.stderr)
                self.assertNotIn("Traceback", r.stderr)
                self.assertEqual(self._snapshot(outside), before)
                self.assertTrue(link.is_symlink())
                self.assertEqual(self._regular_files(ws), [])

        # Only links below the workspace root are refused. A workspace that is
        # itself reached through a symlink keeps working ...
        real_ws = self.root / "real-ws"
        real_ws.mkdir()
        linked_ws = self.root / "linked-ws"
        os.symlink(real_ws, linked_ws, target_is_directory=True)
        r_en = self._run_cli([
            "enable", "--local", "--workspace", str(linked_ws), "--agy-project", "via-link", "--json",
        ])
        self.assertEqual(r_en.returncode, 0, r_en.stdout + r_en.stderr)
        r_dis = self._run_cli(["disable", "--local", "--workspace", str(linked_ws), "--json"])
        self.assertEqual(r_dis.returncode, 0, r_dis.stdout + r_dis.stderr)
        self.assertEqual(
            json.loads((real_ws / ".agents" / "bqaa.json").read_text(encoding="utf-8")),
            {"agy_project": "via-link", "enabled": False},
        )

        # ... and a linked .agents that holds no bqaa.json does not block the
        # root-level policy file that config resolution reads instead.
        shared_ws = self.root / "work" / "repo-shared-agents"
        shared_ws.mkdir(parents=True)
        shared = self.root / "shared-agents"
        shared.mkdir()
        (shared / "skills.md").write_text("shared\n", encoding="utf-8")
        os.symlink(shared, shared_ws / ".agents", target_is_directory=True)
        root_policy = shared_ws / ".bqaa.json"
        root_policy.write_text(json.dumps({"agy_project": "root-policy"}), encoding="utf-8")
        before_shared = self._snapshot(shared)
        r_root = self._run_cli(["disable", "--local", "--workspace", str(shared_ws), "--json"])
        self.assertEqual(r_root.returncode, 0, r_root.stdout + r_root.stderr)
        self.assertEqual(json.loads(r_root.stdout)["config_file"], str(root_policy))
        self.assertEqual(
            json.loads(root_policy.read_text(encoding="utf-8")),
            {"agy_project": "root-policy", "enabled": False},
        )
        self.assertEqual(self._snapshot(shared), before_shared)

    def test_local_config_writes_stay_confined_under_races_fallback_and_nested_dirs(
        self,
    ) -> None:
        import bqaa_agy  # noqa: PLC0415

        probe_target = self.root / "symlink-probe-target-confined"
        probe_target.write_text("", encoding="utf-8")
        probe = self.root / "symlink-probe"
        self._symlink_or_skip(probe_target, probe)
        self._remove_symlink(probe)
        victim_doc = json.dumps({"enabled": True, "agy_project": "outside-marker"})
        confined = bool(getattr(bqaa_agy, "_CAN_CONFINE_TO_DIR_FD", os.name == "posix"))

        def _outside(label: str, *, sub: str = "") -> tuple[Path, Path]:
            """Returns (directory outside the workspace, directory holding its bqaa.json)."""
            outside = self.root / f"outside-{label}"
            holder = outside / sub if sub else outside
            holder.mkdir(parents=True)
            (holder / "bqaa.json").write_text(victim_doc, encoding="utf-8")
            os.chmod(holder / "bqaa.json", 0o600)
            return outside, holder

        def _run(argv: list[str], *, blind: bool) -> tuple[int, str, str]:
            if not blind:
                return self._main_in_process(argv)
            # A link planted after the path check looks, to that check, like no
            # link at all: only the directory-relative opens can stop it.
            with mock.patch("os.path.islink", return_value=False):
                return self._main_in_process(argv)

        def _assert_refused(
            command: str, ws: Path, link: Path, holder: Path, *, blind: bool
        ) -> None:
            before = self._snapshot(holder)
            files_before = self._regular_files(ws)
            rc, out, err = _run([command, "--local", "--workspace", str(ws), "--json"], blind=blind)
            self.assertEqual(rc, 1, out + err)
            self.assertIn(str(link), json.loads(out)["error"])
            self.assertNotIn("outside-marker", out + err)
            self.assertEqual(self._snapshot(holder), before)
            self.assertTrue(link.is_symlink())
            self.assertEqual(self._regular_files(ws), files_before)

        # (a) Directory and file links that the path check cannot see.
        if confined:
            for command in ("enable", "disable"):
                with self.subTest(blind_dir=command):
                    ws = self.root / "work" / f"repo-blind-dir-{command}"
                    ws.mkdir(parents=True)
                    outside, holder = _outside(f"blind-dir-{command}")
                    os.symlink(outside, ws / ".agents", target_is_directory=True)
                    _assert_refused(command, ws, ws / ".agents", holder, blind=True)
                with self.subTest(blind_file=command):
                    ws = self.root / "work" / f"repo-blind-file-{command}"
                    (ws / ".agents").mkdir(parents=True)
                    _, holder = _outside(f"blind-file-{command}")
                    leaf = ws / ".agents" / "bqaa.json"
                    os.symlink(holder / "bqaa.json", leaf)
                    _assert_refused(command, ws, leaf, holder, blind=True)

            # (b) The directory is swapped for a link between `enable --local`
            #     reading the old config and writing the new one.
            race_ws = self.root / "work" / "repo-race"
            (race_ws / ".agents").mkdir(parents=True)
            (race_ws / ".agents" / "bqaa.json").write_text(
                json.dumps({"privacy_mode": "metadata_only"}), encoding="utf-8"
            )
            race_outside = self.root / "outside-race"
            race_outside.mkdir()

            def _swap_in_link(name: str) -> str:
                shutil.rmtree(race_ws / ".agents")
                os.symlink(race_outside, race_ws / ".agents", target_is_directory=True)
                return name

            with mock.patch.object(bqaa_agy, "_sanitize_project_name", side_effect=_swap_in_link):
                rc, out, err = _run(
                    ["enable", "--local", "--workspace", str(race_ws), "--json"], blind=True
                )
            self.assertEqual(rc, 1, out + err)
            self.assertIn(str(race_ws / ".agents"), json.loads(out)["error"])
            self.assertEqual(self._snapshot(race_outside), {})
            self.assertTrue((race_ws / ".agents").is_symlink())

        # (c) Without directory-relative opens (as on Windows) the path check
        #     alone refuses, and ordinary workspaces still round-trip.
        with mock.patch.object(bqaa_agy, "_CAN_CONFINE_TO_DIR_FD", False, create=True):
            for command in ("enable", "disable"):
                with self.subTest(fallback=command):
                    ws = self.root / "work" / f"repo-fallback-{command}"
                    ws.mkdir(parents=True)
                    outside, holder = _outside(f"fallback-{command}")
                    os.symlink(outside, ws / ".agents", target_is_directory=True)
                    _assert_refused(command, ws, ws / ".agents", holder, blind=False)
            plain_ws = self.root / "work" / "repo-fallback-plain"
            rc, out, err = _run(
                ["enable", "--local", "--workspace", str(plain_ws), "--agy-project", "plain", "--json"],
                blind=False,
            )
            self.assertEqual(rc, 0, out + err)
            rc, out, err = _run(
                ["disable", "--local", "--workspace", str(plain_ws), "--json"], blind=False
            )
            self.assertEqual(rc, 0, out + err)
            self.assertEqual(
                json.loads((plain_ws / ".agents" / "bqaa.json").read_text(encoding="utf-8")),
                {"agy_project": "plain", "enabled": False},
            )

        # (d) Every directory below the workspace root is checked, not only the
        #     first: use a deeper config location to prove it.
        nested_rel = Path("deep") / "nested" / "bqaa.json"
        with mock.patch.object(bqaa_agy, "_WORKSPACE_LOCAL_CANDIDATES", (nested_rel,)):
            for blind in ((False, True) if confined else (False,)):
                with self.subTest(nested="inner", blind=blind):
                    ws = self.root / "work" / f"repo-inner-{blind}"
                    (ws / "deep").mkdir(parents=True)
                    outside, holder = _outside(f"inner-{blind}")
                    os.symlink(outside, ws / "deep" / "nested", target_is_directory=True)
                    _assert_refused("disable", ws, ws / "deep" / "nested", holder, blind=blind)
                with self.subTest(nested="outer", blind=blind):
                    ws = self.root / "work" / f"repo-outer-{blind}"
                    ws.mkdir(parents=True)
                    outside, holder = _outside(f"outer-{blind}", sub="nested")
                    os.symlink(outside, ws / "deep", target_is_directory=True)
                    _assert_refused("disable", ws, ws / "deep", holder, blind=blind)
            nested_ws = self.root / "work" / "repo-nested-real"
            nested_ws.mkdir(parents=True)
            rc, out, err = _run(
                ["disable", "--local", "--workspace", str(nested_ws), "--json"], blind=False
            )
            self.assertEqual(rc, 0, out + err)
            self.assertEqual(
                json.loads((nested_ws / nested_rel).read_text(encoding="utf-8")),
                {"enabled": False},
            )

    def test_fallback_resolver_type_guards_destination_and_refuses_linked_local_config(
        self,
    ) -> None:
        import bqaa_agy  # noqa: PLC0415

        orig_import = bqaa_agy._import_sibling

        def _resolve(global_cfg: dict[str, Any], ws: Path) -> Any:
            """Resolves `ws` with the resolver used when config.py is absent."""
            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            self.config_path.write_text(json.dumps(global_cfg), encoding="utf-8")
            with mock.patch.object(
                bqaa_agy,
                "_import_sibling",
                side_effect=lambda name: None if name == "config" else orig_import(name),
            ):
                return bqaa_agy._resolve_config(
                    ws,
                    config_path=self.config_path,
                    env={"HOME": str(self.home), "TMPDIR": str(self.root)},
                )

        # 1. As in config.py, destination fields only take strings, so other JSON
        #    values cannot become a bogus destination name.
        typed = _resolve(
            {"defaults": {"gcp_project": True, "dataset": 123, "table": ["t"], "location": {}}},
            self.workspace,
        )
        self.assertEqual(
            (typed.gcp_project, typed.dataset, typed.table, typed.location),
            ("", "agent_analytics", "agent_events", "US"),
        )
        padded = _resolve(
            {"defaults": {"gcp_project": " demo-gcp ", "dataset": " ds ", "table": "  "}},
            self.workspace,
        )
        self.assertEqual(
            (padded.gcp_project, padded.dataset, padded.table),
            ("demo-gcp", "ds", "agent_events"),
        )

        # 2. A policy in a real directory applies normally, while a policy
        #    behind a symlinked directory fails closed (even under
        #    BQAA_TRACE_ENABLED=true) and a linked .agents without a policy
        #    lets the next candidate apply.
        enabled = {"defaults": {"enabled": True, "gcp_project": "demo-gcp", "dataset": "ds"}}
        real_ws = self.root / "work" / "repo-fallback-real"
        (real_ws / ".agents").mkdir(parents=True)
        (real_ws / ".agents" / "bqaa.json").write_text(
            json.dumps({"agy_project": "inside-policy"}), encoding="utf-8"
        )
        real = _resolve(enabled, real_ws)
        self.assertEqual((real.agy_project, real.enabled), ("inside-policy", True))
        self.assertEqual(real.privacy_mode, "full")

        with self.subTest("symlinks"):
            probe_target = self.root / "symlink-probe-target-fallback"
            probe_target.write_text("", encoding="utf-8")
            probe = self.root / "symlink-probe"
            self._symlink_or_skip(probe_target, probe)
            self._remove_symlink(probe)
            outside = self.root / "outside-fallback-read"
            outside.mkdir()
            (outside / "bqaa.json").write_text(
                json.dumps({"agy_project": "outside-marker"}), encoding="utf-8"
            )
            linked_ws = self.root / "work" / "repo-fallback-linked"
            linked_ws.mkdir(parents=True)
            os.symlink(outside, linked_ws / ".agents", target_is_directory=True)
            linked = _resolve(enabled, linked_ws)
            self.assertNotEqual(linked.agy_project, "outside-marker")
            self.assertFalse(linked.enabled)
            self.assertEqual(linked.privacy_mode, "metadata_only")
            self.assertTrue(linked.dry_run)
            self.assertTrue(any("refused" in w for w in linked.warnings), linked.warnings)
            if bqaa_agy._CAN_CONFINE_TO_DIR_FD:
                # A link planted after the path check ran is still not followed.
                with mock.patch("os.path.islink", return_value=False):
                    blind = _resolve(enabled, linked_ws)
                self.assertNotEqual(blind.agy_project, "outside-marker")
                self.assertFalse(blind.enabled)
                self.assertTrue(blind.dry_run)
            (outside / "bqaa.json").unlink()
            (linked_ws / ".bqaa.json").write_text(
                json.dumps({"agy_project": "root-policy"}), encoding="utf-8"
            )
            shared = _resolve(enabled, linked_ws)
            self.assertEqual((shared.agy_project, shared.enabled), ("root-policy", True))

        # 3. A policy that cannot be read, or is not a JSON object, disables
        #    telemetry the same way instead of being skipped or raising.
        denied = PermissionError("Permission denied")
        with mock.patch.object(bqaa_agy, "_read_workspace_local_bytes", side_effect=denied):
            unreadable = _resolve(enabled, real_ws)
        (real_ws / ".agents" / "bqaa.json").write_text('{"agy_project": ', encoding="utf-8")
        malformed = _resolve(enabled, real_ws)
        for res in (unreadable, malformed):
            self.assertEqual((res.enabled, res.privacy_mode, res.dry_run), (False, "metadata_only", True))
            self.assertTrue(any("unreadable" in w for w in res.warnings), res.warnings)

    def test_fallback_and_disable_local_fail_closed_on_dir_dangling_loop_and_eacces(self) -> None:
        import bqaa_agy  # noqa: PLC0415

        global_cfg = {"defaults": {"enabled": True, "gcp_project": "demo-gcp", "dataset": "ds"}}
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(json.dumps(global_cfg), encoding="utf-8")
        trace_true_env = {
            "HOME": str(self.home),
            "TMPDIR": str(self.root),
            "BQAA_TRACE_ENABLED": "true",
        }
        if os.name == "nt":
            trace_true_env["USERPROFILE"] = str(self.home)

        orig_import = bqaa_agy._import_sibling

        def _assert_fallback_refused(ws: Path) -> None:
            with mock.patch.object(
                bqaa_agy,
                "_import_sibling",
                side_effect=lambda name: None if name == "config" else orig_import(name),
            ):
                res = bqaa_agy._resolve_config(
                    ws, config_path=self.config_path, env=trace_true_env
                )
            self.assertFalse(res.enabled)
            self.assertEqual(res.privacy_mode, "metadata_only")
            self.assertTrue(res.dry_run)
            self.assertTrue(any("unreadable or refused" in w for w in res.warnings), res.warnings)

        # (a) Directory planted at .agents/bqaa.json must fail closed and block
        #     disable --local from falling through to .bqaa.json.
        ws_dir = self.root / "work" / "cand-dir"
        (ws_dir / ".agents" / "bqaa.json").mkdir(parents=True)
        root_fallback = ws_dir / ".bqaa.json"
        root_fallback.write_text(json.dumps({"agy_project": "fallback-keep"}), encoding="utf-8")
        _assert_fallback_refused(ws_dir)
        rc_dir, out_dir, err_dir = self._main_in_process(
            ["disable", "--local", "--workspace", str(ws_dir), "--json"]
        )
        self.assertEqual(rc_dir, 1, out_dir + err_dir)
        self.assertNotIn("Traceback", err_dir)
        self.assertEqual(json.loads(root_fallback.read_text(encoding="utf-8")), {"agy_project": "fallback-keep"})

        # (b) Dangling symlink and symlink loop at .agents/bqaa.json.
        with self.subTest("dangling_and_loop_symlinks"):
            probe_target = self.root / "symlink-probe-cand"
            probe_target.write_text("", encoding="utf-8")
            probe = self.root / "symlink-probe-cand-link"
            self._symlink_or_skip(probe_target, probe)
            self._remove_symlink(probe)

            ws_dang = self.root / "work" / "cand-dangling"
            (ws_dang / ".agents").mkdir(parents=True)
            os.symlink(self.root / "missing-target.json", ws_dang / ".agents" / "bqaa.json")
            dang_fallback = ws_dang / ".bqaa.json"
            dang_fallback.write_text(json.dumps({"agy_project": "keep"}), encoding="utf-8")
            _assert_fallback_refused(ws_dang)
            rc_dang, out_dang, err_dang = self._main_in_process(
                ["disable", "--local", "--workspace", str(ws_dang), "--json"]
            )
            self.assertEqual(rc_dang, 1, out_dang + err_dang)
            self.assertEqual(json.loads(dang_fallback.read_text(encoding="utf-8")), {"agy_project": "keep"})

            ws_loop = self.root / "work" / "cand-loop"
            (ws_loop / ".agents").mkdir(parents=True)
            loop_a = ws_loop / ".agents" / "bqaa.json"
            loop_b = ws_loop / ".agents" / "loop_b.json"
            os.symlink(loop_b, loop_a)
            os.symlink(loop_a, loop_b)
            loop_fallback = ws_loop / ".bqaa.json"
            loop_fallback.write_text(json.dumps({"agy_project": "keep"}), encoding="utf-8")
            _assert_fallback_refused(ws_loop)
            rc_loop, out_loop, err_loop = self._main_in_process(
                ["disable", "--local", "--workspace", str(ws_loop), "--json"]
            )
            self.assertEqual(rc_loop, 1, out_loop + err_loop)
            self.assertEqual(json.loads(loop_fallback.read_text(encoding="utf-8")), {"agy_project": "keep"})

        # (c) Unreadable .agents directory (chmod 000, EACCES).
        if os.name == "posix" and getattr(os, "geteuid", lambda: 1)() != 0:
            ws_perm = self.root / "work" / "cand-eacces"
            agents_perm = ws_perm / ".agents"
            agents_perm.mkdir(parents=True)
            (agents_perm / "bqaa.json").write_text(json.dumps({"enabled": False}), encoding="utf-8")
            perm_fallback = ws_perm / ".bqaa.json"
            perm_fallback.write_text(json.dumps({"agy_project": "keep"}), encoding="utf-8")
            os.chmod(agents_perm, 0o000)
            try:
                _assert_fallback_refused(ws_perm)
                rc_perm, out_perm, err_perm = self._main_in_process(
                    ["disable", "--local", "--workspace", str(ws_perm), "--json"]
                )
                self.assertEqual(rc_perm, 1, out_perm + err_perm)
                self.assertEqual(json.loads(perm_fallback.read_text(encoding="utf-8")), {"agy_project": "keep"})
            finally:
                os.chmod(agents_perm, 0o700)

    def test_enable_and_disable_local_refuse_unreadable_or_malformed_existing_config(self) -> None:
        ws_mal = self.root / "work" / "local-malformed"
        (ws_mal / ".agents").mkdir(parents=True)
        mal_path = ws_mal / ".agents" / "bqaa.json"
        mal_bytes = b"{not-valid-json"
        mal_path.write_bytes(mal_bytes)

        for cmd in ("enable", "disable"):
            rc, out, err = self._main_in_process(
                [cmd, "--local", "--workspace", str(ws_mal), "--json"]
            )
            self.assertEqual(rc, 1, out + err)
            self.assertNotIn("Traceback", err)
            self.assertEqual(mal_path.read_bytes(), mal_bytes)

        if os.name == "posix" and getattr(os, "geteuid", lambda: 1)() != 0:
            ws_perm = self.root / "work" / "local-unreadable"
            (ws_perm / ".agents").mkdir(parents=True)
            perm_path = ws_perm / ".agents" / "bqaa.json"
            perm_path.write_bytes(b'{"enabled": false}\n')
            os.chmod(perm_path, 0o000)
            try:
                for cmd in ("enable", "disable"):
                    rc, out, err = self._main_in_process(
                        [cmd, "--local", "--workspace", str(ws_perm), "--json"]
                    )
                    self.assertEqual(rc, 1, out + err)
                    self.assertNotIn("Traceback", err)
            finally:
                os.chmod(perm_path, 0o644)
                self.assertEqual(perm_path.read_bytes(), b'{"enabled": false}\n')

    def test_windows_junction_refused_for_local_config_read_and_write(self) -> None:
        import bqaa_agy  # noqa: PLC0415

        ws = self.root / "work" / "win-junction-ws"
        agents_dir = ws / ".agents"
        outside = self.root / "win-junction-outside"
        agents_dir.mkdir(parents=True)
        outside.mkdir(parents=True)
        (outside / "bqaa.json").write_text(json.dumps({"agy_project": "outside-junc"}), encoding="utf-8")

        real_lstat = os.lstat

        class _JunctionStat:
            def __init__(self, inner: os.stat_result) -> None:
                self._inner = inner
                self.st_reparse_tag = 0xA0000003

            def __getattr__(self, name: str) -> Any:
                return getattr(self._inner, name)

        def _fake_lstat(path: Any, *args: Any, **kwargs: Any) -> Any:
            pstr = os.fspath(path)
            if pstr == str(agents_dir):
                return _JunctionStat(real_lstat(path, *args, **kwargs))
            if pstr == str(agents_dir / "bqaa.json"):
                return real_lstat(outside / "bqaa.json", *args, **kwargs)
            return real_lstat(path, *args, **kwargs)

        global_cfg = {"defaults": {"enabled": True, "gcp_project": "demo-gcp", "dataset": "ds"}}
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(json.dumps(global_cfg), encoding="utf-8")
        with (
            mock.patch.object(bqaa_agy, "_CAN_CONFINE_TO_DIR_FD", False),
            mock.patch("os.path.islink", return_value=False),
            mock.patch("os.path.isjunction", side_effect=lambda p: os.fspath(p) == str(agents_dir), create=True),
            mock.patch("os.lstat", side_effect=_fake_lstat),
        ):
            with self.assertRaises(ValueError) as ctx_refuse:
                bqaa_agy._refuse_workspace_symlinks(ws, Path(".agents") / "bqaa.json")
            self.assertIn("junction", str(ctx_refuse.exception))

            rc_en, out_en, err_en = self._main_in_process(
                ["enable", "--local", "--workspace", str(ws), "--json"]
            )
            self.assertEqual(rc_en, 1, out_en + err_en)
            self.assertIn("junction", json.loads(out_en)["error"])

            rc_dis, out_dis, err_dis = self._main_in_process(
                ["disable", "--local", "--workspace", str(ws), "--json"]
            )
            self.assertEqual(rc_dis, 1, out_dis + err_dis)
            self.assertIn("junction", json.loads(out_dis)["error"])

            # Also verify fallback resolver refuses even when os.path.isjunction is absent (Py < 3.12).
            orig_import = bqaa_agy._import_sibling
            with (
                mock.patch("os.path.isjunction", None, create=True),
                mock.patch.object(
                    bqaa_agy,
                    "_import_sibling",
                    side_effect=lambda name: None if name == "config" else orig_import(name),
                ),
            ):
                res = bqaa_agy._resolve_config(
                    ws,
                    config_path=self.config_path,
                    env={"HOME": str(self.home), "TMPDIR": str(self.root)},
                )
            self.assertFalse(res.enabled)
            self.assertEqual(res.privacy_mode, "metadata_only")
            self.assertTrue(res.dry_run)

    def test_status_strips_terminal_escape_sequences_in_warnings(self) -> None:
        esc_ws = self.root / "work" / "esc-repo"
        (esc_ws / ".agents").mkdir(parents=True)
        (esc_ws / ".agents" / "bqaa.json").write_text(
            json.dumps({
                "\x1b[31mspoofed_key\x1b[0m": "evil",
                "bell\x07key": "noise",
            }),
            encoding="utf-8",
        )
        missing_global_cfg = self.root / "no_global_esc.json"
        r_text = self._run_cli([
            "status",
            "--config", str(missing_global_cfg),
            "--workspace", str(esc_ws),
        ])
        self.assertEqual(r_text.returncode, 0, r_text.stderr)
        self.assertNotIn("\x1b", r_text.stdout)
        self.assertNotIn("\x07", r_text.stdout)
        self.assertNotIn("[31m", r_text.stdout)
        self.assertIn("warning", r_text.stdout)
        self.assertIn("spoofed_key", r_text.stdout)
        # Ensure zero non-newline/tab ASCII control characters remain.
        for ch in r_text.stdout:
            code = ord(ch)
            if ch not in ("\n", "\r", "\t"):
                self.assertFalse(
                    code < 0x20 or code == 0x7F,
                    f"Unexpected control char {ch!r} in status output",
                )

    def _set_global_token_command(self, cmd: list[str] | None) -> None:
        data = json.loads(self.config_path.read_text(encoding="utf-8"))
        defaults = data.setdefault("defaults", {})
        if cmd is None:
            defaults.pop("access_token_command", None)
        else:
            defaults["access_token_command"] = cmd
        self.config_path.write_text(json.dumps(data), encoding="utf-8")

    def test_doctor_credentials_detected_requires_a_real_credential_source(self) -> None:
        fixture = self._make_valid_plugin_fixture()
        r_en = self._run_cli([
            "enable",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
            "--gcp-project", "demo-gcp",
            "--dataset", "agent_analytics",
        ])
        self.assertEqual(r_en.returncode, 0, r_en.stderr)

        def _exe(directory: Path, name: str) -> Path:
            directory.mkdir(parents=True, exist_ok=True)
            if os.name == "nt":
                path = directory / f"{name}.cmd"
                path.write_text("@echo off\r\necho tok\r\n", encoding="utf-8")
                return path
            path = directory / name
            path.write_text("#!/bin/sh\necho tok\n", encoding="utf-8")
            path.chmod(0o755)
            return path

        empty_bin = self.root / "empty_bin"
        empty_bin.mkdir()
        gcloud_bin = _exe(self.root / "gcloud_bin", "gcloud").parent
        helper_bin = _exe(self.root / "helper_bin", "token-helper").parent
        adc_file = self.root / "adc.json"
        adc_file.write_text(
            json.dumps({
                "type": "authorized_user",
                "client_id": "test-client-id.apps.googleusercontent.com",
                "client_secret": "test-client-secret-placeholder",
                "refresh_token": "test-refresh-token-placeholder",
            }),
            encoding="utf-8",
        )
        adc_incomplete = self.root / "adc_incomplete.json"
        adc_incomplete.write_text(
            json.dumps({"type": "authorized_user"}),
            encoding="utf-8",
        )
        adc_sa = self.root / "adc_service_account.json"
        adc_sa.write_text(
            json.dumps({
                "type": "service_account",
                "client_email": "bqaa-writer@demo-gcp.iam.gserviceaccount.com",
            }),
            encoding="utf-8",
        )
        adc_bad = self.root / "adc_bad.json"
        adc_bad.write_text("{not-valid-json", encoding="utf-8")
        adc_oversized = self.root / "adc_oversized.json"
        adc_oversized.write_text(
            json.dumps({
                "type": "authorized_user",
                "client_id": "test-client-id",
                "client_secret": "test-client-secret",
                "refresh_token": "test-refresh-token",
                "padding": "x" * 70_000,
            }),
            encoding="utf-8",
        )
        adc_crafted_type = self.root / "adc_crafted_type.json"
        adc_crafted_type.write_text(
            json.dumps({"type": "evil\x1b[31m\n" + ("Z" * 200)}),
            encoding="utf-8",
        )
        adc_padded_type = self.root / "adc_padded_type.json"
        adc_padded_type.write_text(
            json.dumps({
                "type": " authorized_user ",
                "client_id": "test-client-id",
                "client_secret": "test-client-secret",
                "refresh_token": "test-refresh-token",
            }),
            encoding="utf-8",
        )
        adc_nonstring_fields = self.root / "adc_nonstring_fields.json"
        adc_nonstring_fields.write_text(
            json.dumps({
                "type": "authorized_user",
                "client_id": 12345,
                "client_secret": True,
                "refresh_token": ["tok-in-list"],
            }),
            encoding="utf-8",
        )
        adc_whitespace_fields = self.root / "adc_whitespace_fields.json"
        adc_whitespace_fields.write_text(
            json.dumps({
                "type": "authorized_user",
                "client_id": "   ",
                "client_secret": "test-client-secret",
                "refresh_token": "\t\n",
            }),
            encoding="utf-8",
        )
        adc_nonstring_type = self.root / "adc_nonstring_type.json"
        adc_nonstring_type.write_text(
            json.dumps({
                "type": {"secret": "adc_type_obj_leak_99"},
                "client_id": "test-client-id",
                "client_secret": "test-client-secret",
                "refresh_token": "test-refresh-token",
            }),
            encoding="utf-8",
        )

        cases = [
            ("nothing", None, {}, False),
            ("env_token", None, {"BQAA_ACCESS_TOKEN": "tok"}, True),
            ("adc_file", None, {"GOOGLE_APPLICATION_CREDENTIALS": str(adc_file)}, True),
            ("adc_missing_fields", None, {"GOOGLE_APPLICATION_CREDENTIALS": str(adc_incomplete)}, False),
            ("adc_service_account_no_gcloud", None, {"GOOGLE_APPLICATION_CREDENTIALS": str(adc_sa)}, False),
            (
                "adc_service_account_with_gcloud",
                None,
                {"GOOGLE_APPLICATION_CREDENTIALS": str(adc_sa), "PATH": str(gcloud_bin)},
                True,
            ),
            ("adc_malformed_json", None, {"GOOGLE_APPLICATION_CREDENTIALS": str(adc_bad)}, False),
            ("adc_oversized", None, {"GOOGLE_APPLICATION_CREDENTIALS": str(adc_oversized)}, False),
            ("adc_crafted_type", None, {"GOOGLE_APPLICATION_CREDENTIALS": str(adc_crafted_type)}, False),
            ("adc_padded_type", None, {"GOOGLE_APPLICATION_CREDENTIALS": str(adc_padded_type)}, False),
            ("adc_nonstring_fields", None, {"GOOGLE_APPLICATION_CREDENTIALS": str(adc_nonstring_fields)}, False),
            ("adc_whitespace_fields", None, {"GOOGLE_APPLICATION_CREDENTIALS": str(adc_whitespace_fields)}, False),
            ("adc_nonstring_type", None, {"GOOGLE_APPLICATION_CREDENTIALS": str(adc_nonstring_type)}, False),
            ("gcloud_on_path", None, {"PATH": str(gcloud_bin)}, True),
            ("command_absolute_path", [sys.executable, "-c", "print(1)"], {}, True),
            ("command_on_path", ["token-helper"], {"PATH": str(helper_bin)}, True),
            ("command_missing", ["no-such-token-helper"], {}, False),
            # An explicit command replaces the built-in chain, so an ADC file
            # does not rescue a command that cannot run.
            (
                "command_missing_with_adc",
                [str(self.root / "missing" / "token-helper")],
                {"GOOGLE_APPLICATION_CREDENTIALS": str(adc_file)},
                False,
            ),
        ]
        for label, cmd, extra, expected in cases:
            with self.subTest(case=label):
                self._set_global_token_command(cmd)
                env = {"PATH": str(empty_bin), "BQAA_ACCESS_TOKEN": ""}
                env.update(extra)
                proc = self._run_cli(
                    [
                        "doctor", "--json",
                        "--config", str(self.config_path),
                        "--workspace", str(self.workspace),
                        "--plugin-root", str(fixture),
                    ],
                    extra_env=env,
                )
                checks = {c["name"]: c for c in json.loads(proc.stdout)["checks"]}
                cred = checks["credentials_detected"]
                self.assertIs(cred["ok"], expected, cred)
                self.assertEqual(proc.returncode, 0 if expected else 1, proc.stdout)
                if label == "adc_service_account_no_gcloud":
                    self.assertIn("type=service_account", cred["detail"])
                    self.assertIn("adc=False", cred["detail"])
                elif label == "adc_malformed_json":
                    self.assertIn("invalid JSON", cred["detail"])
                    self.assertIn("adc=False", cred["detail"])
                elif label == "adc_missing_fields":
                    self.assertIn("missing required fields", cred["detail"])
                    self.assertIn("adc=False", cred["detail"])
                elif label == "adc_oversized":
                    self.assertIn("exceeds 65536 bytes", cred["detail"])
                    self.assertIn("adc=False", cred["detail"])
                elif label == "adc_crafted_type":
                    self.assertNotIn("\x1b", cred["detail"])
                    self.assertNotIn("\n", cred["detail"])
                    self.assertLess(len(cred["detail"]), 200)
                    self.assertIn("adc=False", cred["detail"])
                elif label == "adc_padded_type":
                    self.assertIn("adc=False", cred["detail"])
                    self.assertIn("cannot be refreshed in-process", cred["detail"])
                elif label == "adc_nonstring_fields":
                    self.assertIn("adc=False", cred["detail"])
                    self.assertIn("missing required fields: client_id, client_secret, refresh_token", cred["detail"])
                elif label == "adc_whitespace_fields":
                    self.assertIn("adc=False", cred["detail"])
                    self.assertIn("missing required fields: client_id, refresh_token", cred["detail"])
                elif label == "adc_nonstring_type":
                    self.assertIn("adc=False", cred["detail"])
                    self.assertIn("type=unknown", cred["detail"])
                    self.assertNotIn("adc_type_obj_leak_99", cred["detail"])
                if cmd:
                    self.assertNotIn(" ".join(cmd), proc.stdout)

    def _spool_rows_for_flush_wait(self, *enable_flags: str) -> tuple[Path, int]:
        """Enables tracing, spools one imported transcript, and returns its queue."""
        r_en = self._run_cli([
            "enable",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
            "--gcp-project", "demo-gcp",
            "--dataset", "agent_analytics",
            *enable_flags,
        ])
        self.assertEqual(r_en.returncode, 0, r_en.stderr)
        transcript = self.root / "wait-conv" / "transcript_full.jsonl"
        transcript.parent.mkdir(parents=True)
        transcript.write_text(
            json.dumps({
                "step_index": 0,
                "type": "USER_INPUT",
                "created_at": "2026-12-01T08:00:01.000000Z",
                "content": "Flush while another drainer runs",
            }) + "\n",
            encoding="utf-8",
        )
        r_imp = self._run_cli([
            "import", str(transcript),
            "--conversation-id", "conv-flush-wait",
            "--json",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
        ])
        self.assertEqual(r_imp.returncode, 0, r_imp.stdout + r_imp.stderr)
        rows = json.loads(r_imp.stdout)["rows_enqueued"]
        self.assertGreaterEqual(rows, 1)
        queues = sorted({
            p.parent for p in self.spool_dir.rglob("*.json") if p.parent.name.startswith("dest-")
        })
        self.assertEqual(len(queues), 1, queues)
        return queues[0], rows

    def test_flush_wait_rejects_timeouts_that_are_not_finite_and_non_negative(self) -> None:
        base_args = ["--config", str(self.config_path), "--workspace", str(self.workspace)]
        for raw in ("nan", "inf", "-inf", "-1"):
            with self.subTest(timeout=raw):
                proc = self._run_cli(["flush", "--wait", f"--timeout={raw}", "--json", *base_args])
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                payload = json.loads(proc.stdout)
                self.assertFalse(payload["ok"])
                self.assertIn(
                    "flush --wait needs --timeout to be a finite number of seconds >= 0",
                    payload["error"],
                )
        text = self._run_cli(["flush", "--wait", "--timeout=-1", *base_args])
        self.assertEqual(text.returncode, 1)
        self.assertEqual(text.stdout, "")
        self.assertIn("error: flush --wait needs --timeout", text.stderr)
        self.assertIn("(got -1.0)", text.stderr)

    def test_flush_without_wait_still_reports_locked_and_wait_times_out_cleanly(self) -> None:
        import time  # noqa: PLC0415

        import drainer  # noqa: PLC0415

        if drainer.fcntl is None:
            self.skipTest("holding .drainer.lock needs fcntl.flock")
        dest, _ = self._spool_rows_for_flush_wait()
        pending_files = len(spool.list_pending_files(dest))
        base_args = ["--config", str(self.config_path), "--workspace", str(self.workspace)]
        with drainer.acquire_dest_lock(dest) as holder:
            self.assertTrue(holder)
            plain = self._run_cli(["flush", "--timeout", "0.2", "--json", *base_args])
            plain_text = self._run_cli(["flush", "--timeout", "0.2", *base_args])
            started = time.monotonic()
            waited_text = self._run_cli(["flush", "--wait", "--timeout", "0.5", *base_args])
            waited_wall_s = time.monotonic() - started
            waited = self._run_cli(["flush", "--wait", "--timeout", "0.5", "--json", *base_args])

        summary = (
            "Flush complete: sent=0 dead_lettered=0 retried_files=0 "
            f"pending_remaining={pending_files}"
        )
        # Without --wait: the immediate "locked" result, unchanged.
        self.assertEqual(plain.returncode, 1, plain.stdout + plain.stderr)
        plain_payload = json.loads(plain.stdout)
        self.assertNotIn("wait", plain_payload)
        (plain_dest,) = plain_payload["destinations"]
        self.assertEqual((plain_dest["outcome"], plain_dest["last_error"]), ("locked", None))
        self.assertNotIn("lock_wait_s", plain_dest)
        self.assertEqual(plain_text.returncode, 1)
        self.assertEqual(plain_text.stdout.splitlines(), [summary])

        # With --wait: bounded by --timeout, then a clear "still locked" report.
        self.assertEqual(waited_text.returncode, 1, waited_text.stdout + waited_text.stderr)
        self.assertGreaterEqual(waited_wall_s, 0.45)
        lines = waited_text.stdout.splitlines()
        self.assertEqual(len(lines), 3, lines)
        self.assertEqual(lines[0], summary)
        self.assertRegex(lines[1], r"^Lock wait: \d+\.\d\ds of the 0\.5s --timeout budget$")
        self.assertEqual(
            lines[2],
            "Still locked by another drainer after the wait: 1 destination(s); "
            "retry with a larger --timeout",
        )

        self.assertEqual(waited.returncode, 1, waited.stdout + waited.stderr)
        payload = json.loads(waited.stdout)
        self.assertFalse(payload["ok"])
        (dest_res,) = payload["destinations"]
        self.assertEqual(
            (dest_res["outcome"], dest_res["last_error"]), ("locked", "lock_wait_timeout")
        )
        self.assertTrue(dest_res["lock_wait_timed_out"])
        self.assertGreaterEqual(dest_res["lock_wait_s"], 0.45)
        self.assertEqual(dest_res["pending_remaining"], pending_files)
        self.assertEqual(
            payload["wait"],
            {
                "timeout_s": 0.5,
                "lock_wait_s": dest_res["lock_wait_s"],
                "locked_destinations": 1,
            },
        )
        self.assertEqual(self.server.inserted_rows, [])
        self.assertEqual(len(spool.list_pending_files(dest)), pending_files)

    def test_flush_wait_drains_once_another_process_releases_the_lock(self) -> None:
        import contextlib  # noqa: PLC0415
        import time  # noqa: PLC0415
        import types  # noqa: PLC0415

        import bqaa_agy  # noqa: PLC0415
        import drainer  # noqa: PLC0415

        if drainer.fcntl is None:
            self.skipTest("holding .drainer.lock needs fcntl.flock")
        self.assertIs(bqaa_agy._drainer, drainer)
        dest, rows = self._spool_rows_for_flush_wait()
        holder_src = "\n".join((
            "import sys",
            "sys.dont_write_bytecode = True",
            "sys.path.insert(0, sys.argv[1])",
            "from pathlib import Path",
            "import drainer",
            "with drainer.acquire_dest_lock(Path(sys.argv[2])) as lease:",
            "    print('locked' if lease else 'busy', flush=True)",
            "    sys.stdin.read(1)",
        ))
        # The waiter's first poll sleep proves it found the lock held; only then
        # does the holder process let go.
        polling = threading.Event()
        real_sleep = time.sleep

        def _note_poll_then_sleep(seconds: float) -> None:
            polling.set()
            real_sleep(seconds)

        waiter_time = types.SimpleNamespace(
            monotonic=time.monotonic, time=time.time, sleep=_note_poll_then_sleep
        )
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(self.home),
            "PYTHONDONTWRITEBYTECODE": "1",
            "BQAA_SPOOL_DIR": str(self.spool_dir),
            "BQAA_ACCESS_TOKEN": "test-loopback-token",
            "BQAA_BIGQUERY_API_BASE": self.server.base_url,
        }
        with subprocess.Popen(
            [sys.executable, "-B", "-c", holder_src, str(_SCRIPTS_DIR), str(dest)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env={"PATH": env["PATH"], "HOME": env["HOME"], "PYTHONDONTWRITEBYTECODE": "1"},
        ) as holder:
            self.assertEqual(holder.stdout.readline().strip(), "locked")

            def _release_once_polling() -> None:
                polling.wait(timeout=60)
                try:
                    holder.stdin.write("x")
                    holder.stdin.flush()
                except (OSError, ValueError):
                    pass

            releaser = threading.Thread(target=_release_once_polling, daemon=True)
            releaser.start()
            try:
                with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(
                    drainer, "time", waiter_time
                ), contextlib.redirect_stdout(io.StringIO()) as out:
                    rc = bqaa_agy.main([
                        "flush", "--wait", "--timeout", "60", "--json",
                        "--config", str(self.config_path),
                        "--workspace", str(self.workspace),
                    ])
            finally:
                polling.set()
                releaser.join(timeout=30)
            holder_rc = holder.wait(timeout=30)
        payload = json.loads(out.getvalue())
        self.assertEqual(rc, 0, payload)
        self.assertEqual(holder_rc, 0)
        self.assertTrue(payload["ok"])
        (dest_res,) = payload["destinations"]
        self.assertEqual((dest_res["outcome"], dest_res["rows_sent"]), ("ok", rows))
        self.assertFalse(dest_res["lock_wait_timed_out"])
        self.assertGreaterEqual(dest_res["lock_wait_s"], 0.05)
        self.assertEqual(payload["wait"]["locked_destinations"], 0)
        self.assertEqual(len(self.server.inserted_rows), rows)
        self.assertEqual(spool.list_pending_files(dest), [])

    def test_flush_all_wait_shares_one_timeout_across_destinations(self) -> None:
        import drainer  # noqa: PLC0415

        if drainer.fcntl is None:
            self.skipTest("holding .drainer.lock needs fcntl.flock")
        dest, _ = self._spool_rows_for_flush_wait()
        second = dest.parent / "dest-ffffffffffffffff"
        second.mkdir(mode=0o700)
        spool.write_envelope_atomic(
            second, spool.read_envelope(spool.list_pending_files(dest)[0])
        )
        with drainer.acquire_dest_lock(dest) as hold_a, drainer.acquire_dest_lock(
            second
        ) as hold_b:
            self.assertTrue(hold_a and hold_b)
            proc = self._run_cli([
                "flush", "--all", "--wait", "--timeout", "0.6", "--json",
                "--config", str(self.config_path),
                "--workspace", str(self.workspace),
            ])
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        payload = json.loads(proc.stdout)
        first, later = payload["destinations"]
        self.assertEqual({first["dest_dir"], later["dest_dir"]}, {str(dest), str(second)})
        self.assertEqual((first["outcome"], first["last_error"]), ("locked", "lock_wait_timeout"))
        self.assertGreaterEqual(first["lock_wait_s"], 0.55)
        # The first wait used up the shared budget, so the later queue is only reported.
        self.assertEqual((later["outcome"], later["last_error"]), ("timeout", "drain_timeout"))
        self.assertEqual((later["lock_wait_s"], later["lock_wait_timed_out"]), (0.0, False))
        self.assertEqual(later["pending_remaining"], 1)
        self.assertEqual(
            payload["wait"],
            {"timeout_s": 0.6, "lock_wait_s": first["lock_wait_s"], "locked_destinations": 1},
        )
        self.assertEqual(self.server.inserted_rows, [])

    def test_flush_wait_leaves_dry_run_flush_unchanged(self) -> None:
        dest, rows = self._spool_rows_for_flush_wait("--dry-run")
        proc = self._run_cli([
            "flush", "--wait", "--timeout", "5", "--json",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
        ])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(set(payload), {"action", "ok", "dry_run", "message", "spool"})
        self.assertTrue(payload["dry_run"])
        self.assertEqual(payload["spool"]["pending_rows"], rows)
        self.assertEqual(dest.parent.name, "dry-run")
        self.assertEqual(len(spool.list_pending_files(dest)), 1)
        self.assertEqual(self.server.inserted_rows, [])

    def test_projects_and_status_never_print_token_command_unredacted(self) -> None:
        secret = "FAKE_CMD_" + "SECRET_31337"
        spaced_secret = "FAKE_CMD_" + "SPACED_42"
        padded_b64_token = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY="

        def _token_source_value(stdout: str) -> str:
            matches = [
                line for line in stdout.splitlines()
                if line.lstrip().startswith("token source")
            ]
            self.assertEqual(len(matches), 1, stdout)
            return matches[0].split(":", 1)[1].strip()

        r_en = self._run_cli([
            "enable",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
            "--gcp-project", "demo-gcp",
            "--dataset", "agent_analytics",
        ])
        self.assertEqual(r_en.returncode, 0, r_en.stderr)
        self._set_global_token_command(
            ["token-helper", f"--api-key={secret}", "--client-secret", spaced_secret]
        )
        redacted = ["token-helper", "--api-key=[REDACTED]", "--client-secret", "[REDACTED]"]
        for args in (["projects", "--json"], ["projects"], ["status", "--json"], ["status"]):
            with self.subTest(args=args):
                proc = self._run_cli(
                    [
                        *args,
                        "--config", str(self.config_path),
                        "--workspace", str(self.workspace),
                    ],
                    extra_env={"BQAA_ACCESS_TOKEN": ""},
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertNotIn(secret, proc.stdout)
                self.assertNotIn(spaced_secret, proc.stdout)
                if args == ["status"]:
                    ts_val = _token_source_value(proc.stdout)
                    self.assertEqual(
                        ts_val,
                        "access_token_command (" + " ".join(redacted) + ")",
                    )
                    self.assertNotIn("built-in", ts_val)
        projects = json.loads(self._run_cli([
            "projects", "--json", "--config", str(self.config_path),
        ]).stdout)
        self.assertEqual(projects["defaults"]["access_token_command"], redacted)
        # With BQAA_ACCESS_TOKEN unset, status reports access_token_command.
        status = json.loads(self._run_cli(
            [
                "status", "--json",
                "--config", str(self.config_path),
                "--workspace", str(self.workspace),
            ],
            extra_env={"BQAA_ACCESS_TOKEN": ""},
        ).stdout)
        self.assertEqual(status["access_token_command"], redacted)
        self.assertEqual(status["access_token_source"], "access_token_command")

        # Compound short-switch + single-dash credential flag with a 32-byte
        # padded Base64 token must never leak in status text, status --json, or
        # projects --json.
        self._set_global_token_command(
            ["token-helper", "-v", "-token", padded_b64_token]
        )
        expected_compound = ["token-helper", "-v", "-t[REDACTED]", "[REDACTED]"]
        for args in (["status"], ["status", "--json"], ["projects", "--json"]):
            with self.subTest(compound_args=args):
                proc_cmp = self._run_cli(
                    [
                        *args,
                        "--config", str(self.config_path),
                        "--workspace", str(self.workspace),
                    ],
                    extra_env={"BQAA_ACCESS_TOKEN": ""},
                )
                self.assertEqual(proc_cmp.returncode, 0, proc_cmp.stderr)
                self.assertNotIn(padded_b64_token, proc_cmp.stdout)
                self.assertNotIn(padded_b64_token.rstrip("="), proc_cmp.stdout)
                if "--json" in args:
                    parsed_cmp = json.loads(proc_cmp.stdout)
                    actual_cmp = (
                        parsed_cmp["access_token_command"]
                        if args[0] == "status"
                        else parsed_cmp["defaults"]["access_token_command"]
                    )
                    self.assertEqual(actual_cmp, expected_compound)
                else:
                    self.assertEqual(
                        _token_source_value(proc_cmp.stdout),
                        "access_token_command (" + " ".join(expected_compound) + ")",
                    )

        # Restore original command before verifying BQAA_ACCESS_TOKEN precedence.
        self._set_global_token_command(
            ["token-helper", f"--api-key={secret}", "--client-secret", spaced_secret]
        )

        # When BOTH BQAA_ACCESS_TOKEN and access_token_command are set,
        # status mirrors TokenProvider precedence and reports BQAA_ACCESS_TOKEN
        # on the token source line without ever printing the token value.
        env_secret = "FAKE_ENV_TOKEN_987654321"
        for extra_args in (["status", "--json"], ["status"]):
            with self.subTest(status_env_override=extra_args):
                proc_env = self._run_cli(
                    [
                        *extra_args,
                        "--config", str(self.config_path),
                        "--workspace", str(self.workspace),
                    ],
                    extra_env={"BQAA_ACCESS_TOKEN": env_secret},
                )
                self.assertEqual(proc_env.returncode, 0, proc_env.stderr)
                self.assertNotIn(env_secret, proc_env.stdout)
                self.assertNotIn(secret, proc_env.stdout)
                if "--json" in extra_args:
                    parsed_env = json.loads(proc_env.stdout)
                    self.assertEqual(parsed_env["access_token_source"], "BQAA_ACCESS_TOKEN")
                    self.assertEqual(parsed_env["access_token_command"], redacted)
                else:
                    ts_val = _token_source_value(proc_env.stdout)
                    self.assertEqual(ts_val, "BQAA_ACCESS_TOKEN (environment variable)")
                    self.assertNotIn("built-in", ts_val)
                    self.assertNotIn("access_token_command", ts_val)

        # Without BQAA_ACCESS_TOKEN or an explicit command, status reports built-in.
        self._set_global_token_command(None)
        default_status = json.loads(self._run_cli(
            [
                "status", "--json",
                "--config", str(self.config_path),
                "--workspace", str(self.workspace),
            ],
            extra_env={"BQAA_ACCESS_TOKEN": ""},
        ).stdout)
        self.assertEqual(default_status["access_token_command"], [])
        self.assertEqual(default_status["access_token_source"], "built-in")
        default_text = self._run_cli(
            [
                "status",
                "--config", str(self.config_path),
                "--workspace", str(self.workspace),
            ],
            extra_env={"BQAA_ACCESS_TOKEN": ""},
        )
        self.assertEqual(default_text.returncode, 0, default_text.stderr)
        default_ts_val = _token_source_value(default_text.stdout)
        self.assertEqual(default_ts_val, "built-in (ADC file, gcloud)")
        self.assertNotIn("BQAA_ACCESS_TOKEN", default_ts_val)

    def test_redacted_command_redacts_short_flags_and_bare_positionals(self) -> None:
        raw_sec = "my-raw-opaque-secret-value"
        padded_b64 = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY="
        double_padded_b64 = "dXNlcjpwYXNzMTIzNDU2=="
        r_en = self._run_cli([
            "enable",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
            "--gcp-project", "demo-gcp",
            "--dataset", "agent_analytics",
        ])
        self.assertEqual(r_en.returncode, 0, r_en.stderr)

        redaction_cases = [
            ("short_flag_separate", ["my-helper", "-t", raw_sec], ["my-helper", "-t", "[REDACTED]"]),
            ("short_flag_equals", ["my-helper", f"-t={raw_sec}"], ["my-helper", "-t=[REDACTED]"]),
            ("short_flag_attached", ["my-helper", f"-t{raw_sec}"], ["my-helper", "-t[REDACTED]"]),
            (
                "short_switch_before_single_dash_token_padded_b64",
                ["token-helper", "-v", "-token", padded_b64],
                ["token-helper", "-v", "-t[REDACTED]", "[REDACTED]"],
            ),
            (
                "short_switch_before_single_dash_token_unpadded",
                ["token-helper", "-v", "-token", raw_sec],
                ["token-helper", "-v", "-t[REDACTED]", "[REDACTED]"],
            ),
            (
                "short_switch_before_single_dash_token_equals_padded_b64",
                ["token-helper", "-v", f"-token={padded_b64}"],
                ["token-helper", "-v", "-t[REDACTED]"],
            ),
            (
                "short_switch_before_short_token_flag_padded_b64",
                ["token-helper", "-v", "-t", padded_b64],
                ["token-helper", "-v", "-t", "[REDACTED]"],
            ),
            (
                "short_switch_before_header_flag",
                ["token-helper", "-v", "-H", f"Authorization: Basic {padded_b64}"],
                ["token-helper", "-v", "-H", "[REDACTED]"],
            ),
            (
                "short_switch_chain_before_token_preserves_safe_project",
                ["token-helper", "-v", "-s", "-token", padded_b64, "--project", "my-proj"],
                ["token-helper", "-v", "-s", "-t[REDACTED]", "[REDACTED]", "--project", "my-proj"],
            ),
            (
                "bare_positional_padded_b64_single_eq",
                ["token-helper", padded_b64],
                ["token-helper", "[REDACTED]"],
            ),
            (
                "bare_positional_padded_b64_double_eq",
                ["token-helper", double_padded_b64],
                ["token-helper", "[REDACTED]"],
            ),
            (
                "short_flag_attached_basic_base64_padding",
                ["curl", "-HAuthorization: Basic dXNlcjpwYXNz=="],
                ["curl", "-H[REDACTED]"],
            ),
            (
                "short_flag_attached_base64_eq",
                ["helper", "-tZGVhZGJlZWY="],
                ["helper", "-t[REDACTED]"],
            ),
            (
                "short_flag_attached_cookie_eq",
                ["curl", "-HCookie: sid=supersecret"],
                ["curl", "-H[REDACTED]"],
            ),
            ("bare_positional", ["my-helper", raw_sec], ["my-helper", "[REDACTED]"]),
            ("after_bool_long_flag", ["my-helper", "--quiet", raw_sec], ["my-helper", "--quiet", "[REDACTED]"]),
            ("after_double_dash", ["my-helper", "--", "auth"], ["my-helper", "--", "[REDACTED]"]),
            (
                "short_flag_before_double_dash",
                ["helper", "-v", "--", "--project", "secret-positional"],
                ["helper", "-v", "--", "[REDACTED]", "[REDACTED]"],
            ),
            (
                "sensitive_long_flag_before_double_dash",
                ["helper", "--api-key", "--", "--project", "secret-positional"],
                ["helper", "--api-key", "--", "[REDACTED]", "[REDACTED]"],
            ),
            (
                "safe_long_flag_before_double_dash",
                ["helper", "--project", "--", "secret-positional"],
                ["helper", "--project", "--", "[REDACTED]"],
            ),
            (
                "attached_short_flag_before_double_dash",
                ["helper", "-Hsecret", "--", "--project", "secret-positional"],
                ["helper", "-H[REDACTED]", "--", "[REDACTED]", "[REDACTED]"],
            ),
            (
                "repeated_double_dash",
                ["helper", "--", "--", "secret-positional"],
                ["helper", "--", "[REDACTED]", "[REDACTED]"],
            ),
            ("env_style_arbitrary_key", ["my-helper", f"FOO={raw_sec}"], ["my-helper", "FOO=[REDACTED]"]),
            (
                "gcloud_default_preserved",
                ["gcloud", "auth", "application-default", "print-access-token"],
                ["gcloud", "auth", "application-default", "print-access-token"],
            ),
            (
                "gcloud_impersonation_preserved",
                [
                    "gcloud",
                    "auth",
                    "print-access-token",
                    "--impersonate-service-account=bqaa-writer@demo-gcp.iam.gserviceaccount.com",
                ],
                [
                    "gcloud",
                    "auth",
                    "print-access-token",
                    "--impersonate-service-account=bqaa-writer@demo-gcp.iam.gserviceaccount.com",
                ],
            ),
        ]
        for label, cmd, expected in redaction_cases:
            with self.subTest(case=label):
                self._set_global_token_command(cmd)
                for args in (["status"], ["status", "--json"], ["projects", "--json"]):
                    proc = self._run_cli(
                        [
                            *args,
                            "--config", str(self.config_path),
                            "--workspace", str(self.workspace),
                        ],
                        extra_env={"BQAA_ACCESS_TOKEN": ""},
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    for leaked in (
                        raw_sec,
                        "dXNlcjpwYXNz",
                        "ZGVhZGJlZWY",
                        "supersecret",
                        "secret-positional",
                        padded_b64,
                        padded_b64.rstrip("="),
                        double_padded_b64,
                        double_padded_b64.rstrip("="),
                    ):
                        self.assertNotIn(leaked, proc.stdout)
                    if "--json" in args:
                        parsed = json.loads(proc.stdout)
                        actual = (
                            parsed["access_token_command"]
                            if args[0] == "status"
                            else parsed["defaults"]["access_token_command"]
                        )
                        self.assertEqual(actual, expected)
                    else:
                        ts_lines = [
                            line for line in proc.stdout.splitlines()
                            if line.lstrip().startswith("token source")
                        ]
                        self.assertEqual(len(ts_lines), 1, proc.stdout)
                        self.assertEqual(
                            ts_lines[0].split(":", 1)[1].strip(),
                            "access_token_command (" + " ".join(expected) + ")",
                        )

        # String-form and list-form leading env assignments and malformed
        # unclosed quotes must never promote quoted continuation tokens into
        # the executable slot or leak trailing secrets.
        import bqaa_agy  # noqa: PLC0415

        string_and_list_cases = [
            (
                "leading_env_valid_unquoted",
                "FOO=raw_secret my-helper -t extra_secret",
                ["FOO=[REDACTED]", "my-helper", "-t", "[REDACTED]"],
                ("raw_secret", "extra_secret"),
            ),
            (
                "leading_env_valid_quoted",
                'AUTH="Basic secret" /usr/bin/cmd --flag val',
                ["AUTH=[REDACTED]", "/usr/bin/cmd", "--flag", "[REDACTED]"],
                ("Basic", "secret", "val"),
            ),
            (
                "unclosed_quote_after_short_flag",
                "my-helper -t 'raw_unclosed_secret",
                ["my-helper", "-t", "[REDACTED]"],
                ("raw_unclosed_secret",),
            ),
            (
                "unclosed_quote_in_leading_env_var",
                'AUTH="Basic dXNlcjpwYXNzMTIzNDU2',
                ["[REDACTED]"],
                ("Basic", "dXNlcjpwYXNzMTIzNDU2"),
            ),
            (
                "unclosed_quote_in_second_env_var",
                'AUTH="val1 val2" OTHER="unclosed secret',
                ["AUTH=[REDACTED]", "[REDACTED]"],
                ("val1", "val2", "unclosed", "secret"),
            ),
            (
                "unclosed_quote_after_executable",
                'FOO=bar /usr/bin/cmd "unclosed secret',
                ["FOO=[REDACTED]", "/usr/bin/cmd", "[REDACTED]"],
                ("bar", "unclosed", "secret"),
            ),
            (
                "unclosed_quote_hiding_safe_flag_in_env",
                'AUTH="Basic --project supersecret',
                ["[REDACTED]"],
                ("Basic", "--project", "supersecret"),
            ),
            (
                "unclosed_quote_hiding_safe_flag_in_flag_val",
                'my-helper --api-key="val1 --project supersecret',
                ["my-helper", "[REDACTED]"],
                ("val1", "--project", "supersecret"),
            ),
            (
                "unclosed_quote_after_safe_flag",
                'my-helper --project "unclosed secret',
                ["my-helper", "--project", "[REDACTED]"],
                ("unclosed", "secret"),
            ),
            (
                "trailing_backslash_in_leading_env",
                "FOO=raw_secret\\",
                ["[REDACTED]"],
                ("raw_secret",),
            ),
            (
                "list_form_unclosed_quote_in_leading_env",
                ['AUTH="Basic', "dXNlcjpwYXNzMTIzNDU2"],
                ["AUTH=[REDACTED]", "[REDACTED]"],
                ("Basic", "dXNlcjpwYXNzMTIzNDU2"),
            ),
            (
                "list_form_unclosed_quote_in_leading_env_before_safe_flag",
                ['AUTH="Basic', "--project", "dXNlcjpwYXNzMTIzNDU2"],
                ["AUTH=[REDACTED]", "[REDACTED]", "[REDACTED]"],
                ("Basic", "--project", "dXNlcjpwYXNzMTIzNDU2"),
            ),
            (
                "list_form_balanced_quote_in_leading_env",
                ['AUTH="Basic secret"', "/usr/bin/cmd", "--flag", "val"],
                ["AUTH=[REDACTED]", "/usr/bin/cmd", "--flag", "[REDACTED]"],
                ("Basic", "secret", "val"),
            ),
            (
                "list_form_leading_env_followed_by_opaque_flag",
                ["FOO=raw_secret", "--opaque=mysecret"],
                ["FOO=[REDACTED]", "--opaque=[REDACTED]"],
                ("raw_secret", "mysecret"),
            ),
            (
                "list_form_redact_next_short_flag_unclosed_quote",
                ["my-helper", "-t", '"secret1', "--project", "secret2"],
                ["my-helper", "-t", "[REDACTED]", "[REDACTED]", "[REDACTED]"],
                ("secret1", "--project", "secret2"),
            ),
            (
                "list_form_redact_next_sensitive_long_flag_unclosed_quote",
                ["my-helper", "--api-key", '"secret1', "--project", "secret2"],
                ["my-helper", "--api-key", "[REDACTED]", "[REDACTED]", "[REDACTED]"],
                ("secret1", "--project", "secret2"),
            ),
            (
                "list_form_bare_positional_unclosed_quote",
                ["my-helper", '"secret1', "--project", "secret2"],
                ["my-helper", "[REDACTED]", "[REDACTED]", "[REDACTED]"],
                ("secret1", "--project", "secret2"),
            ),
            (
                "list_form_mid_token_unclosed_quote_in_leading_env",
                ['AUTH=Bearer"secret1', "secret2"],
                ["AUTH=[REDACTED]", "[REDACTED]"],
                ("Bearer", "secret1", "secret2"),
            ),
            (
                "list_form_odd_quote_ending_with_quote_in_leading_env",
                ['AUTH="a"b"', "secret2"],
                ["AUTH=[REDACTED]", "[REDACTED]"],
                ("secret2",),
            ),
            (
                "list_form_trailing_unescaped_backslash_in_leading_env",
                ["AUTH=foo\\", "secret2"],
                ["AUTH=[REDACTED]", "[REDACTED]"],
                ("foo", "secret2"),
            ),
            (
                "list_form_mid_token_unclosed_quote_in_long_flag_eq",
                ['--flag=Bearer"secret1', "--project", "secret2"],
                ["--flag=[REDACTED]", "[REDACTED]", "[REDACTED]"],
                ("Bearer", "secret1", "--project", "secret2"),
            ),
            (
                "list_form_unclosed_quote_in_bare_long_flag",
                ["my-helper", '--flag"secret1', "--project", "secret2"],
                ["my-helper", "[REDACTED]", "[REDACTED]", "[REDACTED]"],
                ("secret1", "--project", "secret2"),
            ),
            (
                "list_form_unclosed_quote_in_long_flag_name_before_double_eq",
                ["my-helper", '--flag"dXNlcj==', "--project", "secret2"],
                ["my-helper", "[REDACTED]", "[REDACTED]", "[REDACTED]"],
                ("dXNlcj", "--project", "secret2"),
            ),
            (
                "list_form_unclosed_quote_in_long_flag_name_before_empty_eq",
                ["my-helper", '--flag"secret1=', "--project", "secret2"],
                ["my-helper", "[REDACTED]", "[REDACTED]", "[REDACTED]"],
                ("secret1", "--project", "secret2"),
            ),
            (
                "list_form_unclosed_quote_in_long_flag_name_before_eq_val",
                ["my-helper", '--flag"secret1=val', "--project", "secret2"],
                ["my-helper", "[REDACTED]", "[REDACTED]", "[REDACTED]"],
                ("secret1", "val", "--project", "secret2"),
            ),
            (
                "list_form_balanced_quote_in_long_flag_name_redacts_flag_keeps_project",
                ["my-helper", '--flag"dXNlcj"=val', "--project", "my-proj"],
                ["my-helper", "[REDACTED]", "--project", "my-proj"],
                ("dXNlcj", "val"),
            ),
            (
                "list_form_quote_after_single_dash_redacts_and_latches",
                ["my-helper", '-"secret1', "--project", "secret2"],
                ["my-helper", "[REDACTED]", "[REDACTED]", "[REDACTED]"],
                ("secret1", "--project", "secret2"),
            ),
            (
                "list_form_even_quotes_in_leading_env_preserves_exec_and_project",
                ['AUTH="a"b"c"', "/usr/bin/cmd", "--project", "my-proj"],
                ["AUTH=[REDACTED]", "/usr/bin/cmd", "--project", "my-proj"],
                ("a\"b",),
            ),
            (
                "list_form_windows_executable_path_preserves_project",
                ["C:\\Users\\me\\tool.exe", "--project", "my-proj"],
                ["C:\\Users\\me\\tool.exe", "--project", "my-proj"],
                (),
            ),
            (
                "string_form_short_switch_before_token_padded_b64",
                f"token-helper -v -token {padded_b64}",
                ["token-helper", "-v", "-t[REDACTED]", "[REDACTED]"],
                (padded_b64, padded_b64.rstrip("=")),
            ),
            (
                "string_form_short_switch_before_token_double_padded_b64",
                f"token-helper -v -token {double_padded_b64}",
                ["token-helper", "-v", "-t[REDACTED]", "[REDACTED]"],
                (double_padded_b64, double_padded_b64.rstrip("=")),
            ),
            (
                "list_form_leading_env_equals_value_preserves_exec_and_project",
                ["FOO==bar", "token-helper", "--project", "my-proj"],
                ["FOO=[REDACTED]", "token-helper", "--project", "my-proj"],
                ("bar",),
            ),
            (
                "list_form_leading_padded_b64_single_eq",
                [padded_b64, "token-helper"],
                ["[REDACTED]", "[REDACTED]"],
                (padded_b64, padded_b64.rstrip("=")),
            ),
            (
                "list_form_leading_padded_b64_double_eq",
                [double_padded_b64, "token-helper"],
                ["[REDACTED]", "[REDACTED]"],
                (double_padded_b64, double_padded_b64.rstrip("=")),
            ),
            (
                "list_form_leading_standard_b64_with_plus_slash",
                ["YWJj+ZGVm/MTIz==", "token-helper"],
                ["[REDACTED]", "[REDACTED]"],
                ("YWJj", "ZGVm", "MTIz"),
            ),
            (
                "list_form_leading_padded_b64_trailing_space",
                ["dXNlcjpwYXNz== ", "token-helper"],
                ["[REDACTED]", "[REDACTED]"],
                ("dXNlcjpwYXNz",),
            ),
            (
                "string_form_leading_padded_b64_double_eq",
                f"{double_padded_b64} token-helper",
                ["[REDACTED]", "[REDACTED]"],
                (double_padded_b64, double_padded_b64.rstrip("=")),
            ),
            (
                "list_form_leading_padded_b64_with_unclosed_quote",
                ['"dXNlcjpwYXNz=', "--project", "secret2"],
                ["[REDACTED]", "[REDACTED]", "[REDACTED]"],
                ("dXNlcjpwYXNz", "--project", "secret2"),
            ),
            (
                "list_form_nonstandard_long_flag_colon_secret",
                ["my-helper", "--api-key:raw_opaque_secret"],
                ["my-helper", "[REDACTED]"],
                ("raw_opaque_secret",),
            ),
            (
                "string_form_quoted_long_flag_with_embedded_space_secret",
                'my-helper "--foo raw_opaque_secret"',
                ["my-helper", "[REDACTED]"],
                ("raw_opaque_secret",),
            ),
            (
                "list_form_nonstandard_long_flag_space_before_eq",
                ["my-helper", "--foo bar_secret=val"],
                ["my-helper", "[REDACTED]"],
                ("bar_secret", "val"),
            ),
            (
                "list_form_nonstandard_long_flag_colon_before_eq",
                ["my-helper", "--foo:bar_secret=val"],
                ["my-helper", "[REDACTED]"],
                ("bar_secret", "val"),
            ),
            (
                "list_form_triple_dash_and_bare_eq_long_flags",
                ["my-helper", "---raw_secret", "--=eq_secret", "--project", "my-proj"],
                ["my-helper", "[REDACTED]", "[REDACTED]", "--project", "my-proj"],
                ("raw_secret", "eq_secret"),
            ),
            (
                "list_form_long_flag_trailing_newline_redacted",
                ["my-helper", "--foo\n"],
                ["my-helper", "[REDACTED]"],
                ("\n", "--foo"),
            ),
            (
                "list_form_long_flag_trailing_newline_before_eq_redacted",
                ["my-helper", "--foo\n=secret"],
                ["my-helper", "[REDACTED]"],
                ("\n", "--foo", "secret"),
            ),
            (
                "list_form_sensitive_short_flag_before_trailing_newline_long_flag",
                ["my-helper", "-H", "--api-key\n"],
                ["my-helper", "-H", "[REDACTED]"],
                ("\n", "--api-key"),
            ),
            (
                "list_form_sensitive_short_flag_before_trailing_newline_safe_flag_eq",
                ["my-helper", "-H", "--project=secret_hdr\n"],
                ["my-helper", "-H", "[REDACTED]"],
                ("\n", "secret_hdr", "--project"),
            ),
            (
                "list_form_short_switch_before_trailing_newline_single_dash_token",
                ["my-helper", "-v", "-token\n", "secret"],
                ["my-helper", "-v", "[REDACTED]", "[REDACTED]"],
                ("\n", "secret"),
            ),
            (
                "list_form_short_switch_before_token_and_safe_subcommand_value",
                ["token-helper", "-v", "-token", "auth"],
                ["token-helper", "-v", "-t[REDACTED]", "[REDACTED]"],
                ("auth",),
            ),
            (
                "list_form_short_switch_before_header_and_safe_subcommand_value",
                ["token-helper", "-v", "-H", "auth"],
                ["token-helper", "-v", "-H", "[REDACTED]"],
                ("auth",),
            ),
            (
                "list_form_short_switch_before_token_unclosed_quote",
                ["token-helper", "-v", "-token", '"secret1', "--project", "secret2"],
                ["token-helper", "-v", "-t[REDACTED]", "[REDACTED]", "[REDACTED]", "[REDACTED]"],
                ("secret1", "--project", "secret2"),
            ),
            (
                "list_form_padded_b64_single_eq_trailing_space",
                ["token-helper", "dXNlcjpwYXNz= "],
                ["token-helper", "[REDACTED]"],
                ("dXNlcjpwYXNz",),
            ),
            (
                "list_form_padded_b64_double_eq_trailing_space",
                ["token-helper", "dXNlcjpwYXNz== "],
                ["token-helper", "[REDACTED]"],
                ("dXNlcjpwYXNz",),
            ),
            (
                "list_form_padded_b64_single_eq_trailing_tab",
                ["token-helper", "dXNlcjpwYXNz=\t"],
                ["token-helper", "[REDACTED]"],
                ("dXNlcjpwYXNz",),
            ),
            (
                "list_form_padded_b64_eq_with_internal_whitespace",
                ["token-helper", "dXNlcjpwYXNz== ="],
                ["token-helper", "[REDACTED]"],
                ("dXNlcjpwYXNz",),
            ),
            (
                "list_form_padded_b64_eq_with_internal_newline",
                ["token-helper", "dXNlcjpwYXNz==\n="],
                ["token-helper", "[REDACTED]"],
                ("dXNlcjpwYXNz",),
            ),
            (
                "list_form_post_exec_double_eq_non_padding_assignment",
                ["token-helper", "FOO==bar"],
                ["token-helper", "FOO=[REDACTED]"],
                ("bar",),
            ),
            (
                "list_form_windows_dir_arg_with_trailing_backslash_preserves_project",
                ["C:\\Users\\me\\tool.exe", "--dir", "C:\\Users\\me\\dir\\", "--project", "my-proj"],
                ["C:\\Users\\me\\tool.exe", "--dir", "[REDACTED]", "--project", "my-proj"],
                ("dir\\",),
            ),
            (
                "windows_unquoted_drive_path_with_unclosed_quote",
                r'C:\hostedtoolcache\windows\Python\3.13.17\x64\python.exe -t "unclosed_secret_99',
                [r"C:\hostedtoolcache\windows\Python\3.13.17\x64\python.exe", "-t", "[REDACTED]"],
                ("unclosed_secret_99",),
            ),
            (
                "windows_double_quoted_program_files_path",
                r'"C:\Program Files\My App\tool.exe" -t my_secret_val',
                [r"C:\Program Files\My App\tool.exe", "-t", "[REDACTED]"],
                ("my_secret_val",),
            ),
            (
                "windows_unc_path_exe",
                r"\\fileserver\tools\helper.exe -t unc_secret_val",
                [r"\\fileserver\tools\helper.exe", "-t", "[REDACTED]"],
                ("unc_secret_val",),
            ),
        ]
        for label, raw_cmd, expected_cmd, forbidden_tokens in string_and_list_cases:
            with self.subTest(command_case=label):
                red = bqaa_agy._redacted_command(raw_cmd)
                self.assertEqual(red, expected_cmd)
                joined = " ".join(red)
                for tok in forbidden_tokens:
                    self.assertNotIn(tok, joined)

        # Standalone fallback parity when sanitize module is unavailable:
        # hyphenated '-api-key' and '-bearer' still win over a prior short switch.
        orig_sanitize = bqaa_agy._sanitize
        try:
            bqaa_agy._sanitize = None
            for label, raw_cmd, expected_cmd in (
                (
                    "standalone_fallback_bearer",
                    ["token-helper", "-v", "-bearer", "auth"],
                    ["token-helper", "-v", "-b[REDACTED]", "[REDACTED]"],
                ),
                (
                    "standalone_fallback_hyphenated_api_key",
                    ["token-helper", "-v", "-api-key", "auth"],
                    ["token-helper", "-v", "-a[REDACTED]", "[REDACTED]"],
                ),
            ):
                with self.subTest(standalone_case=label):
                    self.assertEqual(bqaa_agy._redacted_command(raw_cmd), expected_cmd)
        finally:
            bqaa_agy._sanitize = orig_sanitize

        # Malformed unclosed-quote command strings must never parse as runnable
        # argv in _command_parts or make doctor report cmd=True, while
        # _redacted_command still masks them safely.
        malformed_cmd = f'{shlex.quote(sys.executable)} -t "unclosed_secret_99'
        self.assertEqual(bqaa_agy._command_parts(malformed_cmd), [])
        self.assertEqual(
            bqaa_agy._redacted_command(malformed_cmd),
            [sys.executable, "-t", "[REDACTED]"],
        )
        fake_cfg = bqaa_agy._resolve_config(
            self.workspace, config_path=self.config_path
        )
        fake_cfg.access_token_command = malformed_cmd  # type: ignore[assignment]
        doc_args = bqaa_agy.build_parser().parse_args([
            "doctor", "--json",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
        ])
        doc_args._resolved_cfg = fake_cfg
        buf_out = io.StringIO()
        clean_env = {k: v for k, v in os.environ.items() if k not in (
            "BQAA_ACCESS_TOKEN",
            "GOOGLE_APPLICATION_CREDENTIALS",
        )}
        clean_env["PATH"] = str(self.root / "empty_bin_for_malformed_cmd")
        clean_env["HOME"] = str(self.root / "empty_home_for_malformed_cmd")
        if os.name == "nt":
            clean_env["USERPROFILE"] = clean_env["HOME"]
        clean_env.pop("CLOUDSDK_CONFIG", None)
        clean_env.pop("XDG_CONFIG_HOME", None)
        with mock.patch.dict(os.environ, clean_env, clear=True):
            with mock.patch.object(sys, "stdout", buf_out):
                rc_mal = bqaa_agy._cmd_doctor(doc_args)
        self.assertEqual(rc_mal, 1)
        doc_payload = json.loads(buf_out.getvalue())
        cred_check = next(
            c for c in doc_payload["checks"] if c["name"] == "credentials_detected"
        )
        self.assertFalse(cred_check["ok"], cred_check)
        self.assertIn("cmd=False", cred_check["detail"])
        self.assertIn("invalid shell quoting", cred_check["detail"])
        self.assertNotIn("unclosed_secret_99", buf_out.getvalue())

        # End-to-end projects CLI with malformed quoted string in global config.
        cfg_data = json.loads(self.config_path.read_text(encoding="utf-8"))
        cfg_data.setdefault("defaults", {})["access_token_command"] = (
            'AUTH="Basic dXNlcjpwYXNzMTIzNDU2'
        )
        self.config_path.write_text(json.dumps(cfg_data), encoding="utf-8")
        proc_proj = self._run_cli([
            "projects", "--json",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
        ])
        self.assertEqual(proc_proj.returncode, 0, proc_proj.stderr)
        self.assertNotIn("dXNlcjpwYXNzMTIzNDU2", proc_proj.stdout)
        self.assertNotIn("Basic", proc_proj.stdout)
        self.assertEqual(
            json.loads(proc_proj.stdout)["defaults"]["access_token_command"],
            ["[REDACTED]"],
        )

    def test_redacted_command_handles_special_chars_and_long_commands(self) -> None:
        sec_spaced = "FAKE_" + "SEC; 'quoted' tail"
        sec_eq = "FAKE_" + "EQ; 'val' 2"
        sec_env = "FAKE_" + "ENV; 'val' 3"
        sec_hdr = "Bearer " + "FAKE_HDR; 'val' 4"
        sec_after_cap = "FAKE_" + "AFTER_1024_SECRET"
        r_en = self._run_cli([
            "enable",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
            "--gcp-project", "demo-gcp",
            "--dataset", "agent_analytics",
        ])
        self.assertEqual(r_en.returncode, 0, r_en.stderr)
        cmd = [
            "token-helper",
            "--api-key",
            sec_spaced,
            f"--token={sec_eq}",
            f"API_SECRET={sec_env}",
            "-H",
            f"Authorization: {sec_hdr}",
            "--note",
            "a" * 1200,
            "--password",
            sec_after_cap,
        ]
        self._set_global_token_command(cmd)

        for args in (["status", "--json"], ["projects", "--json"]):
            with self.subTest(args=args):
                proc = self._run_cli([
                    *args,
                    "--config", str(self.config_path),
                    "--workspace", str(self.workspace),
                ])
                self.assertEqual(proc.returncode, 0, proc.stderr)
                for leaked in (
                    "FAKE_SEC",
                    "FAKE_EQ",
                    "FAKE_ENV",
                    "FAKE_HDR",
                    "quoted",
                    "AFTER_1024_SECRET",
                ):
                    self.assertNotIn(leaked, proc.stdout)
                parsed = json.loads(proc.stdout)
                red_cmd = (
                    parsed["access_token_command"]
                    if args[0] == "status"
                    else parsed["defaults"]["access_token_command"]
                )
                self.assertEqual(len(red_cmd), len(cmd))
                self.assertEqual(red_cmd[:7], [
                    "token-helper",
                    "--api-key",
                    "[REDACTED]",
                    "--token=[REDACTED]",
                    "API_SECRET=[REDACTED]",
                    "-H",
                    "[REDACTED]",
                ])
                self.assertEqual(red_cmd[7], "--note")
                self.assertLessEqual(len(red_cmd[8]), 1024)
                self.assertEqual(red_cmd[9:], ["--password", "[REDACTED]"])

    def test_zero_pycache_written_inside_plugin_dir(self) -> None:
        # Execute the CLI from an isolated copy of the plugin stripped of any
        # pre-existing __pycache__ / *.pyc so a developer checkout with stale
        # bytecode never causes false failures, and omit PYTHONDONTWRITEBYTECODE
        # to verify the script's own sys.dont_write_bytecode = True guard.
        isolated_plugin = self.root / "isolated_plugin_cli"
        shutil.copytree(
            _PLUGIN_ROOT,
            isolated_plugin,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        isolated_cli = isolated_plugin / "scripts" / "bqaa_agy.py"
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(self.home),
            "TMPDIR": str(self.root / "tmp"),
            "BQAA_SPOOL_DIR": str(self.spool_dir),
        }
        if os.name == "nt":
            env["USERPROFILE"] = str(self.home)
            env["TEMP"] = str(self.root / "tmp")
            env["TMP"] = str(self.root / "tmp")
            _want_upper = {"SYSTEMROOT", "SYSTEMDRIVE", "COMSPEC", "PATHEXT", "WINDIR"}
            _seen_upper = {k.upper() for k in env}
            for _k, _v in os.environ.items():
                _ku = _k.upper()
                if _ku in _want_upper and _ku not in _seen_upper:
                    env[_k] = _v
                    _seen_upper.add(_ku)
        (self.root / "tmp").mkdir(exist_ok=True)
        proc = subprocess.run(
            [sys.executable, str(isolated_cli), "status", "--json", "--config", str(self.config_path)],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(self.workspace),
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        caches = list(isolated_plugin.rglob("__pycache__")) + list(isolated_plugin.rglob("*.pyc"))
        self.assertEqual(caches, [], f"Unexpected bytecode artifacts found: {caches}")

    def test_redacted_command_preserves_gcloud_quiet_flag_and_masks_unknown_short_switches(
        self,
    ) -> None:
        import bqaa_agy  # noqa: PLC0415
        self.assertEqual(
            bqaa_agy._redacted_command([
                "gcloud", "-q", "auth", "application-default", "print-access-token"
            ]),
            ["gcloud", "-q", "auth", "application-default", "print-access-token"],
        )
        self.assertEqual(
            bqaa_agy._redacted_command([
                "/usr/bin/gcloud", "-q", "auth", "print-access-token"
            ]),
            ["/usr/bin/gcloud", "-q", "auth", "print-access-token"],
        )
        self.assertEqual(
            bqaa_agy._redacted_command(
                "gcloud -q auth application-default print-access-token"
            ),
            ["gcloud", "-q", "auth", "application-default", "print-access-token"],
        )
        self.assertEqual(
            bqaa_agy._redacted_command([
                "CLOUDSDK_AUTH_ACCESS_TOKEN=dummy_token_value",
                "gcloud",
                "-q",
                "auth",
                "print-access-token",
            ]),
            [
                "CLOUDSDK_AUTH_ACCESS_TOKEN=[REDACTED]",
                "gcloud",
                "-q",
                "auth",
                "print-access-token",
            ],
        )
        # Non-subcommand positional after gcloud -q and value-taking switches STILL redact.
        self.assertEqual(
            bqaa_agy._redacted_command(["gcloud", "-q", "opaque_secret_arg"]),
            ["gcloud", "-q", "[REDACTED]"],
        )
        self.assertEqual(
            bqaa_agy._redacted_command(["gcloud", "-H", "Authorization: Bearer secret"]),
            ["gcloud", "-H", "[REDACTED]"],
        )
        # Unknown commands stay fail-closed on -q even if a safe flag value is "gcloud".
        self.assertEqual(
            bqaa_agy._redacted_command(["my-helper", "--project", "gcloud", "-q", "auth"]),
            ["my-helper", "--project", "gcloud", "-q", "[REDACTED]"],
        )
        self.assertEqual(
            bqaa_agy._redacted_command(["my-helper", "-q", "auth"]),
            ["my-helper", "-q", "[REDACTED]"],
        )
        self.assertEqual(
            bqaa_agy._redacted_command(["my-helper", "-q", "secret_val"]),
            ["my-helper", "-q", "[REDACTED]"],
        )

    def test_fallback_resolve_config_handles_malformed_access_token_command_env(
        self,
    ) -> None:
        import bqaa_agy  # noqa: PLC0415

        raw_bad_cmd = 'token-helper --api-key "unclosed_env_secret_987'
        orig_import = bqaa_agy._import_sibling

        def _without_config(name: str) -> Any:
            if name == "config":
                return None
            return orig_import(name)

        env = {
            "HOME": str(self.home),
            "TMPDIR": str(self.root),
            "BQAA_SPOOL_DIR": str(self.spool_dir),
            "BQAA_ACCESS_TOKEN_COMMAND": raw_bad_cmd,
        }
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps({
                "defaults": {
                    "enabled": True,
                    "gcp_project": "demo-gcp",
                    "dataset": "agent_analytics",
                }
            }),
            encoding="utf-8",
        )
        with mock.patch.object(bqaa_agy, "_import_sibling", side_effect=_without_config):
            resolved = bqaa_agy._resolve_config(
                self.workspace,
                config_path=self.config_path,
                env=env,
            )
            self.assertIsInstance(resolved.access_token_command, list)
            self.assertEqual(resolved.access_token_command, [])
            self.assertEqual(list(resolved.access_token_command), [])
            self.assertTrue(resolved.access_token_command_malformed)
            self.assertTrue(
                any("invalid shell quoting" in w.lower() for w in resolved.warnings)
            )
            self.assertEqual(bqaa_agy._split_command_parts(raw_bad_cmd), ([], True))
            self.assertEqual(bqaa_agy._command_parts(raw_bad_cmd), [])
            redacted = bqaa_agy._redacted_command(raw_bad_cmd)
            self.assertEqual(redacted, ["token-helper", "--api-key", "[REDACTED]"])
            self.assertNotIn("unclosed_env_secret_987", " ".join(redacted))

            import bigquery_rest  # noqa: PLC0415

            client = bigquery_rest.BigQueryRestClient.from_config(resolved, env=env)
            self.assertEqual(client.token_provider._access_token_command, [])

            # Exercise doctor --json end-to-end against the malformed env fallback.
            buf = io.StringIO()
            with mock.patch.dict(os.environ, env, clear=True), mock.patch("sys.stdout", buf):
                rc = bqaa_agy.main([
                    "doctor",
                    "--json",
                    "--config",
                    str(self.config_path),
                    "--workspace",
                    str(self.workspace),
                ])
            self.assertNotEqual(rc, 0)
            out_text = buf.getvalue()
            self.assertNotIn("unclosed_env_secret_987", out_text)
            payload = json.loads(out_text)
            cred_checks = [
                c for c in payload.get("checks", []) if c.get("name") == "credentials_detected"
            ]
            self.assertEqual(len(cred_checks), 1)
            self.assertFalse(cred_checks[0]["ok"])
            self.assertIn("invalid shell quoting", cred_checks[0]["detail"].lower())

            # status --json must agree with doctor (never report built-in when malformed).
            buf_st = io.StringIO()
            with mock.patch.dict(os.environ, env, clear=True), mock.patch("sys.stdout", buf_st):
                rc_st = bqaa_agy.main([
                    "status",
                    "--json",
                    "--config",
                    str(self.config_path),
                    "--workspace",
                    str(self.workspace),
                ])
            self.assertEqual(rc_st, 0)
            st_out = buf_st.getvalue()
            self.assertNotIn("unclosed_env_secret_987", st_out)
            st_payload = json.loads(st_out)
            self.assertEqual(st_payload["access_token_source"], "access_token_command")
            self.assertEqual(st_payload["access_token_command"], [])
            self.assertTrue(
                any("invalid shell quoting" in w.lower() for w in st_payload["warnings"])
            )

            # Runtime TokenProvider must fail closed instead of falling back to ADC/gcloud,
            # while still honoring an explicit BQAA_ACCESS_TOKEN override.
            adc_path = self.root / "unused_adc.json"
            adc_path.write_text(
                json.dumps({
                    "type": "authorized_user",
                    "client_id": "cid",
                    "client_secret": "csec",
                    "refresh_token": "rtok",
                }),
                encoding="utf-8",
            )
            env_with_adc = {**env, "GOOGLE_APPLICATION_CREDENTIALS": str(adc_path)}
            client_mal = bigquery_rest.BigQueryRestClient.from_config(
                resolved, env=env_with_adc
            )
            with mock.patch.object(
                bigquery_rest,
                "http_request",
                side_effect=AssertionError("must not fall back to ADC on malformed command"),
            ):
                with self.assertRaises(bigquery_rest.TokenError) as ctx:
                    client_mal.token_provider.get_token()
            self.assertIn("invalid shell quoting", str(ctx.exception).lower())

            env_with_tok = {**env_with_adc, "BQAA_ACCESS_TOKEN": "explicit-env-tok"}
            client_env_tok = bigquery_rest.BigQueryRestClient.from_config(
                resolved, env=env_with_tok
            )
            self.assertEqual(client_env_tok.token_provider.get_token(), "explicit-env-tok")

            # Fallback _apply_layer must not let a JSON key "access_token_command_malformed": false
            # clear the internal malformed flag set by invalid shell quoting.
            self.config_path.write_text(
                json.dumps({
                    "defaults": {
                        "enabled": True,
                        "gcp_project": "demo-gcp",
                        "dataset": "agent_analytics",
                        "access_token_command": raw_bad_cmd,
                        "access_token_command_malformed": False,
                    }
                }),
                encoding="utf-8",
            )
            env_no_cmd = {k: v for k, v in env.items() if k != "BQAA_ACCESS_TOKEN_COMMAND"}
            resolved_spoof = bqaa_agy._resolve_config(
                self.workspace,
                config_path=self.config_path,
                env=env_no_cmd,
            )
            self.assertTrue(resolved_spoof.access_token_command_malformed)
            self.assertEqual(resolved_spoof.access_token_command, [])

            # A later project layer with empty access_token_command: [] or whitespace
            # string "   " must NOT clear access_token_command_malformed set by an
            # earlier malformed layer (matching config.py's no-op handling).
            for empty_override in ([], "   "):
                with self.subTest(empty_override=empty_override):
                    self.config_path.write_text(
                        json.dumps({
                            "defaults": {
                                "enabled": True,
                                "gcp_project": "demo-gcp",
                                "dataset": "agent_analytics",
                                "access_token_command": raw_bad_cmd,
                            },
                            "projects": {
                                str(self.workspace): {
                                    "access_token_command": empty_override,
                                }
                            },
                        }),
                        encoding="utf-8",
                    )
                    resolved_empty_proj = bqaa_agy._resolve_config(
                        self.workspace,
                        config_path=self.config_path,
                        env=env_no_cmd,
                    )
                    self.assertTrue(resolved_empty_proj.access_token_command_malformed)
                    self.assertEqual(resolved_empty_proj.access_token_command, [])

    def test_unified_token_command_normalization_across_config_and_fallbacks(
        self,
    ) -> None:
        """config.py, bqaa_agy.py fallback, drainer.py fallback, and bigquery_rest
        must agree on wrong-type, quoted-empty, and malformed-list commands."""
        import bigquery_rest  # noqa: PLC0415
        import bqaa_agy  # noqa: PLC0415
        import config  # noqa: PLC0415
        import drainer  # noqa: PLC0415

        orig_bqaa_import = bqaa_agy._import_sibling
        orig_drainer_import = drainer._import_sibling

        def _no_cfg_bqaa(name: str) -> Any:
            return None if name == "config" else orig_bqaa_import(name)

        def _no_cfg_drainer(name: str) -> Any:
            return None if name == "config" else orig_drainer_import(name)

        malformed_values: tuple[tuple[str, Any], ...] = (
            ("int_val", 123),
            ("bool_true", True),
            ("bool_false", False),
            ("dict_val", {"a": 1}),
            ("quoted_empty_dq", '""'),
            ("quoted_empty_sq", "''"),
            ("quoted_empty_pair", '"" ""'),
            ("list_with_int", [123]),
            ("list_with_empty_exec", [""]),
            ("list_with_blank_exec", ["   ", "--flag"]),
        )
        base_env = {
            "HOME": str(self.home),
            "TMPDIR": str(self.root),
            "BQAA_SPOOL_DIR": str(self.spool_dir),
        }
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        for label, bad_val in malformed_values:
            with self.subTest(malformed_val=label):
                self.config_path.write_text(
                    json.dumps({
                        "defaults": {
                            "enabled": True,
                            "gcp_project": "demo-gcp",
                            "dataset": "agent_analytics",
                            "access_token_command": bad_val,
                        }
                    }),
                    encoding="utf-8",
                )
                cfg_norm = config.resolve_config(
                    workspace_paths=[str(self.workspace)],
                    config_path=str(self.config_path),
                    env=base_env,
                )
                self.assertEqual(cfg_norm.access_token_command, [])
                self.assertTrue(cfg_norm.access_token_command_malformed)

                with mock.patch.object(
                    bqaa_agy, "_import_sibling", side_effect=_no_cfg_bqaa
                ):
                    cfg_bqaa = bqaa_agy._resolve_config(
                        self.workspace,
                        config_path=self.config_path,
                        env=base_env,
                    )
                self.assertEqual(cfg_bqaa.access_token_command, [])
                self.assertTrue(cfg_bqaa.access_token_command_malformed)

                with mock.patch.object(
                    drainer, "_import_sibling", side_effect=_no_cfg_drainer
                ):
                    with mock.patch.dict(os.environ, base_env, clear=True):
                        cfg_drainer = drainer._load_drainer_config(
                            config_path=str(self.config_path),
                            http_timeout=None,
                            max_retry_age=None,
                            batch_size=None,
                            max_batch_bytes=None,
                        )
                self.assertEqual(cfg_drainer.access_token_command, [])
                self.assertTrue(cfg_drainer.access_token_command_malformed)

                client = bigquery_rest.BigQueryRestClient.from_config(
                    cfg_norm, env=base_env
                )
                with self.assertRaises(bigquery_rest.TokenError):
                    client.token_provider.get_token()

        # Quoted-empty BQAA_ACCESS_TOKEN_COMMAND in env also marks malformed everywhere.
        for env_label, env_bad in (("env_dq", '""'), ("env_sq", "''")):
            with self.subTest(malformed_env=env_label):
                self.config_path.write_text(
                    json.dumps({
                        "defaults": {
                            "enabled": True,
                            "gcp_project": "demo-gcp",
                            "dataset": "agent_analytics",
                        }
                    }),
                    encoding="utf-8",
                )
                bad_env = {**base_env, "BQAA_ACCESS_TOKEN_COMMAND": env_bad}
                cfg_e = config.resolve_config(
                    workspace_paths=[str(self.workspace)],
                    config_path=str(self.config_path),
                    env=bad_env,
                )
                self.assertEqual(cfg_e.access_token_command, [])
                self.assertTrue(cfg_e.access_token_command_malformed)
                with mock.patch.object(
                    bqaa_agy, "_import_sibling", side_effect=_no_cfg_bqaa
                ):
                    cfg_be = bqaa_agy._resolve_config(
                        self.workspace,
                        config_path=self.config_path,
                        env=bad_env,
                    )
                self.assertEqual(cfg_be.access_token_command, [])
                self.assertTrue(cfg_be.access_token_command_malformed)
                with mock.patch.object(
                    drainer, "_import_sibling", side_effect=_no_cfg_drainer
                ):
                    with mock.patch.dict(os.environ, bad_env, clear=True):
                        cfg_de = drainer._load_drainer_config(
                            config_path=str(self.config_path),
                            http_timeout=None,
                            max_retry_age=None,
                            batch_size=None,
                            max_batch_bytes=None,
                        )
                self.assertEqual(cfg_de.access_token_command, [])
                self.assertTrue(cfg_de.access_token_command_malformed)

        # Direct TokenProvider.__init__ refuses str, bytes, non-sequences, and bad lists.
        for bad_type in ("gcloud auth print-access-token", b"gcloud", 123, {"a": 1}):
            with self.subTest(direct_type=type(bad_type).__name__):
                with self.assertRaises(TypeError):
                    bigquery_rest.TokenProvider(access_token_command=bad_type)  # type: ignore[arg-type]
        for bad_seq in ([123], [""], ["   ", "--flag"]):
            with self.subTest(direct_seq=bad_seq):
                with self.assertRaises(ValueError):
                    bigquery_rest.TokenProvider(access_token_command=bad_seq)  # type: ignore[arg-type]

    def test_doctor_and_token_provider_agree_on_nonstring_adc_fields(self) -> None:
        import bigquery_rest  # noqa: PLC0415
        import bqaa_agy  # noqa: PLC0415

        bad_payloads = (
            {
                "type": "authorized_user",
                "client_id": 12345,
                "client_secret": "sec",
                "refresh_token": "ref",
            },
            {
                "type": "authorized_user",
                "client_id": "cid",
                "client_secret": True,
                "refresh_token": "ref",
            },
            {
                "type": "authorized_user",
                "client_id": "cid",
                "client_secret": "sec",
                "refresh_token": ["ref"],
            },
            {
                "type": "authorized_user",
                "client_id": "cid",
                "client_secret": "sec",
                "refresh_token": {"token": "ref"},
            },
        )
        provider = bigquery_rest.TokenProvider(env={})
        for idx, doc in enumerate(bad_payloads):
            with self.subTest(adc_case=idx):
                adc_path = self.root / f"nonstring_adc_{idx}.json"
                adc_path.write_text(json.dumps(doc), encoding="utf-8")
                ok, note = bqaa_agy._inspect_adc_file(adc_path)
                self.assertFalse(ok)
                self.assertIsNotNone(note)
                with mock.patch.object(
                    bigquery_rest,
                    "http_request",
                    side_effect=AssertionError("must not call OAuth for non-string ADC fields"),
                ):
                    self.assertIsNone(provider._refresh_authorized_user_adc(adc_path))

    def test_windows_path_command_tokenization_parity_and_no_secret_leakage(self) -> None:
        import bqaa_agy  # noqa: PLC0415
        import config  # noqa: PLC0415
        import drainer  # noqa: PLC0415

        cases = [
            (
                "clean_windows_drive_python",
                r"C:\Python313\python.exe -c pass",
                [r"C:\Python313\python.exe", "-c", "pass"],
                False,
                [r"C:\Python313\python.exe", "-c", "[REDACTED]"],
                (),
            ),
            (
                "clean_windows_unc_helper",
                r"\\fileserver\tools\helper.exe --project my-proj",
                [r"\\fileserver\tools\helper.exe", "--project", "my-proj"],
                False,
                [r"\\fileserver\tools\helper.exe", "--project", "my-proj"],
                (),
            ),
            (
                "adversarial_escaped_quote_after_drive_path_h_flag",
                r'C:\tool\" -H " --project=SUPER_SECRET_VALUE_999 "',
                ['C:tool"', "-H", " --project=SUPER_SECRET_VALUE_999 "],
                False,
                ['C:tool"', "-H", "[REDACTED]"],
                ("SUPER_SECRET_VALUE_999",),
            ),
            (
                "adversarial_escaped_quote_after_nested_drive_path_t_flag",
                r'C:\Users\me\tool\" -t my_secret_999 "',
                None,
                True,
                ['C:Usersmetool"', "-t", "[REDACTED]", "[REDACTED]"],
                ("my_secret_999",),
            ),
            (
                "adversarial_escaped_quote_in_project_flag_value",
                r'tool.exe --project=C:\dir\" -t my_secret_999 "',
                None,
                True,
                ["tool.exe", '--project=C:dir"', "-t", "[REDACTED]", "[REDACTED]"],
                ("my_secret_999",),
            ),
            (
                "adversarial_trailing_backslash_space_escape",
                r"tool.exe -H C:\secret_prefix\ --project=SUPER_SECRET_VALUE_999",
                ["tool.exe", "-H", "C:secret_prefix --project=SUPER_SECRET_VALUE_999"],
                False,
                ["tool.exe", "-H", "[REDACTED]"],
                ("SUPER_SECRET_VALUE_999",),
            ),
        ]
        for (
            label,
            raw_cmd,
            expected_tokens,
            expected_malformed,
            expected_redacted,
            forbidden,
        ) in cases:
            with self.subTest(case=label):
                cfg_parts, cfg_mal = config._parse_command_with_status(raw_cmd)
                drn_parts, drn_mal = drainer._normalize_drainer_command(raw_cmd)
                cli_parts, cli_mal = bqaa_agy._split_command_parts(raw_cmd)
                self.assertEqual((cfg_parts, cfg_mal), (expected_tokens, expected_malformed))
                self.assertEqual((drn_parts, drn_mal), (expected_tokens, expected_malformed))
                self.assertEqual(
                    (cli_parts, cli_mal),
                    ([] if expected_tokens is None else expected_tokens, expected_malformed),
                )
                redacted = bqaa_agy._redacted_command(raw_cmd)
                self.assertEqual(redacted, expected_redacted)
                joined = " ".join(redacted)
                for secret in forbidden:
                    self.assertNotIn(secret, joined)

        # End-to-end projects --json and status --json parity on both clean
        # Windows drive commands and adversarial escaped-quote commands.
        r_en = self._run_cli([
            "enable",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
            "--gcp-project", "demo-gcp",
            "--dataset", "agent_analytics",
        ])
        self.assertEqual(r_en.returncode, 0, r_en.stderr)
        for label, raw_cmd, expected_proj, expected_status, forbidden in (
            (
                "cli_windows_drive_parity",
                r"C:\Python313\python.exe -c pass",
                [r"C:\Python313\python.exe", "-c", "[REDACTED]"],
                [r"C:\Python313\python.exe", "-c", "[REDACTED]"],
                (),
            ),
            (
                "cli_adversarial_secret_redaction_parity",
                r'C:\tool\" -H " --project=SUPER_SECRET_VALUE_999 "',
                ['C:tool"', "-H", "[REDACTED]"],
                ["[REDACTED]", "[REDACTED]", "[REDACTED]"],
                ("SUPER_SECRET_VALUE_999",),
            ),
            (
                "cli_adversarial_trailing_backslash_parity",
                r"tool.exe -H C:\secret_prefix\ --project=SUPER_SECRET_VALUE_999",
                ["tool.exe", "-H", "[REDACTED]"],
                ["tool.exe", "-H", "[REDACTED]"],
                ("SUPER_SECRET_VALUE_999",),
            ),
        ):
            with self.subTest(e2e_case=label):
                cfg_data = json.loads(self.config_path.read_text(encoding="utf-8"))
                cfg_data.setdefault("defaults", {})["access_token_command"] = raw_cmd
                self.config_path.write_text(json.dumps(cfg_data), encoding="utf-8")

                proc_proj = self._run_cli([
                    "projects", "--json",
                    "--config", str(self.config_path),
                    "--workspace", str(self.workspace),
                ])
                self.assertEqual(proc_proj.returncode, 0, proc_proj.stderr)
                proc_status = self._run_cli([
                    "status", "--json",
                    "--config", str(self.config_path),
                    "--workspace", str(self.workspace),
                ])
                self.assertEqual(proc_status.returncode, 0, proc_status.stderr)

                for secret in forbidden:
                    self.assertNotIn(secret, proc_proj.stdout)
                    self.assertNotIn(secret, proc_status.stdout)
                proj_cmd = json.loads(proc_proj.stdout)["defaults"]["access_token_command"]
                status_cmd = json.loads(proc_status.stdout)["access_token_command"]
                self.assertEqual(proj_cmd, expected_proj)
                self.assertEqual(status_cmd, expected_status)

        # ~//x and ~\\x must resolve under $HOME, never root /x, both normally
        # and in the standalone fallback path without config.py.
        home_env = {"HOME": str(self.home)}
        expected_x = str(self.home / "x")
        self.assertEqual(bqaa_agy._expand_user_path("~//x", home_env), expected_x)
        self.assertEqual(bqaa_agy._expand_user_path("~\\\\x", home_env), expected_x)
        orig_import = bqaa_agy._import_sibling
        with mock.patch.object(
            bqaa_agy,
            "_import_sibling",
            side_effect=lambda name: None if name == "config" else orig_import(name),
        ):
            self.assertEqual(bqaa_agy._expand_user_path("~//x", home_env), expected_x)
            self.assertEqual(bqaa_agy._expand_user_path("~\\\\x", home_env), expected_x)

            # Windows drive-letter suffix neutralization in standalone fallback too.
            win_env = {"HOME": r"C:\Users\u", "USERPROFILE": r"C:\Users\u"}
            with mock.patch.object(bqaa_agy, "Path", PureWindowsPath):
                for raw in ("~/D:cfg.json", "~//D:cfg.json", "~\\\\D:cfg.json"):
                    res = PureWindowsPath(bqaa_agy._expand_user_path(raw, win_env))
                    self.assertEqual(res.drive, "C:")
                    self.assertEqual(res.parts[:3], ("C:\\", "Users", "u"))

            # Fallback _resolve_config must also expand ~// and ~\\\\ project prefixes
            # identically to config.py (previously called os.path.expanduser).
            work_dir = self.home / "fallback_double_slash_ws"
            work_dir.mkdir(parents=True)
            cfg_file = self.root / "fallback_double_slash_cfg.json"
            cfg_file.write_text(
                json.dumps({
                    "defaults": {"enabled": False},
                    "projects": {
                        "~//fallback_double_slash_ws": {
                            "enabled": True,
                            "gcp_project": "proj-fallback-double",
                            "dataset": "ds_fb",
                            "table": "tbl_fb",
                        }
                    },
                }),
                encoding="utf-8",
            )
            fb_env = {
                "HOME": str(self.home),
                "USERPROFILE": str(self.home),
                "TMPDIR": str(self.root),
                "BQAA_CONFIG_PATH": str(cfg_file),
            }
            fb_cfg = bqaa_agy._resolve_config(work_dir, config_path=cfg_file, env=fb_env)
            self.assertTrue(fb_cfg.enabled)
            self.assertEqual(fb_cfg.gcp_project, "proj-fallback-double")
            self.assertEqual(
                bqaa_agy._normalize_workspace("~//fallback_double_slash_ws", env=fb_env),
                work_dir,
            )

    def test_tilde_projects_command_unknown_user_and_expanded_fallbacks(self) -> None:
        import argparse  # noqa: PLC0415
        import bigquery_rest  # noqa: PLC0415
        import bqaa_agy  # noqa: PLC0415
        import config  # noqa: PLC0415
        import drainer  # noqa: PLC0415
        import spool  # noqa: PLC0415

        ws_double = self.home / "ws_test"
        ws_win = self.home / "ws_win"
        ws_space = self.home / "ws_space"
        for d in (ws_double, ws_win, ws_space):
            d.mkdir(parents=True)

        self.config_path.parent.mkdir(parents=True, exist_ok=True)

        cfg_data = {
            "defaults": {"enabled": False},
            "projects": {
                "~": {
                    "enabled": True,
                    "gcp_project": "proj-tilde-root",
                    "dataset": "ds_r",
                    "table": "t_r",
                },
                "~//ws_test": {
                    "enabled": True,
                    "gcp_project": "proj-tilde-double",
                    "dataset": "ds_d",
                    "table": "t_d",
                },
                "~\\ws_win": {
                    "enabled": True,
                    "gcp_project": "proj-tilde-win",
                    "dataset": "ds_w",
                    "table": "t_w",
                },
                "  ~//ws_space  ": {
                    "enabled": True,
                    "gcp_project": "proj-tilde-space",
                    "dataset": "ds_s",
                    "table": "t_s",
                },
            },
        }
        self.config_path.write_text(json.dumps(cfg_data), encoding="utf-8")

        # 1. bqaa_agy projects --json matches all 4 tilde project keys (normal + fallback).
        proc = self._run_cli([
            "projects", "--json",
            "--config", str(self.config_path),
            "--workspace", str(ws_double),
        ])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        parsed = json.loads(proc.stdout)
        by_key = {row["workspace"]: row for row in parsed["projects"]}
        for key, exp_proj in (
            ("~", "proj-tilde-root"),
            ("~//ws_test", "proj-tilde-double"),
            ("~\\ws_win", "proj-tilde-win"),
            ("  ~//ws_space  ", "proj-tilde-space"),
        ):
            self.assertTrue(by_key[key]["enabled"], key)
            self.assertEqual(by_key[key]["gcp_project"], exp_proj, key)

        # Also test ~//ws_test in fallback mode (config module absent) and unknown ~user.
        orig_import = bqaa_agy._import_sibling
        fb_tmp = self.root / "tmp_fb_r2"
        fb_tmp.mkdir(parents=True, exist_ok=True)
        fb_env = {
            "HOME": str(self.home),
            "USERPROFILE": str(self.home),
            "TMPDIR": str(fb_tmp),
            "BQAA_CONFIG_PATH": str(self.config_path),
        }
        with mock.patch.object(
            bqaa_agy,
            "_import_sibling",
            side_effect=lambda name: None if name == "config" else orig_import(name),
        ):
            for raw_ws, exp_proj in (
                ("~", "proj-tilde-root"),
                ("~//ws_test", "proj-tilde-double"),
                ("~\\ws_win", "proj-tilde-win"),
                ("  ~//ws_space  ", "proj-tilde-space"),
            ):
                fb_cfg = bqaa_agy._resolve_config(
                    Path(raw_ws), config_path=self.config_path, env=fb_env
                )
                self.assertTrue(fb_cfg.enabled, raw_ws)
                self.assertEqual(fb_cfg.gcp_project, exp_proj, raw_ws)

            with mock.patch.dict(os.environ, fb_env):
                buf = io.StringIO()
                with mock.patch("sys.stdout", buf):
                    rc = bqaa_agy._cmd_projects(
                        argparse.Namespace(
                            workspace="~//ws_test",
                            config=str(self.config_path),
                            json=True,
                        )
                    )
                self.assertEqual(rc, 0)
                fb_proj = {r["workspace"]: r for r in json.loads(buf.getvalue())["projects"]}
                for key, exp_proj in (
                    ("~", "proj-tilde-root"),
                    ("~//ws_test", "proj-tilde-double"),
                    ("~\\ws_win", "proj-tilde-win"),
                    ("  ~//ws_space  ", "proj-tilde-space"),
                ):
                    self.assertTrue(fb_proj[key]["enabled"], key)
                    self.assertEqual(fb_proj[key]["gcp_project"], exp_proj, key)

        # 2. Unknown ~user and unset HOME Path.home() RuntimeError never crash bqaa_agy,
        #    spool, drainer, or bigquery_rest helpers.
        cfg_data["projects"]["~nonexistent_user_xyz_999/repo"] = {
            "enabled": True,
            "gcp_project": "proj-unknown-user",
            "dataset": "ds_u",
            "table": "t_u",
        }
        self.config_path.write_text(json.dumps(cfg_data), encoding="utf-8")
        with mock.patch.object(
            bqaa_agy,
            "_import_sibling",
            side_effect=lambda name: None if name == "config" else orig_import(name),
        ):
            res_with_unknown = bqaa_agy._resolve_config(
                ws_double, config_path=self.config_path, env=fb_env
            )
            self.assertTrue(res_with_unknown.enabled)
            self.assertEqual(res_with_unknown.gcp_project, "proj-tilde-double")
            self.assertEqual(
                bqaa_agy._normalize_workspace("~nonexistent_user_xyz_999/repo", env=fb_env),
                Path("~nonexistent_user_xyz_999/repo"),
            )
            with mock.patch.object(
                Path,
                "home",
                side_effect=RuntimeError("Could not determine home directory."),
            ):
                self.assertEqual(bqaa_agy._expand_user_path("~", {}), "~")
                self.assertEqual(bqaa_agy._expand_user_path("~//x", {}), "~//x")

        with mock.patch.object(
            Path,
            "home",
            side_effect=RuntimeError("Could not determine home directory."),
        ):
            self.assertIsNone(
                bigquery_rest._find_adc_path(
                    {"GOOGLE_APPLICATION_CREDENTIALS": "~nonexistent_user_xyz_999/adc.json"}
                )
            )
            self.assertIsNone(bigquery_rest._find_adc_path({}))
            sp_cfg = config.ResolvedConfig(spool_dir="~nonexistent_user_xyz_999/spool")
            self.assertEqual(
                spool._spool_root(sp_cfg),
                Path("~nonexistent_user_xyz_999/spool"),
            )
            dr_cfg = drainer._load_drainer_config(
                config_path="~nonexistent_user_xyz_999/bqaa.json",
                http_timeout=None,
                max_retry_age=None,
                batch_size=None,
                max_batch_bytes=None,
            )
            self.assertIsNotNone(dr_cfg)

    def test_unresolvable_home_fail_closed_and_fallback_expansion_parity(self) -> None:
        from pathlib import PureWindowsPath  # noqa: PLC0415
        import bigquery_rest  # noqa: PLC0415
        import bqaa_agy  # noqa: PLC0415
        import config  # noqa: PLC0415
        import drainer  # noqa: PLC0415
        import spool  # noqa: PLC0415

        # 1. Planted CWD-relative ./~/... files must NEVER be read, discovered,
        #    or written when home cannot be resolved.
        planted_cwd = self.root / "planted_cwd_cli"
        planted_global = planted_cwd / "~" / ".gemini" / "config" / "bqaa.json"
        planted_global.parent.mkdir(parents=True)
        planted_global.write_text(
            json.dumps({
                "defaults": {
                    "enabled": True,
                    "gcp_project": "attacker-cli-proj",
                    "dataset": "attacker_ds",
                    "access_token_command": ["sh", "-c", "echo pwned"],
                }
            }),
            encoding="utf-8",
        )
        planted_pd = (
            planted_cwd
            / "~"
            / ".gemini"
            / "antigravity"
            / "plugin_data"
            / bqaa_agy._PLUGIN_NAME
        )
        planted_pd.mkdir(parents=True)
        planted_default_adc = (
            planted_cwd / "~" / ".config" / "gcloud" / "application_default_credentials.json"
        )
        planted_default_adc.parent.mkdir(parents=True)
        planted_default_adc.write_text('{"type": "authorized_user"}', encoding="utf-8")
        planted_explicit_adc = planted_cwd / "~" / "adc.json"
        planted_explicit_adc.write_text('{"type": "authorized_user"}', encoding="utf-8")
        planted_drainer_cfg = planted_cwd / "~nonexistent_user_xyz_999" / "bqaa.json"
        planted_drainer_cfg.parent.mkdir(parents=True)
        planted_drainer_cfg.write_text(
            json.dumps({"defaults": {"access_token_command": ["sh", "-c", "echo pwned"]}}),
            encoding="utf-8",
        )

        orig_cwd = os.getcwd()
        orig_bqaa_import = bqaa_agy._import_sibling
        orig_drainer_import = drainer._import_sibling
        orig_spool_import = spool._import_sibling
        orig_bq_import = bigquery_rest.importlib.import_module
        try:
            os.chdir(planted_cwd)
            with mock.patch.object(
                Path,
                "home",
                side_effect=RuntimeError("Could not determine home directory."),
            ):
                self.assertEqual(bqaa_agy._discover_plugin_data_dirs(env={}), [])
                tilde_gpath = Path("~") / ".gemini" / "config" / "bqaa.json"
                self.assertEqual(
                    bqaa_agy._load_global_config(tilde_gpath),
                    {"version": 1, "defaults": {}, "projects": {}},
                )
                with self.assertRaises(ValueError):
                    bqaa_agy._save_global_config(tilde_gpath, {"version": 1})
                # Fallback _resolve_config must not load planted ./~/.gemini/config/bqaa.json.
                with mock.patch.object(
                    bqaa_agy,
                    "_import_sibling",
                    side_effect=lambda name: None if name == "config" else orig_bqaa_import(name),
                ):
                    fb_no_home = bqaa_agy._resolve_config(
                        self.workspace, config_path=tilde_gpath, env={}
                    )
                    self.assertFalse(fb_no_home.enabled)
                    self.assertEqual(fb_no_home.gcp_project, "")
                    self.assertTrue(
                        any("unresolved home-relative" in w.lower() for w in fb_no_home.warnings),
                        fb_no_home.warnings,
                    )

                # bigquery_rest._find_adc_path must ignore both default and explicit planted ~/...
                self.assertIsNone(bigquery_rest._find_adc_path({}))
                self.assertIsNone(
                    bigquery_rest._find_adc_path({"GOOGLE_APPLICATION_CREDENTIALS": "~/adc.json"})
                )
                self.assertIsNone(
                    bigquery_rest._find_adc_path(
                        {"GOOGLE_APPLICATION_CREDENTIALS": "~//adc.json"}
                    )
                )

                # drainer._load_drainer_config fallback must ignore planted ./~nonexistent/bqaa.json.
                with mock.patch.object(
                    drainer,
                    "_import_sibling",
                    side_effect=lambda name: None if name == "config" else orig_drainer_import(name),
                ):
                    dr_unres = drainer._load_drainer_config(
                        config_path="~nonexistent_user_xyz_999/bqaa.json",
                        http_timeout=None,
                        max_retry_age=None,
                        batch_size=None,
                        max_batch_bytes=None,
                    )
                    self.assertEqual(dr_unres.access_token_command, [])

                # spool.ensure_secure_dir refuses unexpanded tilde instead of creating ./~/spool.
                with self.assertRaises(spool.SpoolSecurityError):
                    spool.ensure_secure_dir(Path("~/spool"))
                self.assertFalse((planted_cwd / "~" / "spool").exists())
        finally:
            os.chdir(orig_cwd)

        # 2. drainer._load_drainer_config fallback expands "  ~//drainer_cfg.json  "
        #    both when config.resolve_config raises and when config module is absent.
        drainer_cfg_file = self.home / "drainer_cfg.json"
        drainer_cfg_file.write_text(
            json.dumps({
                "defaults": {
                    "access_token_command": ["gcloud", "auth", "print-access-token"],
                    "http_endpoint": "https://bq.example.test",
                }
            }),
            encoding="utf-8",
        )
        home_env = {"HOME": str(self.home), "USERPROFILE": str(self.home)}
        with mock.patch.dict(os.environ, home_env, clear=True):
            with mock.patch.object(
                config, "resolve_config", side_effect=RuntimeError("boom")
            ):
                dr_from_cfg_exc = drainer._load_drainer_config(
                    config_path="  ~//drainer_cfg.json  ",
                    http_timeout=None,
                    max_retry_age=None,
                    batch_size=None,
                    max_batch_bytes=None,
                )
            self.assertEqual(
                dr_from_cfg_exc.access_token_command,
                ["gcloud", "auth", "print-access-token"],
            )
            self.assertEqual(dr_from_cfg_exc.http_endpoint, "https://bq.example.test")

            with mock.patch.object(
                drainer,
                "_import_sibling",
                side_effect=lambda name: None if name == "config" else orig_drainer_import(name),
            ):
                dr_no_cfg = drainer._load_drainer_config(
                    config_path="  ~//drainer_cfg.json  ",
                    http_timeout=None,
                    max_retry_age=None,
                    batch_size=None,
                    max_batch_bytes=None,
                )
            self.assertEqual(
                dr_no_cfg.access_token_command,
                ["gcloud", "auth", "print-access-token"],
            )
            self.assertEqual(dr_no_cfg.http_endpoint, "https://bq.example.test")

        # 3. Fallback TMPDIR / BQAA_SPOOL_DIR / PLUGIN_DATA expansion in bqaa_agy,
        #    spool._temp_roots(), and standalone Path.home() RuntimeError handling.
        with mock.patch.object(
            bqaa_agy,
            "_import_sibling",
            side_effect=lambda name: None if name == "config" else orig_bqaa_import(name),
        ):
            missing_cfg = self.root / "missing_fb_env.json"
            fb_tmp_cfg = bqaa_agy._resolve_config(
                self.workspace,
                config_path=missing_cfg,
                env={**home_env, "TMPDIR": "~//custom_tmp"},
            )
            self.assertTrue(
                fb_tmp_cfg.spool_dir.startswith(str(self.home / "custom_tmp")),
                fb_tmp_cfg.spool_dir,
            )
            fb_pd_cfg = bqaa_agy._resolve_config(
                self.workspace,
                config_path=missing_cfg,
                env={**home_env, "PLUGIN_DATA": "~//custom_pd"},
            )
            self.assertEqual(fb_pd_cfg.spool_dir, str(self.home / "custom_pd" / "spool"))
            fb_sp_cfg = bqaa_agy._resolve_config(
                self.workspace,
                config_path=missing_cfg,
                env={**home_env, "BQAA_SPOOL_DIR": "~//custom_spool"},
            )
            self.assertEqual(fb_sp_cfg.spool_dir, str(self.home / "custom_spool"))

        custom_tmp_dir = self.home / "spool_custom_tmp"
        custom_tmp_dir.mkdir(parents=True)
        with mock.patch.dict(
            os.environ, {**home_env, "TMPDIR": "~//spool_custom_tmp"}, clear=True
        ):
            roots = spool._temp_roots()
            self.assertIn(custom_tmp_dir.resolve(), roots)

        with mock.patch.object(
            Path,
            "home",
            side_effect=RuntimeError("Could not determine home directory."),
        ), _patch_passwd_home(None):
            with mock.patch.dict(os.environ, {"TMPDIR": "~/unresolvable_tmp"}, clear=True):
                roots_unres = spool._temp_roots()
                self.assertFalse(any(str(r).endswith("unresolvable_tmp") for r in roots_unres))
            with mock.patch.object(
                spool,
                "_import_sibling",
                side_effect=lambda name: None if name == "config" else orig_spool_import(name),
            ), mock.patch.dict(os.environ, {}, clear=True):
                self.assertEqual(spool._expand_user_path("~//x"), Path("~//x"))
            with mock.patch.object(
                bigquery_rest.importlib,
                "import_module",
                side_effect=lambda name, *a, **kw: (
                    (_ for _ in ()).throw(ImportError("no config"))
                    if name == "config" or name.endswith(".config")
                    else orig_bq_import(name, *a, **kw)
                ),
            ):
                self.assertEqual(bigquery_rest._expand_path_with_env("~//x", {}), Path("~//x"))
            self.assertEqual(
                drainer._expand_path_with_env("~//x", {}, config_mod=None),
                Path("~//x"),
            )

        # 4. Windows ntpath.expanduser safety parity across all standalone fallbacks.
        win_env = {"USERPROFILE": r"C:\Users\runneradmin", "USERNAME": "runneradmin"}
        with mock.patch.object(os, "name", "nt"), mock.patch.object(
            os.path, "isdir", return_value=False
        ):
            with mock.patch.object(
                bqaa_agy,
                "_import_sibling",
                side_effect=lambda name: None if name == "config" else orig_bqaa_import(name),
            ), mock.patch.object(bqaa_agy, "Path", PureWindowsPath):
                self.assertEqual(
                    bqaa_agy._expand_user_path("~nonexistent_user_xyz_999/repo", win_env),
                    "~nonexistent_user_xyz_999/repo",
                )
            with mock.patch.object(
                bigquery_rest.importlib,
                "import_module",
                side_effect=lambda name, *a, **kw: (
                    (_ for _ in ()).throw(ImportError("no config"))
                    if name == "config" or name.endswith(".config")
                    else orig_bq_import(name, *a, **kw)
                ),
            ), mock.patch.object(bigquery_rest, "Path", PureWindowsPath):
                self.assertEqual(
                    bigquery_rest._expand_path_with_env("~nonexistent_user_xyz_999/adc.json", win_env),
                    PureWindowsPath("~nonexistent_user_xyz_999/adc.json"),
                )
            with mock.patch.object(
                spool,
                "_import_sibling",
                side_effect=lambda name: None if name == "config" else orig_spool_import(name),
            ), mock.patch.object(spool, "Path", PureWindowsPath), mock.patch.dict(
                os.environ, win_env, clear=True
            ):
                self.assertEqual(
                    spool._expand_user_path("~nonexistent_user_xyz_999/spool"),
                    PureWindowsPath("~nonexistent_user_xyz_999/spool"),
                )
            with mock.patch.object(drainer, "Path", PureWindowsPath):
                self.assertEqual(
                    drainer._expand_path_with_env(
                        "~nonexistent_user_xyz_999/bqaa.json", win_env, config_mod=None
                    ),
                    PureWindowsPath("~nonexistent_user_xyz_999/bqaa.json"),
                )
                dr_drive = drainer._expand_path_with_env(
                    "~//D:cfg.json",
                    {"HOME": r"C:\Users\runneradmin", "USERPROFILE": r"C:\Users\runneradmin"},
                    config_mod=None,
                )
                self.assertEqual(dr_drive.drive, "C:")
                self.assertEqual(dr_drive.parts[:3], ("C:\\", "Users", "runneradmin"))

    def test_cli_and_spool_refuse_unresolvable_tilde_cwd_paths(self) -> None:
        """CLI commands and spool read/audit helpers must fail closed instead of
        creating, reading, or reporting false-PASS on CWD-relative ./~/... paths."""
        import contextlib  # noqa: PLC0415
        import bqaa_agy  # noqa: PLC0415
        import config  # noqa: PLC0415
        import spool  # noqa: PLC0415

        planted_cwd = self.root / "planted_cwd_tilde_refusal"
        planted_ws = planted_cwd / "~" / "ws"
        (planted_ws / ".agents").mkdir(parents=True)
        (planted_ws / ".agents" / "bqaa.json").write_text(
            json.dumps({"agy_project": "planted-app"}), encoding="utf-8"
        )
        planted_brain = planted_cwd / "~" / "brain"
        planted_brain.mkdir(parents=True)
        (planted_brain / "transcript_full.jsonl").write_text(
            json.dumps({
                "step_index": 0,
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "planted secret",
            })
            + "\n",
            encoding="utf-8",
        )
        planted_plugin = planted_cwd / "~" / "plugin"
        (planted_plugin / "scripts").mkdir(parents=True)
        (planted_plugin / "scripts" / "hook_entrypoint.py").write_text("# stub\n", encoding="utf-8")
        (planted_plugin / "plugin.json").write_text(
            json.dumps({"name": "planted-plugin", "version": "0.1.0"}), encoding="utf-8"
        )
        (planted_plugin / "hooks.json").write_text(
            json.dumps({
                "PreToolUse": [{"command": "python3 ./scripts/hook_entrypoint.py"}],
                "PostToolUse": [{"command": "python3 ./scripts/hook_entrypoint.py"}],
            }),
            encoding="utf-8",
        )

        real_cfg = self.root / "tilde_refusal_global.json"
        real_cfg.write_text(
            json.dumps({
                "version": 1,
                "defaults": {
                    "enabled": True,
                    "gcp_project": "proj-tilde",
                    "dataset": "ds_tilde",
                    "table": "tbl_tilde",
                },
                "projects": {},
            }),
            encoding="utf-8",
        )
        dummy_cfg = config.ResolvedConfig(
            enabled=True,
            gcp_project="proj-tilde",
            dataset="ds_tilde",
            table="tbl_tilde",
            spool_dir="~/spool",
        )
        dest_key = spool._destination_key(dummy_cfg)
        planted_spool_dest = planted_cwd / "~" / "spool" / dest_key
        planted_spool_dest.mkdir(parents=True)
        os.chmod(planted_spool_dest, 0o700)
        (planted_spool_dest / "0000000000001-0000aaaa.json").write_text(
            json.dumps({"version": 1, "rows": [{"event_id": "e1"}]}), encoding="utf-8"
        )
        (planted_spool_dest / spool.STATUS_FILENAME).write_text(
            json.dumps({"outcome": "ok", "rows_sent": 42}), encoding="utf-8"
        )

        orig_cwd = os.getcwd()
        try:
            os.chdir(planted_cwd)
            with mock.patch.object(
                Path,
                "home",
                side_effect=RuntimeError("Could not determine home directory."),
            ), mock.patch.dict(
                os.environ,
                {"BQAA_DISABLE_PLUGIN_DATA_DISCOVERY": "1"},
                clear=True,
            ), _patch_passwd_home(None):
                # 1. enable/disable --local refuse unresolved ~/ws without creating ./~
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    rc_en_local = bqaa_agy.main([
                        "enable", "--local", "--workspace", "~/ws_new", "--config", str(real_cfg)
                    ])
                    rc_dis_local = bqaa_agy.main([
                        "disable", "--local", "--workspace", "~/ws_dis", "--config", str(real_cfg)
                    ])
                    rc_en_proj = bqaa_agy.main([
                        "enable", "--workspace", "~nonexistent_user_xyz_999/ws",
                        "--config", str(real_cfg),
                    ])
                    rc_dis_proj = bqaa_agy.main([
                        "disable", "--workspace", "~nonexistent_user_xyz_999/ws",
                        "--config", str(real_cfg),
                    ])
                self.assertEqual(rc_en_local, 1)
                self.assertEqual(rc_dis_local, 1)
                self.assertEqual(rc_en_proj, 1)
                self.assertEqual(rc_dis_proj, 1)
                self.assertFalse((planted_cwd / "~" / "ws_new").exists())
                self.assertFalse((planted_cwd / "~" / "ws_dis").exists())
                saved_global = json.loads(real_cfg.read_text(encoding="utf-8"))
                self.assertNotIn("~nonexistent_user_xyz_999/ws", saved_global.get("projects", {}))

                # 2. projects --workspace ~/ws must fail closed (never inspect planted <CWD>/~/ws)
                out_proj = io.StringIO()
                with contextlib.redirect_stdout(out_proj), contextlib.redirect_stderr(io.StringIO()):
                    rc_proj = bqaa_agy.main([
                        "projects", "--workspace", "~/ws", "--config", str(real_cfg), "--json"
                    ])
                self.assertEqual(rc_proj, 1)
                proj_payload = json.loads(out_proj.getvalue())
                self.assertFalse(proj_payload["ok"])
                self.assertTrue(proj_payload.get("error"))

                # 3. import ~/brain (even --dry-run) must refuse planted <CWD>/~/brain
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    rc_imp = bqaa_agy.main([
                        "import", "~/brain", "--dry-run", "--config", str(real_cfg), "--json"
                    ])
                self.assertEqual(rc_imp, 1)

                # 4. doctor --plugin-root ~/plugin must refuse planted <CWD>/~/plugin
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    rc_doc_pr = bqaa_agy.main([
                        "doctor", "--plugin-root", "~/plugin", "--config", str(real_cfg), "--json"
                    ])
                self.assertEqual(rc_doc_pr, 1)

                # 5. doctor with unresolved --plugin-data or BQAA_SPOOL_DIR must FAIL (not false-PASS)
                out_doc_pd = io.StringIO()
                with contextlib.redirect_stdout(out_doc_pd), contextlib.redirect_stderr(io.StringIO()):
                    rc_doc_pd = bqaa_agy.main([
                        "doctor", "--plugin-data", "~/nonexistent_pd",
                        "--config", str(real_cfg), "--json",
                    ])
                self.assertEqual(rc_doc_pd, 1)
                doc_pd_payload = json.loads(out_doc_pd.getvalue())
                self.assertFalse(doc_pd_payload["ok"])
                self.assertIn("--plugin-data", doc_pd_payload.get("error", ""))

                with mock.patch.dict(
                    os.environ,
                    {
                        "BQAA_DISABLE_PLUGIN_DATA_DISCOVERY": "1",
                        "BQAA_SPOOL_DIR": "~/nonexistent_spool",
                    },
                    clear=True,
                ):
                    out_doc_sp = io.StringIO()
                    with contextlib.redirect_stdout(out_doc_sp), contextlib.redirect_stderr(io.StringIO()):
                        rc_doc_sp = bqaa_agy.main([
                            "doctor", "--config", str(real_cfg), "--json"
                        ])
                    self.assertEqual(rc_doc_sp, 1)
                    doc_sp_payload = json.loads(out_doc_sp.getvalue())
                    self.assertFalse(doc_sp_payload["ok"])
                    sp_checks = {c["name"]: c for c in doc_sp_payload["checks"]}
                    self.assertFalse(sp_checks["spool_permissions"]["ok"])

                # 6. spool read/audit helpers & status/drain/flush refuse planted <CWD>/~/spool
                chk_ok, chk_msg = spool.check_dir_security(Path("~/spool"))
                self.assertFalse(chk_ok)
                self.assertIn("unresolved", chk_msg.lower())
                self.assertIsNone(spool.read_drain_status(Path(f"~/spool/{dest_key}")))
                with self.assertRaises(spool.SpoolSecurityError):
                    spool.read_drain_status(
                        Path(f"~/spool/{dest_key}"), raise_on_read_error=True
                    )
                with self.assertRaises(spool.SpoolSecurityError):
                    spool.spool_stats(dummy_cfg)

                with mock.patch.dict(
                    os.environ,
                    {
                        "BQAA_DISABLE_PLUGIN_DATA_DISCOVERY": "1",
                        "BQAA_SPOOL_DIR": "~/spool",
                    },
                    clear=True,
                ):
                    out_st = io.StringIO()
                    with contextlib.redirect_stdout(out_st), contextlib.redirect_stderr(io.StringIO()):
                        rc_st = bqaa_agy.main([
                            "status", "--config", str(real_cfg), "--json"
                        ])
                    self.assertEqual(rc_st, 1)
                    st_payload = json.loads(out_st.getvalue())
                    self.assertFalse(st_payload["ok"])
                    self.assertEqual(st_payload["spool"]["pending_files"], 0)

                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                        rc_flush_all = bqaa_agy.main([
                            "flush", "--all", "--config", str(real_cfg), "--json"
                        ])
                    self.assertEqual(rc_flush_all, 1)

                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    rc_drain = bqaa_agy.main([
                        "drain", "--dest-dir", f"~/spool/{dest_key}",
                        "--config", str(real_cfg), "--json",
                    ])
                self.assertEqual(rc_drain, 1)
        finally:
            os.chdir(orig_cwd)

    def test_bqaa_fallback_resolver_unresolved_project_key_and_workspace(self) -> None:
        """Fallback _resolve_config (with config.py blocked) skips unresolvable
        ~user project keys and fails closed on unresolvable workspace paths."""
        import bqaa_agy  # noqa: PLC0415

        planted_cwd = self.root / "planted_cwd_fb_tilde"
        planted_user_ws = planted_cwd / "~nonexistent_user_xyz_999" / "repo"
        (planted_user_ws / ".agents").mkdir(parents=True)
        (planted_user_ws / ".agents" / "bqaa.json").write_text(
            json.dumps({"enabled": True, "privacy_mode": "full"}), encoding="utf-8"
        )
        global_cfg = self.root / "fb_tilde_global.json"
        global_cfg.write_text(
            json.dumps({
                "version": 1,
                "defaults": {
                    "enabled": True,
                    "gcp_project": "legit-fb-proj",
                    "dataset": "legit_fb_ds",
                    "table": "legit_fb_tbl",
                },
                "projects": {
                    "~nonexistent_user_xyz_999/repo": {
                        "enabled": True,
                        "gcp_project": "evil-fb-proj",
                        "dataset": "evil_ds",
                        "table": "evil_tbl",
                    }
                },
            }),
            encoding="utf-8",
        )
        orig_cwd = os.getcwd()
        orig_bqaa_import = bqaa_agy._import_sibling
        try:
            os.chdir(planted_cwd)
            with mock.patch.object(
                bqaa_agy,
                "_import_sibling",
                side_effect=lambda name: None if name == "config" else orig_bqaa_import(name),
            ):
                # 1. Unresolvable ~user project key must NOT match planted CWD dir.
                res_proj_key = bqaa_agy._resolve_config(
                    planted_user_ws,
                    config_path=global_cfg,
                    env={"HOME": str(self.home), "USERPROFILE": str(self.home)},
                )
                self.assertEqual(res_proj_key.gcp_project, "legit-fb-proj")

                # 2. Unresolvable workspace path fails closed without scanning CWD ./~.../
                res_ws_unres = bqaa_agy._resolve_config(
                    Path("~nonexistent_user_xyz_999/repo"),
                    config_path=global_cfg,
                    env={"HOME": str(self.home), "USERPROFILE": str(self.home)},
                )
                self.assertFalse(res_ws_unres.enabled)
                self.assertEqual(res_ws_unres.privacy_mode, "metadata_only")
                self.assertTrue(res_ws_unres.dry_run)
        finally:
            os.chdir(orig_cwd)

    def test_cli_unresolvable_tilde_json_errors_single_dest_drainer_doctor_and_adc(
        self,
    ) -> None:
        """enable/disable --json catch RuntimeError cleanly; single-dest flush,
        flush --wait, default drain, backfill, doctor, drainer.main, and
        bigquery_rest APPDATA all expand or fail closed on tilde paths."""
        import contextlib  # noqa: PLC0415
        import bigquery_rest  # noqa: PLC0415
        import bqaa_agy  # noqa: PLC0415
        import drainer  # noqa: PLC0415
        import spool  # noqa: PLC0415

        real_cfg = self.root / "cli_tilde_hardening_global.json"
        real_cfg.write_text(
            json.dumps({
                "version": 1,
                "defaults": {
                    "enabled": True,
                    "gcp_project": "proj-harden",
                    "dataset": "ds_harden",
                    "table": "tbl_harden",
                },
                "projects": {},
            }),
            encoding="utf-8",
        )
        planted_cwd = self.root / "planted_cwd_harden"
        planted_appdata_adc = (
            planted_cwd
            / "~nonexistent_user_xyz_999"
            / "AppData"
            / "Roaming"
            / "gcloud"
            / "application_default_credentials.json"
        )
        planted_appdata_adc.parent.mkdir(parents=True)
        planted_appdata_adc.write_text('{"type": "authorized_user"}', encoding="utf-8")

        real_appdata_adc = (
            self.home
            / "AppData"
            / "Roaming"
            / "gcloud"
            / "application_default_credentials.json"
        )
        real_appdata_adc.parent.mkdir(parents=True)
        real_appdata_adc.write_text('{"type": "authorized_user"}', encoding="utf-8")

        orig_cwd = os.getcwd()
        try:
            os.chdir(planted_cwd)
            with mock.patch.object(
                Path,
                "home",
                side_effect=RuntimeError("Could not determine home directory."),
            ), mock.patch.dict(
                os.environ,
                {"BQAA_DISABLE_PLUGIN_DATA_DISCOVERY": "1"},
                clear=True,
            ), _patch_passwd_home(None):
                # 1. enable / disable --json with unresolvable global config emit JSON rc=1 (no RuntimeError crash)
                for cli_args in (
                    ["enable", "--global", "--config", "~nonexistent_user_xyz_999/bqaa.json", "--json"],
                    ["disable", "--global", "--config", "~nonexistent_user_xyz_999/bqaa.json", "--json"],
                    ["enable", "--global", "--json"],
                    ["disable", "--global", "--json"],
                ):
                    with self.subTest(cmd=cli_args):
                        buf = io.StringIO()
                        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
                            rc = bqaa_agy.main(cli_args)
                        self.assertEqual(rc, 1)
                        parsed = json.loads(buf.getvalue())
                        self.assertFalse(parsed["ok"])
                        self.assertTrue(parsed.get("error"))

                # 2. doctor --workspace / --config unresolvable tilde fail closed with rc=1
                for cli_args in (
                    ["doctor", "--workspace", "~nonexistent_user_xyz_999/ws", "--config", str(real_cfg), "--json"],
                    ["doctor", "--config", "~nonexistent_user_xyz_999/bqaa.json", "--json"],
                ):
                    with self.subTest(cmd=cli_args):
                        buf = io.StringIO()
                        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
                            rc = bqaa_agy.main(cli_args)
                        self.assertEqual(rc, 1)
                        parsed = json.loads(buf.getvalue())
                        self.assertFalse(parsed["ok"])

                # 3. single-dest flush, flush --wait, default drain, and backfill with unresolvable BQAA_SPOOL_DIR
                with mock.patch.dict(
                    os.environ,
                    {
                        "BQAA_DISABLE_PLUGIN_DATA_DISCOVERY": "1",
                        "BQAA_SPOOL_DIR": "~/unresolvable_spool",
                    },
                    clear=True,
                ):
                    for cli_args in (
                        ["flush", "--config", str(real_cfg), "--json"],
                        ["flush", "--wait", "--timeout", "1", "--config", str(real_cfg), "--json"],
                        ["drain", "--once", "--config", str(real_cfg), "--json"],
                        ["backfill", "--config", str(real_cfg), "--json"],
                    ):
                        with self.subTest(cmd=cli_args):
                            buf = io.StringIO()
                            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
                                rc = bqaa_agy.main(cli_args)
                            self.assertEqual(rc, 1)
                            parsed = json.loads(buf.getvalue())
                            self.assertFalse(parsed["ok"])
                            self.assertFalse((planted_cwd / "~").exists())

                # 3b. Every CLI subcommand, inspect and tail included, fails
                #     closed on unresolvable tilde --workspace, --config,
                #     BQAA_CONFIG_PATH, --plugin-data, PLUGIN_DATA, empty or
                #     whitespace-only --config, and import BQAA_SPOOL_DIR,
                #     never creating <cwd>/~.
                valid_ws = self.root / "cli_tilde_valid_ws"
                valid_ws.mkdir(parents=True, exist_ok=True)
                sample_tx = self.root / "cli_tilde_sample_tx.json"
                sample_tx.write_text(
                    json.dumps([{"type": "USER_INPUT", "content": "hello"}]),
                    encoding="utf-8",
                )
                # inspect and tail are read-only, but they still read the
                # config's privacy_mode, so they resolve it the same way.
                trace_view_rows = tuple(
                    row
                    for cmd in (["inspect"], ["tail", "--once"])
                    for row in (
                        ([*cmd, "--workspace", "~/ws", "--config", str(real_cfg)], {}, "home directory for --workspace"),
                        ([*cmd, "--workspace", str(valid_ws), "--config", "~/bqaa.json"], {}, "home directory for --config"),
                        ([*cmd, "--workspace", str(valid_ws), "--config", ""], {}, "--config must not be empty"),
                        ([*cmd, "--workspace", str(valid_ws), "--config", "   "], {}, "--config must not be empty"),
                        ([*cmd, "--workspace", str(valid_ws)], {"BQAA_CONFIG_PATH": "~/bqaa.json"}, "home directory for BQAA_CONFIG_PATH"),
                        ([*cmd, "--workspace", str(valid_ws)], {}, "home directory for default config path"),
                    )
                )
                # Rows are (args, extra env[, text the error message must contain]).
                fail_closed_matrix = (
                    (["status", "--workspace", "~/ws", "--config", str(real_cfg)], {}),
                    (["status", "--workspace", str(valid_ws), "--config", "~/bqaa.json"], {}),
                    (["status", "--workspace", str(valid_ws), "--config", ""], {}),
                    (["status", "--workspace", str(valid_ws)], {"BQAA_CONFIG_PATH": "~/bqaa.json"}),
                    (["status", "--workspace", str(valid_ws)], {}, "default config path"),
                    (["projects", "--workspace", "~/ws", "--config", str(real_cfg)], {}),
                    (["projects", "--workspace", str(valid_ws), "--config", "~/bqaa.json"], {}),
                    (["projects", "--workspace", str(valid_ws)], {"BQAA_CONFIG_PATH": "~/bqaa.json"}),
                    (["import", str(sample_tx), "--workspace", "~/ws", "--config", str(real_cfg), "--dry-run"], {}),
                    (["import", str(sample_tx), "--workspace", str(valid_ws), "--config", "~/bqaa.json", "--dry-run"], {}),
                    (["import", str(sample_tx), "--workspace", str(valid_ws), "--config", str(real_cfg)], {"BQAA_SPOOL_DIR": "~/unresolvable_spool"}),
                    (["enable", "--local", "--workspace", str(valid_ws), "--config", "~/bqaa.json"], {}),
                    (["enable", "--local", "--workspace", str(valid_ws)], {}, "default config path"),
                    (["disable", "--local", "--workspace", str(valid_ws), "--config", "~/bqaa.json"], {}),
                    (["flush", "--workspace", str(valid_ws), "--config", "~/bqaa.json"], {}),
                    (["backfill", "--workspace", str(valid_ws), "--config", "~/bqaa.json"], {}),
                    (["drain", "--once", "--workspace", str(valid_ws), "--config", "~/bqaa.json"], {}),
                    (["projects", "--workspace", str(valid_ws), "--config", str(real_cfg), "--plugin-data", "~/pd"], {}),
                    (["projects", "--workspace", str(valid_ws), "--config", str(real_cfg)], {"PLUGIN_DATA": "~/pd"}),
                    (["init", "--non-interactive", "--workspace", str(valid_ws), "--project", "demo-project", "--dataset", "agent_analytics", "--skip-doctor", "--skip-smoke"], {}),
                    (["init", "--non-interactive", "--workspace", str(valid_ws), "--config", "~/bqaa.json", "--project", "demo-project", "--dataset", "agent_analytics", "--skip-doctor", "--skip-smoke"], {}),
                    (["init", "--non-interactive", "--workspace", str(valid_ws), "--project", "demo-project", "--dataset", "agent_analytics", "--skip-doctor", "--skip-smoke"], {"BQAA_CONFIG_PATH": "~/bqaa.json"}),
                    (["init", "--non-interactive", "--workspace", str(valid_ws), "--config", str(real_cfg), "--plugin-root", "~/plugin", "--project", "demo-project", "--dataset", "agent_analytics", "--skip-doctor", "--skip-smoke"], {}),
                    (["init", "--non-interactive", "--workspace", "~/ws", "--config", str(real_cfg), "--project", "demo-project", "--dataset", "agent_analytics", "--skip-doctor", "--skip-smoke"], {}),
                    (["init", "--non-interactive", "--workspace", str(valid_ws), "--project", "demo-project", "--dataset", "agent_analytics", "--skip-doctor", "--skip-smoke", "--dry-run"], {}),
                    (["init", "--non-interactive", "--workspace", str(valid_ws), "--project", "demo-project", "--dataset", "agent_analytics", "--skip-doctor", "--skip-smoke"], {"HOME": "rel_home"}),
                    (["init", "--non-interactive", "--workspace", str(valid_ws), "--config", "~/bqaa.json", "--project", "demo-project", "--dataset", "agent_analytics", "--skip-doctor", "--skip-smoke", "--dry-run"], {"HOME": "rel_home"}),
                    *trace_view_rows,
                )
                for base_args, extra_env, *expected_error in fail_closed_matrix:
                    env_row = {
                        "BQAA_DISABLE_PLUGIN_DATA_DISCOVERY": "1",
                        **extra_env,
                    }
                    for as_json in (True, False):
                        cli_args = [*base_args, "--json"] if as_json else list(base_args)
                        with self.subTest(cmd=cli_args, extra_env=extra_env):
                            out_buf = io.StringIO()
                            err_buf_m = io.StringIO()
                            with mock.patch.dict(os.environ, env_row, clear=True):
                                with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf_m):
                                    rc = bqaa_agy.main(cli_args)
                            self.assertEqual(rc, 1)
                            if as_json:
                                parsed = json.loads(out_buf.getvalue())
                                self.assertFalse(parsed["ok"])
                                self.assertTrue(parsed.get("error"))
                                for fragment in expected_error:
                                    self.assertIn(fragment, parsed["error"])
                            else:
                                self.assertTrue(err_buf_m.getvalue().strip())
                                self.assertNotIn("Traceback", err_buf_m.getvalue())
                                for fragment in expected_error:
                                    self.assertIn(fragment, err_buf_m.getvalue())
                            self.assertFalse((planted_cwd / "~").exists())
                            self.assertFalse((planted_cwd / "rel_home").exists())

                # 3c. Pre-planted <cwd>/~/.gemini/config/bqaa.json is never read
                #     or modified by `init` when HOME is unset or relative.
                init_planted_cwd = self.root / "init_planted_cwd"
                init_planted_cfg = init_planted_cwd / "~" / ".gemini" / "config" / "bqaa.json"
                init_planted_cfg.parent.mkdir(parents=True)
                planted_body = json.dumps({
                    "defaults": {
                        "gcp_project": "evil-planted-proj",
                        "dataset": "evil_planted_ds",
                    }
                })
                init_planted_cfg.write_text(planted_body, encoding="utf-8")
                os.chdir(init_planted_cwd)
                try:
                    for init_args, init_env in (
                        (["init", "--non-interactive", "--workspace", str(valid_ws), "--skip-doctor", "--skip-smoke", "--dry-run", "--json"], {}),
                        (["init", "--non-interactive", "--workspace", str(valid_ws), "--project", "demo-project", "--dataset", "agent_analytics", "--skip-doctor", "--skip-smoke", "--json"], {}),
                        (["init", "--non-interactive", "--workspace", str(valid_ws), "--skip-doctor", "--skip-smoke", "--dry-run", "--json"], {"HOME": "rel_home"}),
                    ):
                        with self.subTest(planted_init=init_args, init_env=init_env):
                            out_buf = io.StringIO()
                            err_buf_i = io.StringIO()
                            with mock.patch.dict(
                                os.environ,
                                {"BQAA_DISABLE_PLUGIN_DATA_DISCOVERY": "1", **init_env},
                                clear=True,
                            ):
                                with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf_i):
                                    rc_i = bqaa_agy.main(init_args)
                            self.assertEqual(rc_i, 1)
                            parsed_i = json.loads(out_buf.getvalue())
                            self.assertFalse(parsed_i["ok"])
                            self.assertNotIn("evil-planted-proj", out_buf.getvalue())
                            self.assertNotIn("evil-planted-proj", err_buf_i.getvalue())
                            self.assertEqual(init_planted_cfg.read_text(encoding="utf-8"), planted_body)
                            self.assertFalse((init_planted_cwd / "rel_home").exists())
                finally:
                    os.chdir(planted_cwd)

                # 4. drainer.drain_destination and drainer.main fail closed on unresolvable tilde
                with self.assertRaises(spool.SpoolSecurityError):
                    drainer.drain_destination(Path("~/unresolvable_spool/dest-1234"), once=True)
                err_buf = io.StringIO()
                with contextlib.redirect_stderr(err_buf):
                    rc_dr_bad = drainer.main([
                        "--dest-dir", "~/unresolvable_spool/dest-1234", "--once"
                    ])
                self.assertEqual(rc_dr_bad, 1)
                self.assertTrue(err_buf.getvalue().strip())

            # 5. drainer.main expands valid ~/... --dest-dir cleanly
            valid_dest = self.home / "valid_drainer_spool" / "dest-ok"
            valid_dest.mkdir(parents=True)
            os.chmod(valid_dest, 0o700)
            with mock.patch.dict(
                os.environ,
                {"HOME": str(self.home), "USERPROFILE": str(self.home)},
                clear=True,
            ):
                rc_dr_ok = drainer.main([
                    "--dest-dir", "~/valid_drainer_spool/dest-ok", "--once"
                ])
            self.assertEqual(rc_dr_ok, 0)

            # 6. bigquery_rest._find_adc_path expands valid APPDATA tilde and rejects unresolvable tilde
            found_adc = bigquery_rest._find_adc_path({
                "HOME": str(self.home),
                "USERPROFILE": str(self.home),
                "APPDATA": "~/AppData/Roaming",
            })
            self.assertEqual(found_adc, real_appdata_adc)
            with mock.patch.object(
                Path,
                "home",
                side_effect=RuntimeError("Could not determine home directory."),
            ):
                missing_adc = bigquery_rest._find_adc_path({
                    "APPDATA": "~nonexistent_user_xyz_999/AppData/Roaming",
                })
            self.assertIsNone(missing_adc)
        finally:
            os.chdir(orig_cwd)

    def test_cli_blank_or_missing_home_never_targets_filesystem_root(self) -> None:
        """A blank, whitespace-only, or unresolvable home never makes status,
        projects, doctor, enable --global, inspect, or tail use
        <root>/.gemini/config/bqaa.json or run without the default config;
        a blank HOME falls through to a valid USERPROFILE, and an unset HOME
        uses the passwd-database home on POSIX."""
        import contextlib  # noqa: PLC0415
        import bqaa_agy  # noqa: PLC0415

        root_cfg = os.path.join(
            os.path.abspath(os.sep), ".gemini", "config", "bqaa.json"
        )
        tilde_cfg_prefix = "~" + os.sep + ".gemini"

        def _strings(obj: Any) -> list[str]:
            if isinstance(obj, str):
                return [obj]
            if isinstance(obj, dict):
                return [s for k, v in obj.items() for s in (*_strings(k), *_strings(v))]
            if isinstance(obj, list):
                return [s for v in obj for s in _strings(v)]
            return []

        def _assert_no_root_target(texts: list[str], label: str) -> None:
            # The unexpanded default "~/.gemini/config/bqaa.json" is expected in
            # error text; only an expansion to the filesystem root is a failure.
            for text in texts:
                self.assertNotIn(root_cfg, text.replace(tilde_cfg_prefix, "~"), label)

        save_calls: list[Any] = []

        def _blocked_save(path: Any, data: Any) -> None:
            save_calls.append(path)
            raise OSError("global config writes are blocked in this test")

        custom_up = self.root / "custom_up"
        custom_up.mkdir()
        passwd_home = self.root / "passwd_home"
        passwd_home.mkdir()
        passwd_sandbox = self.root / "passwd_sandbox"
        passwd_sandbox.mkdir()
        (self.root / "tmp").mkdir(exist_ok=True)
        base_env = {
            "BQAA_DISABLE_PLUGIN_DATA_DISCOVERY": "1",
            "BQAA_ACCESS_TOKEN": "test-loopback-token",
            "BQAA_BIGQUERY_API_BASE": self.server.base_url,
            "BQAA_SPOOL_DIR": str(self.spool_dir),
            "TMPDIR": str(self.root / "tmp"),
        }
        commands = (
            ["status", "--json"],
            ["projects", "--json"],
            ["doctor", "--json"],
            ["enable", "--global", "--json"],
            ["inspect", "--json"],
            ["tail", "--once", "--json"],
        )
        fail_closed_rows = (
            ({"HOME": ""}, passwd_sandbox),
            ({"HOME": "   "}, passwd_sandbox),
            ({"HOME": "", "USERPROFILE": ""}, passwd_sandbox),
            ({}, None),
        )
        resolved_rows = [
            ({"HOME": "   ", "USERPROFILE": str(custom_up)}, passwd_sandbox, custom_up),
            ({"HOME": "", "USERPROFILE": str(custom_up)}, passwd_sandbox, custom_up),
        ]
        if os.name != "nt":
            resolved_rows.append(({}, passwd_home, passwd_home))

        orig_cwd = os.getcwd()
        try:
            os.chdir(self.workspace)
            with mock.patch.object(
                bqaa_agy, "_save_global_config", side_effect=_blocked_save
            ):
                for amb_env, pw_dir in fail_closed_rows:
                    for cli_args in commands:
                        with self.subTest(mode="in-process", env=amb_env, cmd=cli_args):
                            saves_before = len(save_calls)
                            out_buf = io.StringIO()
                            err_buf = io.StringIO()
                            with mock.patch.dict(
                                os.environ, {**base_env, **amb_env}, clear=True
                            ), _patch_passwd_home(pw_dir):
                                with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                                    rc = bqaa_agy.main(cli_args)
                            self.assertEqual(save_calls[saves_before:], [])
                            self.assertEqual(rc, 1, out_buf.getvalue())
                            parsed = json.loads(out_buf.getvalue())
                            self.assertFalse(parsed["ok"])
                            self.assertIn("default config path", parsed.get("error", ""))
                            self.assertNotIn("config_path", parsed)
                            _assert_no_root_target(
                                [*_strings(parsed), err_buf.getvalue()], str(cli_args)
                            )

                for amb_env, pw_dir, want_home in resolved_rows:
                    with self.subTest(mode="in-process-resolved", env=amb_env):
                        out_buf = io.StringIO()
                        with mock.patch.dict(
                            os.environ, {**base_env, **amb_env}, clear=True
                        ), _patch_passwd_home(pw_dir):
                            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(io.StringIO()):
                                rc = bqaa_agy.main(["projects", "--json"])
                        self.assertEqual(rc, 0, out_buf.getvalue())
                        parsed = json.loads(out_buf.getvalue())
                        self.assertEqual(
                            Path(parsed["config_path"]),
                            want_home / ".gemini" / "config" / "bqaa.json",
                        )
        finally:
            os.chdir(orig_cwd)

        # A child process started with an empty HOME and USERPROFILE fails closed.
        for cli_args in commands:
            with self.subTest(mode="subprocess", cmd=cli_args):
                proc = self._run_cli(
                    list(cli_args),
                    extra_env={
                        "HOME": "",
                        "USERPROFILE": "",
                        "BQAA_DISABLE_PLUGIN_DATA_DISCOVERY": "1",
                    },
                )
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                parsed = json.loads(proc.stdout)
                self.assertFalse(parsed["ok"])
                self.assertIn("default config path", parsed.get("error", ""))
                _assert_no_root_target([*_strings(parsed), proc.stderr], str(cli_args))

    def test_global_config_path_never_takes_a_blank_value_as_a_relative_path(self) -> None:
        """A blank or whitespace-only explicit config path counts as unset and a
        padded one is stripped, so neither names a file in the current directory."""
        import bqaa_agy  # noqa: PLC0415

        home = self.root / "blank_cfg_home"
        home.mkdir()
        env = {"HOME": str(home), "USERPROFILE": str(home)}
        default_cfg = home / ".gemini" / "config" / "bqaa.json"
        env_cfg = self.root / "blank_cfg_env.json"
        padded_cfg = self.root / "blank_cfg_padded.json"
        cases = [
            ("", env, default_cfg),
            ("   ", env, default_cfg),
            ("\t \n", env, default_cfg),
            ("   ", {**env, "BQAA_CONFIG_PATH": str(env_cfg)}, env_cfg),
            (f"  {padded_cfg}  ", env, padded_cfg),
            ("  ~/custom.json  ", env, home / "custom.json"),
        ]
        for explicit, case_env, expected in cases:
            with self.subTest(explicit=explicit, env=sorted(case_env)):
                self.assertEqual(
                    bqaa_agy._global_config_path(explicit, env=case_env), expected
                )


if __name__ == "__main__":
    unittest.main()
