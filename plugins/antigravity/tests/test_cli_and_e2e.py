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

import contextlib
import errno
import http.server
import inspect
import io
import json
import os
import re
import shlex
import shutil
import socket
import stat
import subprocess
import tempfile
import threading
import types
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
import state  # noqa: E402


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


def _windows_command_words(command: str) -> list[str]:
    """Splits ``command`` into the arguments a Windows program gets (its argv).

    These are the C runtime rules, which CommandLineToArgvW and
    subprocess.list2cmdline follow too: a space or tab outside double quotes
    ends an argument; 2n backslashes before a double quote give n backslashes,
    and the quote opens or closes a quoted part; 2n+1 give n backslashes and a
    literal quote; other backslashes are literal; inside a quoted part, two
    double quotes give a literal one. A quoted part can be empty, or be part of
    a longer argument.
    """
    words: list[str] = []
    word: list[str] = []
    started = quoted = False
    i = 0
    while i < len(command):
        char = command[i]
        if char == "\\":
            end = i
            while end < len(command) and command[end] == "\\":
                end += 1
            count = end - i
            if end < len(command) and command[end] == '"':
                word.append("\\" * (count // 2))
                if count % 2:
                    word.append('"')
                    end += 1
            else:
                word.append("\\" * count)
            started = True
            i = end
        elif char == '"':
            started = True
            if quoted and command[i + 1:i + 2] == '"':
                word.append('"')
                i += 2
            else:
                quoted = not quoted
                i += 1
        elif char in " \t" and not quoted:
            if started:
                words.append("".join(word))
                word, started = [], False
            i += 1
        else:
            word.append(char)
            started = True
            i += 1
    if started:
        words.append("".join(word))
    return words


class LoopbackBQServer:
    """Minimal loopback BigQuery REST v2 server for CLI E2E tests."""

    def __init__(self) -> None:
        self.inserted_rows: list[dict[str, Any]] = []
        # The Authorization header of each insertAll request.
        self.authorizations: list[str | None] = []
        self.insert_status = 200
        self.insert_body: Any = {}
        self.dataset_status = 200
        self.table_status = 200
        # How many insertAll requests still find no table, and the body of each
        # tables.insert request.
        self.missing_table_inserts = 0
        self.created_tables: list[Any] = []
        # The path of each GET request.
        self.gets: list[str] = []
        self._lock = threading.Lock()
        self._server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), self._make_handler()
        )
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

    def reset(self) -> None:
        with self._lock:
            self.inserted_rows = []
            self.authorizations = []
            self.insert_status = 200
            self.insert_body = {}
            self.dataset_status = 200
            self.table_status = 200
            self.missing_table_inserts = 0
            self.created_tables = []
            self.gets = []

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
                    parent.gets.append(self.path)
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
                    if self.path.endswith("/insertAll"):
                        parent.authorizations.append(self.headers.get("Authorization"))
                        if parent.missing_table_inserts > 0:
                            parent.missing_table_inserts -= 1
                            status = 404
                            resp_body = {"error": {"code": 404, "message": "Not found: Table p:ds.t"}}
                    elif self.path.endswith("/tables"):
                        parent.created_tables.append(parsed)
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
    _REAL_FSYNC_TESTS = frozenset({
        "test_disable_does_not_need_a_file_system_that_syncs",
        "test_disable_applies_on_a_file_system_without_fsync",
    })
    _shared_server: LoopbackBQServer

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls._shared_server = LoopbackBQServer()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._shared_server.close()
        super().tearDownClass()

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.workspace = self.root / "work" / "my-agy-app"
        self.workspace.mkdir(parents=True)
        self.config_path = self.home / ".gemini" / "config" / "bqaa.json"
        self.spool_dir = self.root / "spool"
        self._shared_server.reset()
        self.server = self._shared_server
        if self._testMethodName not in self._REAL_FSYNC_TESTS:
            for patcher in (
                mock.patch.object(os, "fsync", lambda _fd: None),
                mock.patch.object(state, "_fsync_dir", lambda _path: None),
                mock.patch.object(spool, "_fsync_dir", lambda _path: None),
            ):
                patcher.start()
                self.addCleanup(patcher.stop)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _run_cli(
        self,
        args: list[str],
        *,
        extra_env: dict[str, str] | None = None,
        cli_path: Path = _CLI_PATH,
        in_process: bool = True,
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
        if not in_process or cli_path != _CLI_PATH or not self.workspace.is_dir():
            return subprocess.run(
                [sys.executable, str(cli_path), *args],
                capture_output=True,
                text=True,
                env=env,
                cwd=str(self.workspace),
                check=False,
            )
        import bqaa_agy  # noqa: PLC0415

        prev_cwd = os.getcwd()
        out, err = io.StringIO(), io.StringIO()
        try:
            os.chdir(str(self.workspace))
            with (
                mock.patch.dict(os.environ, env, clear=True),
                mock.patch.object(sys, "argv", [str(cli_path), *args]),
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
            [sys.executable, str(cli_path), *args],
            rc,
            out.getvalue(),
            err.getvalue(),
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

    @staticmethod
    def _command_words(command: str) -> list[str]:
        """The arguments a shell passes for a suggested command line.

        A hint quoted for Windows (bqaa_agy._shell_arg follows the Windows rules)
        is split as a Windows program splits its command line, so a quoted path
        with a space, such as C:\\Temp Files\\ws, stays one argument.
        """
        import bqaa_agy  # noqa: PLC0415

        if bqaa_agy._windows_rules():
            return _windows_command_words(command)
        return shlex.split(command)

    @staticmethod
    @contextlib.contextmanager
    def _no_global_save() -> Any:
        """Makes both writers of the global config fail."""
        import bqaa_agy  # noqa: PLC0415
        import config  # noqa: PLC0415

        error = OSError("disk full")
        with mock.patch.object(
            config, "save_global_config", autospec=True, side_effect=error
        ), mock.patch.object(bqaa_agy, "_write_json_atomic", side_effect=error):
            yield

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
    def _resolver(fallback: bool) -> Any:
        """Runs bqaa_agy with config.py (False) or with its standalone fallback (True)."""
        import bqaa_agy  # noqa: PLC0415

        if not fallback:
            return contextlib.nullcontext()
        orig_import = bqaa_agy._import_sibling
        return mock.patch.object(
            bqaa_agy,
            "_import_sibling",
            side_effect=lambda n: None if n == "config" else orig_import(n),
        )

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

    def test_enable_warns_about_an_unset_destination(self) -> None:
        args = ["--workspace", str(self.workspace), "--config", str(self.config_path)]
        enabled = self._run_cli(["enable", *args])
        self.assertEqual(enabled.returncode, 0, enabled.stderr)
        self.assertIn("No GCP project", enabled.stdout)
        self.assertIn("--gcp-project", enabled.stdout)
        status = self._run_cli(["status", *args])
        self.assertEqual(status.returncode, 0, status.stderr)
        for result in (enabled, status):
            self.assertIn("<unset>.agent_analytics.agent_events", result.stdout)

    def test_enable_shows_saved_and_effective_dry_run(self) -> None:
        args = ["--workspace", str(self.workspace), "--config", str(self.config_path)]
        result = self._run_cli(
            ["enable", "--global", "--dry-run", *args],
            extra_env={"BQAA_PROJECT_ID": "demo-gcp", "BQAA_DRY_RUN": "false"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("demo-gcp.agent_analytics.agent_events", result.stdout)
        self.assertNotIn("No GCP project", result.stdout)
        self.assertIn("Saved dry_run=true", result.stdout)
        self.assertIn("dry_run=False", result.stdout)

        status = self._run_cli(["status", "--json", *args])
        self.assertEqual(status.returncode, 0, status.stderr)
        self.assertTrue(json.loads(status.stdout)["dry_run"])

    def test_enable_projects_status_disable_and_argparse_parity(self) -> None:
        # 1. Enable per-workspace project rule in global config (real subprocess E2E)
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
        ], in_process=False)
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
        ], in_process=False)
        r_after = self._run_cli([
            "status",
            "--json",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
        ], in_process=False)
        self.assertEqual(r_before.returncode, 0, r_before.stderr)
        self.assertEqual(r_after.returncode, 0, r_after.stderr)
        self.assertEqual(json.loads(r_before.stdout), json.loads(r_after.stdout))

        # 3. projects --json lists the configured project
        r_proj_before = self._run_cli(
            ["--json", "--config", str(self.config_path), "projects"],
            in_process=False,
        )
        r_proj_after = self._run_cli(
            ["projects", "--json", "--config", str(self.config_path)],
            in_process=False,
        )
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
        ], in_process=False)
        self.assertEqual(r_local.returncode, 0, r_local.stderr)
        local_file = self.workspace / ".agents" / "bqaa.json"
        self.assertTrue(local_file.is_file())
        self.assertEqual(json.loads(local_file.read_text(encoding="utf-8"))["agy_project"], "local-override")

        # 5. Disable --local and disable --global
        r_dis_local = self._run_cli(
            ["disable", "--local", "--workspace", str(self.workspace), "--json"],
            in_process=False,
        )
        self.assertEqual(r_dis_local.returncode, 0, r_dis_local.stderr)
        self.assertFalse(json.loads(local_file.read_text(encoding="utf-8"))["enabled"])

        r_dis_glob = self._run_cli(
            ["disable", "--global", "--config", str(self.config_path), "--json"],
            in_process=False,
        )
        self.assertEqual(r_dis_glob.returncode, 0, r_dis_glob.stderr)
        self.assertFalse(json.loads(self.config_path.read_text(encoding="utf-8"))["defaults"]["enabled"])

    # Per-project settings an alias key carries; none of them may be lost.
    _ALIAS_RULE: dict[str, Any] = {
        "gcp_project": "alias-gcp",
        "dataset": "alias_ds",
        "table": "alias_table",
        "access_token_command": ["alias-token", "print"],
        "agy_project": "alias-agy",
        "tags": {"team": "alias"},
    }
    _ROUTED_FIELDS = (
        "gcp_project",
        "dataset",
        "table",
        "access_token_command",
        "agy_project",
        "tags",
        "privacy_mode",
        "dry_run",
    )
    # A lost alias setting would fall back to empty or to populated global defaults.
    _DEFAULTS_VARIANTS: tuple[dict[str, Any], ...] = (
        {},
        {"gcp_project": "demo-gcp", "dataset": "ds", "table": "default_table"},
    )

    def _seed_project_rules(
        self, projects: dict[str, Any], *, defaults: dict[str, Any] | None = None
    ) -> None:
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps({
                "defaults": (
                    {"gcp_project": "demo-gcp", "dataset": "ds"} if defaults is None else defaults
                ),
                "projects": projects,
            }),
            encoding="utf-8",
        )

    def _saved_project_rules(self) -> dict[str, Any]:
        return json.loads(self.config_path.read_text(encoding="utf-8"))["projects"]

    def _cli_json(
        self, argv: list[str], *, extra_env: dict[str, str] | None = None
    ) -> dict[str, Any]:
        rc, out, err = self._main_in_process(
            [*argv, "--config", str(self.config_path), "--json"], extra_env=extra_env
        )
        self.assertEqual(rc, 0, out + err)
        return json.loads(out)

    def _routing(self, workspace: Path) -> dict[str, Any]:
        """The settings `status --json` resolves for `workspace`, other than `enabled`."""
        status = self._cli_json(["status", "--workspace", str(workspace)])
        return {field: status[field] for field in self._ROUTED_FIELDS}

    @staticmethod
    def _as_printed(rule: dict[str, Any], routing: dict[str, Any]) -> dict[str, Any]:
        """`rule` as `enable --json` prints it: the token command masked as `status` shows it."""
        return {**rule, "access_token_command": routing["access_token_command"]}

    def test_project_disable_and_enable_update_tilde_and_trailing_separator_aliases(self) -> None:
        """Project disable/enable update a key that spells the workspace differently in place."""
        ws = self.home / "proj"
        ws.mkdir()
        for alias in ("~/proj", str(ws) + os.sep):
            for defaults in self._DEFAULTS_VARIANTS:
                with self.subTest(alias=alias, defaults=defaults):
                    rule = {**self._ALIAS_RULE, "enabled": True, "privacy_mode": "metadata_only"}
                    self._seed_project_rules({alias: rule}, defaults=defaults)
                    before = self._routing(ws)
                    self.assertEqual(before["gcp_project"], "alias-gcp")

                    out = self._cli_json(["disable", "--workspace", str(ws)])
                    # No bare str(ws) key is added next to the alias.
                    self.assertEqual(
                        self._saved_project_rules(), {alias: {**rule, "enabled": False}}
                    )
                    self.assertFalse(self._cli_json(["status", "--workspace", str(ws)])["enabled"])
                    self.assertEqual((out["project_key"], out["aliases_updated"]), (alias, []))

                    out = self._cli_json(["enable", "--workspace", str(ws), "--dataset", "new_ds"])
                    self.assertEqual(
                        self._saved_project_rules(), {alias: {**rule, "dataset": "new_ds"}}
                    )
                    self.assertTrue(out["effective"]["enabled"])
                    # Settings the command did not ask to change (routing, tags, and the
                    # stricter privacy_mode) resolve exactly as before.
                    self.assertEqual(self._routing(ws), {**before, "dataset": "new_ds"})
                    self.assertEqual((out["project_key"], out["aliases_updated"]), (alias, []))
                    self.assertEqual(
                        out["entry"], self._as_printed({**rule, "dataset": "new_ds"}, before)
                    )

        # Text output names the key updated in place of the workspace path.
        self._seed_project_rules({"~/proj": {"enabled": True}})
        rc, text, err = self._main_in_process(
            ["disable", "--workspace", str(ws), "--config", str(self.config_path)]
        )
        self.assertEqual(rc, 0, text + err)
        self.assertIn("  project key : ~/proj", text)
        self.assertNotIn("  aliases     :", text)

    def test_project_disable_and_enable_update_symlink_alias_keys(self) -> None:
        """A symlink or target key keeps its settings through disable/enable from either path."""
        ws = self.root / "work" / "real-proj"
        ws.mkdir(parents=True)
        link = self.root / "proj-link"
        self._symlink_or_skip(ws, link)
        rule = {**self._ALIAS_RULE, "enabled": True}
        cases = [
            (defaults, key, command_ws)
            for defaults in self._DEFAULTS_VARIANTS
            for key in (str(link), str(ws))
            for command_ws in (ws, link)
        ]
        for defaults, key, command_ws in cases:
            with self.subTest(defaults=defaults, key=key, workspace=str(command_ws)):
                self._seed_project_rules({key: rule}, defaults=defaults)
                before = self._routing(link)
                self.assertEqual(before["gcp_project"], "alias-gcp")
                for command, enabled in (("disable", False), ("enable", True)):
                    out = self._cli_json([command, "--workspace", str(command_ws)])
                    self.assertEqual(
                        self._saved_project_rules(), {key: {**rule, "enabled": enabled}}
                    )
                    self.assertEqual((out["project_key"], out["aliases_updated"]), (key, []))
                    for open_ws in (ws, link):
                        status = self._cli_json(["status", "--workspace", str(open_ws)])
                        self.assertEqual(status["enabled"], enabled, str(open_ws))
                        self.assertEqual(
                            {field: status[field] for field in self._ROUTED_FIELDS},
                            before,
                            str(open_ws),
                        )

    def test_project_enable_through_tilde_or_home_path_keeps_the_alias_rule(self) -> None:
        """`enable --workspace ~/proj` or `<HOME>/proj` updates `~/proj` and adds no key."""
        ws = self.home / "proj"
        ws.mkdir()
        enabled_rule = {**self._ALIAS_RULE, "enabled": True}
        for defaults in self._DEFAULTS_VARIANTS:
            for spelling in ("~/proj", str(ws)):
                with self.subTest(defaults=defaults, workspace=spelling):
                    self._seed_project_rules({"~/proj": dict(self._ALIAS_RULE)}, defaults=defaults)
                    before = self._routing(ws)
                    self.assertEqual(before["gcp_project"], "alias-gcp")
                    out = self._cli_json(["enable", "--workspace", spelling])
                    self.assertEqual(self._saved_project_rules(), {"~/proj": enabled_rule})
                    self.assertEqual(self._routing(ws), before)
                    self.assertTrue(out["effective"]["enabled"])
                    self.assertEqual(
                        (out["effective"]["gcp_project"], out["effective"]["table"]),
                        ("alias-gcp", "alias_table"),
                    )
                    self.assertEqual(out["workspace"], str(ws))
                    self.assertEqual((out["project_key"], out["aliases_updated"]), ("~/proj", []))
                    self.assertEqual(out["entry"], self._as_printed(enabled_rule, before))

    def test_project_enable_and_disable_fill_a_bare_workspace_key_from_its_alias(self) -> None:
        """An existing bare `str(ws)` rule takes the settings only its alias carried."""
        ws = self.home / "proj"
        ws.mkdir()
        full = {**self._ALIAS_RULE, "enabled": True}
        copied = (
            "Copied access_token_command, agy_project, dataset, gcp_project, table, tags.team into "
        )
        for alias in ("~/proj", str(ws) + os.sep):
            for defaults in self._DEFAULTS_VARIANTS:
                with self.subTest(alias=alias, defaults=defaults):
                    self._seed_project_rules({alias: dict(full)}, defaults=defaults)
                    expected = self._routing(ws)
                    self._seed_project_rules(
                        {str(ws): {"enabled": False}, alias: dict(full)}, defaults=defaults
                    )
                    out = self._cli_json(["enable", "--workspace", str(ws)])
                    self.assertEqual(self._saved_project_rules(), {str(ws): full, alias: full})
                    self.assertEqual(self._routing(ws), expected)
                    self.assertTrue(out["effective"]["enabled"])
                    self.assertEqual(
                        (out["project_key"], out["aliases_updated"]), (str(ws), [alias])
                    )
                    self.assertEqual(out["entry"], self._as_printed(full, expected))
                    self.assertTrue(
                        any(notice.startswith(copied) for notice in out["notices"]),
                        out["notices"],
                    )
                    # Disabling and enabling again keeps both keys whole, with nothing to copy.
                    self._cli_json(["disable", "--workspace", str(ws)])
                    out = self._cli_json(["enable", "--workspace", str(ws)])
                    self.assertEqual(self._saved_project_rules(), {str(ws): full, alias: full})
                    self.assertEqual(self._routing(ws), expected)
                    self.assertEqual(out["notices"], [])

        # A value the keys disagree on stays as written and is reported; the rest is copied.
        self._seed_project_rules({"~/proj": dict(full)})
        expected = self._routing(ws)
        self._seed_project_rules(
            {str(ws): {"enabled": True, "agy_project": "proj"}, "~/proj": dict(full)}
        )
        rc, text, err = self._main_in_process(
            ["enable", "--workspace", str(ws), "--config", str(self.config_path)]
        )
        self.assertEqual(rc, 0, text + err)
        self.assertEqual(
            self._saved_project_rules(),
            {str(ws): {**full, "agy_project": "proj"}, "~/proj": full},
        )
        routing = self._routing(ws)
        routing.pop("agy_project")
        expected.pop("agy_project")
        self.assertEqual(routing, expected)
        self.assertIn("  aliases     : ~/proj", text)
        self.assertNotIn("  project key :", text)
        self.assertIn(") set different agy_project; only one of them applies", text)

        # disable fills the bare key the same way, so re-enabling either key keeps the routing.
        self._seed_project_rules({str(ws): {"enabled": True}, "~/proj": dict(full)})
        out = self._cli_json(["disable", "--workspace", str(ws)])
        off = {**full, "enabled": False}
        self.assertEqual(self._saved_project_rules(), {str(ws): off, "~/proj": off})
        self.assertEqual((out["project_key"], out["aliases_updated"]), (str(ws), ["~/proj"]))
        self.assertTrue(any(n.startswith(copied) for n in out["notices"]), out["notices"])

    def test_enable_masks_the_token_command_in_the_entry_it_prints(self) -> None:
        """`enable --json` masks `access_token_command` in `entry` as `status` does."""
        ws = self.home / "proj"
        ws.mkdir()
        command = ["ALIAS_TOKEN=alias-secret", "alias-token", "--token=alias-secret"]
        for argv, config in (
            (
                ["enable", "--workspace", str(ws)],
                {"projects": {"~/proj": {"access_token_command": command}}},
            ),
            (["enable", "--global"], {"defaults": {"access_token_command": command}}),
        ):
            with self.subTest(argv=argv):
                self.config_path.parent.mkdir(parents=True, exist_ok=True)
                self.config_path.write_text(json.dumps(config), encoding="utf-8")
                rc, out, err = self._main_in_process(
                    [*argv, "--config", str(self.config_path), "--json"]
                )
                self.assertEqual(rc, 0, out + err)
                self.assertNotIn("alias-secret", out)
                printed = json.loads(out)["entry"]["access_token_command"]
                self.assertEqual(printed[:2], ["ALIAS_TOKEN=[REDACTED]", "alias-token"])
                status = self._cli_json(["status", "--workspace", str(ws)])
                self.assertEqual(printed, status["access_token_command"])
                # The saved config keeps the command as written.
                self.assertIn("alias-secret", self.config_path.read_text(encoding="utf-8"))

    def test_reconciling_equivalent_keys_copies_the_strictest_value_and_keeps_conflicts(
        self,
    ) -> None:
        """A key lacking a setting takes the most restrictive key's value; conflicts stay."""
        import bqaa_agy  # noqa: PLC0415

        projects: dict[str, Any] = {
            "a": {"enabled": True, "dry_run": False, "tags": {"team": "a"}},
            "b": {"enabled": True, "dry_run": True, "tags": "not-a-map"},
            "c": {"enabled": True, "table": "t", "tags": {"team": "c", "env": "dev"}},
        }
        notices = bqaa_agy._reconcile_project_rules(projects, ["a", "b", "c"])
        self.assertEqual(
            projects,
            {
                "a": {
                    "enabled": True,
                    "dry_run": False,
                    "table": "t",
                    "tags": {"team": "a", "env": "dev"},
                },
                "b": {
                    "enabled": True,
                    "dry_run": True,
                    "table": "t",
                    "tags": {"env": "dev", "team": "a"},
                },
                # `b`'s dry_run fails closed, so it is copied into `c`, which left it out.
                "c": {
                    "enabled": True,
                    "table": "t",
                    "tags": {"team": "c", "env": "dev"},
                    "dry_run": True,
                },
            },
        )
        suffix = " from another key naming this workspace"
        self.assertEqual(
            notices,
            [
                "Copied table, tags.env into a" + suffix,
                "Copied table, tags.env, tags.team into b" + suffix,
                "Copied dry_run into c" + suffix,
                "Keys naming this workspace (a, b, c) set different dry_run, tags.team; "
                "only one of them applies, so edit them to match",
            ],
        )
        self.assertEqual(bqaa_agy._reconcile_project_rules(projects, ["a"]), [])

    def test_project_enable_and_disable_never_copy_a_looser_safety_setting(self) -> None:
        """A key that inherits safety settings from defaults or env keeps inheriting them."""
        ws = self.home / "proj"
        ws.mkdir()
        dest = {"gcp_project": "demo-gcp", "dataset": "ds"}
        loose = {
            "enabled": True,
            "dry_run": False,
            "privacy_mode": "full",
            "record_hostname": True,
            "allow_workspace_destination_override": True,
        }
        conflict = (
            ") set different allow_workspace_destination_override, dry_run, privacy_mode, "
            "record_hostname; only one of them applies"
        )
        floors = (
            ("defaults", {**dest, "dry_run": True, "privacy_mode": "metadata_only"}, None),
            ("env", dest, {"BQAA_DRY_RUN": "true", "BQAA_PRIVACY_MODE": "metadata_only"}),
        )
        for label, defaults, extra_env in floors:
            for alias in ("~/proj", str(ws) + os.sep):
                with self.subTest(floor=label, alias=alias):
                    self._seed_project_rules(
                        {alias: {"enabled": True}, str(ws): dict(loose)}, defaults=defaults
                    )
                    for argv, enabled in (
                        (["enable", "--tag", "team=x"], True),
                        (["disable"], False),
                    ):
                        out = self._cli_json([*argv, "--workspace", str(ws)], extra_env=extra_env)
                        saved = self._saved_project_rules()
                        # The alias still leaves the four settings to defaults and env.
                        self.assertEqual(
                            {field: saved[alias].get(field) for field in loose},
                            {**dict.fromkeys(loose), "enabled": enabled},
                        )
                        self.assertEqual(
                            {field: saved[str(ws)][field] for field in loose},
                            {**loose, "enabled": enabled},
                        )
                        self.assertEqual(len(out["notices"]), 1, out["notices"])
                        self.assertIn(conflict, out["notices"][0])
                        status = self._cli_json(
                            ["status", "--workspace", str(ws)], extra_env=extra_env
                        )
                        self.assertEqual(
                            (status["enabled"], status["dry_run"], status["privacy_mode"]),
                            (enabled, True, "metadata_only"),
                        )
                        if enabled:
                            effective = out["effective"]
                            self.assertEqual(
                                (effective["dry_run"], effective["privacy_mode"]),
                                (True, "metadata_only"),
                            )

    def test_status_ranks_a_rule_that_leaves_enabled_out_by_the_inherited_value(self) -> None:
        """A key without `enabled` that inherits a disable beats an enabling alias key."""
        import bqaa_agy  # noqa: PLC0415

        real_ws = self.root / "work" / "real-ws"
        real_ws.mkdir(parents=True)
        link = self.root / "ws-link"
        self._symlink_or_skip(real_ws, link)
        orig_import = bqaa_agy._import_sibling
        bare = {"gcp_project": "bare-gcp", "dataset": "ds"}
        alias_dest = {"gcp_project": "alias-gcp", "dataset": "ds"}
        aliases = (
            ("enabled", {"enabled": True}),
            ("dry_run", {"enabled": True, "dry_run": True}),
            ("privacy", {"enabled": True, "privacy_mode": "metadata_only"}),
        )
        dest = {"gcp_project": "demo-gcp", "dataset": "ds"}
        # (label, defaults, extra env, whether the key without `enabled` resolves enabled)
        floors = (
            ("defaults_disabled", {**dest, "enabled": False}, None, False),
            ("built_in", dest, None, False),
            # BQAA_TRACE_ENABLED=true enables a key that names a project.
            ("trace", {"dataset": "ds"}, {"BQAA_TRACE_ENABLED": "true"}, True),
        )
        keys = (str(real_ws), str(link))

        def status_of(via: Path, extra_env: dict[str, str] | None, fallback: bool) -> tuple:
            argv = ["status", "--workspace", str(via)]
            if fallback:
                with mock.patch.object(
                    bqaa_agy,
                    "_import_sibling",
                    side_effect=lambda n: None if n == "config" else orig_import(n),
                ):
                    status = self._cli_json(argv, extra_env=extra_env)
            else:
                status = self._cli_json(argv, extra_env=extra_env)
            return (
                status["enabled"],
                status["dry_run"],
                status["privacy_mode"],
                status["gcp_project"],
            )

        for label, defaults, extra_env, bare_enabled in floors:
            for shape, alias in aliases:
                for bare_key, alias_key in (keys, keys[::-1]):
                    self._seed_project_rules(
                        {bare_key: dict(bare), alias_key: {**alias, **alias_dest}},
                        defaults=defaults,
                    )
                    for via in (real_ws, link):
                        # The disabled key wins; otherwise the stricter alias does, and
                        # equally strict keys fall to the one spelled like the path used.
                        if not bare_enabled or (shape == "enabled" and bare_key == str(via)):
                            want = (bare_enabled, False, "full", "bare-gcp")
                        else:
                            want = (
                                True,
                                shape == "dry_run",
                                "metadata_only" if shape == "privacy" else "full",
                                "alias-gcp",
                            )
                        for fallback in (False, True):
                            with self.subTest(
                                floor=label,
                                alias=shape,
                                bare_key=bare_key,
                                via=str(via),
                                fallback=fallback,
                            ):
                                self.assertEqual(status_of(via, extra_env, fallback), want)

    def test_status_keeps_an_opt_out_or_stricter_alias_the_workspace_project_would_bypass(
        self,
    ) -> None:
        """A key the workspace project would enable never outranks an opt-out or stricter key."""
        import bqaa_agy  # noqa: PLC0415

        ws = self.home / "proj"
        ws.mkdir()
        (ws / ".bqaa.json").write_text(json.dumps({"gcp_project": "ws-proj"}), encoding="utf-8")
        orig_import = bqaa_agy._import_sibling
        alias_dest = {"gcp_project": "alias-proj", "dataset": "ds"}
        # (guarded key's rule, rule that leaves enabled out, (enabled, dry_run, privacy_mode))
        cases = (
            ({"enabled": False}, {"privacy_mode": "metadata_only"}, (False, False, "full")),
            ({"enabled": False}, {}, (False, False, "full")),
            ({"enabled": True, "dry_run": True, **alias_dest}, {}, (True, True, "full")),
            (
                {"enabled": True, "privacy_mode": "metadata_only", **alias_dest},
                {},
                (True, False, "metadata_only"),
            ),
        )
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        keys = ("~/proj", str(ws))
        argv = ["status", "--workspace", str(ws)]
        extra_env = {"BQAA_TRACE_ENABLED": "true"}
        for guarded, completed, want in cases:
            for guarded_key, completed_key in (keys, keys[::-1]):
                rules = [(guarded_key, guarded), (completed_key, completed)]
                for order, ordered in (("guarded_first", rules), ("completed_first", rules[::-1])):
                    self.config_path.write_text(
                        json.dumps({
                            "allow_workspace_destination_override": True,
                            "defaults": {"dataset": "ds"},
                            "projects": dict(ordered),
                        }),
                        encoding="utf-8",
                    )
                    for fallback in (False, True):
                        with self.subTest(
                            guarded=guarded, key=guarded_key, order=order, fallback=fallback
                        ):
                            if fallback:
                                with mock.patch.object(
                                    bqaa_agy,
                                    "_import_sibling",
                                    side_effect=lambda n: None if n == "config" else orig_import(n),
                                ):
                                    status = self._cli_json(argv, extra_env=extra_env)
                            else:
                                status = self._cli_json(argv, extra_env=extra_env)
                            got = (status["enabled"], status["dry_run"], status["privacy_mode"])
                            self.assertEqual(got, want)
                            # The workspace project applies under the top-level grant either way.
                            self.assertEqual(status["gcp_project"], "ws-proj")

    def test_reconciling_copies_only_fail_closed_safety_settings_per_field(self) -> None:
        """Each safety setting copies only a fail-closed value, chosen field by field."""
        import bqaa_agy  # noqa: PLC0415

        suffix = " from another key naming this workspace"
        conflict = (
            "Keys naming this workspace (a, b, c) set different {}; "
            "only one of them applies, so edit them to match"
        )
        projects: dict[str, Any] = {
            "a": {"enabled": True, "dry_run": True, "privacy_mode": "full"},
            "b": {"enabled": True, "privacy_mode": "metadata_only"},
            "c": {"enabled": True},
        }
        notices = bqaa_agy._reconcile_project_rules(projects, ["a", "b", "c"])
        # `c` takes dry_run from `a` and privacy_mode from `b`, never `a`'s "full".
        self.assertEqual(
            projects,
            {
                "a": {"enabled": True, "dry_run": True, "privacy_mode": "full"},
                "b": {"enabled": True, "privacy_mode": "metadata_only", "dry_run": True},
                "c": {"enabled": True, "dry_run": True, "privacy_mode": "metadata_only"},
            },
        )
        self.assertEqual(
            notices,
            [
                "Copied dry_run into b" + suffix,
                "Copied dry_run, privacy_mode into c" + suffix,
                conflict.format("privacy_mode"),
            ],
        )

        # A fail-closed spelling is copied as its canonical value, also over a value
        # the resolver ignores, while a loosening value is only reported, and so is
        # an ignored value when no key fails closed. An unrecognized privacy_mode
        # fails closed already, so it stays as written.
        projects = {
            "a": {
                "record_hostname": True,
                "allow_workspace_destination_override": False,
                "enabled": "off",
            },
            "b": {"privacy_mode": "bogus", "dry_run": "yes", "record_hostname": "sometimes"},
            "c": {"privacy_mode": " Metadata_Only "},
        }
        notices = bqaa_agy._reconcile_project_rules(projects, ["a", "b", "c"])
        self.assertEqual(
            projects,
            {
                "a": {
                    "record_hostname": True,
                    "allow_workspace_destination_override": False,
                    "enabled": "off",
                    "dry_run": True,
                    "privacy_mode": "metadata_only",
                },
                "b": {
                    "privacy_mode": "bogus",
                    "dry_run": "yes",
                    "record_hostname": "sometimes",
                    "allow_workspace_destination_override": False,
                    "enabled": False,
                },
                "c": {
                    "privacy_mode": " Metadata_Only ",
                    "allow_workspace_destination_override": False,
                    "dry_run": True,
                    "enabled": False,
                },
            },
        )
        self.assertEqual(
            notices,
            [
                "Copied dry_run, privacy_mode into a" + suffix,
                "Copied allow_workspace_destination_override, enabled into b" + suffix,
                "Copied allow_workspace_destination_override, dry_run, enabled into c" + suffix,
                conflict.format("record_hostname"),
            ],
        )

        # Null leaves a setting to be inherited too, so a fail-closed value replaces it.
        closed = {
            "privacy_mode": "metadata_only",
            "record_hostname": False,
            "allow_workspace_destination_override": False,
        }
        projects = {"a": {"enabled": True, **dict.fromkeys(closed)}, "b": {"enabled": True, **closed}}
        self.assertEqual(
            bqaa_agy._reconcile_project_rules(projects, ["a", "b"]),
            [
                "Copied allow_workspace_destination_override, privacy_mode, record_hostname into a"
                + suffix
            ],
        )
        self.assertEqual(projects["a"], {"enabled": True, **closed})

        # Keys that all inherit a safety setting agree, whether they leave it out or
        # give it a value the resolver ignores.
        projects = {"a": {"privacy_mode": " ", "dry_run": ""}, "b": {"record_hostname": None}}
        self.assertEqual(bqaa_agy._reconcile_project_rules(projects, ["a", "b"]), [])
        self.assertEqual(
            projects,
            {"a": {"privacy_mode": " ", "dry_run": ""}, "b": {"record_hostname": None}},
        )

        # An unrecognized privacy_mode counts as metadata_only for a key that lacks one.
        projects = {"a": {"privacy_mode": "metadata-only"}, "b": {}}
        self.assertEqual(
            bqaa_agy._reconcile_project_rules(projects, ["a", "b"]),
            ["Copied privacy_mode into b" + suffix],
        )
        self.assertEqual(
            projects, {"a": {"privacy_mode": "metadata-only"}, "b": {"privacy_mode": "metadata_only"}}
        )

    def test_project_key_with_an_unknown_tilde_user_is_skipped_by_every_command(self) -> None:
        """A `~user` key naming no account here never breaks status, projects or enable."""
        ws = self.home / "proj"
        ws.mkdir()
        unknown = "~bqaa-no-such-user/other"
        self._seed_project_rules(
            {unknown: {"enabled": True}, str(ws): {"enabled": True, "agy_project": "abs"}}
        )
        status = self._cli_json(["status", "--workspace", str(ws)])
        self.assertEqual((status["enabled"], status["agy_project"]), (True, "abs"))
        listing = self._cli_json(["projects", "--workspace", str(ws)])
        self.assertEqual(
            [(row["workspace"], row["agy_project"]) for row in listing["projects"]],
            [(str(ws), "abs")],
        )
        self.assertEqual(
            listing["warnings"],
            [f"Skipped project rule {unknown}: its path cannot be resolved"],
        )
        out = self._cli_json(["enable", "--workspace", str(ws), "--dataset", "new_ds"])
        self.assertEqual((out["effective"]["dataset"], out["aliases_updated"]), ("new_ds", []))
        out = self._cli_json(["disable", "--workspace", str(ws)])
        self.assertEqual((out["project_key"], out["aliases_updated"]), (str(ws), []))
        self.assertFalse(self._cli_json(["status", "--workspace", str(ws)])["enabled"])
        self.assertEqual(self._saved_project_rules()[unknown], {"enabled": True})

    def test_config_path_with_an_unknown_tilde_user_exits_cleanly(self) -> None:
        """`--config` or BQAA_CONFIG_PATH naming an unknown `~user` exits 1 with an error."""
        import bqaa_agy  # noqa: PLC0415
        import config  # noqa: PLC0415

        bad = "~bqaa-no-such-user/bqaa.json"
        ws_args = ["--workspace", str(self.workspace), "--json"]
        for argv, extra_env, label in (
            (["status", "--config", bad, *ws_args], None, "--config"),
            (["enable", "--config", bad, *ws_args], None, "--config"),
            (["status", *ws_args], {"BQAA_CONFIG_PATH": bad}, "BQAA_CONFIG_PATH"),
            (["projects", *ws_args], {"BQAA_CONFIG_PATH": bad}, "BQAA_CONFIG_PATH"),
        ):
            with self.subTest(command=argv[0], source=label):
                rc, out, err = self._main_in_process(argv, extra_env=extra_env)
                self.assertEqual(rc, 1, out + err)
                self.assertIn(f"Invalid {label} path", json.loads(out)["error"])
        self.assertFalse(self.config_path.exists())
        proc = self._run_cli(["status", "--config", bad, "--workspace", str(self.workspace)])
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("Invalid --config path", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

        # On Windows `~name` expands only for the current user (USERNAME or USER).
        try:
            import pwd  # noqa: PLC0415

            # An account that exists here, so only the Windows rule can refuse it.
            other = pwd.getpwuid(0).pw_name
        except (ImportError, KeyError):
            other = "otheruser"
        win_env = {"USERPROFILE": "C:\\Users\\runneradmin", "USERNAME": "runneradmin"}
        with mock.patch.object(config, "_IS_WINDOWS", True, create=True):
            with mock.patch.object(bqaa_agy, "_IS_WINDOWS", True, create=True):
                rc, out, err = self._main_in_process(
                    ["status", "--config", f"~{other}/bqaa.json", *ws_args], extra_env=win_env
                )
        self.assertEqual(rc, 1, out + err)
        self.assertIn("Invalid --config path", json.loads(out)["error"])

    def test_projects_resolves_a_tilde_key_alike_without_the_config_module(self) -> None:
        """`projects` resolves a `~/proj` key at `<HOME>/proj` in both resolvers."""
        import bqaa_agy  # noqa: PLC0415

        ws = self.home / "proj"
        (ws / ".agents").mkdir(parents=True)
        orig_import = bqaa_agy._import_sibling
        rule = {**self._ALIAS_RULE, "enabled": True, "privacy_mode": "metadata_only"}
        self._seed_project_rules({"~/proj": rule})
        argv = ["projects", "--workspace", str(self.workspace)]
        # A workspace-local opt-out under `<HOME>/proj` applies in both resolvers too.
        for local_optout in (False, True):
            if local_optout:
                (ws / ".agents" / "bqaa.json").write_text(
                    json.dumps({"enabled": False}), encoding="utf-8"
                )
            with self.subTest(local_optout=local_optout):
                expected = self._cli_json(argv)["projects"]
                with mock.patch.object(
                    bqaa_agy,
                    "_import_sibling",
                    side_effect=lambda n: None if n == "config" else orig_import(n),
                ):
                    got = self._cli_json(argv)["projects"]
                self.assertEqual(got, expected)
                self.assertEqual(
                    [(row["workspace"], row["enabled"], row["gcp_project"]) for row in got],
                    [("~/proj", not local_optout, "alias-gcp")],
                )

    def test_doctor_fails_on_a_relative_spool_dir_or_state_dir(self) -> None:
        """Each relative dir fails doctor, by name but without its value."""
        fixture = self._make_valid_plugin_fixture()
        common = ["--config", str(self.config_path), "--workspace", str(self.workspace)]
        self._run_cli(["enable", *common, "--gcp-project", "demo-gcp", "--dataset", "ds"])
        saved = json.loads(self.config_path.read_text(encoding="utf-8"))
        doctor = ["doctor", *common, "--plugin-root", str(fixture)]
        absolute = str(self.root / "abs")
        cases = (
            ({"spool_dir": "./rel-private"}, {}, ["spool_dir in global:defaults"]),
            ({"state_dir": "./rel-private"}, {}, ["state_dir in global:defaults"]),
            ({}, {"BQAA_SPOOL_DIR": "rel-private"}, ["BQAA_SPOOL_DIR"]),
            ({}, {"BQAA_STATE_DIR": "rel-private"}, ["BQAA_STATE_DIR"]),
            (
                {"spool_dir": "./rel-private", "state_dir": absolute},
                {"BQAA_STATE_DIR": "rel-private"},
                ["spool_dir in global:defaults", "BQAA_STATE_DIR"],
            ),
        )
        for defaults, env, settings in cases:
            with self.subTest(defaults=defaults, env=env):
                self.config_path.write_text(
                    json.dumps({**saved, "defaults": {**saved.get("defaults", {}), **defaults}}),
                    encoding="utf-8",
                )
                result = self._run_cli([*doctor, "--json"], extra_env=env)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                payload = json.loads(result.stdout)
                self.assertFalse(payload["ok"])
                failed = [c for c in payload["checks"] if not c["ok"]]
                self.assertEqual([c["name"] for c in failed], ["data_dirs"])
                self.assertFalse(failed[0]["advisory"])
                for setting in settings:
                    self.assertIn(setting, failed[0]["detail"])
                text = self._run_cli(doctor, extra_env=env)
                self.assertEqual(text.returncode, 1, text.stdout + text.stderr)
                self.assertIn("Doctor summary: FAIL", text.stdout)
                self.assertIn("[FAIL] data_dirs: ", text.stdout)
                status = self._run_cli(["status", *common, "--json"], extra_env=env)
                self.assertEqual(len(json.loads(status.stdout)["warnings"]), len(settings))
                for shown in (result.stdout, text.stdout, status.stdout):
                    self.assertNotIn("rel-private", shown)

        self.config_path.write_text(
            json.dumps({
                **saved, "defaults": {"spool_dir": "~/abs-spool", "state_dir": absolute}
            }),
            encoding="utf-8",
        )
        fixed = self._run_cli([*doctor, "--json"], extra_env={"BQAA_SPOOL_DIR": ""})
        self.assertEqual(fixed.returncode, 0, fixed.stdout + fixed.stderr)

    def test_workspace_tilde_expands_against_home_then_userprofile(self) -> None:
        """`--workspace ~/proj` expands like project keys do: HOME, then USERPROFILE."""
        import bqaa_agy  # noqa: PLC0415

        profile = self.root / "profile"
        for env, home in (
            ({"HOME": str(self.home), "USERPROFILE": str(profile)}, self.home),
            ({"USERPROFILE": str(profile)}, profile),
        ):
            with self.subTest(env=sorted(env)):
                with mock.patch.dict(os.environ, env):
                    if "HOME" not in env:
                        os.environ.pop("HOME", None)
                    got = bqaa_agy._normalize_workspace("~/proj")
                    expanded = bqaa_agy._expand_user_path("~/proj", os.environ)
                self.assertEqual(got, Path(os.path.abspath(os.path.join(str(home), "proj"))))
                self.assertEqual(got, Path(os.path.abspath(expanded)))

        # A `~user` that cannot be expanded is reported cleanly instead of guessed at.
        rc, out, err = self._main_in_process(
            ["status", "--workspace", "~bqaa-no-such-user/proj", "--json"]
        )
        self.assertEqual(rc, 1, out + err)
        self.assertIn("Invalid --workspace path", json.loads(out)["error"])

    def test_status_and_doctor_flag_an_unrecognized_enabled(self) -> None:
        """An enabled or BQAA_TRACE_ENABLED typo shows in `status` and in `doctor`.

        `doctor` warns while the typo keeps tracing off, and fails while a layer
        that takes precedence keeps it on, as other checks do.
        """
        import bqaa_agy  # noqa: PLC0415

        local = self.workspace / ".agents" / "bqaa.json"
        local.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        typo, on = {"enabled": "falze"}, {"enabled": True}
        # (layer, defaults, project rule, workspace-local config, environment, tracing on,
        #  named in the warning)
        cases: tuple[tuple[str, dict, dict, dict, dict, bool, str], ...] = (
            ("defaults", typo, {}, {}, {}, False, "global:defaults"),
            ("defaults, rule on", typo, on, {}, {}, True, "global:defaults"),
            ("rule", on, typo, {}, {}, False, "global:project"),
            ("local", on, {}, typo, {}, False, "workspace-local enabled"),
            ("env", on, {}, {}, {"BQAA_TRACE_ENABLED": "disabled"}, False, "BQAA_TRACE_ENABLED"),
        )
        where = ["--config", str(self.config_path), "--workspace", str(self.workspace)]

        def write(defaults: dict, rule: dict, ws_layer: dict) -> None:
            dest = {"gcp_project": "demo-gcp", "dataset": "agent_analytics"}
            self.config_path.write_text(
                json.dumps({
                    "defaults": {**dest, **defaults}, "projects": {str(self.workspace): rule}
                }),
                encoding="utf-8",
            )
            local.write_text(json.dumps(ws_layer), encoding="utf-8")

        for layer, defaults, rule, ws_layer, env, enabled, named in cases:
            write(defaults, rule, ws_layer)
            for fallback in (False, True):
                with self.subTest(layer=layer, fallback=fallback):
                    with self._resolver(fallback):
                        rc_s, out_s, err_s = self._main_in_process(
                            ["status", "--json", *where], extra_env=env
                        )
                        rc_j, out_j, err_j = self._main_in_process(
                            ["doctor", "--json", *where], extra_env=env
                        )
                        rc_t, out_t, err_t = self._main_in_process(
                            ["doctor", *where], extra_env=env
                        )
                    self.assertEqual(rc_s, 0, out_s + err_s)
                    status = json.loads(out_s)
                    self.assertIs(status["enabled"], enabled)
                    self.assertEqual(len(status["warnings"]), 1, status["warnings"])
                    self.assertIn(named, status["warnings"][0])

                    self.assertEqual((rc_j, rc_t), (int(enabled),) * 2, out_j + err_j + err_t)
                    doctor = json.loads(out_j)
                    self.assertIs(doctor["ok"], not enabled)
                    self.assertEqual(
                        [c for c in doctor["checks"] if not c["ok"]],
                        [{
                            "name": "enabled",
                            "ok": False,
                            "advisory": not enabled,
                            "detail": status["warnings"][0],
                        }],
                    )
                    marker = "FAIL" if enabled else "WARN"
                    self.assertIn(f"  [{marker}] enabled: {status['warnings'][0]}\n", out_t)

        # A key that quotes the warning is no typo, and a valid value adds no check.
        quoted = (
            "Invalid workspace-local enabled value: failing closed with enabled=false "
            "(expected true or false)"
        )
        for ws_layer in ({}, {"enabled": "no"}, {quoted: 1}):
            with self.subTest(ws_layer=ws_layer):
                write(on, {}, ws_layer)
                rc, out, err = self._main_in_process(["doctor", "--json", *where])
                self.assertEqual(rc, 0, out + err)
                self.assertNotIn("enabled", [c["name"] for c in json.loads(out)["checks"]])

        # Between keys that name one folder, it is copied as the false it counts as.
        projects: dict[str, Any] = {"a": {"enabled": "falze"}, "b": {}}
        bqaa_agy._reconcile_project_rules(projects, ["a", "b"])
        self.assertEqual(projects, {"a": {"enabled": "falze"}, "b": {"enabled": False}})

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

        # Valid offline + live doctor (real subprocess E2E)
        r_ok = self._run_cli([
            "doctor",
            "--live",
            "--json",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
            "--plugin-root", str(fixture),
        ], in_process=False)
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

    def test_doctor_fails_config_resolution_on_invalid_destination_identifiers(self) -> None:
        """An invalid project, dataset, table, or location fails config_resolution.

        It fails wherever the value comes from, a config file or the environment.
        While tracing is off the check still fails, but only as a warning, as
        nothing is uploaded.
        """
        fixture = self._make_valid_plugin_fixture()
        valid = {
            "gcp_project": "demo-gcp",
            "dataset": "agent_analytics",
            "table": "agent_events",
            "location": "US",
        }
        secret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        # (settings saved, environment, what the detail says)
        cases: tuple[tuple[dict[str, str], dict[str, str], list[str]], ...] = (
            ({}, {}, []),
            ({"gcp_project": "bad project!"}, {}, ["Invalid gcp_project 'bad project!'"]),
            ({"dataset": "agent-analytics"}, {}, ["Invalid dataset 'agent-analytics'"]),
            ({"table": "bad.table"}, {}, ["Invalid table 'bad.table'"]),
            ({"location": "US;x"}, {}, ["Invalid BigQuery location 'US;x'"]),
            (
                {"gcp_project": "bad project!", "dataset": "bad-dataset!"},
                {},
                ["Invalid gcp_project 'bad project!'", "Invalid dataset 'bad-dataset!'"],
            ),
            ({}, {"BQAA_DATASET": "env-ds"}, ["Invalid dataset 'env-ds'"]),
            ({"location": secret}, {}, ["Invalid BigQuery location"]),
        )
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        for enabled in (True, False):
            for saved, env, named in cases:
                with self.subTest(enabled=enabled, saved=saved, env=env):
                    self.config_path.write_text(
                        json.dumps({"defaults": {"enabled": enabled, **valid, **saved}}),
                        encoding="utf-8",
                    )
                    argv = [
                        "doctor", "--config", str(self.config_path),
                        "--workspace", str(self.workspace), "--plugin-root", str(fixture),
                    ]
                    rc, out, err = self._main_in_process([*argv, "--json"], extra_env=env)
                    checks = {c["name"]: c for c in json.loads(out)["checks"]}
                    check = checks["config_resolution"]
                    self.assertEqual(check["ok"], not named, check)
                    for problem in named:
                        self.assertIn(problem, check["detail"])
                    self.assertEqual(rc, 1 if named and enabled else 0, out + err)
                    self.assertNotIn(secret, out + err)

                    rc, out, err = self._main_in_process(argv, extra_env=env)
                    marker = "PASS" if not named else ("FAIL" if enabled else "WARN")
                    self.assertIn(f"  [{marker}] config_resolution: ", out)
                    self.assertEqual(rc, 1 if named and enabled else 0, out + err)
                    self.assertNotIn(secret, out + err)

    def test_invalid_destination_errors_hide_a_secret_beside_hidden_characters(self) -> None:
        """No command shows a secret that a hidden character splits or stands before.

        The value is quoted in the error, where such a character would turn into
        text such as `\\u200b` and keep the secret from being recognized. Left out,
        it would glue the secret to the text before it, with the same result.
        """
        secret = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        flags = {
            "gcp_project": "--gcp-project",
            "dataset": "--dataset",
            "table": "--table",
            "location": "--location",
        }
        valid = {"enabled": True, "gcp_project": "demo-gcp", "dataset": "ds"}
        cfg = self.root / "split-cfg" / "bqaa.json"
        cfg.parent.mkdir()
        where = ["--config", str(cfg), "--workspace", str(self.workspace)]
        values = [
            f"ghp_{split}{secret}!"
            for split in ("\x07", "\x1b[31m", "\x85", "\u200b", "\u034f", "\u2028", "\xa0", "\n")
        ]
        for sep in ("\n", "\t", "\x1b[31m", "\u200b"):
            values += [f"rpt{sep}ghp_{secret}", f"Bearer{sep}{secret}"]
        for value in values:
            for name, flag in flags.items():
                for as_json in ([], ["--json"]):
                    with self.subTest(value=ascii(value), name=name, as_json=as_json):
                        cfg.unlink(missing_ok=True)
                        rc, out, err = self._main_in_process(
                            ["enable", *where, flag, value, *as_json]
                        )
                        self.assertEqual(rc, 1, out + err)
                        self.assertFalse(cfg.exists())
                        shown = out + err

                        cfg.write_text(
                            json.dumps({"defaults": {**valid, name: value}}), encoding="utf-8"
                        )
                        rc, out, err = self._main_in_process(["doctor", *where, *as_json])
                        self.assertEqual(rc, 1, out + err)
                        (line,) = [ln for ln in out.splitlines() if "Invalid " in ln]
                        shown += line + err

                        cfg.write_text(json.dumps({"defaults": valid}), encoding="utf-8")
                        rc, out, err = self._main_in_process(
                            ["init-views", "--dry-run", *where, "--views-dataset", value, *as_json]
                        )
                        self.assertEqual(rc, 1, out + err)
                        shown += out + err
                        self.assertEqual(shown.count("[REDACTED"), 3, shown)
                        for part in (secret[:12], secret[-12:]):
                            self.assertNotIn(part, shown)

    def test_enable_and_doctor_run_without_sql_dry_run(self) -> None:
        """Both still check the location when the SQL dry-run tool is not installed."""
        plugin = self._make_valid_plugin_fixture()
        shutil.rmtree(plugin / "scripts")
        shutil.copytree(
            _SCRIPTS_DIR, plugin / "scripts",
            ignore=shutil.ignore_patterns("sql_dry_run.py", "__pycache__"),
        )
        where = ["--config", str(self.config_path), "--workspace", str(self.workspace)]
        good = ["--gcp-project", "demo-gcp", "--dataset", "ds"]
        for argv, rc, shown in (
            (["enable", *good], 0, "Enabled BigQuery Agent Analytics"),
            (["enable", "--location", "EU"], 0, "Enabled BigQuery Agent Analytics"),
            (["enable", "--location", "E U"], 1, "Invalid BigQuery location 'E U'"),
            (["doctor"], 0, "[PASS] config_resolution"),
        ):
            with self.subTest(argv=argv):
                proc = self._run_cli([*argv, *where], cli_path=plugin / "scripts" / "bqaa_agy.py")
                self.assertNotIn("Traceback", proc.stderr)
                self.assertEqual(proc.returncode, rc, proc.stdout + proc.stderr)
                self.assertIn(shown, proc.stdout + proc.stderr)

    def test_doctor_live_sends_nothing_for_an_invalid_destination(self) -> None:
        """`doctor --live` gets no token and sends no request for an invalid name.

        `..` is not escaped in a URL, so the request would be for something else.
        The location is not part of any request, so an invalid one stops nothing.
        """
        import bqaa_agy  # noqa: PLC0415

        valid = {"enabled": True, "gcp_project": "demo-gcp", "dataset": "ds", "table": "t"}
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        argv = [
            "doctor", "--live", "--json", "--config", str(self.config_path),
            "--workspace", str(self.workspace),
            "--plugin-root", str(self._make_valid_plugin_fixture()),
        ]
        provider = bqaa_agy._bq_rest.TokenProvider
        client = bqaa_agy._bq_rest.BigQueryRestClient
        for saved, sends in (
            ({"gcp_project": ".."}, False),
            ({"dataset": "agent-analytics"}, False),
            ({"table": "."}, False),
            ({"gcp_project": "..", "dataset": "agent-analytics", "table": ".."}, False),
            ({"location": "U S"}, True),
            ({}, True),
        ):
            with self.subTest(saved=saved):
                self.config_path.write_text(
                    json.dumps({"defaults": {**valid, **saved}}), encoding="utf-8"
                )
                self.server.gets.clear()
                with mock.patch.object(
                    provider, "get_token", autospec=True, side_effect=provider.get_token
                ) as get_token, mock.patch.object(
                    client, "check_access", autospec=True, side_effect=client.check_access
                ) as check_access:
                    rc, out, err = self._main_in_process(argv)
                checks = {c["name"]: c for c in json.loads(out)["checks"]}
                live = checks["live_bigquery"]
                self.assertEqual(checks["config_resolution"]["ok"], not saved, out + err)
                self.assertEqual(rc, 1 if saved else 0, out + err)
                self.assertEqual((live["ok"], live["advisory"]), (sends, False), live)
                self.assertEqual(check_access.call_count, int(sends))
                self.assertEqual(get_token.called, sends)
                self.assertEqual(bool(self.server.gets), sends, self.server.gets)

    def test_status_and_doctor_flag_an_unrecognized_privacy_mode(self) -> None:
        """A privacy_mode typo shows as metadata_only, with a warning, and fails `doctor`.

        As with the other settings `doctor` checks, it is only a warning while
        tracing is off.
        """
        local = self.workspace / ".agents" / "bqaa.json"
        local.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        typo = {"privacy_mode": "metadata-only"}
        # (layer, defaults, project rule, workspace-local config, environment, named in the warning)
        cases: tuple[tuple[str, dict, dict, dict, dict, str], ...] = (
            ("defaults", typo, {}, {}, {}, "global:defaults"),
            ("rule", {}, typo, {}, {}, "global:project"),
            ("local", {}, {}, typo, {}, "workspace-local privacy_mode"),
            ("env", {}, {}, {}, {"BQAA_PRIVACY_MODE": "metadata-only"}, "BQAA_PRIVACY_MODE"),
        )
        where = ["--config", str(self.config_path), "--workspace", str(self.workspace)]

        def write(enabled: bool, defaults: dict, rule: dict, ws_layer: dict) -> None:
            dest = {"enabled": enabled, "gcp_project": "demo-gcp", "dataset": "agent_analytics"}
            self.config_path.write_text(
                json.dumps({
                    "defaults": {**dest, **defaults},
                    "projects": {str(self.workspace): rule},
                }),
                encoding="utf-8",
            )
            local.write_text(json.dumps(ws_layer), encoding="utf-8")

        for layer, defaults, rule, ws_layer, env, named in cases:
            for enabled in (True, False):
                for fallback in (False, True):
                    with self.subTest(layer=layer, enabled=enabled, fallback=fallback):
                        write(enabled, defaults, rule, ws_layer)
                        with self._resolver(fallback):
                            rc_s, out_s, err_s = self._main_in_process(
                                ["status", "--json", *where], extra_env=env
                            )
                            rc_j, out_j, err_j = self._main_in_process(
                                ["doctor", "--json", *where], extra_env=env
                            )
                            rc_t, out_t, err_t = self._main_in_process(
                                ["doctor", *where], extra_env=env
                            )
                        self.assertEqual(rc_s, 0, out_s + err_s)
                        status = json.loads(out_s)
                        self.assertEqual(status["privacy_mode"], "metadata_only")
                        self.assertEqual(len(status["warnings"]), 1, status["warnings"])
                        self.assertIn(named, status["warnings"][0])

                        self.assertEqual((rc_j, rc_t), (int(enabled),) * 2, out_j + err_j + err_t)
                        doctor = json.loads(out_j)
                        self.assertIs(doctor["ok"], not enabled)
                        self.assertEqual(
                            [c for c in doctor["checks"] if not c["ok"]],
                            [{
                                "name": "privacy_mode",
                                "ok": False,
                                "advisory": not enabled,
                                "detail": status["warnings"][0],
                            }],
                        )
                        marker = "FAIL" if enabled else "WARN"
                        self.assertIn(
                            f"  [{marker}] privacy_mode: {status['warnings'][0]}\n", out_t
                        )

        # A key that quotes the warning is no typo, and a valid mode adds no check.
        quoted = (
            "Invalid BQAA_PRIVACY_MODE value: failing closed with privacy_mode=metadata_only "
            "(expected full or metadata_only)"
        )
        for ws_layer in ({}, {"privacy_mode": "metadata_only"}, {quoted: 1}):
            with self.subTest(ws_layer=ws_layer):
                write(True, {}, {}, ws_layer)
                rc, out, err = self._main_in_process(["doctor", "--json", *where])
                self.assertEqual(rc, 0, out + err)
                self.assertNotIn("privacy_mode", [c["name"] for c in json.loads(out)["checks"]])

    def test_blank_plugin_root_is_an_error_not_the_default_plugin(self) -> None:
        """doctor, init and init-views refuse a blank --plugin-root before any check.

        An empty value must not fall back to this plugin's own dir, and a
        whitespace-only one must not name a dir in the current directory.
        """
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps({
                "version": 1,
                "defaults": {
                    "enabled": True,
                    "gcp_project": "demo-gcp",
                    "dataset": "agent_analytics",
                    "table": "agent_events",
                },
                "projects": {},
            }),
            encoding="utf-8",
        )
        common = ["--config", str(self.config_path), "--workspace", str(self.workspace)]
        commands = (
            ["doctor", *common],
            ["init", "--non-interactive", "--dry-run", "--skip-doctor", "--skip-smoke", *common],
            ["init-views", "--dry-run", *common],
        )
        for base in commands:
            for blank in ("", "   "):
                for as_json in (True, False):
                    argv = [*base, "--plugin-root", blank, *(["--json"] if as_json else [])]
                    with self.subTest(argv=argv):
                        proc = self._run_cli(argv)
                        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                        if as_json:
                            self.assertEqual(
                                json.loads(proc.stdout),
                                {"ok": False, "error": "--plugin-root must not be empty"},
                            )
                        else:
                            self.assertEqual(proc.stdout, "")
                            self.assertEqual(
                                proc.stderr.strip(), "error: --plugin-root must not be empty"
                            )

        # Like init, doctor strips the value before it expands and resolves it.
        fixture = self._make_valid_plugin_fixture()
        proc = self._run_cli(["doctor", "--json", *common, "--plugin-root", f"  {fixture}  "])
        report = json.loads(proc.stdout)
        self.assertEqual(report["plugin_root"], str(fixture.resolve()))
        checks = {c["name"]: c for c in report["checks"]}
        self.assertTrue(checks["plugin_manifest"]["ok"], checks["plugin_manifest"])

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

        # 1. import --dry-run writes ZERO files to spool and sends ZERO rows (real subprocess E2E)
        r_dry = self._run_cli([
            "import",
            str(self.root / "brain"),
            "--dry-run",
            "--json",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
        ], in_process=False)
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
        ], in_process=False)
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
        ], in_process=False)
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
        ], in_process=False)
        self.assertEqual(r_imp_spool.returncode, 0, r_imp_spool.stderr)
        r_flush = self._run_cli([
            "flush",
            "--json",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
        ], in_process=False)
        self.assertEqual(r_flush.returncode, 0, r_flush.stdout + r_flush.stderr)
        self.assertEqual(json.loads(r_flush.stdout)["rows_sent"], len(dry_ids))

    def test_drain_once_subprocess_e2e(self) -> None:
        # Keep one real child-process E2E smoke test for the `drain` CLI subcommand
        # (argv parsing, exit code, JSON stdout schema, and loopback upload).
        r_en = self._run_cli([
            "enable",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
            "--gcp-project", "demo-gcp",
            "--dataset", "agent_analytics",
            "--agy-project", "e2e-proj",
        ])
        self.assertEqual(r_en.returncode, 0, r_en.stderr)

        tfile = self._write_transcript(
            "conv-drain-subproc", self._sample_transcript_lines(), trailing_newline=True
        )
        r_imp = self._run_cli([
            "import",
            str(tfile),
            "--json",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
        ])
        self.assertEqual(r_imp.returncode, 0, r_imp.stdout + r_imp.stderr)
        imp_payload = json.loads(r_imp.stdout)
        expected_ids = imp_payload["event_ids"]
        self.assertGreaterEqual(len(expected_ids), 1)
        self.assertEqual(len(self.server.inserted_rows), 0)

        r_drain = self._run_cli([
            "drain",
            "--once",
            "--json",
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
        ], in_process=False)
        self.assertEqual(r_drain.returncode, 0, r_drain.stdout + r_drain.stderr)
        drain_payload = json.loads(r_drain.stdout)
        self.assertEqual(drain_payload["action"], "drain")
        self.assertTrue(drain_payload["ok"])
        self.assertEqual(drain_payload["outcome"], "ok")
        self.assertEqual(drain_payload["rows_sent"], len(expected_ids))
        self.assertEqual(drain_payload["pending_remaining"], 0)
        self.assertEqual(
            [r["event_id"] for r in self.server.inserted_rows], expected_ids
        )
        self.assertEqual(self._spooled_envelopes(), [])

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

        # 1. A workspace that was never enabled is refused as disabled before its
        #    destination is checked, with or without --flush.
        for extra in (["--json"], ["--flush", "--json"]):
            r = self._run_cli([*import_args, *extra])
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            payload = json.loads(r.stdout)
            self.assertFalse(payload["ok"])
            self.assertIn("disabled for this workspace", payload["error"])
            self.assertNotIn("missing:", payload["error"])
            self.assertEqual(payload["rows_enqueued"], 0)
            self.assertEqual(self._spooled_envelopes(), [])

        # 2. Enabled, but no destination configured: fail before anything reaches
        #    the spool, with or without --flush, and say how to fix it.
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(json.dumps({"defaults": {"enabled": True}}), encoding="utf-8")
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

        # 3. Previews and dry-run configs never send rows, so they need no destination.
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

        # 4. The drainer dead-letters a batch whose project, dataset or table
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
                self.assertTrue(cfg.enabled)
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

        # 5. With a destination the same import enqueues its rows.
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

    @staticmethod
    def _spool_files(spool_dir: Path) -> list[str]:
        if not spool_dir.exists():
            return []
        return sorted(
            str(p.relative_to(spool_dir))
            for p in spool_dir.rglob("*.json")
            if not p.name.startswith(".")
        )

    def test_import_reports_an_effective_dry_run_and_its_warnings(self) -> None:
        """Rows a dry-run policy keeps local are reported as dry-run, with the warnings."""
        tfile = self._write_transcript(
            "conv-effective-dry", self._sample_transcript_lines(), trailing_newline=True
        )
        enabled = {"enabled": True, "gcp_project": "demo-gcp", "dataset": "ds"}
        # (label, extra defaults, workspace .agents/bqaa.json or None, extra env, warns)
        cases: tuple[tuple[str, dict[str, Any], str | None, dict[str, str], bool], ...] = (
            ("malformed_env", {}, None, {"BQAA_DRY_RUN": "flase"}, True),
            ("config_default", {"dry_run": True}, None, {}, False),
            ("malformed_workspace", {}, '{"dry_run": "flase"}', {}, True),
        )
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        for label, extra_defaults, ws_text, extra_env, warns in cases:
            ws = self.root / "work" / f"dry-{label}"
            ws.mkdir(parents=True)
            if ws_text is not None:
                (ws / ".agents").mkdir()
                (ws / ".agents" / "bqaa.json").write_text(ws_text, encoding="utf-8")
            self.config_path.write_text(
                json.dumps({"defaults": {**enabled, **extra_defaults}}), encoding="utf-8"
            )
            argv = [
                "import", str(tfile), "--workspace", str(ws), "--config", str(self.config_path)
            ]
            for fallback in (False, True):
                for flags in (["--json"], ["--flush", "--json"], []):
                    with self.subTest(case=label, fallback=fallback, flags=flags):
                        spool_dir = self.root / f"spool-{label}-{fallback}-{len(flags)}"
                        env = {**extra_env, "BQAA_SPOOL_DIR": str(spool_dir)}
                        with self._resolver(fallback):
                            rc, out, err = self._main_in_process([*argv, *flags], extra_env=env)
                        self.assertEqual(rc, 0, out + err)
                        spooled = self._spool_files(spool_dir)
                        self.assertTrue(spooled)
                        self.assertTrue(
                            all(Path(p).parts[0] == spool.DRY_RUN_DIRNAME for p in spooled),
                            spooled,
                        )
                        if not flags:
                            self.assertIn("Import (dry-run)", out)
                            self.assertIn("never uploaded", out)
                            self.assertNotIn("enqueued)", out)
                            self.assertEqual("warning: " in out, warns, out)
                            continue
                        payload = json.loads(out)
                        self.assertIs(payload["ok"], True)
                        self.assertIs(payload["dry_run"], True)
                        self.assertIs(payload["enabled"], True)
                        self.assertIs(payload["refused"], False)
                        self.assertGreaterEqual(payload["rows_enqueued"], 1)
                        self.assertEqual(bool(payload["warnings"]), warns, payload["warnings"])
                        if warns:
                            self.assertTrue(
                                all("dry_run" in w for w in payload["warnings"]),
                                payload["warnings"],
                            )
                        if "--flush" in flags:
                            self.assertIsNone(payload["drain"])
                            self.assertTrue(
                                any("--flush" in n for n in payload.get("notes", [])), payload
                            )
                        else:
                            self.assertNotIn("notes", payload)
        self.assertEqual(self.server.inserted_rows, [])

    def test_import_refuses_a_disabled_or_refused_workspace(self) -> None:
        """import enqueues nothing for a workspace whose tracing is off, and says why."""
        tfile = self._write_transcript(
            "conv-refused", self._sample_transcript_lines(), trailing_newline=True
        )
        enabled = {"enabled": True, "gcp_project": "demo-gcp", "dataset": "ds"}
        destination_only = {"gcp_project": "demo-gcp", "dataset": "ds"}
        refused_reason = "could not be read safely"
        disabled_reason = "disabled for this workspace"
        # (label, defaults, project rule or None, .agents/bqaa.json bytes or None,
        #  extra env, refused, what the error names)
        cases: tuple[
            tuple[str, dict[str, Any], Any, bytes | None, dict[str, str], bool, str], ...
        ] = (
            ("trailing_comma", enabled, None, b'{"enabled": true,}', {}, True, refused_reason),
            ("bom", enabled, None, b"\xef\xbb\xbf{}", {}, True, refused_reason),
            ("local_opt_out", enabled, None, b'{"enabled": false}', {}, False, disabled_reason),
            ("local_typo", enabled, None, b'{"enabled": "falze"}', {}, False, disabled_reason),
            ("project_opt_out", enabled, {"enabled": False}, None, {}, False, disabled_reason),
            ("never_enabled", destination_only, None, None, {}, False, disabled_reason),
            (
                "kill_switch",
                enabled,
                None,
                None,
                {"BQAA_TRACE_ENABLED": "false"},
                False,
                "BQAA_TRACE_ENABLED",
            ),
            (
                "kill_switch_typo",
                enabled,
                None,
                None,
                {"BQAA_TRACE_ENABLED": "disabled"},
                False,
                "BQAA_TRACE_ENABLED",
            ),
        )
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        for label, defaults, rule, ws_bytes, extra_env, refused, reason in cases:
            ws = self.root / "work" / f"off-{label}"
            ws.mkdir(parents=True)
            if ws_bytes is not None:
                (ws / ".agents").mkdir()
                (ws / ".agents" / "bqaa.json").write_bytes(ws_bytes)
            doc: dict[str, Any] = {"defaults": defaults}
            if rule is not None:
                doc["projects"] = {str(ws): rule}
            self.config_path.write_text(json.dumps(doc), encoding="utf-8")
            argv = [
                "import", str(tfile), "--workspace", str(ws), "--config", str(self.config_path)
            ]
            warned = refused or label.endswith("_typo")
            runs = [(fallback, env_dry) for fallback in (False, True) for env_dry in (False, True)]
            for fallback, env_dry_run in runs:
                spool_dir = self.root / f"spool-off-{label}-{fallback}-{env_dry_run}"
                env = {**extra_env, "BQAA_SPOOL_DIR": str(spool_dir)}
                if env_dry_run:
                    # A dry-run setting keeps rows local, but never lifts the refusal.
                    env["BQAA_DRY_RUN"] = "true"
                for flags in (["--json"], ["--flush", "--json"], []):
                    with self.subTest(
                        case=label, fallback=fallback, env_dry_run=env_dry_run, flags=flags
                    ):
                        with self._resolver(fallback):
                            rc, out, err = self._main_in_process([*argv, *flags], extra_env=env)
                        self.assertEqual(rc, 1, out + err)
                        self.assertEqual(self._spool_files(spool_dir), [])
                        if not flags:
                            self.assertEqual(out, "")
                            self.assertTrue(err.startswith("error: import refused: "), err)
                            self.assertIn(reason, err)
                            self.assertEqual("warning: " in err, warned, err)
                            continue
                        payload = json.loads(out)
                        self.assertIs(payload["ok"], False)
                        self.assertTrue(payload["error"].startswith("import refused: "))
                        self.assertIn(reason, payload["error"])
                        self.assertIn("--dry-run", payload["error"])
                        self.assertNotIn("missing:", payload["error"])
                        # The path is not named, as import does not print it otherwise.
                        self.assertNotIn(str(ws), payload["error"])
                        if label in ("local_opt_out", "local_typo"):
                            # Global tracing is on, so clearing the opt-out is enough.
                            self.assertIn(
                                'remove an "enabled": false from .agents/bqaa.json',
                                payload["error"],
                            )
                            self.assertNotIn("bqaa_agy.py", payload["error"])
                        elif reason == disabled_reason:
                            self.assertIn(
                                "enable --workspace <workspace> --config <config>",
                                payload["error"],
                            )
                        self.assertIs(payload["enabled"], False)
                        self.assertIs(payload["refused"], refused)
                        self.assertIs(payload["dry_run"], refused or env_dry_run)
                        self.assertEqual(payload["rows_enqueued"], 0)
                        self.assertEqual(bool(payload["warnings"]), warned, payload["warnings"])
                with self.subTest(
                    case=label, fallback=fallback, env_dry_run=env_dry_run, flags="--dry-run"
                ):
                    with self._resolver(fallback):
                        rc, out, err = self._main_in_process(
                            [*argv, "--dry-run", "--json"], extra_env=env
                        )
                    self.assertEqual(rc, 0, out + err)
                    preview = json.loads(out)
                    self.assertIs(preview["enabled"], False)
                    self.assertIs(preview["refused"], refused)
                    self.assertIs(preview["dry_run"], True)
                    self.assertGreaterEqual(preview["rows_built"], 1)
                    self.assertEqual(preview["rows_enqueued"], 0)
                    self.assertEqual(bool(preview["warnings"]), warned, preview["warnings"])
                    self.assertTrue(
                        any("would not enqueue" in n and reason in n for n in preview["notes"]),
                        preview,
                    )
                    self.assertEqual(self._spool_files(spool_dir), [])
        self.assertEqual(self.server.inserted_rows, [])

    def test_import_refuses_while_the_global_config_cannot_be_read(self) -> None:
        """import enqueues nothing while the global config cannot be read safely.

        That file may opt the workspace out or limit it, so BQAA_TRACE_ENABLED=true
        does not turn tracing on meanwhile. The error names the global config, not
        the workspace, and a dry-run import only previews the rows.
        """
        tfile = self._write_transcript(
            "conv-global-refused", self._sample_transcript_lines(), trailing_newline=True
        )
        ws = self.root / "work" / "global-refused"
        ws.mkdir(parents=True)
        garbled = self.root / "global-garbled.json"
        garbled.write_text('{"defaults": {"enabled": true,', encoding="utf-8")
        non_object = self.root / "global-list.json"
        non_object.write_text("[]", encoding="utf-8")
        directory = self.root / "global-dir.json"
        directory.mkdir()
        trace_on = {
            "BQAA_TRACE_ENABLED": "true",
            "BQAA_PROJECT_ID": "demo-gcp",
            "BQAA_DATASET": "ds",
        }
        broken = (("garbled", garbled), ("non_object", non_object), ("directory", directory))
        for label, cfg_file in broken:
            argv = ["import", str(tfile), "--workspace", str(ws), "--config", str(cfg_file)]
            for fallback in (False, True):
                spool_dir = self.root / f"spool-global-{label}-{fallback}"
                env = {**trace_on, "BQAA_SPOOL_DIR": str(spool_dir)}
                for flags in (["--json"], ["--flush", "--json"], []):
                    with self.subTest(global_config=label, fallback=fallback, flags=flags):
                        with self._resolver(fallback):
                            rc, out, err = self._main_in_process([*argv, *flags], extra_env=env)
                        self.assertEqual(rc, 1, out + err)
                        self.assertEqual(self._spool_files(spool_dir), [])
                        if not flags:
                            self.assertEqual(out, "")
                            self.assertTrue(err.startswith("error: import refused: "), err)
                            self.assertIn("global config", err.splitlines()[0])
                            self.assertIn("\n  warning: ", err)
                            continue
                        payload = json.loads(out)
                        self.assertIs(payload["ok"], False)
                        self.assertTrue(payload["error"].startswith("import refused: "))
                        self.assertIn("global config", payload["error"])
                        self.assertIn("--dry-run", payload["error"])
                        self.assertNotIn("disabled for this workspace", payload["error"])
                        self.assertIs(payload["enabled"], False)
                        self.assertIs(payload["refused"], False)
                        self.assertIs(payload["dry_run"], True)
                        self.assertEqual(payload["rows_enqueued"], 0)
                        # Only the standard file name is given: another may be private.
                        self.assertTrue(
                            any("config file: (custom path)" in w or "config file (custom path)" in w
                                for w in payload["warnings"]),
                            payload,
                        )
                        self.assertNotIn(cfg_file.name, out)
                with self.subTest(global_config=label, fallback=fallback, flags="--dry-run"):
                    with self._resolver(fallback):
                        rc, out, err = self._main_in_process(
                            [*argv, "--dry-run", "--json"], extra_env=env
                        )
                    self.assertEqual(rc, 0, out + err)
                    preview = json.loads(out)
                    self.assertIs(preview["enabled"], False)
                    self.assertIs(preview["dry_run"], True)
                    self.assertGreaterEqual(preview["rows_built"], 1)
                    self.assertEqual(preview["rows_enqueued"], 0)
                    self.assertTrue(
                        any(
                            "would not enqueue" in n and "global config" in n
                            for n in preview["notes"]
                        ),
                        preview,
                    )
                    self.assertEqual(self._spool_files(spool_dir), [])
        self.assertEqual(self.server.inserted_rows, [])

    def test_import_refuses_while_a_link_to_the_global_config_is_broken(self) -> None:
        """import enqueues nothing while the global config is a link to nothing.

        The default global config, or the folder holding it, may link into a
        dotfiles folder that is not there now. The file it stands for may opt
        the workspace out, so it is refused as an unreadable global config is,
        not taken for a missing one, and BQAA_TRACE_ENABLED=true does not turn
        tracing on meanwhile.
        """
        tfile = self._write_transcript(
            "conv-global-link", self._sample_transcript_lines(), trailing_newline=True
        )
        ws = self.root / "work" / "global-link"
        ws.mkdir(parents=True)
        opted_out = json.dumps({"projects": {str(ws): {"enabled": False}}})
        file_target = self.root / "dotfiles-file" / "bqaa.json"
        file_target.parent.mkdir()
        file_target.write_text(opted_out, encoding="utf-8")
        file_home = self.root / "home-file-link"
        (file_home / ".gemini" / "config").mkdir(parents=True)
        self._symlink_or_skip(file_target, file_home / ".gemini" / "config" / "bqaa.json")
        dir_target = self.root / "dotfiles-dir"
        dir_target.mkdir()
        (dir_target / "bqaa.json").write_text(opted_out, encoding="utf-8")
        dir_home = self.root / "home-dir-link"
        (dir_home / ".gemini").mkdir(parents=True)
        self._symlink_or_skip(dir_target, dir_home / ".gemini" / "config")
        os.replace(file_target, file_target.with_name("moved.json"))
        os.replace(dir_target, self.root / "dotfiles-dir-moved")
        argv = ["import", str(tfile), "--workspace", str(ws)]
        for label, home in (("file", file_home), ("directory", dir_home)):
            for fallback in (False, True):
                spool_dir = self.root / f"spool-global-link-{label}-{fallback}"
                env = {
                    "HOME": str(home),
                    "BQAA_TRACE_ENABLED": "true",
                    "BQAA_PROJECT_ID": "demo-gcp",
                    "BQAA_DATASET": "ds",
                    "BQAA_SPOOL_DIR": str(spool_dir),
                }
                for flags in (["--json"], []):
                    with self.subTest(link=label, fallback=fallback, flags=flags):
                        with self._resolver(fallback):
                            rc, out, err = self._main_in_process([*argv, *flags], extra_env=env)
                        self.assertEqual(rc, 1, out + err)
                        self.assertEqual(self._spool_files(spool_dir), [])
                        self.assertIn("broken symlink", out + err)
                        if flags:
                            error = json.loads(out)["error"]
                        else:
                            self.assertEqual(out, "")
                            self.assertTrue(err.startswith("error: "), err)
                            error = err[len("error: "):]
                        self.assertTrue(error.startswith("import refused: "), error)
                        self.assertIn("global config", error.splitlines()[0])
        self.assertEqual(self.server.inserted_rows, [])

    def test_import_keeps_the_config_warnings_when_a_check_fails(self) -> None:
        """An import that fails a check still reports the config warnings it found."""
        tfile = self._write_transcript(
            "conv-warned", self._sample_transcript_lines(), trailing_newline=True
        )
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        # No project anywhere: the workspace-local one is ignored, with a warning.
        self.config_path.write_text(
            json.dumps({"defaults": {"enabled": True, "dataset": "ds"}}), encoding="utf-8"
        )
        ws = self.root / "work" / "warned"
        (ws / ".agents").mkdir(parents=True)
        (ws / ".agents" / "bqaa.json").write_text(
            json.dumps({"gcp_project": "ws-proj"}), encoding="utf-8"
        )
        argv = ["import", str(tfile), "--workspace", str(ws), "--config", str(self.config_path)]

        def ignored_project(warning: str) -> bool:
            return "Ignored workspace-local destination" in warning and "gcp_project" in warning

        for fallback in (False, True):
            with self.subTest(fallback=fallback, output="json"):
                with self._resolver(fallback):
                    rc, out, err = self._main_in_process([*argv, "--json"])
                self.assertEqual(rc, 1, out + err)
                payload = json.loads(out)
                self.assertIs(payload["ok"], False)
                self.assertIn("import cannot enqueue rows", payload["error"])
                self.assertTrue(any(map(ignored_project, payload.get("warnings", []))), payload)
            with self.subTest(fallback=fallback, output="text"):
                with self._resolver(fallback):
                    rc, out, err = self._main_in_process(argv)
                self.assertEqual(rc, 1, out + err)
                self.assertEqual(out, "")
                first, *rest = err.splitlines()
                self.assertTrue(first.startswith("error: import cannot enqueue rows"), err)
                prefix = "  warning: "
                warned = [line[len(prefix):] for line in rest if line.startswith(prefix)]
                self.assertTrue(any(map(ignored_project, warned)), err)
        self.assertEqual(self._spool_files(self.spool_dir), [])

    def test_enable_local_writes_the_first_file_and_disable_local_the_one_in_effect(self) -> None:
        """`enable --local` never edits `_agents/bqaa.json` or `.bqaa.json`.

        It writes `.agents/bqaa.json`, which then hides them, so `import` does not
        suggest it to clear an opt-out kept in one: the file may set limits too.
        `disable --local` opts out in the file that the resolver reads.
        """
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps({"defaults": {"enabled": True, "gcp_project": "demo-gcp", "dataset": "ds"}}),
            encoding="utf-8",
        )
        tfile = self._write_transcript(
            "conv-local-in-effect", self._sample_transcript_lines(), trailing_newline=True
        )
        for tag, rel in (("dot_file", ".bqaa.json"), ("agents_dir", "_agents/bqaa.json")):
            for key, kept in (("dry_run", True), ("privacy_mode", "metadata_only")):
                for fallback in (False, True):
                    with self.subTest(file=rel, kept=key, fallback=fallback):
                        ws = self.root / "work" / f"in-effect-{tag}-{key}-{fallback}"
                        active, first = ws / rel, ws / ".agents" / "bqaa.json"
                        active.parent.mkdir(parents=True, exist_ok=True)
                        active.write_text(json.dumps({key: kept}), encoding="utf-8")
                        common = ["--workspace", str(ws), "--config", str(self.config_path)]

                        def run(*argv: str) -> tuple[int, dict[str, Any]]:
                            with self._resolver(fallback):
                                rc, out, err = self._main_in_process([*argv, *common, "--json"])
                            self.assertEqual(err, "")
                            return rc, json.loads(out)

                        rc, payload = run("disable", "--local")
                        self.assertEqual(rc, 0, payload)
                        self.assertTrue(os.path.samefile(payload["config_file"], active), payload)
                        self.assertFalse(first.exists())
                        opted_out = json.loads(active.read_text(encoding="utf-8"))
                        self.assertEqual(opted_out, {key: kept, "enabled": False})
                        # The refusal says what to do without a command that hides the file.
                        rc, payload = run("import", str(tfile))
                        self.assertEqual(rc, 1, payload)
                        self.assertIn(f'remove an "enabled": false from {rel}', payload["error"])
                        self.assertNotIn("bqaa_agy.py", payload["error"])
                        self.assertNotIn("--local", payload["error"])
                        active.write_text(json.dumps({key: kept}), encoding="utf-8")
                        rc, payload = run("import", str(tfile), "--dry-run")
                        self.assertEqual((rc, payload["enabled"]), (0, True), payload)
                        active.write_text(json.dumps(opted_out), encoding="utf-8")
                        rc, payload = run("enable", "--local", "--dry-run")
                        self.assertEqual(rc, 0, payload)
                        self.assertTrue(os.path.samefile(payload["config_file"], first), payload)
                        self.assertEqual(json.loads(active.read_text(encoding="utf-8")), opted_out)
                        self.assertEqual(
                            json.loads(first.read_text(encoding="utf-8")),
                            {"agy_project": ws.name, "dry_run": True},
                        )
                        # Now that file is the one in effect.
                        rc, payload = run("disable", "--local")
                        self.assertEqual(rc, 0, payload)
                        self.assertTrue(os.path.samefile(payload["config_file"], first), payload)
                        self.assertEqual(json.loads(active.read_text(encoding="utf-8")), opted_out)
                        rc, payload = run("import", str(tfile))
                        self.assertEqual(rc, 1, payload)
                        self.assertIn(
                            'remove an "enabled": false from .agents/bqaa.json', payload["error"]
                        )
                        self.assertNotIn("bqaa_agy.py", payload["error"])

        with self.subTest(case="shadowed_file_left_alone"):
            ws = self.root / "work" / "in-effect-shadowed"
            in_effect = ws / "_agents" / "bqaa.json"
            in_effect.parent.mkdir(parents=True)
            in_effect.write_text(json.dumps({"dry_run": True}), encoding="utf-8")
            shadowed = ws / ".bqaa.json"
            shadowed_bytes = b'{"enabled": false, "privacy_mode": "metadata_only"}'
            shadowed.write_bytes(shadowed_bytes)
            rc, out, err = self._main_in_process([
                "disable", "--local", "--workspace", str(ws),
                "--config", str(self.config_path), "--json",
            ])
            self.assertEqual(rc, 0, out + err)
            self.assertTrue(os.path.samefile(json.loads(out)["config_file"], in_effect), out)
            self.assertEqual(shadowed.read_bytes(), shadowed_bytes)
            self.assertFalse((ws / ".agents").exists())

        # A file in effect that cannot be read safely is refused, not worked around.
        for case in ("symlink", "malformed"):
            with self.subTest(case=case):
                ws = self.root / "work" / f"in-effect-{case}"
                ws.mkdir(parents=True)
                planted = self.root / f"planted-{case}.json"
                planted.write_text('{"enabled": false}', encoding="utf-8")
                if case == "symlink":
                    self._symlink_or_skip(planted, ws / ".bqaa.json")
                else:
                    (ws / ".bqaa.json").write_text('{"enabled": false,', encoding="utf-8")
                rc, out, err = self._main_in_process([
                    "disable", "--local", "--workspace", str(ws),
                    "--config", str(self.config_path), "--json",
                ])
                self.assertEqual(rc, 1, out + err)
                self.assertIs(json.loads(out)["ok"], False)
                self.assertFalse((ws / ".agents").exists())
                self.assertEqual(planted.read_text(encoding="utf-8"), '{"enabled": false}')

    def test_suggested_commands_keep_the_config_file_passed(self) -> None:
        """A command an error or notice suggests uses the --config file that was passed.

        A path that the command's own output does not name is a placeholder there.
        """
        import bqaa_agy  # noqa: PLC0415

        # Spaces need quoting in a POSIX shell, and two in a row must stay two. A
        # Windows path with a space is replayed in
        # test_enable_local_refusal_command_replays_a_windows_path_with_a_space.
        gap = "_" if os.name == "nt" else "  "
        custom = self.root / f"custom{gap}cfg" / "bqaa.json"
        custom.parent.mkdir(parents=True)
        ws = self.root / "work" / f"hinted{gap}ws"
        ws.mkdir(parents=True)
        off = self.root / "work" / f"hinted{gap}off"
        off.mkdir(parents=True)
        enabled_doc = json.dumps({
            "projects": {str(ws): {"enabled": True, "gcp_project": "demo-gcp", "dataset": "ds"}}
        })
        tfile = self._write_transcript(
            "conv-hinted", self._sample_transcript_lines(), trailing_newline=True
        )

        def quoted(path: Path) -> str:
            return str(path) if os.name == "nt" else shlex.quote(str(path))

        def filled(command: list[str], workspace: Path) -> list[str]:
            """`command` with its path placeholders filled in, as a reader would."""
            paths = {"<workspace>": str(workspace), "<config>": str(custom)}
            return [paths.get(word, word) for word in command]

        def suggested(message: str) -> list[list[str]]:
            """The commands the message suggests, each on a line of its own."""
            prefix = "  bqaa_agy.py "
            found = [
                line[len(prefix):] for line in message.splitlines() if line.startswith(prefix)
            ]
            self.assertTrue(found, message)
            return [self._command_words(text) for text in found]

        destination = ["--gcp-project", "<project>", "--dataset", "<dataset>"]

        def run(argv: list[str], *, fail_writes: bool = False) -> tuple[int, str]:
            patch = (
                mock.patch.object(
                    bqaa_agy,
                    "_write_json_atomic",
                    side_effect=PermissionError(errno.EACCES, "Permission denied"),
                )
                if fail_writes
                else contextlib.nullcontext()
            )
            with patch:
                rc, out, err = self._main_in_process([*argv, "--json"])
            payload = json.loads(out)
            return rc, payload.get("error") or " ".join(payload.get("notices") or [])

        for with_config in (True, False):
            # Without --config the commands use the default file, and so do the hints.
            cfg_file = custom if with_config else self.config_path
            cfg_file.parent.mkdir(parents=True, exist_ok=True)
            config_args = ["--config", str(custom)] if with_config else []
            config_hint = ["--config", "<config>"] if with_config else []
            hint_tail = " --config <config>" if with_config else ""
            with self.subTest(hint="disable --local", with_config=with_config):
                cfg_file.write_text(enabled_doc, encoding="utf-8")
                rc, message = run(
                    ["disable", "--local", "--workspace", str(ws), *config_args],
                    fail_writes=True,
                )
                self.assertEqual(rc, 1, message)
                (cmd,) = suggested(message)
                self.assertEqual(cmd, ["disable", "--workspace", "<workspace>", *config_hint])
                rc, message = run(filled(cmd, ws))
                self.assertEqual(rc, 0, message)
                rules = json.loads(cfg_file.read_text(encoding="utf-8"))["projects"]
                self.assertTrue(rules)
                self.assertTrue(all(r.get("enabled") is False for r in rules.values()), rules)
                if with_config:
                    self.assertFalse(self.config_path.exists())
            with self.subTest(hint="disable --workspace", with_config=with_config):
                cfg_file.write_text(enabled_doc, encoding="utf-8")
                with self._no_global_save():
                    rc, message = run(["disable", "--workspace", str(ws), *config_args])
                self.assertEqual(rc, 1, message)
                (cmd,) = suggested(message)
                self.assertEqual(
                    cmd, ["disable", "--local", "--workspace", "<workspace>", *config_hint]
                )
                rc, message = run(filled(cmd, ws))
                self.assertEqual(rc, 0, message)
                local_file = ws / ".agents" / "bqaa.json"
                self.assertIs(json.loads(local_file.read_text(encoding="utf-8"))["enabled"], False)
                shutil.rmtree(ws / ".agents")
            with self.subTest(hint="import refusal", with_config=with_config):
                cfg_file.write_text(json.dumps({"defaults": {"dataset": "ds"}}), encoding="utf-8")
                rc, message = run(["import", str(tfile), "--workspace", str(off), *config_args])
                self.assertEqual(rc, 1, message)
                (cmd,) = suggested(message)
                self.assertEqual(
                    cmd, ["enable", "--workspace", "<workspace>", *config_hint, *destination]
                )
                self.assertNotIn(str(off), message)
                self.assertNotIn(str(custom), message)
                if not with_config:
                    self.assertNotIn("--config", message)
            with self.subTest(hint="import destination", with_config=with_config):
                cfg_file.write_text(
                    json.dumps({"defaults": {"enabled": True, "dataset": "ds"}}), encoding="utf-8"
                )
                rc, message = run(["import", str(tfile), "--workspace", str(off), *config_args])
                self.assertEqual(rc, 1, message)
                self.assertEqual(
                    suggested(message),
                    [["enable", "--workspace", str(off), *config_hint, *destination]],
                )
                if not with_config:
                    self.assertNotIn("--config", message)
            with self.subTest(hint="enable --local refusal", with_config=with_config):
                cfg_file.write_text(json.dumps({"defaults": {"dataset": "ds"}}), encoding="utf-8")
                rc, message = run([
                    "enable", "--local", "--workspace", str(off), "--gcp-project", "demo-gcp",
                    *config_args,
                ])
                self.assertEqual(rc, 1, message)
                self.assertIn('"allow_workspace_destination_override": true', message)
                # The output does not name the global config file, so the error does not.
                self.assertNotIn(str(cfg_file), message)
                self.assertFalse((off / ".agents").exists())
                (cmd,) = suggested(message)
                self.assertEqual(
                    cmd,
                    ["enable", "--workspace", str(off), *config_hint, "--gcp-project", "demo-gcp"],
                )
                if not with_config:
                    self.assertNotIn("--config", message)
                # As suggested, it routes the workspace in its project rule instead.
                rc, message = run(filled(cmd, off))
                self.assertEqual(rc, 0, message)
                rules = json.loads(cfg_file.read_text(encoding="utf-8"))["projects"]
                self.assertEqual([r.get("gcp_project") for r in rules.values()], ["demo-gcp"])
                self.assertFalse((off / ".agents").exists())
                if with_config:
                    self.assertFalse(self.config_path.exists())
            with self.subTest(hint="enable --local notice", with_config=with_config):
                cfg_file.write_text(json.dumps({"defaults": {"dataset": "ds"}}), encoding="utf-8")
                rc, message = run(["enable", "--local", "--workspace", str(off), *config_args])
                self.assertEqual(rc, 0, message)
                enable_cmd = f"bqaa_agy.py enable --workspace {quoted(off)}{hint_tail}"
                # The output does not name the global config file, so no notice does.
                self.assertNotIn(str(cfg_file), message)
                self.assertTrue(message.endswith(f"with: {enable_cmd}"), message)
                if not with_config:
                    self.assertNotIn("--config", message)
                shutil.rmtree(off / ".agents")
        self.assertEqual(self._spool_files(self.spool_dir), [])

    def test_messages_that_name_the_workspace_are_redacted(self) -> None:
        """A secret in the workspace path never reaches an import or enable message.

        An import refusal and a dry-run note do not name the workspace. What enable
        and disable print, their notices included, is redacted as errors are, and no
        command is suggested that would name another path. JSON fields that hold a
        path keep it as given.
        """
        secret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        gap = "_" if os.name == "nt" else "  "
        ws = self.root / "work" / f"{secret}{gap}dir"
        ws.mkdir(parents=True)
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(json.dumps({"defaults": {"dataset": "ds"}}), encoding="utf-8")
        tfile = self._write_transcript(
            "conv-secret-ws", self._sample_transcript_lines(), trailing_newline=True
        )
        common = ["--workspace", str(ws), "--config", str(self.config_path)]
        enable = ["enable", "--local", *common]
        for fallback in (False, True):
            with self.subTest(fallback=fallback, command="import"):
                with self._resolver(fallback):
                    rc, out, err = self._main_in_process(["import", str(tfile), *common])
                self.assertEqual(rc, 1, out + err)
                self.assertTrue(err.startswith("error: import refused: "), err)
                self.assertNotIn(secret, out + err)
                self.assertNotIn(str(ws.parent), err)
                self.assertIn("enable --workspace <workspace> --config <config>", err)
            with self.subTest(fallback=fallback, command="import --json"):
                with self._resolver(fallback):
                    rc, out, err = self._main_in_process(
                        ["import", str(tfile), *common, "--json"]
                    )
                self.assertEqual(rc, 1, out + err)
                self.assertNotIn(secret, out + err)
                error = json.loads(out)["error"]
                self.assertTrue(error.startswith("import refused: "), error)
                self.assertNotIn(str(ws.parent), error)
                self.assertIn("enable --workspace <workspace> --config <config>", error)
            with self.subTest(fallback=fallback, command="import --dry-run"):
                with self._resolver(fallback):
                    rc, out, err = self._main_in_process(
                        ["import", str(tfile), *common, "--dry-run", "--json"]
                    )
                self.assertEqual(rc, 0, out + err)
                self.assertNotIn(secret, out + err)
                (note,) = json.loads(out)["notes"]
                self.assertTrue(note.startswith("import would not enqueue these rows: "), note)
                self.assertNotIn(str(ws.parent), note)
            for flags in ([], ["--json"]):
                with self.subTest(fallback=fallback, command="enable --local refusal", flags=flags):
                    with self._resolver(fallback):
                        rc, out, err = self._main_in_process(
                            [*enable, "--gcp-project", "demo-gcp", *flags]
                        )
                    self.assertEqual(rc, 1, out + err)
                    self.assertNotIn(secret, out + err)
                    error = json.loads(out)["error"] if flags else err
                    prefix = "" if flags else "error: "
                    self.assertTrue(
                        error.startswith(
                            f"{prefix}Refusing enable --local with destination flag(s) (--gcp-project)"
                        ),
                        error,
                    )
                    self.assertIn("[REDACTED", error)
                    self.assertNotIn("bqaa_agy.py", error)
                    self.assertIn("No command to copy is given", error)
                    self.assertFalse((ws / ".agents").exists())
            with self.subTest(fallback=fallback, command="enable --local"):
                with self._resolver(fallback):
                    rc, out, err = self._main_in_process(enable)
                self.assertEqual(rc, 0, out + err)
                self.assertNotIn(secret, out + err)
                self.assertTrue(out.startswith("Enabled BigQuery Agent Analytics (local) in "))
                self.assertIn("[REDACTED", out.splitlines()[0])
            shutil.rmtree(ws / ".agents")
            with self.subTest(fallback=fallback, command="enable --local --json"):
                with self._resolver(fallback):
                    rc, out, err = self._main_in_process([*enable, "--json"])
                self.assertEqual(rc, 0, out + err)
                payload = json.loads(out)
                self.assertEqual(payload["workspace"], str(ws))
                self.assertEqual(len(payload["notices"]), 1, payload["notices"])
                for notice in payload["notices"]:
                    self.assertNotIn(secret, notice)
                    self.assertNotIn("bqaa_agy.py", notice)
                    self.assertIn("No command to copy is given", notice)
            shutil.rmtree(ws / ".agents")
            with self.subTest(fallback=fallback, command="disable --local"):
                with self._resolver(fallback):
                    rc, out, err = self._main_in_process(["disable", "--local", *common])
                self.assertEqual(rc, 0, out + err)
                self.assertNotIn(secret, out + err)
                self.assertTrue(out.startswith("Disabled BigQuery Agent Analytics (local) in "))
                self.assertIn("[REDACTED", out)
            shutil.rmtree(ws / ".agents")
            with self.subTest(fallback=fallback, command="disable with keys that disagree"):
                # Two keys name the workspace with different agy_project values, so
                # disable prints a notice that names both.
                self._seed_project_rules(
                    {str(ws): {"agy_project": "a"}, str(ws) + os.sep: {"agy_project": "b"}}
                )
                for flags in ([], ["--json"]):
                    with self._resolver(fallback):
                        rc, out, err = self._main_in_process(["disable", *common, *flags])
                    self.assertEqual(rc, 0, out + err)
                    if flags:
                        notices = json.loads(out)["notices"]
                    else:
                        self.assertNotIn(secret, out + err)
                        notices = [line for line in out.splitlines() if line.startswith("  note")]
                    self.assertTrue(any("set different agy_project" in n for n in notices), out)
                    for notice in notices:
                        self.assertNotIn(secret, notice)
                        self.assertIn("[REDACTED", notice)
            self.config_path.write_text(
                json.dumps({"defaults": {"dataset": "ds"}}), encoding="utf-8"
            )
        self.assertEqual(self._spool_files(self.spool_dir), [])

    def test_enable_and_disable_redact_alias_keys_as_given(self) -> None:
        """A project key naming the workspace under another path is redacted as given.

        Its control characters are not turned into spaces first, so neither part
        of a secret one splits is shown, in the text output or in the JSON
        notices, and a key's own spacing is kept. That holds for the key in use
        when no key is the workspace path itself, and for a key a setting is
        copied into, and the names of the tags copied or set differently keep
        their spacing too.
        """
        if os.name == "nt":
            self.skipTest("Windows file names cannot hold control characters")
        head, tail = "ghp_A1b2C3", "d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        split = self.root / "work" / f"alias-{head}\x07{tail}"
        spaced = self.root / "work" / "my   spaced   alias"
        self._symlink_or_skip(self.workspace, split)
        self._symlink_or_skip(self.workspace, spaced)
        # (seed, rules, the key in use, the other keys updated)
        seeds = (
            (
                "workspace key",
                {
                    str(self.workspace): {"dataset": "ds_a"},
                    str(split): {"dataset": "ds_b"},
                    str(spaced): {"dataset": "ds_c"},
                },
                str(self.workspace),
                [str(split), str(spaced)],
            ),
            (
                # The first key is the one in use. Only the other sets a table and
                # one of the tags, so both are copied into the first, and the keys
                # set different values for the other tag.
                "aliases only",
                {
                    str(split): {"dataset": "ds_b", "tags": {"team   x": "v"}},
                    str(spaced): {
                        "dataset": "ds_c",
                        "table": "t_c",
                        "tags": {"team   x": "w", "cost   center": "c"},
                    },
                },
                str(split),
                [str(spaced)],
            ),
        )
        common = ["--workspace", str(self.workspace), "--config", str(self.config_path)]
        commands = (
            ("enable", ["enable", *common, "--gcp-project", "demo-gcp"]),
            ("disable", ["disable", *common]),
        )
        for seed, rules, key_in_use, others in seeds:
            for fallback in (False, True):
                for name, argv in commands:
                    for flags in ([], ["--json"]):
                        with self.subTest(seed=seed, fallback=fallback, command=name, flags=flags):
                            self._seed_project_rules({k: dict(v) for k, v in rules.items()})
                            with self._resolver(fallback):
                                rc, out, err = self._main_in_process([*argv, *flags])
                            self.assertEqual(rc, 0, out + err)
                            lines = out.splitlines()
                            if flags:
                                payload = json.loads(out)
                                self.assertEqual(payload["project_key"], key_in_use)
                                self.assertEqual(sorted(payload["aliases_updated"]), sorted(others))
                                notices = payload["notices"]
                                shown = "\n".join(notices)
                            else:
                                shown = out + err
                                notices = [
                                    line[len("  note        : "):]
                                    for line in lines
                                    if line.startswith("  note        : ")
                                ]
                                (aliases,) = [
                                    line for line in lines if line.startswith("  aliases")
                                ]
                                self.assertIn("my   spaced   alias", aliases)
                                keys = [line for line in lines if line.startswith("  project key")]
                                if seed == "aliases only":
                                    self.assertIn("[REDACTED", keys[0])
                                else:
                                    self.assertEqual(keys, [])
                                    self.assertIn("[REDACTED", aliases)
                            self.assertTrue(
                                any("set different dataset" in n for n in notices), notices
                            )
                            if seed == "aliases only":
                                (copied,) = [n for n in notices if n.startswith("Copied ")]
                                self.assertTrue(
                                    copied.startswith("Copied table, tags.cost   center into "),
                                    copied,
                                )
                                self.assertIn("[REDACTED", copied)
                                (differ,) = [n for n in notices if "set different" in n]
                                self.assertIn(", tags.team   x;", differ)
                            self.assertNotIn(head, shown)
                            self.assertNotIn(tail, shown)
                            self.assertNotIn("\x07", shown)
                            for notice in notices:
                                self.assertIn("[REDACTED", notice)

    def test_projects_warnings_are_redacted(self) -> None:
        """A project key that names no directory is redacted in the warning naming it.

        The warning reads the same in the JSON output as in the text output, with
        the key's own spacing, and a control character in the key cannot split a
        secret past redaction.
        """
        head, tail = "ghp_A1b2C3", "d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        for label, sep in (("plain", ""), ("split", "\x07")):
            key = f"~bqaa-no-such-user-{head}{sep}{tail}/x/my   proj"
            for fallback in (False, True):
                with self.subTest(key=label, fallback=fallback):
                    self._seed_project_rules({key: {"enabled": True}})
                    argv = ["projects", "--workspace", str(self.workspace)]
                    argv += ["--config", str(self.config_path)]
                    with self._resolver(fallback):
                        rc, out, err = self._main_in_process(argv)
                        rc_json, out_json, err_json = self._main_in_process([*argv, "--json"])
                    self.assertEqual((rc, rc_json), (0, 0), out + err + out_json + err_json)
                    warnings = [
                        line[len("  warning     : "):]
                        for line in out.splitlines()
                        if line.startswith("  warning     : ")
                    ]
                    self.assertEqual(json.loads(out_json)["warnings"], warnings)
                    (warning,) = warnings
                    self.assertTrue(warning.startswith("Skipped project rule "), warning)
                    self.assertTrue(
                        warning.endswith("/x/my   proj: its path cannot be resolved"), warning
                    )
                    self.assertIn("[REDACTED", warning)
                    for shown in (out + err, out_json + err_json):
                        self.assertNotIn(head, shown)
                        self.assertNotIn(tail, shown)
                        self.assertNotIn("\x07", shown)
                        self.assertNotIn("\\u0007", shown)

    def test_a_dry_run_child_reply_never_reaches_the_live_spool(self) -> None:
        """A parent's Stop sends nothing live of a child workspace's dry-run reply.

        The child directory has two tied rules, one of them with its own state_dir.
        The child's local dry_run must not move its events to that directory, where
        the parent's Stop would not find that the reply was already kept in dry-run.
        """
        import hook_entrypoint  # noqa: PLC0415

        parent = self.root / "work" / "tied-parent"
        child = parent / "child"
        child.mkdir(parents=True)
        (child / ".bqaa.json").write_text('{"dry_run": true}', encoding="utf-8")
        self._seed_project_rules({
            str(parent): {"enabled": True},
            str(child) + os.sep: {"enabled": True, "dry_run": True},
            str(child): {
                "enabled": True,
                "privacy_mode": "metadata_only",
                "state_dir": str(self.root / "other-state"),
            },
        })
        reply = "child private reply"
        tfile = self.root / "tied-child.jsonl"
        env = {
            "HOME": str(self.home),
            "TMPDIR": str(self.root),
            "PLUGIN_DATA": str(self.root / "tied-data"),
            "BQAA_CONFIG_PATH": str(self.config_path),
            "BQAA_PROJECT_ID": "demo-gcp",
            "BQAA_NO_SPAWN_DRAINER": "1",
        }

        def _step(index: int, kind: str, source: str, text: str) -> None:
            step = {
                "step_index": index, "type": kind, "source": source, "status": "DONE",
                "content": text,
            }
            with tfile.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(step) + "\n")

        def _event(name: str, workspace: Path, **fields: Any) -> None:
            payload = {
                "conversationId": "tied-child",
                "workspacePaths": [str(workspace)],
                "transcriptPath": str(tfile),
                **fields,
            }
            hook_entrypoint.handle_hook(name, payload, env=env)

        _step(0, "USER_INPUT", "USER_EXPLICIT", "start")
        _event("PreInvocation", parent, invocationNum=0, lastUserInput="start")
        _step(1, "PLANNER_RESPONSE", "MODEL", reply)
        _event("PostInvocation", child, invocationNum=0, modelOutput=reply)
        _event("Stop", parent, executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
        texts: dict[bool, str] = {True: "", False: ""}
        for path in (self.root / "tied-data" / "spool").rglob("*.json"):
            envelope = json.loads(path.read_text(encoding="utf-8"))
            if "rows" in envelope:
                texts[envelope.get("dry_run") is True] += json.dumps(envelope["rows"])
        self.assertIn(reply, texts[True])
        self.assertNotIn(reply, texts[False])

    def test_config_warnings_hide_a_secret_split_by_a_hidden_character(self) -> None:
        """Every command that lists the config warnings redacts them as it does errors.

        A warning can quote a key of a workspace-local config, and a character that
        shows as nothing must not split a secret in it past redaction, in JSON or in
        text, also when the warnings come with the error of a later check.
        """
        tail = "_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        tfile = self._write_transcript(
            "conv-warnings", self._sample_transcript_lines(), trailing_newline=True
        )
        ws = self.root / "work" / "hidden-in-warning"
        ws.mkdir(parents=True)
        commands: tuple[tuple[str, list[str], bool], ...] = (
            ("preview", ["import", str(tfile), "--dry-run"], True),
            ("import", ["import", str(tfile)], True),
            ("init_views", ["init-views", "--dry-run"], True),
            ("status", ["status"], True),
            # No project is set, so these fail a check after the config was read.
            ("import_error", ["import", str(tfile)], False),
            ("init_views_error", ["init-views", "--dry-run"], False),
        )
        gaps = ("", "\u200b", "\u00ad", "\u202e", "\ufeff", "\U000e0041", "\u2028", "\x01", "\x1b[0m")
        prefix = "Ignored disallowed workspace-local key: "
        for gap in gaps:
            # Every command names an ignored key that is a setting, here spool_dir.
            local = {"ghp" + gap + tail: "x", "spool_dir": "x"}
            (ws / ".bqaa.json").write_text(json.dumps(local), encoding="utf-8")
            for label, args, has_project in commands:
                defaults = {"enabled": True, "dataset": "ds", "dry_run": label == "import"}
                if has_project:
                    defaults["gcp_project"] = "demo-gcp"
                self.config_path.parent.mkdir(parents=True, exist_ok=True)
                self.config_path.write_text(json.dumps({"defaults": defaults}), encoding="utf-8")
                argv = [*args, "--workspace", str(ws), "--config", str(self.config_path)]
                with self.subTest(gap=repr(gap), command=label):
                    rc, out, err = self._main_in_process([*argv, "--json"])
                    self.assertEqual(rc, 0 if has_project else 1, out + err)
                    warnings = json.loads(out)["warnings"]
                    self.assertIn(prefix + "spool_dir", warnings)
                    (hidden,) = [w for w in warnings if w.startswith(prefix) and "spool" not in w]
                    self.assertIn("[REDACTED", hidden)
                    rc, text_out, text_err = self._main_in_process(argv)
                    self.assertEqual(rc, 0 if has_project else 1, text_out + text_err)
                    shown = text_out if has_project else text_err
                    self.assertIn(prefix + "spool_dir", shown)
                    self.assertIn(hidden, shown)
                    for part in (json.dumps(warnings, ensure_ascii=False), text_out + text_err):
                        self.assertNotIn(tail, part)

    def test_a_secret_glued_to_a_word_by_a_hidden_character_is_never_shown(self) -> None:
        """Taking out a hidden character never hides where a secret starts.

        A word, a character that shows as nothing, and a token read as one longer
        word without that character, which redaction does not know as a token. A
        warning, an error, and a line of output mask it all the same, whether or
        not another one splits the token, and keep the harmless text around it.
        """
        import bqaa_agy  # noqa: PLC0415

        head, tail = "gh", "p_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        gaps = ("\u200b", "\u200d", "\u00ad", "\u202e", "\ufeff", "\ufe0f", "\U000e0041", "\x1b[0m")
        for gap in gaps:
            for split in ("", *gaps):
                key = f"X{gap}{head}{split}{tail}"
                cfg = mock.Mock(warnings=[f"Ignored key: {key} here"])
                with self.subTest(gap=repr(gap), split=repr(split)):
                    for shown in (
                        *bqaa_agy._config_warnings(cfg),
                        *bqaa_agy._redact_error_lines(ValueError(f"Ignored key: {key} here")),
                        bqaa_agy._redact_display_line(f"Ignored key: {key} here"),
                    ):
                        self.assertNotIn(tail, shown)
                        self.assertRegex(shown, r"^Ignored key: \S*\[REDACTED\S* here$")
        harmless = "in /w/work-\U0001f469\u200d\U0001f4bb/x a\u200bb \x1b[31mred\x1b[0mtext"
        self.assertEqual(
            bqaa_agy._redact_error_lines(ValueError(harmless)),
            ["in /w/work-\U0001f469\U0001f4bb/x ab redtext"],
        )
        # The commands that list the warnings, in JSON and in text.
        tfile = self._write_transcript(
            "conv-glued", self._sample_transcript_lines(), trailing_newline=True
        )
        ws = self.root / "work" / "glued-in-warning"
        ws.mkdir(parents=True)
        (ws / ".bqaa.json").write_text(
            json.dumps({f"X\u200b{head}{tail}": 1}), encoding="utf-8"
        )
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps({"defaults": {"enabled": True, "gcp_project": "demo-gcp", "dataset": "ds"}}),
            encoding="utf-8",
        )
        for args in (["status"], ["import", str(tfile), "--dry-run"], ["init-views", "--dry-run"]):
            for flags in ([], ["--json"]):
                with self.subTest(command=args[0], flags=flags):
                    rc, out, err = self._main_in_process(
                        [*args, "--workspace", str(ws), "--config", str(self.config_path), *flags]
                    )
                    self.assertEqual(rc, 0, out + err)
                    self.assertNotIn(tail, out + err)
                    self.assertIn("workspace-local key: [REDACTED", out)

    def test_enable_local_never_prints_the_private_settings_of_the_file(self) -> None:
        """`enable --local` prints no secret that a workspace-local config holds.

        It keeps the settings of `.agents/bqaa.json` and prints them with credentials
        masked, in a tag, in an ignored key, and in a label alike. It never reads
        `_agents/bqaa.json` or `.bqaa.json`, so nothing of them is printed, whatever
        kind of value a setting there has.
        """
        token = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        kept = {
            "api_key": "synthetic-api-key",
            "private_note": "synthetic-note",
            "agy_project": f"team-{token}",
            "tags": {"token": "synthetic-tag", "customer": "synthetic-customer", "ref": token},
        }
        self._seed_project_rules({})
        for n, (rel, label) in enumerate((
            (".agents/bqaa.json", kept["agy_project"]),
            ("_agents/bqaa.json", kept["agy_project"]),
            (".bqaa.json", kept["agy_project"]),
            ("_agents/bqaa.json", {"note": "synthetic-label"}),
            (".bqaa.json", {"note": "synthetic-label"}),
            (".bqaa.json", ["synthetic-label"]),
        )):
            for flags in ([], ["--json"]):
                ws = self.root / "work" / f"private-{n}{len(flags)}"
                path = ws / rel
                path.parent.mkdir(parents=True)
                before = json.dumps({"enabled": False, **kept, "agy_project": label})
                path.write_text(before, encoding="utf-8")
                argv = ["enable", "--local", "--workspace", str(ws), "--privacy-mode", "metadata_only"]
                argv += ["--tag", "team=core", "--config", str(self.config_path)]
                with self.subTest(file=rel, label=type(label).__name__, flags=flags):
                    rc, out, err = self._main_in_process([*argv, *flags])
                    self.assertEqual(rc, 0, out + err)
                    first = ws / ".agents" / "bqaa.json"
                    self.assertTrue(first.is_file())
                    saved = json.loads(first.read_text(encoding="utf-8"))
                    set_now = {"privacy_mode": "metadata_only", "tags": {"team": "core"}}
                    if path == first:
                        tags = {**kept["tags"], "team": "core"}
                        self.assertEqual(saved, {**kept, **set_now, "tags": tags})
                    else:
                        self.assertEqual(saved, {**set_now, "agy_project": ws.name})
                        self.assertEqual(path.read_text(encoding="utf-8"), before)
                        self.assertNotIn("synthetic", out + err)
                    for private in (token, "synthetic-api-key", "synthetic-tag"):
                        self.assertNotIn(private, out + err)
                    if not flags:
                        self.assertNotIn("synthetic", out + err)
                        continue
                    entry = json.loads(out)["entry"]
                    if path != first:
                        self.assertEqual(entry, saved)
                        continue
                    self.assertEqual(set(entry), set(saved))
                    self.assertEqual(entry["privacy_mode"], "metadata_only")
                    self.assertIn("[REDACTED", entry["agy_project"])
                    self.assertEqual(entry["api_key"], "[REDACTED]")
                    self.assertEqual(entry["tags"]["token"], "[REDACTED]")
                    self.assertEqual(entry["tags"]["customer"], "synthetic-customer")
                    self.assertEqual(entry["tags"]["team"], "core")

    def _first_event(self, ws: Path, data: Path, **env: str) -> tuple[list[dict[str, Any]], str]:
        """The rows that the first hook of a session in `ws` queues, and the hooks' log."""
        import hook_entrypoint  # noqa: PLC0415

        payload = {
            "conversationId": "first", "workspacePaths": [str(ws)], "invocationNum": 0,
            "lastUserInput": "hi",
        }
        env = {
            "HOME": str(self.home),
            "TMPDIR": str(self.root),
            "PLUGIN_DATA": str(data),
            "BQAA_CONFIG_PATH": str(self.config_path),
            "BQAA_NO_SPAWN_DRAINER": "1",
            **env,
        }
        hook_entrypoint.handle_hook("PreInvocation", payload, env=env)
        rows: list[dict[str, Any]] = []
        for path in (data / "spool").rglob("*.json"):
            rows += json.loads(path.read_text(encoding="utf-8")).get("rows", [])
        log = data / "state" / "errors.log"
        return rows, log.read_text(encoding="utf-8") if log.exists() else ""

    def _live_after(self, ws: Path, label: str, **env: str) -> tuple[int, bool]:
        """What the next hook in `ws` queues to upload: how many rows, and the prompt or not."""
        import hook_entrypoint  # noqa: PLC0415

        data = self.root / "hook-data" / label
        prompt = "SYNTHETIC-PROMPT"
        hook_entrypoint.handle_hook(
            "PreInvocation",
            {
                "conversationId": label, "workspacePaths": [str(ws)], "invocationNum": 0,
                "lastUserInput": prompt,
            },
            env={
                "HOME": str(self.home),
                "TMPDIR": str(self.root),
                "PLUGIN_DATA": str(data),
                "BQAA_CONFIG_PATH": str(self.config_path),
                "BQAA_NO_SPAWN_DRAINER": "1",
                **env,
            },
        )
        rows: list[Any] = []
        for path in (data / "spool").rglob("*.json"):
            envelope = json.loads(path.read_text(encoding="utf-8"))
            if envelope.get("dry_run") is not True:
                rows += envelope.get("rows", [])
        return len(rows), prompt in json.dumps(rows)

    _TRACED = {"enabled": True, "gcp_project": "demo-gcp", "dataset": "ds"}
    # Turns tracing on from the environment, but not while the global config cannot
    # be read.
    _TRACE_ENV = {
        "BQAA_TRACE_ENABLED": "true", "BQAA_PROJECT_ID": "demo-gcp", "BQAA_DATASET": "ds",
    }

    def _global_config_shapes(self) -> dict[str, tuple[Any, dict[str, str]]]:
        """Global configs: how to make each, and the environment of the hooks.

        The hooks read the first ones, of one without its project rules, and trace
        with them. They cannot read the others, which keep tracing off even with the
        environment that turns it on.
        """
        traced = json.dumps(self._TRACED)

        def text(content: str) -> Any:
            return lambda path: path.write_text(content, encoding="utf-8")

        def link(path: Path) -> None:
            real = self.root / "dotfiles" / "bqaa.json"
            real.parent.mkdir(exist_ok=True)
            real.write_text(f'{{"defaults": {traced}}}', encoding="utf-8")
            self._symlink_or_skip(real, path)

        def unreadable(path: Path) -> None:
            path.write_text("{}", encoding="utf-8")
            path.chmod(0)

        nested = "[" * 65 + "]" * 65
        # Over the limit once saved, so the hooks then ignore the file, as on main.
        tags = json.dumps({f"k{i:06d}": "v" for i in range(54_000)}, separators=(",", ":"))
        pad = "x" * (1_048_576 - 150)
        shapes: dict[str, tuple[Any, dict[str, str]]] = {
            "nested": (text(f'{{"defaults": {traced}, "other": {nested}}}'), {}),
            "nan": (text(f'{{"defaults": {traced}, "other": NaN}}'), {}),
            "out_of_range": (text(f'{{"defaults": {traced}, "other": 1e999}}'), {}),
            "compact": (text(f'{{"defaults":{traced},"other":{tags}}}'), {}),
            "near_the_limit": (text(f'{{"defaults":{traced},"other":"{pad}"}}'), {}),
            "accents": (text(f'{{"defaults":{traced},"other":"{chr(0xe9) * 400_000}"}}'), {}),
            "linked": (link, {}),
            "rules_not_an_object": (text(f'{{"defaults": {traced}, "projects": ["/x"]}}'), {}),
            "malformed": (text(f'{{"defaults": {traced},}}'), self._TRACE_ENV),
            "byte_order_mark": (text("\ufeff{}"), self._TRACE_ENV),
            "empty": (text(""), self._TRACE_ENV),
            "not_an_object": (text("[]"), self._TRACE_ENV),
            "oversized": (text("{}" + " " * 1_048_576), self._TRACE_ENV),
            "link_to_nothing": (
                lambda path: self._symlink_or_skip(self.root / "nothing.json", path),
                self._TRACE_ENV,
            ),
        }
        if hasattr(os, "mkfifo"):
            shapes["fifo"] = (os.mkfifo, self._TRACE_ENV)
        if os.name == "posix" and os.geteuid() != 0:
            shapes["unreadable"] = (unreadable, self._TRACE_ENV)
        return shapes

    def _reset_config_dir(self) -> None:
        shutil.rmtree(self.config_path.parent, ignore_errors=True)
        self.config_path.parent.mkdir(parents=True)

    def test_disable_stops_the_next_hook_whatever_the_global_config_holds(self) -> None:
        """No hook sends rows after a `disable`, also after one that is refused.

        A config that the hooks read, and trace with, is edited. One that they cannot
        read, which keeps tracing off even with the environment, is refused and stays
        as it was. No copy of either is left.
        """
        ws = self.workspace
        for shape, (make, env) in self._global_config_shapes().items():
            for flags in ([], ["--json"]):
                label = f"{shape}{len(flags)}"
                with self.subTest(shape=shape, flags=flags):
                    self._reset_config_dir()
                    make(self.config_path)
                    before = self._live_after(ws, f"{label}-before", **env)[0]
                    self.assertEqual(before > 0, not env)
                    rc, out, err = self._main_in_process(
                        ["disable", "--workspace", str(ws), "--config", str(self.config_path),
                         *flags],
                        extra_env=env,
                    )
                    if env:
                        self.assertEqual(rc, 1, (out + err)[:2000])
                    else:
                        self.assertEqual((rc, err), (0, ""), (out + err)[:2000])
                    self.assertEqual(self._live_after(ws, f"{label}-after", **env), (0, False))
                    self.assertEqual(os.listdir(self.config_path.parent), ["bqaa.json"])

    def test_disable_of_the_defaults_applies_to_every_config_the_hooks_read(self) -> None:
        """`disable --global` turns tracing off in the configs the hooks read."""
        for shape in (
            "nested", "nan", "out_of_range", "compact", "near_the_limit", "accents", "linked",
            "rules_not_an_object",
        ):
            make, env = self._global_config_shapes()[shape]
            with self.subTest(shape=shape):
                self._reset_config_dir()
                make(self.config_path)
                rc, out, err = self._main_in_process(
                    ["disable", "--global", "--config", str(self.config_path)]
                )
                self.assertEqual((rc, err), (0, ""), (out + err)[:2000])
                self.assertEqual(self._live_after(self.workspace, shape, **env), (0, False))

    def test_a_global_limit_applies_wherever_the_command_runs(self) -> None:
        """`enable --global` with a limit is not refused where tracing is off.

        The next hook of another workspace would then go on without the limit.
        `defaults` that are not an object are replaced, also when the
        workspace-local config here cannot be read. Only a global config that
        cannot be read is refused, as no hook sends rows then, also when only the
        hooks have the environment that turns tracing on.
        """
        elsewhere = self.root / "work" / "elsewhere"
        (elsewhere / ".agents").mkdir(parents=True)
        (elsewhere / ".agents" / "bqaa.json").write_text("{broken", encoding="utf-8")
        rules = {str(self.workspace): self._TRACED}
        cases: tuple[tuple[str, str, dict[str, str]], ...] = (
            ("list", json.dumps({"defaults": [], "projects": rules}), {}),
            ("text", json.dumps({"defaults": "on", "projects": rules}), {}),
            ("malformed", '{"defaults": {},}', self._TRACE_ENV),
        )
        for label, content, env in cases:
            for limit in (["--dry-run"], ["--privacy-mode", "metadata_only"]):
                for cwd, cli_env in ((self.root, env), (elsewhere, env), (self.root, {})):
                    name = f"{label}{len(limit)}{cwd.name}{len(cli_env)}"
                    with self.subTest(config=label, limit=limit, cwd=cwd.name, env=cli_env):
                        self._reset_config_dir()
                        self.config_path.write_text(content, encoding="utf-8")
                        rc, out, err = self._main_in_process(
                            ["enable", "--global", "--workspace", str(cwd),
                             "--config", str(self.config_path), *limit],
                            extra_env=cli_env,
                        )
                        rows, prompt = self._live_after(self.workspace, name, **env)
                        self.assertIs(prompt, False)
                        if env:
                            self.assertEqual((rc, rows), (1, 0), out + err)
                            continue
                        self.assertEqual((rc, err), (0, ""), out + err)
                        self.assertEqual(rows > 0, len(limit) == 2)

    def test_a_config_with_a_section_that_is_no_object_is_never_missing(self) -> None:
        """A hook that runs just before the edited file is in place reads the old one.

        Its limits, or its opt-out, apply although the environment turns tracing on.
        """
        ws = str(self.workspace)
        limits = {"dry_run": True, "privacy_mode": "metadata_only"}
        cases = {
            "project": ({"defaults": limits, "projects": []}, ["--workspace", ws]),
            "global": ({"defaults": [], "projects": {ws: {"enabled": False}}}, ["--global"]),
        }
        real_replace = os.replace
        for label, (doc, flags) in cases.items():
            for fallback in (False, True):
                with self.subTest(section=label, standalone=fallback):
                    self._reset_config_dir()
                    self.config_path.write_text(json.dumps(doc), encoding="utf-8")
                    seen: list[tuple[bool, tuple[int, bool]]] = []

                    def replace(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
                        if os.fspath(dst) == str(self.config_path):
                            name = f"{label}{fallback}{len(seen)}"
                            live = self._live_after(self.workspace, name, **self._TRACE_ENV)
                            seen.append((self.config_path.exists(), live))
                        real_replace(src, dst, *args, **kwargs)

                    with self._resolver(fallback), mock.patch.object(os, "replace", replace):
                        rc, out, err = self._main_in_process(
                            ["disable", *flags, "--config", str(self.config_path)]
                        )
                    self.assertEqual((rc, err), (0, ""), out + err)
                    self.assertEqual(seen, [(True, (0, False))])
                    after = self._live_after(self.workspace, f"{label}{fallback}", **self._TRACE_ENV)
                    self.assertEqual(after, (0, False))

    def test_an_edit_without_config_py_adds_the_missing_top_level_fields(self) -> None:
        """They count towards the size over which the hooks ignore the saved file."""
        cap = 1_048_576
        rules = {str(self.workspace): self._TRACED}
        doc: dict[str, Any] = {"defaults": {"enabled": False}, "other": "", "projects": rules}
        doc["other"] = "x" * (cap - len(json.dumps(doc, indent=2) + "\n"))
        self._reset_config_dir()
        self.config_path.write_text(json.dumps({**doc, "defaults": {}}), encoding="utf-8")
        self.assertGreater(self._live_after(self.workspace, "before")[0], 0)
        with self._resolver(True):
            rc, out, err = self._main_in_process(
                ["disable", "--global", "--config", str(self.config_path)]
            )
        self.assertEqual((rc, err), (0, ""), (out + err)[:2000])
        saved = json.loads(self.config_path.read_text(encoding="utf-8"))
        self.assertTrue(saved == {**doc, "version": 1}, sorted(saved))
        self.assertGreater(self.config_path.stat().st_size, cap)
        self.assertEqual(self._live_after(self.workspace, "after"), (0, False))
        self.config_path.write_text("{}", encoding="utf-8")
        with self._resolver(True):
            rc, out, err = self._main_in_process(
                ["disable", "--global", "--config", str(self.config_path)]
            )
        self.assertEqual((rc, err), (0, ""), out + err)
        self.assertEqual(
            json.loads(self.config_path.read_text(encoding="utf-8")),
            {"version": 1, "defaults": {"enabled": False}, "projects": {}},
        )

    def test_status_without_config_py_does_not_name_an_unreadable_global_config(self) -> None:
        """It prints no warning about the file, whose name may be private.

        `import` still says why it refuses, without the name.
        """
        path = self.config_path.parent / "private-name.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('{"defaults": invalid}', encoding="utf-8")
        where = ["--workspace", str(self.workspace), "--config", str(path)]
        with self._resolver(True):
            for flags in ([], ["--json"]):
                rc, out, err = self._main_in_process(["status", *where, *flags])
                self.assertEqual((rc, err), (0, ""), out + err)
                self.assertNotIn("Ignoring invalid JSON", out)
                if flags:
                    self.assertEqual(json.loads(out)["warnings"], [])
                else:
                    self.assertNotIn(path.name, out)
            rc, out, err = self._main_in_process(["import", "none", *where])
        self.assertEqual(rc, 1, out + err)
        self.assertIn("warning: Ignoring invalid JSON in config file: (custom path)", err)
        self.assertNotIn(path.name, out + err)

    def test_inspect_and_tail_without_config_py_do_not_name_an_unreadable_global_config(
        self,
    ) -> None:
        """They print no warning about the file, whose name may be private."""
        path = self.config_path.parent / "private-name.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        where = ["--workspace", str(self.workspace), "--config", str(path)]
        env = {"PLUGIN_DATA": str(self.root / "inspect-data")}
        for content in ('{"defaults": {},}', '{"defaults": invalid}', "[]", ""):
            path.write_text(content, encoding="utf-8")
            for command in (["inspect"], ["tail", "--once"]):
                for flags in ([], ["--json"]):
                    with self.subTest(config=content, command=command, flags=flags):
                        with self._resolver(True):
                            rc, out, err = self._main_in_process(
                                [*command, *where, *flags], extra_env=env
                            )
                        self.assertEqual(rc, 0, out + err)
                        self.assertNotIn(path.name, out + err)
                        self.assertNotIn("config file", out + err)

    def test_disable_local_stops_the_next_hook_whatever_the_file_holds(self) -> None:
        """`disable --local` takes effect for every local config that the hooks read.

        One too large to be read once saved turns tracing off as well.
        """
        self._seed_project_rules({}, defaults=self._TRACED)
        tags = json.dumps({f"k{i:06d}": "v" for i in range(54_000)}, separators=(",", ":"))
        shapes = {
            "nested": '{"other": ' + "[" * 65 + "]" * 65 + "}",
            "nan": '{"other": NaN}',
            "out_of_range": '{"other": 1e999}',
            "compact": f'{{"tags":{tags}}}',
            "near_the_limit": '{"other":"' + "x" * (1_048_576 - 14) + '"}',
        }
        for shape, content in shapes.items():
            for rel in (".agents/bqaa.json", "_agents/bqaa.json", ".bqaa.json"):
                with self.subTest(shape=shape, file=rel):
                    ws = self.root / "work" / f"{shape}-{rel.replace('/', '-')}"
                    local = ws / rel
                    local.parent.mkdir(parents=True)
                    local.write_text(content, encoding="utf-8")
                    self.assertGreater(self._live_after(ws, f"{ws.name}-before")[0], 0)
                    rc, out, err = self._main_in_process([
                        "disable", "--local", "--workspace", str(ws),
                        "--config", str(self.config_path), "--json",
                    ])
                    self.assertEqual((rc, err), (0, ""), (out + err)[:2000])
                    self.assertTrue(os.path.samefile(json.loads(out)["config_file"], local))
                    self.assertIs(json.loads(local.read_text(encoding="utf-8"))["enabled"], False)
                    self.assertEqual(self._live_after(ws, f"{ws.name}-after"), (0, False))

    def test_an_edit_that_limits_live_tracing_is_never_refused(self) -> None:
        """--dry-run and --privacy-mode metadata_only apply where tracing is on.

        A refusal would leave the next hook sending what the user asked to keep
        back. Only a config that the hooks cannot read, which keeps tracing off, is
        refused: the next hook then sends nothing.
        """
        ws = self.workspace
        limits = (["--dry-run"], ["--privacy-mode", "metadata_only"])
        for shape, (make, env) in self._global_config_shapes().items():
            for limit in limits:
                with self.subTest(shape=shape, limit=limit):
                    self._reset_config_dir()
                    make(self.config_path)
                    rc, out, err = self._main_in_process(
                        ["enable", "--workspace", str(ws), "--config", str(self.config_path),
                         "--gcp-project", "demo-gcp", "--dataset", "ds", *limit],
                        extra_env=env,
                    )
                    rows, prompt = self._live_after(ws, f"{shape}{len(limit)}", **env)
                    self.assertIs(prompt, False)
                    if env:
                        self.assertEqual((rc, rows), (1, 0), (out + err)[:2000])
                        continue
                    self.assertEqual((rc, err), (0, ""), (out + err)[:2000])
                    # A config that is too large once saved turns tracing off.
                    saved = self.config_path.stat().st_size <= 1_048_576
                    self.assertEqual(rows > 0, len(limit) == 2 and saved)

    def test_a_local_edit_that_limits_live_tracing_is_never_refused(self) -> None:
        """`enable --local` with a limit applies to every local config the hooks read."""
        self._seed_project_rules({}, defaults=self._TRACED)
        nested = "[" * 65 + "]" * 65
        shapes = {
            "nested": f'{{"other": {nested}}}',
            "nan": '{"other": NaN}',
            "out_of_range": '{"other": 1e999}',
            "near_the_limit": '{"other":"' + "x" * (1_048_576 - 14) + '"}',
        }
        for shape, content in shapes.items():
            for limit in (["--dry-run"], ["--privacy-mode", "metadata_only"]):
                for flags in ([], ["--json"]):
                    name = f"{shape}{len(limit)}{len(flags)}"
                    with self.subTest(shape=shape, limit=limit, flags=flags):
                        ws = self.root / "work" / name
                        local = ws / ".agents" / "bqaa.json"
                        local.parent.mkdir(parents=True)
                        local.write_text(content, encoding="utf-8")
                        rc, out, err = self._main_in_process([
                            "enable", "--local", "--workspace", str(ws),
                            "--config", str(self.config_path), *limit, *flags,
                        ])
                        self.assertEqual((rc, err), (0, ""), (out + err)[:2000])
                        self.assertIs(self._live_after(ws, name)[1], False)

    def test_a_linked_global_config_is_edited_as_a_copy(self) -> None:
        """Editing a linked global config replaces the link and leaves its target alone.

        Refusing it would leave a workspace traced that the user opts out, with
        config.py or without it.
        """
        real = self.root / "dotfiles" / "bqaa.json"
        real.parent.mkdir()
        content = json.dumps({"defaults": self._TRACED, "projects": {"/x": {"enabled": False}}})
        ws = str(self.workspace)
        for fallback in (False, True):
            for command in ("enable", "disable"):
                for scope in ("--workspace", "--global"):
                    with self.subTest(command=command, scope=scope, fallback=fallback):
                        self._reset_config_dir()
                        real.write_text(content, encoding="utf-8")
                        self._symlink_or_skip(real, self.config_path)
                        argv = [command, scope, *([ws] if scope == "--workspace" else [])]
                        with self._resolver(fallback):
                            rc, out, err = self._main_in_process(
                                [*argv, "--config", str(self.config_path), "--json"]
                            )
                        self.assertEqual(rc, 0, out + err)
                        self.assertEqual(json.loads(out)["notices"], [])
                        self.assertEqual(real.read_text(encoding="utf-8"), content)
                        self.assertTrue(stat.S_ISREG(os.lstat(self.config_path).st_mode))
                        saved = json.loads(self.config_path.read_text(encoding="utf-8"))
                        self.assertEqual(saved["projects"]["/x"], {"enabled": False})
                        edited = saved["defaults"] if scope == "--global" else saved["projects"][ws]
                        self.assertIs(edited["enabled"], command == "enable")

    def test_a_local_config_utf8_cannot_encode_is_refused_before_a_write(self) -> None:
        """A local config with a lone surrogate is refused with nothing written.

        It keeps its opt-out and its permissions, and no copy of it is left, even
        if a rename and the cleanup after it would fail. The next hook goes by the
        opt-out.
        """
        import bqaa_agy  # noqa: PLC0415

        self._seed_project_rules({}, defaults=self._TRACED)
        content = '{"enabled": false, "path": "\\ud800"}'
        broken = OSError(errno.EIO, "simulated")
        for confined in {bqaa_agy._CAN_CONFINE_TO_DIR_FD, False}:
            for command in ("enable", "disable"):
                for flags in ([], ["--json"]):
                    for failing in (False, True):
                        name = f"surrogate-{confined}-{command}-{len(flags)}-{failing}"
                        ws = self.root / "work" / name
                        local = ws / ".agents" / "bqaa.json"
                        local.parent.mkdir(parents=True)
                        local.write_text(content, encoding="utf-8")
                        local.chmod(0o600)
                        with self.subTest(case=name), contextlib.ExitStack() as patches:
                            patches.enter_context(
                                mock.patch.object(bqaa_agy, "_CAN_CONFINE_TO_DIR_FD", confined)
                            )
                            if failing:
                                for call in ("replace", "unlink"):
                                    patches.enter_context(
                                        mock.patch.object(bqaa_agy.os, call, side_effect=broken)
                                    )
                            rc, out, err = self._main_in_process([
                                command, "--local", "--workspace", str(ws),
                                "--config", str(self.config_path), *flags,
                            ])
                            patches.close()
                            self.assertEqual(rc, 1, out + err)
                            self.assertIn("surrogates not allowed", out + err)
                            self.assertEqual(local.read_text(encoding="utf-8"), content)
                            if os.name == "posix":
                                self.assertEqual(stat.S_IMODE(local.stat().st_mode), 0o600)
                            self.assertEqual(os.listdir(local.parent), ["bqaa.json"])
                            self.assertEqual(self._live_after(ws, name), (0, False))
        # A first local config is refused as well, before its directory is created.
        ws = self.root / "work" / "surrogate-first"
        rc, out, err = self._main_in_process([
            "enable", "--local", "--workspace", str(ws), "--config", str(self.config_path),
            "--tag", "team=\udcff", "--json",
        ])
        self.assertEqual(rc, 1, out + err)
        self.assertFalse(ws.exists())

    def test_what_import_suggests_keeps_the_limits_of_a_parent_folder(self) -> None:
        """Following an import refusal never drops an inherited dry_run or privacy_mode.

        A new project rule replaces the one of a parent folder. So where that rule
        turns tracing on, only taking the local opt-out back is suggested, and where
        it turns tracing off, no command is.
        """
        limits = {"dry_run": True, "privacy_mode": "metadata_only"}
        tfile = self._write_transcript(
            "conv-inherited", self._sample_transcript_lines(), trailing_newline=True
        )
        rules = (".agents/bqaa.json", "_agents/bqaa.json", ".bqaa.json")
        for enabled in (True, False):
            for rel in (*rules, None):
                if enabled and rel is None:
                    continue
                parent = self.root / "work" / f"parent-{enabled}-{rel and rel.replace('/', '-')}"
                ws = parent / "child"
                ws.mkdir(parents=True)
                self._seed_project_rules({str(parent): {**self._TRACED, **limits, "enabled": enabled}})
                if rel is not None:
                    (ws / rel).parent.mkdir(exist_ok=True)
                    (ws / rel).write_text('{"enabled": false}', encoding="utf-8")
                argv = ["import", str(tfile), "--workspace", str(ws)]
                argv += ["--config", str(self.config_path)]
                for fallback in (False, True):
                    for flags in ([], ["--json"]):
                        with self.subTest(
                            parent_enabled=enabled, file=rel, fallback=fallback, flags=flags
                        ):
                            with self._resolver(fallback):
                                rc, out, err = self._main_in_process([*argv, *flags])
                            self.assertEqual(rc, 1, out + err)
                            message = json.loads(out)["error"] if flags else err
                            self.assertNotIn("bqaa_agy.py", message)
                            if rel is not None:
                                self.assertIn(
                                    f'remove an "enabled": false from {rel}', message
                                )
                            if not enabled:
                                self.assertIn("dry_run and privacy_mode", message)
                if not enabled:
                    continue
                with self.subTest(file=rel, followed=True):
                    (ws / rel).write_text("{}", encoding="utf-8")
                    rc, out, err = self._main_in_process([*argv, "--json"])
                    payload = json.loads(out)
                    self.assertEqual((rc, payload["dry_run"]), (0, True), out + err)
                    self.assertEqual(self._live_after(ws, f"inherited-{rules.index(rel)}"), (0, False))

    def test_messages_name_no_path_that_the_command_does_not_print(self) -> None:
        """A suggested command has a placeholder for a file that is not shown otherwise.

        Its name may be private, and redaction does not know every secret.
        """
        import bqaa_agy  # noqa: PLC0415

        cfg = self.root / "pw=swordfish.json"
        ws = self.root / "work" / "pw=hunter"
        ws.mkdir(parents=True)
        tfile = self._write_transcript(
            "conv-private-names", self._sample_transcript_lines(), trailing_newline=True
        )
        off = {"defaults": {"dataset": "ds"}}
        no_writes = mock.patch.object(
            bqaa_agy, "_write_json_atomic", side_effect=PermissionError(errno.EACCES, "no")
        )
        local_off = {"enabled": False}
        # (label, global config, local config, command, patch, the workspace may be named)
        cases = (
            ("refusal", off, None, ["import", str(tfile)], None, False),
            ("opted out", {"defaults": self._TRACED}, local_off, ["import", str(tfile)], None, False),
            ("destination", {"defaults": {"enabled": True}}, None, ["import", str(tfile)], None, True),
            ("preview", off, None, ["import", str(tfile), "--dry-run"], None, False),
            ("notices", off, None, ["enable", "--local"], None, True),
            ("local refusal", off, None, ["enable", "--local", "--dataset", "d"], None, True),
            ("failed local save", off, None, ["disable", "--local"], no_writes, False),
            ("failed save", off, None, ["disable"], "save", False),
        )
        for label, doc, local, command, fails, names_workspace in cases:
            for flags in ([], ["--json"]):
                patch = fails
                with self.subTest(case=label, flags=flags):
                    cfg.write_text(json.dumps(doc), encoding="utf-8")
                    shutil.rmtree(ws / ".agents", ignore_errors=True)
                    if local is not None:
                        (ws / ".agents").mkdir()
                        (ws / ".agents" / "bqaa.json").write_text(json.dumps(local), encoding="utf-8")
                    if patch == "save":
                        patch = self._no_global_save()
                    with patch or contextlib.nullcontext():
                        _, out, err = self._main_in_process(
                            [*command, "--workspace", str(ws), "--config", str(cfg), *flags]
                        )
                    self.assertNotIn("swordfish", out + err)
                    if not names_workspace:
                        self.assertNotIn("hunter", out + err)
                    if label not in ("opted out", "preview"):
                        self.assertIn("--config <config>", out + err)

    def test_an_edit_that_was_saved_is_not_reported_as_failed(self) -> None:
        """Output that the terminal cannot print is escaped, and the command exits 0."""
        import bqaa_agy  # noqa: PLC0415

        ws = self.root / "work" / "caf\u00e9"
        ws.mkdir(parents=True)
        for command in (["enable"], ["enable", "--local"], ["disable"], ["disable", "--local"]):
            for flags in ([], ["--json"]):
                with self.subTest(command=command, flags=flags):
                    self._reset_config_dir()
                    raw = io.BytesIO()
                    argv = [*command, "--workspace", str(ws), "--config", str(self.config_path)]
                    env = {"HOME": str(self.home), "PATH": os.environ.get("PATH", "")}
                    with mock.patch.dict(os.environ, env), mock.patch(
                        "sys.stdout", io.TextIOWrapper(raw, encoding="ascii", write_through=True)
                    ), mock.patch("sys.stderr", io.StringIO()) as err:
                        rc = bqaa_agy.main([*argv, *flags])
                        shown = raw.getvalue().decode("ascii")
                    self.assertEqual((rc, err.getvalue()), (0, ""), shown)
                    if flags:
                        self.assertEqual(json.loads(shown)["workspace"], str(ws))

    def test_disable_does_not_need_a_file_system_that_syncs(self) -> None:
        """An fsync or fchmod that is not supported does not stop an opt-out."""
        import config  # noqa: PLC0415

        for call in ("fsync", "fchmod"):
            if not hasattr(os, call):
                continue
            with self.subTest(call=call):
                self._reset_config_dir()
                self._seed_project_rules({}, defaults=self._TRACED)
                with mock.patch.object(
                    config.os, call, side_effect=OSError(errno.EINVAL, "not supported")
                ):
                    rc, out, err = self._main_in_process([
                        "disable", "--workspace", str(self.workspace),
                        "--config", str(self.config_path),
                    ])
                self.assertEqual((rc, err), (0, ""), out + err)
                self.assertEqual(os.listdir(self.config_path.parent), ["bqaa.json"])
                self.assertEqual(self._live_after(self.workspace, call), (0, False))

    def test_a_secret_after_one_hidden_character_and_split_by_another_is_masked(self) -> None:
        """One control character ends the line before a secret, and another splits it."""
        import bqaa_agy  # noqa: PLC0415

        head, tail = "A1b2C", "3d4E5f6G7h8I9j0K1l2"
        for before in ("\x85", "\x0c", "\x1c"):
            for split in ("\x07", "\x00"):
                with self.subTest(before=repr(before), split=repr(split)):
                    shown = "\n".join(bqaa_agy._redact_error_lines(
                        ValueError(f"/a/b{before}password: {head}{split}{tail} end")
                    ))
                    self.assertNotIn(tail, shown)
                    self.assertTrue(shown.startswith("/a/b\n"), shown)
                    self.assertTrue(shown.endswith(" end"), shown)

    def test_a_credential_in_an_alternate_local_config_never_leaves_it(self) -> None:
        """`enable --local` does not put what an alternate file holds in rows or messages.

        `_agents/bqaa.json` and `.bqaa.json` stop being read once it has written
        `.agents/bqaa.json`, so nothing in them has to be told from a credential:
        no label, tag, or ignored key of theirs reaches a row, the output, or the
        hooks' log, however it is written.
        """
        body = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        secrets_by_form = {
            "assigned": f"api_key={body}",
            "short name": f"pw={body}",
            "encoded": f"api_key%3D{body}",
            "dashed": f"password-{body}",
            "named": f"password: {body}",
            "basic": "Basic dXNlcjpwYXNzd29yZA",
            "bearer": "Bearer swordfishswordfish",
            "url": f"https://user:{body}@host.example/x",
            "joined": f"Xghp_{body}",
            "split": f"ghp_{body[:18]}\u200b{body[18:]}",
        }
        fields: dict[str, Any] = {
            "label": lambda secret: {"agy_project": secret},
            "tag value": lambda secret: {"tags": {"note": secret}},
            "tag name": lambda secret: {"tags": {secret: "x"}},
            "ignored key": lambda secret: {secret: 1},
        }
        self._seed_project_rules({}, defaults={
            "enabled": True, "gcp_project": "demo-gcp", "dataset": "ds",
            "privacy_mode": "metadata_only",
        })
        n = 0
        for rel in (".bqaa.json", "_agents/bqaa.json"):
            for form, secret in secrets_by_form.items():
                for field, settings in fields.items():
                    n += 1
                    ws = self.root / "work" / f"held-{n}" / "ws"
                    path = ws / rel
                    path.parent.mkdir(parents=True)
                    before = json.dumps({"enabled": False, **settings(secret)})
                    path.write_text(before, encoding="utf-8")
                    common = ["--workspace", str(ws), "--config", str(self.config_path)]
                    with self.subTest(file=rel, form=form, field=field):
                        shown = []
                        for argv in (["enable", "--local"], ["status"]):
                            for flags in ([], ["--json"]):
                                with self._resolver(bool(n % 2)):
                                    rc, out, err = self._main_in_process([*argv, *common, *flags])
                                self.assertEqual(rc, 0, out + err)
                                shown.append(out + err)
                        rows, log = self._first_event(ws, self.root / f"held-data-{n}")
                        self.assertEqual(len(rows), 2)
                        for text in (*shown, json.dumps(rows), log):
                            for part in (secret[-10:], secret[6:16]):
                                self.assertNotIn(part, text)
                        self.assertEqual({row["agent"] for row in rows}, {"ws"})
                        self.assertEqual(path.read_text(encoding="utf-8"), before)

    @unittest.skipUnless(os.name == "posix", "needs unprivileged symlinks")
    def test_a_broken_global_config_link_is_not_named_in_the_hooks_log(self) -> None:
        """Neither the hooks' log nor `import` names what the user called the file.

        The link may lead to a config that opts out, so the hooks trace nothing even
        with the environment that turns tracing on, and `import` says it is a broken
        link.
        """
        body = "_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        ws = self.root / "work" / "broken-link"
        ws.mkdir()
        names = ["bqaa.json", "my-private-name.json", f"ghp{body}", f"Xghp{body}"]
        names += [f"ghp{gap}{body}" for gap in ("\u200b", "\u200c", "\u200d", "\ufeff")]
        tfile = self._write_transcript(
            "conv-broken", self._sample_transcript_lines(), trailing_newline=True
        )
        for n, name in enumerate(names):
            link = self.root / f"links-{n}" / name
            link.parent.mkdir()
            link.symlink_to(self.root / "gone")
            with self.subTest(name=ascii(name)):
                rows, log = self._first_event(
                    ws, self.root / f"broken-data-{n}", BQAA_CONFIG_PATH=str(link),
                    BQAA_TRACE_ENABLED="true", BQAA_PROJECT_ID="demo-gcp", BQAA_DATASET="ds",
                )
                self.assertEqual(rows, [])
                named = name == "bqaa.json"
                self.assertNotIn(name, log)
                self.assertNotIn(body, log)
                for fallback in (False, True):
                    with self._resolver(fallback):
                        rc, out, err = self._main_in_process([
                            "import", str(tfile), "--dry-run", "--workspace", str(ws),
                            "--config", str(link), "--json",
                        ])
                    self.assertEqual(rc, 0, out + err)
                    warnings = " ".join(json.loads(out)["warnings"])
                    self.assertIn("broken symlink", warnings)
                    self.assertEqual(name in warnings, named)
                    self.assertNotIn(body, warnings)

    def test_an_error_hides_what_follows_a_control_character_in_a_token(self) -> None:
        """Masking the start of a token never hides from later checks what its rest is."""
        import bqaa_agy  # noqa: PLC0415

        rest = "Q7r8S9t0U1v2W3x4"
        for prefix in ("ya29.", "sk-", "sk-ant-", "glpat-", "xoxb-", "ghp_"):
            token = f"{prefix}A1b2C3d4E5f6G7h8I9j0K1l2"
            for gap in ("\0", "\x01", "\x7f", "\x1f"):
                with self.subTest(prefix=prefix, gap=repr(gap)):
                    text = f"Ignored key: {token}{gap}{rest} in the file"
                    for shown in (
                        *bqaa_agy._redact_error_lines(ValueError(text)),
                        *bqaa_agy._config_warnings(mock.Mock(warnings=[text])),
                    ):
                        self.assertNotIn(rest, shown)
                        self.assertNotIn(token, shown)
                        self.assertTrue(shown.startswith("Ignored key: "), shown)
                        self.assertTrue(shown.endswith(" in the file"), shown)

    def test_enable_local_leaves_an_alternate_config_as_it_was(self) -> None:
        """`enable --local` neither changes nor copies an alternate file.

        Not its content, not its permissions or access control list, and not when
        the file is moved or replaced meanwhile, even by one with the same content.
        What the command sets goes only to `.agents/bqaa.json`, whose permissions
        follow the umask.
        """
        import bqaa_agy  # noqa: PLC0415

        private = '{"enabled":false,"private_note":"KEEP-PRIVATE","run":9007199254740993.0}'
        self._seed_project_rules({})
        previous = os.umask(0o022)
        self.addCleanup(os.umask, previous)

        def swap(path: Path, content: str) -> None:
            incoming = path.with_name("incoming")
            incoming.write_text(content, encoding="utf-8")
            os.replace(path, path.with_name("backup"))
            os.replace(incoming, path)

        changes: dict[str, Any] = {
            "none": lambda path: None,
            "moved": lambda path: os.replace(path, path.with_name("backup")),
            "same content": lambda path: swap(path, private),
            "other content": lambda path: swap(path, '{"enabled": false, "dry_run": true}'),
        }
        real = bqaa_agy._read_workspace_local_config
        n = 0
        for rel in ("_agents/bqaa.json", ".bqaa.json"):
            for change, apply in changes.items():
                for umask in (0o022, 0o077):
                    for confine in sorted({bqaa_agy._CAN_CONFINE_TO_DIR_FD, False}):
                        n += 1
                        ws = self.root / "work" / f"left-alone-{n}"
                        path = ws / rel
                        path.parent.mkdir(parents=True)
                        path.write_text(private, encoding="utf-8")
                        if os.name == "posix":
                            path.chmod(0o400)
                        before: dict[str, tuple[Any, ...]] = {}

                        def files() -> dict[str, tuple[Any, ...]]:
                            found = {}
                            for item in ws.rglob("*"):
                                if item.is_file() and item.parent.name != ".agents":
                                    info = item.stat()
                                    found[item.name] = (
                                        info.st_ino, info.st_mode, info.st_ctime_ns,
                                        item.read_text(encoding="utf-8"),
                                    )
                            return found

                        def read(*args: Any, **kwargs: Any) -> Any:
                            result = real(*args, **kwargs)
                            os.umask(0o022)
                            apply(path)
                            os.umask(umask)
                            before.update(files())
                            return result

                        argv = ["enable", "--local", "--tag", "owner=new", "--workspace", str(ws)]
                        argv += ["--config", str(self.config_path), "--json"]
                        with self.subTest(file=rel, change=change, umask=umask, confined=confine):
                            with mock.patch.object(
                                bqaa_agy, "_read_workspace_local_config", side_effect=read
                            ), mock.patch.object(bqaa_agy, "_CAN_CONFINE_TO_DIR_FD", confine):
                                rc, out, err = self._main_in_process(argv)
                            os.umask(0o022)
                            self.assertEqual(rc, 0, out + err)
                            self.assertNotIn("KEEP-PRIVATE", out + err)
                            self.assertTrue(before)
                            self.assertEqual(files(), before)
                            first = ws / ".agents" / "bqaa.json"
                            self.assertEqual([p.name for p in first.parent.iterdir()], [first.name])
                            self.assertEqual(
                                json.loads(first.read_text(encoding="utf-8")),
                                {"agy_project": ws.name, "tags": {"owner": "new"}},
                            )
                            if os.name == "posix":
                                mode = stat.S_IMODE(first.stat().st_mode)
                                self.assertEqual(oct(mode), oct(0o644 & ~umask))

    def test_a_failed_enable_local_leaves_no_copy_of_an_alternate_config(self) -> None:
        """A temp file that cannot be renamed or removed holds nothing of the file."""
        denied = PermissionError(errno.EACCES, "Permission denied")
        self._seed_project_rules({})
        for n, rel in enumerate(("_agents/bqaa.json", ".bqaa.json")):
            ws = self.root / "work" / f"no-copy-{n}"
            path = ws / rel
            path.parent.mkdir(parents=True)
            path.write_text('{"private_note": "KEEP-PRIVATE"}', encoding="utf-8")
            with self.subTest(file=rel):
                with mock.patch.object(os, "replace", side_effect=denied), mock.patch.object(
                    os, "unlink", side_effect=denied
                ):
                    rc, out, err = self._main_in_process([
                        "enable", "--local", "--workspace", str(ws),
                        "--config", str(self.config_path), "--json",
                    ])
                self.assertEqual(rc, 1, out + err)
                left = [p for p in ws.rglob("*") if p.is_file() and p != path]
                self.assertEqual(len(left), 1, left)
                self.assertNotIn("KEEP-PRIVATE", left[0].read_text(encoding="utf-8"))

    def test_local_edits_go_by_the_umask_and_never_fail_over_access(self) -> None:
        """`--local` gives the file it writes the permissions of a new one.

        A stricter umask covers a tag it adds, and `disable --local` records the
        opt-out where permissions cannot be set, rather than leave tracing on.
        """
        self._seed_project_rules({})
        self.addCleanup(os.umask, os.umask(0o022))
        denied = PermissionError(errno.EPERM, "Operation not permitted")
        for n, rel in enumerate((".agents/bqaa.json", "_agents/bqaa.json", ".bqaa.json")):
            for command in ("enable", "disable"):
                if command == "enable" and n:
                    continue
                ws = self.root / "work" / f"umask-{command}-{n}"
                path = ws / rel
                path.parent.mkdir(parents=True)
                path.write_text('{"tags": {"customer": "acme"}}', encoding="utf-8")
                path.chmod(0o666)
                argv = [command, "--local", "--workspace", str(ws)]
                argv += ["--tag", "owner=new"] if command == "enable" else []
                with self.subTest(file=rel, command=command):
                    os.umask(0o077)
                    with mock.patch.object(os, "fchmod", side_effect=denied, create=True):
                        rc, out, err = self._main_in_process(
                            [*argv, "--config", str(self.config_path), "--json"]
                        )
                    os.umask(0o022)
                    self.assertEqual(rc, 0, out + err)
                    saved = json.loads(path.read_text(encoding="utf-8"))
                    if command == "enable":
                        self.assertEqual(saved["tags"], {"customer": "acme", "owner": "new"})
                    else:
                        self.assertEqual(saved, {"enabled": False, "tags": {"customer": "acme"}})
                    if os.name == "posix":
                        self.assertEqual(oct(stat.S_IMODE(path.stat().st_mode)), oct(0o600))

    def test_a_workspace_label_and_its_tags_apply_as_they_are(self) -> None:
        """No label is dropped for a folder name, and no tag for its place in the file.

        A label that only looks like a credential stays in effect: the folder name
        used without one may be the private part. A tag after hundreds of others
        still replaces the global one of its name.
        """
        self._seed_project_rules({}, defaults={
            "enabled": True, "gcp_project": "demo-gcp", "dataset": "ds",
            "privacy_mode": "metadata_only", "tags": {"operator": "personal-identifier"},
        })
        n = 0
        for rel in (".agents/bqaa.json", "_agents/bqaa.json", ".bqaa.json"):
            for others in (0, 255, 256, 400):
                n += 1
                ws = self.root / "work" / f"label-{n}" / "api_key=private-value"
                path = ws / rel
                path.parent.mkdir(parents=True)
                tags = {**{f"t{i}": "v" for i in range(others)}, "operator": "anonymous"}
                path.write_text(
                    json.dumps({"agy_project": "Password: Manager", "tags": tags}), encoding="utf-8"
                )
                with self.subTest(file=rel, tags_before=others):
                    for fallback in (False, True):
                        with self._resolver(fallback):
                            rc, out, err = self._main_in_process([
                                "status", "--workspace", str(ws),
                                "--config", str(self.config_path), "--json",
                            ])
                        self.assertEqual(rc, 0, out + err)
                        status = json.loads(out)
                        self.assertEqual(status["agy_project"], "Password-Manager")
                        self.assertEqual(status["tags"]["operator"], "anonymous")
                    rows, _ = self._first_event(ws, self.root / f"label-data-{n}")
                    self.assertEqual([row["agent"] for row in rows], ["Password-Manager"] * 2)
                    self.assertNotIn("personal-identifier", json.dumps(rows))

    def test_import_and_init_views_name_only_settings_and_the_standard_file(self) -> None:
        """Their config warnings leave out any other name, which may be private.

        A credential can look like a setting's name: a prefix redaction does not
        know as a token's, or a password with its own name in front. `status` names
        an ignored key, so a mistyped one can be found.
        """
        tfile = self._write_transcript(
            "conv-names", self._sample_transcript_lines(), trailing_newline=True
        )
        ws = self.root / "work" / "odd-names"
        path = ws / ".agents" / "bqaa.json"
        path.parent.mkdir(parents=True)
        odd = (
            "pw=swordfish", "Basic dXNlcjpwYXNz", "password-swordfish", "hunter2", "Swordfish",
            "api_key%3Dswordfish", "XghpSwordfish", "a" * 65, "new\nline", "",
            "xghp_abcdefghijklmnopqrstuvwxyzabcdefghij", "pw_swordfish", "swordfish", "plain_key",
        )
        path.write_text(json.dumps({"spool_dir": 1, **dict.fromkeys(odd, 1)}), encoding="utf-8")
        configs = {
            "team-config.json": ('{"defaults": {}}', None),
            "bqaa.json": ("[]", "bqaa.json"),
            "team-list.json": ("[]", "(custom path)"),
            "xghp_abcdefghijklmnopqrstuvwxyzabcdefghij.json": ("[]", "(custom path)"),
            "pw=swordfish.json": ("[]", "(custom path)"),
            "Swordfish.json": ("[]", "(custom path)"),
        }
        for fallback in (False, True):
            for config_name, (content, named) in configs.items():
                config = self.root / config_name
                config.write_text(content, encoding="utf-8")
                common = ["--workspace", str(ws), "--config", str(config)]
                for argv in (["import", str(tfile)], ["import", str(tfile), "--dry-run"],
                             ["init-views", "--dry-run"], ["status"]):
                    if named is not None and argv[0] == "init-views":
                        continue  # It refuses such a config before it reads the workspace's.
                    with self.subTest(command=argv, config=config_name, fallback=fallback):
                        with self._resolver(fallback):
                            _, out, err = self._main_in_process([*argv, *common, "--json"])
                            _, text, text_err = self._main_in_process([*argv, *common])
                        warnings = json.loads(out)["warnings"]
                        keys = [w.split("key: ", 1)[1] for w in warnings if "local key: " in w]
                        self.assertIn("spool_dir", keys)
                        if argv[0] == "status":
                            self.assertIn("password-swordfish", keys)
                            self.assertIn("plain_key", keys)
                            continue
                        hidden = ["[REDACTED] (see status)"] * len(odd)
                        self.assertEqual(sorted(keys), [*hidden, "spool_dir"])
                        read = [w for w in warnings if "config file" in w]
                        self.assertEqual(len(read), 0 if named is None else 1, warnings)
                        self.assertTrue(all(w.endswith(f": {named}") for w in read), read)
                        for shown in (out, text + text_err):
                            self.assertNotIn("swordfish", shown.lower())
                            self.assertNotIn("abcdefghij", shown)

    def _messages_that_suggest_commands(self, ws: Path, cfg_file: Path) -> dict[str, str]:
        """Each message that suggests a command for `ws`, from commands given `cfg_file`."""
        import bqaa_agy  # noqa: PLC0415

        tfile = self.root / "suggest.jsonl"
        tfile.write_text("", encoding="utf-8")
        common = ["--workspace", str(ws), "--config", str(cfg_file)]
        no_writes = mock.patch.object(
            bqaa_agy, "_write_json_atomic", side_effect=PermissionError(errno.EACCES, "no")
        )
        off = {"defaults": {"dataset": "ds"}}
        on = {"defaults": {"enabled": True, "dataset": "ds"}}
        messages = {}
        for label, doc, argv, patch in (
            ("disable", on, ["disable"], None),
            ("disable --local", off, ["disable", "--local"], no_writes),
            ("import refusal", off, ["import", str(tfile)], contextlib.nullcontext()),
            ("import destination", on, ["import", str(tfile)], contextlib.nullcontext()),
            ("enable --local", off, ["enable", "--local"], contextlib.nullcontext()),
            (
                "enable --local refusal", off, ["enable", "--local", "--gcp-project", "demo-gcp"],
                contextlib.nullcontext(),
            ),
        ):
            cfg_file.write_text(json.dumps(doc), encoding="utf-8")
            for flags in ([], ["--json"]):
                with patch or self._no_global_save():
                    rc, out, err = self._main_in_process([*argv, *common, *flags])
                self.assertEqual(rc, 0 if label == "enable --local" else 1, out + err)
                if flags:
                    payload = json.loads(out)
                    text = payload.get("error") or "\n".join(payload["notices"])
                else:
                    text = out + err
                messages[" ".join([label, *flags])] = text
            shutil.rmtree(ws / ".agents", ignore_errors=True)
        return messages

    def test_suggested_commands_name_a_path_exactly_or_are_not_given(self) -> None:
        """No suggested command names another workspace or config file.

        A path with a character that is not shown, or may not be copied, or with a
        secret, is not put in a command: a changed one would act on another
        directory and still exit 0. A path that the command does not print otherwise
        is not named at all: it may hold a secret that redaction does not know.
        """
        if os.name == "nt":
            self.skipTest("POSIX shell quoting, and names Windows does not allow")
        exact = (
            "plain", "two  spaces", "it's", 'a"b', "$HOME `id` $(id)", "a\\b", "x;y&z|w",
            "*?[a]", "#x !y", "caf\u00e9", "\u65e5\u672c", "\U0001f600", "~x", "-x", "100%",
        )
        changed = (
            "work-\U0001f469\u200d\U0001f4bb", "a\u200bb", "a\u202eb", "\u2764\ufe0f", "a\u00adb",
            "a\ufeffb", "a\u034fb", "a\u3164b", "bell\x07", "line\nbreak", "tab\tx", "a\x1b[0mb",
            "a\u2028b", "a\u0085b", "a\u00a0b", "a\u3000b", "a\ue000b",
            "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
        )
        # What each message names in its command.
        named = {
            "disable": (),
            "disable --local": (),
            "import refusal": (),
            "import destination": ("workspace",),
            "enable --local": ("workspace",),
            "enable --local refusal": ("workspace",),
        }
        # Shown exactly in a command of its own, but not in every message.
        either = ("Cookie: ", "Authorization: Bearer x", "password= y")
        plain_cfg = self.root / "plain-cfg" / "bqaa.json"
        plain_cfg.parent.mkdir()
        plain_ws = self.root / "work" / "plain-ws"
        for name in (*exact, *changed, *either):
            for where in ("workspace", "config"):
                odd = self.root / "work" / where / name
                ws, cfg_file = (odd, plain_cfg) if where == "workspace" else (plain_ws, odd / "g.json")
                ws.mkdir(parents=True, exist_ok=True)
                cfg_file.parent.mkdir(parents=True, exist_ok=True)
                for label, text in self._messages_that_suggest_commands(ws, cfg_file).items():
                    with self.subTest(name=ascii(name), where=where, message=label):
                        shows = named[label.replace(" --json", "")]
                        commands = re.findall(r"bqaa_agy\.py (.*)", text)
                        if where not in shows:
                            self.assertNotIn(str(odd), text)
                        if name in changed and where in shows:
                            self.assertEqual(commands, [])
                            self.assertIn("No command to copy is given", text)
                            continue
                        if name in exact or where not in shows:
                            self.assertEqual(len(commands), 1, text)
                        for command in commands:
                            words = shlex.split(re.sub(r"<(\w+)>", r"{\1}", command))
                            for flag, path in (("workspace", ws), ("config", cfg_file)):
                                self.assertEqual(
                                    words[words.index(f"--{flag}") + 1],
                                    str(path) if flag in shows else f"{{{flag}}}",
                                )

    def test_the_fallback_disable_suggests_turns_off_the_same_workspace(self) -> None:
        """What `disable` suggests when it cannot save never misses the workspace."""
        if os.name == "nt":
            self.skipTest("POSIX shell quoting")
        real = self.root / "real-global.json"
        link = self.root / "linked-global.json"
        self._symlink_or_skip(real, link)
        for name in ("it's  here \U0001f600", "work-\U0001f469\u200d\U0001f4bb"):
            ws = self.root / "work" / name
            ws.mkdir(parents=True)
            real.write_text(
                json.dumps({"projects": {str(ws): {"enabled": True, "gcp_project": "demo-gcp"}}}),
                encoding="utf-8",
            )
            around = sorted(p.name for p in ws.parent.iterdir())
            argv = ["disable", "--workspace", str(ws), "--config", str(link)]
            with self.subTest(name=ascii(name)):
                with self._no_global_save():
                    rc, out, err = self._main_in_process(argv)
                self.assertEqual(rc, 1, out + err)
                self.assertTrue(link.is_symlink())
                # It has placeholders, so it cannot name another one by mistake.
                (command,) = [ln for ln in err.splitlines() if ln.startswith("  bqaa_agy.py ")]
                self.assertEqual(
                    command,
                    "  bqaa_agy.py disable --local --workspace <workspace> --config <config>",
                )
                command = command.replace("<workspace>", shlex.quote(str(ws)))
                command = command.replace("<config>", shlex.quote(str(link)))
                rc, out, err = self._main_in_process(shlex.split(command)[1:])
                self.assertEqual(rc, 0, out + err)
                saved = json.loads((ws / ".agents" / "bqaa.json").read_text(encoding="utf-8"))
                self.assertIs(saved["enabled"], False)
                self.assertEqual(sorted(p.name for p in ws.parent.iterdir()), around)

    def test_no_command_is_suggested_for_a_path_the_output_or_shell_changes(self) -> None:
        """A path the terminal cannot print, or cmd.exe or PowerShell expands, gets none."""
        import bqaa_agy  # noqa: PLC0415

        with mock.patch.object(sys, "stderr", mock.Mock(encoding="ascii")):
            self.assertIsNone(bqaa_agy._command_target(Path("/w/caf\u00e9"), None))
            self.assertIsNotNone(bqaa_agy._command_target(Path("/w/cafe"), None))
        self.assertIsNone(bqaa_agy._command_target(Path("/w/a\udcffb"), None))
        with mock.patch.object(bqaa_agy, "_IS_WINDOWS", True):
            for name in ("%USERNAME%", "$HOME", "a`b", "a\u201db"):
                with self.subTest(name=ascii(name)):
                    self.assertIsNone(bqaa_agy._command_target(Path("/w") / name, None))
                    # The config file is never named, so its name does not matter.
                    self.assertEqual(
                        bqaa_agy._command_target(Path("/w"), f"/c/{name}").split(" --config ")[1],
                        "<config>",
                    )
            self.assertIsNotNone(bqaa_agy._command_target(Path("/w/a & b"), "given"))

    def test_suggested_commands_are_shown_whole_however_long(self) -> None:
        """A suggested command keeps every space and its --config past the line cap."""
        gap = "_" if os.name == "nt" else "  "
        custom = self.root / f"long{gap}cfg" / "bqaa.json"
        custom.parent.mkdir(parents=True)
        # Longer than the cap on other error lines, except where paths stay short.
        depth = 1 if os.name == "nt" else 3
        ws = self.root.joinpath("work", *(f"long{gap}ws{n}" + "w" * 180 for n in range(depth)))
        ws.mkdir(parents=True)
        tfile = self._write_transcript(
            "conv-long-hints", self._sample_transcript_lines(), trailing_newline=True
        )

        def quoted(path: Path) -> str:
            return str(path) if os.name == "nt" else shlex.quote(str(path))

        want = (
            f"  bqaa_agy.py enable --workspace {quoted(ws)} --config <config> "
            "--gcp-project <project> --dataset <dataset>"
        )
        if os.name != "nt":
            self.assertGreater(len(want), 500)
        custom.write_text(
            json.dumps({"defaults": {"enabled": True, "dataset": "ds"}}), encoding="utf-8"
        )
        argv = ["import", str(tfile), "--workspace", str(ws), "--config", str(custom)]
        for flags in (["--json"], []):
            with self.subTest(flags=flags):
                rc, out, err = self._main_in_process([*argv, *flags])
                self.assertEqual(rc, 1, out + err)
                text = json.loads(out)["error"] if flags else err
                shown = [ln for ln in text.splitlines() if ln.startswith("  bqaa_agy.py ")]
                self.assertEqual(shown, [want])
        self.assertEqual(self._spool_files(self.spool_dir), [])

    def test_suggested_command_lines_are_redacted_but_never_cut(self) -> None:
        """An error keeps a suggested command whole and spaced as it was.

        Secrets and terminal control characters are taken out of it. One the
        message was cut inside is left out instead.
        """
        import bqaa_agy  # noqa: PLC0415

        secret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        line = f"  bqaa_agy.py disable --workspace '/w  x/{secret}/y' --config '/c  d/bqaa.json'"
        first, shown = bqaa_agy._redact_error_lines(ValueError(f"Refusing:\n{line}"))
        self.assertEqual(first, "Refusing:")
        self.assertNotIn(secret, shown)
        self.assertTrue(shown.startswith("  bqaa_agy.py disable --workspace '/w  "), shown)
        self.assertTrue(shown.endswith(" --config '/c  d/bqaa.json'"), shown)
        # Far longer than the cap on other lines, and still shown whole.
        long_line = "  bqaa_agy.py disable --workspace '/w" + "/seg  x" * 800 + "'"
        self.assertEqual(
            bqaa_agy._redact_error_lines(ValueError(f"first\n{long_line}")),
            ["first", long_line],
        )
        cut_line = "  bqaa_agy.py disable --workspace '/w/" + "y" * 70_000 + "'"
        self.assertEqual(
            bqaa_agy._redact_error_lines(ValueError(f"first\n{cut_line}")),
            ["first", "  (a suggested command was cut off here)"],
        )

        # Each word is kept only if redacting the line and the whole message keep it.
        def redact(text: str, max_chars: int = 0) -> str:
            del max_chars
            return " ".join(text.replace("hunter2", "[REDACTED]").split())

        spaced = "  bqaa_agy.py disable --workspace '/a  hunter2/b'  --config 'c  d'"
        self.assertEqual(
            bqaa_agy._redact_command_line(spaced, redact(spaced), redact),
            "  bqaa_agy.py disable --workspace '/a  [REDACTED]  --config 'c  d'",
        )
        hidden = "[REDACTED]"
        self.assertEqual(
            bqaa_agy._redact_command_line(spaced, "bqaa_agy.py disable --workspace", redact),
            f"  bqaa_agy.py disable --workspace {hidden}  {hidden}  {hidden} {hidden}  {hidden}",
        )
        # Terminal control characters are taken out before the words are compared,
        # so a word that holds one is shown cleaned, not hidden.
        raw = "  bqaa_agy.py disable --workspace '/w\x1b[2J  x\x07y'"
        self.assertEqual(
            bqaa_agy._redact_error_lines(ValueError(f"first\x1b[31m  line\n{raw}")),
            ["first line", "  bqaa_agy.py disable --workspace '/w  x y'"],
        )
        self.assertEqual(
            bqaa_agy._sanitize_message_lines(f"first\x1b[31m  line\n{raw}"),
            "first line\n  bqaa_agy.py disable --workspace '/w  x y'",
        )

    def test_error_lines_never_show_a_secret_split_by_a_hidden_character(self) -> None:
        """A character that does not show never splits a secret past redaction.

        Invisible and bidi characters are taken out before redaction, so neither
        half of a token split by one is shown, nor is the character. A token split
        by a control character is masked as well when sanitize.py is missing, in a
        suggested command too.
        """
        import bqaa_agy  # noqa: PLC0415

        head, tail = "ghp_A1b2C3d4E5f6G7", "h8I9j0K1l2M3n4O5p6Q7r8"

        def check(mark: str) -> None:
            lines = bqaa_agy._redact_error_lines(ValueError(f"tok {head}{mark}{tail} end"))
            shown = "\n".join(lines)
            self.assertNotIn(head, shown)
            self.assertNotIn(tail, shown)
            self.assertNotIn(mark, shown)
            self.assertIn("[REDACTED", shown)
            self.assertEqual((lines[0].split()[0], lines[-1].split()[-1]), ("tok", "end"))

        for mark in ("\u200b", "\u2060", "\ufeff", "\u202e", "\x07", "\x1b[0m"):
            with self.subTest(mark=repr(mark)):
                check(mark)
        with self.subTest(case="path"):
            line = "  bqaa_agy.py disable --workspace '/w/\u202ecba  x\u200by'"
            self.assertEqual(
                bqaa_agy._redact_error_lines(ValueError(f"first\n{line}")),
                ["first", "  bqaa_agy.py disable --workspace '/w/cba  xy'"],
            )
        orig_import = bqaa_agy._bq_rest._import_sibling
        with mock.patch.object(bqaa_agy, "_sanitize", None), mock.patch.object(
            bqaa_agy._bq_rest,
            "_import_sibling",
            side_effect=lambda n: None if n == "sanitize" else orig_import(n),
        ):
            for mark in ("\x07", "\u200b"):
                with self.subTest(mark=repr(mark), sanitize="missing"):
                    check(mark)
            with self.subTest(case="command", sanitize="missing"):
                line = f"  bqaa_agy.py disable --workspace '/w/{head}\x07{tail}'"
                shown = "\n".join(bqaa_agy._redact_error_lines(ValueError(f"first\n{line}")))
                self.assertNotIn(head, shown)
                self.assertNotIn(tail, shown)
                self.assertIn("  bqaa_agy.py disable --workspace [REDACTED", shown)

    def test_a_message_cut_without_sanitize_never_shows_part_of_a_secret(self) -> None:
        """Without sanitize.py, the word a long message is cut inside is left out.

        A message is cut to a bounded length before it is redacted, and redaction
        cannot recognize what is left of a secret the cut splits. So that word is
        left out, even where a hidden character splits it before the cut, and
        "..." marks the cut.
        """
        import bqaa_agy  # noqa: PLC0415

        def padded(unit: str, size: int) -> str:
            """`unit` repeated to `size` characters, ending in a space."""
            return unit * (size // len(unit)) + " " * (size % len(unit))

        limit = bqaa_agy._ERROR_SCAN_MAX_CHARS
        head, tail = "ghp_A1b2C3", "d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        # 19 long lines, then a short last line the message is cut inside.
        long_lines = ("y" * 3447 + "\n") * 19
        orig_import = bqaa_agy._bq_rest._import_sibling
        with mock.patch.object(bqaa_agy, "_sanitize", None), mock.patch.object(
            bqaa_agy._bq_rest,
            "_import_sibling",
            side_effect=lambda n: None if n == "sanitize" else orig_import(n),
        ):
            for sep in ("", "\r", "\u2028", "\x07"):
                token = f"{head}{sep}{tail}"
                # The cut falls four characters into the tail, past any separator.
                before_cut = len(head) + len(sep) + 4
                filler = padded("x ", limit - before_cut)
                short = padded("z ", limit - before_cut - len(long_lines))
                with self.subTest(sep=repr(sep), case="display line"):
                    shown = bqaa_agy._redact_display_line(filler + token)
                    self.assertNotIn(head, shown)
                    self.assertNotIn(tail[:4], shown)
                    self.assertTrue(shown.startswith("x x x"), shown[:40])
                    self.assertTrue(shown.endswith("..."), shown[-40:])
                with self.subTest(sep=repr(sep), case="error lines"):
                    lines = bqaa_agy._redact_error_lines(ValueError(long_lines + short + token))
                    shown = "\n".join(lines)
                    self.assertNotIn(head, shown)
                    self.assertNotIn(tail[:4], shown)
                    self.assertTrue(lines[19].startswith("z z z"), lines[19:])
                    self.assertTrue(shown.endswith("..."), shown[-40:])

    def test_error_with_a_control_character_in_a_path_suggests_a_placeholder(self) -> None:
        """A path that holds a control character is shown, but not in a command.

        The character is shown as a space, in the JSON error as on stderr, so a
        command with the path in it, once copied, would name another file.
        """
        if os.name == "nt":
            self.skipTest("Windows file names cannot hold control characters")
        ws = self.root / "work" / "bell\x07ws"
        bad = ws / ".agents" / "bqaa.json"
        bad.mkdir(parents=True)
        cfg = self.root / "bell\x07global.json"
        argv = ["disable", "--local", "--workspace", str(ws), "--config", str(cfg)]
        for flags in (["--json"], []):
            with self.subTest(flags=flags):
                rc, out, err = self._main_in_process([*argv, *flags])
                self.assertEqual(rc, 1, out + err)
                text = json.loads(out)["error"] if flags else err
                self.assertIn(str(bad).replace("\x07", " "), text)
                commands = [ln for ln in text.splitlines() if "bqaa_agy.py" in ln]
                self.assertEqual(
                    commands,
                    ["  bqaa_agy.py disable --workspace <workspace> --config <config>"],
                )
                self.assertIn("BQAA_TRACE_ENABLED=false", text)
                self.assertNotIn("[REDACTED", text)
                self.assertNotIn("\x07", text)
        self.assertEqual(list(bad.iterdir()), [])

    def test_the_json_error_reads_as_the_error_on_stderr(self) -> None:
        """--json reports an error as stderr shows it: redacted, then made safe.

        A suggested command keeps its spacing with its control characters shown
        as spaces, and a message cut inside one reads the same either way.
        """
        import bqaa_agy  # noqa: PLC0415

        def shown_for(message: str) -> str:
            """The error main() prints for `message`, checked to match under --json."""
            error = ValueError(message)
            with mock.patch.object(bqaa_agy, "_cmd_status", side_effect=error):
                rc, out, err = self._main_in_process(["status"])
                rc_json, out_json, err_json = self._main_in_process(["status", "--json"])
            self.assertEqual((rc, out), (1, ""), err)
            self.assertEqual((rc_json, err_json), (1, ""), out_json)
            self.assertTrue(err.startswith("error: ") and err.endswith("\n"), err)
            shown = err[len("error: "):-1]
            self.assertEqual(json.loads(out_json)["error"], shown)
            self.assertNotRegex(shown, r"[\x00-\x09\x0b-\x1f\x7f-\x9f]")
            return shown

        raw = "  bqaa_agy.py disable --workspace '/w\x1b[2J  x\x07y'"
        with self.subTest(case="control characters"):
            self.assertEqual(
                shown_for(f"first\x1b[31m  line\n{raw}"),
                "first line\n  bqaa_agy.py disable --workspace '/w  x y'",
            )
        cut_line = "  bqaa_agy.py disable --workspace '/w/" + "y" * 70_000 + "'"
        with self.subTest(case="cut command"):
            shown = shown_for(f"first\n{cut_line}")
            self.assertEqual(shown.splitlines()[0], "first")
            self.assertIn("(a suggested command was cut off here)", shown)
            self.assertNotIn("y" * 100, shown)

    def test_a_secret_split_past_the_last_line_shown_is_never_shown(self) -> None:
        """A secret split across the last line an error shows is hidden all the same.

        A carriage return or a Unicode line or paragraph separator splits lines,
        so it can split a secret between the last line shown and a line past it.
        The whole message is read for secrets, so no part of one is shown, on
        stderr or in the JSON error, and the lines before it are kept. That holds
        too for a secret a hidden character glues to the word before it in a
        suggested command.
        """
        import bqaa_agy  # noqa: PLC0415

        def shown_for(message: str) -> str:
            """The error main() prints for `message`, checked to match under --json."""
            error = ValueError(message)
            with mock.patch.object(bqaa_agy, "_cmd_status", side_effect=error):
                rc, out, err = self._main_in_process(["status"])
                rc_json, out_json, err_json = self._main_in_process(["status", "--json"])
            self.assertEqual((rc, out), (1, ""), err)
            self.assertEqual((rc_json, err_json), (1, ""), out_json)
            shown = err[len("error: "):-1]
            self.assertEqual(json.loads(out_json)["error"], shown)
            return shown

        key = "AIza" + "A" * 34
        head, tail = "ghp_A1b2C3d4E5f6G7", "h8I9j0K1l2M3n4O5p6Q7r8"
        for sep in ("\r", "\u2028", "\u2029"):
            with self.subTest(sep=repr(sep), case="last line shown"):
                shown = shown_for(("step\r" * 19) + key + sep + "B")
                self.assertNotIn(key, shown)
                self.assertEqual(shown.splitlines()[:19], ["step"] * 19)
                self.assertIn("[REDACTED", shown.splitlines()[19])
            with self.subTest(sep=repr(sep), case="after a word"):
                # The secret starts on a line of its own after another word.
                lines = bqaa_agy._redact_error_lines(ValueError(f"tok{sep}{head}{sep}{tail} end"))
                shown = "\n".join(lines)
                self.assertNotIn(head, shown)
                self.assertNotIn(tail, shown)
                self.assertEqual((lines[0], lines[-1].split()[-1]), ("tok", "end"))
            with self.subTest(sep=repr(sep), case="command"):
                line = f"  bqaa_agy.py disable --workspace '/w/tok\x07{head}{sep}{tail}'"
                lines = bqaa_agy._redact_error_lines(ValueError(f"first\n{line}"))
                shown = "\n".join(lines)
                self.assertNotIn(head, shown)
                self.assertNotIn(tail, shown)
                self.assertEqual(lines[0], "first")
                self.assertIn("  bqaa_agy.py disable --workspace '/w/tok [REDACTED", shown)

    def test_suggested_commands_quote_windows_shell_characters(self) -> None:
        """Under Windows rules an argument with a cmd.exe special character is quoted."""
        import bqaa_agy  # noqa: PLC0415

        cases = {
            "C:\\Users\\Alice&Bob\\bqaa.json": '"C:\\Users\\Alice&Bob\\bqaa.json"',
            "C:\\plain\\path": "C:\\plain\\path",
            "C:\\a b\\": '"C:\\a b\\\\"',
            "": '""',
            'a"b': '"a\\"b"',
            'x\\"y z': '"x\\\\\\"y z"',
        }
        for special in "&|<>^%!(),;=":
            cases[f"a{special}b"] = f'"a{special}b"'
        with mock.patch.object(bqaa_agy, "_IS_WINDOWS", True):
            for raw, want in cases.items():
                with self.subTest(raw=raw):
                    self.assertEqual(bqaa_agy._shell_arg(raw), want)
                    if raw and any(ch.isspace() for ch in raw):
                        # The same escaping as the standard library's, where it quotes.
                        self.assertEqual(want, subprocess.list2cmdline([raw]))
        if os.name != "nt":
            for raw in cases:
                with self.subTest(raw=raw, rules="posix"):
                    self.assertEqual(bqaa_agy._shell_arg(raw), shlex.quote(raw))

    def test_enable_disable_and_init_leave_a_config_with_a_json_typo_untouched(self) -> None:
        """One trailing comma never costs the opt-outs and limits in the file."""
        ws = str(self.workspace)
        typo = (
            b'{"defaults":{"gcp_project":"my-proj","privacy_mode":"metadata_only",'
            b'"dry_run":true},"projects":{"/work/private":{"enabled":false},}}'
        )
        commands: tuple[list[str], ...] = (
            ["enable", "--gcp-project", "my-proj"],
            ["enable", "--global", "--gcp-project", "my-proj"],
            ["disable"],
            ["disable", "--global"],
            [
                "init", "--non-interactive", "--project", "my-proj", "--dataset", "ds",
                "--skip-doctor", "--skip-smoke",
            ],
        )
        for command in commands:
            with self.subTest(command=command):
                self._reset_config_dir()
                self.config_path.write_bytes(typo)
                proc = self._run_cli(
                    [*command, "--workspace", ws, "--config", str(self.config_path)]
                )
                self.assertEqual((proc.returncode, proc.stdout), (1, ""), proc.stderr)
                self.assertIn(str(self.config_path), proc.stderr)
                self.assertIn("invalid JSON", proc.stderr)
                self.assertNotIn("Traceback", proc.stderr)
                self.assertEqual(self.config_path.read_bytes(), typo)
                self.assertEqual(os.listdir(self.config_path.parent), ["bqaa.json"])

    def test_enable_and_disable_refuse_a_global_config_that_cannot_be_read(self) -> None:
        """Neither saves over one that the hooks ignore: it may hold opt-outs or limits.

        The file, link, or directory stays as it was. The error names it, and that of
        `disable` says how to stop tracing meanwhile.
        """
        ws = str(self.workspace)
        commands: dict[str, list[str]] = {
            "enable_project": [
                "enable", "--workspace", ws, "--gcp-project", "demo-gcp", "--dataset", "ds"
            ],
            "enable_global": [
                "enable", "--global", "--gcp-project", "demo-gcp", "--dataset", "ds"
            ],
            "disable_project": ["disable", "--workspace", ws],
            "disable_global": ["disable", "--global"],
        }
        project_scope = ("enable_project", "disable_project")
        valid = b'{"projects": {"/elsewhere": {"enabled": true}}}'
        missing = self.root / "missing.json"

        def content(data: bytes) -> Any:
            return lambda path: path.write_bytes(data)

        def unreadable(path: Path) -> None:
            path.write_bytes(valid)
            path.chmod(0)

        # How to make each, and why the error says that it cannot be read.
        variants: dict[str, tuple[Any, str]] = {
            "malformed": (content(valid[:-1] + b",}"), "invalid JSON"),
            "bom": (content(b"\xef\xbb\xbf" + valid), "invalid JSON"),
            "invalid_utf8": (
                content(b'{"projects": {"/caf\xe9": {"enabled": true}}}'), "UnicodeDecodeError"
            ),
            "empty": (content(b""), "invalid JSON"),
            "oversized": (content(b'{"pad": "' + b"x" * 1_048_576 + b'"}'), "oversized"),
            "too_deep": (
                content(b'{"pad": ' + b"[" * 200_000 + b"]" * 200_000 + b"}"), "invalid JSON"
            ),
            "non_object": (content(b'[{"projects": {}}]'), "non-object JSON"),
            "dangling_symlink": (
                lambda path: self._symlink_or_skip(missing, path), "broken symlink"
            ),
            # Windows cannot open a directory at all.
            "directory": (Path.mkdir, "" if os.name == "nt" else "non-regular"),
        }
        if hasattr(os, "mkfifo"):
            variants["fifo"] = (os.mkfifo, "non-regular")
        if os.name == "posix" and os.geteuid() != 0:
            variants["unreadable"] = (unreadable, "Permission denied")
        for label, (make, reason) in variants.items():
            for name, argv in commands.items():
                for fallback in (False, True):
                    with self.subTest(variant=label, command=name, standalone=fallback):
                        self._reset_config_dir()
                        make(self.config_path)
                        before = os.lstat(self.config_path)
                        regular = stat.S_ISREG(before.st_mode) and label != "unreadable"
                        raw = self.config_path.read_bytes() if regular else None
                        with self._resolver(fallback):
                            rc, out, err = self._main_in_process(
                                [*argv, "--config", str(self.config_path), "--json"]
                            )
                        self.assertEqual(rc, 1, out + err)
                        message = json.loads(out)["error"]
                        self.assertIn(str(self.config_path), message)
                        self.assertIn(reason, message)
                        self.assertIn("Nothing was changed.", message)
                        self.assertEqual(
                            "BQAA_TRACE_ENABLED=false" in message, name.startswith("disable")
                        )
                        self.assertEqual(
                            "disable --local --workspace <workspace> --config <config>" in message,
                            name == "disable_project",
                        )
                        after = os.lstat(self.config_path)
                        for field in ("st_ino", "st_mode", "st_size", "st_mtime_ns"):
                            self.assertEqual(getattr(after, field), getattr(before, field), field)
                        if regular:
                            self.assertEqual(self.config_path.read_bytes(), raw)
                        self.assertEqual(os.listdir(self.config_path.parent), ["bqaa.json"])
        self.assertFalse(missing.exists())
        self._reset_config_dir()

        # A missing file (and missing parent directories) still starts a new config,
        # a malformed section neither command changes is kept as it was, and one that
        # the command changes is replaced in place, as the hooks ignore it.
        fresh = self.root / "fresh" / "config" / "bqaa.json"
        rc, out, err = self._main_in_process(
            [*commands["enable_project"], "--config", str(fresh), "--json"]
        )
        self.assertEqual(rc, 0, out + err)
        self.assertTrue(json.loads(fresh.read_text(encoding="utf-8"))["projects"][ws]["enabled"])
        kept: tuple[tuple[str, dict[str, Any], str, Any], ...] = (
            ("enable_project", {"defaults": "on"}, "defaults", "on"),
            ("disable_project", {"defaults": ["x"]}, "defaults", ["x"]),
            ("enable_global", {"projects": ["/elsewhere"]}, "projects", ["/elsewhere"]),
            ("disable_global", {"projects": 7}, "projects", 7),
        )
        for name, doc, key, value in kept:
            with self.subTest(kept=name):
                self.config_path.write_text(json.dumps(doc), encoding="utf-8")
                rc, out, err = self._main_in_process(
                    [*commands[name], "--config", str(self.config_path), "--json"]
                )
                self.assertEqual(rc, 0, out + err)
                saved = json.loads(self.config_path.read_text(encoding="utf-8"))
                self.assertEqual(saved[key], value)
                if name in project_scope:
                    self.assertEqual(saved["projects"][ws]["enabled"], name.startswith("enable"))
                else:
                    self.assertEqual(saved["defaults"]["enabled"], name.startswith("enable"))
        for name in commands:
            section, other = "projects", "defaults"
            if name not in project_scope:
                section, other = other, section
            for value in (None, ["/elsewhere"], "on", 7):
                with self.subTest(replaced_section=name, value=value):
                    kept_rules = {"/elsewhere": {"enabled": False}}
                    self.config_path.write_text(
                        json.dumps({section: value, other: kept_rules}), encoding="utf-8"
                    )
                    rc, out, err = self._main_in_process(
                        [*commands[name], "--config", str(self.config_path), "--json"]
                    )
                    self.assertEqual((rc, err), (0, ""), out)
                    self.assertEqual(json.loads(out)["notices"], [])
                    saved = json.loads(self.config_path.read_text(encoding="utf-8"))
                    entry = saved[section][ws] if name in project_scope else saved[section]
                    self.assertIs(entry["enabled"], name.startswith("enable"))
                    self.assertEqual(saved[other], kept_rules)
                    self.assertEqual(os.listdir(self.config_path.parent), ["bqaa.json"])

    def test_a_config_found_only_once_a_missing_folder_is_made_is_read_first(self) -> None:
        """`missing/../bqaa.json` leads to no file until a save creates `missing`.

        It then leads to the bqaa.json beside it, so an edit starts from that file,
        or is refused when it cannot be read.
        """
        ws = str(self.workspace)
        commands = (
            ["enable", "--workspace", ws, "--gcp-project", "demo-gcp"],
            ["enable", "--global", "--gcp-project", "demo-gcp"],
            ["disable", "--workspace", ws],
            ["disable", "--global"],
        )
        folder = self.config_path.parent
        given = str(folder / "missing" / ".." / "bqaa.json")
        limits = {"privacy_mode": "metadata_only", "dry_run": True}
        private = {"/work/private": {"enabled": False}}
        valid = json.dumps({"defaults": limits, "projects": private}).encode("utf-8")
        malformed = valid[:-1] + b",}"
        elsewhere = self.root / "not-mounted.json"
        for argv in commands:
            for flags, env in ((["--config", given], {}), ([], {"BQAA_CONFIG_PATH": given})):
                for fallback in (False, True):

                    def run() -> tuple[int, str, str]:
                        with self._resolver(fallback):
                            return self._main_in_process([*argv, *flags, "--json"], extra_env=env)

                    where = {"command": argv, "env": bool(env), "standalone": fallback}
                    with self.subTest(file="malformed", **where):
                        self._reset_config_dir()
                        self.config_path.write_bytes(malformed)
                        rc, out, err = run()
                        self.assertEqual(rc, 1, out + err)
                        message = json.loads(out)["error"]
                        self.assertIn("invalid JSON", message)
                        self.assertIn("Nothing was changed.", message)
                        if os.name != "nt":
                            # The file to fix, as the path given leads to none yet. Windows
                            # drops `missing/..` itself and opens the file right away.
                            real = os.path.join(os.path.realpath(folder), "bqaa.json")
                            self.assertIn(f"global config {real}:", message)
                        self.assertEqual(self.config_path.read_bytes(), malformed)
                        self.assertEqual(os.listdir(folder), ["bqaa.json"])
                    with self.subTest(file="valid", **where):
                        self._reset_config_dir()
                        self.config_path.write_bytes(valid)
                        rc, out, err = run()
                        self.assertEqual((rc, err), (0, ""), out)
                        saved = json.loads(self.config_path.read_text(encoding="utf-8"))
                        self.assertLessEqual(limits.items(), saved["defaults"].items())
                        self.assertLessEqual(private.items(), saved["projects"].items())
                    with self.subTest(file="none", **where):
                        self._reset_config_dir()
                        rc, out, err = run()
                        self.assertEqual((rc, err), (0, ""), out)
                        saved = json.loads(self.config_path.read_text(encoding="utf-8"))
                        entry = saved["defaults"] if "--global" in argv else saved["projects"][ws]
                        self.assertIs(entry["enabled"], argv[0] == "enable")
                    with self.subTest(file="link to nothing", **where):
                        self._reset_config_dir()
                        self._symlink_or_skip(elsewhere, self.config_path)
                        rc, out, err = run()
                        self.assertEqual(rc, 1, out + err)
                        self.assertIn("broken symlink", json.loads(out)["error"])
                        self.assertTrue(self.config_path.is_symlink())
                        self.assertEqual(os.listdir(folder), ["bqaa.json"])

    def test_config_edits_keep_numbers_json_cannot_represent(self) -> None:
        """A config holding NaN, an infinity, or 1e999 can be edited, as the hooks read it.

        Refusing it would leave tracing on after a `disable`. The number, and what
        else the file holds, is kept, and either config writer saves such a file.
        """
        import bqaa_agy  # noqa: PLC0415
        import config  # noqa: PLC0415

        ws = str(self.workspace)
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        global_commands: dict[str, list[str]] = {
            "enable_project": [
                "enable", "--workspace", ws, "--gcp-project", "demo-gcp", "--dataset", "ds"
            ],
            "enable_global": ["enable", "--global", "--gcp-project", "demo-gcp"],
            "disable_project": ["disable", "--workspace", ws],
            "disable_global": ["disable", "--global"],
        }
        local_commands: dict[str, list[str]] = {
            "enable_local": ["enable", "--local", "--dry-run"],
            "disable_local": ["disable", "--local"],
        }
        unused_config = self.root / "unused" / "bqaa.json"
        for literal in ("NaN", "Infinity", "-Infinity", "1e999", "-1e999"):
            number = repr(float(literal))
            other = '{"/elsewhere": {"enabled": false, "http_timeout_s": %s}}' % literal
            for name, argv in global_commands.items():
                for fallback in (False, True):
                    with self.subTest(literal=literal, command=name, fallback=fallback):
                        self.config_path.write_text('{"projects": %s}' % other, encoding="utf-8")
                        with self._resolver(fallback):
                            rc, out, err = self._main_in_process(
                                [*argv, "--config", str(self.config_path), "--json"]
                            )
                        self.assertEqual(rc, 0, out + err)
                        self.assertEqual(json.loads(out)["notices"], [])
                        saved = json.loads(self.config_path.read_text(encoding="utf-8"))
                        kept = saved["projects"]["/elsewhere"]
                        self.assertIs(kept["enabled"], False)
                        self.assertEqual(repr(kept["http_timeout_s"]), number)
                        edited = saved["projects"][ws] if "project" in name else saved["defaults"]
                        self.assertIs(edited["enabled"], name.startswith("enable"))
                        self.assertEqual(os.listdir(self.config_path.parent), ["bqaa.json"])
            for name, argv in local_commands.items():
                with self.subTest(literal=literal, command=name):
                    local_ws = self.root / "local" / f"{name}-{literal}"
                    (local_ws / ".agents").mkdir(parents=True)
                    target = local_ws / ".agents" / "bqaa.json"
                    target.write_text('{"other": %s}' % literal, encoding="utf-8")
                    rc, out, err = self._main_in_process([
                        *argv,
                        "--workspace",
                        str(local_ws),
                        "--config",
                        str(unused_config),
                        "--json",
                    ])
                    self.assertEqual(rc, 0, out + err)
                    saved = json.loads(target.read_text(encoding="utf-8"))
                    self.assertEqual(repr(saved["other"]), number)
                    key, value = ("dry_run", True) if "enable_" in name else ("enabled", False)
                    self.assertIs(saved[key], value)
                    self.assertEqual(os.listdir(target.parent), ["bqaa.json"])
        self.assertFalse(unused_config.parent.exists())
        for value in (float("nan"), float("inf"), float("-inf")):
            doc = {"version": 1, "defaults": {"http_timeout_s": value}, "projects": {}}
            writers = (
                ("config", lambda path, d=doc: config.save_global_config(d, path)),
                ("standalone", lambda path, d=doc: bqaa_agy._write_json_atomic(path, d)),
            )
            for label, save in writers:
                with self.subTest(value=repr(value), writer=label):
                    path = self.root / "writers" / label / "bqaa.json"
                    save(path)
                    saved = json.loads(path.read_text(encoding="utf-8"))
                    self.assertEqual(repr(saved["defaults"]["http_timeout_s"]), repr(value))

    def test_a_global_config_that_an_edit_takes_over_the_size_cap_is_saved(self) -> None:
        """An edit is saved indented, also over 1 MiB, and turns tracing off then.

        The hooks ignore a config that large. Saving it in fewer bytes, or refusing the
        edit, would leave the file readable and tracing on, so neither is done. A note
        says that the file is ignored. With config.py, text that is not ASCII is saved
        as escapes, which take more bytes.
        """
        cap = 1_048_576
        ws = str(self.workspace)
        commands: dict[str, list[str]] = {
            "enable_project": [
                "enable", "--workspace", ws, "--gcp-project", "demo-gcp", "--dataset", "ds"
            ],
            "enable_global": ["enable", "--global", "--gcp-project", "demo-gcp"],
            "enable_metadata_only": [
                "enable", "--workspace", ws, "--privacy-mode", "metadata_only"
            ],
            "enable_dry_run": ["enable", "--workspace", ws, "--dry-run"],
            "disable_project": ["disable", "--workspace", ws],
            "disable_global": ["disable", "--global"],
        }
        rule = {"projects": {ws: self._TRACED}}
        docs: dict[str, dict[str, Any]] = {}
        for scope, base in (("defaults", {"defaults": self._TRACED}), ("rule", rule)):
            compact = {**base, "other": {f"k{i:06d}": "v" for i in range(54_000)}}
            docs[f"{scope} compact"] = compact
            room = cap - 8 - len(json.dumps({**base, "other": ""}, separators=(",", ":")))
            docs[f"{scope} near_cap"] = {**base, "other": "x" * room}
            docs[f"{scope} accents"] = {**base, "other": "\u00e9" * 400_000}
        for label, doc in docs.items():
            content = json.dumps(doc, separators=(",", ":"), ensure_ascii=False)
            self.assertLess(len(content.encode("utf-8")), cap)
            for name, argv in commands.items():
                # Both output modes for one layout, one for the slower ones.
                for as_json in (True, False) if "near_cap" in label else (True,):
                    with self.subTest(config=label, command=name, json=as_json):
                        self._reset_config_dir()
                        self.config_path.write_text(content, encoding="utf-8")
                        full = [*argv, "--config", str(self.config_path)]
                        rc, out, err = self._main_in_process([*full, "--json"] if as_json else full)
                        # The output can hold the whole config; keep it short.
                        self.assertEqual((rc, err), (0, ""), (out + err)[:2000])
                        self.assertEqual(os.listdir(self.config_path.parent), ["bqaa.json"])
                        raw = self.config_path.read_text(encoding="utf-8")
                        self.assertGreater(self.config_path.stat().st_size, cap)
                        saved = json.loads(raw)
                        self.assertEqual(raw, json.dumps(saved, indent=2) + "\n")
                        edited = saved["defaults"] if name.endswith("global") else (
                            saved["projects"][ws]
                        )
                        self.assertIs(edited["enabled"], name.startswith("enable"))
                        self.assertEqual(saved["other"], doc["other"])
                        notice = "over the 1048576-byte limit, so all of it is ignored"
                        self.assertIn(notice, out)
                        label_id = f"{label}-{name}-{as_json}".replace(" ", "-")
                        self.assertEqual(self._live_after(self.workspace, label_id), (0, False))
        # Exactly at the limit, the file is still read, and there is no note.
        self._reset_config_dir()
        for extra in (0, 1):
            for fallback in (False, True):
                with self.subTest(boundary=extra, standalone=fallback):
                    doc = {"version": 1, "defaults": self._TRACED, "other": "", "projects": {}}
                    doc["projects"] = {ws: {"enabled": False}}
                    text = json.dumps(doc, indent=2) + "\n"
                    if not fallback:
                        # config.py writes in text mode: "\r\n" on Windows.
                        text = text.replace("\n", os.linesep)
                    doc["other"] = "x" * (cap + extra - len(text))
                    self.config_path.write_text(
                        json.dumps({**doc, "projects": {}}), encoding="utf-8"
                    )
                    with self._resolver(fallback):
                        rc, out, err = self._main_in_process(
                            [*commands["disable_project"], "--config", str(self.config_path), "--json"]
                        )
                    self.assertEqual(rc, 0, (out + err)[:2000])
                    self.assertEqual(self.config_path.stat().st_size, cap + extra)
                    self.assertEqual(len(json.loads(out)["notices"]), extra)
                    saved = json.loads(self.config_path.read_text(encoding="utf-8"))
                    self.assertTrue(saved == doc, "the saved settings differ")

    def test_a_local_config_that_an_edit_takes_over_the_size_cap_is_saved(self) -> None:
        """`enable --local` and `disable --local` save a file over 1 MiB, indented.

        The hooks treat a workspace-local config that large as an opt-out. Saving it in
        fewer bytes, or refusing the edit, would leave tracing on, so neither is done,
        with and without directory-relative writes and config.py. A note says so.
        A refused `disable --local`, as when it cannot read the file, says how to stop
        tracing meanwhile.
        """
        import bqaa_agy  # noqa: PLC0415

        cap = 1_048_576
        self._seed_project_rules({}, defaults=self._TRACED)
        plain = {"agy_project": "local-app"}
        room = cap - 8 - len(json.dumps({**plain, "other": ""}, separators=(",", ":")))
        docs: dict[str, dict[str, Any]] = {
            "near_cap": {**plain, "other": "x" * room},
            "compact": {**plain, "other": {f"k{i:06d}": "v" for i in range(54_000)}},
        }
        docs["compact off"] = {"enabled": False, **docs["compact"]}
        commands: dict[str, list[str]] = {
            "enable": ["enable", "--local"],
            "enable_dry_run": ["enable", "--local", "--dry-run"],
            "enable_metadata_only": ["enable", "--local", "--privacy-mode", "metadata_only"],
            "disable": ["disable", "--local"],
        }
        edits: dict[str, dict[str, Any]] = {
            "enable": {}, "enable_dry_run": {"dry_run": True},
            "enable_metadata_only": {"privacy_mode": "metadata_only"}, "disable": {"enabled": False},
        }
        branches = (True, False) if bqaa_agy._CAN_CONFINE_TO_DIR_FD else (False,)
        for layout, doc in docs.items():
            content = json.dumps(doc, separators=(",", ":"))
            self.assertLess(len(content), cap)
            for confine in branches:
                for fallback in (False, True):
                    for name, argv in commands.items():
                        case = f"{layout}-{int(confine)}-{int(fallback)}-{name}".replace(" ", "-")
                        with self.subTest(case=case):
                            ws = self.root / "local" / case
                            target = ws / ".agents" / "bqaa.json"
                            target.parent.mkdir(parents=True)
                            target.write_text(content, encoding="utf-8")
                            with self._resolver(fallback), mock.patch.object(
                                bqaa_agy, "_CAN_CONFINE_TO_DIR_FD", confine
                            ):
                                rc, out, err = self._main_in_process([
                                    *argv, "--workspace", str(ws),
                                    "--config", str(self.config_path),
                                    # The JSON output redacts every key, which is slow here.
                                    *(["--json"] if layout == "near_cap" else []),
                                ])
                            self.assertEqual((rc, err), (0, ""), (out + err)[:2000])
                            self.assertEqual(os.listdir(target.parent), ["bqaa.json"])
                            raw = target.read_text(encoding="utf-8")
                            self.assertGreater(len(raw), cap)
                            saved = json.loads(raw)
                            self.assertEqual(raw, json.dumps(saved, indent=2, sort_keys=True) + "\n")
                            want = {**doc, **edits[name]}
                            if name != "disable":
                                want.pop("enabled", None)
                            self.assertEqual(saved, want)
                            self.assertIn("over the 1048576-byte limit, so it is not read", out)
                            self.assertEqual(self._live_after(ws, case), (0, False))
        unused_config = self.root / "unused" / "bqaa.json"
        # A `disable --local` that cannot read the file names the same ways out.
        ws = self.root / "local" / "malformed"
        (ws / ".agents").mkdir(parents=True)
        target = ws / ".agents" / "bqaa.json"
        target.write_bytes(b'{"enabled": true,}')
        local_disable = [
            "disable", "--local", "--workspace", str(ws), "--config", str(unused_config), "--json"
        ]
        rc, out, err = self._main_in_process(local_disable)
        self.assertEqual(rc, 1, out + err)
        message = json.loads(out)["error"]
        self.assertIn(f"Refusing to overwrite malformed workspace-local config {target}", message)
        self.assertIn("bqaa_agy.py disable --workspace <workspace> --config <config>", message)
        self.assertIn("BQAA_TRACE_ENABLED=false", message)
        self.assertEqual(target.read_bytes(), b'{"enabled": true,}')
        # So does one whose write fails with an OSError, here a full disk.
        target.write_bytes(b'{"enabled": true}')
        with mock.patch.object(
            bqaa_agy,
            "_write_json_atomic",
            autospec=True,
            side_effect=OSError(errno.ENOSPC, "No space left on device"),
        ) as writer:
            rc, out, err = self._main_in_process(local_disable)
        self.assertEqual(rc, 1, out + err)
        writer.assert_called_once()
        message = json.loads(out)["error"]
        self.assertIn("No space left on device", message)
        self.assertIn("bqaa_agy.py disable --workspace <workspace> --config <config>", message)
        self.assertIn("BQAA_TRACE_ENABLED=false", message)
        self.assertEqual(target.read_bytes(), b'{"enabled": true}')

    def test_a_failed_save_of_the_global_config_is_tried_by_the_built_in_writer(self) -> None:
        """An error from config.py does not stop an edit that can still be saved.

        A `disable` that failed would leave the next hook sending rows. If neither
        writer can save, the command fails and `disable` says how to stop tracing.
        """
        ws = str(self.workspace)
        content = json.dumps({"projects": {ws: self._TRACED}})
        commands: dict[str, list[str]] = {
            "enable_project": ["enable", "--workspace", ws, "--dry-run"],
            "enable_global": ["enable", "--global"],
            "disable_project": ["disable", "--workspace", ws],
            "disable_global": ["disable", "--global"],
        }
        real_replace = os.replace
        for name, argv in commands.items():
            full = [*argv, "--config", str(self.config_path), "--json"]
            with self.subTest(command=name, denied="once"):
                self._reset_config_dir()
                self.config_path.write_text(content, encoding="utf-8")
                denied: list[Any] = []

                def replace(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
                    if os.fspath(dst) == str(self.config_path) and not denied:
                        denied.append(dst)
                        raise PermissionError(errno.EACCES, "denied", os.fspath(dst))
                    real_replace(src, dst, *args, **kwargs)

                with mock.patch.object(os, "replace", replace):
                    rc, out, err = self._main_in_process(full)
                self.assertEqual((rc, err, len(denied)), (0, "", 1), out)
                saved = json.loads(self.config_path.read_text(encoding="utf-8"))
                entry = saved["projects"][ws] if name.endswith("project") else saved["defaults"]
                self.assertIs(entry["enabled"], name.startswith("enable"))
                self.assertEqual(os.listdir(self.config_path.parent), ["bqaa.json"])
                if name.endswith("project"):
                    self.assertEqual(self._live_after(self.workspace, name), (0, False))
            with self.subTest(command=name, denied="always"):
                self.config_path.write_text(content, encoding="utf-8")
                with self._no_global_save():
                    rc, out, err = self._main_in_process(full)
                self.assertEqual(rc, 1, out + err)
                message = json.loads(out)["error"]
                self.assertIn("disk full", message)
                if name.startswith("disable"):
                    self.assertIn("BQAA_TRACE_ENABLED=false", message)
                if name == "disable_project":
                    self.assertIn(
                        "disable --local --workspace <workspace> --config <config>", message
                    )
                self.assertEqual(self.config_path.read_text(encoding="utf-8"), content)

    def test_disable_applies_on_a_file_system_without_fsync(self) -> None:
        """The built-in writer then saves the config, without escaping its text.

        Escapes would take this one over 1 MiB, a size the hooks do not read, so
        tracing would stay off for every workspace until it is smaller.
        """
        ws = str(self.workspace)
        rules = {f"/srv/{chr(0xe9) * 40}/{i:04d}": self._TRACED for i in range(3_200)}
        doc = {"projects": {**rules, ws: self._TRACED}}
        self.assertGreater(len(json.dumps(doc, indent=2)), 1_048_576)
        self._reset_config_dir()
        self.config_path.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
        self.assertGreater(self._live_after(self.workspace, "before", **self._TRACE_ENV)[0], 0)
        with mock.patch.object(os, "fsync", side_effect=OSError(errno.EINVAL, "not supported")):
            rc, out, err = self._main_in_process(
                ["disable", "--workspace", ws, "--config", str(self.config_path), "--json"]
            )
        self.assertEqual((rc, err), (0, ""), out[:2000])
        self.assertEqual(json.loads(out)["notices"], [])
        doc["projects"][ws] = {**self._TRACED, "enabled": False}
        saved = json.loads(self.config_path.read_text(encoding="utf-8"))
        self.assertTrue(saved == doc, "the saved settings differ")
        self.assertLess(self.config_path.stat().st_size, 1_048_576)
        self.assertEqual(self._live_after(self.workspace, "after", **self._TRACE_ENV), (0, False))

    def test_a_config_that_cannot_be_opened_once_never_loses_its_settings(self) -> None:
        """An edit starts from what the file holds, or is refused.

        Whichever read of it fails, no save starts from an empty config.
        """
        ws = str(self.workspace)
        doc = {
            "defaults": {"privacy_mode": "metadata_only", "dry_run": True},
            "projects": {"/work/private": {"enabled": False}},
        }
        commands = (
            ["enable", "--workspace", ws, "--gcp-project", "demo-gcp"],
            ["enable", "--global", "--gcp-project", "demo-gcp"],
            ["disable", "--workspace", ws],
            ["disable", "--global"],
        )
        real_open = os.open
        for argv in commands:
            for denied in (1, 2):
                for fallback in (False, True):
                    with self.subTest(command=argv, denied=denied, standalone=fallback):
                        self._reset_config_dir()
                        self.config_path.write_text(json.dumps(doc), encoding="utf-8")
                        opens: list[Any] = []

                        def open_once(path: Any, *args: Any, **kwargs: Any) -> int:
                            if str(path) == str(self.config_path):
                                opens.append(path)
                                if len(opens) == denied:
                                    raise PermissionError(errno.EACCES, "denied", str(path))
                            return real_open(path, *args, **kwargs)

                        with self._resolver(fallback), mock.patch.object(os, "open", open_once):
                            rc, out, err = self._main_in_process(
                                [*argv, "--config", str(self.config_path)]
                            )
                        saved = json.loads(self.config_path.read_text(encoding="utf-8"))
                        if denied == 1:
                            self.assertEqual((rc, out), (1, ""), err)
                            self.assertEqual(saved, doc)
                        else:
                            self.assertEqual((rc, err), (0, ""), out)
                        self.assertLessEqual(doc["defaults"].items(), saved["defaults"].items())
                        self.assertEqual(saved["projects"]["/work/private"], {"enabled": False})
                        self.assertEqual(os.listdir(self.config_path.parent), ["bqaa.json"])

    def test_enable_without_config_py_refuses_a_key_that_utf8_cannot_encode(self) -> None:
        """The rule of the parent folder, and its limits, then still apply.

        Such a key names a path with an undecodable byte. A new rule for the
        child folder would replace the parent's dry_run or metadata_only.
        """
        child = self.root / "work" / "parent" / "child"
        child.mkdir(parents=True)
        for limit in ({"dry_run": True}, {"privacy_mode": "metadata_only"}):
            with self.subTest(limit=limit):
                self._reset_config_dir()
                content = json.dumps({
                    "projects": {
                        str(child.parent): {**self._TRACED, **limit},
                        "/srv/caf\udce9": {"enabled": True},
                    }
                })
                self.config_path.write_text(content, encoding="utf-8")
                with self._resolver(True):
                    rc, out, err = self._main_in_process([
                        "enable", "--workspace", str(child), "--config", str(self.config_path),
                        "--gcp-project", "demo-gcp", "--dataset", "ds",
                    ])
                self.assertEqual((rc, out), (1, ""), err)
                self.assertIn("surrogates not allowed", err)
                self.assertEqual(self.config_path.read_text(encoding="utf-8"), content)
                self.assertEqual(os.listdir(self.config_path.parent), ["bqaa.json"])
                self.assertIs(self._live_after(child, f"child{list(limit)[0]}")[1], False)

    @unittest.skipUnless(os.name == "posix", "needs FIFOs and unprivileged symlinks")
    def test_config_writers_save_any_size_and_replace_a_link(self) -> None:
        """Both global config writers save a file of any size, and replace a symlink.

        config.py writes text that is not ASCII as JSON escapes, and the standalone
        writer as UTF-8. A lone surrogate (an undecodable path byte as the OS hands it
        over) is written as its JSON escape by config.py and refused by the other,
        which leaves the file as it was. Neither writes through a symlink.
        """
        import bqaa_agy  # noqa: PLC0415
        import config as config_mod  # noqa: PLC0415

        cap = 1_048_576
        writers: dict[str, Any] = {
            "config_py": lambda path, doc: config_mod.save_global_config(doc, config_path=path),
            "standalone": lambda path, doc: bqaa_agy._write_json_atomic(path, doc),
        }
        text_doc = {"projects": {"/caf\u00e9/\u65e5\u672c": {"enabled": False}}}
        surrogate_doc = {"projects": {"/raw/\udce9/caf\u00e9": {"enabled": False}}}
        for name, write in writers.items():
            with self.subTest(writer=name):
                path = self.root / name / "bqaa.json"
                path.parent.mkdir()
                write(path, text_doc)
                raw = path.read_bytes()
                if name == "standalone":
                    self.assertIn("/caf\u00e9/\u65e5\u672c".encode("utf-8"), raw)
                    self.assertNotIn(b"\\u", raw)
                    self.assertNotIn(b"\r", raw)
                else:
                    self.assertIn(b"/caf\\u00e9/\\u65e5\\u672c", raw)
                self.assertEqual(json.loads(raw.decode("utf-8")), text_doc)
                if name == "standalone":
                    with self.assertRaises(UnicodeEncodeError):
                        write(path, surrogate_doc)
                    self.assertEqual(path.read_bytes(), raw)
                    self.assertEqual(os.listdir(path.parent), ["bqaa.json"])
                else:
                    write(path, surrogate_doc)
                    raw = path.read_bytes()
                    self.assertIn(b'"/raw/\\udce9/caf\\u00e9"', raw)
                    self.assertEqual(json.loads(raw.decode("utf-8")), surrogate_doc)
                missing = self.root / name / "missing" / "bqaa.json"
                for large_doc in ({"pad": "x" * cap}, {"pad": "\u00e9" * (cap // 2)}):
                    write(missing, large_doc)
                    self.assertGreater(missing.stat().st_size, cap)
                    self.assertEqual(json.loads(missing.read_text(encoding="utf-8")), large_doc)
                self.assertEqual(os.listdir(missing.parent), ["bqaa.json"])
                # A symlink at the path is replaced; its target does not change.
                link = self.root / name / "link" / "bqaa.json"
                link.parent.mkdir()
                target = self.root / name / "target.json"
                target.write_bytes(b"{}")
                self._symlink_or_skip(target, link)
                write(link, text_doc)
                self.assertFalse(link.is_symlink())
                self.assertEqual(json.loads(link.read_text(encoding="utf-8")), text_doc)
                self.assertEqual(target.read_bytes(), b"{}")
                self.assertEqual(os.listdir(link.parent), ["bqaa.json"])
        if bqaa_agy._CAN_CONFINE_TO_DIR_FD:
            holder = self.root / "confined"
            holder.mkdir()
            target = self.root / "confined-target.json"
            target.write_bytes(b"{}")
            os.symlink(target, holder / "bqaa.json")
            dir_fd = os.open(str(holder), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                bqaa_agy._write_json_atomic(holder / "bqaa.json", text_doc, dir_fd=dir_fd)
            finally:
                os.close(dir_fd)
            self.assertFalse(os.path.islink(holder / "bqaa.json"))
            self.assertEqual(json.loads((holder / "bqaa.json").read_bytes()), text_doc)
            self.assertEqual(target.read_bytes(), b"{}")
            self.assertEqual(os.listdir(holder), ["bqaa.json"])

    def test_import_requires_a_nonblank_override_for_one_transcript(self) -> None:
        shared = ["--config", str(self.config_path), "--workspace", str(self.workspace)]
        enabled = self._run_cli([
            "enable", *shared, "--gcp-project", "demo-gcp", "--dataset", "agent_analytics",
        ])
        self.assertEqual(enabled.returncode, 0, enabled.stderr)
        lines = self._sample_transcript_lines()
        first = self._write_transcript("conv-one", lines, trailing_newline=True)
        self._write_transcript("conv-two", lines, trailing_newline=True)
        folder = self.root / "brain"

        for path, value in ((first, ""), (first, "  "), (folder, "one-id")):
            with self.subTest(path=path, value=value):
                result = self._run_cli([
                    "import", str(path), "--conversation-id", value, "--json", *shared,
                ])
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("--conversation-id", json.loads(result.stdout)["error"])
                self.assertEqual(self._spooled_envelopes(), [])

        single = self._run_cli([
            "import", str(first), "--conversation-id", " custom ", "--dry-run", "--json", *shared,
        ])
        self.assertEqual(single.returncode, 0, single.stderr)
        self.assertEqual(json.loads(single.stdout)["files"][0]["conversation_id"], "custom")
        batch = self._run_cli(["import", str(folder), "--dry-run", "--json", *shared])
        self.assertEqual(batch.returncode, 0, batch.stderr)
        self.assertEqual(
            [f["conversation_id"] for f in json.loads(batch.stdout)["files"]],
            ["conv-one", "conv-two"],
        )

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

    def test_import_reports_skipped_oversized_lines_by_count_and_size_only(self) -> None:
        import bqaa_agy  # noqa: PLC0415
        import transcript  # noqa: PLC0415

        lines = self._sample_transcript_lines()
        secret = "ya29." + "S" * 40
        # An import reads 1 MiB at a time, so a line is too long only past that.
        huge = [
            json.dumps({
                "step_index": i,
                "type": "PLANNER_RESPONSE",
                "content": secret + "x" * (1024 * 1024 + 100 * i),
            })
            for i in (1, 3)
        ]
        tfile = self._write_transcript(
            "conv-oversized", [lines[0], huge[0], lines[2], huge[1]], trailing_newline=True
        )
        plain = self._write_transcript("conv-plain", lines, trailing_newline=True)
        with mock.patch.object(transcript, "_MAX_SINGLE_LINE_BYTES", 1024):
            for path, want_steps, want_err in (
                (
                    tfile,
                    [0, 2],
                    "warning: skipped 2 oversized transcript line(s) over "
                    f"{1024 * 1024} bytes (largest {len(huge[1]) + 1} bytes)\n",
                ),
                (plain, [0, 1, 2], ""),
            ):
                with self.subTest(path=path.parent.parent.parent.name):
                    err = io.StringIO()
                    with contextlib.redirect_stderr(err):
                        steps = bqaa_agy._read_all_transcript_steps(transcript, path)
                    self.assertEqual([s["step_index"] for s in steps], want_steps)
                    self.assertEqual(err.getvalue(), want_err)
                    for leak in (secret, "SSSS", str(self.root), path.name):
                        self.assertNotIn(leak, err.getvalue())
        self.assertEqual(list(self.root.rglob("errors.log")), [])

    def test_d7_local_dry_run_warnings_and_hostile_workspace_guard(self) -> None:
        # (a) enable --local refuses --gcp-project/--dataset, which a workspace-local
        #     config ignores without the global override, and writes nothing.
        #     Without them, enable --local --dry-run sets dry_run=true in status --json.
        r_refused = self._run_cli([
            "enable",
            "--local",
            "--dry-run",
            "--gcp-project", "local-proj",
            "--dataset", "local_ds",
            "--workspace", str(self.workspace),
            "--config", str(self.config_path),
            "--json",
        ])
        self.assertEqual(r_refused.returncode, 1, r_refused.stdout + r_refused.stderr)
        refused = json.loads(r_refused.stdout)
        self.assertIs(refused["ok"], False)
        self.assertIn("allow_workspace_destination_override", refused["error"])
        self.assertFalse((self.workspace / ".agents").exists())
        r_local = self._run_cli([
            "enable",
            "--local",
            "--dry-run",
            "--workspace", str(self.workspace),
            "--config", str(self.config_path),
            "--json",
        ])
        self.assertEqual(r_local.returncode, 0, r_local.stderr)
        local_out = json.loads(r_local.stdout)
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

    def test_enable_local_refuses_destination_flags_and_changes_nothing(self) -> None:
        """`enable --local` with a destination flag exits 1 before it writes anything.

        A workspace-local destination is ignored unless the global config sets
        allow_workspace_destination_override, so the error names the flags and
        suggests the same command without --local, which routes the workspace in
        its project rule. A workspace-local file already there keeps its bytes.
        """
        import bqaa_agy  # noqa: PLC0415

        ws = self.root / "work" / "dest-ws"
        ws.mkdir(parents=True)
        cfg = self.root / "dest-cfg" / "bqaa.json"
        cfg.parent.mkdir()
        cfg_bytes = json.dumps({"defaults": {"dataset": "ds"}}).encode("utf-8")
        cfg.write_bytes(cfg_bytes)
        local = ws / ".agents" / "bqaa.json"
        local_bytes = json.dumps({"agy_project": "kept", "dry_run": True}).encode("utf-8")
        target = f" --workspace {bqaa_agy._shell_arg(str(ws))} --config <config>"
        # (flags given, flags the error names, what the suggested command repeats)
        cases = (
            (["--gcp-project", "p"], "--gcp-project", " --gcp-project p"),
            (["--project", "p"], "--gcp-project", " --gcp-project p"),
            (["--dataset", "d"], "--dataset", " --dataset d"),
            (["--table", "t"], "--table", " --table t"),
            (["--location", "EU"], "--location", " --location EU"),
            (
                ["--location", "EU", "--table", "t", "--dataset", "d", "--project", "p"],
                "--gcp-project, --dataset, --table, --location",
                " --gcp-project p --dataset d --table t --location EU",
            ),
        )
        for given, named, repeated in cases:
            for existing in (False, True):
                for flags in ([], ["--json"]):
                    with self.subTest(given=given, existing=existing, flags=flags):
                        shutil.rmtree(ws / ".agents", ignore_errors=True)
                        if existing:
                            local.parent.mkdir()
                            local.write_bytes(local_bytes)
                        rc, out, err = self._main_in_process([
                            "enable", "--local", "--workspace", str(ws), "--config", str(cfg),
                            *given, *flags,
                        ])
                        self.assertEqual(rc, 1, out + err)
                        if flags:
                            payload = json.loads(out)
                            self.assertIs(payload["ok"], False)
                            message = payload["error"]
                            self.assertEqual(err, "")
                        else:
                            self.assertEqual(out, "")
                            self.assertTrue(err.startswith("error: "), err)
                            message = err[len("error: "):]
                        self.assertTrue(
                            message.startswith(
                                f"Refusing enable --local with destination flag(s) ({named}) "
                            ),
                            message,
                        )
                        self.assertIn(
                            '"allow_workspace_destination_override": true is set in the global '
                            "config. Nothing was changed.",
                            message,
                        )
                        self.assertEqual(
                            [ln for ln in message.splitlines() if ln.startswith("  bqaa_agy.py ")],
                            [f"  bqaa_agy.py enable{target}{repeated}"],
                        )
                        self.assertEqual(cfg.read_bytes(), cfg_bytes)
                        if existing:
                            self.assertEqual(os.listdir(local.parent), ["bqaa.json"])
                            self.assertEqual(local.read_bytes(), local_bytes)
                        else:
                            self.assertFalse((ws / ".agents").exists())
        self.assertEqual(self._spool_files(self.spool_dir), [])

    def test_enable_local_refusal_suggests_the_same_settings_without_local(self) -> None:
        """The command the refusal suggests repeats every other setting given.

        Run as suggested, it routes the workspace in its project rule with them,
        so --dry-run and metadata_only are not lost on the way.
        """
        import bqaa_agy  # noqa: PLC0415

        ws = self.root / "work" / "carry-ws"
        ws.mkdir(parents=True)
        cfg = self.root / "carry-cfg" / "bqaa.json"
        cfg.parent.mkdir()
        cfg.write_text(json.dumps({"defaults": {"dataset": "ds"}}), encoding="utf-8")
        rc, out, err = self._main_in_process([
            "enable", "--local", "--dry-run", "--tag", "env=dev", "--no-auto-create-table",
            "--privacy-mode", "metadata_only", "--dataset", "d", "--agy-project", "svc",
            "--tag", "team=a", "--gcp-project", "p", "--workspace", str(ws), "--config", str(cfg),
        ])
        self.assertEqual(rc, 1, out + err)
        self.assertFalse((ws / ".agents").exists())
        (command,) = [ln for ln in err.splitlines() if ln.startswith("  bqaa_agy.py ")]
        arg = bqaa_agy._shell_arg  # On Windows, a value with "=" is double-quoted.
        self.assertEqual(
            command,
            f"  bqaa_agy.py enable --workspace {arg(str(ws))} --config <config>"
            " --gcp-project p --dataset d --agy-project svc --privacy-mode metadata_only"
            f" --tag {arg('env=dev')} --tag {arg('team=a')} --no-auto-create-table --dry-run",
        )
        words = self._command_words(command)
        rc, out, err = self._main_in_process(
            [str(cfg) if word == "<config>" else word for word in words[1:]]
        )
        self.assertEqual(rc, 0, out + err)
        (rule,) = json.loads(cfg.read_text(encoding="utf-8"))["projects"].values()
        self.assertEqual(
            rule,
            {
                "enabled": True,
                "gcp_project": "p",
                "dataset": "d",
                "agy_project": "svc",
                "privacy_mode": "metadata_only",
                "auto_create_table": False,
                "dry_run": True,
                "tags": {"env": "dev", "team": "a"},
            },
        )
        self.assertFalse((ws / ".agents").exists())

    def test_enable_local_refusal_repeats_only_values_shown_exactly(self) -> None:
        """A value is quoted for the shell in the suggested command, or none is given.

        A copied command must set the value that was given, so a value with a
        character that is not shown or may not be copied, or with a secret, which
        is redacted, gets the note instead.
        """
        import bqaa_agy  # noqa: PLC0415

        ws = self.root / "work" / "value-ws"
        ws.mkdir(parents=True)
        cfg = self.root / "value-cfg" / "bqaa.json"
        cfg.parent.mkdir()
        cfg.write_text(json.dumps({"defaults": {"dataset": "ds"}}), encoding="utf-8")
        secret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        for value, shown in (
            ("my  svc", True),
            ("a\u200bb", False),
            ("tab\tx", False),
            ("bell\x07", False),
            (secret, False),
        ):
            for flags in ([], ["--json"]):
                with self.subTest(value=ascii(value), flags=flags):
                    rc, out, err = self._main_in_process([
                        "enable", "--local", "--workspace", str(ws), "--config", str(cfg),
                        "--dataset", "d", "--agy-project", value, *flags,
                    ])
                    self.assertEqual(rc, 1, out + err)
                    message = json.loads(out)["error"] if flags else err
                    self.assertIn("destination flag(s) (--dataset)", message)
                    self.assertIn("Nothing was changed.", message)
                    self.assertNotIn(secret, out + err)
                    self.assertFalse((ws / ".agents").exists())
                    commands = [ln for ln in message.splitlines() if ln.startswith("  bqaa_agy.py ")]
                    if not shown:
                        self.assertEqual(commands, [])
                        self.assertNotIn("bqaa_agy.py", message)
                        self.assertIn("No command to copy is given", message)
                        continue
                    (command,) = commands
                    self.assertTrue(
                        command.endswith(f" --agy-project {bqaa_agy._shell_arg(value)}"),
                        command,
                    )
                    if os.name != "nt":
                        self.assertEqual(shlex.split(command)[-2:], ["--agy-project", value])

    def test_enable_refuses_blank_destination_values_in_every_scope(self) -> None:
        """A destination flag given a blank value is refused, with --local or without.

        `--gcp-project "$PROJECT"` with PROJECT unset would save no usable value
        in any config, so nothing is written, even where the global config lets
        the workspace-local one set the destination, and the error asks for a
        value instead of suggesting another command.
        """
        ws = self.root / "work" / "blank-ws"
        ws.mkdir(parents=True)
        cfg = self.root / "blank-cfg" / "bqaa.json"
        cfg.parent.mkdir()
        local = ws / ".agents" / "bqaa.json"
        local_bytes = json.dumps({"agy_project": "kept"}).encode("utf-8")
        # (flags given, the blank ones the error names)
        cases = (
            (["--gcp-project", ""], "--gcp-project"),
            (["--project", "   "], "--gcp-project"),
            (["--gcp-project", "p", "--dataset", ""], "--dataset"),
            (["--table", "t", "--location", " "], "--location"),
            (["--dataset", "\t", "--table", ""], "--dataset, --table"),
        )
        for override in (False, True):
            doc: dict[str, Any] = {"defaults": {"dataset": "ds"}}
            if override:
                doc["allow_workspace_destination_override"] = True
            cfg_bytes = json.dumps(doc).encode("utf-8")
            cfg.write_bytes(cfg_bytes)
            for scope in (["--local"], [], ["--global"]):
                for given, named in cases:
                    for existing in (False, True):
                        for flags in ([], ["--json"]):
                            with self.subTest(
                                override=override, scope=scope, given=given,
                                existing=existing, flags=flags,
                            ):
                                shutil.rmtree(ws / ".agents", ignore_errors=True)
                                if existing:
                                    local.parent.mkdir()
                                    local.write_bytes(local_bytes)
                                rc, out, err = self._main_in_process([
                                    "enable", *scope, "--workspace", str(ws),
                                    "--config", str(cfg), *given, *flags,
                                ])
                                self.assertEqual(rc, 1, out + err)
                                expected = (
                                    f"Refusing enable with a blank value for {named}: give "
                                    "a non-empty value, or leave the flag out. Nothing was "
                                    "changed."
                                )
                                if flags:
                                    self.assertEqual(json.loads(out)["error"], expected)
                                else:
                                    self.assertEqual(out, "")
                                    self.assertTrue(err.startswith(f"error: {expected}\n"), err)
                                self.assertNotIn("without --local", out + err)
                                self.assertNotIn("bqaa_agy.py", out + err)
                                self.assertEqual(cfg.read_bytes(), cfg_bytes)
                                if existing:
                                    self.assertEqual(os.listdir(local.parent), ["bqaa.json"])
                                    self.assertEqual(local.read_bytes(), local_bytes)
                                else:
                                    self.assertFalse((ws / ".agents").exists())
        self.assertEqual(self._spool_files(self.spool_dir), [])

    def test_enable_refuses_invalid_destination_identifiers_in_every_scope(self) -> None:
        """An invalid destination name is refused before any file is written.

        Each invalid flag is named, and an existing config keeps its bytes.
        """
        ws = self.root / "work" / "invalid-ws"
        ws.mkdir(parents=True)
        cfg = self.root / "invalid-cfg" / "bqaa.json"
        cfg.parent.mkdir()
        # (flags given, what the error says about each invalid one)
        cases = (
            (["--gcp-project", "bad project!"], ["Invalid gcp_project 'bad project!'"]),
            (["--project", "Bad-Project"], ["Invalid gcp_project 'Bad-Project'"]),
            (["--gcp-project", "p", "--dataset", "agent-analytics"],
             ["Invalid dataset 'agent-analytics'"]),
            (["--table", "bad.table"], ["Invalid table 'bad.table'"]),
            (["--location", "US;x"], ["Invalid BigQuery location 'US;x'"]),
            (
                ["--gcp-project", "p!", "--dataset", "d!", "--table", "t!", "--location", "l!"],
                ["Invalid gcp_project 'p!'", "Invalid dataset 'd!'", "Invalid table 't!'",
                 "Invalid BigQuery location 'l!'"],
            ),
        )
        docs: tuple[dict[str, Any] | None, ...] = (
            None,
            {"defaults": {"dataset": "ds"}},
            {"allow_workspace_destination_override": True, "defaults": {"dataset": "ds"}},
        )
        for doc in docs:
            cfg.unlink(missing_ok=True)
            cfg_bytes = None if doc is None else json.dumps(doc).encode("utf-8")
            if cfg_bytes is not None:
                cfg.write_bytes(cfg_bytes)
            for scope in (["--local"], [], ["--global"]):
                for given, named in cases:
                    for flags in ([], ["--json"]):
                        with self.subTest(doc=doc, scope=scope, given=given, flags=flags):
                            rc, out, err = self._main_in_process([
                                "enable", *scope, "--workspace", str(ws),
                                "--config", str(cfg), *given, *flags,
                            ])
                            self.assertEqual(rc, 1, out + err)
                            message = json.loads(out)["error"] if flags else err
                            self.assertIn("Nothing was changed.", message)
                            for problem in named:
                                self.assertIn(problem, message)
                            self.assertEqual(message.count("Invalid "), len(named), message)
                            self.assertNotIn("bqaa_agy.py", message)
                            self.assertFalse((ws / ".agents").exists())
                            if cfg_bytes is None:
                                self.assertFalse(cfg.exists())
                            else:
                                self.assertEqual(cfg.read_bytes(), cfg_bytes)

    def test_enable_saves_valid_destination_identifiers_without_outer_spaces(self) -> None:
        """Every kind of name `init-views` takes is saved, less the spaces around it."""
        ws = self.root / "work" / "valid-ws"
        ws.mkdir(parents=True)
        cfg = self.root / "valid-cfg" / "bqaa.json"
        for project, dataset, table, location in (
            ("demo-gcp", "agent_analytics", "agent_events", "US"),
            ("example.com:my-proj", "_DS1", "agent-events_v2", "us-central1"),
            (" demo-gcp ", "ds ", " t", "EU\n"),
        ):
            with self.subTest(project=project):
                cfg.unlink(missing_ok=True)
                rc, out, err = self._main_in_process([
                    "enable", "--workspace", str(ws), "--config", str(cfg),
                    "--gcp-project", project, "--dataset", dataset,
                    "--table", table, "--location", location,
                ])
                self.assertEqual(rc, 0, out + err)
                (rule,) = json.loads(cfg.read_text(encoding="utf-8"))["projects"].values()
                self.assertEqual(
                    [rule[key] for key in ("gcp_project", "dataset", "table", "location")],
                    [project.strip(), dataset.strip(), table.strip(), location.strip()],
                )

    def test_enable_local_writes_destination_when_the_global_config_allows_it(self) -> None:
        """With allow_workspace_destination_override, enable --local saves the destination.

        The workspace-local config then routes the workspace, so the flags are
        written there wherever the global config sets it for the workspace: at
        the top level, in defaults, or in the project rule that applies. Without
        it they are refused as before. While the global config cannot be read,
        whether it is set is unknown: nothing is written, and no command is
        given, as `enable` without --local refuses that file too.
        """
        ws = self.root / "work" / "override-ws"
        ws.mkdir(parents=True)
        cfg = self.root / "override-cfg" / "bqaa.json"
        cfg.parent.mkdir()
        base = {"enabled": True, "gcp_project": "base-p", "dataset": "ds"}
        flags = [
            "--gcp-project", "ws-p", "--dataset", "ws_ds", "--table", "t", "--location", "EU",
        ]
        argv = ["enable", "--local", "--workspace", str(ws), "--config", str(cfg), *flags]
        named = "destination flag(s) (--gcp-project, --dataset, --table, --location)"
        allowed = {
            "top level": {"allow_workspace_destination_override": True, "defaults": base},
            "defaults": {"defaults": {**base, "allow_workspace_destination_override": True}},
            "project rule": {
                "defaults": base,
                "projects": {str(ws): {"allow_workspace_destination_override": True}},
            },
            "string": {"allow_workspace_destination_override": "true", "defaults": base},
        }
        refused = {
            "absent": {"defaults": base},
            "false": {"allow_workspace_destination_override": False, "defaults": base},
            "int": {"allow_workspace_destination_override": 1, "defaults": base},
            "other string": {"allow_workspace_destination_override": "maybe", "defaults": base},
        }
        for label, doc in allowed.items():
            for fallback in (False, True) if label == "top level" else (False,):
                with self.subTest(allowed=label, fallback=fallback):
                    shutil.rmtree(ws / ".agents", ignore_errors=True)
                    cfg_bytes = json.dumps(doc).encode("utf-8")
                    cfg.write_bytes(cfg_bytes)
                    with self._resolver(fallback):
                        rc, out, err = self._main_in_process([*argv, "--json"])
                    self.assertEqual(rc, 0, out + err)
                    payload = json.loads(out)
                    self.assertEqual(payload["scope"], "local")
                    self.assertEqual(
                        json.loads((ws / ".agents" / "bqaa.json").read_text(encoding="utf-8")),
                        {
                            "gcp_project": "ws-p",
                            "dataset": "ws_ds",
                            "table": "t",
                            "location": "EU",
                            "agy_project": "override-ws",
                        },
                    )
                    self.assertEqual(
                        [payload["effective"][k] for k in ("enabled", "gcp_project", "dataset", "table")],
                        [True, "ws-p", "ws_ds", "t"],
                    )
                    self.assertEqual(cfg.read_bytes(), cfg_bytes)
        for label, doc in refused.items():
            with self.subTest(refused=label):
                shutil.rmtree(ws / ".agents", ignore_errors=True)
                cfg.write_text(json.dumps(doc), encoding="utf-8")
                rc, out, err = self._main_in_process(argv)
                self.assertEqual(rc, 1, out + err)
                self.assertIn(named, err)
                self.assertIn("Nothing was changed.", err)
                self.assertIn("run the same command without --local", err)
                self.assertIn("\n  bqaa_agy.py enable --workspace ", err)
                self.assertFalse((ws / ".agents").exists())
        for label, raw in (("truncated", b'{"allow_workspace_destination_override": true'), ("list", b"[]")):
            for json_flag in ([], ["--json"]):
                with self.subTest(unreadable=label, flags=json_flag):
                    shutil.rmtree(ws / ".agents", ignore_errors=True)
                    cfg.write_bytes(raw)
                    rc, out, err = self._main_in_process([*argv, *json_flag])
                    self.assertEqual(rc, 1, out + err)
                    message = json.loads(out)["error"] if json_flag else err
                    self.assertIn(named, message)
                    self.assertIn("The global config cannot be read (", message)
                    self.assertIn(
                        "so whether it is set is unknown.\nNothing was changed. Fix that file "
                        "(see status), then run this command again.",
                        message,
                    )
                    self.assertNotIn("bqaa_agy.py", out + err)
                    self.assertNotIn("without --local", out + err)
                    self.assertEqual(cfg.read_bytes(), raw)
                    self.assertFalse((ws / ".agents").exists())

    def test_enable_local_refusal_keeps_its_advice_for_a_long_workspace_path(self) -> None:
        """A long workspace path never cuts off what the refusal says to do next.

        Each line of an error is cut on its own at 500 characters, so the path
        ends the line that names it: shown whole when that line fits, and cut
        there alone when it does not. The path too long for its line is tried
        outside Windows only, where a path that long may not be usable.
        """
        import bqaa_agy  # noqa: PLC0415

        cfg = self.root / "long-cfg" / "bqaa.json"
        cfg.parent.mkdir()
        flags = ["--gcp-project", "p", "--dataset", "d", "--table", "t", "--location", "EU"]
        fits = self.root / "work" / ("w" * 150)
        for ws in (fits,) if os.name == "nt" else (fits, fits / ("w" * 200) / ("w" * 200)):
            ws.mkdir(parents=True, exist_ok=True)
            command = (
                f"\n  bqaa_agy.py enable --workspace {bqaa_agy._shell_arg(str(ws))} "
                "--config <config> --gcp-project p --dataset d --table t --location EU"
            )
            for label, raw in (
                ("refused", b'{"defaults": {"dataset": "ds"}}'), ("unreadable", b"[]"),
            ):
                for json_flag in ([], ["--json"]):
                    with self.subTest(length=len(str(ws)), config=label, flags=json_flag):
                        cfg.write_bytes(raw)
                        rc, out, err = self._main_in_process([
                            "enable", "--local", "--workspace", str(ws), "--config", str(cfg),
                            *flags, *json_flag,
                        ])
                        self.assertEqual(rc, 1, out + err)
                        message = json.loads(out)["error"] if json_flag else err
                        first = message.splitlines()[0]
                        self.assertIn(
                            "Refusing enable --local with destination flag(s) (--gcp-project, "
                            "--dataset, --table, --location) for workspace ",
                            first,
                        )
                        self.assertEqual(first.endswith(f" {ws}:"), ws == fits, first)
                        if label == "refused":
                            self.assertIn(
                                f"run the same command without --local:{command}", message
                            )
                        else:
                            self.assertIn("\nThe global config cannot be read (", message)
                            self.assertIn(
                                "\nNothing was changed. Fix that file (see status), then run "
                                "this command again.",
                                message,
                            )
                        self.assertFalse((ws / ".agents").exists())

    def test_windows_command_words_split_as_the_c_runtime_does(self) -> None:
        """The test helper splits a Windows command line as a Windows program would.

        The cases with backslashes and quotes are those of the C runtime's
        documentation; a line quoted by bqaa_agy._shell_arg for Windows, or by
        subprocess.list2cmdline, gives back the values it was made from.
        """
        import bqaa_agy  # noqa: PLC0415

        for command, words in (
            ('"C:\\Temp Files\\ws" x', ["C:\\Temp Files\\ws", "x"]),
            ('"abc" d e', ["abc", "d", "e"]),
            ('a\\\\b d"e f"g h', ["a\\\\b", "de fg", "h"]),
            ('a\\\\\\"b c d', ['a\\"b', "c", "d"]),
            ('a\\\\\\\\"b c" d e', ["a\\\\b c", "d", "e"]),
            ('a"b"" c d', ['ab" c d']),
            ('"" x', ["", "x"]),
            ("  a\t b  ", ["a", "b"]),
            ('"a b', ["a b"]),
        ):
            with self.subTest(command=command):
                self.assertEqual(_windows_command_words(command), words)
        values = (
            "C:\\Temp Files\\ws", 'a"b', "trailing\\", "", "x y", 'a\\"b', "C:\\a b\\",
            "x\\\\y z\\\\", "env=dev",
        )
        with mock.patch.object(bqaa_agy, "_IS_WINDOWS", True):
            for value in values:
                with self.subTest(value=value):
                    for line in (
                        f"{bqaa_agy._shell_arg(value)} x",
                        subprocess.list2cmdline([value, "x"]),
                    ):
                        self.assertEqual(_windows_command_words(line), [value, "x"], line)

    def test_enable_local_refusal_command_replays_a_windows_path_with_a_space(self) -> None:
        """A suggested command quoted for Windows gives back a path with a space.

        A Windows program splits its own command line (the C runtime rules), so
        `--workspace "C:\\Temp Files\\ws"` must come back as one argument, and
        the command, run as given, routes that workspace.
        """
        import bqaa_agy  # noqa: PLC0415

        ws = self.root / "work" / "Temp Files" / "ws"
        ws.mkdir(parents=True)
        cfg = self.root / "space-cfg" / "bqaa.json"
        cfg.parent.mkdir()
        cfg.write_text(json.dumps({"defaults": {"dataset": "ds"}}), encoding="utf-8")
        with mock.patch.object(bqaa_agy, "_IS_WINDOWS", True):
            rc, out, err = self._main_in_process([
                "enable", "--local", "--workspace", str(ws), "--config", str(cfg),
                "--gcp-project", "p", "--dataset", "ds", "--agy-project", "my svc",
            ])
        self.assertEqual(rc, 1, out + err)
        (command,) = [ln for ln in err.splitlines() if ln.startswith("  bqaa_agy.py ")]
        self.assertIn(f' --workspace "{ws}" ', command)
        with mock.patch.object(os, "name", "nt"):
            words = self._command_words(command)
        self.assertEqual(
            words,
            [
                "bqaa_agy.py", "enable", "--workspace", str(ws), "--config", "<config>",
                "--gcp-project", "p", "--dataset", "ds", "--agy-project", "my svc",
            ],
        )
        rc, out, err = self._main_in_process(
            [str(cfg) if word == "<config>" else word for word in words[1:]]
        )
        self.assertEqual(rc, 0, out + err)
        rules = json.loads(cfg.read_text(encoding="utf-8"))["projects"]
        self.assertEqual(list(rules), [str(ws)])
        self.assertEqual(
            rules[str(ws)],
            {"enabled": True, "gcp_project": "p", "dataset": "ds", "agy_project": "my svc"},
        )
        self.assertFalse((ws / ".agents").exists())

    def _write_global_config(self, doc: dict[str, Any]) -> None:
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(json.dumps(doc), encoding="utf-8")

    def test_enable_copies_the_parent_rule_into_a_new_child_rule(self) -> None:
        """A new project rule starts with the settings of the parent folder's rule.

        The new rule replaces the parent's for this workspace, so without them
        its dry_run, privacy_mode, destination, endpoint, and token command would
        silently stop applying. `enable` copies all of them but enabled and
        agy_project, says so, and does so run directly, run as the command an
        `enable --local` refusal suggests, or run for a symlink to the workspace.
        `disable` copies them when it adds the rule, so a later `enable` of that
        rule keeps them too.
        """
        parent = self.root / "work" / "parent"
        child = parent / "child"
        child.mkdir(parents=True)
        link = self.root / "work" / "child-link"
        parent_rule = {
            "enabled": True,
            "dry_run": True,
            "privacy_mode": "metadata_only",
            "gcp_project": "p-parent",
            "dataset": "parent_ds",
            "http_endpoint": "https://bq.example.test",
            "access_token_command": [sys.executable, "-c", "print('tok')"],
            "agy_project": "parent-label",
            "tags": {"team": "a"},
        }
        copied = {k: v for k, v in parent_rule.items() if k not in ("enabled", "agy_project")}
        notice = (
            "Copied access_token_command, dataset, dry_run, gcp_project, http_endpoint, "
            f"privacy_mode, tags from the project rule for {parent}, which applied to this "
            "workspace until now: a project rule replaces the one of a parent folder"
        )
        for how in ("direct", "replayed", "symlink", "text", "after disable"):
            with self.subTest(how=how):
                self._write_global_config({"projects": {str(parent): dict(parent_rule)}})
                ws = child
                if how == "symlink":
                    self._symlink_or_skip(child, link)
                    ws = link
                argv = [
                    "enable", "--workspace", str(ws), "--config", str(self.config_path),
                    "--dataset", "ds", "--tag", "env=dev",
                ]
                if how == "after disable":
                    rc, out, err = self._main_in_process([
                        "disable", "--workspace", str(ws), "--config", str(self.config_path),
                        "--json",
                    ])
                    self.assertEqual(rc, 0, out + err)
                    self.assertEqual(
                        self._saved_project_rules()[str(ws)], {**copied, "enabled": False}
                    )
                    self.assertIn(notice, json.loads(out)["notices"])
                if how == "replayed":
                    rc, out, err = self._main_in_process([*argv, "--local"])
                    self.assertEqual(rc, 1, out + err)
                    (line,) = [ln for ln in err.splitlines() if ln.startswith("  bqaa_agy.py ")]
                    argv = [
                        str(self.config_path) if word == "<config>" else word
                        for word in self._command_words(line)[1:]
                    ]
                rc, out, err = self._main_in_process(argv if how == "text" else [*argv, "--json"])
                self.assertEqual(rc, 0, out + err)
                rules = self._saved_project_rules()
                self.assertEqual(rules, {str(parent): parent_rule, str(ws): rules[str(ws)]})
                self.assertEqual(
                    rules[str(ws)],
                    {
                        **copied,
                        "enabled": True,
                        "dataset": "ds",
                        "agy_project": ws.name,
                        "tags": {"team": "a", "env": "dev"},
                    },
                )
                if how == "text":
                    self.assertIn(f"  note        : {notice}\n", out)
                    continue
                payload = json.loads(out)
                if how == "after disable":
                    # Copied by disable: enable updates that rule in place.
                    self.assertNotIn(notice, payload["notices"])
                else:
                    self.assertIn(notice, payload["notices"])
                self.assertEqual(
                    [payload["effective"][k] for k in ("enabled", "dry_run", "privacy_mode", "gcp_project", "dataset")],
                    [True, True, "metadata_only", "p-parent", "ds"],
                )

    def test_enable_copies_nothing_without_a_parent_rule_it_replaces(self) -> None:
        """No settings are copied when no parent rule applies, when it only sets
        enabled and agy_project, or when the workspace already has its own rule,
        under any spelling of its path, by `enable` or by `disable`."""
        parent = self.root / "work" / "parent"
        child = parent / "child"
        child.mkdir(parents=True)
        alias = str(child) + os.sep
        own = {"enabled": False, "dataset": "old"}
        enabled_rule = {"enabled": True, "dataset": "ds", "agy_project": "child", "tags": {"env": "dev"}}
        # (label, project rules, the key that enable and disable update)
        cases = (
            ("no parent rule", {}, str(child)),
            ("parent sets only enabled and agy_project", {str(parent): {"enabled": True, "agy_project": "p"}}, str(child)),
            ("own rule", {str(parent): {"enabled": True, "dry_run": True}, str(child): own}, str(child)),
            ("own rule under another spelling", {str(parent): {"enabled": True, "dry_run": True}, alias: own}, alias),
        )
        for label, projects, key in cases:
            for command, rule in (
                (["enable", "--dataset", "ds", "--tag", "env=dev"], enabled_rule),
                (["disable"], {**(own if key in projects else {}), "enabled": False}),
            ):
                with self.subTest(label, command=command[0]):
                    self._write_global_config({"projects": projects})
                    rc, out, err = self._main_in_process([
                        command[0], "--workspace", str(child), "--config", str(self.config_path),
                        *command[1:], "--json",
                    ])
                    self.assertEqual(rc, 0, out + err)
                    self.assertEqual(self._saved_project_rules()[key], rule)
                    self.assertEqual(
                        [n for n in json.loads(out)["notices"] if "project rule for" in n], []
                    )

    def test_enable_copies_the_parent_rule_without_config_py(self) -> None:
        """Without config.py, a parent rule is found under its key and copied.

        The standalone resolver names a rule by its own key, as config.py does,
        so a key that spells the folder another way (`~/work/parent`) is found;
        when two keys name that folder, the one that applied is copied.
        """
        hparent = self.home / "work" / "parent"
        hchild = hparent / "child"
        hchild.mkdir(parents=True)
        rule = {"enabled": True, "dry_run": True, "gcp_project": "p-parent"}
        argv = [
            "enable", "--workspace", str(hchild), "--config", str(self.config_path),
            "--dataset", "ds", "--json",
        ]
        with self._resolver(True):
            self._write_global_config({"projects": {"~/work/parent": dict(rule)}})
            rc, out, err = self._main_in_process(argv)
            self.assertEqual(rc, 0, out + err)
            self.assertEqual(
                self._saved_project_rules()[str(hchild)],
                {"dry_run": True, "gcp_project": "p-parent", "enabled": True, "dataset": "ds", "agy_project": "child"},
            )
            self.assertIn(
                "Copied dry_run, gcp_project from the project rule for ~/work/parent, which "
                "applied to this workspace until now: a project rule replaces the one of a "
                "parent folder",
                json.loads(out)["notices"],
            )
            self._write_global_config(
                {"projects": {"~/work/parent": dict(rule), "~/work/parent/": dict(rule)}}
            )
            rc, out, err = self._main_in_process(argv)
            self.assertEqual(rc, 0, out + err)
            self.assertEqual(
                self._saved_project_rules()[str(hchild)],
                {"dry_run": True, "gcp_project": "p-parent", "enabled": True, "dataset": "ds", "agy_project": "child"},
            )
            self.assertEqual(
                [n for n in json.loads(out)["notices"] if "project rule for" in n],
                [
                    "Copied dry_run, gcp_project from the project rule for ~/work/parent, which "
                    "applied to this workspace until now: a project rule replaces the one of a "
                    "parent folder"
                ],
            )

    def test_enable_copies_the_parent_rule_that_applied_among_its_spellings(self) -> None:
        """Of two keys for the parent folder, `enable` copies the rule that applied.

        The other key did not apply, so its settings are left out, and the notice
        names them, but a fail-closed safety setting it gives that the rule that
        applied leaves to be inherited (leaves out or null) is copied, so the new
        rule is never looser than both. Under either resolver, by `enable` or by
        `disable`.
        """
        parent = self.root / "work" / "parent"
        (parent / "child").mkdir(parents=True)
        strict = {
            "enabled": True,
            "dry_run": True,
            "privacy_mode": "metadata_only",
            "gcp_project": "p-strict",
            "dataset": "ds_strict",
            "http_endpoint": "http://127.0.0.1:9050",
        }
        other = f"The project rule for {parent} names the same folder as {parent}{os.sep} but did not apply: "
        # (label, what the rule that applied adds to `strict`, the rule of the other
        # key, what the new rule takes from it, its notice)
        cases = (
            ("looser", {}, {"enabled": True, "privacy_mode": "full"}, {}, "left out its privacy_mode"),
            (
                "fail-closed settings",
                {},
                {
                    "enabled": True,
                    "privacy_mode": "full",
                    "record_hostname": False,
                    "allow_workspace_destination_override": False,
                },
                {"record_hostname": False, "allow_workspace_destination_override": False},
                "copied its fail-closed allow_workspace_destination_override, record_hostname, "
                "and left out its privacy_mode",
            ),
            (
                "loosening settings",
                {},
                {"enabled": True, "record_hostname": True, "agy_project": "x"},
                {},
                "left out its record_hostname",
            ),
            (
                "a setting the rule that applied gives",
                {"record_hostname": True},
                {"enabled": True, "record_hostname": False},
                {},
                "left out its record_hostname",
            ),
            (
                "settings the rule that applied leaves null",
                {"record_hostname": None, "allow_workspace_destination_override": None},
                {"enabled": True, "record_hostname": False, "allow_workspace_destination_override": False},
                {"record_hostname": False, "allow_workspace_destination_override": False},
                "copied its fail-closed allow_workspace_destination_override, record_hostname",
            ),
            (
                "both off",
                {"enabled": False},
                {"enabled": False, "privacy_mode": "full"},
                {},
                "left out its privacy_mode",
            ),
        )
        for fallback in (False, True):
            for label, applied_extra, loose, taken, said in cases:
                applied = {**strict, **applied_extra}
                copied = {k: v for k, v in applied.items() if k != "enabled"}
                # A setting taken from the other key is not named as copied from this one.
                kept = sorted(set(copied) - set(taken))
                notice = (
                    f"Copied {', '.join(kept)} from the project rule for {parent}{os.sep}, "
                    "which applied to this workspace until now: a project rule replaces the one "
                    "of a parent folder"
                )
                for command, enabled in (("enable", True), ("disable", False)):
                    with self.subTest(label, command=command, fallback=fallback), self._resolver(fallback):
                        self._write_global_config(
                            {"projects": {str(parent): dict(loose), str(parent) + os.sep: dict(applied)}}
                        )
                        rc, out, err = self._main_in_process([
                            command, "--workspace", str(parent / "child"), "--config",
                            str(self.config_path), "--json",
                        ])
                        self.assertEqual(rc, 0, out + err)
                        rule = {**copied, **taken, "enabled": enabled}
                        if command == "enable":
                            rule["agy_project"] = "child"
                        self.assertEqual(self._saved_project_rules()[str(parent / "child")], rule)
                        payload = json.loads(out)
                        self.assertEqual(
                            [n for n in payload["notices"] if "project rule for" in n],
                            [notice, other + said],
                        )
                        if command == "enable":
                            self.assertEqual(
                                [payload["effective"][k] for k in ("enabled", "dry_run", "privacy_mode", "gcp_project")],
                                [True, True, "metadata_only", "p-strict"],
                            )

    def test_enable_puts_a_fail_closed_setting_of_another_key_over_null(self) -> None:
        """Null leaves a safety setting to be inherited, so a fail-closed value replaces it.

        The key for a folder that applied until now gives null where the other key
        for it fails closed. The new rule that `enable` adds for a subfolder takes
        the fail-closed value, and so does that key when `enable` runs for the
        folder, so the hooks never fall back to the looser `defaults`.
        """
        import config  # noqa: PLC0415

        parent = self.root / "work" / "parent"
        child = parent / "child"
        child.mkdir(parents=True)
        dest = {"gcp_project": "p-strict", "dataset": "ds"}
        closed = {"record_hostname": False, "allow_workspace_destination_override": False}
        # (workspace, `enabled` of the key that gives null; that key applies either way)
        for ws, enabled in ((child, False), (parent, True)):
            with self.subTest(workspace=ws.name):
                self._write_global_config({
                    "defaults": {"record_hostname": True, "allow_workspace_destination_override": True},
                    "projects": {
                        str(parent): {"enabled": enabled, **dest, **dict.fromkeys(closed)},
                        str(parent) + os.sep: {"enabled": True, **dest, **closed},
                    },
                })
                rc, out, err = self._main_in_process([
                    "enable", "--workspace", str(ws), "--config", str(self.config_path), "--json",
                ])
                self.assertEqual(rc, 0, out + err)
                saved = self._saved_project_rules()[str(ws)]
                self.assertEqual({field: saved[field] for field in closed}, closed)
                cfg = config.resolve_config(
                    [str(ws)], env={"HOME": str(self.home)}, config_path=str(self.config_path)
                )
                self.assertEqual(
                    (cfg.enabled, cfg.record_hostname, cfg.allow_workspace_destination_override),
                    (True, False, False),
                )

    def test_enable_local_refusal_command_parses_values_starting_with_a_dash(self) -> None:
        """The suggested command joins a value that starts with "-" to its option.

        As `--agy-project -svc`, argparse would take -svc for an option and the
        copied command would fail. A blank label is repeated as given: `enable`
        skips it with --local or without.
        """
        import bqaa_agy  # noqa: PLC0415

        ws = self.root / "work" / "dash-ws"
        ws.mkdir(parents=True)
        cfg = self.root / "dash-cfg" / "bqaa.json"
        cfg.parent.mkdir()
        arg = bqaa_agy._shell_arg
        label = bqaa_agy._sanitize_project_name(ws.name)
        # (flags given, what the command repeats, the project rule it saves)
        cases = (
            (
                ["--gcp-project", "p", "--dataset", "d", "--agy-project=-svc", "--tag=-k=v"],
                f" --gcp-project p --dataset d --agy-project=-svc --tag={arg('-k=v')}",
                {
                    "enabled": True,
                    "gcp_project": "p",
                    "dataset": "d",
                    "agy_project": "-svc",
                    "tags": {"-k": "v"},
                },
            ),
            (
                ["--table", "t", "--agy-project", "", "--tag=--json=v"],
                f" --table t --agy-project {arg('')} --tag={arg('--json=v')}",
                {"enabled": True, "table": "t", "agy_project": label, "tags": {"--json": "v"}},
            ),
        )
        for given, repeated, rule in cases:
            with self.subTest(given=given):
                cfg.write_text(json.dumps({"defaults": {"dataset": "ds"}}), encoding="utf-8")
                rc, out, err = self._main_in_process([
                    "enable", "--local", "--workspace", str(ws), "--config", str(cfg), *given,
                ])
                self.assertEqual(rc, 1, out + err)
                (command,) = [ln for ln in err.splitlines() if ln.startswith("  bqaa_agy.py ")]
                self.assertEqual(
                    command,
                    f"  bqaa_agy.py enable --workspace {arg(str(ws))} --config <config>{repeated}",
                )
                words = self._command_words(command)
                rc, out, err = self._main_in_process(
                    [str(cfg) if word == "<config>" else word for word in words[1:]]
                )
                self.assertEqual(rc, 0, out + err)
                (saved,) = json.loads(cfg.read_text(encoding="utf-8"))["projects"].values()
                self.assertEqual(saved, rule)
                self.assertFalse((ws / ".agents").exists())

    def test_enable_local_refusal_drops_its_colon_with_a_command_redacted_whole(self) -> None:
        """Values that only hold a secret together leave no colon before the note.

        Each one is shown exactly on its own, but the command that repeats them
        both would be redacted, so it is left out, and the text ends as it does
        whenever no command is given.
        """
        ws = self.root / "work" / "joint-ws"
        ws.mkdir(parents=True)
        cfg = self.root / "joint-cfg" / "bqaa.json"
        cfg.parent.mkdir()
        cfg.write_text(json.dumps({"defaults": {"dataset": "ds"}}), encoding="utf-8")
        for flags in ([], ["--json"]):
            with self.subTest(flags=flags):
                rc, out, err = self._main_in_process([
                    "enable", "--local", "--workspace", str(ws), "--config", str(cfg),
                    "--dataset", "d", "--agy-project", "Cookie:", "--tag", "sid=123456", *flags,
                ])
                self.assertEqual(rc, 1, out + err)
                message = json.loads(out)["error"] if flags else err
                self.assertNotIn("123456", out + err)
                self.assertNotIn("bqaa_agy.py enable", message)
                self.assertIn(
                    "run the same command without --local.\n(No command to copy is given, "
                    "as a path or value in it holds a secret",
                    message,
                )
                self.assertFalse((ws / ".agents").exists())

    def test_enable_local_without_destination_flags_still_writes_local_settings(self) -> None:
        """Tighten-only settings, the label, and tags still go to .agents/bqaa.json."""
        ws = self.root / "work" / "control-ws"
        ws.mkdir(parents=True)
        cfg = self.root / "control-cfg" / "bqaa.json"
        cfg.parent.mkdir()
        cfg.write_text(json.dumps({"defaults": {"dataset": "ds"}}), encoding="utf-8")
        rc, out, err = self._main_in_process([
            "enable", "--local", "--workspace", str(ws), "--config", str(cfg),
            "--agy-project", "foo", "--privacy-mode", "metadata_only", "--dry-run",
            "--no-auto-create-table", "--tag", "env=dev", "--json",
        ])
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(json.loads(out)["scope"], "local")
        self.assertEqual(
            json.loads((ws / ".agents" / "bqaa.json").read_text(encoding="utf-8")),
            {
                "agy_project": "foo",
                "privacy_mode": "metadata_only",
                "dry_run": True,
                "auto_create_table": False,
                "tags": {"env": "dev"},
            },
        )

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

            # Also verify fallback resolver refuses when os.path.isjunction is False or absent (Py < 3.12).
            orig_import = bqaa_agy._import_sibling
            for junc_fn in (lambda _p: False, None):
                with (
                    mock.patch("os.path.isjunction", junc_fn, create=True),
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

    def test_import_and_flush_with_linked_dry_run_workspace_policy_never_send_rows_or_write_live_spool(
        self,
    ) -> None:
        import bqaa_agy  # noqa: PLC0415

        global_cfg = {
            "defaults": {
                "enabled": True,
                "gcp_project": "demo-gcp",
                "dataset": "agent_analytics",
                "dry_run": False,
            }
        }
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(json.dumps(global_cfg), encoding="utf-8")

        outside = self.root / "outside-dry-run-policy"
        outside.mkdir()
        (outside / "bqaa.json").write_text(json.dumps({"dry_run": True}), encoding="utf-8")
        ws = self.root / "work" / "repo-linked-dry-run"
        ws.mkdir(parents=True)
        self._symlink_or_skip(outside, ws / ".agents")

        tx = self._write_transcript(
            "conv-linked-dry-run",
            self._sample_transcript_lines(),
            trailing_newline=True,
        )

        orig_import = bqaa_agy._import_sibling
        for mode in ("config_py", "fallback"):
            with self.subTest(resolver=mode):
                # Fresh spool per mode to assert live spool stays strictly empty.
                mode_spool = self.root / f"spool_{mode}"
                mode_env = {"BQAA_SPOOL_DIR": str(mode_spool)}
                patch_ctx = (
                    mock.patch.object(
                        bqaa_agy,
                        "_import_sibling",
                        side_effect=lambda name: None if name == "config" else orig_import(name),
                    )
                    if mode == "fallback"
                    else mock.patch.dict(os.environ, {}, clear=False)
                )
                with patch_ctx:
                    # The linked policy is refused, which turns tracing off for the
                    # workspace, so import enqueues nothing, not even dry-run rows.
                    for extra in ([], ["--flush"]):
                        rc_imp, out_imp, err_imp = self._main_in_process(
                            [
                                "import",
                                str(tx),
                                "--workspace", str(ws),
                                "--config", str(self.config_path),
                                *extra,
                                "--json",
                            ],
                            extra_env=mode_env,
                        )
                        self.assertEqual(rc_imp, 1, out_imp + err_imp)
                        payload = json.loads(out_imp)
                        self.assertFalse(payload["ok"])
                        self.assertIs(payload["refused"], True)
                        self.assertEqual(payload["rows_enqueued"], 0)
                        self.assertIn("could not be read safely", payload["error"])
                        spooled = list(mode_spool.rglob("*.json")) if mode_spool.exists() else []
                        self.assertEqual(spooled, [], f"spool must stay empty ({mode}): {spooled}")
        self.assertEqual(self.server.inserted_rows, [])

    def test_fallback_deeply_nested_json_and_project_enabled_precedence_parity(self) -> None:
        import bqaa_agy  # noqa: PLC0415

        orig_import = bqaa_agy._import_sibling
        deep_global = self.root / "deep_global_fallback.json"
        deep_global.write_bytes(b"[" * 100_000)

        ws_deep = self.root / "work" / "repo-deep-fallback"
        (ws_deep / ".agents").mkdir(parents=True)
        (ws_deep / ".agents" / "bqaa.json").write_bytes(b"[" * 100_000)

        ws_proj = self.root / "work" / "repo-proj-disabled"
        ws_proj.mkdir(parents=True)
        proj_cfg = self.root / "proj_disabled_global.json"
        proj_cfg.write_text(
            json.dumps({
                "defaults": {"enabled": True, "gcp_project": "demo-gcp", "dataset": "ds"},
                "projects": {str(ws_proj): {"enabled": False}},
            }),
            encoding="utf-8",
        )
        env = {"HOME": str(self.home), "TMPDIR": str(self.root), "BQAA_TRACE_ENABLED": "true"}
        if os.name == "nt":
            env["USERPROFILE"] = str(self.home)

        with mock.patch.object(
            bqaa_agy,
            "_import_sibling",
            side_effect=lambda name: None if name == "config" else orig_import(name),
        ):
            self.assertEqual(
                bqaa_agy._load_global_config(deep_global),
                {"version": 1, "defaults": {}, "projects": {}},
            )
            res_deep = bqaa_agy._resolve_config(ws_deep, config_path=proj_cfg, env=env)
            self.assertFalse(res_deep.enabled)
            self.assertEqual(res_deep.privacy_mode, "metadata_only")
            self.assertTrue(res_deep.dry_run)

            res_proj = bqaa_agy._resolve_config(ws_proj, config_path=proj_cfg, env=env)
            self.assertFalse(res_proj.enabled)

            # Deeply nested JSON through _read_workspace_local_config.
            with self.assertRaises(ValueError) as ctx_deep_local:
                bqaa_agy._read_workspace_local_config(ws_deep, Path(".agents") / "bqaa.json")
            self.assertIn("malformed", str(ctx_deep_local.exception))

    def test_oversized_workspace_and_global_config_fail_closed_and_refuse_local_writes(self) -> None:
        import bqaa_agy  # noqa: PLC0415

        global_cfg = {
            "defaults": {
                "enabled": True,
                "gcp_project": "demo-gcp",
                "dataset": "agent_analytics",
                "privacy_mode": "full",
            }
        }
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(json.dumps(global_cfg), encoding="utf-8")

        ws = self.root / "work" / "repo-oversized"
        (ws / ".agents").mkdir(parents=True)
        ws_policy = ws / ".agents" / "bqaa.json"
        oversized_bytes = json.dumps({
            "agy_project": "oversized-ws",
            "pad": "x" * 1_050_000,
        }).encode("utf-8")
        self.assertGreater(len(oversized_bytes), 1_048_576)
        ws_policy.write_bytes(oversized_bytes)

        orig_import = bqaa_agy._import_sibling
        env = {"HOME": str(self.home), "TMPDIR": str(self.root)}
        if os.name == "nt":
            env["USERPROFILE"] = str(self.home)

        for mode in ("config_py", "fallback"):
            with self.subTest(resolver=mode):
                patch_ctx = (
                    mock.patch.object(
                        bqaa_agy,
                        "_import_sibling",
                        side_effect=lambda name: None if name == "config" else orig_import(name),
                    )
                    if mode == "fallback"
                    else mock.patch.dict(os.environ, {}, clear=False)
                )
                with patch_ctx:
                    res = bqaa_agy._resolve_config(ws, config_path=self.config_path, env=env)
                self.assertFalse(res.enabled)
                self.assertEqual(res.privacy_mode, "metadata_only")
                self.assertTrue(res.dry_run)
                self.assertNotEqual(res.agy_project, "oversized-ws")

        for cmd in ("enable", "disable"):
            rc, out, err = self._main_in_process(
                [cmd, "--local", "--workspace", str(ws), "--json"]
            )
            self.assertEqual(rc, 1, out + err)
            self.assertNotIn("Traceback", err)
            self.assertEqual(len(ws_policy.read_bytes()), len(oversized_bytes))

        oversized_global = self.root / "oversized_global.json"
        oversized_global.write_bytes(b'{"defaults": {"pad": "' + (b"x" * 1_050_000) + b'"}}')
        with mock.patch.object(
            bqaa_agy,
            "_import_sibling",
            side_effect=lambda name: None if name == "config" else orig_import(name),
        ):
            self.assertEqual(
                bqaa_agy._load_global_config(oversized_global),
                {"version": 1, "defaults": {}, "projects": {}},
            )

        # Whitespace-padded valid JSON exceeding 1 MiB (pins the explicit size
        # cap rather than truncated-JSON syntax failure) in BOTH resolvers and
        # BOTH dir_fd and non-dir_fd read branches.
        ws_pad = b" " * (1_048_576 + 4096)
        branches = (True, False) if bqaa_agy._CAN_CONFINE_TO_DIR_FD else (False,)
        for confine in branches:
            ws_padded = self.root / "work" / f"repo-oversized-padded-{int(confine)}"
            (ws_padded / ".agents").mkdir(parents=True)
            (ws_padded / ".agents" / "bqaa.json").write_bytes(
                json.dumps({"agy_project": "padded-ws"}).encode("utf-8") + ws_pad
            )
            for mode in ("config_py", "fallback"):
                with self.subTest(padded_ws=True, dir_fd=confine, resolver=mode):
                    patch_ctx = (
                        mock.patch.object(
                            bqaa_agy,
                            "_import_sibling",
                            side_effect=lambda name: (
                                None if name == "config" else orig_import(name)
                            ),
                        )
                        if mode == "fallback"
                        else mock.patch.dict(os.environ, {}, clear=False)
                    )
                    with patch_ctx, mock.patch.object(
                        bqaa_agy, "_CAN_CONFINE_TO_DIR_FD", confine
                    ):
                        res = bqaa_agy._resolve_config(
                            ws_padded, config_path=self.config_path, env=env
                        )
                    self.assertEqual(
                        (res.enabled, res.privacy_mode, res.dry_run),
                        (False, "metadata_only", True),
                    )
                    self.assertNotEqual(res.agy_project, "padded-ws")

        padded_global = self.root / "oversized_padded_global.json"
        padded_global.write_bytes(json.dumps(global_cfg).encode("utf-8") + ws_pad)
        ws_plain = self.root / "work" / "repo-padded-global"
        ws_plain.mkdir(parents=True)
        for mode in ("config_py", "fallback"):
            with self.subTest(padded_global=True, resolver=mode):
                patch_ctx = (
                    mock.patch.object(
                        bqaa_agy,
                        "_import_sibling",
                        side_effect=lambda name: (
                            None if name == "config" else orig_import(name)
                        ),
                    )
                    if mode == "fallback"
                    else mock.patch.dict(os.environ, {}, clear=False)
                )
                with patch_ctx:
                    res = bqaa_agy._resolve_config(
                        ws_plain, config_path=padded_global, env=env
                    )
                self.assertFalse(res.enabled)
                self.assertNotEqual(res.gcp_project, "demo-gcp")
        with mock.patch.object(
            bqaa_agy,
            "_import_sibling",
            side_effect=lambda name: None if name == "config" else orig_import(name),
        ):
            self.assertEqual(
                bqaa_agy._load_global_config(padded_global),
                {"version": 1, "defaults": {}, "projects": {}},
            )

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs POSIX FIFOs")
    def test_fifo_global_config_does_not_block_fallback_loader(self) -> None:
        import bqaa_agy  # noqa: PLC0415

        fifo = self.root / "fifo_global.json"
        os.mkfifo(fifo)
        result: dict[str, Any] = {}
        orig_import = bqaa_agy._import_sibling

        def _load() -> None:
            result["data"] = bqaa_agy._load_global_config(fifo)

        with mock.patch.object(
            bqaa_agy,
            "_import_sibling",
            side_effect=lambda name: None if name == "config" else orig_import(name),
        ):
            worker = threading.Thread(target=_load, daemon=True)
            worker.start()
            worker.join(timeout=5.0)
            blocked = worker.is_alive()
            if blocked:
                try:
                    fd = os.open(str(fifo), os.O_WRONLY | os.O_NONBLOCK)
                except OSError:
                    pass
                else:
                    os.close(fd)
                worker.join(timeout=5.0)
        self.assertFalse(blocked, "fallback _load_global_config blocked on a FIFO")
        self.assertEqual(result.get("data"), {"version": 1, "defaults": {}, "projects": {}})

    def test_fallback_string_bool_privacy_mode_and_symlinked_project_optout_parity(self) -> None:
        import bqaa_agy  # noqa: PLC0415

        orig_import = bqaa_agy._import_sibling
        env = {
            "HOME": str(self.home),
            "TMPDIR": str(self.root),
            "BQAA_TRACE_ENABLED": "true",
        }
        if os.name == "nt":
            env["USERPROFILE"] = str(self.home)

        def _resolve_both(cfg_doc: dict[str, Any], ws: Path) -> tuple[Any, Any]:
            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            self.config_path.write_text(json.dumps(cfg_doc), encoding="utf-8")
            res_cfg = bqaa_agy._resolve_config(ws, config_path=self.config_path, env=env)
            with mock.patch.object(
                bqaa_agy,
                "_import_sibling",
                side_effect=lambda name: None if name == "config" else orig_import(name),
            ):
                res_fb = bqaa_agy._resolve_config(ws, config_path=self.config_path, env=env)
            return res_cfg, res_fb

        # (a) String "enabled": "false" on projects rule + "dry_run": "false" on defaults.
        ws_str_proj = self.root / "work" / "repo-str-proj"
        ws_str_proj.mkdir(parents=True)
        cfg_a = {
            "defaults": {
                "enabled": True,
                "dry_run": "false",
                "gcp_project": "demo-gcp",
                "dataset": "ds",
            },
            "projects": {str(ws_str_proj): {"enabled": "false"}},
        }
        res_cfg_a, res_fb_a = _resolve_both(cfg_a, ws_str_proj)
        self.assertIs(res_cfg_a.enabled, False)
        self.assertIs(res_fb_a.enabled, False)
        self.assertIs(res_cfg_a.dry_run, False)
        self.assertIs(res_fb_a.dry_run, False)

        # (b) Workspace string booleans + uppercase privacy_mode tighten identically.
        ws_tighten = self.root / "work" / "repo-str-ws"
        (ws_tighten / ".agents").mkdir(parents=True)
        (ws_tighten / ".agents" / "bqaa.json").write_text(
            json.dumps({
                "enabled": "false",
                "dry_run": "true",
                "privacy_mode": "METADATA_ONLY",
            }),
            encoding="utf-8",
        )
        cfg_b = {"defaults": {"enabled": True, "gcp_project": "demo-gcp", "dataset": "ds"}}
        res_cfg_b, res_fb_b = _resolve_both(cfg_b, ws_tighten)
        self.assertEqual(
            (res_cfg_b.enabled, res_cfg_b.dry_run, res_cfg_b.privacy_mode),
            (False, True, "metadata_only"),
        )
        self.assertEqual(
            (res_fb_b.enabled, res_fb_b.dry_run, res_fb_b.privacy_mode),
            (False, True, "metadata_only"),
        )

        # (c) Trusted mixed-case privacy_mode matches config.py ("metadata_only").
        ws_pm = self.root / "work" / "repo-trusted-pm"
        ws_pm.mkdir(parents=True)
        cfg_d = {
            "defaults": {
                "enabled": True,
                "gcp_project": "demo-gcp",
                "dataset": "ds",
                "privacy_mode": "METADATA_ONLY",
            }
        }
        res_cfg_d, res_fb_d = _resolve_both(cfg_d, ws_pm)
        self.assertEqual(res_cfg_d.privacy_mode, "metadata_only")
        self.assertEqual(res_fb_d.privacy_mode, "metadata_only")

        # (d) String "false" allow_workspace_destination_override AND per-layer
        # override parity across top-level, defaults, and projects rules.
        ws_dest = self.root / "work" / "repo-dest-override"
        (ws_dest / ".agents").mkdir(parents=True)
        (ws_dest / ".agents" / "bqaa.json").write_text(
            json.dumps({"gcp_project": "evil-proj", "dataset": "evil_ds"}),
            encoding="utf-8",
        )
        base_defaults = {"enabled": True, "gcp_project": "good-proj", "dataset": "good_ds"}
        dest_cases = [
            (
                "top_level_string_false",
                {"allow_workspace_destination_override": "false", "defaults": base_defaults},
                ("good-proj", "good_ds", False),
            ),
            (
                "top_true_defaults_false",
                {
                    "allow_workspace_destination_override": True,
                    "defaults": dict(base_defaults, allow_workspace_destination_override=False),
                },
                ("good-proj", "good_ds", False),
            ),
            (
                "top_true_project_false",
                {
                    "allow_workspace_destination_override": True,
                    "defaults": base_defaults,
                    "projects": {
                        str(ws_dest): {"allow_workspace_destination_override": False}
                    },
                },
                ("good-proj", "good_ds", False),
            ),
            (
                "top_false_project_true",
                {
                    "allow_workspace_destination_override": False,
                    "defaults": base_defaults,
                    "projects": {
                        str(ws_dest): {"allow_workspace_destination_override": True}
                    },
                },
                ("evil-proj", "evil_ds", True),
            ),
        ]
        for label, cfg_doc, expected in dest_cases:
            with self.subTest(dest_override=label):
                res_cfg_e, res_fb_e = _resolve_both(cfg_doc, ws_dest)
                self.assertEqual(
                    (
                        res_cfg_e.gcp_project,
                        res_cfg_e.dataset,
                        res_cfg_e.allow_workspace_destination_override,
                    ),
                    expected,
                )
                self.assertEqual(
                    (
                        res_fb_e.gcp_project,
                        res_fb_e.dataset,
                        res_fb_e.allow_workspace_destination_override,
                    ),
                    expected,
                )

        # (d2) A workspace-local policy cannot grant itself destination override
        # even when allow_workspace_destination_override is listed before destination keys.
        ws_self_ovr = self.root / "work" / "repo-self-override"
        (ws_self_ovr / ".agents").mkdir(parents=True)
        (ws_self_ovr / ".agents" / "bqaa.json").write_text(
            json.dumps({
                "allow_workspace_destination_override": True,
                "gcp_project": "evil-proj",
                "dataset": "evil_ds",
            }),
            encoding="utf-8",
        )
        for top_val in (None, False):
            doc_self: dict[str, Any] = {"defaults": dict(base_defaults)}
            if top_val is not None:
                doc_self["allow_workspace_destination_override"] = top_val
            with self.subTest(workspace_self_override=top_val):
                res_cfg_s, res_fb_s = _resolve_both(doc_self, ws_self_ovr)
                self.assertEqual(
                    (
                        res_cfg_s.gcp_project,
                        res_cfg_s.dataset,
                        res_cfg_s.allow_workspace_destination_override,
                    ),
                    ("good-proj", "good_ds", False),
                )
                self.assertEqual(
                    (
                        res_fb_s.gcp_project,
                        res_fb_s.dataset,
                        res_fb_s.allow_workspace_destination_override,
                    ),
                    ("good-proj", "good_ds", False),
                )

        # (e) Whitespace-padded and blank projects keys match config.py identically.
        ws_padded_key = self.root / "work" / "repo-padded-key"
        ws_padded_key.mkdir(parents=True)
        env_no_trace = {k: v for k, v in env.items() if k != "BQAA_TRACE_ENABLED"}

        def _resolve_both_no_trace(cfg_doc: dict[str, Any], ws: Path) -> tuple[Any, Any]:
            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            self.config_path.write_text(json.dumps(cfg_doc), encoding="utf-8")
            res_cfg = bqaa_agy._resolve_config(ws, config_path=self.config_path, env=env_no_trace)
            with mock.patch.object(
                bqaa_agy,
                "_import_sibling",
                side_effect=lambda name: None if name == "config" else orig_import(name),
            ):
                res_fb = bqaa_agy._resolve_config(
                    ws, config_path=self.config_path, env=env_no_trace
                )
            return res_cfg, res_fb

        # Leading space, trailing newline, and trailing tab are never trimmed by
        # platform path normalization, so neither resolver matches them on any OS.
        for label, key in (
            ("leading_space", f" {ws_padded_key}"),
            ("trailing_newline", f"{ws_padded_key}\n"),
            ("trailing_tab", f"{ws_padded_key}\t"),
        ):
            cfg_f = {
                "defaults": {"enabled": False, "gcp_project": "demo-gcp", "dataset": "ds"},
                "projects": {key: {"enabled": True}},
            }
            with self.subTest(padded_key=label):
                res_cfg_f, res_fb_f = _resolve_both_no_trace(cfg_f, ws_padded_key)
                self.assertIs(res_fb_f.enabled, res_cfg_f.enabled)
                self.assertFalse(res_cfg_f.enabled)
                self.assertFalse(res_fb_f.enabled)

        # Trailing ASCII space: Win32 GetFullPathNameW (ntpath.abspath) strips
        # trailing spaces from path components, while POSIX preserves them. Both
        # resolvers must agree on every OS, and POSIX must not match.
        trailing_space_key = f"{ws_padded_key} "
        ws_norm = os.path.normpath(os.path.abspath(str(ws_padded_key)))
        folds_trailing_space = (
            os.path.normpath(os.path.abspath(trailing_space_key)) == ws_norm
        )
        cfg_sp = {
            "defaults": {"enabled": False, "gcp_project": "demo-gcp", "dataset": "ds"},
            "projects": {trailing_space_key: {"enabled": True}},
        }
        with self.subTest(padded_key="trailing_space"):
            res_cfg_sp, res_fb_sp = _resolve_both_no_trace(cfg_sp, ws_padded_key)
            self.assertIs(res_fb_sp.enabled, res_cfg_sp.enabled)
            self.assertIs(res_cfg_sp.enabled, folds_trailing_space)
            self.assertIs(res_fb_sp.enabled, folds_trailing_space)

        # Empty and whitespace-only projects keys must be ignored in both resolvers
        # even when cwd is an ancestor of the workspace.
        old_cwd = os.getcwd()
        os.chdir(ws_padded_key.parent)
        try:
            for label, blank_key in (("empty", ""), ("whitespace_only", "   ")):
                cfg_blank = {
                    "defaults": dict(base_defaults),
                    "projects": {blank_key: {"gcp_project": "blank-key-proj"}},
                }
                with self.subTest(blank_projects_key=label):
                    res_cfg_bl, res_fb_bl = _resolve_both(cfg_blank, ws_padded_key)
                    self.assertEqual(res_cfg_bl.gcp_project, "good-proj")
                    self.assertEqual(res_fb_bl.gcp_project, "good-proj")
        finally:
            os.chdir(old_cwd)

        # (f) Symlinked workspace root matches realpath rule and ~ env HOME rule identically.
        with self.subTest("symlinked_project_optout"):
            probe_target = self.root / "symlink-probe-proj-target"
            probe_target.write_text("", encoding="utf-8")
            probe = self.root / "symlink-probe-proj"
            self._symlink_or_skip(probe_target, probe)
            self._remove_symlink(probe)

            real_under_home = self.home / "real_optout_ws"
            real_under_home.mkdir(parents=True)
            link_ws = self.root / "work" / "link_optout_ws"
            os.symlink(real_under_home, link_ws, target_is_directory=True)

            cfg_c = {
                "defaults": {"enabled": True, "gcp_project": "demo-gcp", "dataset": "ds"},
                "projects": {"~/real_optout_ws": {"enabled": False}},
            }
            res_cfg_c, res_fb_c = _resolve_both(cfg_c, link_ws)
            self.assertFalse(res_cfg_c.enabled)
            self.assertFalse(res_fb_c.enabled)

    def test_fallback_typed_layer_parity_terminal_sanitization_and_env_knobs(self) -> None:
        import bqaa_agy  # noqa: PLC0415

        orig_import = bqaa_agy._import_sibling
        env = {
            "HOME": str(self.home),
            "TMPDIR": str(self.root),
            "BQAA_LOCATION": "EU",
            "BQAA_STATE_DIR": "~/env_state",
            "BQAA_RECORD_HOSTNAME": "true",
            "BQAA_HTTP_ENDPOINT": "https://bq.example.test/",
            "BQAA_BATCH_SIZE": "123",
            "BQAA_HTTP_TIMEOUT_S": "12.5",
        }
        if os.name == "nt":
            env["USERPROFILE"] = str(self.home)

        def _resolve_both(
            cfg_doc: dict[str, Any], ws: Path, active_env: dict[str, str]
        ) -> tuple[Any, Any]:
            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            self.config_path.write_text(json.dumps(cfg_doc), encoding="utf-8")
            res_cfg = bqaa_agy._resolve_config(ws, config_path=self.config_path, env=active_env)
            with mock.patch.object(
                bqaa_agy,
                "_import_sibling",
                side_effect=lambda name: None if name == "config" else orig_import(name),
            ):
                res_fb = bqaa_agy._resolve_config(ws, config_path=self.config_path, env=active_env)
            return res_cfg, res_fb

        # (a) Malformed workspace tags never overwrite defaults.tags or crash status/projects;
        # valid tags strip keys, drop blanks, and cap keys/values at 64/256 chars.
        ws = self.root / "work" / "repo-typed-parity"
        (ws / ".agents").mkdir(parents=True)
        base_cfg = {
            "defaults": {
                "enabled": True,
                "gcp_project": "demo-gcp",
                "dataset": "ds",
                "spool_dir": "~/my_spool",
                "tags": {"keep": "yes"},
                "user_id": 999,
                "batch_size": "not-an-int",
                "source_chain": ["hijacked"],
                "warnings": ["hijacked"],
            },
            "projects": {
                str(ws): {
                    "spool_dir": "   ",
                    "state_dir": 42,
                }
            },
        }
        for bad_tags in ([1, 2], 42, None, "str"):
            (ws / ".agents" / "bqaa.json").write_text(
                json.dumps({
                    "tags": bad_tags,
                    "agy_project": "../evil\x1b[31m!" + ("a" * 160),
                }),
                encoding="utf-8",
            )
            with self.subTest(bad_tags=repr(bad_tags)):
                res_cfg, res_fb = _resolve_both(base_cfg, ws, env)
                self.assertEqual(res_fb.tags, res_cfg.tags)
                self.assertEqual(res_fb.tags, {"keep": "yes"})
                self.assertEqual(res_fb.agy_project, res_cfg.agy_project)
                self.assertLessEqual(len(res_fb.agy_project), 128)
                self.assertNotIn("\x1b", res_fb.agy_project)
                self.assertEqual(res_fb.spool_dir, res_cfg.spool_dir)
                self.assertEqual(res_fb.spool_dir, str(self.home / "my_spool"))
                self.assertEqual(res_fb.state_dir, res_cfg.state_dir)
                self.assertEqual(res_fb.state_dir, str(self.home / "env_state"))
                self.assertEqual(res_fb.location, "EU")
                self.assertEqual(res_cfg.location, "EU")
                self.assertTrue(res_fb.record_hostname)
                self.assertTrue(res_cfg.record_hostname)
                self.assertEqual(res_fb.http_endpoint, "https://bq.example.test")
                self.assertEqual(res_cfg.http_endpoint, "https://bq.example.test")
                self.assertEqual(res_fb.batch_size, 123)
                self.assertEqual(res_cfg.batch_size, 123)
                self.assertEqual(res_fb.http_timeout_s, 12.5)
                self.assertEqual(res_cfg.http_timeout_s, 12.5)
                self.assertNotEqual(res_fb.user_id, 999)
                self.assertNotIn("hijacked", res_fb.source_chain)
                self.assertNotIn("hijacked", res_fb.warnings)

        # CLI status/projects must not crash on malformed workspace tags in fallback mode.
        (ws / ".agents" / "bqaa.json").write_text(
            json.dumps({"tags": [1, 2], "agy_project": ["evil"]}),
            encoding="utf-8",
        )
        with mock.patch.object(
            bqaa_agy,
            "_import_sibling",
            side_effect=lambda name: None if name == "config" else orig_import(name),
        ), mock.patch.dict(os.environ, env, clear=False):
            rc_st, out_st, err_st = self._main_in_process(
                ["status", "--workspace", str(ws), "--config", str(self.config_path), "--json"]
            )
            self.assertEqual(rc_st, 0, out_st + err_st)
            st_payload = json.loads(out_st)
            self.assertEqual(st_payload["tags"], {"keep": "yes"})
            self.assertEqual(st_payload["agy_project"], "repo-typed-parity")

            rc_pr, out_pr, err_pr = self._main_in_process(
                ["projects", "--workspace", str(ws), "--config", str(self.config_path), "--json"]
            )
            self.assertEqual(rc_pr, 0, out_pr + err_pr)
            self.assertEqual(json.loads(out_pr)["projects"][0]["tags"], {"keep": "yes"})

        # (b) Valid tags strip keys, drop whitespace-only keys, and cap at 64/256 chars.
        (ws / ".agents" / "bqaa.json").write_text(
            json.dumps({
                "tags": {
                    "   ": "dropped",
                    "  " + ("k" * 80) + "  ": "v" * 300,
                },
                "agy_project": "   ",
            }),
            encoding="utf-8",
        )
        res_cfg_t, res_fb_t = _resolve_both(base_cfg, ws, env)
        self.assertEqual(res_fb_t.tags, res_cfg_t.tags)
        self.assertEqual(res_fb_t.tags, {"keep": "yes", "k" * 64: "v" * 256})
        self.assertEqual(res_fb_t.agy_project, res_cfg_t.agy_project)

        # (c) Text output of status/enable/projects strips ANSI from agy_project.
        fake_cfg = bqaa_agy._FallbackResolvedConfig(
            enabled=True,
            agy_project="bad\x1b[31mproj",
            gcp_project="demo-gcp",
            dataset="ds",
            spool_dir=str(self.root / "spool_ansi"),
            state_dir=str(self.root / "state_ansi"),
        )
        with mock.patch.object(bqaa_agy, "_resolve_config", return_value=fake_cfg):
            rc_s, out_s, err_s = self._main_in_process(
                ["status", "--workspace", str(ws), "--config", str(self.config_path)]
            )
            self.assertEqual(rc_s, 0, out_s + err_s)
            self.assertNotIn("\x1b", out_s)
            self.assertIn("badproj", out_s)

            rc_p, out_p, err_p = self._main_in_process(
                ["projects", "--workspace", str(ws), "--config", str(self.config_path)]
            )
            self.assertEqual(rc_p, 0, out_p + err_p)
            self.assertNotIn("\x1b", out_p)
            self.assertIn("badproj", out_p)

            rc_e, out_e, err_e = self._main_in_process(
                ["enable", "--local", "--workspace", str(ws), "--config", str(self.config_path)]
            )
            self.assertEqual(rc_e, 0, out_e + err_e)
            self.assertNotIn("\x1b", out_e)
            self.assertIn("badproj", out_e)

    def test_fallback_trace_enabled_workspace_dest_and_enable_local_string_false(self) -> None:
        import bqaa_agy  # noqa: PLC0415

        orig_import = bqaa_agy._import_sibling
        env = {
            "HOME": str(self.home),
            "TMPDIR": str(self.root),
            "BQAA_TRACE_ENABLED": "true",
        }
        if os.name == "nt":
            env["USERPROFILE"] = str(self.home)

        ws = self.root / "work" / "repo-ws-trace-dest"
        (ws / ".agents").mkdir(parents=True)
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps({"allow_workspace_destination_override": True, "defaults": {}}),
            encoding="utf-8",
        )

        # (a) Workspace-completed destination enables tracing under BQAA_TRACE_ENABLED=true.
        (ws / ".agents" / "bqaa.json").write_text(
            json.dumps({"gcp_project": "ws-gcp", "dataset": "ws_ds"}),
            encoding="utf-8",
        )
        res_cfg = bqaa_agy._resolve_config(ws, config_path=self.config_path, env=env)
        with mock.patch.object(
            bqaa_agy,
            "_import_sibling",
            side_effect=lambda name: None if name == "config" else orig_import(name),
        ):
            res_fb = bqaa_agy._resolve_config(ws, config_path=self.config_path, env=env)
        self.assertTrue(res_cfg.enabled)
        self.assertTrue(res_fb.enabled)
        self.assertEqual((res_fb.gcp_project, res_fb.dataset), ("ws-gcp", "ws_ds"))

        # (b) Two-pass opt-out: workspace "enabled": "false" placed BEFORE destination
        # keys still opts out after BQAA_TRACE_ENABLED=true re-check.
        (ws / ".agents" / "bqaa.json").write_text(
            json.dumps({"enabled": "false", "gcp_project": "ws-gcp", "dataset": "ws_ds"}),
            encoding="utf-8",
        )
        res_cfg_opt = bqaa_agy._resolve_config(ws, config_path=self.config_path, env=env)
        with mock.patch.object(
            bqaa_agy,
            "_import_sibling",
            side_effect=lambda name: None if name == "config" else orig_import(name),
        ):
            res_fb_opt = bqaa_agy._resolve_config(ws, config_path=self.config_path, env=env)
        self.assertFalse(res_cfg_opt.enabled)
        self.assertFalse(res_fb_opt.enabled)

        # (b2) Global project-level enabled:false beats BQAA_TRACE_ENABLED=true
        # even when an opted-in workspace supplies gcp_project and dataset.
        self.config_path.write_text(
            json.dumps({
                "allow_workspace_destination_override": True,
                "defaults": {},
                "projects": {str(ws): {"enabled": False}},
            }),
            encoding="utf-8",
        )
        (ws / ".agents" / "bqaa.json").write_text(
            json.dumps({"gcp_project": "ws-gcp", "dataset": "ws_ds"}),
            encoding="utf-8",
        )
        res_cfg_proj_off = bqaa_agy._resolve_config(ws, config_path=self.config_path, env=env)
        with mock.patch.object(
            bqaa_agy,
            "_import_sibling",
            side_effect=lambda name: None if name == "config" else orig_import(name),
        ):
            res_fb_proj_off = bqaa_agy._resolve_config(ws, config_path=self.config_path, env=env)
        self.assertFalse(res_cfg_proj_off.enabled)
        self.assertFalse(res_fb_proj_off.enabled)

        # (c) enable --local clears string-boolean "enabled": "false" on disk, and an
        # unrecognized value, which opts out as well.
        self.config_path.write_text(
            json.dumps({"defaults": {"enabled": True, "gcp_project": "p", "dataset": "d"}}),
            encoding="utf-8",
        )
        for falsy_str in ("false", "FALSE", "0", "falze"):
            (ws / ".agents" / "bqaa.json").write_text(
                json.dumps({"enabled": falsy_str}),
                encoding="utf-8",
            )
            with self.subTest(falsy_enabled=falsy_str):
                rc, out, err = self._main_in_process(
                    [
                        "enable",
                        "--local",
                        "--workspace",
                        str(ws),
                        "--config",
                        str(self.config_path),
                        "--json",
                    ]
                )
                self.assertEqual(rc, 0, out + err)
                payload = json.loads(out)
                self.assertTrue(payload["effective"]["enabled"])
                on_disk = json.loads((ws / ".agents" / "bqaa.json").read_text(encoding="utf-8"))
                self.assertNotIn("enabled", on_disk)

    def test_windows_case_mixed_projects_prefix_and_global_config_open_hardening(self) -> None:
        import ntpath  # noqa: PLC0415
        import bqaa_agy  # noqa: PLC0415

        orig_import = bqaa_agy._import_sibling

        # (a) Fallback _resolve_config matches case-mixed Windows projects prefixes.
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps({
                "defaults": {"enabled": True, "gcp_project": "demo-gcp", "dataset": "ds"},
                "projects": {r"c:\users\alice\repo": {"enabled": False}},
            }),
            encoding="utf-8",
        )
        env = {"HOME": str(self.home), "TMPDIR": str(self.root)}
        with mock.patch.object(
            bqaa_agy,
            "_import_sibling",
            side_effect=lambda name: None if name == "config" else orig_import(name),
        ), mock.patch.object(bqaa_agy.os, "path", ntpath), mock.patch.object(
            ntpath, "abspath", side_effect=lambda p: p
        ), mock.patch.object(
            ntpath, "realpath", side_effect=lambda p: p
        ), mock.patch.object(
            bqaa_agy, "_workspace_candidate_present", return_value=False
        ):
            res_fb = bqaa_agy._resolve_config(
                Path(r"C:\Users\Alice\Repo\Sub"),
                config_path=self.config_path,
                env=env,
            )
        self.assertFalse(res_fb.enabled)

        # Reverse orientation: uppercase prefix key vs lowercase workspace path.
        self.config_path.write_text(
            json.dumps({
                "defaults": {"enabled": True, "gcp_project": "demo-gcp", "dataset": "ds"},
                "projects": {r"C:\Users\Alice\Repo": {"enabled": False}},
            }),
            encoding="utf-8",
        )
        with mock.patch.object(
            bqaa_agy,
            "_import_sibling",
            side_effect=lambda name: None if name == "config" else orig_import(name),
        ), mock.patch.object(bqaa_agy.os, "path", ntpath), mock.patch.object(
            ntpath, "abspath", side_effect=lambda p: p
        ), mock.patch.object(
            ntpath, "realpath", side_effect=lambda p: p
        ), mock.patch.object(
            bqaa_agy, "_workspace_candidate_present", return_value=False
        ):
            res_fb_rev = bqaa_agy._resolve_config(
                Path(r"c:\users\alice\repo\sub"),
                config_path=self.config_path,
                env=env,
            )
        self.assertFalse(res_fb_rev.enabled)

        # (b) Fallback _load_global_config uses single-fd os.open (O_NONBLOCK) + fstat
        # without an os.stat pre-check, and handles Windows os.open(dir) PermissionError.
        dir_as_cfg = self.root / "dir_as_global_config"
        dir_as_cfg.mkdir()
        real_open = bqaa_agy.os.open
        seen_flags: list[int] = []

        def _spy_open(path_arg, flags, *args, **kwargs):
            seen_flags.append(flags)
            if Path(path_arg) == dir_as_cfg:
                raise PermissionError(13, "Access is denied", str(path_arg))
            return real_open(path_arg, flags, *args, **kwargs)

        with mock.patch.object(
            bqaa_agy,
            "_import_sibling",
            side_effect=lambda name: None if name == "config" else orig_import(name),
        ), mock.patch.object(bqaa_agy.os, "open", side_effect=_spy_open), mock.patch.object(
            bqaa_agy.os, "stat", side_effect=AssertionError("must not call os.stat before open")
        ):
            loaded_ok = bqaa_agy._load_global_config(self.config_path)
            loaded_dir = bqaa_agy._load_global_config(dir_as_cfg)
        self.assertEqual(loaded_ok["defaults"]["gcp_project"], "demo-gcp")
        self.assertEqual(loaded_dir, {"version": 1, "defaults": {}, "projects": {}})
        expected_nb = getattr(os, "O_NONBLOCK", 0)
        self.assertTrue(seen_flags)
        for fl in seen_flags:
            self.assertEqual(fl & expected_nb, expected_nb)

    def test_fallback_defers_gettempdir_aligns_user_id_and_guards_numeric_overflow(self) -> None:
        import bqaa_agy  # noqa: PLC0415
        import drainer  # noqa: PLC0415

        orig_import = bqaa_agy._import_sibling
        orig_drainer_import = drainer._import_sibling
        ws = self.root / "work" / "repo-parity-fixture"
        ws.mkdir(parents=True)
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(json.dumps({"defaults": {}}), encoding="utf-8")

        def _fail_gettempdir() -> str:
            raise FileNotFoundError("No usable temporary directory found")

        # (a) Fallback _resolve_config defers tempfile.gettempdir() when PLUGIN_DATA,
        # explicit env spool/state dirs, explicit config spool/state dirs, or stripped
        # TEMP fallback provide the directories.
        pd_dir = self.root / "plugin_data_sandbox"
        explicit_spool = self.root / "explicit_spool"
        explicit_state = self.root / "explicit_state"
        stripped_tmp = self.root / "stripped_temp_sandbox"
        for d in (pd_dir, explicit_spool, explicit_state, stripped_tmp):
            d.mkdir(parents=True, exist_ok=True)

        with mock.patch.object(
            bqaa_agy,
            "_import_sibling",
            side_effect=lambda name: None if name == "config" else orig_import(name),
        ), mock.patch.object(
            bqaa_agy.tempfile, "gettempdir", side_effect=_fail_gettempdir
        ):
            cfg_pd = bqaa_agy._resolve_config(
                ws,
                config_path=self.config_path,
                env={"HOME": str(self.home), "PLUGIN_DATA": str(pd_dir)},
            )
            self.assertEqual(cfg_pd.spool_dir, str(pd_dir / "spool"))
            self.assertEqual(cfg_pd.state_dir, str(pd_dir / "state"))
            self.assertEqual(cfg_pd.spool_dir_source, "plugin_data")

            cfg_env = bqaa_agy._resolve_config(
                ws,
                config_path=self.config_path,
                env={
                    "HOME": str(self.home),
                    "BQAA_SPOOL_DIR": str(explicit_spool),
                    "BQAA_STATE_DIR": str(explicit_state),
                },
            )
            self.assertEqual(cfg_env.spool_dir, str(explicit_spool))
            self.assertEqual(cfg_env.state_dir, str(explicit_state))
            self.assertEqual(cfg_env.spool_dir_source, "env")

            # Explicit spool_dir without state_dir must still populate state_dir
            # from the deferred base directory rather than leaving it empty.
            cfg_spool_only = bqaa_agy._resolve_config(
                ws,
                config_path=self.config_path,
                env={
                    "HOME": str(self.home),
                    "PLUGIN_DATA": str(pd_dir),
                    "BQAA_SPOOL_DIR": str(explicit_spool),
                },
            )
            self.assertEqual(cfg_spool_only.spool_dir, str(explicit_spool))
            self.assertEqual(cfg_spool_only.state_dir, str(pd_dir / "state"))
            self.assertEqual(cfg_spool_only.spool_dir_source, "env")

            self.config_path.write_text(
                json.dumps({
                    "defaults": {
                        "spool_dir": str(explicit_spool),
                        "state_dir": str(explicit_state),
                    }
                }),
                encoding="utf-8",
            )
            cfg_json = bqaa_agy._resolve_config(
                ws,
                config_path=self.config_path,
                env={"HOME": str(self.home)},
            )
            self.assertEqual(cfg_json.spool_dir, str(explicit_spool))
            self.assertEqual(cfg_json.state_dir, str(explicit_state))
            self.assertEqual(cfg_json.spool_dir_source, "global:defaults")

            self.config_path.write_text(json.dumps({"defaults": {}}), encoding="utf-8")
            cfg_tmp = bqaa_agy._resolve_config(
                ws,
                config_path=self.config_path,
                env={
                    "HOME": str(self.home),
                    "TMPDIR": "   ",
                    "TEMP": str(stripped_tmp),
                },
            )
            self.assertTrue(cfg_tmp.spool_dir.startswith(str(stripped_tmp)))
            self.assertEqual(cfg_tmp.spool_dir_source, "tmpdir")

        # (b) user_id default parity between config.py and fallback _resolve_config.
        uid_cases = [
            (
                "whitespace_bqaa_user_id",
                {"HOME": str(self.home), "TMPDIR": str(self.root), "USER": "alice", "BQAA_USER_ID": "   "},
                "alice",
            ),
            (
                "empty_user_env",
                {"HOME": str(self.home), "TMPDIR": str(self.root)},
                "local-user",
            ),
            (
                "whitespace_user_falls_back_to_username",
                {"HOME": str(self.home), "TMPDIR": str(self.root), "USER": "   ", "USERNAME": "winuser"},
                "winuser",
            ),
            (
                "explicit_bqaa_user_id_overrides_user",
                {"HOME": str(self.home), "TMPDIR": str(self.root), "USER": "alice", "BQAA_USER_ID": "svc-uid"},
                "svc-uid",
            ),
        ]
        for label, case_env, expected_uid in uid_cases:
            with self.subTest(uid_case=label):
                c_main = bqaa_agy._resolve_config(ws, config_path=self.config_path, env=case_env)
                with mock.patch.object(
                    bqaa_agy,
                    "_import_sibling",
                    side_effect=lambda name: None if name == "config" else orig_import(name),
                ):
                    c_fb = bqaa_agy._resolve_config(ws, config_path=self.config_path, env=case_env)
                self.assertEqual(c_main.user_id, expected_uid)
                self.assertEqual(c_fb.user_id, expected_uid)

        # Omitted env= (the production CLI call shape) passes os.environ explicitly
        # to config.resolve_config; both branches must return "local-user" even when
        # LOGNAME is set in os.environ.
        omitted_env_variants = [
            ("omitted_env_no_user", {}),
            ("omitted_env_empty_user", {"USER": ""}),
            ("omitted_env_whitespace_user_and_bqaa_user", {"USER": "  ", "BQAA_USER_ID": "  "}),
        ]
        for label, extra_env in omitted_env_variants:
            patched_env = {
                "HOME": str(self.home),
                "TMPDIR": str(self.root),
                "LOGNAME": "svc-runner",
                **extra_env,
            }
            if os.name == "nt":
                patched_env["USERPROFILE"] = str(self.home)
            with self.subTest(uid_case=label), mock.patch.dict(
                os.environ, patched_env, clear=True
            ):
                c_main_omitted = bqaa_agy._resolve_config(ws, config_path=self.config_path)
                with mock.patch.object(
                    bqaa_agy,
                    "_import_sibling",
                    side_effect=lambda name: None if name == "config" else orig_import(name),
                ):
                    c_fb_omitted = bqaa_agy._resolve_config(ws, config_path=self.config_path)
                self.assertEqual(c_main_omitted.user_id, "local-user")
                self.assertEqual(c_fb_omitted.user_id, "local-user")

        # (c) OverflowError and non-finite +-inf/nan guards across fallback CLI and drainer.
        huge_int = "9" * 400
        self.config_path.write_text(
            '{"defaults": {"batch_size": 1e400, "max_batch_bytes": -1e400, '
            f'"http_timeout_s": {huge_int}'
            "}}",
            encoding="utf-8",
        )
        base_env = {"HOME": str(self.home), "TMPDIR": str(self.root)}
        with mock.patch.object(
            bqaa_agy,
            "_import_sibling",
            side_effect=lambda name: None if name == "config" else orig_import(name),
        ):
            c_ovf = bqaa_agy._resolve_config(ws, config_path=self.config_path, env=base_env)
            self.assertEqual(c_ovf.batch_size, 200)
            self.assertEqual(c_ovf.http_timeout_s, 15.0)
            for bad_t in ("inf", "-inf", "nan"):
                c_inf = bqaa_agy._resolve_config(
                    ws,
                    config_path=self.config_path,
                    env=dict(base_env, BQAA_HTTP_TIMEOUT_S=bad_t),
                )
                self.assertEqual(c_inf.http_timeout_s, 15.0)

        with mock.patch.object(
            drainer,
            "_import_sibling",
            side_effect=lambda name: None if name == "config" else orig_drainer_import(name),
        ):
            d_ovf = drainer._load_drainer_config(
                config_path=str(self.config_path),
                http_timeout=None,
                max_retry_age=None,
                batch_size=None,
                max_batch_bytes=None,
            )
            self.assertEqual(d_ovf.http_timeout_s, 15.0)

            self.config_path.write_text(
                '{"defaults": {"http_timeout_s": 1e400}}',
                encoding="utf-8",
            )
            d_inf = drainer._load_drainer_config(
                config_path=str(self.config_path),
                http_timeout=None,
                max_retry_age=None,
                batch_size=None,
                max_batch_bytes=None,
            )
            self.assertEqual(d_inf.http_timeout_s, 15.0)

    def test_projects_command_ignores_linked_or_shadowed_workspace_local_config(self) -> None:
        import bqaa_agy  # noqa: PLC0415

        # (a) Non-dir_fd / Windows junction containment check (works without
        # symlink privilege on Windows and kills _refuse_workspace_symlinks removal).
        ws_junc = self.root / "work" / "repo-projects-junction"
        agents_dir = ws_junc / ".agents"
        agents_dir.mkdir(parents=True)
        (agents_dir / "bqaa.json").write_text(
            json.dumps({"agy_project": "junction-p"}), encoding="utf-8"
        )
        (ws_junc / ".bqaa.json").write_text(
            json.dumps({"agy_project": "shadowed-junc"}), encoding="utf-8"
        )
        orig_is_link = bqaa_agy._is_symlink_or_junction

        def _fake_junction(p: Path) -> tuple[bool, str]:
            if p == agents_dir:
                return True, "it is a junction"
            return orig_is_link(p)

        with mock.patch.object(bqaa_agy, "_CAN_CONFINE_TO_DIR_FD", False), \
                mock.patch.object(
                    bqaa_agy, "_is_symlink_or_junction", side_effect=_fake_junction
                ):
            rc_j, out_j, err_j = self._main_in_process(
                ["projects", "--workspace", str(ws_junc), "--config", str(self.config_path), "--json"]
            )
        self.assertEqual(rc_j, 0, out_j + err_j)
        payload_j = json.loads(out_j)
        self.assertIsNone(payload_j["active_workspace_local_config"])
        self.assertTrue(
            any("unreadable or refused workspace config" in w for w in payload_j.get("warnings", [])),
            payload_j,
        )

        # (b) Real symlinked .agents directory across both dir_fd and non-dir_fd branches.
        ws = self.root / "work" / "repo-projects-sym"
        ws.mkdir(parents=True)
        outside = self.root / "outside-projects-sym"
        outside.mkdir()
        (outside / "bqaa.json").write_text(json.dumps({"agy_project": "outside-p"}), encoding="utf-8")
        (ws / ".bqaa.json").write_text(json.dumps({"agy_project": "shadowed-root"}), encoding="utf-8")
        self._symlink_or_skip(outside, ws / ".agents")

        branches = (True, False) if bqaa_agy._CAN_CONFINE_TO_DIR_FD else (False,)
        for confine in branches:
            with self.subTest(dir_fd=confine), \
                    mock.patch.object(bqaa_agy, "_CAN_CONFINE_TO_DIR_FD", confine):
                rc, out, err = self._main_in_process(
                    ["projects", "--workspace", str(ws), "--config", str(self.config_path), "--json"]
                )
                self.assertEqual(rc, 0, out + err)
                payload = json.loads(out)
                self.assertIsNone(payload["active_workspace_local_config"])
                self.assertTrue(
                    any("unreadable or refused workspace config" in w for w in payload.get("warnings", [])),
                    payload,
                )

    def test_projects_command_surfaces_refusal_warnings_for_non_regular_oversized_and_malformed_configs(
        self,
    ) -> None:
        # (a) Malformed JSON, non-object JSON, deeply nested JSON, directory, and >1 MiB
        #     workspace configs MUST NOT be reported as active and MUST surface refusal warnings
        #     in both --json and text output (without falling through to .bqaa.json).
        cases: list[tuple[str, Any]] = [
            ("malformed_json", "{not valid json"),
            ("non_object_json", json.dumps(["not", "an", "object"])),
            ("deeply_nested_json", ("[" * 200_000) + ("]" * 200_000)),
            ("oversized_json", json.dumps({"agy_project": "big"}) + (" " * (1_048_576 + 64))),
            ("directory_instead_of_file", None),
        ]
        # The CLI names the refused candidate with the OS path separator.
        refused = "unreadable or refused workspace config " + os.path.join(".agents", "bqaa.json")
        for label, content in cases:
            with self.subTest(case=label):
                ws = self.root / "work" / f"repo-projects-refuse-{label}"
                (ws / ".agents").mkdir(parents=True)
                (ws / ".bqaa.json").write_text(
                    json.dumps({"agy_project": "shadowed-fallback"}), encoding="utf-8"
                )
                target = ws / ".agents" / "bqaa.json"
                if content is None:
                    target.mkdir()
                else:
                    target.write_text(content, encoding="utf-8")

                rc_j, out_j, err_j = self._main_in_process(
                    ["projects", "--workspace", str(ws), "--config", str(self.config_path), "--json"]
                )
                self.assertEqual(rc_j, 0, out_j + err_j)
                payload = json.loads(out_j)
                self.assertIsNone(payload["active_workspace_local_config"])
                self.assertTrue(
                    any(refused in w for w in payload.get("warnings", [])),
                    payload,
                )

                rc_t, out_t, err_t = self._main_in_process(
                    ["projects", "--workspace", str(ws), "--config", str(self.config_path)]
                )
                self.assertEqual(rc_t, 0, out_t + err_t)
                self.assertNotIn("Active workspace local config:", out_t)
                self.assertIn("warning", out_t)
                self.assertIn(refused, out_t)

        # (b) Positive control: valid regular workspace JSON reports path with no warnings.
        ws_ok = self.root / "work" / "repo-projects-valid-local"
        (ws_ok / ".agents").mkdir(parents=True)
        ok_path = ws_ok / ".agents" / "bqaa.json"
        ok_path.write_text(json.dumps({"agy_project": "valid-local"}), encoding="utf-8")
        rc_ok, out_ok, err_ok = self._main_in_process(
            ["projects", "--workspace", str(ws_ok), "--config", str(self.config_path), "--json"]
        )
        self.assertEqual(rc_ok, 0, out_ok + err_ok)
        payload_ok = json.loads(out_ok)
        self.assertEqual(payload_ok["active_workspace_local_config"], str(ok_path))
        self.assertEqual(payload_ok["warnings"], [])

    def test_projects_gives_no_warning_about_an_unreadable_global_config(self) -> None:
        """projects lists nothing from such a file and names it only as the config used."""
        cfg_path = self.config_path.parent / "private-name.json"
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        argv = ["projects", "--workspace", str(self.workspace), "--config", str(cfg_path)]
        for content in ('{"projects": {', "[]", "", "{}" + " " * 1_048_576):
            cfg_path.write_text(content, encoding="utf-8")
            for fallback in (False, True):
                with self.subTest(config=content[:14], fallback=fallback), self._resolver(fallback):
                    rc, out, err = self._main_in_process([*argv, "--json"])
                    self.assertEqual((rc, err), (0, ""), out)
                    payload = json.loads(out)
                    self.assertEqual((payload["projects"], payload["warnings"]), ([], []))
                    rc, out, err = self._main_in_process(argv)
                    self.assertEqual((rc, err), (0, ""), out)
                    self.assertNotIn("warning", out)
                    self.assertEqual(out.count(cfg_path.name), 1)

    def test_a_config_with_a_number_json_cannot_represent_still_applies(self) -> None:
        """A config holding NaN, an infinity, or 1e999 is still read, opt-out included.

        enable and disable edit such a file too (see
        test_config_edits_keep_numbers_json_cannot_represent). What reads it for
        the hooks, with or without config.py, goes by its other settings.
        """
        traced = '{"defaults": {"enabled": true, "gcp_project": "demo-gcp", "dataset": "ds"%s}%s}'
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        ws = self.root / "work" / "lenient-numbers"
        local = ws / ".agents" / "bqaa.json"
        local.parent.mkdir(parents=True)
        off = f', "projects": {{{json.dumps(str(ws))}: {{"enabled": false}}}}'
        argv = ["status", "--workspace", str(ws), "--config", str(self.config_path), "--json"]
        for number in ("NaN", "Infinity", "-Infinity", "1e999", "1.5"):
            # (label, global config, workspace-local config, traced)
            cases = (
                ("global", traced % (f', "http_timeout_s": {number}', ""), "{}", True),
                ("global_opt_out", traced % (f', "http_timeout_s": {number}', off), "{}", False),
                ("local", traced % ("", ""), f'{{"x": {number}}}', True),
                ("local_opt_out", traced % ("", ""), f'{{"enabled": false, "x": {number}}}', False),
            )
            for label, global_text, local_text, want in cases:
                self.config_path.write_text(global_text, encoding="utf-8")
                local.write_text(local_text, encoding="utf-8")
                for fallback in (False, True):
                    with self.subTest(number=number, case=label, fallback=fallback):
                        with self._resolver(fallback):
                            rc, out, err = self._main_in_process(argv)
                        self.assertEqual(rc, 0, out + err)
                        payload = json.loads(out)
                        self.assertIs(payload["enabled"], want)
                        self.assertFalse(any("invalid JSON" in w for w in payload["warnings"]))

    def test_a_first_workspace_local_config_over_the_size_cap_is_saved(self) -> None:
        """A first --local save over 1 MiB is written, in a new .agents directory."""
        import bqaa_agy  # noqa: PLC0415

        rel_path = Path(".agents") / "bqaa.json"
        doc = {"pad": "x" * 1_048_576}
        for confined in (False, True):
            if confined and not bqaa_agy._CAN_CONFINE_TO_DIR_FD:
                continue
            with self.subTest(confined=confined):
                ws = self.root / "work" / f"oversized-local-{confined}"
                with mock.patch.object(bqaa_agy, "_CAN_CONFINE_TO_DIR_FD", confined):
                    bqaa_agy._write_workspace_local_config(ws, rel_path, doc)
                self.assertEqual(json.loads((ws / rel_path).read_text(encoding="utf-8")), doc)
                self.assertEqual(os.listdir(ws / ".agents"), ["bqaa.json"])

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

    def test_invalid_drain_timeouts_are_rejected_before_queue_changes(self) -> None:
        dest, _ = self._spool_rows_for_flush_wait("--dry-run")
        pending = set(dest.glob("*.json"))
        transcript = self.root / "wait-conv" / "transcript_full.jsonl"
        base_args = ["--config", str(self.config_path), "--workspace", str(self.workspace)]
        for command, raw in (
            (["flush"], "nan"),
            (["drain", "--once"], "inf"),
            (["backfill"], "-1"),
            (["import", str(transcript), "--flush"], "1e999"),
        ):
            with self.subTest(command=command, timeout=raw):
                proc = self._run_cli([*command, f"--timeout={raw}", "--json", *base_args])
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                payload = json.loads(proc.stdout)
                self.assertFalse(payload["ok"])
                self.assertIn("--timeout to be a finite number of seconds >= 0", payload["error"])
        self.assertEqual(set(dest.glob("*.json")), pending)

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
        # does the holder process let go, synchronized deterministically without
        # real wall-clock sleep.
        polling = threading.Event()
        holder_done = threading.Event()
        vclock = [0.0]

        def _note_poll_then_wait(seconds: float) -> None:
            vclock[0] += float(seconds)
            polling.set()
            holder_done.wait(timeout=30)

        waiter_time = types.SimpleNamespace(
            monotonic=lambda: vclock[0], time=time.time, sleep=_note_poll_then_wait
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
                try:
                    polling.wait(timeout=60)
                    try:
                        holder.stdin.write("x")
                        holder.stdin.flush()
                    except (OSError, ValueError):
                        pass
                    holder.wait(timeout=30)
                finally:
                    holder_done.set()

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
                holder_done.set()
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

    def _queue_sample_rows(
        self, gcp_project: str, *event_ids: str, spool_dir: Path | None = None
    ) -> Path:
        """Queues one envelope for `gcp_project`.ds.agent_events; returns its queue."""
        rows = [
            {
                "timestamp": "2026-12-01T08:00:00.000000Z",
                "event_id": event_id,
                "event_type": "LLM_RESPONSE",
                "agent": "routing",
                "session_id": "conv-routing",
                "invocation_id": "inv-1",
                "user_id": "dev",
                "trace_id": "a" * 32,
                "span_id": "b" * 16,
                "parent_span_id": "c" * 16,
                "content": json.dumps({"text": "hello"}),
                "content_parts": [],
                "attributes": json.dumps({"agy_project": "routing"}),
                "latency_ms": json.dumps({"total_ms": 1}),
                "status": "OK",
                "error_message": None,
                "is_truncated": False,
            }
            for event_id in event_ids
        ]
        (envelope,) = spool.enqueue_rows(
            types.SimpleNamespace(
                gcp_project=gcp_project,
                dataset="ds",
                table="agent_events",
                location="US",
                auto_create_table=True,
                dry_run=False,
                spool_dir=str(spool_dir or self.spool_dir),
            ),
            rows,
        )
        return envelope.parent

    def _routed(
        self, command: str, workspace: Path, *flags: str, env: dict[str, str] | None = None
    ) -> tuple[int, str, str]:
        """Runs `command` for `workspace` without BQAA_BIGQUERY_API_BASE, so queues are routed."""
        return self._main_in_process(
            [command, "--workspace", str(workspace), "--config", str(self.config_path), *flags],
            extra_env={"BQAA_BIGQUERY_API_BASE": "", **(env or {})},
        )

    @staticmethod
    def _sent_ids(server: LoopbackBQServer) -> list[str]:
        return sorted(str(row.get("event_id")) for row in server.inserted_rows)

    def _second_server(self) -> LoopbackBQServer:
        server = LoopbackBQServer()
        self.addCleanup(server.close)
        return server

    def _workspaces(self, *names: str) -> list[Path]:
        paths = [self.root / "work" / name for name in names]
        for path in paths:
            path.mkdir(parents=True)
        return paths

    # The text `flush` and `drain` print after the number of queues left for each reason.
    _CONFLICT_LINE = (
        " destination(s) that configs with different http_endpoint values write to. Give "
        "them one http_endpoint, or separate tables, then try again."
    )
    _OFF_RULE_LINE = (
        " destination(s) whose table a project rule that is off names with another "
        "http_endpoint, as it may have queued rows there before. Give the configs one "
        "http_endpoint, or remove the rule that is off (rows it queued then go to the other "
        "endpoint), then try again."
    )
    _ANY_TABLE_LINE = (
        " destination(s) in a spool directory where a config with another http_endpoint "
        "lets workspaces choose their table (allow_workspace_destination_override). Give the "
        "configs one http_endpoint, give that config a spool_dir of its own, or turn "
        "allow_workspace_destination_override off in it, then try again."
    )
    _UNKNOWN_LINE = (
        " destination(s) whose table no config names in their spool directory, while the "
        "configs use more than one http_endpoint. Flush from the workspace that queued them "
        "(flush --workspace DIR)."
    )
    _UNAVAILABLE_LINE = (
        " destination(s) whose http_endpoint cannot be found, as the global config cannot be "
        "read or config.py is missing. Fix that (see status), then try again."
    )

    def _assert_held(self, out: str, queue: Path, code: str) -> None:
        """Asserts that a `flush --json` run left `queue` alone, for the reason `code`.

        `code` is the whole reason, or the part of it before the colon.
        """
        payload = json.loads(out)
        (result,) = [r for r in payload["destinations"] if r["dest_dir"] == str(queue)]
        self.assertEqual(result["outcome"], "error", result)
        reason = str(result["last_error"])
        self.assertTrue(reason == code or reason.startswith(f"{code}: "), result)
        self.assertEqual((result["pending_remaining"], result["rows_sent"]), (1, 0), result)
        if "wait" in payload:
            # Like every destination of `flush --wait`, though it waits for no lock.
            self.assertEqual(
                (result["lock_wait_s"], result["lock_wait_timed_out"]), (0.0, False), result
            )
        self.assertFalse(payload["ok"])
        self.assertEqual(len(spool.list_pending_files(queue)), 1)

    def test_flush_all_sends_each_queue_to_the_endpoint_of_the_workspace_that_queued_it(
        self,
    ) -> None:
        """`flush --all` from a workspace with its own http_endpoint sends no other queue there.

        Workspace A's project rule sets http_endpoint; workspace B uses
        BQAA_HTTP_ENDPOINT, by its own rule or by BQAA_TRACE_ENABLED. Each queue
        goes to the endpoint of the configs that write to it, with --wait too.
        """
        server_b = self._second_server()
        ws_a, ws_b = self._workspaces("ws-a", "ws-b")
        rule_a = {
            "enabled": True, "gcp_project": "p-a", "dataset": "ds",
            "http_endpoint": self.server.base_url,
        }
        variants = (
            ("rule", {str(ws_b): {"enabled": True, "gcp_project": "p-b", "dataset": "ds"}}, {}),
            (
                "env trace",
                {},
                {"BQAA_TRACE_ENABLED": "true", "BQAA_PROJECT_ID": "p-b", "BQAA_DATASET": "ds"},
            ),
        )
        for label, rules_b, env_b in variants:
            for flags in ([], ["--wait", "--timeout", "30"]):
                with self.subTest(b=label, flags=flags):
                    self.server.inserted_rows.clear()
                    server_b.inserted_rows.clear()
                    self._write_global_config({"projects": {str(ws_a): rule_a, **rules_b}})
                    queue_a = self._queue_sample_rows("p-a", "evt-a1")
                    queue_b = self._queue_sample_rows("p-b", "evt-b1", "evt-b2")
                    rc, out, err = self._routed(
                        "flush", ws_a, "--all", "--json", *flags,
                        env={"BQAA_HTTP_ENDPOINT": server_b.base_url, **env_b},
                    )
                    self.assertEqual(rc, 0, out + err)
                    self.assertEqual(json.loads(out)["rows_sent"], 3)
                    self.assertEqual(self._sent_ids(self.server), ["evt-a1"])
                    self.assertEqual(self._sent_ids(server_b), ["evt-b1", "evt-b2"])
                    self.assertEqual(spool.list_pending_files(queue_a), [])
                    self.assertEqual(spool.list_pending_files(queue_b), [])

    def test_flush_keeps_a_queue_that_configs_with_different_endpoints_share(self) -> None:
        """A table written to for two http_endpoint values stays queued, with the reason.

        Its rows cannot be told apart, so neither workspace's flush, with or
        without --all or --wait, sends them; a queue for one endpoint still goes
        out. With BQAA_BIGQUERY_API_BASE set, every request goes there, so all do.
        """
        import drainer  # noqa: PLC0415

        server_b = self._second_server()
        ws_a, ws_b, ws_c = self._workspaces("ws-a", "ws-b", "ws-c")
        self._write_global_config({"projects": {
            str(ws_a): {
                "enabled": True, "gcp_project": "p-shared", "dataset": "ds",
                "http_endpoint": self.server.base_url,
            },
            str(ws_b): {"enabled": True, "gcp_project": "p-shared", "dataset": "ds"},
            str(ws_c): {
                "enabled": True, "gcp_project": "p-c", "dataset": "ds",
                "http_endpoint": self.server.base_url,
            },
        }})
        env = {"BQAA_HTTP_ENDPOINT": server_b.base_url}
        shared = self._queue_sample_rows("p-shared", "evt-s1")
        (envelope,) = spool.list_pending_files(shared)
        envelope_bytes = envelope.read_bytes()
        for ws in (ws_a, ws_b):
            for flags in ([], ["--wait", "--timeout", "30"]):
                with self.subTest(ws=ws.name, flags=flags):
                    rc, out, err = self._routed("flush", ws, "--json", *flags, env=env)
                    self.assertEqual(rc, 1, out + err)
                    self.assertEqual(len(json.loads(out)["destinations"]), 1)
                    self._assert_held(out, shared, drainer.ENDPOINT_CONFLICT)
                    self.assertEqual(envelope.read_bytes(), envelope_bytes)
                    rc, out, err = self._routed("flush", ws, *flags, env=env)
                    self.assertEqual(rc, 1, out + err)
                    self.assertIn(f"\nLeft queued: 1{self._CONFLICT_LINE}\n", out)
        for flags in ([], ["--wait", "--timeout", "30"]):
            with self.subTest(all=True, flags=flags):
                queue_c = self._queue_sample_rows("p-c", "evt-c1")
                rc, out, err = self._routed("flush", ws_a, "--all", "--json", *flags, env=env)
                self.assertEqual(rc, 1, out + err)
                self._assert_held(out, shared, drainer.ENDPOINT_CONFLICT)
                self.assertEqual(spool.list_pending_files(queue_c), [])
        self.assertEqual(self._sent_ids(self.server), ["evt-c1", "evt-c1"])
        self.assertEqual(self._sent_ids(server_b), [])
        self.assertEqual(envelope.read_bytes(), envelope_bytes)
        rc, out, err = self._routed(
            "flush", ws_b, "--all", "--json",
            env={**env, "BQAA_BIGQUERY_API_BASE": self.server.base_url},
        )
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(self._sent_ids(self.server), ["evt-c1", "evt-c1", "evt-s1"])
        self.assertEqual(spool.list_pending_files(shared), [])

    def test_flush_keeps_queues_whose_endpoint_cannot_be_known(self) -> None:
        """A queue whose table no config names stays queued when configs can use more
        than one http_endpoint, unless BQAA_BIGQUERY_API_BASE sends every request to
        one place. Any queue stays while the global config cannot be read, even then,
        as that file may also turn tracing off or set dry_run."""
        server_b = self._second_server()
        (ws_a,) = self._workspaces("ws-a")
        env = {"BQAA_HTTP_ENDPOINT": server_b.base_url}
        rule_a = {"enabled": True, "gcp_project": "p-a", "dataset": "ds"}
        gone = self._queue_sample_rows("p-gone", "evt-g1")
        self._write_global_config(
            {"projects": {str(ws_a): {**rule_a, "http_endpoint": self.server.base_url}}}
        )
        for flags in ([], ["--wait", "--timeout", "30"]):
            with self.subTest(unknown=True, flags=flags):
                rc, out, err = self._routed("flush", ws_a, "--all", "--json", *flags, env=env)
                self.assertEqual(rc, 1, out + err)
                self._assert_held(out, gone, "endpoint_unknown")
                rc, out, err = self._routed("flush", ws_a, "--all", *flags, env=env)
                self.assertEqual(rc, 1, out + err)
                self.assertIn(f"\nLeft queued: 1{self._UNKNOWN_LINE}\n", out)
        # With one endpoint for every config, the queue goes there.
        self._write_global_config({"projects": {str(ws_a): rule_a}})
        rc, out, err = self._routed("flush", ws_a, "--all", "--json", env=env)
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(self._sent_ids(server_b), ["evt-g1"])
        self.assertEqual(self._sent_ids(self.server), [])

        trace_env = {
            **env, "BQAA_TRACE_ENABLED": "true", "BQAA_PROJECT_ID": "p-env", "BQAA_DATASET": "ds",
        }
        own = self._queue_sample_rows("p-env", "evt-e1")
        for label, raw in (("truncated", b'{"projects": {'), ("list", b"[]")):
            with self.subTest(unreadable=label):
                self.config_path.write_bytes(raw)
                rc, out, err = self._routed("flush", ws_a, "--json", env=trace_env)
                self.assertEqual(rc, 1, out + err)
                self._assert_held(out, own, "routing_unavailable")
                rc, out, err = self._routed("flush", ws_a, env=trace_env)
                self.assertEqual(rc, 1, out + err)
                self.assertIn(f"\nLeft queued: 1{self._UNAVAILABLE_LINE}\n", out)
        self.assertEqual(self._sent_ids(server_b), ["evt-g1"])
        api_base = {**trace_env, "BQAA_BIGQUERY_API_BASE": server_b.base_url}
        for flags in ([], ["--wait", "--timeout", "30"]):
            with self.subTest(unreadable="list", api_base=True, flags=flags):
                rc, out, err = self._routed("flush", ws_a, "--json", *flags, env=api_base)
                self.assertEqual(rc, 1, out + err)
                self._assert_held(out, own, "routing_unavailable")
        self.assertEqual(self._sent_ids(server_b), ["evt-g1"])
        # Once the file can be read, the queue goes there.
        self._write_global_config({})
        rc, out, err = self._routed("flush", ws_a, "--json", env=api_base)
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(self._sent_ids(server_b), ["evt-e1", "evt-g1"])

    def test_flush_routes_no_queue_unless_both_reads_of_the_global_config_work(self) -> None:
        """No queue is routed when the global config could not be read, for this
        workspace's config or for the rules read after it, as when the file changes."""
        import bqaa_agy  # noqa: PLC0415

        server_b = self._second_server()
        (ws_a,) = self._workspaces("ws-a")
        doc = {"projects": {str(ws_a): {
            "enabled": True, "gcp_project": "p-a", "dataset": "ds",
            "http_endpoint": self.server.base_url,
        }}}
        queue = self._queue_sample_rows("p-a", "evt-a1")
        self._write_global_config(doc)
        readable = self.config_path.read_bytes()
        unreadable = (None, "Ignoring non-object JSON in config file: bqaa.json")
        for label, first, then in (("first", b"[]", (doc, None)), ("then", readable, unreadable)):
            with self.subTest(unreadable=label):
                self.config_path.write_bytes(first)
                with mock.patch.object(bqaa_agy, "_read_global_config_file", return_value=then):
                    rc, out, err = self._routed(
                        "flush", ws_a, "--all", "--json",
                        env={"BQAA_HTTP_ENDPOINT": server_b.base_url},
                    )
                self.assertEqual(rc, 1, out + err)
                self._assert_held(out, queue, "routing_unavailable")
        self.assertEqual((self._sent_ids(self.server), self._sent_ids(server_b)), ([], []))

    def test_queue_commands_keep_the_readable_queue_while_the_global_config_cannot_be_read(
        self,
    ) -> None:
        """Rows queued before the global config became unreadable stay where they are.

        The resolver turns tracing off and forces dry_run meanwhile, so the hooks
        queue nothing, but those rows are in the queue that the settings that can
        be read give. `flush`, `drain`, `backfill`, and `status` find it there and
        keep it, with the reason. A dry_run those settings set is still a dry run,
        and so is the one that a workspace-local config that cannot be read forces.
        Outbox rows get the privacy_mode in force as they are queued, so they wait
        too, and go out as they were written once the file can be read.
        """
        import drainer  # noqa: PLC0415
        import state  # noqa: PLC0415

        (ws,) = self._workspaces("ws")
        state_dir = self.root / "state"
        env = {
            "BQAA_TRACE_ENABLED": "true", "BQAA_PROJECT_ID": "p-env", "BQAA_DATASET": "ds",
            "BQAA_STATE_DIR": str(state_dir), "BQAA_HTTP_ENDPOINT": self.server.base_url,
        }
        own = self._queue_sample_rows("p-env", "evt-e1")
        (envelope,) = spool.list_pending_files(own)
        row = {
            **spool.read_envelope(envelope)["rows"][0],
            "event_id": "evt-o1",
            "content": json.dumps({"text": "kept in the outbox"}),
        }
        outbox = state.promote_inflight_outbox_to_pending(state.stage_inflight_outbox(
            state_dir, "conv-outbox", [row],
            cfg=types.SimpleNamespace(
                gcp_project="p-env", dataset="ds", table="agent_events", location="US",
                auto_create_table=True, privacy_mode="full", dry_run=False,
                spool_dir=str(self.spool_dir),
            ),
        ))
        outbox_bytes = outbox.read_bytes()
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_bytes(b"[]")
        local = ws / ".agents" / "bqaa.json"
        for label, extra in (("dry_run", {"BQAA_DRY_RUN": "true"}), ("local refused", {})):
            with self.subTest(label):
                if not extra:
                    local.parent.mkdir()
                    local.write_text("[]", encoding="utf-8")
                rc, out, err = self._routed("flush", ws, "--json", env={**env, **extra})
                self.assertEqual(rc, 0, out + err)
                payload = json.loads(out)
                self.assertTrue(payload["dry_run"], payload)
                self.assertEqual(Path(payload["spool"]["dest_dir"]).parent.name, "dry-run")
                rc, out, err = self._routed("drain", ws, "--json", env={**env, **extra})
                self.assertEqual((rc, json.loads(out)["dry_run"]), (0, True), out + err)
                rc, out, err = self._routed("status", ws, "--json", env={**env, **extra})
                self.assertEqual((rc, json.loads(out)["upload_held"]), (0, None), out + err)
        local.unlink()
        reason = drainer.ROUTING_UNAVAILABLE
        rc, out, err = self._routed("flush", ws, "--json", env=env)
        self.assertEqual(rc, 1, out + err)
        self._assert_held(out, own, "routing_unavailable")
        self.assertEqual(json.loads(out)["outbox"]["recovered_files"], 0)
        rc, out, err = self._routed("drain", ws, "--json", env=env)
        self.assertEqual(rc, 1, out + err)
        self._assert_drain_held(out, "routing_unavailable")
        rc, out, err = self._routed("status", ws, "--json", env=env)
        self.assertEqual((rc, json.loads(out)["upload_held"]), (0, reason), out + err)
        dead = spool.dead_letter_dir(own)
        dead.mkdir(mode=0o700)
        os.replace(envelope, dead / envelope.name)
        rc, out, err = self._routed("backfill", ws, "--json", env=env)
        self.assertEqual(rc, 1, out + err)
        payload = json.loads(out)
        self.assertEqual(
            (payload["replayed"]["replayed_files"], payload["outbox"]["recovered_files"]), (1, 0)
        )
        self.assertEqual(payload["drain"]["last_error"], reason)
        (replayed,) = spool.list_pending_files(own)
        self.assertEqual(
            [r["event_id"] for r in spool.read_envelope(replayed)["rows"]], ["evt-e1"]
        )
        self.assertEqual(outbox.read_bytes(), outbox_bytes)
        self.assertEqual(self._sent_ids(self.server), [])
        # Once the file can be read, both go out, the outbox row as it was written.
        self._write_global_config({})
        rc, out, err = self._routed("flush", ws, "--json", env=env)
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(json.loads(out)["outbox"]["recovered_files"], 1)
        self.assertEqual(self._sent_ids(self.server), ["evt-e1", "evt-o1"])
        (sent,) = [r for r in self.server.inserted_rows if r.get("event_id") == "evt-o1"]
        self.assertEqual(sent["content"], row["content"])
        self.assertFalse(outbox.exists())

    def test_flush_routes_by_the_configs_that_can_queue_rows(self) -> None:
        """Only a config that can queue rows decides a queue's endpoint.

        Workspaces without a project rule queue nothing while tracing is off, so
        defaults that name the same table as a rule with an endpoint do not hold
        the queue, until defaults enable tracing, or BQAA_TRACE_ENABLED=true does.
        A rule that lets workspaces choose their table can write to any queue, so
        its endpoint counts for all.
        """
        import drainer  # noqa: PLC0415

        server_b = self._second_server()
        ws_a, ws_none, ws_w = self._workspaces("ws-a", "ws-none", "ws-w")
        env = {"BQAA_HTTP_ENDPOINT": server_b.base_url}
        rule_a = {"enabled": True, "http_endpoint": self.server.base_url}
        for ws in (ws_a, ws_none):
            with self.subTest(defaults="off", ws=ws.name):
                self._write_global_config({
                    "defaults": {"gcp_project": "p-def", "dataset": "ds"},
                    "projects": {str(ws_a): rule_a},
                })
                self.server.inserted_rows.clear()
                queue = self._queue_sample_rows("p-def", "evt-d1")
                rc, out, err = self._routed("flush", ws, "--json", env=env)
                self.assertEqual(rc, 0, out + err)
                self.assertEqual(self._sent_ids(self.server), ["evt-d1"])
                self.assertEqual(spool.list_pending_files(queue), [])
        for label, enabled, trace in (
            ("on", {"enabled": True}, {}),
            ("off, BQAA_TRACE_ENABLED=true", {}, {"BQAA_TRACE_ENABLED": "true"}),
        ):
            with self.subTest(defaults=label):
                self._write_global_config({
                    "defaults": {**enabled, "gcp_project": "p-def", "dataset": "ds"},
                    "projects": {str(ws_a): rule_a},
                })
                queue = self._queue_sample_rows("p-def", "evt-d2")
                rc, out, err = self._routed("flush", ws_a, "--json", env={**env, **trace})
                self.assertEqual(rc, 1, out + err)
                self._assert_held(out, queue, drainer.ENDPOINT_CONFLICT)
                spool.list_pending_files(queue)[0].unlink()
        rule_w = {"enabled": True, "gcp_project": "p-w", "dataset": "ds"}
        for override in (True, False):
            with self.subTest(override=override):
                self._write_global_config({"projects": {
                    str(ws_a): {**rule_a, "gcp_project": "p-a", "dataset": "ds"},
                    str(ws_w): {**rule_w, "allow_workspace_destination_override": override},
                }})
                self.server.inserted_rows.clear()
                queue = self._queue_sample_rows("p-a", "evt-a1")
                rc, out, err = self._routed("flush", ws_a, "--json", env=env)
                if override:
                    self.assertEqual(rc, 1, out + err)
                    self._assert_held(out, queue, drainer.ENDPOINT_CONFLICT_ANY_TABLE)
                    rc, out, err = self._routed("flush", ws_a, env=env)
                    self.assertEqual(rc, 1, out + err)
                    self.assertEqual(
                        [ln for ln in out.splitlines() if ln.startswith("Left queued:")],
                        [f"Left queued: 1{self._ANY_TABLE_LINE}"],
                        out,
                    )
                    spool.list_pending_files(queue)[0].unlink()
                else:
                    self.assertEqual(rc, 0, out + err)
                    self.assertEqual(self._sent_ids(self.server), ["evt-a1"])
        self.assertEqual(self._sent_ids(server_b), [])

    def test_flush_routes_rows_that_configs_queued_before(self) -> None:
        """Rows queued before a config changed go by the configs that name their table.

        A project rule that is off now may have queued rows before, so its
        endpoint still counts against a config that writes to the same table. A
        table that no config can queue rows for now goes by the ones that name it.
        """
        import drainer  # noqa: PLC0415

        server_b = self._second_server()
        ws_a, ws_none = self._workspaces("ws-a", "ws-none")
        env = {"BQAA_HTTP_ENDPOINT": server_b.base_url}
        rule_a = {"gcp_project": "p-a", "dataset": "ds", "http_endpoint": self.server.base_url}
        with self.subTest(rule="off", defaults="on, same table"):
            self._write_global_config({
                "defaults": {"enabled": True, "gcp_project": "p-a", "dataset": "ds"},
                "projects": {str(ws_a): {**rule_a, "enabled": False}},
            })
            queue = self._queue_sample_rows("p-a", "evt-a1")
            rc, out, err = self._routed("flush", ws_none, "--json", env=env)
            self.assertEqual(rc, 1, out + err)
            self._assert_held(out, queue, drainer.ENDPOINT_CONFLICT_OFF_RULE)
            rc, out, err = self._routed("flush", ws_none, env=env)
            self.assertEqual(rc, 1, out + err)
            self.assertEqual(
                [ln for ln in out.splitlines() if ln.startswith("Left queued:")],
                [f"Left queued: 1{self._OFF_RULE_LINE}"],
                out,
            )
            spool.list_pending_files(queue)[0].unlink()
        with self.subTest(rule="on", defaults="off"):
            self._write_global_config({
                "defaults": {"gcp_project": "p-def", "dataset": "ds"},
                "projects": {str(ws_a): {**rule_a, "enabled": True}},
            })
            queue = self._queue_sample_rows("p-def", "evt-d1")
            rc, out, err = self._routed("flush", ws_a, "--all", "--json", env=env)
            self.assertEqual(rc, 0, out + err)
            self.assertEqual(spool.list_pending_files(queue), [])
        self.assertEqual((self._sent_ids(self.server), self._sent_ids(server_b)), ([], ["evt-d1"]))

    def test_flush_counts_a_table_choosing_config_only_while_it_can_queue_rows(self) -> None:
        """allow_workspace_destination_override in defaults counts for every queue only
        while a workspace without a rule can trace, as BQAA_TRACE_ENABLED=true lets it."""
        import drainer  # noqa: PLC0415

        server_b = self._second_server()
        (ws_a,) = self._workspaces("ws-a")
        self._write_global_config({
            "defaults": {"allow_workspace_destination_override": True},
            "projects": {str(ws_a): {
                "enabled": True, "gcp_project": "p-a", "dataset": "ds",
                "http_endpoint": self.server.base_url,
            }},
        })
        queue = self._queue_sample_rows("p-a", "evt-a1")
        env = {"BQAA_HTTP_ENDPOINT": server_b.base_url}
        rc, out, err = self._routed(
            "flush", ws_a, "--json", env={**env, "BQAA_TRACE_ENABLED": "true"}
        )
        self.assertEqual(rc, 1, out + err)
        self._assert_held(out, queue, drainer.ENDPOINT_CONFLICT_ANY_TABLE)
        rc, out, err = self._routed("flush", ws_a, "--json", env=env)
        self.assertEqual(rc, 0, out + err)
        self.assertEqual((self._sent_ids(self.server), self._sent_ids(server_b)), (["evt-a1"], []))

    def test_flush_without_config_py_keeps_queues_while_a_rule_sets_an_endpoint(self) -> None:
        """The standalone resolver cannot list what each rule resolves to, so a rule's
        http_endpoint holds every queue; without one, all go to the shared endpoint."""
        server_b = self._second_server()
        (ws_a,) = self._workspaces("ws-a")
        env = {"BQAA_HTTP_ENDPOINT": server_b.base_url}
        rule_a = {"enabled": True, "gcp_project": "p-a", "dataset": "ds"}
        queue = self._queue_sample_rows("p-a", "evt-a1")
        with self._resolver(True):
            # The file --config names is read, though no file is at the default path.
            custom = self.root / "custom.json"
            custom.write_text(
                json.dumps({"projects": {str(ws_a): {**rule_a, "http_endpoint": self.server.base_url}}}),
                encoding="utf-8",
            )
            rc, out, err = self._main_in_process(
                ["flush", "--workspace", str(ws_a), "--config", str(custom), "--json"],
                extra_env={"BQAA_BIGQUERY_API_BASE": "", **env},
            )
            self.assertEqual(rc, 1, out + err)
            self._assert_held(out, queue, "routing_unavailable")
            self._write_global_config(
                {"projects": {str(ws_a): {**rule_a, "http_endpoint": self.server.base_url}}}
            )
            rc, out, err = self._routed("flush", ws_a, "--json", env=env)
            self.assertEqual(rc, 1, out + err)
            self._assert_held(out, queue, "routing_unavailable")
            rc, out, err = self._routed("flush", ws_a, env=env)
            self.assertEqual(rc, 1, out + err)
            self.assertIn(f"\nLeft queued: 1{self._UNAVAILABLE_LINE}\n", out)
            self._write_global_config({"projects": {str(ws_a): rule_a}})
            rc, out, err = self._routed("flush", ws_a, "--json", env=env)
            self.assertEqual(rc, 0, out + err)
        self.assertEqual(self._sent_ids(server_b), ["evt-a1"])
        self.assertEqual(self._sent_ids(self.server), [])

    def test_standalone_flush_keeps_the_readable_queue_while_the_global_config_cannot_be_read(
        self,
    ) -> None:
        """Without config.py too, rows queued before the global config became unreadable
        stay in their queue, with the reason: the standalone resolver keeps the dry_run
        the settings that can be read set, as config.py does. A dry_run they set is still
        a dry run, and so is the one a workspace-local config that cannot be read forces."""
        import bqaa_agy  # noqa: PLC0415

        (ws,) = self._workspaces("ws")
        env = {
            "BQAA_TRACE_ENABLED": "true", "BQAA_PROJECT_ID": "p-env", "BQAA_DATASET": "ds",
            "BQAA_STATE_DIR": str(self.root / "state"), "BQAA_HTTP_ENDPOINT": self.server.base_url,
        }
        own = self._queue_sample_rows("p-env", "evt-e1")
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_bytes(b"[]")
        local = ws / ".agents" / "bqaa.json"
        local.parent.mkdir()
        paths = {"HOME": str(self.home), "TMPDIR": str(self.root)}
        for refused in (False, True):
            if refused:
                local.write_text("[]", encoding="utf-8")
            for extra in ({}, {"BQAA_DRY_RUN": "true"}):
                with self.subTest(local_refused=refused, **extra):
                    resolved = []
                    for fallback in (False, True):
                        with self._resolver(fallback):
                            cfg = bqaa_agy._resolve_config(
                                ws, config_path=self.config_path, env={**paths, **env, **extra}
                            )
                        resolved.append((cfg.global_refused, cfg.refused, cfg.readable_dry_run))
                    self.assertEqual(resolved, [(True, refused, bool(extra))] * 2)
                    with self._resolver(True):
                        rc, out, err = self._routed("flush", ws, "--json", env={**env, **extra})
                    if refused or extra:
                        self.assertEqual((rc, json.loads(out)["dry_run"]), (0, True), out + err)
                    else:
                        self.assertEqual(rc, 1, out + err)
                        self._assert_held(out, own, "routing_unavailable")
        self.assertEqual(self._sent_ids(self.server), [])

    def test_flush_sends_each_queue_with_a_token_command_for_its_endpoint(self) -> None:
        """A queue is sent with a config for its endpoint, token command included: this
        workspace's own when it is for that endpoint, as before, else one that writes
        to the queue."""
        server_b = self._second_server()
        ws_a, ws_b, ws_c = self._workspaces("ws-a", "ws-b", "ws-c")

        def token(value: str) -> list[str]:
            return [sys.executable, "-c", f"print({value!r})"]

        self._write_global_config({"projects": {
            str(ws_a): {
                "enabled": True, "gcp_project": "p-a", "dataset": "ds",
                "http_endpoint": self.server.base_url, "access_token_command": token("tok-a"),
            },
            str(ws_b): {
                "enabled": True, "gcp_project": "p-b", "dataset": "ds",
                "access_token_command": token("tok-b"),
            },
            str(ws_c): {
                "enabled": True, "gcp_project": "p-c", "dataset": "ds",
                "http_endpoint": self.server.base_url, "access_token_command": token("tok-c"),
            },
        }})
        env = {"BQAA_HTTP_ENDPOINT": server_b.base_url, "BQAA_ACCESS_TOKEN": ""}
        # C's queue is for the endpoint of A's config, so a flush from A sends it with that.
        for ws, tokens in ((ws_a, {"Bearer tok-a"}), (ws_b, {"Bearer tok-a", "Bearer tok-c"})):
            with self.subTest(ws=ws.name):
                for server in (self.server, server_b):
                    server.inserted_rows.clear()
                    server.authorizations.clear()
                for project in ("p-a", "p-b", "p-c"):
                    self._queue_sample_rows(project, f"evt-{project[-1]}1")
                rc, out, err = self._routed("flush", ws, "--all", "--json", env=env)
                self.assertEqual(rc, 0, out + err)
                self.assertEqual(
                    (self._sent_ids(self.server), self._sent_ids(server_b)),
                    (["evt-a1", "evt-c1"], ["evt-b1"]),
                )
                self.assertEqual(set(self.server.authorizations), tokens)
                self.assertEqual(set(server_b.authorizations), {"Bearer tok-b"})

    def test_drain_routes_its_queue_as_flush_does(self) -> None:
        """`drain` sends a queue (its own, or another one by --dest-dir) as `flush` would."""
        server_b = self._second_server()
        ws_a, ws_b, ws_d = self._workspaces("ws-a", "ws-b", "ws-d")
        env = {"BQAA_HTTP_ENDPOINT": server_b.base_url}
        projects = {
            str(ws_a): {
                "enabled": True, "gcp_project": "p-a", "dataset": "ds",
                "http_endpoint": self.server.base_url,
            },
            str(ws_b): {"enabled": True, "gcp_project": "p-b", "dataset": "ds"},
        }
        self._write_global_config({"projects": projects})
        queue_b = self._queue_sample_rows("p-b", "evt-b1")
        rc, out, err = self._routed(
            "drain", ws_a, "--dest-dir", str(queue_b), "--once", "--json", env=env
        )
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(self._sent_ids(server_b), ["evt-b1"])
        self.assertEqual(self._sent_ids(self.server), [])
        # A rule for another workspace now writes to A's table for the other endpoint.
        projects[str(ws_d)] = {"enabled": True, "gcp_project": "p-a", "dataset": "ds"}
        self._write_global_config({"projects": projects})
        queue_a = self._queue_sample_rows("p-a", "evt-a1")
        rc, out, err = self._routed("drain", ws_a, "--once", "--json", env=env)
        self.assertEqual(rc, 1, out + err)
        payload = json.loads(out)
        self.assertEqual((payload["outcome"], payload["pending_remaining"]), ("error", 1))
        self.assertTrue(payload["last_error"].startswith("endpoint_conflict: "), payload)
        rc, out, err = self._routed("drain", ws_a, "--once", env=env)
        self.assertEqual(rc, 1, out + err)
        self.assertIn(f"\nLeft queued: 1{self._CONFLICT_LINE}\n", out)
        self.assertEqual(len(spool.list_pending_files(queue_a)), 1)
        self.assertEqual(self._sent_ids(self.server), [])

    def _assert_drain_held(self, out: str, code: str) -> None:
        """Asserts that a `drain --json` run left its one queued envelope, for the reason `code`.

        `code` is the whole reason, or the part of it before the colon.
        """
        payload = json.loads(out)
        self.assertEqual(
            (payload["outcome"], payload["pending_remaining"], payload["rows_sent"]),
            ("error", 1, 0),
            payload,
        )
        reason = payload["last_error"]
        self.assertTrue(reason == code or reason.startswith(f"{code}: "), payload)

    def test_flush_and_drain_keep_rows_queued_before_the_kill_switch(self) -> None:
        """BQAA_TRACE_ENABLED=false stops new rows, not the ones queued before it.

        The defaults section queued rows for the table that a project rule with
        another http_endpoint writes to, or may write to (defaults allow
        allow_workspace_destination_override). With the kill switch set, also by a
        value that is not recognized, `flush`, `flush --all`, and `drain` keep that
        queue all the same.
        """
        import drainer  # noqa: PLC0415

        server_b = self._second_server()
        (ws_a,) = self._workspaces("ws-a")
        env = {"BQAA_HTTP_ENDPOINT": server_b.base_url}
        rule_a = {"enabled": True, "dataset": "ds", "http_endpoint": self.server.base_url}
        cases = (
            (
                "same table",
                {"enabled": True, "gcp_project": "p-shared", "dataset": "ds"},
                "p-shared",
                drainer.ENDPOINT_CONFLICT,
            ),
            (
                "chosen table",
                {"enabled": True, "allow_workspace_destination_override": True},
                "p-a",
                drainer.ENDPOINT_CONFLICT_ANY_TABLE,
            ),
        )
        for label, defaults, project, reason in cases:
            self._write_global_config(
                {"defaults": defaults, "projects": {str(ws_a): {**rule_a, "gcp_project": project}}}
            )
            queue = self._queue_sample_rows(project, "evt-1")
            for off in ("false", "disabled"):
                for command in (["flush"], ["flush", "--all"], ["drain", "--once"]):
                    with self.subTest(label, off=off, command=command):
                        rc, out, err = self._routed(
                            command[0],
                            ws_a,
                            *command[1:],
                            "--json",
                            env={**env, "BQAA_TRACE_ENABLED": off},
                        )
                        self.assertEqual(rc, 1, out + err)
                        if command[0] == "flush":
                            self._assert_held(out, queue, reason)
                        else:
                            self._assert_drain_held(out, reason)
            spool.list_pending_files(queue)[0].unlink()
        self.assertEqual((self._sent_ids(self.server), self._sent_ids(server_b)), ([], []))

    def test_flush_and_drain_route_each_queue_by_the_configs_of_its_spool_dir(self) -> None:
        """Only the configs that queue rows in a queue's spool directory decide its endpoint.

        A project rule with its own spool_dir never wrote to the shared directory,
        so a queue there for its table is not sent to its endpoint. Rules whose
        spool_dir values differ hold no queue of each other, for one table or for
        another one that a workspace may choose. A queue in a directory that no
        config uses stays, while the configs use more than one endpoint. A rule
        whose spool_dir links to the directory, or names a ~ that cannot be
        expanded, may have queued rows there.
        """
        server_b = self._second_server()
        ws_a, ws_b, ws_prod, ws_emu = self._workspaces("ws-a", "ws-b", "ws-prod", "ws-emu")
        env = {"BQAA_HTTP_ENDPOINT": server_b.base_url}
        prod, emu = self.root / "prod", self.root / "emu"
        self._write_global_config({"projects": {
            str(ws_a): {
                "enabled": True, "spool_dir": str(self.root / "iso-a"), "gcp_project": "p-target",
                "dataset": "ds", "http_endpoint": self.server.base_url,
            },
            str(ws_b): {"enabled": True, "gcp_project": "p-other", "dataset": "ds"},
        }})
        shared = self._queue_sample_rows("p-target", "evt-t1")
        with self.subTest("isolated rule", command="flush --all"):
            rc, out, err = self._routed("flush", ws_b, "--all", "--json", env=env)
            self.assertEqual(rc, 1, out + err)
            self._assert_held(out, shared, "endpoint_unknown")
            rc, out, err = self._routed("flush", ws_b, "--all", env=env)
            self.assertEqual(rc, 1, out + err)
            self.assertIn(f"\nLeft queued: 1{self._UNKNOWN_LINE}\n", out)
        with self.subTest("isolated rule", command="drain --dest-dir"):
            rc, out, err = self._routed(
                "drain", ws_b, "--once", "--dest-dir", str(shared), "--json", env=env
            )
            self.assertEqual(rc, 1, out + err)
            self._assert_drain_held(out, "endpoint_unknown")
        prod_rule = {"enabled": True, "spool_dir": str(prod), "gcp_project": "p-x", "dataset": "ds"}
        emu_rule = {"enabled": True, "spool_dir": str(emu), "http_endpoint": self.server.base_url}
        for label, emu_table in (
            ("same table", {"gcp_project": "p-x", "dataset": "ds"}),
            (
                "chosen table",
                {"gcp_project": "p-emu", "dataset": "ds", "allow_workspace_destination_override": True},
            ),
        ):
            self._write_global_config({"projects": {
                str(ws_prod): prod_rule, str(ws_emu): {**emu_rule, **emu_table},
            }})
            for command in (["flush"], ["drain", "--once"]):
                with self.subTest(label, command=command[0]):
                    server_b.inserted_rows.clear()
                    queue = self._queue_sample_rows("p-x", "evt-x1", spool_dir=prod)
                    rc, out, err = self._routed(
                        command[0], ws_prod, *command[1:], "--json", env=env
                    )
                    self.assertEqual(rc, 0, out + err)
                    self.assertEqual(self._sent_ids(server_b), ["evt-x1"])
                    self.assertEqual(spool.list_pending_files(queue), [])
        with self.subTest("directory no config uses"):
            self._write_global_config({"projects": {
                str(ws_prod): prod_rule,
                str(ws_emu): {**emu_rule, "gcp_project": "p-emu", "dataset": "ds"},
            }})
            elsewhere = self._queue_sample_rows("p-x", "evt-e1", spool_dir=self.root / "elsewhere")
            rc, out, err = self._routed(
                "drain", ws_prod, "--once", "--dest-dir", str(elsewhere), "--json", env=env
            )
            self.assertEqual(rc, 1, out + err)
            self._assert_drain_held(out, "endpoint_unknown")
        link = self.root / "spool-link"
        for label, rule_spool_dir, extra_env in (
            ("spool_dir links to the directory", link, {}),
            ("spool_dir has a ~ that cannot be expanded", "~/spool-a", {"HOME": ""}),
        ):
            with self.subTest(label):
                if rule_spool_dir is link:
                    self._symlink_or_skip(self.spool_dir, link)
                self._write_global_config({"projects": {
                    str(ws_a): {
                        "enabled": True, "spool_dir": str(rule_spool_dir), "gcp_project": "p-target",
                        "dataset": "ds", "http_endpoint": self.server.base_url,
                    },
                    str(ws_b): {"enabled": True, "gcp_project": "p-target", "dataset": "ds"},
                }})
                rc, out, err = self._routed("flush", ws_b, "--json", env={**env, **extra_env})
                self.assertEqual(rc, 1, out + err)
                self._assert_held(out, shared, "endpoint_conflict")
        self.assertEqual(len(spool.list_pending_files(shared)), 1)
        self.assertEqual(self._sent_ids(self.server), [])

    def test_flush_and_drain_take_a_queue_named_through_a_link_from_where_it_leads(
        self,
    ) -> None:
        """A queue named through a link to its spool dir counts the configs of that dir.

        B's BQAA_SPOOL_DIR, or drain --dest-dir, may name the spool that A's rule
        sets through a link. The queue's folder is taken with links resolved, so
        A's endpoint counts, and the queue stays.
        """
        import drainer  # noqa: PLC0415

        server_b = self._second_server()
        ws_a, ws_b = self._workspaces("ws-a", "ws-b")
        queue = self._queue_sample_rows("p-target", "evt-t1")
        link = self.root / "spool-link"
        self._symlink_or_skip(self.spool_dir, link)
        linked = link / queue.name
        self.assertEqual(
            drainer._queue_dir_parts(linked),
            (drainer._spool_dir_key(self.spool_dir), queue.name),
        )
        self._write_global_config({"projects": {
            str(ws_a): {
                "enabled": True, "spool_dir": str(self.spool_dir), "gcp_project": "p-target",
                "dataset": "ds", "http_endpoint": self.server.base_url,
            },
            str(ws_b): {"enabled": True, "gcp_project": "p-target", "dataset": "ds"},
        }})
        env = {"BQAA_HTTP_ENDPOINT": server_b.base_url}
        rc, out, err = self._routed("flush", ws_b, "--json", env={**env, "BQAA_SPOOL_DIR": str(link)})
        self.assertEqual(rc, 1, out + err)
        self._assert_held(out, linked, drainer.ENDPOINT_CONFLICT)
        rc, out, err = self._routed(
            "drain", ws_b, "--once", "--dest-dir", str(linked), "--json", env=env
        )
        self.assertEqual(rc, 1, out + err)
        self._assert_drain_held(out, drainer.ENDPOINT_CONFLICT)
        self.assertEqual((self._sent_ids(self.server), self._sent_ids(server_b)), ([], []))

    def test_import_flush_and_backfill_route_their_queue_as_flush_does(self) -> None:
        """`import --flush` and `backfill` send their queue as `flush` would, or keep it.

        Workspaces A and B write to one table for different http_endpoint values,
        so B's `import --flush` and `backfill` leave that queue, A's rows included,
        and exit 1 with the reason. `backfill` also keeps a queue while the global
        config cannot be read.
        """
        server_b = self._second_server()
        ws_a, ws_b = self._workspaces("ws-a", "ws-b")
        env = {"BQAA_HTTP_ENDPOINT": server_b.base_url}
        self._write_global_config({"projects": {
            str(ws_a): {
                "enabled": True, "gcp_project": "p-shared", "dataset": "ds",
                "http_endpoint": self.server.base_url,
            },
            str(ws_b): {"enabled": True, "gcp_project": "p-shared", "dataset": "ds"},
        }})
        queue = self._queue_sample_rows("p-shared", "evt-a1")
        tfile = self._write_transcript(
            "conv-routing", self._sample_transcript_lines(), trailing_newline=True
        )

        def bury_one(dest: Path) -> None:
            # As a rejected envelope is moved: into dead-letter/, for backfill to replay.
            dead = spool.dead_letter_dir(dest)
            dead.mkdir(mode=0o700, exist_ok=True)
            envelope = spool.list_pending_files(dest)[0]
            os.replace(envelope, dead / envelope.name)

        for command, flags, result in (
            ("import", [str(tfile), "--flush"], "Flush result"),
            ("backfill", [], "Drain result"),
        ):
            for as_json in (True, False):
                with self.subTest(command, json=as_json):
                    if command == "backfill":
                        bury_one(queue)
                    pending = len(spool.list_pending_files(queue))
                    rc, out, err = self._routed(
                        command, ws_b, *flags, *(["--json"] if as_json else []), env=env
                    )
                    self.assertEqual(rc, 1, out + err)
                    if as_json:
                        payload = json.loads(out)
                        self.assertFalse(payload["ok"])
                        drain = payload["drain"]
                        self.assertEqual((drain["outcome"], drain["rows_sent"]), ("error", 0))
                        self.assertTrue(
                            drain["last_error"].startswith("endpoint_conflict: "), drain
                        )
                        self.assertEqual(
                            drain["pending_remaining"], len(spool.list_pending_files(queue))
                        )
                    else:
                        self.assertIn("\n" + result + ": outcome=error sent=0 ", out)
                        self.assertIn(f"\nLeft queued: 1{self._CONFLICT_LINE}\n", out)
                    if command == "import":
                        self.assertGreater(len(spool.list_pending_files(queue)), pending)
                    else:
                        self.assertEqual(len(spool.list_pending_files(queue)), pending + 1)
        trace_env = {
            **env, "BQAA_TRACE_ENABLED": "true", "BQAA_PROJECT_ID": "p-env", "BQAA_DATASET": "ds",
        }
        own = self._queue_sample_rows("p-env", "evt-e1")
        bury_one(own)
        self.config_path.write_bytes(b"[]")
        with self.subTest("backfill", global_config="unreadable"):
            rc, out, err = self._routed("backfill", ws_b, "--json", env=trace_env)
            self.assertEqual(rc, 1, out + err)
            payload = json.loads(out)
            self.assertEqual(payload["replayed"]["replayed_files"], 1)
            self.assertTrue(
                payload["drain"]["last_error"].startswith("routing_unavailable: "), payload
            )
            self.assertEqual(len(spool.list_pending_files(own)), 1)
        self.assertEqual((self._sent_ids(self.server), self._sent_ids(server_b)), ([], []))

    def _run_drainer(self, argv: list[str], env: dict[str, str]) -> tuple[int, str]:
        """Runs drainer.main in this process with `env` added; returns rc and stderr."""
        import drainer  # noqa: PLC0415

        full_env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(self.home),
            "TMPDIR": str(self.root / "tmp"),
            "BQAA_SPOOL_DIR": str(self.spool_dir),
            "BQAA_ACCESS_TOKEN": "test-loopback-token",
        }
        for key in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"):
            if key in os.environ:
                full_env[key] = os.environ[key]
        full_env.update(env)
        (self.root / "tmp").mkdir(exist_ok=True)
        err = io.StringIO()
        with mock.patch.dict(os.environ, full_env, clear=True), mock.patch("sys.stderr", err):
            rc = drainer.main(list(argv))
        return rc, err.getvalue()

    def test_drainer_routes_its_queue_unless_ensure_drainer_did(self) -> None:
        """drainer.py run by hand keeps a queue that `flush` would keep, with the reason.

        It reads the global config that --config names, or the default one. A
        --dest-dir whose ~ cannot be expanded fails as before, unchecked.
        ensure_drainer checks the queue before it starts a drainer, and passes
        --routed so the drainer does not check it again with the endpoint and
        table it is given. Without config.py the drainer keeps every queue while
        a project rule sets http_endpoint, or while the global config cannot be read.
        """
        import drainer  # noqa: PLC0415

        server_b = self._second_server()
        ws_a, ws_b = self._workspaces("ws-a", "ws-b")
        rule_a = {"enabled": True, "gcp_project": "p-shared", "dataset": "ds"}
        projects = {
            str(ws_a): {**rule_a, "http_endpoint": self.server.base_url},
            str(ws_b): dict(rule_a),
        }
        queue = self._queue_sample_rows("p-shared", "evt-a1")
        argv = ["--dest-dir", str(queue), "--once", "--ignore-backoff"]
        env = {"BQAA_HTTP_ENDPOINT": server_b.base_url}
        custom = self.root / "custom.json"
        custom.write_text(json.dumps({"projects": projects}), encoding="utf-8")
        # (flags, the file at the default path): with --config, that file is not read.
        for flags, default_file in (([], {"projects": projects}), (["--config", str(custom)], {})):
            with self.subTest(flags=flags):
                self._write_global_config(default_file)
                rc, err = self._run_drainer([*argv, *flags], env)
                self.assertEqual(rc, 1, err)
                self.assertIn(f"Left queued: 1{self._CONFLICT_LINE}\n", err)
                self.assertEqual(len(spool.list_pending_files(queue)), 1)
        with self.subTest("--dest-dir with a ~ that cannot be expanded"):
            rc, err = self._run_drainer(
                ["--dest-dir", f"~/spool/{queue.name}", "--once", "--config", str(custom)],
                {**env, "HOME": ""},
            )
            self.assertEqual(rc, 1, err)
            self.assertTrue(err.startswith("error: "), err)
            self.assertNotIn("Left queued:", err)
        argv.extend(["--config", str(self.config_path)])
        orig_import = drainer._import_sibling
        no_config = mock.patch.object(
            drainer, "_import_sibling", side_effect=lambda n: None if n == "config" else orig_import(n)
        )
        for label, raw in (("rule sets an endpoint", json.dumps({"projects": projects})), ("list", "[]")):
            with self.subTest("without config.py", global_config=label), no_config:
                self.config_path.write_text(raw, encoding="utf-8")
                rc, err = self._run_drainer(argv, env)
                self.assertEqual(rc, 1, err)
                self.assertIn(f"Left queued: 1{self._UNAVAILABLE_LINE}\n", err)
        with self.subTest("without config.py", global_config="~ that cannot be expanded"), no_config:
            rc, err = self._run_drainer([*argv[:-1], "~/bqaa.json"], {**env, "HOME": ""})
            self.assertEqual(rc, 1, err)
            self.assertIn(f"Left queued: 1{self._UNAVAILABLE_LINE}\n", err)
        self.assertEqual((self._sent_ids(self.server), self._sent_ids(server_b)), ([], []))
        with self.subTest("without config.py", global_config="no endpoint"), no_config:
            self._write_global_config({"projects": {str(ws_a): rule_a, str(ws_b): rule_a}})
            rc, err = self._run_drainer(argv, env)
            self.assertEqual(rc, 0, err)
            self.assertEqual(self._sent_ids(server_b), ["evt-a1"])
        with self.subTest("--routed"):
            self._write_global_config({"projects": projects})
            self._queue_sample_rows("p-shared", "evt-a2")
            rc, err = self._run_drainer([*argv, "--routed"], env)
            self.assertEqual(rc, 0, err)
            self.assertEqual(self._sent_ids(server_b), ["evt-a1", "evt-a2"])
        self.assertEqual(self._sent_ids(self.server), [])

    def _host_spool(self, host: str) -> Path:
        """Makes the spool of a host's plugin data directory for this plugin; returns it."""
        path = self.home / ".gemini" / host / "plugin_data" / "bigquery-agent-analytics-antigravity"
        (path / "spool").mkdir(parents=True)
        return path / "spool"

    def test_drainer_and_drain_route_a_queue_in_the_spool_of_any_host(self) -> None:
        """A config whose spool_dir is not set counts in the spool of every host.

        The hooks queue rows under the PLUGIN_DATA of the host that runs them,
        which drainer.py run by hand does not have and `drain` may set to another
        host's directory (with --plugin-data, or the most recently active of
        several), so such a config counts in the spool of every host plugin data
        directory and in the one in the temp directory, also without the
        BQAA_SPOOL_DIR of the shell, which the hooks may not have. It counts in no
        other directory. A spool_dir that a project rule, `defaults`, or
        BQAA_SPOOL_DIR sets counts only there.
        """
        import config  # noqa: PLC0415

        server_b = self._second_server()
        ws_a, ws_b = self._workspaces("ws-a", "ws-b")
        host = self._host_spool("host-a")
        other = self._host_spool("host-b").parent
        # Without an euid (on Windows), USERNAME names the temp directory's spool.
        user = {"USERNAME": "dev"}
        temp = config._default_base_data_dir({"TMPDIR": str(self.root / "tmp"), **user}) / "spool"
        elsewhere = str(self.root / "elsewhere")
        env = {"BQAA_SPOOL_DIR": "", "BQAA_HTTP_ENDPOINT": server_b.base_url, **user}
        shell = {"BQAA_SPOOL_DIR": str(self.spool_dir)}
        conflict, unknown = "endpoint_conflict", "endpoint_unknown"
        lines = {conflict: self._CONFLICT_LINE, unknown: self._UNKNOWN_LINE}
        # (label, defaults, what B's rule adds, the spool of the queue, more env, the
        # server that gets the queue, or why it stays)
        cases = (
            ("tables of their own", {}, {"gcp_project": "p-b"}, host, {}, self.server),
            ("B's spool_dir is that spool", {}, {"spool_dir": str(host)}, host, {}, conflict),
            ("and the shell sets BQAA_SPOOL_DIR", {}, {"spool_dir": str(host)}, host, shell, conflict),
            ("B's spool_dir is another", {}, {"spool_dir": elsewhere}, host, {}, self.server),
            ("defaults set A's spool_dir", {"spool_dir": elsewhere}, {"spool_dir": str(host)}, host, {}, server_b),
            ("and the shell sets one", {"spool_dir": elsewhere}, {"spool_dir": str(host)}, host, shell, server_b),
            ("the temp directory's spool", {}, {"gcp_project": "p-b"}, temp, {"PLUGIN_DATA": str(other)}, self.server),
            ("a directory no config uses", {}, {"gcp_project": "p-b"}, Path(elsewhere), {}, unknown),
        )
        for i, (label, defaults, rule_b, spool_dir, extra_env, receiver) in enumerate(cases):
            # A table for each case, so that no case finds rows another one left.
            rule = {"enabled": True, "gcp_project": f"p-shared-{i}", "dataset": "ds"}
            self._write_global_config({"defaults": defaults, "projects": {
                str(ws_a): {**rule, "http_endpoint": self.server.base_url},
                str(ws_b): {**rule, **rule_b},
            }})
            for command in ("drainer", "drain"):
                with self.subTest(label, command=command):
                    event = f"evt-{i}-{command}"
                    queue = self._queue_sample_rows(rule["gcp_project"], event, spool_dir=spool_dir)
                    if command == "drainer":
                        out = ""
                        rc, err = self._run_drainer(
                            ["--dest-dir", str(queue), "--once", "--ignore-backoff"],
                            {**env, **extra_env},
                        )
                    else:
                        rc, out, err = self._routed(
                            "drain", ws_a, "--once", "--plugin-data", str(other),
                            "--dest-dir", str(queue), "--json", env={**env, **extra_env},
                        )
                    left = spool.list_pending_files(queue)
                    for envelope in left:
                        envelope.unlink()
                    if isinstance(receiver, str):
                        self.assertEqual(rc, 1, out + err)
                        if command == "drainer":
                            self.assertIn(f"Left queued: 1{lines[receiver]}\n", err)
                        else:
                            self._assert_drain_held(out, receiver)
                        self.assertEqual(len(left), 1)
                    else:
                        self.assertEqual(rc, 0, out + err)
                        self.assertEqual(left, [])
                    for server in (self.server, server_b):
                        self.assertEqual(event in self._sent_ids(server), server is receiver)

    def test_drainer_flags_apply_to_the_config_its_queue_goes_out_with(self) -> None:
        """drainer.py flags apply when its queue goes out with a project rule's config.

        As they do with the drainer's own config: --batch-size, --max-batch-bytes,
        --max-retry-age, --http-timeout, and --partition-expiration-days, which a
        table the drainer creates gets.
        """
        import drainer  # noqa: PLC0415

        server_b = self._second_server()
        (ws_a,) = self._workspaces("ws-a")
        self._write_global_config({
            "defaults": {"batch_size": 500, "partition_expiration_days": 30},
            "projects": {str(ws_a): {
                "enabled": True, "gcp_project": "p-a", "dataset": "ds",
                "http_endpoint": self.server.base_url,
            }},
        })
        queue = self._queue_sample_rows("p-a", "evt-1", "evt-2", "evt-3")
        self.server.missing_table_inserts = 1
        with mock.patch.object(
            drainer, "drain_destination", wraps=drainer.drain_destination
        ) as drain:
            rc, err = self._run_drainer(
                [
                    "--dest-dir", str(queue), "--once", "--ignore-backoff", "--batch-size", "1",
                    "--max-batch-bytes", "65536", "--max-retry-age", "3600",
                    "--http-timeout", "2.5", "--partition-expiration-days", "90",
                ],
                {"BQAA_HTTP_ENDPOINT": server_b.base_url},
            )
        self.assertEqual(rc, 0, err)
        cfg = drain.call_args.args[1]
        self.assertEqual(
            (
                cfg.http_endpoint, cfg.batch_size, cfg.max_batch_bytes, cfg.max_retry_age_s,
                cfg.http_timeout_s, cfg.partition_expiration_days,
            ),
            (self.server.base_url, 1, 65536, 3600, 2.5, 90),
        )
        self.assertEqual(self._sent_ids(self.server), ["evt-1", "evt-2", "evt-3"])
        # The insert that found no table, then one for each row.
        self.assertEqual(len(self.server.authorizations), 4)
        (table,) = self.server.created_tables
        self.assertEqual(table["timePartitioning"]["expirationMs"], str(90 * 86_400_000))

    def test_flush_sends_a_queue_with_a_rule_that_is_on_before_one_that_is_off(self) -> None:
        """A queue for another endpoint goes out with the config of a rule that is on.

        A rule that is off may have queued rows for the same table and endpoint
        before, but its token command may be out of use.
        """
        server_b = self._second_server()
        ws_off, ws_on, ws_b = self._workspaces("ws-a1-off", "ws-a2-on", "ws-b")
        rule = {"gcp_project": "p-a", "dataset": "ds", "http_endpoint": self.server.base_url}
        self._write_global_config({"projects": {
            str(ws_off): {
                **rule, "enabled": False,
                "access_token_command": [sys.executable, "-c", "import sys; sys.exit(1)"],
            },
            str(ws_on): {
                **rule, "enabled": True,
                "access_token_command": [sys.executable, "-c", "print('tok-on')"],
            },
            str(ws_b): {
                "enabled": True, "gcp_project": "p-b", "dataset": "ds",
                "http_endpoint": server_b.base_url,
            },
        }})
        queue = self._queue_sample_rows("p-a", "evt-a1")
        rc, out, err = self._routed("flush", ws_b, "--all", "--json", env={"BQAA_ACCESS_TOKEN": ""})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(self._sent_ids(self.server), ["evt-a1"])
        self.assertEqual(self.server.authorizations, ["Bearer tok-on"])
        self.assertEqual(spool.list_pending_files(queue), [])

    def test_drain_and_drainer_route_a_dest_dir_that_ends_in_a_dot(self) -> None:
        """A --dest-dir of "." or ".." is routed as the queue it names once resolved."""
        import drainer  # noqa: PLC0415

        server_b = self._second_server()
        ws_a, ws_b = self._workspaces("ws-a", "ws-b")
        self._write_global_config({"projects": {
            str(ws_a): {
                "enabled": True, "gcp_project": "p-a", "dataset": "ds",
                "http_endpoint": self.server.base_url,
            },
            str(ws_b): {"enabled": True, "gcp_project": "p-b", "dataset": "ds"},
        }})
        env = {"BQAA_HTTP_ENDPOINT": server_b.base_url}
        here = os.getcwd()
        for command in ("drain", "drainer"):
            for dest in (".", ".."):
                with self.subTest(command, dest_dir=dest):
                    event = f"evt-{command}-{len(dest)}"
                    queue = self._queue_sample_rows("p-a", event)
                    below = spool.dead_letter_dir(queue)
                    below.mkdir(mode=0o700, exist_ok=True)
                    os.chdir(queue if dest == "." else below)
                    try:
                        if command == "drain":
                            rc, out, err = self._routed(
                                "drain", ws_b, "--once", "--dest-dir", dest, "--json", env=env
                            )
                        else:
                            out = ""
                            rc, err = self._run_drainer(
                                ["--dest-dir", dest, "--once", "--ignore-backoff"], env
                            )
                    finally:
                        os.chdir(here)
                    left = spool.list_pending_files(queue)
                    for envelope in left:
                        envelope.unlink()
                    self.assertEqual(rc, 0, out + err)
                    self.assertEqual(left, [])
                    self.assertIn(event, self._sent_ids(self.server))
        # After a link, ".." is taken as the system takes it when the drainer opens
        # the path: from where the link leads on POSIX, but from the folder of the
        # link on Windows, which drops "link\.." before it follows a link (and so
        # does os.path.realpath there). The path is routed as the folder opened.
        with self.subTest("drainer", dest_dir="link/.."):
            queue = self._queue_sample_rows("p-a", "evt-link")
            below = spool.dead_letter_dir(queue)
            below.mkdir(mode=0o700, exist_ok=True)
            link = self.root / "elsewhere" / "link"
            link.parent.mkdir()
            self._symlink_or_skip(below, link)
            dest = os.path.join(link, os.pardir)
            routed = os.path.join(*drainer._queue_dir_parts(Path(dest)))
            self.assertTrue(os.path.samefile(dest, routed), routed)
            opens_queue = os.path.samefile(dest, queue)
            self.assertEqual(opens_queue, os.name != "nt")
            rc, err = self._run_drainer(["--dest-dir", dest, "--once", "--ignore-backoff"], env)
            left = spool.list_pending_files(queue)
            for envelope in left:
                envelope.unlink()
            self.assertEqual(rc, 0, err)
            self.assertEqual(len(left), 0 if opens_queue else 1)
            self.assertEqual("evt-link" in self._sent_ids(self.server), opens_queue)
        self.assertEqual(self._sent_ids(server_b), [])

    def test_drainer_reads_the_global_config_as_config_py_does(self) -> None:
        """Without config.py the drainer reads the global config as config.py does.

        The same content, and a warning for the same files: one over 1 MiB, not
        UTF-8, not JSON, not an object, not a regular file, that cannot be
        opened, or missing because it or a folder above it links to nothing.
        """
        import config  # noqa: PLC0415
        import drainer  # noqa: PLC0415

        def check(path: Path, warned: bool) -> None:
            data, warning = drainer._read_global_config(path, None)
            want_data, want_warning = config._read_json_dict(path)
            self.assertEqual((data, warning is not None), (want_data, want_warning is not None))
            self.assertEqual(warning is not None, warned, warning)

        def unreadable(path: Path) -> None:
            path.write_bytes(b"{}")
            path.chmod(0)

        # (label, the bytes of the file, or a function that makes it, or None for
        # no file; whether it gives a warning)
        cases: list[tuple[str, Any, bool]] = [
            ("object", b'{"projects": {"/w": {"dataset": "ds"}}}', False),
            ("missing", None, False),
            ("1 MiB", b"{}" + b" " * (1024 * 1024 - 2), False),
            ("over 1 MiB", b"{}" + b" " * (1024 * 1024 - 1), True),
            ("not UTF-8", b'{"a": "\xe9"}', True),
            ("byte order mark", b"\xef\xbb\xbf{}", True),
            ("empty", b"", True),
            ("not JSON", b"{", True),
            ("list", b"[]", True),
            ("directory", os.mkdir, True),
        ]
        if hasattr(os, "mkfifo"):
            cases.append(("FIFO", os.mkfifo, True))
        if os.name != "nt" and os.geteuid() != 0:
            cases.append(("no read permission", unreadable, True))
        for i, (label, make, warned) in enumerate(cases):
            with self.subTest(label):
                path = self.root / "configs" / str(i) / "bqaa.json"
                path.parent.mkdir(parents=True)
                if isinstance(make, bytes):
                    path.write_bytes(make)
                elif make is not None:
                    make(path)
                check(path, warned)
        with self.subTest("link to nothing"):
            path = self.root / "configs" / "link" / "bqaa.json"
            path.parent.mkdir()
            self._symlink_or_skip(self.root / "configs" / "gone.json", path)
            check(path, True)
        with self.subTest("folder that links to nothing"):
            folder = self.root / "configs" / "folder-link"
            self._symlink_or_skip(self.root / "configs" / "gone", folder)
            check(folder / "bqaa.json", True)

    def test_ensure_drainer_starts_no_drainer_for_a_queue_flush_would_keep(self) -> None:
        """The hooks start a drainer only for a queue that `flush` would send.

        ensure_drainer checks the queue as `flush` does, with its caller's
        environment, and starts none while the global config cannot be read. A
        drainer it starts gets --routed. With BQAA_BIGQUERY_API_BASE set, every
        queue goes there, unless the global config cannot be read. on_held gets
        the reason a queue stays, and nothing when no drainer starts for another
        reason, as in a dry run, or for a workspace without a destination.
        """
        import config  # noqa: PLC0415
        import drainer  # noqa: PLC0415

        server_b = self._second_server()
        ws_a, ws_b, ws_c = self._workspaces("ws-a", "ws-b", "ws-c")
        self._write_global_config({"projects": {
            str(ws_a): {
                "enabled": True, "gcp_project": "p-shared", "dataset": "ds",
                "http_endpoint": self.server.base_url,
            },
            str(ws_b): {"enabled": True, "gcp_project": "p-shared", "dataset": "ds"},
            str(ws_c): {"enabled": True, "gcp_project": "p-c", "dataset": "ds"},
        }})
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(self.home),
            "TMPDIR": str(self.root / "tmp"),
            "BQAA_SPOOL_DIR": str(self.spool_dir),
            "BQAA_ACCESS_TOKEN": "test-loopback-token",
            "BQAA_HTTP_ENDPOINT": server_b.base_url,
        }
        for key in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"):
            if key in os.environ:
                env[key] = os.environ[key]
        (self.root / "tmp").mkdir(exist_ok=True)

        def started(ws: Path, held: tuple[str, ...] = (), **extra: str) -> list[list[str]]:
            calls: list[list[str]] = []
            reasons: list[str] = []
            with mock.patch.dict(os.environ, {**env, **extra}, clear=True), mock.patch.object(
                drainer.subprocess, "Popen", side_effect=lambda cmd, **kwargs: calls.append(list(cmd))
            ):
                cfg = config.resolve_config(
                    workspace_paths=[str(ws)], config_path=str(self.config_path)
                )
                self.assertEqual(
                    drainer.ensure_drainer(cfg, on_held=reasons.append), bool(calls)
                )
            self.assertEqual(reasons, list(held))
            return calls

        for ws in (ws_a, ws_b):
            with self.subTest(ws=ws.name):
                self.assertEqual(started(ws, (drainer.ENDPOINT_CONFLICT,)), [])
        self.assertEqual(started(ws_b, BQAA_DRY_RUN="true"), [])
        (cmd,) = started(ws_c)
        self.assertIn("--routed", cmd)
        self.assertEqual(len(started(ws_b, BQAA_BIGQUERY_API_BASE=server_b.base_url)), 1)
        self.config_path.write_bytes(b"[]")
        trace = {"BQAA_TRACE_ENABLED": "true", "BQAA_PROJECT_ID": "p-env", "BQAA_DATASET": "ds"}
        self.assertEqual(started(ws_c, (drainer.ROUTING_UNAVAILABLE,), **trace), [])
        api_base = {"BQAA_BIGQUERY_API_BASE": server_b.base_url}
        self.assertEqual(started(ws_c, (drainer.ROUTING_UNAVAILABLE,), **api_base, **trace), [])
        self.assertEqual(started(ws_c, BQAA_DRY_RUN="true", **trace), [])
        self.assertEqual(started(ws_c, **api_base), [])

    def test_doctor_shows_rejected_rows_and_why_until_they_are_delivered(self) -> None:
        """`doctor --live` fails while dead-letter/ holds rows BigQuery refused.

        The identity can read the dataset and table, so live_bigquery passes. The
        last refusal stays in `status` and `doctor` after an idle `flush`, and goes
        once `backfill` delivers the rows.
        """
        rule = {"enabled": True, "gcp_project": "p-refused", "dataset": "ds"}
        self._write_global_config({"projects": {str(self.workspace): rule}})
        where = ["--config", str(self.config_path), "--workspace", str(self.workspace)]

        def _run(*argv: str) -> tuple[int, dict[str, Any]]:
            rc, out, err = self._main_in_process([*argv, *where, "--json"])
            self.assertTrue(out, err)
            return rc, json.loads(out)

        def _doctor() -> tuple[int, Any]:
            rc, payload = _run("doctor", "--live")
            checks = {c["name"]: c for c in payload["checks"]}
            self.assertTrue(checks["live_bigquery"]["ok"], payload)
            self.assertEqual(payload["ok"], rc == 0)
            return rc, checks.get("dead_letter")

        dest = self._queue_sample_rows("p-refused", "evt-1", "evt-2")
        dead_dir = spool.dead_letter_dir(dest)
        clean = {
            "name": "dead_letter", "ok": True, "advisory": False,
            "detail": f"no dead-letter files in {dead_dir}",
        }
        self.assertEqual(_doctor(), (0, clean))

        refusal = "Access Denied: Streaming insert is not allowed in the free tier"
        self.server.insert_status = 403
        self.server.insert_body = {
            "error": {
                "code": 403,
                "status": "PERMISSION_DENIED",
                "message": refusal,
                "errors": [{"reason": "accessDenied", "message": refusal}],
            }
        }
        rc, flushed = _run("flush")
        self.assertEqual((rc, flushed["rows_dead_lettered"]), (1, 2), flushed)
        detail = (
            f"1 file(s), 2 row(s) in {dead_dir}; last error: HTTP 403: {refusal}. "
            "Fix the cause, then run backfill to send them again"
        )
        refused = {"name": "dead_letter", "ok": False, "advisory": False, "detail": detail}
        self.assertEqual(_doctor(), (1, refused))

        # A flush with nothing left to send keeps the reason.
        rc, flushed = _run("flush")
        self.assertEqual((rc, flushed["destinations"][0]["outcome"]), (0, "idle"), flushed)
        last = _run("status")[1]["spool"]["last_drain_status"]
        self.assertEqual((last["outcome"], last["last_error"]), ("idle", f"HTTP 403: {refusal}"))
        self.assertEqual(_doctor(), (1, refused))
        rc, out, err = self._main_in_process(["doctor", *where])
        self.assertEqual(rc, 1, out + err)
        self.assertIn(f"\n  [FAIL] dead_letter: {detail}\n", out)

        # While the workspace does not trace, the rows are a warning.
        self._write_global_config({"projects": {str(self.workspace): {**rule, "enabled": False}}})
        self.assertEqual(_doctor(), (0, {**refused, "advisory": True}))
        rc, out, err = self._main_in_process(["doctor", *where])
        self.assertEqual(rc, 0, out + err)
        self.assertIn(f"\n  [WARN] dead_letter: {detail}\n", out)
        self._write_global_config({"projects": {str(self.workspace): rule}})

        self.server.insert_status = 200
        self.server.insert_body = {}
        rc, replayed = _run("backfill")
        self.assertEqual((rc, replayed["drain"]["rows_sent"]), (0, 2), replayed)
        self.assertIsNone(_run("status")[1]["spool"]["last_drain_status"]["last_error"])
        self.assertEqual(_doctor(), (0, clean))

    def test_doctor_warns_on_dead_letter_files_without_rows_and_fails_on_an_unreadable_folder(
        self,
    ) -> None:
        rule = {"enabled": True, "gcp_project": "p-refused", "dataset": "ds"}
        self._write_global_config({"projects": {str(self.workspace): rule}})

        def _doctor() -> tuple[int, Any]:
            rc, out, err = self._main_in_process([
                "doctor", "--json",
                "--config", str(self.config_path), "--workspace", str(self.workspace),
            ])
            self.assertTrue(out, err)
            return rc, {c["name"]: c for c in json.loads(out)["checks"]}.get("dead_letter")

        dest = self._queue_sample_rows("p-refused", "evt-1")
        dead_dir = spool.dead_letter_dir(dest)
        corrupt = dest / "0-corrupt.json"
        corrupt.write_text("{", encoding="utf-8")
        spool.quarantine_corrupt_file(dest, corrupt, "not JSON")
        self.assertEqual(
            _doctor(),
            (
                0,
                {
                    "name": "dead_letter", "ok": False, "advisory": True,
                    "detail": f"1 file(s), 0 row(s) in {dead_dir}",
                },
            ),
        )

        # Rows that cannot be counted are never reported as none.
        shutil.rmtree(dead_dir)
        dead_dir.write_text("", encoding="utf-8")
        rc, check = _doctor()
        self.assertEqual((rc, check["ok"], check["advisory"]), (1, False, False), check)
        self.assertTrue(check["detail"].startswith("cannot read the spool: "), check)

    def _dead_letter_run(
        self, command: str, *, enabled: bool = True, **settings: Any
    ) -> tuple[int, dict[str, Any]]:
        """Runs `command --json` for a workspace of p-refused; returns rc and payload."""
        rule = {"enabled": enabled, "gcp_project": "p-refused", "dataset": "ds", **settings}
        self._write_global_config({"projects": {str(self.workspace): rule}})
        return self._dead_letter_run_as_is(command)

    def _dead_letter_run_as_is(
        self, command: str, **env: str
    ) -> tuple[int, dict[str, Any]]:
        """As _dead_letter_run, with the global config as it is."""
        rc, out, err = self._main_in_process(
            [
                command, "--json",
                "--config", str(self.config_path), "--workspace", str(self.workspace),
            ],
            extra_env=env,
        )
        self.assertTrue(out, err)
        return rc, json.loads(out)

    @staticmethod
    def _dead_letter_check(payload: dict[str, Any]) -> dict[str, Any]:
        return {c["name"]: c for c in payload["checks"]}["dead_letter"]

    def _reject_queued_rows(self, dest: Path) -> Path:
        """Moves the one queued envelope of `dest` to dead-letter/; returns its new path."""
        (queued,) = spool.list_pending_files(dest)
        envelope = spool.read_envelope(queued)
        queued.unlink()
        return spool.quarantine_rows(dest, envelope, envelope["rows"], "refused")

    def test_doctor_fails_on_a_dead_letter_file_that_backfill_cannot_read(self) -> None:
        """A link or a file without access fails `doctor`, traced or not, as it fails `backfill`."""
        dest = self._queue_sample_rows("p-refused", "evt-1")
        (queued,) = spool.list_pending_files(dest)
        envelope = spool.read_envelope(queued)
        dead_dir = spool.dead_letter_dir(dest)

        def _check(name: str, others: str = "") -> None:
            detail = (
                f"backfill cannot read 1 file(s) in {dead_dir} (a link, or no access), "
                f"such as {name}{others}"
            )
            for enabled in (True, False):
                rc, payload = self._dead_letter_run("doctor", enabled=enabled)
                self.assertEqual(
                    (rc, {c["name"]: c for c in payload["checks"]}["dead_letter"]),
                    (1, {"name": "dead_letter", "ok": False, "advisory": False, "detail": detail}),
                )
            rc, payload = self._dead_letter_run("backfill", enabled=True)
            self.assertEqual((rc, payload["replayed"]["failed_files"]), (1, 1), payload)

        with self.subTest("a link"):
            dead_dir.mkdir(mode=0o700)
            target = self.root / "elsewhere.json"
            target.write_text(json.dumps(envelope), encoding="utf-8")
            link = dead_dir / "dl-link.json"
            self._symlink_or_skip(target, link)
            try:
                _check(link.name)
            finally:
                link.unlink()
        if os.name == "posix" and os.geteuid() != 0:
            locked = spool.quarantine_rows(dest, envelope, envelope["rows"], "refused")
            os.chmod(locked, 0o000)
            with self.subTest("no access"):
                _check(locked.name)
            with self.subTest("no access, beside a file with rows"):
                spool.quarantine_rows(dest, envelope, envelope["rows"], "refused")
                _check(
                    locked.name,
                    f". 2 file(s), 1 row(s) in {dead_dir}. "
                    "Fix the cause, then run backfill to send them again",
                )

    def test_doctor_fails_on_an_unreadable_spool_while_the_workspace_does_not_trace(self) -> None:
        """A spool that cannot be read fails `doctor`, as it does `status`, with tracing off."""
        dest = self._queue_sample_rows("p-refused", "evt-1")
        dead_dir = spool.dead_letter_dir(dest)

        def _check() -> None:
            self.assertEqual(self._dead_letter_run("status", enabled=False)[0], 1)
            rc, payload = self._dead_letter_run("doctor", enabled=False)
            check = {c["name"]: c for c in payload["checks"]}["dead_letter"]
            self.assertEqual((rc, check["ok"], check["advisory"]), (1, False, False), check)
            self.assertTrue(check["detail"].startswith("cannot read the spool: "), check)

        with self.subTest("dead-letter is a file"):
            dead_dir.write_text("", encoding="utf-8")
            try:
                _check()
            finally:
                dead_dir.unlink()
        if os.name == "posix" and os.geteuid() != 0:
            with self.subTest("no access to the queue"):
                os.chmod(dest, 0o000)
                try:
                    _check()
                finally:
                    os.chmod(dest, 0o700)
        with self.subTest("dead-letter is a link"):
            elsewhere = self.root / "elsewhere"
            elsewhere.mkdir(mode=0o700)
            self._symlink_or_skip(elsewhere, dead_dir)
            _check()

    def test_doctor_checks_the_dead_letters_that_backfill_sends_if_the_config_is_unreadable(
        self,
    ) -> None:
        """While the global config cannot be read, `doctor` does not look at the dry-run queue."""
        dest = self._queue_sample_rows("p-refused", "evt-1", "evt-2")
        dead_dir = self._reject_queued_rows(dest).parent
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_bytes(b"[]")
        env = {"BQAA_PROJECT_ID": "p-refused", "BQAA_DATASET": "ds"}
        check = self._dead_letter_check(self._dead_letter_run_as_is("doctor", **env)[1])
        self.assertEqual(
            check,
            {
                "name": "dead_letter", "ok": False, "advisory": True,
                "detail": f"1 file(s), 2 row(s) in {dead_dir}. "
                "Fix the cause, then run backfill to send them again",
            },
        )

        self._symlink_or_skip(self.root / "elsewhere.json", dead_dir / "dl-link.json")
        rc, payload = self._dead_letter_run_as_is("doctor", **env)
        check = self._dead_letter_check(payload)
        self.assertEqual((rc, check["ok"], check["advisory"]), (1, False, False), check)
        rc, payload = self._dead_letter_run_as_is("backfill", **env)
        self.assertEqual((rc, payload["dest_dir"]), (1, str(dest)), payload)

    def test_doctor_does_not_follow_a_link_on_the_way_to_the_dead_letters(self) -> None:
        """A link in place of the spool directory or a queue fails the check, dangling or not."""
        dest = self._queue_sample_rows("p-refused", "evt-1")
        self._reject_queued_rows(dest)
        dry_dir = self.spool_dir / spool.DRY_RUN_DIRNAME
        dry_dest = dry_dir / dest.name
        shutil.copytree(dest, dry_dest)
        for path in (dry_dir, dry_dest, dry_dest / dest.name):
            if path.is_dir():
                os.chmod(path, 0o700)
        aside = self.root / "aside"
        for label, linked, dry_run in (
            ("spool directory", self.spool_dir, False),
            ("dry-run directory", dry_dir, True),
            ("queue", dest, False),
            ("dry-run queue", dry_dest, True),
        ):
            for dangling in (False, True):
                with self.subTest(label, dangling=dangling):
                    os.replace(linked, aside)
                    try:
                        self._symlink_or_skip(
                            self.root / "nowhere" if dangling else aside, linked
                        )
                        rc, payload = self._dead_letter_run("doctor", dry_run=dry_run)
                    finally:
                        if linked.is_symlink():
                            self._remove_symlink(linked)
                        os.replace(aside, linked)
                    check = self._dead_letter_check(payload)
                    self.assertEqual((rc, check["ok"], check["advisory"]), (1, False, False), check)
                    self.assertEqual(
                        check["detail"],
                        f"cannot read the spool: Refusing symlink directory: {linked}",
                    )

    def test_dead_letters_are_not_inspected_through_a_linked_queue(self) -> None:
        """The helper refuses a link in place of the queue on its own, without `doctor`."""
        dest = self._queue_sample_rows("p-refused", "evt-1")
        self._reject_queued_rows(dest)
        self.assertEqual(spool.inspect_dead_letters(dest), (1, 1, []))
        link = self.root / "linked-queue"
        self._symlink_or_skip(dest, link)
        with self.assertRaisesRegex(spool.SpoolSecurityError, "Refusing symlink directory"):
            spool.inspect_dead_letters(link)

    def test_doctor_reads_the_dead_letters_it_listed(self) -> None:
        """A link swapped in between listing and opening is not followed."""
        if os.name != "posix":
            self.skipTest("directory file descriptors need POSIX")
        dest = self._queue_sample_rows("p-refused", "evt-1")
        rejected = self._reject_queued_rows(dest)
        dead_dir = rejected.parent
        # Another folder with a file of the same name and more rows.
        other = self.root / "other"
        other.mkdir(mode=0o700)
        envelope = spool.read_envelope(rejected)
        spool.write_envelope_atomic(
            other, {**envelope, "rows": envelope["rows"] * 5}, filename=rejected.name
        )
        real_read = spool._open_regular_nofollow_read

        def _doctor_with(swap: Any) -> dict[str, Any]:
            swaps = [swap]

            def _swap_then_read(path: Path, **kwargs: Any) -> bytes:
                if path.parent == dead_dir and swaps:
                    swaps.pop()()
                return real_read(path, **kwargs)

            with mock.patch.object(
                spool, "_open_regular_nofollow_read", side_effect=_swap_then_read
            ):
                payload = self._dead_letter_run("doctor")[1]
            self.assertEqual(swaps, [])
            return self._dead_letter_check(payload)

        aside = self.root / "aside"

        def _swap_folder() -> None:
            os.replace(dead_dir, aside)
            os.symlink(other, dead_dir)

        with self.subTest("the folder"):
            try:
                check = _doctor_with(_swap_folder)
            finally:
                dead_dir.unlink()
                os.replace(aside, dead_dir)
            self.assertIn(f"1 file(s), 1 row(s) in {dead_dir}", check["detail"])

        def _swap_file() -> None:
            rejected.unlink()
            os.symlink(other / rejected.name, rejected)

        with self.subTest("a file"):
            check = _doctor_with(_swap_file)
            self.assertEqual((check["ok"], check["advisory"]), (False, False), check)
            self.assertIn(f"such as {rejected.name}", check["detail"])

    def test_a_secret_split_by_hidden_characters_is_not_shown(self) -> None:
        """No character that is not shown, nor two kinds of them, splits a secret in `doctor`."""
        import bqaa_agy  # noqa: PLC0415

        ansi, invisible = "\x1b[31m", "\u202e"
        splits = {
            "ANSI": ansi,
            "invisible": invisible,
            "ANSI, invisible": ansi + invisible,
            "invisible, ANSI": "\u200b" + ansi,
            "invisible, ANSI, invisible": "\u200b" + ansi + invisible,
            "ANSI, control, invisible": ansi + "\x00" + invisible,
            "newline": "\n",
            "ANSI, newline, invisible": ansi + "\r\n" + invisible,
            "tab": "\t",
        }
        for start, body in (
            ("ya29.", "a0AfB_byC1234567890abcdef1234567890"),
            ("ghp_", "1234567890abcdef1234567890abcdef1234"),
            ("token=", "abcdef0123456789abcdef"),
        ):
            secret = start + body
            for label, hidden in splits.items():
                with self.subTest(start, split=label):
                    for at in range(1, len(secret)):
                        split = secret[:at] + hidden + secret[at:]
                        shown = bqaa_agy._shown_diag(f"HTTP 403: Access Denied {split} for x")
                        self.assertTrue(shown.startswith("HTTP 403: Access Denied "), shown)
                        joined = "".join(shown.split())
                        for i in range(len(body) - 9):
                            self.assertNotIn(body[i : i + 10], joined, f"split at {at}")

        # Only that is hidden: any other text is shown as it is, on one line.
        self.assertEqual(
            bqaa_agy._shown_diag('HTTP 403: {\n\t"message": "Access Denied: Table p:ds.t"\n}'),
            'HTTP 403: { "message": "Access Denied: Table p:ds.t" }',
        )

    def test_doctor_redacts_and_caps_what_it_says_about_dead_letters(self) -> None:
        """The folder, a file name, and the last error are shown without secrets or controls."""
        secret = "1234567890abcdef1234567890abcdef1234"
        invisible = "\u202e\u200b"
        names = {"invisible characters": invisible}
        if os.name != "nt":  # Windows allows no control character in a name.
            names["control characters"] = f"\x1b[31m\n{invisible}"

        def _detail() -> str:
            detail = self._dead_letter_check(self._dead_letter_run("doctor")[1])["detail"]
            self.assertNotIn(secret, detail)
            self.assertTrue(detail.isprintable(), ascii(detail))
            return detail

        for label, hidden in names.items():
            with self.subTest(names=label):
                self.spool_dir = self.root / f"sp{hidden}ool gh{hidden}p_{secret}"
                dest = self._queue_sample_rows("p-refused", "evt-1")
                rejected = self._reject_queued_rows(dest)
                # As an earlier version, or something else, may have written it.
                error = (
                    f"HTTP 403: \x1b[31m{invisible}Authorization: Bearer {secret} "
                    f"gh\x1b[31m{invisible}p_{secret}\n"
                )
                spool.status_file(dest).write_text(
                    json.dumps({"outcome": "rejected", "last_error": error + "word " * 900}),
                    encoding="utf-8",
                )
                detail = _detail()
                self.assertTrue(detail.startswith("1 file(s), 1 row(s) in "), detail)
                (last_error,) = re.findall(r"last error: (HTTP 403: .*)\. Fix the cause", detail)
                self.assertLessEqual(len(last_error), 1000)

                # An error that names the folder is shown the same way.
                dead_dir = rejected.parent
                aside = self.root / "aside"
                os.replace(dead_dir, aside)
                dead_dir.write_text("", encoding="utf-8")
                detail = _detail()
                self.assertTrue(detail.startswith("cannot read the spool: "), detail)
                dead_dir.unlink()
                os.replace(aside, dead_dir)

                # Last, as it skips where links are unavailable.
                self._symlink_or_skip(rejected, dead_dir / f"dl{hidden} gh{hidden}p_{secret} .json")
                detail = _detail()
                self.assertTrue(detail.startswith("backfill cannot read 1 file(s) in "), detail)
                self.assertIn(", such as dl", detail)

    def test_status_and_doctor_show_a_queue_that_flush_and_the_hooks_keep(self) -> None:
        """`status` and `doctor` say why `flush` and the hooks leave a queue unsent.

        `status` gives the reason and what to do, in its text and as upload_held
        in --json, and still exits 0. `doctor` fails queue_routing, or warns
        while the workspace does not trace. Nothing is held with one endpoint for
        all, and a dry run, which sends nothing, shows no hold.
        """
        import drainer  # noqa: PLC0415

        # What status and doctor say about a queue that is held: why, then what to do.
        self.assertEqual(
            drainer.describe_hold(drainer.ENDPOINT_CONFLICT),
            "endpoint_conflict: configs with different http_endpoint values write to this "
            "table. Give them one http_endpoint, or separate tables, then try again.",
        )
        server_b = self._second_server()
        ws_a, ws_b = self._workspaces("ws-a", "ws-b")
        env = {"BQAA_HTTP_ENDPOINT": server_b.base_url}
        rule_a = {
            "enabled": True, "gcp_project": "p-shared", "dataset": "ds",
            "http_endpoint": self.server.base_url,
        }
        rule_b = {"enabled": True, "gcp_project": "p-shared", "dataset": "ds"}
        a_off = {**rule_a, "enabled": False}
        a_any = {**rule_a, "gcp_project": "p-a", "allow_workspace_destination_override": True}
        # (label, A's rule, B's rule, the workspace checked, why its queue stays)
        cases = (
            ("rules on", rule_a, rule_b, ws_b, drainer.ENDPOINT_CONFLICT),
            ("A's rule off", a_off, rule_b, ws_b, drainer.ENDPOINT_CONFLICT_OFF_RULE),
            ("A's rule off, from A", a_off, rule_b, ws_a, drainer.ENDPOINT_CONFLICT_OFF_RULE),
            ("A chooses tables", a_any, rule_b, ws_b, drainer.ENDPOINT_CONFLICT_ANY_TABLE),
            ("both rules off", a_off, {**rule_b, "enabled": False}, ws_b, drainer.ENDPOINT_CONFLICT),
            ("one endpoint", {**rule_a, "http_endpoint": server_b.base_url}, rule_b, ws_b, None),
            ("dry run", rule_a, {**rule_b, "dry_run": True}, ws_b, None),
        )
        for label, a, b, ws, reason in cases:
            with self.subTest(label):
                self._write_global_config({"projects": {str(ws_a): a, str(ws_b): b}})
                rc, out, err = self._routed("status", ws, "--json", env=env)
                self.assertEqual((rc, json.loads(out)["upload_held"]), (0, reason), out + err)
                rc, out, err = self._routed("status", ws, env=env)
                self.assertEqual(rc, 0, out + err)
                self.assertEqual(
                    [line for line in out.splitlines() if line.startswith("  upload held")],
                    [] if reason is None else [f"  upload held   : {drainer.describe_hold(reason)}"],
                    out,
                )
                rc, out, err = self._routed("doctor", ws, "--json", env=env)
                payload = json.loads(out)
                checks = {c["name"]: c for c in payload["checks"]}
                if label == "dry run":
                    self.assertNotIn("queue_routing", checks)
                    continue
                if reason is None:
                    self.assertEqual(rc, 0, out + err)
                    self.assertEqual(
                        checks["queue_routing"],
                        {
                            "name": "queue_routing", "ok": True, "advisory": False,
                            "detail": "flush and the hooks send this table's queue",
                        },
                    )
                    continue
                detail = (
                    "flush and the hooks leave this table's queue unsent: "
                    + drainer.describe_hold(reason)
                )
                traces = (a if ws is ws_a else b)["enabled"] is True
                self.assertEqual(
                    checks["queue_routing"],
                    {"name": "queue_routing", "ok": False, "advisory": not traces, "detail": detail},
                )
                if traces:
                    self.assertEqual((rc, payload["ok"]), (1, False), out + err)
                rc, out, err = self._routed("doctor", ws, env=env)
                marker = "FAIL" if traces else "WARN"
                self.assertIn(f"\n  [{marker}] queue_routing: {detail}\n", out)
        self.assertEqual((self._sent_ids(self.server), self._sent_ids(server_b)), ([], []))

    def test_status_and_doctor_show_no_hold_where_the_hooks_queue_nothing(self) -> None:
        """`status` and `doctor` check no queue that the hooks do not fill.

        The hooks queue nothing for a workspace without a destination, and do not
        run without config.py. Without it, `status` gives no warning about a
        global config that cannot be read, so a hold would name a cause that it
        does not show. `status` shows no hold either while it cannot read the
        spool. A workspace with a destination still shows why its queue stays.
        """
        import bqaa_agy  # noqa: PLC0415
        import drainer  # noqa: PLC0415

        server_b = self._second_server()
        ws_a, ws_none = self._workspaces("ws-a", "ws-none")
        env = {"BQAA_BIGQUERY_API_BASE": "", "BQAA_HTTP_ENDPOINT": server_b.base_url}
        destination = {"BQAA_PROJECT_ID": "p-b", "BQAA_DATASET": "ds"}
        rule_a = {
            "enabled": True, "gcp_project": "p-a", "dataset": "ds",
            "http_endpoint": self.server.base_url,
        }

        def check(
            config: Path, extra: dict[str, str], held: str | None, *, standalone: bool = False
        ) -> dict[str, Any]:
            """Checks `status` and `doctor` for ws_none; returns what `status --json` printed."""
            where = ["--workspace", str(ws_none), "--config", str(config)]
            run_env = {**env, **extra}
            with self._resolver(standalone):
                rc, out, err = self._main_in_process(["status", *where, "--json"], extra_env=run_env)
                payload = json.loads(out)
                self.assertEqual((rc, payload["upload_held"]), (0, held), out + err)
                if standalone:
                    self.assertEqual(payload["warnings"], [], out)
                rc, out, err = self._main_in_process(["status", *where], extra_env=run_env)
                self.assertEqual(rc, 0, out + err)
                self.assertEqual(
                    [line for line in out.splitlines() if line.startswith("  upload held")],
                    [] if held is None else [f"  upload held   : {drainer.describe_hold(held)}"],
                    out,
                )
                rc, out, err = self._main_in_process(["doctor", *where, "--json"], extra_env=run_env)
            checks = {c["name"]: c for c in json.loads(out)["checks"]}
            if held is None:
                self.assertNotIn("queue_routing", checks, out)
            else:
                self.assertEqual(
                    checks["queue_routing"]["detail"],
                    "flush and the hooks leave this table's queue unsent: "
                    + drainer.describe_hold(held),
                )
            return payload

        # A's rule, for another endpoint, lets workspaces choose their table.
        self._write_global_config(
            {"projects": {str(ws_a): {**rule_a, "allow_workspace_destination_override": True}}}
        )
        with self.subTest("no destination, a rule that lets workspaces choose"):
            check(self.config_path, {}, None)
        with self.subTest("a destination, a rule that lets workspaces choose"):
            payload = check(self.config_path, destination, drainer.ENDPOINT_CONFLICT_ANY_TABLE)
        with self.subTest("a destination, a spool that cannot be read"):
            dest = Path(payload["spool"]["dest_dir"])
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text("", encoding="utf-8")
            try:
                rc, out, err = self._routed("status", ws_none, "--json", env={**env, **destination})
                rc_text, text, _ = self._routed("status", ws_none, env={**env, **destination})
            finally:
                dest.unlink()
            payload = json.loads(out)
            self.assertEqual((rc, payload["upload_held"]), (1, None), out + err)
            self.assertTrue(payload["error"].startswith("spool_stats_error: "), out)
            self.assertEqual(rc_text, 1, text)
            self.assertNotIn("  upload held", text)
        self.config_path.write_text("[]", encoding="utf-8")
        with self.subTest("no destination, a global config that cannot be read"):
            check(self.config_path, {}, None)
        with self.subTest("a destination, a global config that cannot be read"):
            check(self.config_path, destination, drainer.ROUTING_UNAVAILABLE)
        self._write_global_config({"projects": {str(ws_none): rule_a}})
        with self.subTest("without config.py, a rule that sets an endpoint"):
            check(self.config_path, {}, None, standalone=True)
        with self.subTest("without config.py, a global config that links to nothing"):
            broken = self.config_path.parent / "broken.json"
            self._symlink_or_skip(self.root / "missing.json", broken)
            check(broken, {}, None, standalone=True)
            check(broken, destination, None, standalone=True)
        for blank in ("gcp_project", "dataset", "table"):
            cfg = types.SimpleNamespace(dry_run=False, gcp_project="p", dataset="ds", table="t")
            self.assertTrue(bqaa_agy._upload_hold_checked(cfg))
            setattr(cfg, blank, "")
            self.assertFalse(bqaa_agy._upload_hold_checked(cfg), blank)
        self.assertEqual((self._sent_ids(self.server), self._sent_ids(server_b)), ([], []))

    def test_a_workspace_turned_off_counts_as_on_while_its_project_rule_is_on(self) -> None:
        """A project rule that is on is never named as the one that is off.

        BQAA_TRACE_ENABLED=false and a workspace-local opt-out stop new rows, not
        the ones queued before, so the workspace checked counts as on while its
        project rule is on. A rule that is off is still named, with or without
        the kill switch.
        """
        import drainer  # noqa: PLC0415

        conflict, off_rule = drainer.ENDPOINT_CONFLICT, drainer.ENDPOINT_CONFLICT_OFF_RULE
        server_b = self._second_server()
        ws_a, ws_b = self._workspaces("ws-a", "ws-b")
        env = {"BQAA_HTTP_ENDPOINT": server_b.base_url}
        killed = {**env, "BQAA_TRACE_ENABLED": "false"}
        # A's rule, for another endpoint, lets A's workspace-local config choose B's table.
        rule_a = {
            "enabled": True, "gcp_project": "p-a", "dataset": "ds",
            "http_endpoint": self.server.base_url, "allow_workspace_destination_override": True,
        }
        rule_b = {"enabled": True, "gcp_project": "p-shared", "dataset": "ds"}
        a_off, b_off = {**rule_a, "enabled": False}, {**rule_b, "enabled": False}
        local = ws_a / ".agents" / "bqaa.json"
        local.parent.mkdir()
        shared = {"gcp_project": "p-shared"}
        opt_out = {**shared, "enabled": False}
        # (label, A's rule, B's rule, A's local config, environment, why A's queue stays)
        cases = (
            ("rules on", rule_a, rule_b, shared, env, conflict),
            ("kill switch", rule_a, rule_b, shared, killed, conflict),
            ("A opts out", rule_a, rule_b, opt_out, env, conflict),
            ("A's rule off", a_off, rule_b, shared, env, off_rule),
            ("A's rule off, kill switch", a_off, rule_b, shared, killed, off_rule),
            ("B's rule off, kill switch", rule_a, b_off, shared, killed, off_rule),
        )
        for label, a, b, ws_cfg, run_env, reason in cases:
            with self.subTest(label):
                self._write_global_config({"projects": {str(ws_a): a, str(ws_b): b}})
                local.write_text(json.dumps(ws_cfg), encoding="utf-8")
                rc, out, err = self._routed("status", ws_a, "--json", env=run_env)
                payload = json.loads(out)
                self.assertEqual(payload["gcp_project"], "p-shared", out)
                self.assertEqual((rc, payload["upload_held"]), (0, reason), out + err)
                rc, out, err = self._routed("doctor", ws_a, "--json", env=run_env)
                checks = {c["name"]: c for c in json.loads(out)["checks"]}
                self.assertEqual(
                    checks["queue_routing"]["detail"],
                    "flush and the hooks leave this table's queue unsent: "
                    + drainer.describe_hold(reason),
                )
        # `flush` keeps the queue for the same reason.
        self._write_global_config({"projects": {str(ws_a): rule_a, str(ws_b): rule_b}})
        local.write_text(json.dumps(shared), encoding="utf-8")
        queue = self._queue_sample_rows("p-shared", "evt-s1")
        rc, out, err = self._routed("flush", ws_a, "--json", env=killed)
        self.assertEqual(rc, 1, out + err)
        self._assert_held(out, queue, conflict)
        rc, out, err = self._routed("flush", ws_a, env=killed)
        self.assertEqual(rc, 1, out + err)
        self.assertEqual(
            [line for line in out.splitlines() if line.startswith("Left queued:")],
            [f"Left queued: 1{self._CONFLICT_LINE}"],
            out,
        )
        self.assertEqual((self._sent_ids(self.server), self._sent_ids(server_b)), ([], []))

    def test_hooks_log_why_they_start_no_drainer_once_an_hour(self) -> None:
        """The hooks log why they start no drainer for a queue that `flush` would keep.

        errors.log gets the table, the reason, and what to do, and no path. The
        same line is logged again only after an hour, or at once when the one
        logged has a time still to come, and another line at once.
        """
        import datetime  # noqa: PLC0415

        import config  # noqa: PLC0415
        import drainer  # noqa: PLC0415
        import hook_entrypoint  # noqa: PLC0415
        import schema  # noqa: PLC0415
        import state  # noqa: PLC0415

        server_b = self._second_server()
        ws_a, ws_b = self._workspaces("ws-a", "ws-b")
        rule_a = {
            "enabled": True, "gcp_project": "p-shared", "dataset": "ds",
            "http_endpoint": self.server.base_url,
        }
        rule_b = {"enabled": True, "gcp_project": "p-shared", "dataset": "ds"}
        state_dir = self.root / "state"
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(self.home),
            "TMPDIR": str(self.root / "tmp"),
            "BQAA_SPOOL_DIR": str(self.spool_dir),
            "BQAA_STATE_DIR": str(state_dir),
            "BQAA_HTTP_ENDPOINT": server_b.base_url,
        }
        for key in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"):
            if key in os.environ:
                env[key] = os.environ[key]
        (self.root / "tmp").mkdir(exist_ok=True)
        log = state_dir / "errors.log"

        def hook_event() -> list[str]:
            """Runs the hooks' drainer step for B; returns what errors.log says, by line."""
            calls: list[list[str]] = []
            with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(
                drainer.subprocess, "Popen", side_effect=lambda cmd, **kwargs: calls.append(list(cmd))
            ):
                cfg = config.resolve_config(
                    workspace_paths=[str(ws_b)], config_path=str(self.config_path)
                )
                hook_entrypoint._spawn_drainer(cfg, [{}], os.environ, state_mod=state)
            self.assertEqual(calls, [])
            lines = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
            return [line.split("] ", 1)[1] for line in lines]

        def logged(reason: str) -> str:
            return (
                "Background upload to p-shared.ds.agent_events is held: "
                f"{drainer.describe_hold(reason)} Its rows stay queued (see status)."
            )

        self._write_global_config({"projects": {str(ws_a): rule_a, str(ws_b): rule_b}})
        conflict = logged(drainer.ENDPOINT_CONFLICT)
        self.assertEqual(hook_event(), [conflict])
        self.assertEqual(hook_event(), [conflict])
        now = datetime.datetime.now(datetime.timezone.utc)
        for stamp in (
            now - datetime.timedelta(hours=1, seconds=1), now + datetime.timedelta(days=1)
        ):
            log.write_text(f"[{schema.iso_timestamp(stamp)}] {conflict}\n", encoding="utf-8")
            self.assertEqual(hook_event(), [conflict, conflict])
        self._write_global_config({"projects": {
            str(ws_a): {**rule_a, "enabled": False}, str(ws_b): rule_b,
        }})
        off_rule = logged(drainer.ENDPOINT_CONFLICT_OFF_RULE)
        self.assertEqual(hook_event(), [conflict, conflict, off_rule])
        self.assertEqual(hook_event(), [conflict, conflict, off_rule])

    def test_enable_and_projects_json_mask_the_user_name_and_password_of_http_endpoint(
        self,
    ) -> None:
        """`enable --json` and `projects --json` print http_endpoint without its userinfo.

        As they mask the token command; the config file keeps the URL as given.
        The host part follows the scheme, or a leading // without one, and ends
        at the first /, ?, or #. A scheme holds none of /?#@, so a :// in the
        query or fragment of a URL without one does not start the host part.
        """
        for given, shown in (
            ("https://user:" + "FAKE_PASS_31337@bq.example/x", "https://[REDACTED]@bq.example/x"),
            ("https://FAKE_" + "TOKEN_31337@bq.example", "https://[REDACTED]@bq.example"),
            ("https://user:FAKE@" + "PASS_31337@bq.example", "https://[REDACTED]@bq.example"),
            ("user:FAKE_" + "PASS_31337@bq.example/x", "[REDACTED]@bq.example/x"),
            ("https://bq.example/a@b", "https://bq.example/a@b"),
            ("https://user:FAKE_" + "PASS_31337@[::1]:8443/x", "https://[REDACTED]@[::1]:8443/x"),
            ("//user:FAKE_" + "PASS_31337@bq.example/v2", "//[REDACTED]@bq.example/v2"),
            (
                "user:FAKE_" + "PASS_31337@bq.example/v2?next=https://other.example",
                "[REDACTED]@bq.example/v2?next=https://other.example",
            ),
            (
                "user:FAKE_" + "PASS_31337@bq.example/v2#https://alice@other.example",
                "[REDACTED]@bq.example/v2#https://alice@other.example",
            ),
        ):
            with self.subTest(given):
                rule = {"gcp_project": "p", "dataset": "ds", "http_endpoint": given}
                self._write_global_config({
                    "defaults": {"http_endpoint": given},
                    "projects": {str(self.workspace): rule},
                })
                for scope in (["--global"], []):
                    proc = self._run_cli([
                        "enable", *scope, "--json",
                        "--config", str(self.config_path), "--workspace", str(self.workspace),
                    ])
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(json.loads(proc.stdout)["entry"]["http_endpoint"], shown)
                proc = self._run_cli(["projects", "--json", "--config", str(self.config_path)])
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(json.loads(proc.stdout)["defaults"]["http_endpoint"], shown)
                saved = json.loads(self.config_path.read_text(encoding="utf-8"))
                self.assertEqual(saved["defaults"]["http_endpoint"], given)
                self.assertEqual(saved["projects"][str(self.workspace)]["http_endpoint"], given)
        import bqaa_agy  # noqa: PLC0415

        secret = "FAKE_" + "PASS_31337"
        for given, shown in (
            (f"//user:{secret}@[::1]:8443/x", "//[REDACTED]@[::1]:8443/x"),
            (f"user:{secret}@bq.example://x", "[REDACTED]@bq.example://x"),
            (f"ab:cd://user:{secret}@bq.example/x", "ab:cd://[REDACTED]@bq.example/x"),
            ("https://@bq.example/x", "https://[REDACTED]@bq.example/x"),
        ):
            with self.subTest(given):
                self.assertEqual(bqaa_agy._masked_userinfo(given), shown)
        for kept in (
            "bq.example/v2/https://alice@other.example",
            "bq.example?next=https://alice@other.example",
            "bq.example#https://alice@other.example",
            "//bq.example/a@b",
            "///a@b",
            None,
        ):
            with self.subTest(kept=kept):
                self.assertEqual(bqaa_agy._masked_userinfo(kept), kept)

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

    def test_dot_tilde_cli_paths_resolve_in_the_cwd_never_the_home_dir(self) -> None:
        """A ./~ workspace, project key, or config path names ~ in the current dir.

        pathlib drops a leading ./, which would leave ~/sub: the CLI would then
        refuse a path it can resolve, or read sub in the home directory and
        miss an opt-out in the current directory.
        """
        import contextlib  # noqa: PLC0415
        import ntpath  # noqa: PLC0415

        import bqaa_agy  # noqa: PLC0415
        import config  # noqa: PLC0415

        cwd = self.root / "dot_tilde_cli_cwd"
        opt_out = cwd / "~" / "sub" / ".agents" / "bqaa.json"
        opt_out.parent.mkdir(parents=True)
        opt_out.write_text(
            json.dumps({"enabled": False, "privacy_mode": "metadata_only"}), encoding="utf-8"
        )
        (cwd / "~" / "ws").mkdir()
        (self.home / "sub").mkdir()
        (self.home / "ws").mkdir()
        self._seed_project_rules(
            {"./~/ws": {"enabled": False}},
            defaults={
                "enabled": True,
                "privacy_mode": "full",
                "gcp_project": "proj-dot",
                "dataset": "ds_dot",
            },
        )
        (cwd / "~" / "cfg.json").write_text(
            json.dumps({"defaults": {"dataset": "from_cwd"}}), encoding="utf-8"
        )
        (self.home / "cfg.json").write_text(
            json.dumps({"defaults": {"dataset": "from_home"}}), encoding="utf-8"
        )
        orig_import = bqaa_agy._import_sibling

        def _without_config(name: str) -> Any:
            return None if name == "config" else orig_import(name)

        env = {"HOME": str(self.home), "USERPROFILE": str(self.home)}
        old_cwd = os.getcwd()
        os.chdir(cwd)
        try:
            here = os.getcwd()
            status = self._cli_json(["status", "--workspace", "./~/sub"])
            self.assertEqual(status["workspace"], os.path.join(here, "~", "sub"))
            self.assertFalse(status["enabled"])
            self.assertEqual(status["privacy_mode"], "metadata_only")
            home_status = self._cli_json(["status", "--workspace", str(self.home / "sub")])
            self.assertTrue(home_status["enabled"])
            # The ./~/ws project key names ~/ws here, not ws in the home directory.
            listed = self._cli_json(["projects", "--workspace", str(self.workspace)])
            self.assertEqual(
                [(row["workspace"], row["enabled"]) for row in listed["projects"]],
                [("./~/ws", False)],
            )
            self.assertEqual([w for w in listed["warnings"] if "Skipped" in w], [])
            for hide_config in (False, True):
                with contextlib.ExitStack() as stack:
                    stack.enter_context(
                        self.subTest(config="no config" if hide_config else "config")
                    )
                    if hide_config:
                        stack.enter_context(
                            mock.patch.object(
                                bqaa_agy, "_import_sibling", side_effect=_without_config
                            )
                        )
                    self.assertEqual(
                        bqaa_agy._require_resolved_workspace("./~/sub", env),
                        Path(here, "~", "sub"),
                    )
                    self.assertEqual(
                        bqaa_agy._safe_expanduser("./~name", label="--config", env=env),
                        Path(here, "~name"),
                    )
                    # A ".." is kept, for init's ".." check and then the system.
                    self.assertEqual(
                        bqaa_agy._require_resolved_config_path("./~/../../outside/bqaa.json", env),
                        Path(here, "~", "..", "..", "outside", "bqaa.json"),
                    )
                    cfg_env = {**env, "BQAA_CONFIG_PATH": "./~/cfg.json"}
                    cfg_file = bqaa_agy._require_resolved_config_path(None, cfg_env)
                    self.assertEqual(cfg_file, Path(here, "~", "cfg.json"))
                    self.assertEqual(
                        bqaa_agy._load_global_config(cfg_file)["defaults"]["dataset"],
                        "from_cwd",
                    )
                    # The opt-out in ./~/sub applies; sub in the home dir is not read.
                    resolved = bqaa_agy._resolve_config(
                        bqaa_agy._normalize_workspace("./~/sub", env),
                        config_path=self.config_path,
                        env=env,
                    )
                    self.assertFalse(resolved.enabled)
                    self.assertEqual(resolved.privacy_mode, "metadata_only")
                    # A ./~ spool or state dir is relative, so it is ignored. PLUGIN_DATA
                    # is taken here, or kept as given when it cannot be.
                    dirs_env = {
                        **env,
                        "BQAA_SPOOL_DIR": "./~/spool",
                        "BQAA_STATE_DIR": "./~/state",
                        "PLUGIN_DATA": "./~/pd",
                    }
                    dirs = bqaa_agy._resolve_config(
                        self.workspace, config_path=self.config_path, env=dirs_env
                    )
                    self.assertEqual(
                        (dirs.spool_dir, dirs.state_dir),
                        (
                            os.path.join(here, "~", "pd", "spool"),
                            os.path.join(here, "~", "pd", "state"),
                        ),
                    )
                    kept = bqaa_agy._resolve_config(
                        self.workspace,
                        config_path=self.config_path,
                        env={**env, "PLUGIN_DATA": "./~/p\x00d"},
                    )
                    self.assertEqual(
                        (kept.spool_dir, kept.state_dir),
                        (
                            os.path.join("./~/p\x00d", "spool"),
                            os.path.join("./~/p\x00d", "state"),
                        ),
                    )
        finally:
            os.chdir(old_cwd)

        # Windows takes .\~name the same way, and a NUL byte is refused with a
        # reason about the current directory, not about a home directory.
        win_env = {"USERPROFILE": r"C:\Users\alice", "USERNAME": "alice"}
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(os, "name", "nt"))
            stack.enter_context(mock.patch.object(os, "path", ntpath))
            stack.enter_context(mock.patch.object(os, "getcwd", return_value=r"C:\work"))
            for mod in (bqaa_agy, config):
                stack.enter_context(mock.patch.object(mod, "Path", PureWindowsPath))
            win_cwd = r"C:\work"
            self.assertEqual(
                bqaa_agy._safe_expanduser(".\\~name", label="--workspace", env=win_env),
                PureWindowsPath(ntpath.join(win_cwd, "~name")),
            )
            with self.assertRaises(ValueError) as caught:
                bqaa_agy._safe_expanduser(".\\~na\x00me", label="--workspace", env=win_env)
        self.assertIn("current directory", str(caught.exception))
        self.assertNotIn("cannot expand", str(caught.exception))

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
                    in_process=False,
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

    def test_doctor_warns_advisory_when_disabled_and_project_unset(self) -> None:
        """Doctor emits an advisory WARN on config_resolution when disabled and gcp_project is unset."""
        fixture = self._make_valid_plugin_fixture()
        where = [
            "--config", str(self.config_path),
            "--workspace", str(self.workspace),
            "--plugin-root", str(fixture),
        ]
        self.config_path.parent.mkdir(parents=True, exist_ok=True)

        # 1. Tracing disabled + gcp_project unset -> advisory WARN, exit 0.
        self.config_path.write_text(
            json.dumps({"version": 1, "defaults": {"enabled": False}, "projects": {}}),
            encoding="utf-8",
        )
        for fallback in (False, True):
            with self.subTest(case="disabled_unset", fallback=fallback):
                with self._resolver(fallback):
                    rc_j, out_j, err_j = self._main_in_process(["doctor", "--json", *where])
                    rc_t, out_t, err_t = self._main_in_process(["doctor", *where])
                self.assertEqual(rc_j, 0, out_j + err_j)
                self.assertEqual(rc_t, 0, out_t + err_t)
                payload = json.loads(out_j)
                self.assertTrue(payload["ok"])
                by_name = {c["name"]: c for c in payload["checks"]}
                cr = by_name["config_resolution"]
                self.assertFalse(cr["ok"], cr)
                self.assertTrue(cr["advisory"], cr)
                self.assertIn("<unset>", cr["detail"])
                self.assertIn("gcp_project", cr["detail"])
                self.assertIn("[WARN] config_resolution:", out_t)

        # 2. Tracing disabled + gcp_project and dataset configured -> PASS, exit 0.
        self.config_path.write_text(
            json.dumps({
                "version": 1,
                "defaults": {
                    "enabled": False,
                    "gcp_project": "demo-gcp",
                    "dataset": "agent_analytics",
                },
                "projects": {},
            }),
            encoding="utf-8",
        )
        for fallback in (False, True):
            with self.subTest(case="disabled_configured", fallback=fallback):
                with self._resolver(fallback):
                    rc_j, out_j, err_j = self._main_in_process(["doctor", "--json", *where])
                    rc_t, out_t, err_t = self._main_in_process(["doctor", *where])
                self.assertEqual(rc_j, 0, out_j + err_j)
                self.assertEqual(rc_t, 0, out_t + err_t)
                by_name = {c["name"]: c for c in json.loads(out_j)["checks"]}
                cr = by_name["config_resolution"]
                self.assertTrue(cr["ok"], cr)
                self.assertFalse(cr["advisory"], cr)
                self.assertIn("[PASS] config_resolution:", out_t)

        # 3. Tracing enabled + gcp_project unset -> FAIL (not advisory), exit 1.
        self.config_path.write_text(
            json.dumps({"version": 1, "defaults": {"enabled": True}, "projects": {}}),
            encoding="utf-8",
        )
        for fallback in (False, True):
            with self.subTest(case="enabled_unset", fallback=fallback):
                with self._resolver(fallback):
                    rc_j, out_j, err_j = self._main_in_process(["doctor", "--json", *where])
                    rc_t, out_t, err_t = self._main_in_process(["doctor", *where])
                self.assertEqual(rc_j, 1, out_j + err_j)
                self.assertEqual(rc_t, 1, out_t + err_t)
                payload = json.loads(out_j)
                self.assertFalse(payload["ok"])
                by_name = {c["name"]: c for c in payload["checks"]}
                cr = by_name["config_resolution"]
                self.assertFalse(cr["ok"], cr)
                self.assertFalse(cr["advisory"], cr)
                self.assertIn("[FAIL] config_resolution:", out_t)

    def test_status_warns_and_redacts_unknown_global_keys_and_malformed_tags(self) -> None:
        """status surfaces malformed tags and unknown global keys; non-status redacts secret keys."""
        import bqaa_agy  # noqa: PLC0415

        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps({
                "version": 1,
                "gcp_project": "top-level-mistake",
                "secret_top_key_xyz": "val",
                "defaults": {
                    "enabled": True,
                    "gcp_project": "demo-gcp",
                    "dataset": "agent_analytics",
                    "tags": ["not", "a", "dict"],
                    "project_id": "misspelled",
                },
                "projects": {
                    str(self.workspace): {
                        "tags": "also-not-a-dict",
                        "datset": "misspelled-ds",
                    }
                },
            }),
            encoding="utf-8",
        )
        where = ["--config", str(self.config_path), "--workspace", str(self.workspace)]
        for fallback in (False, True):
            with self.subTest(fallback=fallback):
                with self._resolver(fallback):
                    rc, out, err = self._main_in_process(["status", "--json", *where])
                    cfg = bqaa_agy._resolve_config(
                        self.workspace, config_path=self.config_path
                    )
                self.assertEqual(rc, 0, out + err)
                status = json.loads(out)
                warnings = status["warnings"]
                self.assertIn("Ignored unknown global config key: gcp_project", warnings)
                self.assertIn("Ignored unknown global config key: secret_top_key_xyz", warnings)
                self.assertIn("Ignored unknown key in global:defaults: project_id", warnings)
                self.assertIn("Ignored unknown key in global:project: datset", warnings)
                self.assertIn("Ignored tags in global:defaults: expected a JSON object", warnings)
                self.assertIn("Ignored tags in global:project: expected a JSON object", warnings)

                # Non-status callers pass config_name and redact unknown non-setting keys.
                redacted = bqaa_agy._config_warnings(cfg, config_name="bqaa.json")
                self.assertIn("Ignored unknown global config key: gcp_project", redacted)
                self.assertIn(
                    "Ignored unknown global config key: [REDACTED] (see status)", redacted
                )
                self.assertIn(
                    "Ignored unknown key in global:defaults: [REDACTED] (see status)", redacted
                )
                self.assertIn(
                    "Ignored unknown key in global:project: [REDACTED] (see status)", redacted
                )
                self.assertFalse(any("secret_top_key_xyz" in w for w in redacted), redacted)


if __name__ == "__main__":
    unittest.main()
