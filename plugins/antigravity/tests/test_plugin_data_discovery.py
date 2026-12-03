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

"""Tests that the operator CLI resolves the same spool the host hooks write to.

Hooks always receive PLUGIN_DATA from the host. The operator CLI is typically
run from a plain shell where PLUGIN_DATA is unset; it must still find the host
plugin data directory so `status` / `flush` inspect the real hook spool instead
of the temp-dir fallback, and it must never guess when several exist.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import contextlib
import io
import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

_TESTS_DIR = Path(__file__).resolve().parent
_PLUGIN_ROOT = _TESTS_DIR.parent
_SCRIPTS_DIR = _PLUGIN_ROOT / "scripts"
_CLI_PATH = _SCRIPTS_DIR / "bqaa_agy.py"
_PLUGIN_NAME = "bigquery-agent-analytics-antigravity"
for _p in (_TESTS_DIR, _SCRIPTS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from test_cli_and_e2e import LoopbackBQServer  # noqa: E402


class PluginDataDiscoveryTest(unittest.TestCase):

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.home = self.root / "home"
        self.workspace = self.home / "ws"
        self.workspace.mkdir(parents=True)
        (self.root / "tmp").mkdir()
        self.server: LoopbackBQServer | None = None

    def tearDown(self) -> None:
        if self.server is not None:
            self.server.close()
        self.tmp.cleanup()

    # ---------------------------------------------------------------- helpers

    def _host_dir(self, app_dir: str) -> Path:
        path = self.home / ".gemini" / app_dir / "plugin_data" / _PLUGIN_NAME
        (path / "spool").mkdir(parents=True)
        return path

    def _env(self, extra_env: dict[str, str] | None = None) -> dict[str, str]:
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(self.home),
            "TMPDIR": str(self.root / "tmp"),
            "PYTHONDONTWRITEBYTECODE": "1",
            "BQAA_ACCESS_TOKEN": "test-loopback-token",
        }
        if self.server is not None:
            env["BQAA_BIGQUERY_API_BASE"] = self.server.base_url
        if extra_env:
            env.update(extra_env)
        return env

    def _cli(
        self, *args: str, extra_env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(_CLI_PATH), "--workspace", str(self.workspace), *args],
            capture_output=True,
            text=True,
            env=self._env(extra_env),
            cwd=str(self.workspace),
            check=False,
        )

    def _status(self, *args: str, extra_env: dict[str, str] | None = None) -> dict[str, Any]:
        proc = self._cli(*args, "--json", "status", extra_env=extra_env)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        return json.loads(proc.stdout)

    def _enable(self, *extra: str) -> None:
        proc = self._cli(
            "enable", "--gcp-project", "demo-gcp", "--dataset", "agent_analytics", *extra
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def _transcript(self) -> Path:
        logs = self.root / "brain" / "conv-1" / ".system_generated" / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        path = logs / "transcript_full.jsonl"
        path.write_text(
            json.dumps({
                "step_index": 0,
                "type": "USER_INPUT",
                "timestamp": "2026-12-01T08:00:01.000000Z",
                "content": "List failing tests",
            }) + "\n",
            encoding="utf-8",
        )
        return path

    def _spool_rows_into(self, host: Path) -> int:
        """Writes real spool envelopes into `host` the way a hook would."""
        proc = self._cli(
            "import", str(self._transcript()), "--json",
            extra_env={"PLUGIN_DATA": str(host)},
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        pending = self._status(extra_env={"PLUGIN_DATA": str(host)})["spool"]["pending_rows"]
        self.assertGreater(pending, 0)
        return pending

    @staticmethod
    def _backdate(*paths: Path, seconds: float) -> None:
        when = time.time() - seconds
        for p in paths:
            os.utime(p, (when, when))

    # ------------------------------------------------------- basic precedence

    def test_unset_without_host_dir_falls_back_to_tmpdir(self) -> None:
        out = self._status()
        self.assertEqual(out["plugin_data"]["source"], "unset")
        self.assertIsNone(out["plugin_data"]["path"])
        self.assertTrue(out["spool"]["dest_dir"].startswith(str(self.root / "tmp")))

    def test_discovers_single_host_dir_and_matches_hook_spool(self) -> None:
        host = self._host_dir("app-data")
        hook_view = self._status(extra_env={"PLUGIN_DATA": str(host)})
        shell_view = self._status()
        self.assertEqual(shell_view["plugin_data"]["source"], "discovered")
        self.assertEqual(shell_view["plugin_data"]["path"], str(host))
        self.assertEqual(hook_view["plugin_data"]["source"], "env")
        self.assertEqual(shell_view["spool"]["dest_dir"], hook_view["spool"]["dest_dir"])
        self.assertTrue(shell_view["spool"]["dest_dir"].startswith(str(host)))

    def test_flag_overrides_env_and_discovery(self) -> None:
        self._host_dir("app-data")
        explicit = self.root / "explicit"
        out = self._status(
            "--plugin-data", str(explicit),
            extra_env={"PLUGIN_DATA": str(self.root / "from-env")},
        )
        self.assertEqual(out["plugin_data"]["source"], "flag")
        self.assertTrue(out["spool"]["dest_dir"].startswith(str(explicit)))

    def test_flag_after_subcommand_is_honored(self) -> None:
        explicit = self.root / "after"
        proc = self._cli("status", "--json", "--plugin-data", str(explicit))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["plugin_data"]["source"], "flag")
        self.assertTrue(out["spool"]["dest_dir"].startswith(str(explicit)))

    def test_tilde_in_flag_and_env_expands_against_home(self) -> None:
        for extra_args, extra_env, source in (
            (("--plugin-data", "~/pd-flag"), None, "flag"),
            ((), {"PLUGIN_DATA": "~/pd-env"}, "env"),
        ):
            out = self._status(*extra_args, extra_env=extra_env)
            expected = str(self.home / ("pd-flag" if source == "flag" else "pd-env"))
            self.assertEqual(out["plugin_data"]["source"], source)
            self.assertEqual(out["plugin_data"]["path"], expected)
            self.assertTrue(out["spool"]["dest_dir"].startswith(expected))

    def test_empty_or_whitespace_flag_fails_fast(self) -> None:
        good = self.root / "good"
        for value in ("", "   "):
            proc = self._cli(
                "--plugin-data", value, "--json", "status",
                extra_env={"PLUGIN_DATA": str(good)},
            )
            self.assertEqual(proc.returncode, 1, proc.stdout)
            self.assertIn("--plugin-data must not be empty", json.loads(proc.stdout)["error"])

    def test_discovery_can_be_disabled(self) -> None:
        self._host_dir("app-data")
        out = self._status(extra_env={"BQAA_DISABLE_PLUGIN_DATA_DISCOVERY": "1"})
        self.assertEqual(out["plugin_data"]["source"], "discovery_disabled")
        self.assertTrue(out["spool"]["dest_dir"].startswith(str(self.root / "tmp")))

    def test_main_does_not_leak_plugin_data_into_process_env(self) -> None:
        import bqaa_agy  # noqa: PLC0415

        explicit = self.root / "inproc"
        env = {"HOME": str(self.home), "TMPDIR": str(self.root / "tmp")}
        with mock.patch.dict(os.environ, env, clear=True):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                rc = bqaa_agy.main([
                    "--workspace", str(self.workspace), "--plugin-data", str(explicit),
                    "--json", "status",
                ])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out.getvalue())["plugin_data"]["source"], "flag")
            self.assertNotIn("PLUGIN_DATA", os.environ)

    # ------------------------------------------------- multiple host dirs

    def test_most_recently_active_dir_wins_using_nested_spool_writes(self) -> None:
        self._enable()
        active = self._host_dir("app-active")
        idle = self._host_dir("app-idle")
        pending = self._spool_rows_into(active)
        # Top-level dirs of the active install look old; only the nested
        # spool/dest-<hash>/ envelopes are fresh. The idle install looks newer
        # at the top level but has no activity below it.
        self._backdate(active, active / "spool", seconds=7200)
        if (active / "state").exists():
            self._backdate(active / "state", seconds=7200)
        self._backdate(idle, idle / "spool", seconds=3600)

        out = self._status()
        self.assertEqual(out["plugin_data"]["source"], "discovered_ambiguous")
        self.assertEqual(out["plugin_data"]["path"], str(active))
        self.assertTrue(out["spool"]["dest_dir"].startswith(str(active)))
        self.assertEqual(out["spool"]["pending_rows"], pending)
        self.assertEqual(sorted(out["plugin_data"]["candidates"]), sorted([str(active), str(idle)]))
        self.assertTrue(any("Multiple host plugin data directories" in w for w in out["warnings"]))

    def test_mutating_commands_refuse_when_ambiguous_and_touch_nothing(self) -> None:
        self.server = LoopbackBQServer()
        self._enable()
        a = self._host_dir("app-a")
        b = self._host_dir("app-b")
        pending_a = self._spool_rows_into(a)
        pending_b = self._spool_rows_into(b)

        for args in (
            ("flush", "--json"),
            ("drain", "--once", "--json"),
            ("backfill", "--json"),
            ("import", str(self._transcript()), "--json"),
        ):
            proc = self._cli(*args)
            self.assertEqual(proc.returncode, 1, f"{args}: {proc.stdout}{proc.stderr}")
            err = json.loads(proc.stdout)["error"]
            self.assertIn("will not guess", err)
            self.assertIn(str(a), err)
            self.assertIn(str(b), err)

        self.assertEqual(self.server.inserted_rows, [])
        self.assertEqual(self._status(extra_env={"PLUGIN_DATA": str(a)})["spool"]["pending_rows"], pending_a)
        self.assertEqual(self._status(extra_env={"PLUGIN_DATA": str(b)})["spool"]["pending_rows"], pending_b)

        # Read-only `import --dry-run` is still allowed.
        proc = self._cli("import", str(self._transcript()), "--dry-run", "--json")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        # An explicit choice drains only that spool.
        proc = self._cli("--plugin-data", str(b), "flush", "--json")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["rows_sent"], pending_b)
        self.assertEqual(self._status(extra_env={"PLUGIN_DATA": str(a)})["spool"]["pending_rows"], pending_a)

    def test_equal_activity_ties_break_deterministically_by_path(self) -> None:
        z = self._host_dir("z-app")
        a = self._host_dir("a-app")
        self._backdate(z, z / "spool", a, a / "spool", seconds=600)
        out = self._status()
        self.assertEqual(out["plugin_data"]["candidates"], [str(a), str(z)])
        self.assertEqual(out["plugin_data"]["path"], str(a))

    # ------------------------------------------- single dir end-to-end flush

    def test_flush_drains_auto_discovered_hook_spool(self) -> None:
        self.server = LoopbackBQServer()
        self._enable()
        host = self._host_dir("app-data")
        pending = self._spool_rows_into(host)

        proc = self._cli("flush", "--json")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["rows_sent"], pending)
        self.assertEqual(len(self.server.inserted_rows), pending)
        self.assertEqual(self._status()["spool"]["pending_rows"], 0)

    # ------------------------------------------------ discovery boundaries

    def test_nested_decoy_below_one_level_is_ignored(self) -> None:
        decoy = self.home / ".gemini" / "nested" / "app" / "plugin_data" / _PLUGIN_NAME
        (decoy / "spool").mkdir(parents=True)
        out = self._status()
        self.assertEqual(out["plugin_data"]["source"], "unset")
        self.assertEqual(out["plugin_data"].get("candidates", []), [])

    def test_symlinked_components_are_not_followed(self) -> None:
        real = self._host_dir("app-real")
        outside = self.root / "outside" / "plugin_data" / _PLUGIN_NAME
        (outside / "spool").mkdir(parents=True)
        # Symlinked candidate directory.
        (self.home / ".gemini" / "app-link" / "plugin_data").mkdir(parents=True)
        (self.home / ".gemini" / "app-link" / "plugin_data" / _PLUGIN_NAME).symlink_to(outside)
        # Symlinked plugin_data directory.
        (self.home / ".gemini" / "app-pd-link").mkdir(parents=True)
        (self.home / ".gemini" / "app-pd-link" / "plugin_data").symlink_to(outside.parent)
        # Symlink alias of the real app dir (would duplicate the candidate).
        (self.home / ".gemini" / "current").symlink_to(self.home / ".gemini" / "app-real")

        out = self._status()
        self.assertEqual(out["plugin_data"]["source"], "discovered")
        self.assertEqual(out["plugin_data"]["path"], str(real))
        self.assertFalse(any("Multiple host plugin data" in w for w in out["warnings"]))

    # ------------------------------------------------------ drain dry-run

    def test_drain_never_uploads_dry_run_envelopes(self) -> None:
        self.server = LoopbackBQServer()
        self._enable("--dry-run")
        host = self._host_dir("app-data")
        pending = self._spool_rows_into(host)
        dest = self._status()["spool"]["dest_dir"]
        self.assertIn(f"{os.sep}dry-run{os.sep}", dest)

        for args in (("drain", "--once", "--json"), ("drain", "--once", "--dest-dir", dest, "--json")):
            proc = self._cli(*args)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertTrue(json.loads(proc.stdout)["dry_run"])
        self.assertEqual(self.server.inserted_rows, [])
        self.assertEqual(self._status()["spool"]["pending_rows"], pending)


if __name__ == "__main__":
    unittest.main()
