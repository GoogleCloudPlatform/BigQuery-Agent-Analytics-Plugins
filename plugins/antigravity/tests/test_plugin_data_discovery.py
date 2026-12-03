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
of the temp-dir fallback.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

_TESTS_DIR = Path(__file__).resolve().parent
_PLUGIN_ROOT = _TESTS_DIR.parent
_CLI_PATH = _PLUGIN_ROOT / "scripts" / "bqaa_agy.py"
_PLUGIN_NAME = "bigquery-agent-analytics-antigravity"


class PluginDataDiscoveryTest(unittest.TestCase):

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.home = self.root / "home"
        self.workspace = self.home / "ws"
        self.workspace.mkdir(parents=True)
        (self.root / "tmp").mkdir()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _host_dir(self, app_dir: str) -> Path:
        path = self.home / ".gemini" / app_dir / "plugin_data" / _PLUGIN_NAME
        (path / "spool").mkdir(parents=True)
        return path

    def _status(
        self,
        *extra_args: str,
        extra_env: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(self.home),
            "TMPDIR": str(self.root / "tmp"),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        if extra_env:
            env.update(extra_env)
        proc = subprocess.run(
            [
                sys.executable,
                str(_CLI_PATH),
                "--workspace",
                str(self.workspace),
                *extra_args,
                "--json",
                "status",
            ],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(self.workspace),
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def test_unset_without_host_dir_falls_back_to_tmpdir(self) -> None:
        out = self._status()
        self.assertEqual(out["plugin_data"]["source"], "unset")
        self.assertIsNone(out["plugin_data"]["path"])
        self.assertTrue(
            out["spool"]["dest_dir"].startswith(str(self.root / "tmp")),
            out["spool"]["dest_dir"],
        )

    def test_discovers_host_dir_and_matches_hook_spool(self) -> None:
        host = self._host_dir("app-data")
        # What a hook sees: the host passes PLUGIN_DATA explicitly.
        hook_view = self._status(extra_env={"PLUGIN_DATA": str(host)})
        # What an operator sees from a plain shell: no PLUGIN_DATA.
        shell_view = self._status()
        self.assertEqual(shell_view["plugin_data"]["source"], "discovered")
        self.assertEqual(shell_view["plugin_data"]["path"], str(host))
        self.assertEqual(hook_view["plugin_data"]["source"], "env")
        self.assertEqual(
            shell_view["spool"]["dest_dir"], hook_view["spool"]["dest_dir"]
        )
        self.assertTrue(shell_view["spool"]["dest_dir"].startswith(str(host)))

    def test_flag_overrides_env_and_discovery(self) -> None:
        self._host_dir("app-data")
        explicit = self.root / "explicit"
        out = self._status(
            "--plugin-data",
            str(explicit),
            extra_env={"PLUGIN_DATA": str(self.root / "from-env")},
        )
        self.assertEqual(out["plugin_data"]["source"], "flag")
        self.assertTrue(out["spool"]["dest_dir"].startswith(str(explicit)))

    def test_multiple_host_dirs_pick_newest_and_warn(self) -> None:
        older = self._host_dir("app-a")
        newer = self._host_dir("app-b")
        past = time.time() - 3600
        for p in (older, older / "spool"):
            os.utime(p, (past, past))
        out = self._status()
        self.assertEqual(out["plugin_data"]["path"], str(newer))
        self.assertEqual(
            sorted(out["plugin_data"]["candidates"]), sorted([str(older), str(newer)])
        )
        self.assertTrue(
            any("Multiple host plugin data directories" in w for w in out["warnings"])
        )

    def test_discovery_can_be_disabled(self) -> None:
        self._host_dir("app-data")
        out = self._status(extra_env={"BQAA_DISABLE_PLUGIN_DATA_DISCOVERY": "1"})
        self.assertEqual(out["plugin_data"]["source"], "discovery_disabled")
        self.assertTrue(out["spool"]["dest_dir"].startswith(str(self.root / "tmp")))


if __name__ == "__main__":
    unittest.main()
