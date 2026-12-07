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
import errno
import io
import json
import os
import shutil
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
        self,
        *args: str,
        extra_env: dict[str, str] | None = None,
        cwd: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(_CLI_PATH), "--workspace", str(self.workspace), *args],
            capture_output=True,
            text=True,
            env=self._env(extra_env),
            cwd=str(cwd or self.workspace),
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

    @classmethod
    def _backdate_tree(cls, root: Path, seconds: float) -> None:
        """Backdates `root` and everything under it."""
        cls._backdate(root, *root.rglob("*"), seconds=seconds)

    def _global_config(self) -> Path:
        import bqaa_agy  # noqa: PLC0415

        return bqaa_agy._global_config_path(env={"HOME": str(self.home)})

    @contextlib.contextmanager
    def _isolated_layer(self):
        """Gives one subtest its own server, temp HOME/workspace, and host installs.

        Each layer runs against a fresh per-layer TemporaryDirectory for HOME
        and workspace, so even a partial setup failure cannot leak state into a
        subsequent layer. Teardown steps run independently, cleanup errors
        surface when the body succeeds, and a body exception is never masked by
        a secondary teardown error.
        """
        layer_tmp = tempfile.TemporaryDirectory()
        prev_home = self.home
        prev_workspace = self.workspace
        prev_server = self.server
        layer_server: LoopbackBQServer | None = None
        body_exc: BaseException | None = None
        try:
            self.home = Path(layer_tmp.name) / "home"
            self.workspace = self.home / "ws"
            self.workspace.mkdir(parents=True)
            layer_server = LoopbackBQServer()
            self.server = layer_server
            yield
        except BaseException as exc:
            body_exc = exc
            raise
        finally:
            cleanup_errors: list[BaseException] = []
            if layer_server is not None:
                try:
                    layer_server.close()
                except BaseException as exc:
                    cleanup_errors.append(exc)
            self.server = prev_server
            self.home = prev_home
            self.workspace = prev_workspace
            try:
                layer_tmp.cleanup()
            except BaseException as exc:
                cleanup_errors.append(exc)
            if body_exc is None and cleanup_errors:
                raise cleanup_errors[0]

    def _set_spool_dir(self, layer: str, spool_dir: Path) -> None:
        """Sets spool_dir in the global config's defaults or matching project."""
        path = self._global_config()
        cfg = json.loads(path.read_text(encoding="utf-8"))
        if layer == "defaults":
            cfg.setdefault("defaults", {})["spool_dir"] = str(spool_dir)
        else:
            cfg["projects"][str(self.workspace)]["spool_dir"] = str(spool_dir)
        path.write_text(json.dumps(cfg), encoding="utf-8")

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
        # The busy install sorts last by name, so only activity can pick it.
        active = self._host_dir("app-zz-busy")
        idle = self._host_dir("app-aa-idle")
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
        self.assertEqual(Path(out["spool"]["dest_dir"]).parent, active / "spool")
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
        self.assertEqual(Path(out["spool"]["dest_dir"]).parent, a / "spool")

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

    def test_drain_dest_dir_guard_holds_with_live_config(self) -> None:
        """Dry-run envelopes stay put even when the active config is live."""
        self.server = LoopbackBQServer()
        self._enable()
        host = self._host_dir("app-data")
        dry_env = {"PLUGIN_DATA": str(host), "BQAA_DRY_RUN": "true"}
        live_env = {"PLUGIN_DATA": str(host), "BQAA_DRY_RUN": "false"}
        proc = self._cli("import", str(self._transcript()), "--json", extra_env=dry_env)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        dest = Path(self._status(extra_env=dry_env)["spool"]["dest_dir"])
        self.assertEqual(dest.parent.name, "dry-run")
        before = sorted(p.name for p in dest.glob("*.json"))
        self.assertTrue(before)

        # A copy outside the spool tree is caught by the envelope marker.
        elsewhere = self.root / "elsewhere" / dest.name
        elsewhere.mkdir(parents=True)
        for p in dest.glob("*.json"):
            (elsewhere / p.name).write_bytes(p.read_bytes())
        alias = self.root / "alias"
        alias.symlink_to(dest.parent)

        cases = [
            ("absolute", str(dest), self.workspace),
            ("relative from dry-run/", dest.name, dest.parent),
            ("dot from dest", ".", dest),
            ("dot-dot", str(dest / ".." / dest.name), self.workspace),
            ("symlinked parent", str(alias / dest.name), self.workspace),
            ("copy elsewhere", str(elsewhere), self.workspace),
        ]
        import spool  # noqa: PLC0415

        for label, dest_arg, cwd in cases:
            proc = self._cli("drain", "--once", "--dest-dir", dest_arg, "--json",
                             extra_env=live_env, cwd=cwd)
            self.assertEqual(proc.returncode, 0, f"{label}: {proc.stdout}{proc.stderr}")
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["action"], "drain", label)
            self.assertTrue(payload["dry_run"], label)
            self.assertEqual(
                payload["message"],
                "dry_run is enabled or dest_dir is a dry-run spool; skipped network drain",
                label,
            )
            self.assertEqual(payload["pending_files"], len(before), label)
            if label == "copy elsewhere":
                self.assertEqual(payload["pending_remaining"], len(before), label)
                st = spool.read_drain_status(elsewhere)
                self.assertIsNotNone(st)
                self.assertEqual(st["outcome"], "dry_run")
                self.assertEqual(st["last_error"], "dry_run_envelope_detected")
        self.assertEqual(self.server.inserted_rows, [])
        self.assertEqual(sorted(p.name for p in dest.glob("*.json")), before)

    def test_drain_dest_dir_finds_dry_run_envelope_after_many_live_ones(self) -> None:
        import bqaa_agy  # noqa: PLC0415

        dest = self.root / "external"
        dest.mkdir()
        limit = bqaa_agy._MTIME_SCAN_LIMIT
        # Live envelopes sort first; the one dry-run envelope sorts last.
        for i in range(limit + 5):
            (dest / f"a-{i:05d}.json").write_text(json.dumps({"rows": []}))
        (dest / "z-dry.json").write_text(json.dumps({"rows": [], "dry_run": True}))
        self.assertTrue(bqaa_agy._dir_holds_dry_run_envelopes(dest))
        (dest / "z-dry.json").unlink()
        self.assertFalse(bqaa_agy._dir_holds_dry_run_envelopes(dest))

    def test_dry_run_scan_skips_deeply_nested_envelope(self) -> None:
        import bqaa_agy  # noqa: PLC0415

        dest = self.root / "nested"
        dest.mkdir()
        (dest / "a-deep.json").write_text("[" * 200000 + "]" * 200000)
        self.assertFalse(bqaa_agy._dir_holds_dry_run_envelopes(dest))
        (dest / "b-dry.json").write_text(json.dumps({"rows": [], "dry_run": True}))
        self.assertTrue(bqaa_agy._dir_holds_dry_run_envelopes(dest))

    def test_drain_skips_marker_less_envelopes_under_dry_run_dir(self) -> None:
        """The path check alone protects <spool_root>/dry-run/dest-*."""
        self.server = LoopbackBQServer()
        self._enable()
        host = self._host_dir("app-data")
        dry_env = {"PLUGIN_DATA": str(host), "BQAA_DRY_RUN": "true"}
        live_env = {"PLUGIN_DATA": str(host), "BQAA_DRY_RUN": "false"}
        proc = self._cli("import", str(self._transcript()), "--json", extra_env=dry_env)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        dest = Path(self._status(extra_env=dry_env)["spool"]["dest_dir"])
        self.assertEqual(dest.parent.name, "dry-run")
        # Strip the per-envelope marker, so only the path can stop the drain.
        for p in dest.glob("*.json"):
            envelope = json.loads(p.read_text(encoding="utf-8"))
            envelope.pop("dry_run", None)
            p.write_text(json.dumps(envelope), encoding="utf-8")
        before = sorted(p.name for p in dest.glob("*.json"))
        self.assertTrue(before)
        alias = self.root / "alias"
        alias.symlink_to(dest.parent)
        for label, dest_arg in (("direct", str(dest)), ("symlinked parent", str(alias / dest.name))):
            proc = self._cli("drain", "--once", "--dest-dir", dest_arg, "--json", extra_env=live_env)
            self.assertEqual(proc.returncode, 0, f"{label}: {proc.stdout}{proc.stderr}")
            self.assertTrue(json.loads(proc.stdout)["dry_run"], label)
        self.assertEqual(self.server.inserted_rows, [])
        self.assertEqual(sorted(p.name for p in dest.glob("*.json")), before)

    def test_dry_run_config_never_drains_a_live_dest_dir(self) -> None:
        self.server = LoopbackBQServer()
        self._enable()
        host = self._host_dir("app-data")
        live_env = {"PLUGIN_DATA": str(host), "BQAA_DRY_RUN": "false"}
        dry_env = {"PLUGIN_DATA": str(host), "BQAA_DRY_RUN": "true"}
        proc = self._cli("import", str(self._transcript()), "--json", extra_env=live_env)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        live_dest = Path(self._status(extra_env=live_env)["spool"]["dest_dir"])
        self.assertNotEqual(live_dest.parent.name, "dry-run")
        before = sorted(p.name for p in live_dest.glob("*.json"))
        self.assertTrue(before)
        proc = self._cli("drain", "--once", "--dest-dir", str(live_dest), "--json", extra_env=dry_env)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["dry_run"])
        self.assertEqual(self.server.inserted_rows, [])
        self.assertEqual(sorted(p.name for p in live_dest.glob("*.json")), before)

    def test_empty_or_whitespace_dest_dir_fails_fast(self) -> None:
        import spool  # noqa: PLC0415

        def _pending_snapshot(directory: Path) -> dict[str, bytes]:
            return {p.name: p.read_bytes() for p in spool.list_pending_files(directory)}

        self.server = LoopbackBQServer()
        self._enable()
        host = self._host_dir("app-data")
        pending = self._spool_rows_into(host)
        default_dest = Path(self._status()["spool"]["dest_dir"])
        default_before = _pending_snapshot(default_dest)
        self.assertTrue(default_before)

        # Also seed a live envelope in a relative directory named "   " when the
        # filesystem preserves trailing spaces as a distinct child directory, so
        # a regression that passes whitespace straight to drainer would drain it.
        spaces_dir: Path | None = None
        spaces_before: dict[str, bytes] | None = None
        candidate_spaces_dir = self.workspace / "   "
        try:
            candidate_spaces_dir.mkdir(mode=0o700)
            with os.scandir(self.workspace) as entries:
                has_literal_spaces_entry = any(entry.name == "   " for entry in entries)
            if (
                candidate_spaces_dir.is_dir()
                and not os.path.samefile(candidate_spaces_dir, self.workspace)
                and has_literal_spaces_entry
            ):
                os.chmod(candidate_spaces_dir, 0o700)
                spaces_dir = candidate_spaces_dir
        except OSError:
            spaces_dir = None

        if spaces_dir is not None:
            for src in spool.list_pending_files(default_dest):
                dst = spaces_dir / src.name
                dst.write_bytes(src.read_bytes())
                os.chmod(dst, 0o600)
            spaces_before = _pending_snapshot(spaces_dir)
            self.assertEqual(spaces_before, default_before)

        for value in ("", "   "):
            proc = self._cli("drain", "--once", "--dest-dir", value, "--json")
            self.assertEqual(proc.returncode, 1, proc.stdout)
            self.assertIn("--dest-dir must not be empty", json.loads(proc.stdout)["error"])
            self.assertEqual(self.server.inserted_rows, [], f"dest-dir={value!r}")
            self.assertEqual(
                _pending_snapshot(default_dest), default_before, f"dest-dir={value!r}"
            )
            if spaces_dir is not None:
                self.assertEqual(
                    _pending_snapshot(spaces_dir), spaces_before, f"dest-dir={value!r}"
                )

        self.assertEqual(self._status()["spool"]["pending_rows"], pending)
        if spaces_dir is not None:
            spaces_rows = sum(
                len(spool.read_envelope(p).get("rows", []))
                for p in spool.list_pending_files(spaces_dir)
            )
            self.assertEqual(spaces_rows, pending)

    def test_dest_dir_surrounding_whitespace_is_ignored(self) -> None:
        import argparse  # noqa: PLC0415

        import bqaa_agy  # noqa: PLC0415

        args = argparse.Namespace(command="drain", dest_dir="  /tmp/x  ")
        bqaa_agy._validate_dest_dir(args)
        self.assertEqual(args.dest_dir, "/tmp/x")

    def test_live_spool_root_named_dry_run_still_drains(self) -> None:
        # A live spool root that is itself named dry-run drains normally, both
        # by default and through an explicit --dest-dir (which goes through
        # _explicit_dest_is_dry_run).
        for mode in ("default", "dest-dir"):
            with self.subTest(mode=mode), self._isolated_layer():
                self._enable()
                root = self.root / f"custom-{mode}" / "dry-run"
                tmp = self.root / f"tmp-{mode}"
                tmp.mkdir()
                env = {
                    "BQAA_SPOOL_DIR": str(root),
                    "BQAA_DISABLE_PLUGIN_DATA_DISCOVERY": "1",
                    "TMPDIR": str(tmp),
                }
                proc = self._cli("import", str(self._transcript()), "--json", extra_env=env)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                out = self._status(extra_env=env)
                self.assertEqual(Path(out["spool"]["dest_dir"]).parent.resolve(), root.resolve())
                pending = out["spool"]["pending_rows"]
                self.assertGreater(pending, 0)

                args = ["drain", "--once", "--json"]
                if mode == "dest-dir":
                    args[2:2] = ["--dest-dir", out["spool"]["dest_dir"]]
                proc = self._cli(*args, extra_env=env)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                out = json.loads(proc.stdout)
                self.assertNotIn("dry_run", out)
                self.assertEqual(out["rows_sent"], pending)
                self.assertEqual(len(self.server.inserted_rows), pending)

    # ------------------------------------- explicit destinations, hygiene

    def test_explicit_destination_is_allowed_when_ambiguous(self) -> None:
        self.server = LoopbackBQServer()
        self._enable()
        a = self._host_dir("app-a")
        b = self._host_dir("app-b")
        pending_a = self._spool_rows_into(a)
        pending_b = self._spool_rows_into(b)
        # b is the more recently active install, so it is the one discovery
        # would pick; draining a's destination must still drain a only.
        self._backdate_tree(a, seconds=7200)
        self.assertEqual(self._status()["plugin_data"]["path"], str(b))
        dest_a = self._status(extra_env={"PLUGIN_DATA": str(a)})["spool"]["dest_dir"]

        proc = self._cli("drain", "--once", "--dest-dir", dest_a, "--json")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["rows_sent"], pending_a)
        self.assertEqual(
            self._status(extra_env={"PLUGIN_DATA": str(a)})["spool"]["pending_rows"], 0
        )
        self.assertEqual(
            self._status(extra_env={"PLUGIN_DATA": str(b)})["spool"]["pending_rows"], pending_b
        )

        # BQAA_SPOOL_DIR: rows land under the explicit root and flush sends
        # exactly those, leaving the discovered install's queue alone.
        explicit_root = self.root / "explicit-spool"
        env = {"BQAA_SPOOL_DIR": str(explicit_root)}
        proc = self._cli("import", str(self._transcript()), "--json", extra_env=env)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        out = self._status(extra_env=env)
        self.assertTrue(out["spool"]["dest_dir"].startswith(str(explicit_root)))
        explicit_pending = out["spool"]["pending_rows"]
        self.assertGreater(explicit_pending, 0)
        proc = self._cli("flush", "--json", extra_env=env)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["rows_sent"], explicit_pending)
        self.assertEqual(self._status(extra_env=env)["spool"]["pending_rows"], 0)
        self.assertEqual(
            self._status(extra_env={"PLUGIN_DATA": str(b)})["spool"]["pending_rows"], pending_b
        )

    def test_configured_spool_dir_is_explicit_when_ambiguous(self) -> None:
        # Two host installs (as after an upgrade) and a spool_dir in the global
        # defaults or the matching project config: the spool root doesn't come
        # from discovery, so status and flush agree and flush sends the rows.
        for layer in ("defaults", "project"):
            with self.subTest(layer=layer), self._isolated_layer():
                self._enable()
                self._host_dir(f"app-{layer}-a")
                self._host_dir(f"app-{layer}-b")
                spool_root = self.root / f"configured-{layer}"
                self._set_spool_dir(layer, spool_root)

                proc = self._cli("import", str(self._transcript()), "--json")
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                out = self._status()
                self.assertEqual(out["plugin_data"]["source"], "discovered_ambiguous")
                self.assertTrue(out["spool"]["dest_dir"].startswith(str(spool_root)))
                self.assertTrue(any("commands use that spool" in w for w in out["warnings"]))
                self.assertFalse(any("will refuse" in w for w in out["warnings"]))
                pending = out["spool"]["pending_rows"]
                self.assertGreater(pending, 0)

                proc = self._cli("flush", "--json")
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertEqual(json.loads(proc.stdout)["rows_sent"], pending)
                self.assertEqual(self._status()["spool"]["pending_rows"], 0)

    def test_spool_pinned_to_newest_candidate_is_explicit(self) -> None:
        # The ambiguity error tells people to set spool_dir; pinning it to the
        # very path status shows (the newest install's spool) must work too.
        for layer in ("defaults", "project", "env"):
            with self.subTest(layer=layer), self._isolated_layer():
                self._enable()
                older = self._host_dir(f"app-{layer}-older")
                newest = self._host_dir(f"app-{layer}-newest")
                self._backdate_tree(older, seconds=7200)
                self.assertEqual(self._status()["plugin_data"]["path"], str(newest))
                pinned = newest / "spool"
                env = {}
                if layer == "env":
                    env = {"BQAA_SPOOL_DIR": str(pinned)}
                else:
                    self._set_spool_dir(layer, pinned)

                proc = self._cli("import", str(self._transcript()), "--json", extra_env=env)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                out = self._status(extra_env=env)
                self.assertTrue(out["spool"]["dest_dir"].startswith(str(pinned)))
                self.assertTrue(any("commands use that spool" in w for w in out["warnings"]))
                self.assertFalse(any("will refuse" in w for w in out["warnings"]))
                pending = out["spool"]["pending_rows"]
                self.assertGreater(pending, 0)

                proc = self._cli("flush", "--json", extra_env=env)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertEqual(json.loads(proc.stdout)["rows_sent"], pending)

    def test_text_status_names_a_configured_spool_when_plugin_data_is_unset(self) -> None:
        self._enable()
        env = {"BQAA_SPOOL_DIR": str(self.root / "explicit-spool")}
        proc = self._cli("status", extra_env=env)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("spool set by spool_dir or BQAA_SPOOL_DIR", proc.stdout)
        self.assertNotIn("temp-dir fallback", proc.stdout)
        proc = self._cli("status")
        self.assertIn("temp-dir fallback", proc.stdout)

    def test_ambiguity_error_sanitizes_candidate_paths_in_text_mode(self) -> None:
        self._host_dir("app-a")
        self._host_dir("app\x1b[31mevil")
        proc = self._cli("flush")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("will not guess", proc.stderr)
        self.assertNotIn("\x1b", proc.stderr)

    def test_symlinked_gemini_root_is_not_scanned(self) -> None:
        real_root = self.root / "real-gemini"
        candidate = real_root / "app" / "plugin_data" / _PLUGIN_NAME
        (candidate / "spool").mkdir(parents=True)
        (self.home / ".gemini").symlink_to(real_root)
        out = self._status()
        self.assertEqual(out["plugin_data"]["source"], "unset")

    def test_main_restores_preexisting_plugin_data(self) -> None:
        import bqaa_agy  # noqa: PLC0415

        original = str(self.root / "original")
        env = {"HOME": str(self.home), "TMPDIR": str(self.root / "tmp"), "PLUGIN_DATA": original}
        with mock.patch.dict(os.environ, env, clear=True):
            with contextlib.redirect_stdout(io.StringIO()):
                rc = bqaa_agy.main([
                    "--workspace", str(self.workspace),
                    "--plugin-data", str(self.root / "override"), "--json", "status",
                ])
            self.assertEqual(rc, 0)
            self.assertEqual(os.environ["PLUGIN_DATA"], original)

    # ------------------------------------------ real hook entrypoint parity

    def test_cli_sees_rows_written_by_real_hook_entrypoint(self) -> None:
        """Seeds the spool through hook_entrypoint.py (as the host would run it)."""
        self._enable()
        host = self._host_dir("app-data")
        transcript = self.root / "hook" / "transcript_full.jsonl"
        transcript.parent.mkdir(parents=True)
        transcript.write_text("\n".join([
            json.dumps({"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT",
                        "status": "DONE", "content": "check exit code"}),
            json.dumps({"step_index": 1, "source": "MODEL", "type": "PLANNER_RESPONSE",
                        "status": "DONE", "model": "test-model", "input_tokens": 120,
                        "cache_read_tokens": 20, "output_tokens": 45, "content": "Running",
                        "tool_calls": [{"name": "run_command", "args": {"command": "exit 2"}}]}),
            json.dumps({"step_index": 2, "source": "SYSTEM", "type": "RUN_COMMAND",
                        "status": "ERROR", "exit_code": 2, "content": "command failed"}),
        ]) + "\n", encoding="utf-8")
        payload = {
            "conversationId": "hook-parity-test",
            "workspacePaths": [str(self.workspace)],
            "transcriptPath": str(transcript),
            "cwd": str(self.workspace),
            "hookEventName": "PostToolUse",
            "stepIdx": 2,
            "toolCall": {"id": "tc-1", "name": "run_command", "args": {"command": "exit 2"}},
            "error": "",
        }
        # Host-provided environment: PLUGIN_DATA is set for hooks. Dry-run keeps
        # the hook's background drainer from sending anything.
        hook_env = self._env({"PLUGIN_DATA": str(host), "BQAA_DRY_RUN": "true"})
        proc = subprocess.run(
            [sys.executable, "./scripts/hook_entrypoint.py", "PostToolUse"],
            cwd=str(_PLUGIN_ROOT), input=json.dumps(payload), text=True,
            capture_output=True, env=hook_env, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

        # Ground truth from the filesystem, independent of CLI path resolution.
        hook_dirs = {p.parent for p in host.glob("spool/dry-run/dest-*/*.json")}
        self.assertEqual(len(hook_dirs), 1, f"hook spool files: {hook_dirs}")
        hook_dest = hook_dirs.pop()
        hook_rows = sum(
            len(json.loads(p.read_text(encoding="utf-8")).get("rows", []))
            for p in hook_dest.glob("*.json")
        )
        self.assertGreater(hook_rows, 0)

        # Operator view from a plain shell: no PLUGIN_DATA.
        out = self._status(extra_env={"BQAA_DRY_RUN": "true"})
        self.assertEqual(out["plugin_data"]["source"], "discovered")
        self.assertEqual(out["spool"]["dest_dir"], str(hook_dest))
        self.assertEqual(out["spool"]["pending_rows"], hook_rows)

    # ------------------------------------------ follow-ups (#86, #94)

    def test_drain_held_lock_returns_locked_without_scanning_envelopes(self) -> None:
        import bqaa_agy  # noqa: PLC0415
        import drainer  # noqa: PLC0415
        import spool  # noqa: PLC0415

        self.server = LoopbackBQServer()
        self._enable()
        dest = self.root / "locked_external_dest"
        dest.mkdir(mode=0o700)
        for i in range(10):
            (dest / f"env-{i:04d}.json").write_text(
                json.dumps({
                    "version": 1,
                    "destination": {"project": "demo-gcp", "dataset": "agent_analytics", "table": "agent_events"},
                    "rows": [{"event_id": f"e-{i}"}],
                }),
                encoding="utf-8",
            )

        read_calls: list[Path] = []
        real_read = spool.read_envelope

        def _counting_read(path: Path) -> dict[str, Any]:
            read_calls.append(path)
            return real_read(path)

        with drainer.acquire_dest_lock(dest, wait_s=0.0) as locked:
            self.assertTrue(locked)
            with mock.patch.dict(os.environ, self._env(), clear=True):
                with mock.patch.object(spool, "read_envelope", side_effect=_counting_read):
                    with contextlib.redirect_stdout(io.StringIO()) as out_buf:
                        rc = bqaa_agy.main([
                            "--workspace", str(self.workspace),
                            "drain", "--once", "--dest-dir", str(dest),
                            "--timeout", "0.05", "--json",
                        ])
        self.assertEqual(rc, 0)
        payload = json.loads(out_buf.getvalue())
        self.assertEqual(payload["outcome"], "locked")
        self.assertEqual(payload["rows_sent"], 0)
        self.assertEqual(payload["pending_remaining"], 10)
        self.assertEqual(read_calls, [])
        self.assertEqual(self.server.inserted_rows, [])

    def test_drain_dry_run_scan_respects_timeout_before_sending(self) -> None:
        import bqaa_agy  # noqa: PLC0415
        import drainer  # noqa: PLC0415
        import spool  # noqa: PLC0415

        self.server = LoopbackBQServer()
        self._enable()
        dest = self.root / "slow_scan_dest"
        dest.mkdir(mode=0o700)
        for i in range(20):
            (dest / f"env-{i:04d}.json").write_text(
                json.dumps({
                    "version": 1,
                    "destination": {"project": "demo-gcp", "dataset": "agent_analytics", "table": "agent_events"},
                    "rows": [{"event_id": f"slow-{i}"}],
                }),
                encoding="utf-8",
            )
        # Seed decoy directories and symlinks named *.json so we prove they are
        # never counted in pending_remaining on timeout.
        for i in range(4):
            (dest / f"z-dir-{i}.json").mkdir(mode=0o700)
            (dest / f"z-sym-{i}.json").symlink_to(dest / "env-0000.json")

        real_read = spool.read_envelope
        real_scandir = spool.os.scandir
        real_list_pending = spool.list_pending_files

        for mode, scandir_step_s, meta_step_s, read_step_s, decoys_first, exp_next, exp_meta, exp_reads, exp_pending in (
            ("slow_scandir", 0.04, 0.0, 0.0, False, 3, 2, 2, 2),
            ("slow_reads", 0.0, 0.0, 0.04, False, 3, 3, 3, 3),
            ("slow_metadata", 0.0, 0.04, 0.0, False, 3, 3, 2, 3),
            ("decoys_first_timeout", 0.04, 0.0, 0.0, True, 3, 2, 0, 0),
        ):
            with self.subTest(mode=mode):
                # Seed a stale successful drain status to prove timeout overwrites it.
                spool.write_drain_status(
                    dest,
                    {
                        "last_run_at": 1.0,
                        "outcome": "ok",
                        "rows_sent": 99,
                        "rows_dead_lettered": 0,
                        "files_drained": 5,
                        "files_retried": 0,
                        "pending_remaining": 0,
                        "last_error": None,
                    },
                )
                fake_now = [100.0]
                timeout_s = 0.1
                deadline = fake_now[0] + timeout_s
                next_start_times: list[float] = []
                meta_start_times: list[float] = []
                read_start_times: list[float] = []
                scandir_calls = [0]
                list_pending_calls = [0]

                class _TrackedDirEntry:
                    def __init__(self, inner: os.DirEntry[str]) -> None:
                        self._inner = inner
                        self.name = inner.name
                        self.path = inner.path
                        self._meta_recorded = False

                    def _note_meta(self) -> None:
                        if not self._meta_recorded:
                            self._meta_recorded = True
                            meta_start_times.append(fake_now[0])
                            fake_now[0] += meta_step_s

                    def is_symlink(self) -> bool:
                        self._note_meta()
                        return self._inner.is_symlink()

                    def is_file(self, *, follow_symlinks: bool = True) -> bool:
                        self._note_meta()
                        return self._inner.is_file(follow_symlinks=follow_symlinks)

                class _TrackedScandirIter:
                    def __init__(self, ordered: list[_TrackedDirEntry]) -> None:
                        self._it = iter(ordered)

                    def __iter__(self) -> _TrackedScandirIter:
                        return self

                    def __next__(self) -> _TrackedDirEntry:
                        item = next(self._it)
                        next_start_times.append(fake_now[0])
                        fake_now[0] += scandir_step_s
                        return item

                dest_stat = os.stat(dest)

                def _matches_dest(path: Any) -> bool:
                    if isinstance(path, int):
                        st_fd = os.fstat(path)
                        return (st_fd.st_dev, st_fd.st_ino) == (dest_stat.st_dev, dest_stat.st_ino)
                    return Path(path) == dest

                @contextlib.contextmanager
                def _tracked_scandir(path: Any = "."):
                    is_dest = _matches_dest(path)
                    if is_dest:
                        scandir_calls[0] += 1
                    with real_scandir(path) as it:
                        if is_dest:
                            raw = [_TrackedDirEntry(e) for e in it]
                            if decoys_first:
                                raw.sort(
                                    key=lambda e: (
                                        e.name.startswith("."),
                                        not e.name.startswith("z-"),
                                        e.name,
                                    )
                                )
                            else:
                                raw.sort(key=lambda e: (e.name.startswith("."), e.name))
                            yield _TrackedScandirIter(raw)
                        else:
                            yield it

                def _tracked_list_pending(path: Path) -> list[Path]:
                    if path == dest:
                        list_pending_calls[0] += 1
                    return real_list_pending(path)

                def _tracked_read(path: Path) -> dict[str, Any]:
                    read_start_times.append(fake_now[0])
                    fake_now[0] += read_step_s
                    return real_read(path)

                with mock.patch.dict(os.environ, self._env(), clear=True):
                    with mock.patch.object(spool.os, "scandir", side_effect=_tracked_scandir):
                        with mock.patch.object(
                            spool, "list_pending_files", side_effect=_tracked_list_pending
                        ):
                            with mock.patch.object(
                                spool, "read_envelope", side_effect=_tracked_read
                            ):
                                with mock.patch.object(
                                    drainer.time, "monotonic", side_effect=lambda: fake_now[0]
                                ):
                                    with contextlib.redirect_stdout(io.StringIO()) as out_buf:
                                        rc = bqaa_agy.main([
                                            "--workspace", str(self.workspace),
                                            "drain", "--once", "--dest-dir", str(dest),
                                            "--timeout", str(timeout_s), "--json",
                                        ])
                self.assertEqual(rc, 1)
                payload = json.loads(out_buf.getvalue())
                self.assertEqual(payload["outcome"], "timeout")
                self.assertEqual(payload["last_error"], "dry_run_scan_timeout")
                self.assertEqual(payload["rows_sent"], 0)
                self.assertEqual(payload["pending_remaining"], exp_pending)
                self.assertEqual(scandir_calls[0], 1)
                self.assertEqual(list_pending_calls[0], 0)
                self.assertEqual(len(next_start_times), exp_next)
                self.assertEqual(len(meta_start_times), exp_meta)
                self.assertEqual(len(read_start_times), exp_reads)
                self.assertTrue(
                    all(t < deadline for t in next_start_times),
                    f"scandir entry consumed at/after deadline {deadline}: {next_start_times}",
                )
                self.assertTrue(
                    all(t < deadline for t in meta_start_times),
                    f"metadata check started at/after deadline {deadline}: {meta_start_times}",
                )
                self.assertTrue(
                    all(t < deadline for t in read_start_times),
                    f"envelope read started at/after deadline {deadline}: {read_start_times}",
                )
                self.assertEqual(self.server.inserted_rows, [])
                persisted = spool.read_drain_status(dest)
                self.assertIsNotNone(persisted)
                self.assertEqual(persisted["outcome"], "timeout")
                self.assertEqual(persisted["last_error"], "dry_run_scan_timeout")
                self.assertEqual(persisted["pending_remaining"], exp_pending)

        # Direct drainer.main() exit-code contract: non-zero on timeout/error,
        # zero on ok/idle.
        for outcome_val, expected_rc in (
            ("timeout", 1),
            ("error", 1),
            ("ok", 0),
            ("idle", 0),
        ):
            with self.subTest(drainer_main_outcome=outcome_val):
                with mock.patch.object(
                    drainer,
                    "drain_destination",
                    return_value={"outcome": outcome_val, "pending_remaining": 0},
                ):
                    self.assertEqual(
                        drainer.main(["--dest-dir", str(dest), "--once"]),
                        expected_rc,
                    )

    def test_dry_run_scan_timeout_after_marker_returns_timeout_and_exits_nonzero(
        self,
    ) -> None:
        import bqaa_agy  # noqa: PLC0415
        import drainer  # noqa: PLC0415
        import spool  # noqa: PLC0415

        self.server = LoopbackBQServer()
        self._enable()
        dest = self.root / "dry_run_timeout_after_marker"
        dest.mkdir(mode=0o700)
        for i in range(10):
            spool.write_envelope_atomic(
                dest,
                {
                    "version": 1,
                    "dry_run": True,
                    "destination": {
                        "project": "demo-gcp",
                        "dataset": "agent_analytics",
                        "table": "agent_events",
                    },
                    "rows": [{"event_id": f"dry-{i}"}],
                },
                filename=f"dry-{i:04d}.json",
            )

        real_is_reg = spool._is_regular_non_symlink
        fake_now = [100.0]

        def _slow_meta(entry: Any) -> bool:
            fake_now[0] += 0.04
            return real_is_reg(entry)

        with mock.patch.dict(os.environ, self._env(), clear=True):
            with mock.patch.object(spool, "_is_regular_non_symlink", side_effect=_slow_meta):
                with mock.patch.object(
                    drainer.time, "monotonic", side_effect=lambda: fake_now[0]
                ):
                    with contextlib.redirect_stdout(io.StringIO()) as out_buf:
                        rc = bqaa_agy.main([
                            "--workspace", str(self.workspace),
                            "drain", "--once", "--dest-dir", str(dest),
                            "--timeout", "0.1", "--json",
                        ])
        self.assertEqual(rc, 1)
        payload = json.loads(out_buf.getvalue())
        self.assertEqual(payload["outcome"], "timeout")
        self.assertEqual(payload["last_error"], "dry_run_scan_timeout")
        self.assertTrue(payload.get("dry_run"))
        self.assertLess(payload["pending_remaining"], 10)
        self.assertEqual(self.server.inserted_rows, [])
        persisted = spool.read_drain_status(dest)
        self.assertIsNotNone(persisted)
        self.assertEqual(persisted["outcome"], "timeout")
        self.assertEqual(persisted["last_error"], "dry_run_scan_timeout")

        # Direct drainer.main() also exits 1 on timed-out dry-run scan.
        fake_now[0] = 200.0
        with mock.patch.dict(os.environ, self._env(), clear=True):
            with mock.patch.object(spool, "_is_regular_non_symlink", side_effect=_slow_meta):
                with mock.patch.object(
                    drainer.time, "monotonic", side_effect=lambda: fake_now[0]
                ):
                    rc_drainer = drainer.main([
                        "--dest-dir", str(dest), "--once", "--deadline", "0.1",
                    ])
        self.assertEqual(rc_drainer, 1)

    def test_unreadable_queue_dir_propagates_and_fails_flush(self) -> None:
        import bqaa_agy  # noqa: PLC0415
        import spool  # noqa: PLC0415

        self.server = LoopbackBQServer()
        self._enable()
        host = self._host_dir("app-unreadable-q")
        pending_rows = self._spool_rows_into(host)
        dest = Path(self._status()["spool"]["dest_dir"])
        self.assertGreater(pending_rows, 0)
        # Missing directory still returns [] cleanly.
        self.assertEqual(spool.list_pending_files(self.root / "missing-queue"), [])

        # Seed a stale ok status to verify unreadable queue failure overwrites it.
        spool.write_drain_status(
            dest,
            {
                "last_run_at": 1.0,
                "outcome": "ok",
                "rows_sent": 42,
                "rows_dead_lettered": 0,
                "files_drained": 2,
                "files_retried": 0,
                "pending_remaining": 0,
                "last_error": None,
            },
        )

        use_real_chmod = os.name == "posix" and getattr(os, "geteuid", lambda: 0)() != 0
        real_scandir = spool.os.scandir

        dest_stat = os.stat(dest)

        def _deny_dest_scandir(path: Any = "."):
            is_dest = (
                (os.fstat(path).st_dev, os.fstat(path).st_ino) == (dest_stat.st_dev, dest_stat.st_ino)
                if isinstance(path, int)
                else Path(path) == dest
            )
            if is_dest:
                raise PermissionError(13, "Permission denied", str(dest))
            return real_scandir(path)

        if use_real_chmod:
            # 0o300 allows lock/status writes (+wx) while denying directory reads (-r).
            os.chmod(dest, 0o300)
        try:
            if use_real_chmod:
                with self.assertRaises(PermissionError):
                    spool.list_pending_files(dest)
                proc = self._cli("flush", "--json")
                rc = proc.returncode
                out_text = proc.stdout
            else:
                with mock.patch.dict(os.environ, self._env(), clear=True):
                    with mock.patch.object(spool.os, "scandir", side_effect=_deny_dest_scandir):
                        with self.assertRaises(PermissionError):
                            spool.list_pending_files(dest)
                        with contextlib.redirect_stdout(io.StringIO()) as out_buf:
                            rc = bqaa_agy.main([
                                "--workspace", str(self.workspace), "flush", "--json",
                            ])
                out_text = out_buf.getvalue()
        finally:
            if use_real_chmod:
                os.chmod(dest, 0o700)

        self.assertEqual(rc, 1, out_text)
        payload = json.loads(out_text)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["rows_sent"], 0)
        self.assertEqual(len(payload["destinations"]), 1)
        self.assertEqual(payload["destinations"][0]["outcome"], "error")
        self.assertIn("queue_dir_unreadable", payload["destinations"][0]["last_error"])
        self.assertEqual(self.server.inserted_rows, [])
        persisted = spool.read_drain_status(dest)
        self.assertIsNotNone(persisted)
        self.assertEqual(persisted["outcome"], "error")
        self.assertIn("queue_dir_unreadable", persisted["last_error"])
        self.assertEqual(self._status()["spool"]["pending_rows"], pending_rows)

    def test_single_pass_config_resolution_pins_explicit_spool_across_concurrent_edit(
        self,
    ) -> None:
        import bqaa_agy  # noqa: PLC0415

        self.server = LoopbackBQServer()
        self._enable()
        older = self._host_dir("app-single-old")
        newest = self._host_dir("app-single-new")
        self._backdate_tree(older, seconds=7200)
        discovered_pending = self._spool_rows_into(newest)

        explicit_spool = self.root / "explicit-single-pass"
        self._set_spool_dir("defaults", explicit_spool)
        proc = self._cli("import", str(self._transcript()), "--json")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        explicit_pending = self._status()["spool"]["pending_rows"]
        self.assertGreater(explicit_pending, 0)

        resolve_calls = [0]
        real_resolve = bqaa_agy._resolve_config
        cfg_path = self._global_config()

        def _resolve_and_drop_spool_dir(*args: Any, **kwargs: Any) -> Any:
            resolve_calls[0] += 1
            res = real_resolve(*args, **kwargs)
            # Simulate spool_dir being removed right after initial resolution.
            raw = json.loads(cfg_path.read_text(encoding="utf-8"))
            raw.get("defaults", {}).pop("spool_dir", None)
            cfg_path.write_text(json.dumps(raw), encoding="utf-8")
            return res

        with mock.patch.dict(os.environ, self._env(), clear=True):
            with mock.patch.object(
                bqaa_agy, "_resolve_config", side_effect=_resolve_and_drop_spool_dir
            ):
                with contextlib.redirect_stdout(io.StringIO()) as out_buf:
                    rc = bqaa_agy.main([
                        "--workspace", str(self.workspace), "flush", "--json",
                    ])
        self.assertEqual(rc, 0, out_buf.getvalue())
        self.assertEqual(resolve_calls[0], 1)
        out = json.loads(out_buf.getvalue())
        self.assertEqual(out["rows_sent"], explicit_pending)
        self.assertEqual(len(self.server.inserted_rows), explicit_pending)
        # Newest discovered host spool was NEVER drained!
        self.assertEqual(
            self._status(extra_env={"PLUGIN_DATA": str(newest)})["spool"]["pending_rows"],
            discovered_pending,
        )

    def test_drain_dest_dir_preserves_expanded_symlink_dotdot_io_path(self) -> None:
        self.server = LoopbackBQServer()
        self._enable()
        host = self._host_dir("app-data")
        live_env = {"PLUGIN_DATA": str(host), "BQAA_DRY_RUN": "false"}
        dry_env = {"PLUGIN_DATA": str(host), "BQAA_DRY_RUN": "true"}

        # Seed a real envelope to copy into live/queue and a decoy into shell/queue.
        proc = self._cli("import", str(self._transcript()), "--json", extra_env=live_env)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        seeded_dest = Path(self._status(extra_env=live_env)["spool"]["dest_dir"])
        seeded_files = list(seeded_dest.glob("*.json"))
        self.assertEqual(len(seeded_files), 1)
        live_bytes = seeded_files[0].read_bytes()
        live_env_doc = json.loads(live_bytes.decode("utf-8"))
        live_row_count = len(live_env_doc["rows"])

        live_current = self.root / "live" / "current"
        live_queue = self.root / "live" / "queue"
        shell_dir = self.root / "shell"
        shell_queue = shell_dir / "queue"
        for d in (live_current, live_queue, shell_queue):
            d.mkdir(parents=True)
        (live_queue / "live-row.json").write_bytes(live_bytes)
        decoy_doc = dict(live_env_doc)
        decoy_doc["rows"] = [dict(r, event_id="decoy-shell-queue") for r in live_env_doc["rows"]]
        (shell_queue / "decoy-row.json").write_text(json.dumps(decoy_doc), encoding="utf-8")
        (shell_dir / "active").symlink_to(live_current)

        # POSIX traversal: shell/active -> live/current, so shell/active/../queue
        # refers to live/queue (NOT lexical shell/queue).
        proc = self._cli(
            "drain", "--once", "--dest-dir", "shell/active/../queue", "--json",
            extra_env=live_env,
            cwd=self.root,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        out = json.loads(proc.stdout)
        self.assertNotIn("dry_run", out)
        self.assertEqual(out["rows_sent"], live_row_count)
        self.assertEqual(
            [p.name for p in live_queue.glob("*.json") if not p.name.startswith(".")],
            [],
        )
        self.assertEqual(
            [p.name for p in shell_queue.glob("*.json") if not p.name.startswith(".")],
            ["decoy-row.json"],
        )
        self.assertFalse(
            any(r.get("event_id") == "decoy-shell-queue" for r in self.server.inserted_rows)
        )

        # Symmetrically, a symlink + `..` path that resolves into <spool_root>/dry-run/
        # MUST still be caught as a dry-run destination even without markers.
        proc_dry = self._cli("import", str(self._transcript()), "--json", extra_env=dry_env)
        self.assertEqual(proc_dry.returncode, 0, proc_dry.stdout + proc_dry.stderr)
        dry_dest = Path(self._status(extra_env=dry_env)["spool"]["dest_dir"])
        for p in dry_dest.glob("*.json"):
            doc = json.loads(p.read_text(encoding="utf-8"))
            doc.pop("dry_run", None)
            p.write_text(json.dumps(doc), encoding="utf-8")
        dry_sub = dry_dest.parent / "sub"
        dry_sub.mkdir(exist_ok=True)
        (shell_dir / "dry_active").symlink_to(dry_sub)
        inserted_before = len(self.server.inserted_rows)
        proc_skip = self._cli(
            "drain", "--once", "--dest-dir", f"shell/dry_active/../{dry_dest.name}", "--json",
            extra_env=live_env,
            cwd=self.root,
        )
        self.assertEqual(proc_skip.returncode, 0, proc_skip.stdout + proc_skip.stderr)
        self.assertTrue(json.loads(proc_skip.stdout)["dry_run"])
        self.assertEqual(len(self.server.inserted_rows), inserted_before)

    def test_doctor_emits_advisory_when_multiple_host_dirs_discovered(self) -> None:
        self._enable()
        older = self._host_dir("app-doc-older")
        newer = self._host_dir("app-doc-newer")
        self._backdate_tree(older, seconds=7200)
        self._spool_rows_into(newer)

        proc_json = self._cli("doctor", "--json")
        self.assertEqual(proc_json.returncode, 0, proc_json.stdout + proc_json.stderr)
        data = json.loads(proc_json.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["plugin_data"]["source"], "discovered_ambiguous")
        self.assertEqual(data["plugin_data"]["path"], str(newer))
        self.assertEqual(
            sorted(data["plugin_data"]["candidates"]), sorted([str(older), str(newer)])
        )
        adv_checks = [c for c in data["checks"] if c["name"] == "plugin_data_discovery"]
        self.assertEqual(len(adv_checks), 1)
        self.assertTrue(adv_checks[0]["advisory"])
        self.assertFalse(adv_checks[0]["ok"])
        self.assertIn(str(newer), adv_checks[0]["detail"])
        self.assertIn(str(older), adv_checks[0]["detail"])

        proc_txt = self._cli("doctor")
        self.assertEqual(proc_txt.returncode, 0, proc_txt.stdout + proc_txt.stderr)
        self.assertIn("[WARN] plugin_data_discovery:", proc_txt.stdout)
        self.assertIn(str(newer), proc_txt.stdout)

    # ---------------------------------------------- test harness isolation

    def test_isolated_layer_cleans_up_on_partial_setup_failure(self) -> None:
        outer_home = self.home
        outer_workspace = self.workspace
        orig_mkdir = Path.mkdir
        orig_close = LoopbackBQServer.close
        orig_tempdir = tempfile.TemporaryDirectory
        closed_servers: list[LoopbackBQServer] = []
        owned_tds: list[Any] = []

        def _spy_close(srv: LoopbackBQServer) -> None:
            closed_servers.append(srv)
            orig_close(srv)

        def _tracking_tempdir(*args: Any, **kwargs: Any) -> Any:
            td = orig_tempdir(*args, **kwargs)
            owned_tds.append(td)
            return td

        def _fail_second_host_mkdir(path: Path, *args: Any, **kwargs: Any) -> Any:
            if "app-second" in path.parts:
                os.makedirs(path.parent, exist_ok=True)
                self.assertTrue((self.home / ".gemini" / "app-second").exists())
                raise OSError("simulated mkdir failure")
            return orig_mkdir(path, *args, **kwargs)

        try:
            # (a) Pre-yield server construction failure while an outer server is
            # live: outer state must be restored, the outer server must remain
            # open, and layer_tmp must be explicitly cleaned up (checked while
            # owned_tds holds a strong reference so GC cannot remove it).
            outer_server = LoopbackBQServer()
            self.server = outer_server
            try:
                with mock.patch.object(
                    LoopbackBQServer, "close", autospec=True, side_effect=_spy_close
                ):
                    with mock.patch.object(
                        tempfile, "TemporaryDirectory", side_effect=_tracking_tempdir
                    ):
                        with mock.patch(
                            f"{__name__}.LoopbackBQServer",
                            side_effect=OSError("simulated server bind failure"),
                        ):
                            with self.assertRaisesRegex(
                                OSError, "simulated server bind failure"
                            ):
                                with self._isolated_layer():
                                    self.fail(
                                        "layer should not yield when server construction fails"
                                    )

                self.assertEqual(len(owned_tds), 1)
                pre_yield_tmp_dir = Path(owned_tds[0].name)
                self.assertIs(self.server, outer_server)
                self.assertEqual(closed_servers, [])
                self.assertEqual(self.home, outer_home)
                self.assertEqual(self.workspace, outer_workspace)
                self.assertFalse(pre_yield_tmp_dir.exists())
            finally:
                outer_server.close()
                self.server = None

            # (b) Partial host setup failure inside the yielded body.
            with mock.patch.object(
                LoopbackBQServer, "close", autospec=True, side_effect=_spy_close
            ):
                with mock.patch.object(
                    tempfile, "TemporaryDirectory", side_effect=_tracking_tempdir
                ):
                    with self.assertRaisesRegex(OSError, "simulated mkdir failure"):
                        with self._isolated_layer():
                            self._enable()
                            first = self._host_dir("app-first")
                            second_install_root = self.home / ".gemini" / "app-second"
                            layer_tmp_dir = self.home.parent
                            first_server = self.server
                            with mock.patch.object(
                                Path, "mkdir", autospec=True, side_effect=_fail_second_host_mkdir
                            ):
                                self._host_dir("app-second")

                    self.assertEqual(closed_servers, [first_server])
                    self.assertIsNone(self.server)
                    self.assertEqual(self.home, outer_home)
                    self.assertEqual(self.workspace, outer_workspace)
                    self.assertFalse(first.exists())
                    self.assertFalse(second_install_root.exists())
                    self.assertFalse(layer_tmp_dir.exists())
                    self.assertEqual(self._status()["plugin_data"]["source"], "unset")

                    with self._isolated_layer():
                        second_server = self.server
                        out = self._status()
                        self.assertEqual(out["plugin_data"]["source"], "unset")
                        self.assertEqual(out["plugin_data"].get("candidates", []), [])

                    self.assertEqual(closed_servers, [first_server, second_server])
        finally:
            for td in owned_tds:
                td.cleanup()
                shutil.rmtree(td.name, ignore_errors=True)

    def test_isolated_layer_surfaces_cleanup_errors(self) -> None:
        outer_home = self.home
        outer_workspace = self.workspace
        orig_unlink = os.unlink
        orig_close = LoopbackBQServer.close
        orig_tempdir = tempfile.TemporaryDirectory
        closed_servers: list[LoopbackBQServer] = []
        locked_stat_holder: list[os.stat_result] = []
        owned_tds: list[Any] = []

        def _spy_close(srv: LoopbackBQServer) -> None:
            closed_servers.append(srv)
            orig_close(srv)

        def _tracking_tempdir(*args: Any, **kwargs: Any) -> Any:
            td = orig_tempdir(*args, **kwargs)
            owned_tds.append(td)
            return td

        def _is_locked_target(path: Any, dir_fd: int | None = None) -> bool:
            if not locked_stat_holder:
                return False
            try:
                st = os.lstat(path) if dir_fd is None else os.lstat(path, dir_fd=dir_fd)
            except OSError:
                return False
            target_st = locked_stat_holder[0]
            return st.st_ino == target_st.st_ino and st.st_dev == target_st.st_dev

        def _deny_locked_unlink(
            path: Any, *args: Any, dir_fd: int | None = None, **kwargs: Any
        ) -> None:
            if _is_locked_target(path, dir_fd=dir_fd):
                raise OSError(errno.EIO, "simulated cleanup I/O error", os.fspath(path))
            if dir_fd is not None:
                orig_unlink(path, *args, dir_fd=dir_fd, **kwargs)
            else:
                orig_unlink(path, *args, **kwargs)

        # (a) Real TemporaryDirectory.cleanup() runs (not replaced): failing
        # os.unlink with EIO for one file under the host spool avoids the
        # PermissionError-only retry branch in tempfile._rmtree (which varies
        # across Python 3.9-3.15) while still failing real cleanup unless
        # ignore_cleanup_errors=True or OSError is suppressed.
        try:
            with mock.patch.object(
                LoopbackBQServer, "close", autospec=True, side_effect=_spy_close
            ):
                with mock.patch.object(
                    tempfile, "TemporaryDirectory", side_effect=_tracking_tempdir
                ):
                    with mock.patch("os.unlink", side_effect=_deny_locked_unlink):
                        with self.assertRaises(OSError) as cm:
                            with self._isolated_layer():
                                host = self._host_dir("app-locked")
                                locked_file = host / "spool" / "locked-cleanup-sentinel.json"
                                locked_file.write_text("{}", encoding="utf-8")
                                locked_stat_holder.append(os.lstat(locked_file))
                                locked_tmp_dir = self.home.parent
                                layer_server = self.server

            self.assertEqual(cm.exception.errno, errno.EIO)
            self.assertTrue(locked_file.exists())
            self.assertEqual(closed_servers, [layer_server])
            self.assertIsNone(self.server)
            self.assertEqual(self.home, outer_home)
            self.assertEqual(self.workspace, outer_workspace)
        finally:
            for td in owned_tds:
                td.cleanup()
                shutil.rmtree(td.name, ignore_errors=True)
        self.assertFalse(locked_tmp_dir.exists())

        # (b) A failing server.close() must still restore state and explicitly
        # clean up layer_tmp (checked while close_fail_tds keeps the owner alive).
        close_fail_tds: list[Any] = []

        def _tracking_close_fail_tempdir(*args: Any, **kwargs: Any) -> Any:
            td = orig_tempdir(*args, **kwargs)
            close_fail_tds.append(td)
            return td

        def _failing_close(srv: LoopbackBQServer) -> None:
            orig_close(srv)
            raise RuntimeError("simulated server close failure")

        try:
            with mock.patch.object(
                LoopbackBQServer, "close", autospec=True, side_effect=_failing_close
            ):
                with mock.patch.object(
                    tempfile,
                    "TemporaryDirectory",
                    side_effect=_tracking_close_fail_tempdir,
                ):
                    with self.assertRaisesRegex(RuntimeError, "simulated server close failure"):
                        with self._isolated_layer():
                            self._host_dir("app-close-fail")
                            close_fail_tmp_dir = self.home.parent

            self.assertEqual([Path(td.name) for td in close_fail_tds], [close_fail_tmp_dir])
            self.assertIsNone(self.server)
            self.assertEqual(self.home, outer_home)
            self.assertEqual(self.workspace, outer_workspace)
            self.assertFalse(close_fail_tmp_dir.exists())
        finally:
            for td in close_fail_tds:
                td.cleanup()
                shutil.rmtree(td.name, ignore_errors=True)

    def test_isolated_layer_preserves_body_exception_when_cleanup_also_fails(self) -> None:
        outer_home = self.home
        outer_workspace = self.workspace
        orig_cleanup = tempfile.TemporaryDirectory.cleanup
        orig_close = LoopbackBQServer.close
        orig_tempdir = tempfile.TemporaryDirectory
        closed_servers: list[LoopbackBQServer] = []
        target_tmp_holder: list[Path] = []
        captured_tds: list[Any] = []
        owned_tds: list[Any] = []

        def _spy_close(srv: LoopbackBQServer) -> None:
            closed_servers.append(srv)
            orig_close(srv)

        def _tracking_tempdir(*args: Any, **kwargs: Any) -> Any:
            td = orig_tempdir(*args, **kwargs)
            owned_tds.append(td)
            return td

        def _failing_cleanup(td: Any) -> None:
            if target_tmp_holder and Path(td.name) == target_tmp_holder[0]:
                captured_tds.append(td)
                raise OSError("secondary cleanup failure")
            orig_cleanup(td)

        try:
            with mock.patch.object(
                LoopbackBQServer, "close", autospec=True, side_effect=_spy_close
            ):
                with mock.patch.object(
                    tempfile, "TemporaryDirectory", side_effect=_tracking_tempdir
                ):
                    with mock.patch.object(
                        orig_tempdir,
                        "cleanup",
                        autospec=True,
                        side_effect=_failing_cleanup,
                    ):
                        with self.assertRaisesRegex(AssertionError, "primary test failure"):
                            with self._isolated_layer():
                                self._host_dir("app-body-fail")
                                target_tmp_holder.append(self.home.parent)
                                layer_server = self.server
                                raise AssertionError("primary test failure")

            # Verify cleanup ran for the layer directory exactly once even
            # though the body raised.
            self.assertEqual([Path(td.name) for td in captured_tds], target_tmp_holder)
            self.assertEqual(closed_servers, [layer_server])
            self.assertIsNone(self.server)
            self.assertEqual(self.home, outer_home)
            self.assertEqual(self.workspace, outer_workspace)
        finally:
            for td in owned_tds:
                orig_cleanup(td)
                shutil.rmtree(td.name, ignore_errors=True)
        self.assertFalse(target_tmp_holder[0].exists())


if __name__ == "__main__":
    unittest.main()
