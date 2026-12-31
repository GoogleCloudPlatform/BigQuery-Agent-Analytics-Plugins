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
import types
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
import bqaa_agy  # noqa: E402
import spool  # noqa: E402
import state  # noqa: E402


class PluginDataDiscoveryTest(unittest.TestCase):

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.home = self.root / "home"
        self.workspace = self.home / "ws"
        self.workspace.mkdir(parents=True)
        (self.root / "tmp").mkdir()
        self.server: LoopbackBQServer | None = None
        for patcher in (
            mock.patch.object(os, "fsync", lambda _fd: None),
            mock.patch.object(state, "_fsync_dir", lambda _path: None),
            mock.patch.object(spool, "_fsync_dir", lambda _path: None),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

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
        in_process: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        target_cwd = cwd or self.workspace
        cli_args = ["--workspace", str(self.workspace), *args]
        env = self._env(extra_env)
        if not in_process or not target_cwd.is_dir():
            return subprocess.run(
                [sys.executable, str(_CLI_PATH), *cli_args],
                capture_output=True,
                text=True,
                env=env,
                cwd=str(target_cwd),
                check=False,
            )
        prev_cwd = os.getcwd()
        out, err = io.StringIO(), io.StringIO()
        try:
            os.chdir(str(target_cwd))
            with (
                mock.patch.dict(os.environ, env, clear=True),
                mock.patch.object(sys, "argv", [str(_CLI_PATH), *cli_args]),
                mock.patch("sys.stdout", out),
                mock.patch("sys.stderr", err),
            ):
                try:
                    rc = int(bqaa_agy.main(list(cli_args)))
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
            [sys.executable, str(_CLI_PATH), *cli_args],
            rc,
            out.getvalue(),
            err.getvalue(),
        )

    def _status(
        self,
        *args: str,
        extra_env: dict[str, str] | None = None,
        in_process: bool = True,
    ) -> dict[str, Any]:
        proc = self._cli(*args, "--json", "status", extra_env=extra_env, in_process=in_process)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        return json.loads(proc.stdout)

    def _enable(self, *extra: str, in_process: bool = True) -> None:
        proc = self._cli(
            "enable", "--gcp-project", "demo-gcp", "--dataset", "agent_analytics", *extra,
            in_process=in_process,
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

    def test_every_script_names_the_plugin_data_folder_alike(self) -> None:
        """The scripts name the folder a host gives this plugin's data as plugin.json does.

        spool.py repeats the name rather than import schema.py, which loads
        sanitize.py.
        """
        import bqaa_agy  # noqa: PLC0415
        import schema  # noqa: PLC0415
        import spool  # noqa: PLC0415

        manifest = json.loads((_PLUGIN_ROOT / "plugin.json").read_text(encoding="utf-8"))
        names = {spool.PLUGIN_DATA_NAME, schema.PLUGIN_NAME, bqaa_agy._PLUGIN_NAME, manifest["name"]}
        self.assertEqual(names, {_PLUGIN_NAME})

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
        if os.name == "nt":
            env["USERPROFILE"] = str(self.home)
            env["TEMP"] = str(self.root / "tmp")
            env["TMP"] = str(self.root / "tmp")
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

    def test_ambiguity_error_lists_the_warnings_of_a_global_config_it_cannot_read(
        self,
    ) -> None:
        """The ambiguity error lists the warnings of the config the command read.

        A global config that cannot be read is a likely reason no spool is set,
        so the error names it, in JSON and in text mode, as other failures do.
        """
        self._host_dir("app-a")
        self._host_dir("app-b")
        global_config = self._global_config()
        global_config.parent.mkdir(parents=True, exist_ok=True)
        global_config.write_text('{"defaults": {', encoding="utf-8")
        transcript = self._transcript()

        proc = self._cli("import", str(transcript), "--json")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        failure = json.loads(proc.stdout)
        self.assertIs(failure["ok"], False)
        self.assertIn("will not guess", failure["error"])
        self.assertTrue(
            any(global_config.name in w for w in failure.get("warnings", [])), failure
        )

        proc = self._cli("import", str(transcript))
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout, "")
        self.assertIn("will not guess", proc.stderr)
        warnings = [
            line for line in proc.stderr.splitlines() if line.startswith("  warning: ")
        ]
        self.assertTrue(any(global_config.name in w for w in warnings), proc.stderr)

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
        if not hasattr(os, "symlink"):
            self.skipTest("symlinks unavailable")
        real = self._host_dir("app-real")
        outside = self.root / "outside" / "plugin_data" / _PLUGIN_NAME
        (outside / "spool").mkdir(parents=True)
        (self.home / ".gemini" / "app-link" / "plugin_data").mkdir(parents=True)
        (self.home / ".gemini" / "app-pd-link").mkdir(parents=True)
        try:
            # Symlinked candidate directory.
            (self.home / ".gemini" / "app-link" / "plugin_data" / _PLUGIN_NAME).symlink_to(outside)
            # Symlinked plugin_data directory.
            (self.home / ".gemini" / "app-pd-link" / "plugin_data").symlink_to(outside.parent)
            # Symlink alias of the real app dir (would duplicate the candidate).
            (self.home / ".gemini" / "current").symlink_to(self.home / ".gemini" / "app-real")
        except OSError as exc:
            if os.name != "nt" or getattr(exc, "winerror", None) != 1314:
                raise
            self.skipTest(f"symlink privilege unavailable: {exc}")

        out = self._status()
        self.assertEqual(out["plugin_data"]["source"], "discovered")
        self.assertEqual(out["plugin_data"]["path"], str(real))
        self.assertFalse(any("Multiple host plugin data" in w for w in out["warnings"]))

        # With ~/.gemini itself a symlink, nothing under it is found, by the CLI or
        # by the drainer, which counts the spools of these directories.
        import spool  # noqa: PLC0415

        moved = self.root / "gemini-real"
        os.rename(self.home / ".gemini", moved)
        (self.home / ".gemini").symlink_to(moved, target_is_directory=True)
        self.assertEqual(spool.host_plugin_data_dirs(self.home), [])
        out = self._status()
        self.assertEqual(out["plugin_data"]["source"], "unset")
        self.assertIsNone(out["plugin_data"]["path"])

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
        cases = [
            ("absolute", str(dest), self.workspace),
            ("relative from dry-run/", dest.name, dest.parent),
            ("dot from dest", ".", dest),
            ("dot-dot", str(dest / ".." / dest.name), self.workspace),
            ("copy elsewhere", str(elsewhere), self.workspace),
        ]
        import spool  # noqa: PLC0415

        def _check_case(label: str, dest_arg: str, cwd: Path) -> None:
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

        for label, dest_arg, cwd in cases:
            _check_case(label, dest_arg, cwd)

        with self.subTest(case="symlinked parent"):
            if not hasattr(os, "symlink"):
                self.skipTest("symlinks unavailable")
            alias = self.root / "alias"
            try:
                alias.symlink_to(dest.parent)
            except OSError as exc:
                if os.name != "nt" or getattr(exc, "winerror", None) != 1314:
                    raise
                self.skipTest(f"symlink privilege unavailable: {exc}")
            _check_case("symlinked parent", str(alias / dest.name), self.workspace)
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
        proc_direct = self._cli("drain", "--once", "--dest-dir", str(dest), "--json", extra_env=live_env)
        self.assertEqual(proc_direct.returncode, 0, f"direct: {proc_direct.stdout}{proc_direct.stderr}")
        self.assertTrue(json.loads(proc_direct.stdout)["dry_run"], "direct")
        with self.subTest(case="symlinked parent"):
            if not hasattr(os, "symlink"):
                self.skipTest("symlinks unavailable")
            alias = self.root / "alias"
            try:
                alias.symlink_to(dest.parent)
            except OSError as exc:
                if os.name != "nt" or getattr(exc, "winerror", None) != 1314:
                    raise
                self.skipTest(f"symlink privilege unavailable: {exc}")
            proc_sym = self._cli(
                "drain", "--once", "--dest-dir", str(alias / dest.name), "--json", extra_env=live_env
            )
            self.assertEqual(proc_sym.returncode, 0, f"symlinked parent: {proc_sym.stdout}{proc_sym.stderr}")
            self.assertTrue(json.loads(proc_sym.stdout)["dry_run"], "symlinked parent")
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
        if os.name == "posix":
            self._host_dir("app-a")
            self._host_dir("app\x1b[31mevil")
            proc = self._cli("flush")
            self.assertEqual(proc.returncode, 1)
            self.assertIn("will not guess", proc.stderr)
            self.assertNotIn("\x1b", proc.stderr)
            return

        # Windows forbids raw ESC control characters in directory names; test
        # the exact error formatter + main() path via _discover_plugin_data_dirs.
        import bqaa_agy  # noqa: PLC0415

        cand_a = self._host_dir("app-a")
        cand_evil = self.home / ".gemini" / "app\x1b[31mevil" / "plugin_data" / _PLUGIN_NAME
        err_buf = io.StringIO()
        with mock.patch.dict(os.environ, self._env(), clear=True):
            with mock.patch.object(
                bqaa_agy, "_discover_plugin_data_dirs", return_value=[cand_a, cand_evil]
            ):
                with contextlib.redirect_stderr(err_buf):
                    rc = bqaa_agy.main(["--workspace", str(self.workspace), "flush"])
        self.assertEqual(rc, 1)
        self.assertIn("will not guess", err_buf.getvalue())
        self.assertNotIn("\x1b", err_buf.getvalue())

    def test_symlinked_gemini_root_is_not_scanned(self) -> None:
        if not hasattr(os, "symlink"):
            self.skipTest("symlinks unavailable")
        real_root = self.root / "real-gemini"
        candidate = real_root / "app" / "plugin_data" / _PLUGIN_NAME
        (candidate / "spool").mkdir(parents=True)
        try:
            (self.home / ".gemini").symlink_to(real_root)
        except OSError as exc:
            if os.name != "nt" or getattr(exc, "winerror", None) != 1314:
                raise
            self.skipTest(f"symlink privilege unavailable: {exc}")
        out = self._status()
        self.assertEqual(out["plugin_data"]["source"], "unset")

    def test_main_restores_preexisting_plugin_data(self) -> None:
        import bqaa_agy  # noqa: PLC0415

        original = str(self.root / "original")
        env = {"HOME": str(self.home), "TMPDIR": str(self.root / "tmp"), "PLUGIN_DATA": original}
        if os.name == "nt":
            env["USERPROFILE"] = str(self.home)
            env["TEMP"] = str(self.root / "tmp")
            env["TMP"] = str(self.root / "tmp")
        with mock.patch.dict(os.environ, env, clear=True):
            with contextlib.redirect_stdout(io.StringIO()):
                rc = bqaa_agy.main([
                    "--workspace", str(self.workspace),
                    "--plugin-data", str(self.root / "override"), "--json", "status",
                ])
            self.assertEqual(rc, 0)
            self.assertEqual(os.environ["PLUGIN_DATA"], original)

    # ------------------------------------------ real hook entrypoint parity

    def _run_hook(self, host: Path, plugin_root: Path = _PLUGIN_ROOT) -> None:
        """Runs one tool event through hook_entrypoint.py as the host would.

        The host runs hooks in the plugin's install directory, with PLUGIN_DATA
        set. Dry-run keeps the hook's background drainer from sending anything.
        """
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
        hook_env = self._env({"PLUGIN_DATA": str(host), "BQAA_DRY_RUN": "true"})
        proc = subprocess.run(
            [sys.executable, "./scripts/hook_entrypoint.py", "PostToolUse"],
            cwd=str(plugin_root), input=json.dumps(payload), text=True,
            capture_output=True, env=hook_env, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_cli_sees_rows_written_by_real_hook_entrypoint(self) -> None:
        """Seeds the spool through hook_entrypoint.py (as the host would run it)."""
        self._enable(in_process=False)
        host = self._host_dir("app-data")
        self._run_hook(host)

        # Ground truth from the filesystem, independent of CLI path resolution.
        hook_dirs = {p.parent for p in host.glob("spool/dry-run/dest-*/*.json")}
        self.assertEqual(len(hook_dirs), 1, f"hook spool files: {hook_dirs}")
        hook_dest = hook_dirs.pop()
        hook_rows = sum(
            len(json.loads(p.read_text(encoding="utf-8")).get("rows", []))
            for p in hook_dest.glob("*.json")
        )
        self.assertGreater(hook_rows, 0)

        # Operator view from a plain shell: no PLUGIN_DATA (real subprocess E2E).
        out = self._status(extra_env={"BQAA_DRY_RUN": "true"}, in_process=False)
        self.assertEqual(out["plugin_data"]["source"], "discovered")
        self.assertEqual(out["spool"]["dest_dir"], str(hook_dest))
        self.assertEqual(out["spool"]["pending_rows"], hook_rows)

    def test_relative_dirs_leave_hook_and_cli_on_the_same_spool(self) -> None:
        """A hook writes nothing in its own directory, and status finds its rows."""
        self._enable()
        host = self._host_dir("app-data")
        path = self._global_config()
        cfg = json.loads(path.read_text(encoding="utf-8"))
        cfg.setdefault("defaults", {}).update(
            {"spool_dir": "./rel-spool", "state_dir": "./rel-state"}
        )
        path.write_text(json.dumps(cfg), encoding="utf-8")
        install = self.root / "install"
        shutil.copytree(
            _SCRIPTS_DIR, install / "scripts", ignore=shutil.ignore_patterns("__pycache__")
        )
        self._run_hook(host, install)

        self.assertEqual([p.name for p in install.iterdir()], ["scripts"])
        self.assertTrue((host / "state").is_dir())
        out = self._status(extra_env={"BQAA_DRY_RUN": "true"})
        self.assertGreater(out["spool"]["pending_rows"], 0)
        self.assertTrue(out["spool"]["dest_dir"].startswith(str(host / "spool")))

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

        if drainer.fcntl is None:
            self.skipTest("requires POSIX fcntl file locking")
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
        self.assertEqual(rc, 1)
        payload = json.loads(out_buf.getvalue())
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["outcome"], "locked")
        self.assertEqual(payload["rows_sent"], 0)
        self.assertEqual(payload["pending_remaining"], 10)
        self.assertEqual(read_calls, [])
        self.assertEqual(self.server.inserted_rows, [])
        persisted = spool.read_drain_status(dest)
        self.assertIsNotNone(persisted)
        self.assertEqual(persisted["outcome"], "locked")
        self.assertEqual(persisted["pending_remaining"], 10)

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
        with self.subTest("symlink_decoys"):
            if not hasattr(os, "symlink"):
                self.skipTest("symlinks unavailable")
            for i in range(4):
                try:
                    (dest / f"z-sym-{i}.json").symlink_to(dest / "env-0000.json")
                except OSError as exc:
                    if os.name != "nt" or getattr(exc, "winerror", None) != 1314:
                        raise
                    self.skipTest(f"symlink privilege unavailable: {exc}")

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
                self.assertFalse(payload["ok"])
                self.assertEqual(payload["outcome"], "timeout")
                self.assertEqual(payload["last_error"], "dry_run_scan_timeout")
                self.assertEqual(payload["rows_sent"], 0)
                self.assertEqual(payload["pending_remaining"], exp_pending)
                self.assertFalse(payload["pending_count_complete"])
                self.assertTrue(payload["scan_timed_out"])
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
                self.assertFalse(persisted["pending_count_complete"])
                self.assertTrue(persisted["scan_timed_out"])

        # Direct drainer.main() exit-code contract: non-zero on timeout/error/locked,
        # zero on ok/idle. --routed, as ensure_drainer passes it, skips the
        # endpoint check, which reads the global config of this process's HOME.
        for outcome_val, expected_rc in (
            ("timeout", 1),
            ("error", 1),
            ("locked", 1),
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
                        drainer.main(["--dest-dir", str(dest), "--once", "--routed"]),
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

    def test_dry_run_scan_timeout_on_first_marked_file_records_partial_count_flags(
        self,
    ) -> None:
        import bqaa_agy  # noqa: PLC0415
        import drainer  # noqa: PLC0415
        import spool  # noqa: PLC0415

        self.server = LoopbackBQServer()
        self._enable()
        dest = self.root / "dry_run_3_files_timeout_first_read"
        dest.mkdir(mode=0o700)
        for i in range(3):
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
                    "rows": [{"event_id": f"dry-mark-{i}"}],
                },
                filename=f"dry-mark-{i:04d}.json",
            )

        real_read = spool.read_envelope
        fake_now = [100.0]

        def _timeout_during_first_read(path: Path) -> dict[str, Any]:
            # Deadline (100.1) is crossed during the 1st marked-file read so
            # files 2 and 3 are never inspected.
            fake_now[0] += 0.15
            return real_read(path)

        with mock.patch.dict(os.environ, self._env(), clear=True):
            with mock.patch.object(
                spool, "read_envelope", side_effect=_timeout_during_first_read
            ):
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
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["outcome"], "timeout")
        self.assertEqual(payload["last_error"], "dry_run_scan_timeout")
        self.assertTrue(payload["dry_run"])
        self.assertEqual(payload["pending_remaining"], 1)
        self.assertEqual(payload["pending_files"], 1)
        self.assertFalse(payload["pending_count_complete"])
        self.assertTrue(payload["scan_timed_out"])
        self.assertEqual(self.server.inserted_rows, [])

        persisted = spool.read_drain_status(dest)
        self.assertIsNotNone(persisted)
        self.assertEqual(persisted["outcome"], "timeout")
        self.assertEqual(persisted["pending_remaining"], 1)
        self.assertFalse(persisted["pending_count_complete"])
        self.assertTrue(persisted["scan_timed_out"])

    def test_mid_drain_dry_run_message_and_unreadable_status_and_dry_skip_fail_closed(
        self,
    ) -> None:
        import bqaa_agy  # noqa: PLC0415
        import drainer  # noqa: PLC0415
        import spool  # noqa: PLC0415

        self.server = LoopbackBQServer()
        self._enable()

        # (a) Mid-drain dry-run marker discovered after sending rows must NOT
        # claim the entire network drain was skipped.
        dest_mid = self.root / "mid_drain_dry_run_dest"
        dest_mid.mkdir(mode=0o700)
        spool.write_envelope_atomic(
            dest_mid,
            {
                "version": 1,
                "destination": {
                    "project": "demo-gcp",
                    "dataset": "agent_analytics",
                    "table": "agent_events",
                },
                "rows": [{"event_id": "live-row-before-dry"}],
            },
            filename="001-live.json",
        )
        spool.write_envelope_atomic(
            dest_mid,
            {
                "version": 1,
                "destination": {
                    "project": "demo-gcp",
                    "dataset": "agent_analytics",
                    "table": "agent_events",
                },
                "rows": [{"event_id": "mid-dry-row"}],
            },
            filename="002-arriving-dry.json",
        )
        real_read = spool.read_envelope
        read_seen = [0]

        def _mark_second_file_dry_after_preflight(path: Path) -> dict[str, Any]:
            doc = real_read(path)
            if path.name == "002-arriving-dry.json":
                read_seen[0] += 1
                if read_seen[0] >= 2:
                    doc = dict(doc)
                    doc["dry_run"] = True
            return doc

        with mock.patch.dict(os.environ, self._env(), clear=True):
            with mock.patch.object(
                spool, "read_envelope", side_effect=_mark_second_file_dry_after_preflight
            ):
                with contextlib.redirect_stdout(io.StringIO()) as out_mid:
                    rc_mid = bqaa_agy.main([
                        "--workspace", str(self.workspace),
                        "drain", "--once", "--dest-dir", str(dest_mid), "--json",
                    ])
        self.assertEqual(rc_mid, 0, out_mid.getvalue())
        mid_payload = json.loads(out_mid.getvalue())
        self.assertTrue(mid_payload["ok"])
        self.assertTrue(mid_payload["dry_run"])
        self.assertEqual(mid_payload["rows_sent"], 1)
        self.assertEqual(mid_payload["pending_remaining"], 1)
        self.assertIn("after sending rows", mid_payload["message"])
        self.assertNotIn("skipped network drain", mid_payload["message"])

        # (b) Unreadable queue dir in _cmd_status and path-based dry-run skip
        # returns a structured JSON error + rc=1 instead of an unhandled traceback.
        if os.name == "posix" and getattr(os, "geteuid", lambda: 0)() != 0:
            host = self._host_dir("app-unreadable-status")
            self._spool_rows_into(host)
            st_dest = Path(self._status(extra_env={"PLUGIN_DATA": str(host)})["spool"]["dest_dir"])
            dry_dest = st_dest.parent / "dry-run" / st_dest.name
            dry_dest.mkdir(parents=True, mode=0o700)
            os.chmod(st_dest, 0o300)
            os.chmod(dry_dest, 0o300)
            try:
                env_unreadable = self._env(extra_env={"PLUGIN_DATA": str(host)})
                st_args = bqaa_agy.build_parser().parse_args([
                    "--workspace", str(self.workspace), "status", "--json",
                ])
                with mock.patch.dict(os.environ, env_unreadable, clear=True):
                    with contextlib.redirect_stdout(io.StringIO()) as st_buf:
                        rc_st = bqaa_agy._cmd_status(st_args)
                self.assertEqual(rc_st, 1)
                st_payload = json.loads(st_buf.getvalue())
                self.assertFalse(st_payload["ok"])
                self.assertIn("spool_stats_error", st_payload["error"])

                dr_args = bqaa_agy.build_parser().parse_args([
                    "--workspace", str(self.workspace),
                    "drain", "--once", "--dest-dir", str(dry_dest), "--json",
                ])
                with mock.patch.dict(os.environ, env_unreadable, clear=True):
                    with contextlib.redirect_stdout(io.StringIO()) as dr_buf:
                        rc_dr = bqaa_agy._cmd_drain(dr_args)
                self.assertEqual(rc_dr, 1)
                dr_payload = json.loads(dr_buf.getvalue())
                self.assertFalse(dr_payload["ok"])
                self.assertTrue(dr_payload["dry_run"])
                self.assertIn("queue_dir_unreadable", dr_payload["error"])
            finally:
                os.chmod(st_dest, 0o700)
                os.chmod(dry_dest, 0o700)

    def test_drain_locked_status_never_clobbers_holder_terminal_status(self) -> None:
        if os.name != "posix":
            self.skipTest("POSIX flock semantics")

        import drainer  # noqa: PLC0415
        import spool  # noqa: PLC0415
        import threading  # noqa: PLC0415

        dest = self.root / "locked_clobber_guard_dest"
        dest.mkdir(mode=0o700)
        (dest / "001-pending.json").write_text(
            json.dumps({
                "version": 1,
                "destination": {
                    "project": "demo-gcp",
                    "dataset": "agent_analytics",
                    "table": "agent_events",
                },
                "rows": [{"event_id": "e-1"}],
            }),
            encoding="utf-8",
        )

        # (a) Interleaving where Holder A persists terminal outcome='ok' and
        # releases .drainer.lock after Drainer B's initial acquire_dest_lock
        # failed but before B enters _persist_drain_status. B must NOT clobber
        # A's terminal status with outcome='locked'.
        b_lost_lock = threading.Event()
        a_finished = threading.Event()
        real_list_pending = spool.list_pending_files
        b_result: list[dict[str, Any]] = []
        b_errors: list[BaseException] = []

        def _pause_b_before_persist(path: Path) -> list[Path]:
            res = real_list_pending(path)
            if path == dest:
                b_lost_lock.set()
                a_finished.wait(timeout=5.0)
            return res

        def _run_b() -> None:
            try:
                b_result.append(
                    drainer.drain_destination(
                        dest, once=True, deadline_s=0.05
                    )
                )
            except BaseException as exc:  # noqa: BLE001
                b_errors.append(exc)

        with drainer.acquire_dest_lock(dest, wait_s=0.0) as holder_a_ok:
            self.assertTrue(holder_a_ok)
            with mock.patch.object(
                spool, "list_pending_files", side_effect=_pause_b_before_persist
            ):
                t_b = threading.Thread(target=_run_b)
                t_b.start()
                self.assertTrue(b_lost_lock.wait(timeout=3.0))
            # Holder A writes terminal status while still holding .drainer.lock,
            # then exits the `with` block to release .drainer.lock.
            drainer._persist_drain_status(
                dest,
                {
                    "outcome": "ok",
                    "rows_sent": 5,
                    "rows_dead_lettered": 0,
                    "files_drained": 1,
                    "files_retried": 0,
                    "pending_remaining": 0,
                    "pending_count_complete": True,
                    "scan_timed_out": False,
                    "last_error": None,
                },
            )
        # .drainer.lock is now released; unblock B to run its persist step.
        a_finished.set()
        t_b.join(timeout=5.0)
        self.assertEqual(b_errors, [])
        self.assertEqual(len(b_result), 1)
        self.assertEqual(b_result[0]["outcome"], "locked")

        persisted = spool.read_drain_status(dest)
        self.assertIsNotNone(persisted)
        self.assertEqual(persisted["outcome"], "ok")
        self.assertEqual(persisted["rows_sent"], 5)

        # (b) Overlap while Holder A holds .drainer.lock and B holds
        # .drain_status.lock: B's non-blocking probe sees .drainer.lock held,
        # writes 'locked' and releases .drain_status.lock without deadlock;
        # Holder A then immediately writes its terminal status 'ok' (rows=7).
        b_writing_status = threading.Event()
        allow_b_finish_write = threading.Event()
        real_write_status = spool.write_drain_status
        a_done_err: list[BaseException] = []
        b_wrote: list[bool] = []

        def _staged_write_status(d: Path, rec: Mapping[str, Any]) -> None:
            if d == dest and rec.get("outcome") == "locked":
                b_writing_status.set()
                allow_b_finish_write.wait(timeout=5.0)
            real_write_status(d, rec)

        def _holder_a_thread() -> None:
            try:
                drainer._persist_drain_status(
                    dest,
                    {
                        "outcome": "ok",
                        "rows_sent": 7,
                        "rows_dead_lettered": 0,
                        "files_drained": 1,
                        "files_retried": 0,
                        "pending_remaining": 0,
                        "pending_count_complete": True,
                        "scan_timed_out": False,
                        "last_error": None,
                    },
                )
            except BaseException as exc:  # noqa: BLE001
                a_done_err.append(exc)

        with drainer.acquire_dest_lock(dest, wait_s=0.0) as held2:
            self.assertTrue(held2)
            with mock.patch.object(
                spool, "write_drain_status", side_effect=_staged_write_status
            ):
                t_b2 = threading.Thread(
                    target=lambda: b_wrote.append(
                        drainer._persist_drain_status(
                            dest,
                            {
                                "outcome": "locked",
                                "rows_sent": 0,
                                "rows_dead_lettered": 0,
                                "files_drained": 0,
                                "files_retried": 0,
                                "pending_remaining": 1,
                                "pending_count_complete": True,
                                "scan_timed_out": False,
                                "last_error": None,
                            },
                            require_dest_lock_held=True,
                        )
                    )
                )
                t_b2.start()
                self.assertTrue(b_writing_status.wait(timeout=3.0))
                t_a2 = threading.Thread(target=_holder_a_thread)
                t_a2.start()
                allow_b_finish_write.set()
                t_b2.join(timeout=5.0)
                t_a2.join(timeout=5.0)
        self.assertEqual(a_done_err, [])
        self.assertEqual(b_wrote, [True])
        final_st = spool.read_drain_status(dest)
        self.assertIsNotNone(final_st)
        self.assertEqual(final_st["outcome"], "ok")
        self.assertEqual(final_st["rows_sent"], 7)

        # (c) Hand-over-hand unlock window: right after Holder A's terminal
        # _persist_drain_status returns inside drain_destination — BEFORE the
        # outer `with acquire_dest_lock(...)` exits — .drainer.lock must
        # ALREADY be released so a concurrent Lock-Loser B probing during that
        # window sees dest_free=True and never clobbers A's terminal status.
        handover_dest = self.root / "handover_clobber_dest"
        handover_dest.mkdir(mode=0o700)
        (handover_dest / "001-pending.json").write_text(
            json.dumps({
                "version": 1,
                "destination": {
                    "project": "demo-gcp",
                    "dataset": "agent_analytics",
                    "table": "agent_events",
                },
                "rows": [{"event_id": "evt-handover-1"}],
            }),
            encoding="utf-8",
        )
        real_persist = drainer._persist_drain_status
        probe_locked_after_persist: list[bool] = []
        probe_b_wrote: list[bool] = []
        probe_had_release_cb: list[bool] = []
        probe_status_lock_held_at_dest_unlock: list[bool] = []

        def _intercept_holder_persist(
            target_dir: Path,
            st: Mapping[str, Any],
            *,
            require_dest_lock_held: bool = False,
            dest_lock_release: Any = None,
            **extra_kwargs: Any,
        ) -> bool:
            wrapped_release = dest_lock_release
            if (
                target_dir == handover_dest
                and not require_dest_lock_held
                and callable(dest_lock_release)
            ):
                def _observing_release() -> None:
                    # Hand-over-hand invariant: .drain_status.lock MUST still
                    # be held at the exact instant .drainer.lock is released.
                    with drainer._acquire_status_lock(
                        handover_dest, wait_s=0.0
                    ) as status_free:
                        probe_status_lock_held_at_dest_unlock.append(
                            not status_free
                        )
                    dest_lock_release()

                wrapped_release = _observing_release
            ok = real_persist(
                target_dir,
                st,
                require_dest_lock_held=require_dest_lock_held,
                dest_lock_release=wrapped_release,
                **extra_kwargs,
            )
            if target_dir == handover_dest and not require_dest_lock_held:
                probe_had_release_cb.append(callable(dest_lock_release))
                probe_locked_after_persist.append(
                    drainer.is_drainer_locked(handover_dest)
                )
                probe_b_wrote.append(
                    real_persist(
                        handover_dest,
                        {
                            "outcome": "locked",
                            "rows_sent": 0,
                            "rows_dead_lettered": 0,
                            "files_drained": 0,
                            "files_retried": 0,
                            "pending_remaining": 1,
                            "pending_count_complete": True,
                            "scan_timed_out": False,
                            "last_error": None,
                        },
                        require_dest_lock_held=True,
                    )
                )
            return ok

        class _OkClient:
            def insert_rows(
                self,
                project: str,
                dataset: str,
                table: str,
                rows: list[dict[str, Any]],
                *,
                auto_create_table: bool = True,
                partition_expiration_days: int | None = None,
            ) -> Any:
                del project, dataset, table, rows, auto_create_table, partition_expiration_days
                return types.SimpleNamespace(kind="ok")

        with mock.patch.object(
            drainer, "_persist_drain_status", side_effect=_intercept_holder_persist
        ):
            ho_stats = drainer.drain_destination(
                handover_dest,
                types.SimpleNamespace(
                    gcp_project="demo-gcp",
                    dataset="agent_analytics",
                    table="agent_events",
                    location="US",
                    auto_create_table=True,
                    batch_size=200,
                    max_batch_bytes=3 * 1024 * 1024,
                    max_retry_age_s=3600,
                ),
                once=True,
                deadline_s=5.0,
                client=_OkClient(),
            )
        self.assertEqual(ho_stats["outcome"], "ok")
        self.assertEqual(probe_had_release_cb, [True])
        self.assertEqual(probe_status_lock_held_at_dest_unlock, [True])
        self.assertEqual(probe_locked_after_persist, [False])
        self.assertEqual(probe_b_wrote, [False])
        ho_persisted = spool.read_drain_status(handover_dest)
        self.assertIsNotNone(ho_persisted)
        self.assertEqual(ho_persisted["outcome"], "ok")
        self.assertEqual(ho_persisted["rows_sent"], 1)

        # (d) Holder handoff protection: Holder A writes terminal 'ok' with
        # lease_A and releases .drainer.lock, then Holder C immediately acquires
        # .drainer.lock (lease_C != lease_A) before stale Loser B (which lost to
        # lease_A) tries to persist 'locked'. Loser B must skip writing.
        handoff_dest = self.root / "lease_handoff_dest"
        handoff_dest.mkdir(mode=0o700)
        with drainer.acquire_dest_lock(handoff_dest, wait_s=0.0) as lease_a:
            self.assertTrue(lease_a)
            with drainer.acquire_dest_lock(handoff_dest, wait_s=0.0) as loser_b:
                self.assertFalse(loser_b)
                observed_a = loser_b.holder_lease_id
            self.assertTrue(observed_a)
            self.assertEqual(observed_a, lease_a.holder_lease_id)
            drainer._persist_drain_status(
                handoff_dest,
                {
                    "outcome": "ok",
                    "rows_sent": 9,
                    "rows_dead_lettered": 0,
                    "files_drained": 1,
                    "files_retried": 0,
                    "pending_remaining": 0,
                    "pending_count_complete": True,
                    "scan_timed_out": False,
                    "last_error": None,
                },
                lease_id=lease_a.holder_lease_id,
            )
        # Holder C acquires lock right after A releases it.
        with drainer.acquire_dest_lock(handoff_dest, wait_s=0.0) as lease_c:
            self.assertTrue(lease_c)
            self.assertNotEqual(lease_c.holder_lease_id, observed_a)
            wrote_stale = drainer._persist_drain_status(
                handoff_dest,
                {
                    "outcome": "locked",
                    "rows_sent": 0,
                    "rows_dead_lettered": 0,
                    "files_drained": 0,
                    "files_retried": 0,
                    "pending_remaining": 1,
                    "pending_count_complete": True,
                    "scan_timed_out": False,
                    "last_error": None,
                },
                require_dest_lock_held=True,
                expected_lease_id=observed_a,
            )
            self.assertFalse(wrote_stale)
        final_ho = spool.read_drain_status(handoff_dest)
        self.assertIsNotNone(final_ho)
        self.assertEqual(final_ho["outcome"], "ok")
        self.assertEqual(final_ho["rows_sent"], 9)
        self.assertEqual(final_ho["lease_id"], observed_a)
        self.assertGreaterEqual(final_ho["status_seq"], 1)

        # (e) Terminal status lock wait is capped by the caller's deadline
        # budget rather than blocking for the full 5s _HOLDER_STATUS_LOCK_WAIT_S
        # (verified deterministically via the exact wait_s passed to
        # _acquire_status_lock).
        cap_dest = self.root / "status_wait_cap_dest"
        cap_dest.mkdir(mode=0o700)
        recorded_waits: list[float] = []

        @contextlib.contextmanager
        def _fake_unacquired_status_lock(
            d: Path, *, wait_s: float = 0.5
        ) -> Any:
            recorded_waits.append(wait_s)
            yield False

        fixed_now = 1000.0
        with mock.patch.object(drainer.time, "monotonic", return_value=fixed_now):
            with mock.patch.object(
                drainer,
                "_acquire_status_lock",
                side_effect=_fake_unacquired_status_lock,
            ):
                # Remaining 0.12s < 0.5s holder floor -> initial wait uses 0.5s
                # floor and follow-up uses 1.0s cap (both << 5.0s default).
                wrote_cap = drainer._persist_drain_status(
                    cap_dest,
                    {
                        "outcome": "timeout",
                        "rows_sent": 0,
                        "rows_dead_lettered": 0,
                        "files_drained": 0,
                        "files_retried": 0,
                        "pending_remaining": 1,
                        "pending_count_complete": True,
                        "scan_timed_out": False,
                        "last_error": "drain_timeout",
                    },
                    lease_id="lease-cap-test",
                    deadline=fixed_now + 0.12,
                )
        self.assertTrue(wrote_cap)
        self.assertEqual(len(recorded_waits), 2)
        self.assertAlmostEqual(
            recorded_waits[0],
            2.0 * drainer._LOCKED_STATUS_LOCK_WAIT_S,
            places=6,
        )
        self.assertAlmostEqual(
            recorded_waits[1],
            4.0 * drainer._LOCKED_STATUS_LOCK_WAIT_S,
            places=6,
        )
        self.assertLess(recorded_waits[0], drainer._HOLDER_STATUS_LOCK_WAIT_S)
        self.assertLess(recorded_waits[1], drainer._HOLDER_STATUS_LOCK_WAIT_S)
        cap_rec = spool.read_drain_status(cap_dest)
        self.assertIsNotNone(cap_rec)
        self.assertEqual(cap_rec["outcome"], "timeout")

        # Remaining 1.25s between floor (0.5s) and base (5.0s) caps directly at 1.25s;
        # lock-loser with remaining 0.05s caps strictly at 0.05s with no floor.
        recorded_waits.clear()
        with mock.patch.object(drainer.time, "monotonic", return_value=fixed_now):
            with mock.patch.object(
                drainer,
                "_acquire_status_lock",
                side_effect=_fake_unacquired_status_lock,
            ):
                drainer._persist_drain_status(
                    cap_dest,
                    {
                        "outcome": "timeout",
                        "rows_sent": 0,
                        "rows_dead_lettered": 0,
                        "files_drained": 0,
                        "files_retried": 0,
                        "pending_remaining": 1,
                        "pending_count_complete": True,
                        "scan_timed_out": False,
                        "last_error": "drain_timeout",
                    },
                    lease_id="lease-cap-mid",
                    deadline=fixed_now + 1.25,
                )
                loser_cap = drainer._persist_drain_status(
                    cap_dest,
                    {
                        "outcome": "locked",
                        "rows_sent": 0,
                        "rows_dead_lettered": 0,
                        "files_drained": 0,
                        "files_retried": 0,
                        "pending_remaining": 1,
                        "pending_count_complete": True,
                        "scan_timed_out": False,
                        "last_error": None,
                    },
                    require_dest_lock_held=True,
                    deadline=fixed_now + 0.05,
                )
        self.assertFalse(loser_cap)
        self.assertEqual(len(recorded_waits), 3)
        self.assertAlmostEqual(recorded_waits[0], 1.25, places=6)
        self.assertAlmostEqual(recorded_waits[1], 1.25, places=6)
        self.assertAlmostEqual(recorded_waits[2], 0.05, places=6)

        # Verify early-return terminal paths (dry_run detection) also release
        # .drainer.lock hand-over-hand before releasing .drain_status.lock.
        (handover_dest / "002-dryrun.json").write_text(
            json.dumps({
                "version": 1,
                "dry_run": True,
                "destination": {
                    "project": "demo-gcp",
                    "dataset": "agent_analytics",
                    "table": "agent_events",
                },
                "rows": [{"event_id": "evt-handover-dry"}],
            }),
            encoding="utf-8",
        )
        probe_had_release_cb.clear()
        probe_status_lock_held_at_dest_unlock.clear()
        probe_locked_after_persist.clear()
        probe_b_wrote.clear()
        with mock.patch.object(
            drainer, "_persist_drain_status", side_effect=_intercept_holder_persist
        ):
            dry_stats = drainer.drain_destination(
                handover_dest, once=True, deadline_s=5.0
            )
        self.assertEqual(dry_stats["outcome"], "dry_run")
        self.assertEqual(probe_had_release_cb, [True])
        self.assertEqual(probe_status_lock_held_at_dest_unlock, [True])
        self.assertEqual(probe_locked_after_persist, [False])
        self.assertEqual(probe_b_wrote, [False])
        dry_persisted = spool.read_drain_status(handover_dest)
        self.assertIsNotNone(dry_persisted)
        self.assertEqual(dry_persisted["outcome"], "dry_run")

        # (d) Holder A waits patiently (>0.25s) on .drain_status.lock and even
        # on hard timeout still writes its terminal status atomically rather
        # than silently dropping it and leaving a stale 'locked' status behind.
        status_lock_held = threading.Event()
        release_status_lock = threading.Event()
        status_lock_released = threading.Event()

        def _hold_status_lock_briefly() -> None:
            try:
                with drainer._acquire_status_lock(dest, wait_s=2.0) as got:
                    if got:
                        status_lock_held.set()
                        release_status_lock.wait(timeout=5.0)
            finally:
                status_lock_released.set()

        t_hold = threading.Thread(target=_hold_status_lock_briefly)
        t_hold.start()
        self.assertTrue(status_lock_held.wait(timeout=3.0))
        vclock = [0.0]

        def _virtual_status_sleep(seconds: float) -> None:
            vclock[0] += float(seconds)
            if vclock[0] >= 0.35 and not release_status_lock.is_set():
                release_status_lock.set()
                status_lock_released.wait(timeout=5.0)

        virtual_time = types.SimpleNamespace(
            monotonic=lambda: vclock[0], time=time.time, sleep=_virtual_status_sleep
        )
        lock_outcomes: list[bool] = []
        orig_acquire_status_lock = drainer._acquire_status_lock

        @contextlib.contextmanager
        def _spy_status_lock(*args: Any, **kwargs: Any):
            with orig_acquire_status_lock(*args, **kwargs) as got:
                lock_outcomes.append(bool(got))
                yield got

        try:
            with mock.patch.object(drainer, "time", virtual_time):
                with mock.patch.object(
                    drainer, "_acquire_status_lock", side_effect=_spy_status_lock
                ):
                    with drainer.acquire_dest_lock(dest, wait_s=0.0) as lease_wait:
                        self.assertTrue(lease_wait)
                        wrote_wait = drainer._persist_drain_status(
                            dest,
                            {
                                "outcome": "ok",
                                "rows_sent": 9,
                                "rows_dead_lettered": 0,
                                "files_drained": 1,
                                "files_retried": 0,
                                "pending_remaining": 0,
                                "pending_count_complete": True,
                                "scan_timed_out": False,
                                "last_error": None,
                            },
                            dest_lock_release=lease_wait.release,
                        )
                        self.assertTrue(wrote_wait)
                        self.assertTrue(lease_wait.released)
            self.assertEqual(lock_outcomes, [True])
            self.assertGreaterEqual(vclock[0], 0.35)
        finally:
            release_status_lock.set()
            t_hold.join(timeout=5.0)
        wait_st = spool.read_drain_status(dest)
        self.assertIsNotNone(wait_st)
        self.assertEqual(wait_st["outcome"], "ok")
        self.assertEqual(wait_st["rows_sent"], 9)

        # Even if .drain_status.lock stays contended past the holder's wait
        # budget, Holder A falls back to atomic write and releases .drainer.lock
        # while a lock-loser still skips on status-lock timeout.
        with drainer._acquire_status_lock(dest, wait_s=2.0) as pinned_status_lock:
            self.assertTrue(pinned_status_lock)
            with mock.patch.object(drainer, "_HOLDER_STATUS_LOCK_WAIT_S", 0.02):
                with mock.patch.object(drainer, "_LOCKED_STATUS_LOCK_WAIT_S", 0.02):
                    with drainer.acquire_dest_lock(dest, wait_s=0.0) as lease_to:
                        self.assertTrue(lease_to)
                        loser_wrote = drainer._persist_drain_status(
                            dest,
                            {
                                "outcome": "locked",
                                "rows_sent": 0,
                                "rows_dead_lettered": 0,
                                "files_drained": 0,
                                "files_retried": 0,
                                "pending_remaining": 1,
                                "pending_count_complete": True,
                                "scan_timed_out": False,
                                "last_error": None,
                            },
                            require_dest_lock_held=True,
                        )
                        self.assertFalse(loser_wrote)
                        holder_wrote = drainer._persist_drain_status(
                            dest,
                            {
                                "outcome": "ok",
                                "rows_sent": 11,
                                "rows_dead_lettered": 0,
                                "files_drained": 1,
                                "files_retried": 0,
                                "pending_remaining": 0,
                                "pending_count_complete": True,
                                "scan_timed_out": False,
                                "last_error": None,
                            },
                            dest_lock_release=lease_to.release,
                        )
                        self.assertTrue(holder_wrote)
                        self.assertTrue(lease_to.released)
                        self.assertFalse(drainer.is_drainer_locked(dest))
        to_st = spool.read_drain_status(dest)
        self.assertIsNotNone(to_st)
        self.assertEqual(to_st["outcome"], "ok")
        self.assertEqual(to_st["rows_sent"], 11)

    def test_foreground_drain_ok_vs_exit_code_contract(self) -> None:
        """Foreground drain exits 0 on completed passes (including partial,
        retry, and rejected) and 1 on error/timeout/locked, while JSON ok is
        True only on ok/idle/dry_run."""
        import bqaa_agy  # noqa: PLC0415
        import contextlib  # noqa: PLC0415
        import drainer  # noqa: PLC0415
        import io  # noqa: PLC0415

        dest = self.root / "drain_contract_dest"
        dest.mkdir(mode=0o700)
        matrix = (
            ("ok", True, 0),
            ("idle", True, 0),
            ("dry_run", True, 0),
            ("partial", False, 0),
            ("retry", False, 0),
            ("rejected", False, 0),
            ("locked", False, 1),
            ("timeout", False, 1),
            ("error", False, 1),
        )
        for outcome, exp_ok, exp_rc in matrix:
            with self.subTest(outcome=outcome):
                fake_res = {
                    "outcome": outcome,
                    "dest_dir": str(dest),
                    "rows_sent": 1 if outcome in ("ok", "partial") else 0,
                    "rows_dead_lettered": 1 if outcome in ("rejected", "partial") else 0,
                    "files_drained": 1 if outcome == "ok" else 0,
                    "files_retried": 1 if outcome in ("retry", "partial") else 0,
                    "pending_remaining": 1 if outcome in ("retry", "partial", "locked", "timeout") else 0,
                    "last_error": "err" if outcome in ("error", "timeout") else None,
                }
                if outcome == "dry_run":
                    fake_res["dry_run"] = True
                args = bqaa_agy.build_parser().parse_args([
                    "--workspace", str(self.workspace),
                    "drain", "--once", "--dest-dir", str(dest), "--json",
                ])
                with mock.patch.dict(os.environ, self._env(), clear=True):
                    with mock.patch.object(
                        drainer, "drain_destination", return_value=fake_res
                    ):
                        with contextlib.redirect_stdout(io.StringIO()) as buf:
                            rc = bqaa_agy._cmd_drain(args)
                self.assertEqual(rc, exp_rc)
                payload = json.loads(buf.getvalue())
                self.assertIs(payload["ok"], exp_ok)
                self.assertEqual(payload["outcome"], outcome)

    def test_holder_wait_floor_prevents_timeout_clobber_and_is_drainer_locked_readonly(
        self,
    ) -> None:
        """When deadline is already exhausted, the holder still passes the
        2 * _LOCKED_STATUS_LOCK_WAIT_S (0.5s) floor to _acquire_status_lock,
        recovers deterministically when a slow loser stalls past the floor and
        overwrites unlocked timeout with locked, aborts late loser writes
        before writing, preserves newer leases, and keeps is_drainer_locked
        strictly read-only on .drainer.lock."""
        if os.name != "posix":
            self.skipTest("POSIX flock semantics")

        import drainer  # noqa: PLC0415
        import spool  # noqa: PLC0415
        import threading  # noqa: PLC0415

        # 1a. Deterministic floor verification: exhausted deadline passes the
        # exact 2 * _LOCKED_STATUS_LOCK_WAIT_S (0.5s) wait_s to _acquire_status_lock.
        floor_dest = self.root / "exhausted_deadline_floor_dest"
        floor_dest.mkdir(mode=0o700)
        floor_waits: list[float] = []
        real_acquire_status = drainer._acquire_status_lock

        @contextlib.contextmanager
        def _record_acquire_status(d: Path, *, wait_s: float = 0.5) -> Any:
            if d == floor_dest:
                floor_waits.append(wait_s)
            with real_acquire_status(d, wait_s=wait_s) as got:
                yield got

        fixed_now = 2000.0
        with mock.patch.object(drainer.time, "monotonic", return_value=fixed_now):
            with mock.patch.object(
                drainer, "_acquire_status_lock", side_effect=_record_acquire_status
            ):
                with drainer.acquire_dest_lock(floor_dest, wait_s=0.0) as holder_lease:
                    self.assertTrue(holder_lease)
                    holder_id = holder_lease.holder_lease_id
                    wrote_floor = drainer._persist_drain_status(
                        floor_dest,
                        {
                            "outcome": "timeout",
                            "rows_sent": 0,
                            "rows_dead_lettered": 0,
                            "files_drained": 0,
                            "files_retried": 0,
                            "pending_remaining": 1,
                            "pending_count_complete": False,
                            "scan_timed_out": True,
                            "last_error": "drain_timeout",
                        },
                        dest_lock_release=holder_lease.release,
                        lease_id=holder_id,
                        deadline=fixed_now - 0.1,
                    )
        self.assertTrue(wrote_floor)
        self.assertEqual(len(floor_waits), 1)
        self.assertAlmostEqual(
            floor_waits[0],
            2.0 * drainer._LOCKED_STATUS_LOCK_WAIT_S,
            places=6,
        )
        floor_st = spool.read_drain_status(floor_dest)
        self.assertIsNotNone(floor_st)
        self.assertEqual(floor_st["outcome"], "timeout")
        self.assertEqual(floor_st["lease_id"], holder_id)

        # 1b. Event-synchronized stalled loser racing PAST the holder floor:
        # Loser builds rec (outcome="locked", status_seq=1) while holding
        # .drain_status.lock and stalls inside write_drain_status until AFTER
        # holder times out on initial .drain_status.lock, writes unlocked
        # timeout (status_seq=1), and releases .drainer.lock; loser then
        # overwrites timeout with locked (same status_seq=1). Holder's
        # follow-up lock/re-read check must detect the clobber, bump status_seq
        # strictly higher (>1), and restore outcome="timeout".
        race_dest = self.root / "stalled_loser_race_dest"
        race_dest.mkdir(mode=0o700)
        loser_entered_write = threading.Event()
        holder_wrote_unlocked = threading.Event()
        loser_seq_seen: list[int] = []
        loser_err: list[BaseException] = []
        real_write_status = spool.write_drain_status

        def _coordinated_write_status(d: Path, rec: Mapping[str, Any]) -> None:
            if d == race_dest and rec.get("outcome") == "locked":
                loser_seq_seen.append(int(rec.get("status_seq") or 0))
                loser_entered_write.set()
                # Wait until holder has performed its unlocked fallback write.
                self.assertTrue(holder_wrote_unlocked.wait(timeout=5.0))
                real_write_status(d, rec)
                return
            real_write_status(d, rec)
            if d == race_dest and rec.get("outcome") == "timeout":
                holder_wrote_unlocked.set()

        with drainer.acquire_dest_lock(race_dest, wait_s=0.0) as race_lease:
            self.assertTrue(race_lease)
            race_holder_id = race_lease.holder_lease_id

            def _stalled_loser_thread() -> None:
                try:
                    drainer._persist_drain_status(
                        race_dest,
                        {
                            "outcome": "locked",
                            "rows_sent": 0,
                            "rows_dead_lettered": 0,
                            "files_drained": 0,
                            "files_retried": 0,
                            "pending_remaining": 1,
                            "pending_count_complete": True,
                            "scan_timed_out": False,
                            "last_error": None,
                        },
                        require_dest_lock_held=True,
                        expected_lease_id=race_holder_id,
                    )
                except BaseException as exc:  # noqa: BLE001
                    loser_err.append(exc)

            with mock.patch.object(drainer, "_LOCKED_STATUS_LOCK_WAIT_S", 0.03):
                with mock.patch.object(
                    spool, "write_drain_status", side_effect=_coordinated_write_status
                ):
                    t_loser = threading.Thread(target=_stalled_loser_thread)
                    t_loser.start()
                    self.assertTrue(loser_entered_write.wait(timeout=3.0))
                    wrote_timeout = drainer._persist_drain_status(
                        race_dest,
                        {
                            "outcome": "timeout",
                            "rows_sent": 0,
                            "rows_dead_lettered": 0,
                            "files_drained": 0,
                            "files_retried": 0,
                            "pending_remaining": 1,
                            "pending_count_complete": False,
                            "scan_timed_out": True,
                            "last_error": "drain_timeout",
                        },
                        dest_lock_release=race_lease.release,
                        lease_id=race_holder_id,
                        deadline=time.monotonic() - 0.1,
                    )
                    t_loser.join(timeout=5.0)
        self.assertEqual(loser_err, [])
        self.assertTrue(wrote_timeout)
        self.assertEqual(len(loser_seq_seen), 1)
        final_st = spool.read_drain_status(race_dest)
        self.assertIsNotNone(final_st)
        self.assertEqual(final_st["outcome"], "timeout")
        self.assertEqual(final_st["lease_id"], race_holder_id)
        self.assertGreater(final_st["status_seq"], loser_seq_seen[0])

        # 1c. Loser-side re-check inside _build_record aborts if a terminal
        # record for the same lease appears between initial read and record build.
        recheck_dest = self.root / "loser_recheck_dest"
        recheck_dest.mkdir(mode=0o700)
        real_read_status = spool.read_drain_status
        read_calls = [0]

        with drainer.acquire_dest_lock(recheck_dest, wait_s=0.0) as recheck_lease:
            self.assertTrue(recheck_lease)
            recheck_id = recheck_lease.holder_lease_id

            def _inject_terminal_before_build(
                d: Path, *, raise_on_read_error: bool = False
            ) -> Any:
                if d == recheck_dest:
                    read_calls[0] += 1
                    if read_calls[0] == 2:
                        # Simulate holder writing unlocked timeout right before
                        # loser builds its record.
                        real_write_status(
                            recheck_dest,
                            {
                                "last_run_at": time.time(),
                                "status_seq": 1,
                                "outcome": "timeout",
                                "rows_sent": 0,
                                "rows_dead_lettered": 0,
                                "files_drained": 0,
                                "files_retried": 0,
                                "pending_remaining": 1,
                                "pending_count_complete": False,
                                "scan_timed_out": True,
                                "last_error": "drain_timeout",
                                "lease_id": recheck_id,
                            },
                        )
                return real_read_status(
                    d, raise_on_read_error=raise_on_read_error
                )

            with mock.patch.object(
                spool, "read_drain_status", side_effect=_inject_terminal_before_build
            ):
                loser_aborted = drainer._persist_drain_status(
                    recheck_dest,
                    {
                        "outcome": "locked",
                        "rows_sent": 0,
                        "rows_dead_lettered": 0,
                        "files_drained": 0,
                        "files_retried": 0,
                        "pending_remaining": 1,
                        "pending_count_complete": True,
                        "scan_timed_out": False,
                        "last_error": None,
                    },
                    require_dest_lock_held=True,
                    expected_lease_id=recheck_id,
                )
        self.assertFalse(loser_aborted)
        recheck_st = spool.read_drain_status(recheck_dest)
        self.assertIsNotNone(recheck_st)
        self.assertEqual(recheck_st["outcome"], "timeout")
        self.assertEqual(recheck_st["lease_id"], recheck_id)

        # 1d. Follow-up repair must NOT overwrite a newer lease's terminal record.
        newer_dest = self.root / "followup_newer_lease_dest"
        newer_dest.mkdir(mode=0o700)
        acquire_call_idx = [0]

        @contextlib.contextmanager
        def _miss_first_then_newer_lease(d: Path, *, wait_s: float = 0.5) -> Any:
            acquire_call_idx[0] += 1
            if acquire_call_idx[0] == 1:
                yield False
                return
            # Before follow-up inspects disk, a newer holder wrote outcome="ok".
            real_write_status(
                newer_dest,
                {
                    "last_run_at": time.time(),
                    "status_seq": 2,
                    "outcome": "ok",
                    "rows_sent": 7,
                    "rows_dead_lettered": 0,
                    "files_drained": 1,
                    "files_retried": 0,
                    "pending_remaining": 0,
                    "pending_count_complete": True,
                    "scan_timed_out": False,
                    "last_error": None,
                    "lease_id": "lease-newer-c",
                },
            )
            yield True

        with mock.patch.object(
            drainer, "_acquire_status_lock", side_effect=_miss_first_then_newer_lease
        ):
            wrote_old = drainer._persist_drain_status(
                newer_dest,
                {
                    "outcome": "timeout",
                    "rows_sent": 0,
                    "rows_dead_lettered": 0,
                    "files_drained": 0,
                    "files_retried": 0,
                    "pending_remaining": 1,
                    "pending_count_complete": False,
                    "scan_timed_out": True,
                    "last_error": "drain_timeout",
                },
                lease_id="lease-older-a",
                deadline=time.monotonic() - 0.1,
            )
        self.assertTrue(wrote_old)
        newer_st = spool.read_drain_status(newer_dest)
        self.assertIsNotNone(newer_st)
        self.assertEqual(newer_st["outcome"], "ok")
        self.assertEqual(newer_st["lease_id"], "lease-newer-c")
        self.assertEqual(newer_st["rows_sent"], 7)

        # 2. README documents quarantined .json and .inflight.json restore plus flush --all.
        readme_text = (Path(__file__).resolve().parent.parent / "README.md").read_text(
            encoding="utf-8"
        )
        readme_norm = " ".join(readme_text.split())
        self.assertIn("mv quarantined-outbox-<id>.json outbox-<id>.json", readme_norm)
        self.assertIn(
            "mv quarantined-outbox-<id>.inflight.json outbox-<id>.json",
            readme_norm,
        )
        self.assertIn("bqaa_agy.py flush --all", readme_norm)

        # 3. is_drainer_locked is strictly read-only on .drainer.lock.
        ro_fresh = self.root / "readonly_probe_fresh"
        ro_fresh.mkdir(mode=0o700)
        self.assertFalse(drainer.is_drainer_locked(ro_fresh))
        self.assertFalse(spool.lock_file(ro_fresh).exists())

        ro_existing = self.root / "readonly_probe_existing"
        ro_existing.mkdir(mode=0o700)
        lpath = spool.lock_file(ro_existing)
        lpath.write_text("sentinel-lease-unchanged", encoding="utf-8")
        fixed_ts = 1_700_000_000.0
        os.utime(lpath, (fixed_ts, fixed_ts))
        before_st = os.lstat(lpath)
        self.assertFalse(drainer.is_drainer_locked(ro_existing))
        after_st = os.lstat(lpath)
        self.assertEqual(lpath.read_text(encoding="utf-8"), "sentinel-lease-unchanged")
        self.assertEqual(after_st.st_mtime_ns, before_st.st_mtime_ns)

    def test_drain_non_dry_run_oserror_returns_structured_json_error(self) -> None:
        if os.name != "posix":
            self.skipTest("POSIX symlink and permission semantics")

        import bqaa_agy  # noqa: PLC0415

        self._enable()
        outside = self.root / "outside_drain_target"
        outside.mkdir(mode=0o700)
        sym_dest = self.root / "symlink_drain_dest"
        os.symlink(outside, sym_dest)

        ww_dest = self.root / "world_writable_drain_dest"
        ww_dest.mkdir(mode=0o700)
        os.chmod(ww_dest, 0o777)
        try:
            for label, bad_dest in (("symlink", sym_dest), ("world_writable", ww_dest)):
                with self.subTest(bad_dest=label):
                    args = bqaa_agy.build_parser().parse_args([
                        "--workspace", str(self.workspace),
                        "drain", "--once", "--dest-dir", str(bad_dest), "--json",
                    ])
                    with mock.patch.dict(os.environ, self._env(), clear=True):
                        with contextlib.redirect_stdout(io.StringIO()) as buf:
                            rc = bqaa_agy._cmd_drain(args)
                    self.assertEqual(rc, 1)
                    payload = json.loads(buf.getvalue())
                    self.assertEqual(payload["action"], "drain")
                    self.assertFalse(payload["ok"])
                    self.assertEqual(payload["outcome"], "error")
                    self.assertIn("drain_error", payload["error"])
        finally:
            os.chmod(ww_dest, 0o700)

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
        if os.name != "posix":
            self.skipTest("POSIX symlink .. traversal semantics")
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

        if not hasattr(os, "symlink"):
            self.skipTest("symlinks unavailable")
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
        try:
            (shell_dir / "active").symlink_to(live_current)
        except OSError as exc:
            if os.name != "nt" or getattr(exc, "winerror", None) != 1314:
                raise
            self.skipTest(f"symlink privilege unavailable: {exc}")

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
