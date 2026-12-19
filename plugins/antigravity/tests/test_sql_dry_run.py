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

"""Unit, stubbed-bq, and workflow security tests for ``sql_dry_run.py``."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import errno
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any, Sequence

_TESTS_DIR = Path(__file__).resolve().parent
_PLUGIN_ROOT = _TESTS_DIR.parent
_REPO_ROOT = _PLUGIN_ROOT.parent.parent
_SCRIPTS_DIR = _PLUGIN_ROOT / "scripts"
_SQL_DIR = _PLUGIN_ROOT / "sql"
_CLI_PATH = _SCRIPTS_DIR / "sql_dry_run.py"
_WORKFLOW_PATH = _REPO_ROOT / ".github" / "workflows" / "antigravity-sql-dry-run.yml"

if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import sql_dry_run  # noqa: E402


def _symlink_or_skip(
    test_case: unittest.TestCase,
    src: Path,
    dst: Path,
    *,
    target_is_directory: bool = False,
) -> None:
    if os.name != "nt":
        os.symlink(src, dst)
        return
    if not hasattr(os, "symlink"):
        test_case.skipTest("os.symlink unavailable on this Windows build")
    try:
        os.symlink(src, dst, target_is_directory=target_is_directory)
    except NotImplementedError as exc:
        test_case.skipTest(f"os.symlink unsupported on Windows: {exc}")
    except OSError as exc:
        if getattr(exc, "winerror", None) == 1314 or exc.errno in (
            errno.EPERM,
            errno.ENOSYS,
        ):
            test_case.skipTest(f"Unprivileged Windows symlink unavailable: {exc}")
        raise


def _completed(
    cmd: Sequence[str],
    *,
    returncode: int = 0,
    stdout: str = "",
    stderr: str = "",
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=list(cmd), returncode=returncode, stdout=stdout, stderr=stderr
    )


class TestValidation(unittest.TestCase):
    """Strict BigQuery identifier, location, and parameter validation."""

    def test_project_id_validation(self) -> None:
        self.assertEqual(sql_dry_run.validate_project_id("my-gcp-project"), "my-gcp-project")
        self.assertEqual(
            sql_dry_run.validate_project_id("example.com:my-proj-1"),
            "example.com:my-proj-1",
        )
        for bad in (
            "",
            "My-Project",
            "proj;rm -rf /",
            "proj\n",
            "-leading-hyphen",
            "trailing-hyphen-",
            "a" * 129,
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    sql_dry_run.validate_project_id(bad)

    def test_dataset_table_and_location_validation(self) -> None:
        self.assertEqual(sql_dry_run.validate_dataset_id("agent_analytics_2"), "agent_analytics_2")
        self.assertEqual(sql_dry_run.validate_table_id("agent-events_v2"), "agent-events_v2")
        self.assertEqual(sql_dry_run.validate_location("US"), "US")
        self.assertEqual(sql_dry_run.validate_location("us-central1"), "us-central1")
        for bad_ds in ("", "has-dash", "has.dot", "ds\n", "ds;DROP"):
            with self.subTest(bad_ds=bad_ds):
                with self.assertRaises(ValueError):
                    sql_dry_run.validate_dataset_id(bad_ds)
        for bad_tbl in ("", "-bad", "bad.tbl", "bad`tbl"):
            with self.subTest(bad_tbl=bad_tbl):
                with self.assertRaises(ValueError):
                    sql_dry_run.validate_table_id(bad_tbl)
        for bad_loc in ("", "U", "-us", "us-", "us--central1", "US;id", "US\n"):
            with self.subTest(bad_loc=bad_loc):
                with self.assertRaises(ValueError):
                    sql_dry_run.validate_location(bad_loc)

    def test_timestamp_and_trace_id_validation(self) -> None:
        self.assertEqual(
            sql_dry_run.validate_iso_timestamp("2026-12-01T00:00:00Z"),
            "2026-12-01T00:00:00Z",
        )
        self.assertEqual(
            sql_dry_run.validate_iso_timestamp("2026-12-01T05:30:00+05:30"),
            "2026-12-01T00:00:00Z",
        )
        for bad_ts in ("", "2026-12-01", "2026-12-01T00:00:00", "not-a-date", "2026-12-01T00:00:00Z "):
            with self.subTest(bad_ts=bad_ts):
                with self.assertRaises(ValueError):
                    sql_dry_run.validate_iso_timestamp(bad_ts)
        self.assertEqual(sql_dry_run.validate_trace_id("abc_123-DEF"), "abc_123-DEF")
        for bad_trace in ("", "has space", "bad;val", "a" * 129):
            with self.subTest(bad_trace=bad_trace):
                with self.assertRaises(ValueError):
                    sql_dry_run.validate_trace_id(bad_trace)


class TestDiscoveryAndLexing(unittest.TestCase):
    """SQL discovery order, symlink refusal, lexing, placeholders, and params."""

    def test_discovers_all_real_sql_files_in_dependency_order(self) -> None:
        assets = sql_dry_run.discover_sql_files(_SQL_DIR)
        rels = [a.rel_path for a in assets]
        expected_canonical = [item[0] for item in sql_dry_run.CANONICAL_SQL_ORDER]
        for path in expected_canonical:
            self.assertIn(path, rels)
        # Verify canonical relative order holds.
        positions = [rels.index(p) for p in expected_canonical]
        self.assertEqual(positions, sorted(positions))
        # Every *.sql file on disk under sql/ must be included.
        disk_sqls = sorted(
            p.relative_to(_SQL_DIR).as_posix() for p in _SQL_DIR.rglob("*.sql")
        )
        self.assertEqual(sorted(rels), disk_sqls)

    def test_extra_views_ordered_before_pricing_and_queries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "views").mkdir()
            (root / "agent_events_ddl.sql").write_text("SELECT 1;", encoding="utf-8")
            (root / "views" / "v_antigravity_events_dedup.sql").write_text("SELECT 1;", encoding="utf-8")
            (root / "views" / "v_antigravity_tool_health.sql").write_text("SELECT 1;", encoding="utf-8")
            (root / "views" / "v_antigravity_extra.sql").write_text("SELECT 1;", encoding="utf-8")
            (root / "model_pricing.sql").write_text("SELECT 1;", encoding="utf-8")
            (root / "z_extra_queries.sql").write_text("SELECT 1;", encoding="utf-8")
            rels = [a.rel_path for a in sql_dry_run.discover_sql_files(root)]
            self.assertEqual(
                rels,
                [
                    "agent_events_ddl.sql",
                    "views/v_antigravity_events_dedup.sql",
                    "views/v_antigravity_tool_health.sql",
                    "views/v_antigravity_extra.sql",
                    "model_pricing.sql",
                    "z_extra_queries.sql",
                ],
            )

    def test_rejects_symlinked_sql_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sql_dir = root / "sql"
            sql_dir.mkdir()
            outside = root / "outside.sql"
            outside.write_text("SELECT 1;", encoding="utf-8")
            _symlink_or_skip(self, outside, sql_dir / "linked.sql")
            with self.assertRaises(ValueError):
                sql_dry_run.discover_sql_files(sql_dir)

    def test_statement_splitter_handles_quotes_comments_and_semicolons(self) -> None:
        sample = """
        -- Header with ; and {IGNORED} and @ignored
        # Hash comment with ; too
        /* Block comment
           with ; semicolon */
        SELECT 'semi;colon', "double;quote", '''triple;single''', \"\"\"triple;double\"\"\",
               'escaped''quote;here' AS col1
        FROM `proj.ds.tbl`;
        SELECT 2;
        -- trailing comment only
        """
        stmts = sql_dry_run.split_sql_statements(sample)
        self.assertEqual(len(stmts), 2)
        self.assertIn("escaped''quote;here", stmts[0])
        self.assertEqual(stmts[1], "SELECT 2")

    def test_statement_splitter_rejects_unterminated_literals_and_comments(self) -> None:
        with self.assertRaises(ValueError):
            sql_dry_run.split_sql_statements("SELECT /* unclosed comment")
        with self.assertRaises(ValueError):
            sql_dry_run.split_sql_statements("SELECT 'unclosed string")
        with self.assertRaises(ValueError):
            sql_dry_run.split_sql_statements("SELECT '''unclosed triple")

    def test_render_statement_split_datasets_and_placeholder_guard(self) -> None:
        raw_stmt = sql_dry_run.render_sql_statement(
            "SELECT * FROM `{PROJECT}.{DATASET}.{TABLE}`;",
            project="proj-a",
            raw_dataset="raw_ds",
            dataset="rep_ds",
            table="agent_events",
            uses_raw_as_dataset=True,
        )
        self.assertIn("`proj-a.raw_ds.agent_events`", raw_stmt)

        rep_stmt = sql_dry_run.render_sql_statement(
            "CREATE VIEW `{PROJECT}.{DATASET}.v_x` AS SELECT * FROM `{PROJECT}.{RAW_DATASET}.v_dedup`",
            project="proj-a",
            raw_dataset="raw_ds",
            dataset="rep_ds",
            table="agent_events",
            uses_raw_as_dataset=False,
        )
        self.assertIn("`proj-a.rep_ds.v_x`", rep_stmt)
        self.assertIn("`proj-a.raw_ds.v_dedup`", rep_stmt)

        # Unknown placeholder in executable SQL fails; inside string literal passes.
        with self.assertRaises(ValueError):
            sql_dry_run.render_sql_statement(
                "SELECT * FROM `{PROJECT}.{UNKNOWN_DS}.tbl`",
                project="proj-a",
                raw_dataset="raw_ds",
                dataset="rep_ds",
                table="agent_events",
                uses_raw_as_dataset=False,
            )
        ok_str = sql_dry_run.render_sql_statement(
            "SELECT '{NOT_A_PLACEHOLDER}' AS msg FROM `{PROJECT}.{DATASET}.tbl`",
            project="proj-a",
            raw_dataset="raw_ds",
            dataset="rep_ds",
            table="agent_events",
            uses_raw_as_dataset=False,
        )
        self.assertIn("'{NOT_A_PLACEHOLDER}'", ok_str)

    def test_parameter_detection_and_unknown_parameter_rejection(self) -> None:
        sql = """
        -- @ignored_comment
        SELECT '@ignored_string', email FROM `p.d.t`
        WHERE ts >= @start AND ts < @end AND trace_id = @trace_id
        """
        self.assertEqual(
            sql_dry_run.detect_query_parameters(sql),
            ("end", "start", "trace_id"),
        )
        with self.assertRaises(ValueError):
            sql_dry_run.build_parameter_flags(
                ("start", "unexpected_param"),
                start_ts="2026-12-01T00:00:00Z",
                end_ts="2026-12-02T00:00:00Z",
                trace_id="t1",
            )


class TestOfflineAndCli(unittest.TestCase):
    """Offline CLI execution, step summary, argument guards, and zero __pycache__."""

    def test_offline_cli_validates_all_real_sql_and_writes_step_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            summary_path = Path(tmp) / "summary.md"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(_CLI_PATH),
                    "--project",
                    "demo-project",
                    "--dataset",
                    "rep_ds",
                    "--raw-dataset",
                    "raw_ds",
                    "--table",
                    "agent_events",
                    "--location",
                    "US",
                    "--offline",
                    "--json",
                    "--step-summary",
                    str(summary_path),
                ],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["mode"], "offline")
            self.assertGreaterEqual(payload["files_checked"], 9)
            self.assertGreaterEqual(payload["statements_checked"], 23)
            self.assertEqual(payload["statements_failed"], 0)
            self.assertEqual(payload["statements_total"], payload["statements_checked"])

            summary = summary_path.read_text(encoding="utf-8")
            self.assertIn("Antigravity SQL Dry-Run Validation — PASS", summary)
            self.assertIn("`agent_events_ddl.sql`", summary)
            self.assertIn("`value_queries.sql`", summary)

            # Confirm running with -B never left __pycache__ inside scripts/.
            self.assertEqual(list(_SCRIPTS_DIR.rglob("__pycache__")), [])

    def test_cli_rejects_conflicting_or_invalid_arguments(self) -> None:
        bad_invocations = [
            ["--project", "demo-proj", "--offline", "--bootstrap-ephemeral"],
            ["--project", "demo-proj", "--split-datasets"],
            ["--project", "demo-proj", "--offline", "--timeout", "0"],
            ["--project", "demo-proj", "--offline", "--timeout", "nan"],
            ["--project", "BAD PROJECT", "--offline"],
            [
                "--project",
                "demo-proj",
                "--offline",
                "--start",
                "2026-12-10T00:00:00Z",
                "--end",
                "2026-12-01T00:00:00Z",
            ],
        ]
        for argv in bad_invocations:
            with self.subTest(argv=argv):
                proc = subprocess.run(
                    [sys.executable, "-B", str(_CLI_PATH), *argv],
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assertNotIn("Traceback", proc.stderr)


class TestLiveBqExecution(unittest.TestCase):
    """Stubbed bq runner tests for read-only dry-run, bootstrap, and teardown."""

    def test_readonly_dry_run_command_shape_and_bytes_sum(self) -> None:
        calls: list[tuple[list[str], str | None]] = []

        def fake_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            calls.append((list(cmd), input_text))
            return _completed(
                cmd,
                returncode=0,
                stdout=json.dumps({
                    "statistics": {
                        "totalBytesProcessed": "1024",
                        "query": {"statementType": "SELECT"},
                    }
                }),
            )

        report = sql_dry_run.run_validation(
            sql_dir=_SQL_DIR,
            project="my-gcp-project",
            raw_dataset="raw_ds",
            dataset="rep_ds",
            table="agent_events",
            location="US",
            start_ts="2026-11-20T00:00:00Z",
            end_ts="2026-12-18T00:00:00Z",
            trace_id="0123456789abcdef0123456789abcdef",
            offline=False,
            bootstrap_ephemeral=False,
            split_datasets=False,
            bq_bin="/fake/bq",
            runner=fake_runner,
        )
        self.assertTrue(report["ok"])
        self.assertEqual(report["mode"], "dry-run-readonly")
        self.assertEqual(report["ephemeral_datasets_created"], [])
        self.assertEqual(len(calls), report["statements_total"])
        self.assertEqual(report["total_bytes_processed"], 1024 * len(calls))

        for cmd, sql_in in calls:
            self.assertEqual(cmd[0], "/fake/bq")
            self.assertIn("--project_id=my-gcp-project", cmd)
            self.assertIn("--location=US", cmd)
            self.assertIn("query", cmd)
            self.assertIn("--use_legacy_sql=false", cmd)
            self.assertIn("--nouse_cache", cmd)
            self.assertIn("--dry_run", cmd)
            self.assertNotIn("mk", cmd)
            self.assertNotIn("rm", cmd)
            self.assertIsNotNone(sql_in)

        # Verify query 6 of sample_queries.sql receives @trace_id parameter flag.
        trace_cmds = [
            c for c, _ in calls if any(a.startswith("--parameter=trace_id:STRING:") for a in c)
        ]
        self.assertEqual(len(trace_cmds), 1)
        self.assertIn("--parameter=start:TIMESTAMP:2026-11-20T00:00:00Z", trace_cmds[0])
        self.assertIn("--parameter=end:TIMESTAMP:2026-12-18T00:00:00Z", trace_cmds[0])

    def test_bootstrap_ephemeral_split_datasets_and_reverse_teardown(self) -> None:
        calls: list[tuple[list[str], str | None]] = []

        def fake_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            calls.append((list(cmd), input_text))
            if "query" in cmd and "--dry_run" in cmd:
                return _completed(
                    cmd,
                    returncode=0,
                    stdout=json.dumps({"statistics": {"totalBytesProcessed": "0"}}),
                )
            return _completed(cmd, returncode=0, stdout="{}")

        report = sql_dry_run.run_validation(
            sql_dir=_SQL_DIR,
            project="my-gcp-project",
            raw_dataset="ignored_raw",
            dataset="ignored_rep",
            table="agent_events",
            location="us-central1",
            start_ts="2026-11-20T00:00:00Z",
            end_ts="2026-12-18T00:00:00Z",
            trace_id="00000000000000000000000000000000",
            offline=False,
            bootstrap_ephemeral=True,
            split_datasets=True,
            bq_bin="/fake/bq",
            runner=fake_runner,
        )
        self.assertTrue(report["ok"])
        self.assertEqual(report["mode"], "bootstrap-ephemeral")
        self.assertTrue(report["raw_dataset"].endswith("_raw"))
        self.assertTrue(report["dataset"].endswith("_reporting"))
        self.assertEqual(
            report["ephemeral_datasets_created"],
            [report["raw_dataset"], report["dataset"]],
        )
        # Deleted in reverse order: reporting dataset first, then raw dataset.
        self.assertEqual(
            report["ephemeral_datasets_deleted"],
            [report["dataset"], report["raw_dataset"]],
        )
        self.assertEqual(report["teardown_errors"], [])

        mk_calls = [c for c, _ in calls if "mk" in c]
        rm_calls = [c for c, _ in calls if "rm" in c]
        self.assertEqual(len(mk_calls), 2)
        self.assertEqual(len(rm_calls), 2)
        for mk in mk_calls:
            self.assertIn("--default_table_expiration=3600", mk)
            self.assertIn("--location=us-central1", mk)

        # Analytical query files (sample_queries.sql, value_queries.sql) are NEVER executed live.
        live_exec_sqls = [
            sql_in for c, sql_in in calls if "query" in c and "--dry_run" not in c
        ]
        # Only DDL (2) + 5 views + pricing (3) = 10 bootstrap statements executed live.
        self.assertEqual(len(live_exec_sqls), 10)
        for sql_in in live_exec_sqls:
            self.assertNotIn("@start", sql_in or "")

    def test_ephemeral_teardown_runs_on_mid_run_failure_and_timeout(self) -> None:
        calls: list[list[str]] = []

        def failing_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            calls.append(list(cmd))
            if "query" in cmd and "--dry_run" in cmd and input_text and "v_antigravity_events_dedup" in input_text:
                return _completed(cmd, returncode=1, stderr="Syntax error: simulated failure")
            return _completed(cmd, returncode=0, stdout='{"statistics":{"totalBytesProcessed":"0"}}')

        report = sql_dry_run.run_validation(
            sql_dir=_SQL_DIR,
            project="my-gcp-project",
            raw_dataset="unused",
            dataset="unused",
            table="agent_events",
            location="US",
            start_ts="2026-11-20T00:00:00Z",
            end_ts="2026-12-18T00:00:00Z",
            trace_id="00000000000000000000000000000000",
            offline=False,
            bootstrap_ephemeral=True,
            split_datasets=False,
            bq_bin="/fake/bq",
            runner=failing_runner,
        )
        self.assertFalse(report["ok"])
        self.assertEqual(report["statements_failed"], 1)
        self.assertEqual(len(report["ephemeral_datasets_created"]), 1)
        self.assertEqual(
            report["ephemeral_datasets_deleted"],
            report["ephemeral_datasets_created"],
        )
        self.assertTrue(any("rm" in c for c in calls))

        # Also verify timeout during query triggers teardown.
        timeout_calls: list[list[str]] = []

        def timeout_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            timeout_calls.append(list(cmd))
            if "query" in cmd:
                raise subprocess.TimeoutExpired(cmd=list(cmd), timeout=timeout)
            return _completed(cmd, returncode=0)

        t_report = sql_dry_run.run_validation(
            sql_dir=_SQL_DIR,
            project="my-gcp-project",
            raw_dataset="unused",
            dataset="unused",
            table="agent_events",
            location="US",
            start_ts="2026-11-20T00:00:00Z",
            end_ts="2026-12-18T00:00:00Z",
            trace_id="00000000000000000000000000000000",
            offline=False,
            bootstrap_ephemeral=True,
            split_datasets=False,
            bq_bin="/fake/bq",
            timeout_s=5.0,
            runner=timeout_runner,
        )
        self.assertFalse(t_report["ok"])
        self.assertEqual(
            t_report["ephemeral_datasets_deleted"],
            t_report["ephemeral_datasets_created"],
        )
        self.assertTrue(any("rm" in c for c in timeout_calls))

    def test_teardown_failure_marks_report_not_ok(self) -> None:
        def rm_fail_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            if "rm" in cmd:
                return _completed(cmd, returncode=1, stderr="Permission denied deleting dataset")
            return _completed(cmd, returncode=0, stdout='{"statistics":{"totalBytesProcessed":"0"}}')

        report = sql_dry_run.run_validation(
            sql_dir=_SQL_DIR,
            project="my-gcp-project",
            raw_dataset="unused",
            dataset="unused",
            table="agent_events",
            location="US",
            start_ts="2026-11-20T00:00:00Z",
            end_ts="2026-12-18T00:00:00Z",
            trace_id="00000000000000000000000000000000",
            offline=False,
            bootstrap_ephemeral=True,
            split_datasets=False,
            bq_bin="/fake/bq",
            runner=rm_fail_runner,
        )
        self.assertFalse(report["ok"])
        self.assertEqual(len(report["teardown_errors"]), 1)
        self.assertIn("Permission denied", report["teardown_errors"][0])


class TestSqlDryRunWorkflow(unittest.TestCase):
    """Static security and convention guards for antigravity-sql-dry-run.yml."""

    def test_workflow_exists_and_meets_security_invariants(self) -> None:
        self.assertTrue(_WORKFLOW_PATH.is_file(), f"Missing {_WORKFLOW_PATH}")
        text = _WORKFLOW_PATH.read_text(encoding="utf-8")
        lines = text.splitlines()

        # 1. Apache-2.0 header in first 25 lines.
        header = "\n".join(lines[:25])
        self.assertIn("Copyright", header)
        self.assertIn("Licensed under the Apache License, Version 2.0", header)

        # 2. Manual workflow_dispatch only (never runs uncredentialed on PR/push).
        self.assertIn("workflow_dispatch:", text)
        self.assertNotRegex(text, r"(?m)^\s{2}(?:push|pull_request)\s*:")

        # 3. Least-privilege permissions and safe concurrency.
        self.assertIn("permissions: {}", text)
        self.assertIn("id-token: write", text)
        self.assertIn("cancel-in-progress: false", text)

        # 4. Every `uses:` action must be pinned to a full 40-char commit SHA.
        uses_matches = re.findall(r"(?m)^\s*-?\s*uses:\s*([^\s#]+)", text)
        self.assertGreaterEqual(len(uses_matches), 4)
        sha_re = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}\Z")
        for ref in uses_matches:
            self.assertRegex(ref, sha_re, f"Action must be pinned to a 40-char SHA: {ref}")

        # 5. Checkout disables persisted credentials; setup-gcloud runs BEFORE auth.
        self.assertIn("persist-credentials: false", text)
        gcloud_idx = text.index("google-github-actions/setup-gcloud@")
        auth_idx = text.index("google-github-actions/auth@")
        self.assertLess(
            gcloud_idx,
            auth_idx,
            "setup-gcloud must run BEFORE google-github-actions/auth so downloads never run with WIF creds on disk",
        )

        # 6. No direct `${{ inputs.* }}` or `${{ github.event.inputs.* }}` inside run: blocks.
        in_run = False
        run_indent = 0
        for lineno, line in enumerate(lines, start=1):
            stripped = line.lstrip()
            indent = len(line) - len(stripped)
            if in_run and stripped and indent <= run_indent:
                in_run = False
            if re.match(r"^-?\s*run:\s*\|", stripped):
                in_run = True
                run_indent = indent
                continue
            if in_run:
                self.assertNotRegex(
                    line,
                    r"\$\{\{\s*(?:inputs|github\.event\.inputs)\.",
                    f"Line {lineno} interpolates workflow input directly into shell run: block",
                )


if __name__ == "__main__":
    unittest.main()
