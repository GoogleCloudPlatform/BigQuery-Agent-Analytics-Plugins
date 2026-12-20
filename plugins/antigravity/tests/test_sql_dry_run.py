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

import contextlib
import errno
import io
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any, Sequence
from unittest import mock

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
        self.assertEqual(sql_dry_run.validate_project_id("my--gcp-project"), "my--gcp-project")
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

    def test_timestamp_fractional_seconds_and_trace_id_validation(self) -> None:
        self.assertEqual(
            sql_dry_run.validate_iso_timestamp("2026-12-01T00:00:00Z"),
            "2026-12-01T00:00:00Z",
        )
        self.assertEqual(
            sql_dry_run.validate_iso_timestamp("2026-12-01T05:30:00+05:30"),
            "2026-12-01T00:00:00Z",
        )
        # Preserve sub-second fractional precision (Python 3.9+ safe for 1..6 digits).
        self.assertEqual(
            sql_dry_run.validate_iso_timestamp("2026-12-01T00:00:00.1Z"),
            "2026-12-01T00:00:00.100000Z",
        )
        self.assertEqual(
            sql_dry_run.validate_iso_timestamp("2026-12-01T00:00:00.100Z"),
            "2026-12-01T00:00:00.100000Z",
        )
        self.assertEqual(
            sql_dry_run.validate_iso_timestamp("2026-12-01T00:00:00.900Z"),
            "2026-12-01T00:00:00.900000Z",
        )
        # Sub-second interval within the same second must succeed; reversed must fail.
        subsec_ok = sql_dry_run.run_validation(
            sql_dir=_SQL_DIR,
            project="demo-proj",
            raw_dataset="ds",
            dataset="ds",
            table="agent_events",
            location="US",
            start_ts="2026-12-01T00:00:00.100Z",
            end_ts="2026-12-01T00:00:00.900Z",
            trace_id="t1",
            offline=True,
            bootstrap_ephemeral=False,
            split_datasets=False,
        )
        self.assertTrue(subsec_ok["ok"])
        self.assertEqual(subsec_ok["start"], "2026-12-01T00:00:00.100000Z")
        self.assertEqual(subsec_ok["end"], "2026-12-01T00:00:00.900000Z")

        with self.assertRaises(ValueError):
            sql_dry_run.run_validation(
                sql_dir=_SQL_DIR,
                project="demo-proj",
                raw_dataset="ds",
                dataset="ds",
                table="agent_events",
                location="US",
                start_ts="2026-12-01T00:00:00.900Z",
                end_ts="2026-12-01T00:00:00.100Z",
                trace_id="t1",
                offline=True,
                bootstrap_ephemeral=False,
                split_datasets=False,
            )

        for bad_ts in (
            "",
            "2026-12-01",
            "2026-12-01T00:00:00",
            "not-a-date",
            "2026-12-01T00:00:00Z ",
            "2026-12-01T00:00:00.1234567Z",
        ):
            with self.subTest(bad_ts=bad_ts):
                with self.assertRaises(ValueError):
                    sql_dry_run.validate_iso_timestamp(bad_ts)
        self.assertEqual(sql_dry_run.validate_trace_id("abc_123-DEF"), "abc_123-DEF")
        for bad_trace in ("", "has space", "bad;val", "a" * 129):
            with self.subTest(bad_trace=bad_trace):
                with self.assertRaises(ValueError):
                    sql_dry_run.validate_trace_id(bad_trace)


class TestDiscoveryAndLexing(unittest.TestCase):
    """SQL discovery order, traversal errors, symlink refusal, lexing, placeholders, and params."""

    def test_discovers_all_real_sql_files_in_dependency_order(self) -> None:
        assets = sql_dry_run.discover_sql_files(_SQL_DIR)
        rels = [a.rel_path for a in assets]
        expected_canonical = [item[0] for item in sql_dry_run.CANONICAL_SQL_ORDER]
        for path in expected_canonical:
            self.assertIn(path, rels)
        positions = [rels.index(p) for p in expected_canonical]
        self.assertEqual(positions, sorted(positions))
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

    def test_os_walk_traversal_error_raises_instead_of_partial_success(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "agent_events_ddl.sql").write_text("SELECT 1;", encoding="utf-8")

            def fake_walk(top: Any, followlinks: bool = False, onerror: Any = None):
                if onerror is not None:
                    onerror(PermissionError(errno.EACCES, "Permission denied", str(root / "views")))
                yield str(top), [], ["agent_events_ddl.sql"]

            with mock.patch.object(os, "walk", side_effect=fake_walk):
                with self.assertRaises(PermissionError):
                    sql_dry_run.discover_sql_files(root)

    def test_statement_splitter_handles_quotes_escapes_comments_and_semicolons(self) -> None:
        sample = (
            "-- Header with ; and {IGNORED} and @ignored\n"
            "# Hash comment with ; too\n"
            "/* Block comment\n"
            "   with ; semicolon */\n"
            "SELECT 'semi;colon', 'a\\';b', \"double;quote\", '''it's; ok''',\n"
            "       \"\"\"triple;double\"\"\", 'escaped''quote;here' AS col1\n"
            "FROM `proj.ds.tbl`;\n"
            "SELECT 2;\n"
            "-- trailing comment only\n"
        )
        stmts = sql_dry_run.split_sql_statements(sample)
        self.assertEqual(len(stmts), 2)
        self.assertIn("'a\\';b'", stmts[0])
        self.assertIn("'''it's; ok'''", stmts[0])
        self.assertIn("escaped''quote;here", stmts[0])
        self.assertEqual(stmts[1], "SELECT 2")

    def test_statement_splitter_rejects_unterminated_literals_and_comments(self) -> None:
        with self.assertRaises(ValueError):
            sql_dry_run.split_sql_statements("SELECT /* unclosed comment")
        with self.assertRaises(ValueError):
            sql_dry_run.split_sql_statements("SELECT 'unclosed string")
        with self.assertRaises(ValueError):
            sql_dry_run.split_sql_statements("SELECT '''unclosed triple")

    def test_render_statement_split_datasets_and_backtick_placeholder_guard(self) -> None:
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

        # Regression: consecutive hyphens (`--`), `#`, or `/*` inside backtick
        # identifiers must NOT be lexed as SQL comments that blind placeholder checks.
        for tricky_proj in ("my--gcp-project", "a--b--c"):
            with self.subTest(tricky_proj=tricky_proj):
                with self.assertRaises(ValueError):
                    sql_dry_run.render_sql_statement(
                        "SELECT * FROM `{PROJECT}.{DATASET}.{TYPO}`",
                        project=tricky_proj,
                        raw_dataset="ds",
                        dataset="ds",
                        table="t",
                        uses_raw_as_dataset=True,
                    )
        with self.assertRaises(ValueError):
            sql_dry_run.render_sql_statement(
                "SELECT * FROM `my#proj.ds.{TYPO}`",
                project="proj-a",
                raw_dataset="ds",
                dataset="ds",
                table="t",
                uses_raw_as_dataset=True,
            )
        with self.assertRaises(ValueError):
            sql_dry_run.render_sql_statement(
                "SELECT * FROM `my/*proj.ds.{TYPO}`",
                project="proj-a",
                raw_dataset="ds",
                dataset="ds",
                table="t",
                uses_raw_as_dataset=True,
            )

        # Placeholder inside a string literal is allowed; inside backticks is rejected.
        ok_str = sql_dry_run.render_sql_statement(
            "SELECT '{NOT_A_PLACEHOLDER}' AS msg FROM `{PROJECT}.{DATASET}.tbl`",
            project="my--gcp-project",
            raw_dataset="raw_ds",
            dataset="rep_ds",
            table="agent_events",
            uses_raw_as_dataset=False,
        )
        self.assertIn("'{NOT_A_PLACEHOLDER}'", ok_str)

    def test_recipe_c_real_corpus_dataset_mapping(self) -> None:
        _, plan = sql_dry_run.load_and_render_plan(
            _SQL_DIR,
            project="proj-c",
            raw_dataset="raw_ds",
            dataset="rep_ds",
            table="agent_events",
            start_ts="2026-11-20T00:00:00Z",
            end_ts="2026-12-18T00:00:00Z",
            trace_id="00000000000000000000000000000000",
            bootstrap_ephemeral=False,
        )
        by_file: dict[str, list[str]] = {}
        for item in plan:
            by_file.setdefault(item.rel_path, []).append(item.sql)

        # Raw-dataset assets must target raw_ds and never rep_ds.
        for raw_file in (
            "agent_events_ddl.sql",
            "views/v_antigravity_events_dedup.sql",
            "sample_queries.sql",
        ):
            combined = "\n".join(by_file[raw_file])
            self.assertIn("`proj-c.raw_ds.", combined, raw_file)
            self.assertNotIn("`proj-c.rep_ds.", combined, raw_file)

        # Rollup views create in rep_ds and read v_antigravity_events_dedup from raw_ds.
        for rollup in (
            "views/v_antigravity_daily_usage_by_project.sql",
            "views/v_antigravity_daily_usage_by_model.sql",
            "views/v_antigravity_daily_usage_by_user.sql",
            "views/v_antigravity_tool_health.sql",
        ):
            combined = "\n".join(by_file[rollup])
            self.assertIn("CREATE OR REPLACE VIEW `proj-c.rep_ds.", combined, rollup)
            self.assertIn("`proj-c.raw_ds.v_antigravity_events_dedup`", combined, rollup)

        # Pricing creates table/view in rep_ds.
        pricing_sql = "\n".join(by_file["model_pricing.sql"])
        self.assertIn("`proj-c.rep_ds.antigravity_model_pricing`", pricing_sql)
        self.assertIn("`proj-c.rep_ds.v_antigravity_daily_estimated_cost`", pricing_sql)
        self.assertNotIn("`proj-c.raw_ds.", pricing_sql)

        # Value queries read both raw_ds (dedup view) and rep_ds (rollup/cost views).
        value_sql = "\n".join(by_file["value_queries.sql"])
        self.assertIn("`proj-c.raw_ds.v_antigravity_events_dedup`", value_sql)
        self.assertIn("`proj-c.rep_ds.v_antigravity_daily_estimated_cost`", value_sql)

    def test_parameter_detection_ignores_system_variables_and_rejects_unknown(self) -> None:
        sql = """
        -- @ignored_comment
        SELECT '@ignored_string', @@project_id, @@dataset_id, @@script.bytes_billed
        FROM `p.d.t`
        WHERE ts >= @start AND ts < @end AND trace_id = @trace_id
        """
        self.assertEqual(
            sql_dry_run.detect_query_parameters(sql),
            ("end", "start", "trace_id"),
        )
        self.assertEqual(
            sql_dry_run.detect_query_parameters("SELECT @@project_id, @@dataset_id"),
            (),
        )
        with self.assertRaises(ValueError):
            sql_dry_run.build_parameter_flags(
                ("start", "unexpected_param"),
                start_ts="2026-12-01T00:00:00Z",
                end_ts="2026-12-02T00:00:00Z",
                trace_id="t1",
            )


class TestBootstrapTargetGuard(unittest.TestCase):
    """Defense-in-depth checks preventing bootstrap mode from mutating persistent datasets."""

    def test_accepts_valid_ephemeral_targets_including_domain_project(self) -> None:
        cases = (
            "CREATE TABLE IF NOT EXISTS `my-proj.eph_ds.agent_events` (x INT64)",
            "ALTER TABLE `my-proj.eph_ds.agent_events` ADD COLUMN IF NOT EXISTS event_id STRING",
            "CREATE OR REPLACE VIEW `my-proj.eph_ds.v_test` AS SELECT 1",
            "MERGE `my-proj.eph_ds.antigravity_model_pricing` AS t USING (SELECT 1) s ON FALSE WHEN NOT MATCHED THEN INSERT (x) VALUES (1)",
            "CREATE OR REPLACE VIEW `my-proj`.`eph_ds`.`v_comp` AS SELECT 1",
            "CREATE OR REPLACE VIEW my-proj.eph_ds.v_unquoted AS SELECT 1",
        )
        for stmt in cases:
            with self.subTest(stmt=stmt):
                proj, ds, _ = sql_dry_run.validate_bootstrap_statement_target(
                    stmt, expected_project="my-proj", expected_dataset="eph_ds"
                )
                self.assertEqual((proj, ds), ("my-proj", "eph_ds"))

        proj, ds, obj = sql_dry_run.validate_bootstrap_statement_target(
            "CREATE OR REPLACE VIEW `example.com:my-proj.eph_ds.v_dom` AS SELECT 1",
            expected_project="example.com:my-proj",
            expected_dataset="eph_ds",
        )
        self.assertEqual((proj, ds, obj), ("example.com:my-proj", "eph_ds", "v_dom"))

    def test_rejects_prefilled_persistent_dataset_and_unsupported_ddl(self) -> None:
        bad_stmts = (
            # Pre-filled persistent dataset instead of ephemeral destination
            "CREATE OR REPLACE VIEW `my-proj.prod_analytics.v_live` AS SELECT 1",
            # Wrong project
            "CREATE OR REPLACE VIEW `other-proj.eph_ds.v_live` AS SELECT 1",
            # Unqualified target
            "CREATE OR REPLACE VIEW v_unqualified AS SELECT 1",
            "CREATE OR REPLACE VIEW `eph_ds.v_two_part` AS SELECT 1",
            # Unsupported / destructive statements
            "DROP TABLE `my-proj.eph_ds.agent_events`",
            "DELETE FROM `my-proj.eph_ds.agent_events` WHERE TRUE",
            "SELECT 1",
            "CREATE OR REPLACE VIEW `my-proj.eph_ds.v_dyn` AS SELECT 1; EXECUTE IMMEDIATE 'DROP TABLE x'",
        )
        for stmt in bad_stmts:
            with self.subTest(stmt=stmt):
                with self.assertRaises(ValueError):
                    sql_dry_run.validate_bootstrap_statement_target(
                        stmt, expected_project="my-proj", expected_dataset="eph_ds"
                    )

    def test_bootstrap_aborts_before_bq_mk_on_prefilled_view_file(self) -> None:
        calls: list[list[str]] = []

        def guard_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            calls.append(list(cmd))
            return _completed(cmd, returncode=0)

        with tempfile.TemporaryDirectory() as tmp:
            sql_dir = Path(tmp) / "sql"
            (sql_dir / "views").mkdir(parents=True)
            (sql_dir / "views" / "v_prefilled.sql").write_text(
                "CREATE OR REPLACE VIEW `my-gcp-project.prod_dataset.v_live` AS SELECT 1;\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx:
                sql_dry_run.run_validation(
                    sql_dir=sql_dir,
                    project="my-gcp-project",
                    raw_dataset="unused",
                    dataset="unused",
                    table="agent_events",
                    location="US",
                    start_ts="2026-11-20T00:00:00Z",
                    end_ts="2026-12-18T00:00:00Z",
                    trace_id="t1",
                    offline=False,
                    bootstrap_ephemeral=True,
                    split_datasets=False,
                    bq_bin="/fake/bq",
                    runner=guard_runner,
                )
            self.assertIn("prod_dataset", str(ctx.exception))
            # Zero BigQuery commands must have been invoked.
            self.assertEqual(calls, [])


class TestCompactErrorAndSummary(unittest.TestCase):
    """Dual-stream error formatting and partial-run Markdown summaries."""

    def test_compact_error_preserves_stdout_bq_error_when_stderr_has_warnings(self) -> None:
        proc = _completed(
            ["bq"],
            returncode=1,
            stdout="BigQuery error in query operation: Syntax error: Unexpected keyword",
            stderr="WARNING: Python 3.9 is deprecated and will not be supported.",
        )
        msg = sql_dry_run._compact_error(proc)
        self.assertIn("BigQuery error in query operation: Syntax error: Unexpected keyword", msg)
        self.assertIn("WARNING: Python 3.9 is deprecated", msg)
        # Real BigQuery error appears first so it is never truncated out.
        self.assertLess(msg.index("BigQuery error"), msg.index("WARNING:"))

        empty_msg = sql_dry_run._compact_error(_completed(["bq"], returncode=2))
        self.assertEqual(empty_msg, "bq exited with code 2")

    def test_markdown_summary_reports_passed_over_total_on_partial_abort(self) -> None:
        report = {
            "ok": False,
            "mode": "bootstrap-ephemeral",
            "project": "demo-proj",
            "raw_dataset": "eph_ds",
            "dataset": "eph_ds",
            "table": "agent_events",
            "files_checked": 9,
            "statements_total": 23,
            "statements_checked": 0,
            "statements_passed": 0,
            "statements_failed": 0,
            "bootstrap_error": "Failed to create ephemeral dataset eph_ds",
            "results": [],
        }
        md = sql_dry_run.format_markdown_summary(report)
        self.assertIn("Antigravity SQL Dry-Run Validation — FAIL", md)
        self.assertIn("`0/23` passed (`0` checked across `9` SQL files)", md)
        self.assertIn("Failed to create ephemeral dataset eph_ds", md)


class TestOfflineAndCli(unittest.TestCase):
    """Offline CLI execution, step summary safety, argument guards, and zero __pycache__."""

    def test_offline_cli_validates_all_real_sql_and_writes_step_summary(self) -> None:
        existing_pycache = set(_SCRIPTS_DIR.rglob("__pycache__"))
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

            # Confirm running with -B created no new __pycache__ directories.
            new_pycache = set(_SCRIPTS_DIR.rglob("__pycache__")) - existing_pycache
            self.assertEqual(new_pycache, set())

    def test_step_summary_empty_string_is_ignored_and_dir_error_is_handled_cleanly(self) -> None:
        for empty_val in ("", "   "):
            with self.subTest(empty_val=empty_val):
                proc = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(_CLI_PATH),
                        "--project",
                        "demo-proj",
                        "--offline",
                        "--json",
                        "--step-summary",
                        empty_val,
                    ],
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
                self.assertTrue(json.loads(proc.stdout)["ok"])
                self.assertNotIn("Traceback", proc.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(_CLI_PATH),
                    "--project",
                    "demo-proj",
                    "--offline",
                    "--json",
                    "--step-summary",
                    tmp,
                ],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            # Primary JSON output was emitted BEFORE failing on the directory path.
            self.assertTrue(json.loads(proc.stdout)["ok"])
            self.assertIn("failed writing --step-summary", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)

    def test_cli_rejects_conflicting_or_invalid_arguments(self) -> None:
        bad_invocations = [
            ["--project", "demo-proj", "--offline", "--bootstrap-ephemeral"],
            ["--project", "demo-proj", "--split-datasets"],
            ["--project", "demo-proj", "--offline", "--timeout", "0"],
            ["--project", "demo-proj", "--offline", "--timeout", "nan"],
            ["--project", "demo-proj", "--offline", "--max-duration", "0"],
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

        trace_cmds = [
            c for c, _ in calls if any(a.startswith("--parameter=trace_id:STRING:") for a in c)
        ]
        self.assertEqual(len(trace_cmds), 1)
        self.assertIn("--parameter=start:TIMESTAMP:2026-11-20T00:00:00Z", trace_cmds[0])
        self.assertIn("--parameter=end:TIMESTAMP:2026-12-18T00:00:00Z", trace_cmds[0])

    def test_readonly_failing_analytical_query_marks_not_ok_and_exits_one(self) -> None:
        # Regression guard: even when all statements are checked (all_checked=True),
        # a single failing read-only query MUST mark ok=False and return exit code 1.
        def one_fail_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            if input_text and "llm_latency_cte" in input_text:
                return _completed(
                    cmd,
                    returncode=1,
                    stdout="BigQuery error in query operation: Unrecognized name: elapsed_ms",
                    stderr="WARNING: deprecation notice",
                )
            return _completed(
                cmd,
                returncode=0,
                stdout='{"statistics":{"totalBytesProcessed":"0"}}',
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
            trace_id="00000000000000000000000000000000",
            offline=False,
            bootstrap_ephemeral=False,
            split_datasets=False,
            bq_bin="/fake/bq",
            runner=one_fail_runner,
        )
        self.assertFalse(report["ok"])
        self.assertEqual(report["statements_checked"], report["statements_total"])
        self.assertEqual(report["statements_failed"], 1)
        failed_rows = [r for r in report["results"] if not r["ok"]]
        self.assertEqual(len(failed_rows), 1)
        self.assertIn("Unrecognized name: elapsed_ms", failed_rows[0]["error"])

        # Also verify main() returns exit code 1 when a read-only dry-run fails.
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with mock.patch.object(sql_dry_run, "_default_runner", side_effect=one_fail_runner):
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc = sql_dry_run.main([
                    "--project",
                    "my-gcp-project",
                    "--dataset",
                    "rep_ds",
                    "--raw-dataset",
                    "raw_ds",
                    "--bq-bin",
                    "/fake/bq",
                    "--json",
                ])
        self.assertEqual(rc, 1)
        self.assertFalse(json.loads(out_buf.getvalue())["ok"])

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
            self.assertIn("--label=managed_by:bqaa_sql_dry_run", mk)
            self.assertIn("--location=us-central1", mk)

        # Verify exact bq rm flags and reverse deletion order (reporting BEFORE raw).
        for rm in rm_calls:
            self.assertIn("--recursive", rm)
            self.assertIn("--force", rm)
            self.assertIn("--dataset", rm)
        self.assertEqual(rm_calls[0][-1], f"my-gcp-project:{report['dataset']}")
        self.assertEqual(rm_calls[1][-1], f"my-gcp-project:{report['raw_dataset']}")

        # Analytical query files (sample_queries.sql, value_queries.sql) are NEVER executed live.
        live_exec_sqls = [
            sql_in for c, sql_in in calls if "query" in c and "--dry_run" not in c
        ]
        self.assertEqual(len(live_exec_sqls), 10)
        for sql_in in live_exec_sqls:
            self.assertNotIn("@start", sql_in or "")

    def test_bq_mk_failure_skips_rm_and_mk_timeout_attempts_rm(self) -> None:
        fail_calls: list[list[str]] = []

        def mk_fail_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            fail_calls.append(list(cmd))
            if "mk" in cmd:
                return _completed(cmd, returncode=1, stderr="Permission denied creating dataset")
            return _completed(cmd, returncode=0)

        fail_report = sql_dry_run.run_validation(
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
            runner=mk_fail_runner,
        )
        self.assertFalse(fail_report["ok"])
        self.assertIn("Failed to create ephemeral dataset", fail_report["bootstrap_error"])
        self.assertEqual(fail_report["ephemeral_datasets_created"], [])
        self.assertFalse(any("rm" in c for c in fail_calls))

        timeout_calls: list[list[str]] = []

        def mk_timeout_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            timeout_calls.append(list(cmd))
            if "mk" in cmd:
                raise subprocess.TimeoutExpired(cmd=list(cmd), timeout=timeout)
            return _completed(cmd, returncode=0)

        timeout_report = sql_dry_run.run_validation(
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
            runner=mk_timeout_runner,
        )
        self.assertFalse(timeout_report["ok"])
        self.assertIn("Timed out creating ephemeral dataset", timeout_report["bootstrap_error"])
        self.assertEqual(len(timeout_report["ephemeral_datasets_created"]), 1)
        self.assertEqual(
            timeout_report["ephemeral_datasets_deleted"],
            timeout_report["ephemeral_datasets_created"],
        )
        self.assertTrue(any("rm" in c for c in timeout_calls))

    def test_ephemeral_stops_on_first_query_timeout_and_runs_teardown(self) -> None:
        calls: list[list[str]] = []

        def query_timeout_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            calls.append(list(cmd))
            if "query" in cmd and "--dry_run" in cmd and input_text and "recent_event_id_deduped_cte" in input_text:
                raise subprocess.TimeoutExpired(cmd=list(cmd), timeout=timeout)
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
            timeout_s=5.0,
            runner=query_timeout_runner,
        )
        self.assertFalse(report["ok"])
        # Stopped immediately on the first analytical query timeout (11 checked, not all 23).
        self.assertEqual(report["statements_checked"], 11)
        self.assertEqual(report["statements_failed"], 1)
        self.assertEqual(
            report["ephemeral_datasets_deleted"],
            report["ephemeral_datasets_created"],
        )
        self.assertTrue(any("rm" in c for c in calls))

    def test_budget_exhaustion_stops_early_and_tears_down_ephemeral(self) -> None:
        calls: list[list[str]] = []
        clock = [1000.0]

        def fake_monotonic() -> float:
            return clock[0]

        def slow_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            calls.append(list(cmd))
            if "query" in cmd:
                # Advance past max_duration_s after first query call.
                clock[0] += 50.0
            return _completed(cmd, returncode=0, stdout='{"statistics":{"totalBytesProcessed":"0"}}')

        with mock.patch.object(sql_dry_run.time, "monotonic", side_effect=fake_monotonic):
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
                timeout_s=10.0,
                max_duration_s=20.0,
                runner=slow_runner,
            )
        self.assertFalse(report["ok"])
        self.assertIn("budget_error", report)
        self.assertLess(report["statements_checked"], report["statements_total"])
        self.assertEqual(
            report["ephemeral_datasets_deleted"],
            report["ephemeral_datasets_created"],
        )
        self.assertTrue(any("rm" in c for c in calls))

    def test_default_runner_uses_utf8_replace_and_devnull_when_no_input(self) -> None:
        with mock.patch.object(subprocess, "run", return_value=_completed(["bq"])) as run_mock:
            sql_dry_run._default_runner(["bq", "version"], input_text=None, timeout=15.0)
            _, kwargs = run_mock.call_args
            self.assertEqual(kwargs["encoding"], "utf-8")
            self.assertEqual(kwargs["errors"], "replace")
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
            self.assertNotIn("input", kwargs)

            sql_dry_run._default_runner(["bq", "query"], input_text="SELECT 1", timeout=15.0)
            _, kwargs2 = run_mock.call_args
            self.assertEqual(kwargs2["input"], "SELECT 1")
            self.assertNotIn("stdin", kwargs2)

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
        self.assertNotRegex(text, r"(?m)^\s{2}(?:push|pull_request|pull_request_target)\s*:")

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

        # 6. No direct `${{ inputs.* }}` or `${{ github.event.inputs.* }}` inside
        # single-line, literal (`|`, `|-`, `|+`), or folded (`>`, `>-`, `>+`) run: steps.
        input_expr_re = re.compile(r"\$\{\{\s*(?:inputs|github\.event\.inputs)\.")
        in_run_block = False
        run_indent = 0
        for lineno, line in enumerate(lines, start=1):
            stripped = line.lstrip()
            indent = len(line) - len(stripped)
            if in_run_block and stripped and indent <= run_indent:
                in_run_block = False
            run_match = re.match(r"^(?:-\s+)?run:\s*(.*)$", stripped)
            if run_match:
                rhs = run_match.group(1).strip()
                if re.match(r"^[|>][+-]?(?:\s+#.*)?$", rhs):
                    in_run_block = True
                    run_indent = indent
                else:
                    self.assertNotRegex(
                        rhs,
                        input_expr_re,
                        f"Line {lineno} interpolates workflow input directly into inline run: step",
                    )
                continue
            if in_run_block:
                self.assertNotRegex(
                    line,
                    input_expr_re,
                    f"Line {lineno} interpolates workflow input directly into shell run: block",
                )


if __name__ == "__main__":
    unittest.main()
