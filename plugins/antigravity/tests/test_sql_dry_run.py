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
import shlex
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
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


def _seed_minimal_canonical_sql(sql_dir: Path) -> None:
    """Seeds all 9 canonical Antigravity SQL files with minimal valid placeholder SQL."""
    (sql_dir / "views").mkdir(parents=True, exist_ok=True)
    templates: dict[str, str] = {
        "agent_events_ddl.sql": "CREATE TABLE IF NOT EXISTS `{PROJECT}.{DATASET}.{TABLE}` (x INT64);\n",
        "views/v_antigravity_events_dedup.sql": "CREATE OR REPLACE VIEW `{PROJECT}.{DATASET}.v_antigravity_events_dedup` AS SELECT 1;\n",
        "views/v_antigravity_daily_usage_by_project.sql": "CREATE OR REPLACE VIEW `{PROJECT}.{DATASET}.v_antigravity_daily_usage_by_project` AS SELECT 1;\n",
        "views/v_antigravity_daily_usage_by_model.sql": "CREATE OR REPLACE VIEW `{PROJECT}.{DATASET}.v_antigravity_daily_usage_by_model` AS SELECT 1;\n",
        "views/v_antigravity_daily_usage_by_user.sql": "CREATE OR REPLACE VIEW `{PROJECT}.{DATASET}.v_antigravity_daily_usage_by_user` AS SELECT 1;\n",
        "views/v_antigravity_tool_health.sql": "CREATE OR REPLACE VIEW `{PROJECT}.{DATASET}.v_antigravity_tool_health` AS SELECT 1;\n",
        "model_pricing.sql": "CREATE TABLE IF NOT EXISTS `{PROJECT}.{DATASET}.antigravity_model_pricing` (model STRING);\n",
        "sample_queries.sql": "SELECT 1 FROM `{PROJECT}.{DATASET}.{TABLE}`;\n",
        "value_queries.sql": "SELECT 1 FROM `{PROJECT}.{DATASET}.v_antigravity_daily_usage_by_project`;\n",
    }
    for rel, body in templates.items():
        (sql_dir / rel).write_text(body, encoding="utf-8")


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
            _seed_minimal_canonical_sql(root)
            (root / "views" / "v_antigravity_extra.sql").write_text("SELECT 1;", encoding="utf-8")
            (root / "z_extra_queries.sql").write_text("SELECT 1;", encoding="utf-8")
            rels = [a.rel_path for a in sql_dry_run.discover_sql_files(root)]
            self.assertEqual(
                rels,
                [
                    "agent_events_ddl.sql",
                    "views/v_antigravity_events_dedup.sql",
                    "views/v_antigravity_daily_usage_by_project.sql",
                    "views/v_antigravity_daily_usage_by_model.sql",
                    "views/v_antigravity_daily_usage_by_user.sql",
                    "views/v_antigravity_tool_health.sql",
                    "views/v_antigravity_extra.sql",
                    "model_pricing.sql",
                    "sample_queries.sql",
                    "value_queries.sql",
                    "z_extra_queries.sql",
                ],
            )

    def test_discover_sql_files_fails_closed_when_canonical_file_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _seed_minimal_canonical_sql(root)
            (root / "views" / "v_antigravity_tool_health.sql").unlink()
            with self.assertRaises(ValueError) as ctx:
                sql_dry_run.discover_sql_files(root)
            self.assertIn("Missing required canonical SQL file", str(ctx.exception))
            self.assertIn("views/v_antigravity_tool_health.sql", str(ctx.exception))

    def test_rejects_symlinked_sql_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sql_dir = root / "sql"
            sql_dir.mkdir()
            outside = root / "outside.sql"
            outside.write_text("SELECT 1;", encoding="utf-8")
            _symlink_or_skip(self, outside, sql_dir / "linked.sql")
            with self.assertRaises(ValueError) as ctx:
                sql_dry_run.discover_sql_files(sql_dir)
            self.assertIn("symlink", str(ctx.exception).lower())

    def test_rejects_symlinked_subdirectories(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sql_dir = root / "sql"
            sql_dir.mkdir()
            outside_dir = root / "outside_views"
            outside_dir.mkdir()
            (outside_dir / "v_outside.sql").write_text("SELECT 1;", encoding="utf-8")
            _symlink_or_skip(
                self, outside_dir, sql_dir / "views", target_is_directory=True
            )
            with self.assertRaises(ValueError) as ctx:
                sql_dry_run.discover_sql_files(sql_dir)
            self.assertIn("symlink", str(ctx.exception).lower())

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
            "SELECT 'semi;colon', 'a\\';b', \"double;quote\", '', '''it's;\n ok''',\n"
            "       \"\"\"triple;\ndouble\"\"\", 'escaped\\'quote;here' AS col1\n"
            "FROM `proj.ds.tbl`;\n"
            "SELECT 2;\n"
            "-- trailing comment only\n"
        )
        stmts = sql_dry_run.split_sql_statements(sample)
        self.assertEqual(len(stmts), 2)
        self.assertIn("'a\\';b'", stmts[0])
        self.assertIn("''", stmts[0])
        self.assertIn("'''it's;\n ok'''", stmts[0])
        self.assertIn("escaped\\'quote;here", stmts[0])
        self.assertEqual(stmts[1], "SELECT 2")

    def test_statement_splitter_rejects_unterminated_literals_and_comments(self) -> None:
        for bad_sql in (
            "SELECT /* unclosed comment",
            "SELECT 'unclosed string",
            "SELECT '''unclosed triple",
            # BigQuery GoogleSQL forbids raw CR/LF inside single-line quoted literals.
            "SELECT 'line1\nline2'",
            "SELECT 'line1\rline2'",
            'SELECT "line1\nline2"',
        ):
            with self.subTest(bad_sql=bad_sql):
                with self.assertRaises(ValueError):
                    sql_dry_run.split_sql_statements(bad_sql)

        # BigQuery GoogleSQL does not treat '' as an escaped quote inside a string:
        # `'a''; DROP TABLE x` closes after 'a' and leaves a trailing unterminated literal.
        with self.assertRaises(ValueError):
            sql_dry_run.split_sql_statements("SELECT 'a''; DROP TABLE x")
        with self.assertRaises(ValueError):
            sql_dry_run.validate_bootstrap_statement_target(
                "CREATE OR REPLACE VIEW `my-proj.eph_ds.v_a` AS SELECT 'x''; DROP TABLE `my-proj.prod.t`",
                expected_project="my-proj",
                expected_dataset="eph_ds",
            )

    def test_standalone_cr_line_comment_termination_across_lexers(self) -> None:
        # BigQuery terminates `--` and `#` line comments on standalone `\r` (CR).
        cr_sql = "-- header\rSELECT @start FROM `{PROJECT}.{DATASET}.{TYPO}`;\r# hash\rSELECT 2;"
        stmts = sql_dry_run.split_sql_statements(cr_sql)
        self.assertEqual(len(stmts), 2)
        self.assertIn("@start", stmts[0])
        self.assertEqual(stmts[1], "SELECT 2")

        self.assertEqual(
            sql_dry_run.detect_query_parameters("-- comment\rSELECT @start, @end"),
            ("end", "start"),
        )
        self.assertEqual(
            sql_dry_run.detect_query_parameters("# comment\rSELECT @trace_id"),
            ("trace_id",),
        )
        with self.assertRaises(ValueError):
            sql_dry_run.render_sql_statement(
                "-- comment\rSELECT * FROM `{PROJECT}.{DATASET}.{TYPO}`",
                project="proj-a",
                raw_dataset="ds",
                dataset="ds",
                table="t",
                uses_raw_as_dataset=True,
            )
        with self.assertRaises(ValueError):
            sql_dry_run.validate_bootstrap_statement_target(
                "CREATE OR REPLACE VIEW `my-proj.eph_ds.v_ok` AS SELECT 1 -- c\r; DROP TABLE `my-proj.prod.t`",
                expected_project="my-proj",
                expected_dataset="eph_ds",
            )

    def test_utf8_bom_and_strict_view_placeholder_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sql_dir = Path(tmp) / "sql"
            _seed_minimal_canonical_sql(sql_dir)
            # UTF-8 BOM on view template must be stripped cleanly (matches bigquery_rest.py).
            bom_view = (
                b"\xef\xbb\xbf"
                b"CREATE OR REPLACE VIEW `{PROJECT}.{DATASET}.v_antigravity_events_dedup`\n"
                b"OPTIONS(description='Clean description')\n"
                b"AS SELECT 1;\n"
            )
            (sql_dir / "views" / "v_antigravity_events_dedup.sql").write_bytes(bom_view)
            # Non-view queries may contain `{IDENT}` inside string literals.
            (sql_dir / "sample_queries.sql").write_text(
                "SELECT '{LITERAL_ONLY}' AS msg FROM `{PROJECT}.{DATASET}.{TABLE}`;\n",
                encoding="utf-8",
            )
            _, plan = sql_dry_run.load_and_render_plan(
                sql_dir,
                project="my-proj",
                raw_dataset="raw_ds",
                dataset="rep_ds",
                table="agent_events",
                start_ts="2026-11-20T00:00:00Z",
                end_ts="2026-12-18T00:00:00Z",
                trace_id="t1",
                bootstrap_ephemeral=False,
            )
            self.assertEqual(len(plan), 9)
            dedup_stmt = [p for p in plan if p.rel_path == "views/v_antigravity_events_dedup.sql"][0]
            self.assertTrue(dedup_stmt.sql.startswith("CREATE OR REPLACE VIEW"))

            # View templates MUST reject `{IDENT}` across the entire raw file (strings and
            # comments, including preamble/trailing comments — intentionally stricter than
            # bigquery_rest.render_canonical_views, which drops preamble/trailing comments).
            (sql_dir / "views" / "v_bad.sql").write_text(
                "CREATE OR REPLACE VIEW `{PROJECT}.{DATASET}.v_bad`\n"
                "OPTIONS(description='Uses {TYPO_VAR}')\n"
                "AS SELECT 1;\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx:
                sql_dry_run.load_and_render_plan(
                    sql_dir,
                    project="my-proj",
                    raw_dataset="raw_ds",
                    dataset="rep_ds",
                    table="agent_events",
                    start_ts="2026-11-20T00:00:00Z",
                    end_ts="2026-12-18T00:00:00Z",
                    trace_id="t1",
                    bootstrap_ephemeral=False,
                )
            self.assertIn("views/v_bad.sql", str(ctx.exception))
            self.assertIn("{TYPO_VAR}", str(ctx.exception))

            # Unresolved `{IDENT}` inside a view SQL comment must also be rejected before
            # split_sql_statements strips comments (whole-file check; intentionally stricter
            # on preamble/trailing comments than bigquery_rest.render_canonical_views).
            for comment_view in (
                "CREATE OR REPLACE VIEW `{PROJECT}.{DATASET}.v_bad` AS\n"
                "-- body comment mentioning {COMMENT_TYPO}\n"
                "SELECT 1;\n",
                "CREATE OR REPLACE VIEW `{PROJECT}.{DATASET}.v_bad` AS\n"
                "/* block comment {COMMENT_TYPO} */\n"
                "SELECT 1;\n",
            ):
                with self.subTest(comment_view=comment_view):
                    (sql_dir / "views" / "v_bad.sql").write_text(comment_view, encoding="utf-8")
                    with self.assertRaises(ValueError) as comment_ctx:
                        sql_dry_run.load_and_render_plan(
                            sql_dir,
                            project="my-proj",
                            raw_dataset="raw_ds",
                            dataset="rep_ds",
                            table="agent_events",
                            start_ts="2026-11-20T00:00:00Z",
                            end_ts="2026-12-18T00:00:00Z",
                            trace_id="t1",
                            bootstrap_ephemeral=False,
                        )
                    self.assertIn("views/v_bad.sql", str(comment_ctx.exception))
                    self.assertIn("{COMMENT_TYPO}", str(comment_ctx.exception))

            # Non-view unresolved placeholder error must also include rel_path#statement_index.
            (sql_dir / "views" / "v_bad.sql").unlink()
            (sql_dir / "sample_queries.sql").write_text(
                "SELECT 1 FROM `{PROJECT}.{DATASET}.{BAD_TBL}`;\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as nonview_ctx:
                sql_dry_run.load_and_render_plan(
                    sql_dir,
                    project="my-proj",
                    raw_dataset="raw_ds",
                    dataset="rep_ds",
                    table="agent_events",
                    start_ts="2026-11-20T00:00:00Z",
                    end_ts="2026-12-18T00:00:00Z",
                    trace_id="t1",
                    bootstrap_ephemeral=False,
                )
            self.assertIn("sample_queries.sql#1", str(nonview_ctx.exception))
            self.assertIn("{BAD_TBL}", str(nonview_ctx.exception))

            # Non-view SQL files still allow `{IDENT}` inside SQL comments.
            (sql_dir / "sample_queries.sql").write_text(
                "-- Non-view doc comment mentioning {DOC_EXAMPLE}\n"
                "SELECT 1 FROM `{PROJECT}.{DATASET}.{TABLE}`;\n",
                encoding="utf-8",
            )
            _, ok_plan = sql_dry_run.load_and_render_plan(
                sql_dir,
                project="my-proj",
                raw_dataset="raw_ds",
                dataset="rep_ds",
                table="agent_events",
                start_ts="2026-11-20T00:00:00Z",
                end_ts="2026-12-18T00:00:00Z",
                trace_id="t1",
                bootstrap_ephemeral=False,
            )
            self.assertEqual(len(ok_plan), 9)

    def test_strip_comments_backtick_stops_at_cr_and_lf(self) -> None:
        # Unterminated backticks must stop at LF and CR across all three lexers so
        # subsequent comments and string literals on the next line are still stripped.
        for eol in ("\n", "\r", "\r\n"):
            with self.subTest(eol=eol):
                sql = (
                    f"SELECT `unterminated_bt{eol}"
                    f"-- comment with {{IGNORED_COMMENT}}{eol}"
                    f"SELECT '{{IGNORED_STR}}' FROM `proj.ds.{{REAL_TYPO}}`"
                )
                stripped = sql_dry_run._strip_comments_and_quotes_keep_backticks(sql)
                self.assertNotIn("{IGNORED_COMMENT}", stripped)
                self.assertNotIn("{IGNORED_STR}", stripped)
                self.assertIn("`proj.ds.{REAL_TYPO}`", stripped)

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
            # Stray semicolon multi-statement injection without EXECUTE IMMEDIATE
            "CREATE OR REPLACE VIEW `my-proj.eph_ds.v_a` AS SELECT 1; DROP TABLE `my-proj.prod.t`",
            "CREATE TABLE IF NOT EXISTS `my-proj.eph_ds.t1` (x INT64); CREATE TABLE `my-proj.prod.t2` (x INT64)",
        )
        for stmt in bad_stmts:
            with self.subTest(stmt=stmt):
                with self.assertRaises(ValueError):
                    sql_dry_run.validate_bootstrap_statement_target(
                        stmt, expected_project="my-proj", expected_dataset="eph_ds"
                    )

        # Single trailing semicolon and semicolons inside string literals remain valid.
        proj, ds, obj = sql_dry_run.validate_bootstrap_statement_target(
            "CREATE OR REPLACE VIEW `my-proj.eph_ds.v_semi` AS SELECT 'a;b' AS s;",
            expected_project="my-proj",
            expected_dataset="eph_ds",
        )
        self.assertEqual((proj, ds, obj), ("my-proj", "eph_ds", "v_semi"))

    def test_bootstrap_aborts_before_bq_mk_on_prefilled_view_file(self) -> None:
        calls: list[list[str]] = []

        def guard_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            calls.append(list(cmd))
            return _completed(cmd, returncode=0)

        with tempfile.TemporaryDirectory() as tmp:
            sql_dir = Path(tmp) / "sql"
            _seed_minimal_canonical_sql(sql_dir)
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

    def test_markdown_summary_escapes_backticks_newlines_and_shows_signal(self) -> None:
        report = {
            "ok": False,
            "mode": "bootstrap-ephemeral",
            "project": "demo-proj",
            "raw_dataset": "eph_ds",
            "dataset": "eph_ds",
            "table": "agent_events",
            "files_checked": 1,
            "statements_total": 1,
            "statements_checked": 0,
            "statements_passed": 0,
            "statements_failed": 0,
            "bootstrap_error": "Error in `ds`\nline2\rline3",
            "budget_error": "Budget hit near ``view``\r\nstopped",
            "interrupted_signal": 15,
            "teardown_errors": ["`eph_ds`: failed with ```code```"],
            "results": [],
        }
        md = sql_dry_run.format_markdown_summary(report)
        self.assertIn("**Bootstrap error:** ``Error in `ds` line2 line3``", md)
        self.assertIn("**Budget error:** ```Budget hit near ``view`` stopped```", md)
        self.assertIn("**Interrupted by signal:** `15`", md)
        self.assertIn("**Teardown errors:** ```` `eph_ds`: failed with ```code``` ````", md)
        # Ensure error lines contain no embedded CRs or broken multiline code spans.
        for line in md.splitlines():
            self.assertNotIn("\r", line)
        self.assertEqual(sql_dry_run._md_inline_code("   \n\r "), "(empty)")
        self.assertEqual(sql_dry_run._md_inline_code("a|b"), "`a|b`")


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
            self.assertIsNone(payload["total_bytes_processed"])
            self.assertEqual(payload["bytes_processed_unknown_count"], 0)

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
            ["--project", "demo-proj", "--bq-bin", "/nonexistent/bq", "--offline", "--bootstrap-ephemeral"],
            ["--project", "demo-proj", "--bq-bin", "/nonexistent/bq", "--offline", "--queries-only"],
            ["--project", "demo-proj", "--bq-bin", "/nonexistent/bq", "--queries-only", "--bootstrap-ephemeral"],
            ["--project", "demo-proj", "--bq-bin", "/nonexistent/bq", "--split-datasets"],
            ["--project", "demo-proj", "--offline", "--timeout", "0"],
            ["--project", "demo-proj", "--offline", "--timeout", "nan"],
            ["--project", "demo-proj", "--offline", "--max-duration", "0"],
            ["--project", "demo-proj", "--offline", "--bootstrap-max-bytes-billed", "-1"],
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

        def forbid_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            raise AssertionError(f"bq runner must never be invoked on invalid mode combo: {cmd}")

        # Direct run_validation() enforces the same mutually exclusive mode flags without invoking bq.
        for mode_kwargs in (
            {"offline": True, "bootstrap_ephemeral": True, "split_datasets": False, "queries_only": False},
            {"offline": True, "bootstrap_ephemeral": False, "split_datasets": False, "queries_only": True},
            {"offline": False, "bootstrap_ephemeral": True, "split_datasets": False, "queries_only": True},
            {"offline": False, "bootstrap_ephemeral": False, "split_datasets": True, "queries_only": False},
        ):
            with self.subTest(mode_kwargs=mode_kwargs):
                with self.assertRaises(ValueError):
                    sql_dry_run.run_validation(
                        sql_dir=_SQL_DIR,
                        project="demo-proj",
                        raw_dataset="raw_ds",
                        dataset="rep_ds",
                        table="agent_events",
                        location="US",
                        start_ts="2026-11-20T00:00:00Z",
                        end_ts="2026-12-18T00:00:00Z",
                        trace_id="t1",
                        bq_bin="/nonexistent/bq",
                        runner=forbid_runner,
                        **mode_kwargs,
                    )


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
        self.assertEqual(report["bytes_processed_unknown_count"], 0)

        for cmd, sql_in in calls:
            self.assertEqual(cmd[0], "/fake/bq")
            self.assertIn("--project_id=my-gcp-project", cmd)
            self.assertIn("--location=US", cmd)
            self.assertIn("--synchronous_mode=true", cmd)
            self.assertIn("query", cmd)
            self.assertLess(cmd.index("--synchronous_mode=true"), cmd.index("query"))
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

        # Also verify main() exercises the late-bound _default_runner (never real subprocess.run)
        # and returns exit code 1 with the full structured failure report.
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with mock.patch.object(
            sql_dry_run.subprocess,
            "run",
            side_effect=AssertionError("real subprocess.run must not be invoked"),
        ):
            with mock.patch.object(
                sql_dry_run, "_default_runner", side_effect=one_fail_runner
            ) as mock_runner:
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
        self.assertEqual(mock_runner.call_count, report["statements_total"])
        payload = json.loads(out_buf.getvalue())
        self.assertNotIn("error", payload)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["statements_checked"], report["statements_total"])
        self.assertEqual(payload["statements_failed"], 1)
        payload_failed = [r for r in payload["results"] if not r["ok"]]
        self.assertEqual(len(payload_failed), 1)
        self.assertIn("Unrecognized name: elapsed_ms", payload_failed[0]["error"])

    def test_main_readonly_passing_path_uses_late_bound_runner_and_exits_zero(self) -> None:
        def ok_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            return _completed(
                cmd,
                returncode=0,
                stdout='{"statistics":{"totalBytesProcessed":"512"}}',
            )

        out_buf, err_buf = io.StringIO(), io.StringIO()
        with mock.patch.object(
            sql_dry_run.subprocess,
            "run",
            side_effect=AssertionError("real subprocess.run must not be invoked"),
        ):
            with mock.patch.object(
                sql_dry_run, "_default_runner", side_effect=ok_runner
            ) as mock_runner:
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
        self.assertEqual(rc, 0, err_buf.getvalue())
        payload = json.loads(out_buf.getvalue())
        self.assertNotIn("error", payload)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["statements_failed"], 0)
        self.assertEqual(mock_runner.call_count, payload["statements_total"])
        self.assertEqual(payload["total_bytes_processed"], 512 * payload["statements_total"])

    def test_queries_only_mode_succeeds_under_viewer_only_iam_and_reports_skipped_ddl(self) -> None:
        # Simulate BigQuery IAM enforcement for roles/bigquery.jobUser + roles/bigquery.dataViewer:
        # SELECT dry-runs succeed, while CREATE/ALTER/MERGE dry-runs fail with Access Denied.
        mutating_re = re.compile(
            r"^\s*(?:CREATE|ALTER|MERGE|DROP|DELETE|INSERT|UPDATE)\b",
            re.IGNORECASE | re.ASCII,
        )
        seen_sqls: list[str] = []

        def viewer_only_bq_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            sql = input_text or ""
            seen_sqls.append(sql)
            if mutating_re.match(sql):
                return _completed(
                    cmd,
                    returncode=1,
                    stdout=(
                        "BigQuery error in query operation: Access Denied: Dataset "
                        "my-gcp-project:rep_ds: User does not have bigquery.tables.create "
                        "permission in project my-gcp-project."
                    ),
                )
            return _completed(
                cmd,
                returncode=0,
                stdout='{"statistics":{"totalBytesProcessed":"2048","query":{"statementType":"SELECT"}}}',
            )

        # 1. Full mode (queries_only=False) submits all 10 DDL/view/pricing statements and fails.
        full_report = sql_dry_run.run_validation(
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
            queries_only=False,
            bq_bin="/fake/bq",
            runner=viewer_only_bq_runner,
        )
        self.assertFalse(full_report["ok"])
        self.assertEqual(full_report["statements_failed"], 10)
        self.assertEqual(full_report["statements_passed"], 13)
        self.assertEqual(full_report["statements_skipped"], 0)

        # 2. Reader-compatible mode (queries_only=True) succeeds under viewer-only IAM,
        # skips all 10 DDL/view/pricing statements without calling bq on them, and reports them.
        seen_sqls.clear()
        reader_report = sql_dry_run.run_validation(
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
            queries_only=True,
            bq_bin="/fake/bq",
            runner=viewer_only_bq_runner,
        )
        self.assertTrue(reader_report["ok"])
        self.assertEqual(reader_report["mode"], "dry-run-queries-only")
        self.assertEqual(reader_report["statements_total"], 23)
        self.assertEqual(reader_report["statements_checked"], 13)
        self.assertEqual(reader_report["statements_passed"], 13)
        self.assertEqual(reader_report["statements_skipped"], 10)
        self.assertEqual(reader_report["statements_failed"], 0)
        self.assertEqual(len(seen_sqls), 13)
        self.assertFalse(any(mutating_re.match(s) for s in seen_sqls))
        skipped_rows = [r for r in reader_report["results"] if r["skipped"]]
        self.assertEqual(len(skipped_rows), 10)
        self.assertTrue(all("--bootstrap-ephemeral" in (r["skip_reason"] or "") for r in skipped_rows))

        md = sql_dry_run.format_markdown_summary(reader_report)
        self.assertIn("Antigravity SQL Dry-Run Validation — PASS", md)
        self.assertIn("| SKIP |", md)
        self.assertIn("10` DDL/view/pricing skipped", md)
        self.assertIn("bootstrap_ephemeral=true", md)

        # 3. CLI main() with --queries-only exits 0 under viewer-only IAM.
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with mock.patch.object(
            sql_dry_run.subprocess,
            "run",
            side_effect=AssertionError("real subprocess.run must not be invoked"),
        ):
            with mock.patch.object(
                sql_dry_run, "_default_runner", side_effect=viewer_only_bq_runner
            ) as mock_runner:
                with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                    rc = sql_dry_run.main([
                        "--project",
                        "my-gcp-project",
                        "--dataset",
                        "rep_ds",
                        "--raw-dataset",
                        "raw_ds",
                        "--queries-only",
                        "--bq-bin",
                        "/fake/bq",
                        "--json",
                    ])
        self.assertEqual(rc, 0, err_buf.getvalue())
        self.assertEqual(mock_runner.call_count, 13)
        payload = json.loads(out_buf.getvalue())
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["statements_skipped"], 10)
        self.assertEqual(payload["statements_passed"], 13)

        # 4. Combining queries_only and bootstrap_ephemeral fails closed.
        with self.assertRaises(ValueError):
            sql_dry_run.run_validation(
                sql_dir=_SQL_DIR,
                project="my-gcp-project",
                raw_dataset="raw_ds",
                dataset="rep_ds",
                table="agent_events",
                location="US",
                start_ts="2026-11-20T00:00:00Z",
                end_ts="2026-12-18T00:00:00Z",
                trace_id="t1",
                offline=False,
                bootstrap_ephemeral=True,
                split_datasets=False,
                queries_only=True,
                bq_bin="/fake/bq",
                runner=viewer_only_bq_runner,
            )

    def test_queries_only_allowlists_select_with_and_skips_unexpected_dml(self) -> None:
        seen_sqls: list[str] = []

        def fake_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            seen_sqls.append(input_text or "")
            return _completed(
                cmd,
                returncode=0,
                stdout='{"statistics":{"totalBytesProcessed":"128","query":{"statementType":"SELECT"}}}',
            )

        with tempfile.TemporaryDirectory() as tmp:
            sql_dir = Path(tmp) / "sql"
            _seed_minimal_canonical_sql(sql_dir)
            (sql_dir / "z_extra_mixed.sql").write_text(
                "INSERT INTO `{PROJECT}.{DATASET}.{TABLE}` (x) VALUES (1);\n"
                "UPDATE `{PROJECT}.{DATASET}.{TABLE}` SET x = 2 WHERE TRUE;\n"
                "DELETE FROM `{PROJECT}.{DATASET}.{TABLE}` WHERE TRUE;\n"
                "DROP TABLE `{PROJECT}.{DATASET}.{TABLE}`;\n"
                "(SELECT 1) UNION ALL (SELECT 2);\n"
                "WITH cte AS (SELECT 1 AS n) SELECT n FROM cte;\n",
                encoding="utf-8",
            )
            report = sql_dry_run.run_validation(
                sql_dir=sql_dir,
                project="my-gcp-project",
                raw_dataset="raw_ds",
                dataset="rep_ds",
                table="agent_events",
                location="US",
                start_ts="2026-11-20T00:00:00Z",
                end_ts="2026-12-18T00:00:00Z",
                trace_id="t1",
                offline=False,
                bootstrap_ephemeral=False,
                split_datasets=False,
                queries_only=True,
                bq_bin="/fake/bq",
                runner=fake_runner,
            )

        self.assertTrue(report["ok"])
        # 2 canonical queries + 2 allowlisted extra SELECT/WITH queries = 4 live dry-runs.
        self.assertEqual(report["statements_checked"], 4)
        self.assertEqual(report["statements_passed"], 4)
        # 7 canonical DDL/view/pricing + 4 unexpected DML/DROP statements = 11 skipped.
        self.assertEqual(report["statements_skipped"], 11)
        self.assertEqual(len(seen_sqls), 4)
        for sql in seen_sqls:
            self.assertNotRegex(
                sql,
                r"^\s*(?:INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|MERGE)\b",
            )
        extra_dml_rows = [
            r for r in report["results"]
            if r["rel_path"] == "z_extra_mixed.sql" and r["skipped"]
        ]
        self.assertEqual(len(extra_dml_rows), 4)
        self.assertTrue(
            all("non-SELECT/WITH" in (r["skip_reason"] or "") for r in extra_dml_rows)
        )
        md = sql_dry_run.format_markdown_summary(report)
        self.assertIn("non-SELECT/DDL/view/pricing skipped", md)

        # Defense in depth: if BigQuery reports a non-SELECT statementType on a dry-run
        # in --queries-only mode, fail closed while preserving the dry-run byte estimate.
        def non_select_stmt_type_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            if input_text and "WITH cte" in input_text:
                return _completed(
                    cmd,
                    returncode=0,
                    stdout='{"statistics":{"totalBytesProcessed":"512","query":{"statementType":"SCRIPT"}}}',
                )
            return _completed(
                cmd,
                returncode=0,
                stdout='{"statistics":{"totalBytesProcessed":"128","query":{"statementType":"SELECT"}}}',
            )

        with tempfile.TemporaryDirectory() as tmp:
            sql_dir = Path(tmp) / "sql"
            _seed_minimal_canonical_sql(sql_dir)
            (sql_dir / "z_extra_script.sql").write_text(
                "WITH cte AS (SELECT 1) SELECT * FROM cte;\n",
                encoding="utf-8",
            )
            bad_type_report = sql_dry_run.run_validation(
                sql_dir=sql_dir,
                project="my-gcp-project",
                raw_dataset="raw_ds",
                dataset="rep_ds",
                table="agent_events",
                location="US",
                start_ts="2026-11-20T00:00:00Z",
                end_ts="2026-12-18T00:00:00Z",
                trace_id="t1",
                offline=False,
                bootstrap_ephemeral=False,
                split_datasets=False,
                queries_only=True,
                bq_bin="/fake/bq",
                runner=non_select_stmt_type_runner,
            )
        self.assertFalse(bad_type_report["ok"])
        self.assertEqual(bad_type_report["statements_failed"], 1)
        self.assertEqual(bad_type_report["total_bytes_processed"], 128 * 2 + 512)
        self.assertEqual(bad_type_report["bytes_processed_unknown_count"], 0)
        failed_bad = [r for r in bad_type_report["results"] if not r["ok"]]
        self.assertEqual(len(failed_bad), 1)
        self.assertTrue(failed_bad[0]["dry_run_ok"])
        self.assertIn("Unexpected non-SELECT statementType 'SCRIPT'", failed_bad[0]["error"])

        # CLI text summary branch for non-SELECT skips emits `[in --queries-only mode]`.
        with tempfile.TemporaryDirectory() as tmp:
            sql_dir = Path(tmp) / "sql"
            _seed_minimal_canonical_sql(sql_dir)
            (sql_dir / "z_extra_dml.sql").write_text(
                "DELETE FROM `{PROJECT}.{DATASET}.{TABLE}` WHERE TRUE;\n",
                encoding="utf-8",
            )
            out_buf, err_buf = io.StringIO(), io.StringIO()
            with mock.patch.object(
                sql_dry_run.subprocess,
                "run",
                side_effect=AssertionError("real subprocess.run must not be invoked"),
            ):
                with mock.patch.object(sql_dry_run, "_default_runner", side_effect=fake_runner):
                    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                        rc = sql_dry_run.main([
                            "--sql-dir",
                            str(sql_dir),
                            "--project",
                            "my-gcp-project",
                            "--dataset",
                            "rep_ds",
                            "--queries-only",
                            "--bq-bin",
                            "/fake/bq",
                        ])
            self.assertEqual(rc, 0, err_buf.getvalue())
            self.assertIn("non-SELECT/DDL/view/pricing skipped [in --queries-only mode]", out_buf.getvalue())

            # A header typo inside a canonical query file MUST fail closed without hitting bq.
            seen_typo: list[str] = []

            def typo_runner(
                cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
            ) -> subprocess.CompletedProcess[str]:
                seen_typo.append(input_text or "")
                return _completed(
                    cmd,
                    returncode=0,
                    stdout='{"statistics":{"totalBytesProcessed":"128","query":{"statementType":"SELECT"}}}',
                )

            (sql_dir / "z_extra_dml.sql").unlink()
            (sql_dir / "sample_queries.sql").write_text(
                "SELCT 1 FROM `{PROJECT}.{DATASET}.{TABLE}`;\n",
                encoding="utf-8",
            )
            typo_report = sql_dry_run.run_validation(
                sql_dir=sql_dir,
                project="my-gcp-project",
                raw_dataset="raw_ds",
                dataset="rep_ds",
                table="agent_events",
                location="US",
                start_ts="2026-11-20T00:00:00Z",
                end_ts="2026-12-18T00:00:00Z",
                trace_id="t1",
                offline=False,
                bootstrap_ephemeral=False,
                split_datasets=False,
                queries_only=True,
                bq_bin="/fake/bq",
                runner=typo_runner,
            )
            self.assertFalse(typo_report["ok"])
            self.assertEqual(typo_report["statements_failed"], 1)
            self.assertEqual(len(seen_typo), 1)
            self.assertFalse(any("SELCT" in s for s in seen_typo))
            failed_typo = [r for r in typo_report["results"] if not r["ok"]]
            self.assertIn("canonical query file sample_queries.sql#1", failed_typo[0]["error"])

    def test_unknown_bytes_processed_preserved_as_none_and_reported(self) -> None:
        # 1. Partial missing totalBytesProcessed -> total_bytes_processed is None (never coerced to 0).
        call_idx = [0]

        def missing_one_bytes_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            call_idx[0] += 1
            if call_idx[0] == 2:
                return _completed(cmd, returncode=0, stdout="{}")
            return _completed(
                cmd,
                returncode=0,
                stdout='{"statistics":{"totalBytesProcessed":"256"}}',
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
            trace_id="t1",
            offline=False,
            bootstrap_ephemeral=False,
            split_datasets=False,
            bq_bin="/fake/bq",
            runner=missing_one_bytes_runner,
        )
        self.assertTrue(report["ok"])
        self.assertIsNone(report["total_bytes_processed"])
        self.assertEqual(report["bytes_processed_unknown_count"], 1)
        md = sql_dry_run.format_markdown_summary(report)
        self.assertIn("**Total bytes (dry-run):** unknown (`1` dry-run(s)", md)
        self.assertIn("| unknown |", md)

        # 2. Genuine zero-byte dry-runs preserve exact int 0 (distinct from None).
        def zero_bytes_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            return _completed(
                cmd,
                returncode=0,
                stdout='{"statistics":{"totalBytesProcessed":"0"}}',
            )

        zero_report = sql_dry_run.run_validation(
            sql_dir=_SQL_DIR,
            project="my-gcp-project",
            raw_dataset="raw_ds",
            dataset="rep_ds",
            table="agent_events",
            location="US",
            start_ts="2026-11-20T00:00:00Z",
            end_ts="2026-12-18T00:00:00Z",
            trace_id="t1",
            offline=False,
            bootstrap_ephemeral=False,
            split_datasets=False,
            bq_bin="/fake/bq",
            runner=zero_bytes_runner,
        )
        self.assertTrue(zero_report["ok"])
        self.assertEqual(zero_report["total_bytes_processed"], 0)
        self.assertEqual(zero_report["bytes_processed_unknown_count"], 0)
        zero_md = sql_dry_run.format_markdown_summary(zero_report)
        self.assertIn("- **Total bytes (dry-run):** `0`", zero_md)
        self.assertNotIn("| unknown |", zero_md)

    def test_main_unexpected_exception_emits_valid_json_and_exits_one(self) -> None:
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with mock.patch.object(
            sql_dry_run, "run_validation", side_effect=KeyError("unexpected_key")
        ):
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc = sql_dry_run.main(["--project", "my-gcp-project", "--offline", "--json"])
        self.assertEqual(rc, 1)
        payload = json.loads(out_buf.getvalue())
        self.assertFalse(payload["ok"])
        self.assertIn("unexpected_key", payload["error"])
        self.assertNotIn("Traceback", err_buf.getvalue())

    def test_bootstrap_ephemeral_split_datasets_and_reverse_teardown(self) -> None:
        calls: list[tuple[list[str], str | None, float]] = []

        def fake_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            calls.append((list(cmd), input_text, timeout))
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
        self.assertTrue(report["run_id"])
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

        mk_calls = [c for c, _, _ in calls if "mk" in c]
        rm_calls = [(c, t) for c, _, t in calls if "rm" in c]
        self.assertEqual(len(mk_calls), 2)
        self.assertEqual(len(rm_calls), 2)
        for mk in mk_calls:
            self.assertIn("--default_table_expiration=3600", mk)
            self.assertIn("--label=managed_by:bqaa_sql_dry_run", mk)
            self.assertIn(f"--label=bqaa_run_id:{report['run_id']}", mk)
            self.assertIn("--location=us-central1", mk)

        # Verify exact bq rm flags, bounded teardown timeout, and reverse deletion order.
        for rm, rm_timeout in rm_calls:
            self.assertIn("--recursive", rm)
            self.assertIn("--force", rm)
            self.assertIn("--dataset", rm)
            self.assertLessEqual(rm_timeout, sql_dry_run._MAX_TEARDOWN_TIMEOUT_S)
        self.assertEqual(rm_calls[0][0][-1], f"my-gcp-project:{report['dataset']}")
        self.assertEqual(rm_calls[1][0][-1], f"my-gcp-project:{report['raw_dataset']}")

        # Analytical query files (sample_queries.sql, value_queries.sql) are NEVER executed live,
        # and non-dry-run bootstrap statements carry --maximum_bytes_billed (absent on --dry_run).
        dry_cmds = [c for c, _, _ in calls if "query" in c and "--dry_run" in c]
        live_exec = [(c, sql_in) for c, sql_in, _ in calls if "query" in c and "--dry_run" not in c]
        self.assertEqual(len(live_exec), 10)
        for c in dry_cmds:
            self.assertIn("--synchronous_mode=true", c)
            self.assertLess(c.index("--synchronous_mode=true"), c.index("query"))
            self.assertFalse(any(a.startswith("--maximum_bytes_billed=") for a in c))
        for c, sql_in in live_exec:
            self.assertIn("--synchronous_mode=true", c)
            self.assertLess(c.index("--synchronous_mode=true"), c.index("query"))
            self.assertIn(
                f"--maximum_bytes_billed={sql_dry_run._DEFAULT_BOOTSTRAP_MAX_BYTES_BILLED}",
                c,
            )
            self.assertNotIn("@start", sql_in or "")

    def test_bq_mk_nonzero_and_timeout_reconcile_by_run_id(self) -> None:
        def _extract_run_id(cmd: Sequence[str]) -> str:
            for arg in cmd:
                if arg.startswith("--label=bqaa_run_id:"):
                    return arg.split(":", 1)[1]
            return ""

        # Tighten _is_not_found_error: only BigQuery dataset-not-found matches, not generic CLI errors.
        self.assertTrue(
            sql_dry_run._is_not_found_error(
                _completed(
                    ["bq"],
                    returncode=1,
                    stdout="BigQuery error in show operation: Not found: Dataset p:ds",
                )
            )
        )
        self.assertFalse(
            sql_dry_run._is_not_found_error(
                _completed(["bq"], returncode=127, stderr="bq: command not found")
            )
        )
        self.assertFalse(
            sql_dry_run._is_not_found_error(
                _completed(["bq"], returncode=1, stderr="Access Denied: BigQuery show denied")
            )
        )

        # 1. Nonzero bq mk + bq show confirms Not found: Dataset -> no rm, zero teardown_errors.
        fail_calls: list[list[str]] = []

        def mk_fail_not_found_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            fail_calls.append(list(cmd))
            if "mk" in cmd:
                return _completed(cmd, returncode=1, stderr="Permission denied creating dataset")
            if "show" in cmd:
                return _completed(
                    cmd,
                    returncode=1,
                    stdout="BigQuery error in show operation: Not found: Dataset my-gcp-project:ds",
                )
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
            runner=mk_fail_not_found_runner,
        )
        self.assertFalse(fail_report["ok"])
        self.assertIsNone(fail_report["total_bytes_processed"])
        self.assertEqual(fail_report["bytes_processed_unknown_count"], 0)
        self.assertIn("Failed to create ephemeral dataset", fail_report["bootstrap_error"])
        self.assertEqual(fail_report["ephemeral_datasets_created"], [])
        self.assertEqual(fail_report["ephemeral_datasets_deleted"], [])
        self.assertEqual(fail_report["teardown_errors"], [])
        self.assertTrue(any("show" in c and "--dataset" in c for c in fail_calls))
        self.assertFalse(any("rm" in c for c in fail_calls))

        # 2. Ambiguous nonzero bq mk (e.g. exit 2 Already Exists after dropped response + CLI retry)
        # where bq show confirms BOTH managed_by and bqaa_run_id match -> deletes self-owned orphan
        # while still preserving bootstrap_error (ok=False).
        self_dup_calls: list[list[str]] = []
        self_dup_run_id = [""]

        def mk_self_duplicate_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            self_dup_calls.append(list(cmd))
            if "mk" in cmd:
                self_dup_run_id[0] = _extract_run_id(cmd)
                return _completed(
                    cmd,
                    returncode=2,
                    stdout="BigQuery error in mk operation: Already Exists: Dataset my-gcp-project:ds",
                )
            if "show" in cmd:
                return _completed(
                    cmd,
                    returncode=0,
                    stdout=json.dumps({
                        "labels": {
                            "managed_by": "bqaa_sql_dry_run",
                            "bqaa_run_id": self_dup_run_id[0],
                        }
                    }),
                )
            return _completed(cmd, returncode=0)

        self_dup_report = sql_dry_run.run_validation(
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
            runner=mk_self_duplicate_runner,
        )
        self.assertFalse(self_dup_report["ok"])
        self.assertIn("Already Exists", self_dup_report["bootstrap_error"])
        self.assertEqual(len(self_dup_report["ephemeral_datasets_uncertain"]), 1)
        self.assertEqual(
            self_dup_report["ephemeral_datasets_deleted"],
            self_dup_report["ephemeral_datasets_uncertain"],
        )
        self.assertEqual(self_dup_report["teardown_errors"], [])
        self.assertTrue(any("rm" in c for c in self_dup_calls))

        # 3. Foreign duplicate on nonzero bq mk (empty labels, wrong run_id, OR wrong managed_by
        # even with matching run_id) -> MUST refuse bq rm and record refusal in teardown_errors.
        for case_name in ("empty", "wrong_run_id", "wrong_managed_by"):
            with self.subTest(foreign_case=case_name):
                foreign_calls: list[list[str]] = []
                seen_id = [""]

                def mk_foreign_dup_runner(
                    cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
                ) -> subprocess.CompletedProcess[str]:
                    foreign_calls.append(list(cmd))
                    if "mk" in cmd:
                        seen_id[0] = _extract_run_id(cmd)
                        return _completed(
                            cmd,
                            returncode=2,
                            stdout="BigQuery error in mk operation: Already Exists: Dataset my-gcp-project:ds",
                        )
                    if "show" in cmd:
                        if case_name == "empty":
                            labels: dict[str, str] = {}
                        elif case_name == "wrong_run_id":
                            labels = {
                                "managed_by": "bqaa_sql_dry_run",
                                "bqaa_run_id": "different_run",
                            }
                        else:
                            labels = {
                                "managed_by": "someone_else",
                                "bqaa_run_id": seen_id[0],
                            }
                        return _completed(cmd, returncode=0, stdout=json.dumps({"labels": labels}))
                    return _completed(cmd, returncode=0)

                foreign_report = sql_dry_run.run_validation(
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
                    runner=mk_foreign_dup_runner,
                )
                self.assertFalse(foreign_report["ok"])
                self.assertEqual(foreign_report["ephemeral_datasets_deleted"], [])
                self.assertEqual(len(foreign_report["teardown_errors"]), 1)
                self.assertIn(
                    "refusing to delete uncertain dataset",
                    foreign_report["teardown_errors"][0],
                )
                self.assertFalse(any("rm" in c for c in foreign_calls))

        # 4. Access Denied on bq show during reconciliation -> refuses rm and records reconcile error.
        denied_calls: list[list[str]] = []

        def mk_show_denied_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            denied_calls.append(list(cmd))
            if "mk" in cmd:
                return _completed(cmd, returncode=1, stderr="Access Denied creating dataset")
            if "show" in cmd:
                return _completed(
                    cmd,
                    returncode=1,
                    stdout="BigQuery error in show operation: Access Denied: Dataset my-gcp-project:ds",
                )
            return _completed(cmd, returncode=0)

        denied_report = sql_dry_run.run_validation(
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
            runner=mk_show_denied_runner,
        )
        self.assertFalse(denied_report["ok"])
        self.assertEqual(denied_report["ephemeral_datasets_deleted"], [])
        self.assertEqual(len(denied_report["teardown_errors"]), 1)
        self.assertIn("reconcile show failed", denied_report["teardown_errors"][0])
        self.assertFalse(any("rm" in c for c in denied_calls))

        # 5. bq mk timeout + bq show confirms matching managed_by + bqaa_run_id -> deletes dataset.
        matched_calls: list[list[str]] = []
        seen_run_id = [""]

        def mk_timeout_match_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            matched_calls.append(list(cmd))
            if "mk" in cmd:
                seen_run_id[0] = _extract_run_id(cmd)
                raise subprocess.TimeoutExpired(cmd=list(cmd), timeout=timeout)
            if "show" in cmd:
                return _completed(
                    cmd,
                    returncode=0,
                    stdout=json.dumps({
                        "labels": {
                            "managed_by": "bqaa_sql_dry_run",
                            "bqaa_run_id": seen_run_id[0],
                        }
                    }),
                )
            return _completed(cmd, returncode=0)

        matched_report = sql_dry_run.run_validation(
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
            runner=mk_timeout_match_runner,
        )
        self.assertFalse(matched_report["ok"])
        self.assertIn("Timed out creating ephemeral dataset", matched_report["bootstrap_error"])
        self.assertEqual(matched_report["ephemeral_datasets_created"], [])
        self.assertEqual(len(matched_report["ephemeral_datasets_uncertain"]), 1)
        self.assertEqual(
            matched_report["ephemeral_datasets_deleted"],
            matched_report["ephemeral_datasets_uncertain"],
        )
        self.assertEqual(matched_report["teardown_errors"], [])
        self.assertTrue(any("show" in c and "--dataset" in c for c in matched_calls))
        self.assertTrue(any("rm" in c for c in matched_calls))

        # 6. Signal interruption during SECOND bq mk in split mode reconciles _reporting and deletes both.
        split_calls: list[list[str]] = []
        split_run_id = [""]
        mk_count = [0]

        def split_mk_interrupt_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            split_calls.append(list(cmd))
            if "mk" in cmd:
                mk_count[0] += 1
                split_run_id[0] = _extract_run_id(cmd)
                if mk_count[0] == 2:
                    raise sql_dry_run._ValidationInterrupted(15)
                return _completed(cmd, returncode=0)
            if "show" in cmd:
                return _completed(
                    cmd,
                    returncode=0,
                    stdout=json.dumps({
                        "labels": {
                            "managed_by": "bqaa_sql_dry_run",
                            "bqaa_run_id": split_run_id[0],
                        }
                    }),
                )
            return _completed(cmd, returncode=0)

        split_report = sql_dry_run.run_validation(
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
            split_datasets=True,
            bq_bin="/fake/bq",
            runner=split_mk_interrupt_runner,
        )
        self.assertFalse(split_report["ok"])
        self.assertEqual(split_report["interrupted_signal"], 15)
        self.assertEqual(split_report["ephemeral_datasets_created"], [split_report["raw_dataset"]])
        self.assertEqual(split_report["ephemeral_datasets_uncertain"], [split_report["dataset"]])
        self.assertEqual(
            split_report["ephemeral_datasets_deleted"],
            [split_report["dataset"], split_report["raw_dataset"]],
        )
        self.assertEqual(split_report["teardown_errors"], [])

    def test_signal_during_split_teardown_is_deferred_and_handlers_restored(self) -> None:
        sig_to_test = getattr(signal, "SIGTERM", signal.SIGINT)
        orig_sigint = signal.getsignal(signal.SIGINT)
        orig_sig = signal.getsignal(sig_to_test)
        handlers_installed_during_query = [False]
        rm_seen = [0]

        def deferred_signal_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            if "query" in cmd and not handlers_installed_during_query[0]:
                handlers_installed_during_query[0] = (
                    signal.getsignal(signal.SIGINT) is not orig_sigint
                    and signal.getsignal(sig_to_test) is not orig_sig
                )
            if "rm" in cmd:
                rm_seen[0] += 1
                if rm_seen[0] == 1:
                    if os.name != "nt" and hasattr(signal, "SIGTERM"):
                        os.kill(os.getpid(), signal.SIGTERM)
                    else:
                        handler = signal.getsignal(sig_to_test)
                        if callable(handler):
                            handler(int(sig_to_test), None)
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
            split_datasets=True,
            bq_bin="/fake/bq",
            runner=deferred_signal_runner,
        )
        # Signal handlers MUST have been installed during execution and restored on exit.
        self.assertTrue(handlers_installed_during_query[0])
        self.assertIs(signal.getsignal(signal.SIGINT), orig_sigint)
        self.assertIs(signal.getsignal(sig_to_test), orig_sig)
        # Signal arriving during the first bq rm was deferred so BOTH datasets were deleted.
        self.assertEqual(rm_seen[0], 2)
        self.assertEqual(
            report["ephemeral_datasets_deleted"],
            [report["dataset"], report["raw_dataset"]],
        )
        self.assertFalse(report["ok"])
        self.assertEqual(report["interrupted_signal"], int(sig_to_test))

        # Also verify signal handlers are restored even if an unexpected exception aborts the run.
        def boom_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            if "query" in cmd:
                raise RuntimeError("unexpected runner crash")
            return _completed(cmd, returncode=0)

        with self.assertRaises(RuntimeError):
            sql_dry_run.run_validation(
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
                runner=boom_runner,
            )
        self.assertIs(signal.getsignal(signal.SIGINT), orig_sigint)
        self.assertIs(signal.getsignal(sig_to_test), orig_sig)

    def test_main_interrupted_ephemeral_emits_teardown_json_and_signal_exit_code(self) -> None:
        def interrupt_on_query(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            if "query" in cmd:
                raise sql_dry_run._ValidationInterrupted(15)
            return _completed(cmd, returncode=0)

        out_buf, err_buf = io.StringIO(), io.StringIO()
        with mock.patch.object(
            sql_dry_run.subprocess,
            "run",
            side_effect=AssertionError("real subprocess.run must not be invoked"),
        ):
            with mock.patch.object(sql_dry_run, "_default_runner", side_effect=interrupt_on_query):
                with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                    rc = sql_dry_run.main([
                        "--project",
                        "my-gcp-project",
                        "--bootstrap-ephemeral",
                        "--bq-bin",
                        "/fake/bq",
                        "--json",
                    ])
        self.assertEqual(rc, 128 + 15)
        payload = json.loads(out_buf.getvalue())
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["interrupted_signal"], 15)
        self.assertEqual(
            payload["ephemeral_datasets_deleted"],
            payload["ephemeral_datasets_created"],
        )
        self.assertEqual(payload["teardown_errors"], [])

    def test_main_midrun_oserror_preserves_teardown_metadata_in_json(self) -> None:
        # Regression: an OSError during bq query after ephemeral dataset creation MUST
        # tear down the temporary datasets and preserve teardown metadata in --json.
        def oserror_on_query(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            if "query" in cmd:
                raise OSError("temporary bq pipe failure")
            return _completed(cmd, returncode=0)

        out_buf, err_buf = io.StringIO(), io.StringIO()
        with mock.patch.object(
            sql_dry_run.subprocess,
            "run",
            side_effect=AssertionError("real subprocess.run must not be invoked"),
        ):
            with mock.patch.object(sql_dry_run, "_default_runner", side_effect=oserror_on_query):
                with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                    rc = sql_dry_run.main([
                        "--project",
                        "my-gcp-project",
                        "--bootstrap-ephemeral",
                        "--split-datasets",
                        "--bq-bin",
                        "/fake/bq",
                        "--json",
                    ])
        self.assertEqual(rc, 1)
        payload = json.loads(out_buf.getvalue())
        self.assertNotIn("error", payload)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["statements_checked"], 1)
        self.assertEqual(payload["statements_failed"], 1)
        self.assertIn("temporary bq pipe failure", payload["results"][0]["error"])
        self.assertEqual(len(payload["ephemeral_datasets_created"]), 2)
        self.assertEqual(
            payload["ephemeral_datasets_deleted"],
            [payload["dataset"], payload["raw_dataset"]],
        )
        self.assertEqual(payload["teardown_errors"], [])

    @unittest.skipIf(os.name == "nt", "POSIX exec + SIGTERM cancellation test")
    def test_posix_exec_bash_cancellation_runs_teardown_and_emits_report(self) -> None:
        bash_bin = shutil.which("bash")
        if not bash_bin:
            self.skipTest("bash not available on PATH")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log_file = root / "bq_calls.jsonl"
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as ready_sock:
                ready_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                ready_sock.bind(("127.0.0.1", 0))
                ready_sock.listen(4)
                ready_port = ready_sock.getsockname()[1]
                stub_py = root / "fake_bq.py"
                stub_py.write_text(
                    "import json, signal, socket, sys, time\n"
                    "from pathlib import Path\n"
                    f"log_path = Path({str(log_file)!r})\n"
                    "argv = sys.argv[1:]\n"
                    "with log_path.open('a', encoding='utf-8') as fh:\n"
                    "    fh.write(json.dumps(argv) + '\\n')\n"
                    "if 'query' in argv:\n"
                    f"    with socket.create_connection(('127.0.0.1', {ready_port}), timeout=5) as s:\n"
                    "        s.sendall(b'R')\n"
                    "    if hasattr(signal, 'alarm') and hasattr(signal, 'pause'):\n"
                    "        signal.alarm(30)\n"
                    "        signal.pause()\n"
                    "    else:\n"
                    "        time.sleep(30)\n"
                    "print(json.dumps({'statistics': {'totalBytesProcessed': '0'}}))\n",
                    encoding="utf-8",
                )
                stub_bq = root / "fake_bq"
                stub_bq.write_text(
                    "#!/bin/sh\n"
                    f"exec {shlex.quote(sys.executable)} -B {shlex.quote(str(stub_py))} \"$@\"\n",
                    encoding="utf-8",
                )
                stub_bq.chmod(0o755)

                proc = subprocess.Popen(
                    [
                        bash_bin,
                        "-c",
                        'exec "$1" -B "$2" --project demo-proj --sql-dir "$3" '
                        '--bootstrap-ephemeral --split-datasets --bq-bin "$4" --json',
                        "_",
                        sys.executable,
                        str(_CLI_PATH),
                        str(_SQL_DIR),
                        str(stub_bq),
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )

                def _watch_early_exit() -> None:
                    proc.wait()
                    try:
                        with socket.create_connection(("127.0.0.1", ready_port), timeout=1.0) as s:
                            s.sendall(b"X")
                    except OSError:
                        pass

                watcher = threading.Thread(target=_watch_early_exit, daemon=True)
                watcher.start()
                try:
                    ready_sock.settimeout(10.0)
                    try:
                        conn, _ = ready_sock.accept()
                    except (socket.timeout, TimeoutError):
                        self.fail("Timed out waiting for stub bq query to start")
                    with conn:
                        conn.settimeout(2.0)
                        tag = conn.recv(1)
                    if tag != b"R":
                        stdout, stderr = proc.communicate(timeout=5)
                        self.fail(
                            f"Process exited before query started (rc={proc.returncode}): "
                            f"stdout={stdout!r} stderr={stderr!r}"
                        )

                    proc.terminate()
                    stdout, stderr = proc.communicate(timeout=15)
                finally:
                    ready_sock.close()
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=5)
                    watcher.join(timeout=2.0)

            self.assertEqual(
                proc.returncode,
                128 + int(signal.SIGTERM),
                f"Expected 128+SIGTERM, got {proc.returncode}; stderr={stderr!r}",
            )
            payload = json.loads(stdout)
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["interrupted_signal"], int(signal.SIGTERM))
            self.assertEqual(len(payload["ephemeral_datasets_created"]), 2)
            self.assertEqual(
                payload["ephemeral_datasets_deleted"],
                [payload["dataset"], payload["raw_dataset"]],
            )
            self.assertEqual(payload["teardown_errors"], [])

            logged = [
                json.loads(line)
                for line in log_file.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            rm_logged = [argv for argv in logged if "rm" in argv]
            self.assertEqual(len(rm_logged), 2)
            self.assertEqual(rm_logged[0][-1], f"demo-proj:{payload['dataset']}")
            self.assertEqual(rm_logged[1][-1], f"demo-proj:{payload['raw_dataset']}")

    def test_bootstrap_ddl_dry_run_and_exec_failure_break_early_and_cleanup(self) -> None:
        # 1. Bootstrap DDL dry-run fails -> stops at statement 1, never runs live exec, runs rm.
        dry_fail_calls: list[list[str]] = []

        def ddl_dry_fail_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            dry_fail_calls.append(list(cmd))
            if "query" in cmd and "--dry_run" in cmd:
                return _completed(cmd, returncode=1, stdout="BigQuery error: Invalid DDL syntax")
            return _completed(cmd, returncode=0)

        dry_fail_report = sql_dry_run.run_validation(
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
            runner=ddl_dry_fail_runner,
        )
        self.assertFalse(dry_fail_report["ok"])
        self.assertEqual(dry_fail_report["statements_checked"], 1)
        self.assertEqual(dry_fail_report["statements_failed"], 1)
        self.assertIsNone(dry_fail_report["total_bytes_processed"])
        self.assertEqual(dry_fail_report["bytes_processed_unknown_count"], 0)
        self.assertFalse(dry_fail_report["results"][0]["dry_run_ok"])
        self.assertFalse(any("query" in c and "--dry_run" not in c for c in dry_fail_calls))
        self.assertEqual(
            dry_fail_report["ephemeral_datasets_deleted"],
            dry_fail_report["ephemeral_datasets_created"],
        )
        dry_fail_md = sql_dry_run.format_markdown_summary(dry_fail_report)
        self.assertNotIn("**Total bytes (dry-run):**", dry_fail_md)
        self.assertIn("| FAIL | - |", dry_fail_md)

        # 2a. Bootstrap DDL dry-run passes with known 0 bytes, live execution fails ->
        # preserves exact int 0 in total_bytes_processed and Markdown summary.
        exec_fail_calls: list[list[str]] = []

        def ddl_exec_fail_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            exec_fail_calls.append(list(cmd))
            if "query" in cmd and "--dry_run" not in cmd:
                return _completed(cmd, returncode=1, stdout="BigQuery error: Quota exceeded")
            return _completed(cmd, returncode=0, stdout='{"statistics":{"totalBytesProcessed":"0"}}')

        exec_fail_report = sql_dry_run.run_validation(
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
            runner=ddl_exec_fail_runner,
        )
        self.assertFalse(exec_fail_report["ok"])
        self.assertEqual(exec_fail_report["statements_checked"], 1)
        self.assertEqual(exec_fail_report["statements_failed"], 1)
        self.assertEqual(exec_fail_report["total_bytes_processed"], 0)
        self.assertEqual(exec_fail_report["bytes_processed_unknown_count"], 0)
        self.assertTrue(exec_fail_report["results"][0]["dry_run_ok"])
        self.assertIn("Bootstrap execution failed", exec_fail_report["results"][0]["error"])
        exec_fail_md = sql_dry_run.format_markdown_summary(exec_fail_report)
        self.assertIn("- **Total bytes (dry-run):** `0`", exec_fail_md)
        self.assertIn("| FAIL | 0 |", exec_fail_md)
        live_cmds = [c for c in exec_fail_calls if "query" in c and "--dry_run" not in c]
        self.assertEqual(len(live_cmds), 1)
        self.assertIn(
            f"--maximum_bytes_billed={sql_dry_run._DEFAULT_BOOTSTRAP_MAX_BYTES_BILLED}",
            live_cmds[0],
        )
        self.assertEqual(
            exec_fail_report["ephemeral_datasets_deleted"],
            exec_fail_report["ephemeral_datasets_created"],
        )

        # 2b. First DDL dry-run returns 0 and succeeds, second dry-run returns {} (missing bytes)
        # before execution fails -> total_bytes_processed is None with 1 unknown dry-run in JSON & MD.
        dry_seen = [0]

        def second_missing_bytes_exec_fail_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            if "query" in cmd and "--dry_run" in cmd:
                dry_seen[0] += 1
                if dry_seen[0] == 2:
                    return _completed(cmd, returncode=0, stdout="{}")
                return _completed(cmd, returncode=0, stdout='{"statistics":{"totalBytesProcessed":"0"}}')
            if "query" in cmd and "--dry_run" not in cmd:
                if dry_seen[0] == 2:
                    return _completed(cmd, returncode=1, stdout="BigQuery error: Execution failed")
                return _completed(cmd, returncode=0, stdout="{}")
            return _completed(cmd, returncode=0)

        missing_exec_report = sql_dry_run.run_validation(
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
            runner=second_missing_bytes_exec_fail_runner,
        )
        self.assertFalse(missing_exec_report["ok"])
        self.assertEqual(missing_exec_report["statements_checked"], 2)
        self.assertEqual(missing_exec_report["statements_passed"], 1)
        self.assertEqual(missing_exec_report["statements_failed"], 1)
        self.assertIsNone(missing_exec_report["total_bytes_processed"])
        self.assertEqual(missing_exec_report["bytes_processed_unknown_count"], 1)
        self.assertTrue(missing_exec_report["results"][1]["dry_run_ok"])
        missing_exec_md = sql_dry_run.format_markdown_summary(missing_exec_report)
        self.assertIn("**Total bytes (dry-run):** unknown (`1` dry-run(s)", missing_exec_md)
        self.assertIn("| FAIL | unknown |", missing_exec_md)

        # 2c. Dry-run estimates 20 MiB and execution is then rejected by the 10 MiB
        # --maximum_bytes_billed cap -> total_bytes_processed keeps 20971520 in JSON & MD.
        dry_seen_cap = [0]

        def cap_exceeded_exec_fail_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            if "query" in cmd and "--dry_run" in cmd:
                dry_seen_cap[0] += 1
                if dry_seen_cap[0] == 2:
                    return _completed(
                        cmd,
                        returncode=0,
                        stdout='{"statistics":{"totalBytesProcessed":"20971520"}}',
                    )
                return _completed(cmd, returncode=0, stdout='{"statistics":{"totalBytesProcessed":"0"}}')
            if "query" in cmd and "--dry_run" not in cmd:
                if dry_seen_cap[0] == 2:
                    return _completed(
                        cmd,
                        returncode=1,
                        stdout="BigQuery error: Query exceeded limit for bytes billed: 10485760",
                    )
                return _completed(cmd, returncode=0, stdout="{}")
            return _completed(cmd, returncode=0)

        cap_fail_report = sql_dry_run.run_validation(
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
            runner=cap_exceeded_exec_fail_runner,
        )
        self.assertFalse(cap_fail_report["ok"])
        self.assertEqual(cap_fail_report["total_bytes_processed"], 20971520)
        self.assertEqual(cap_fail_report["bytes_processed_unknown_count"], 0)
        cap_fail_md = sql_dry_run.format_markdown_summary(cap_fail_report)
        self.assertIn("- **Total bytes (dry-run):** `20971520`", cap_fail_md)
        self.assertIn("| FAIL | 20971520 |", cap_fail_md)

        # 2d. Bootstrap exec TimeoutExpired and OSError preserve dry_run_ok=True and dry-run bytes.
        for exc_label, exc_factory in (
            ("timeout", lambda cmd, t: subprocess.TimeoutExpired(cmd=list(cmd), timeout=t)),
            ("oserror", lambda cmd, _t: OSError("bootstrap pipe failure")),
        ):
            with self.subTest(bootstrap_exec_exc=exc_label):
                def exec_exc_runner(
                    cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
                ) -> subprocess.CompletedProcess[str]:
                    if "query" in cmd and "--dry_run" in cmd:
                        return _completed(
                            cmd,
                            returncode=0,
                            stdout='{"statistics":{"totalBytesProcessed":"4096"}}',
                        )
                    if "query" in cmd and "--dry_run" not in cmd:
                        raise exc_factory(cmd, timeout)
                    return _completed(cmd, returncode=0)

                exc_report = sql_dry_run.run_validation(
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
                    runner=exec_exc_runner,
                )
                self.assertFalse(exc_report["ok"])
                self.assertEqual(exc_report["statements_checked"], 1)
                self.assertEqual(exc_report["statements_failed"], 1)
                self.assertTrue(exc_report["results"][0]["dry_run_ok"])
                self.assertEqual(exc_report["results"][0]["bytes_processed"], 4096)
                self.assertEqual(exc_report["total_bytes_processed"], 4096)
                self.assertEqual(exc_report["bytes_processed_unknown_count"], 0)

        # 2e. Pre-bootstrap wall-clock budget exhaustion (between dry-run and live exec)
        # records a FAIL row with dry_run_ok=True and matching total_bytes_processed.
        pre_clock = [1000.0]

        def pre_budget_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            if "query" in cmd and "--dry_run" in cmd:
                pre_clock[0] += 25.0  # Exhaust 20s budget during dry-run before exec starts.
                return _completed(
                    cmd,
                    returncode=0,
                    stdout='{"statistics":{"totalBytesProcessed":"8192"}}',
                )
            return _completed(cmd, returncode=0)

        with mock.patch.object(sql_dry_run.time, "monotonic", side_effect=lambda: pre_clock[0]):
            pre_budget_report = sql_dry_run.run_validation(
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
                max_duration_s=20.0,
                runner=pre_budget_runner,
            )
        self.assertFalse(pre_budget_report["ok"])
        self.assertIn("budget_error", pre_budget_report)
        self.assertEqual(len(pre_budget_report["results"]), 1)
        self.assertTrue(pre_budget_report["results"][0]["dry_run_ok"])
        self.assertFalse(pre_budget_report["results"][0]["ok"])
        self.assertEqual(pre_budget_report["total_bytes_processed"], 8192)
        self.assertEqual(pre_budget_report["bytes_processed_unknown_count"], 0)
        self.assertEqual(
            pre_budget_report["ephemeral_datasets_deleted"],
            pre_budget_report["ephemeral_datasets_created"],
        )

        # 2f. Signal interruption during the 2nd bootstrap execution keeps totals and
        # unknown counts in strict 1-to-1 sync with dry_run_ok rows (known & missing bytes).
        for case_label, second_stdout, expected_total, expected_unknown in (
            ("known_bytes", '{"statistics":{"totalBytesProcessed":"2000"}}', 3000, 0),
            ("missing_bytes", "{}", None, 1),
        ):
            with self.subTest(interrupt_case=case_label):
                dry_n = [0]
                exec_n = [0]

                def interrupt_second_exec_runner(
                    cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
                ) -> subprocess.CompletedProcess[str]:
                    if "query" in cmd and "--dry_run" in cmd:
                        dry_n[0] += 1
                        if dry_n[0] == 1:
                            return _completed(
                                cmd,
                                returncode=0,
                                stdout='{"statistics":{"totalBytesProcessed":"1000"}}',
                            )
                        return _completed(cmd, returncode=0, stdout=second_stdout)
                    if "query" in cmd and "--dry_run" not in cmd:
                        exec_n[0] += 1
                        if exec_n[0] == 2:
                            raise sql_dry_run._ValidationInterrupted(15)
                        return _completed(cmd, returncode=0, stdout="{}")
                    return _completed(cmd, returncode=0)

                int_report = sql_dry_run.run_validation(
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
                    runner=interrupt_second_exec_runner,
                )
                self.assertFalse(int_report["ok"])
                self.assertEqual(int_report["interrupted_signal"], 15)
                dry_rows = [r for r in int_report["results"] if r["dry_run_ok"]]
                self.assertEqual(len(dry_rows), 2)
                self.assertEqual(int_report["total_bytes_processed"], expected_total)
                self.assertEqual(int_report["bytes_processed_unknown_count"], expected_unknown)
                self.assertEqual(
                    int_report["bytes_processed_unknown_count"],
                    sum(1 for r in dry_rows if r["bytes_processed"] is None),
                )
                if expected_total is not None:
                    self.assertEqual(
                        int_report["total_bytes_processed"],
                        sum(r["bytes_processed"] for r in dry_rows),
                    )
                self.assertIn("Interrupted by signal 15 during bootstrap execution", dry_rows[1]["error"])
                int_md = sql_dry_run.format_markdown_summary(int_report)
                if expected_total is None:
                    self.assertIn("| FAIL | unknown |", int_md)
                    self.assertIn("**Total bytes (dry-run):** unknown (`1` dry-run(s)", int_md)
                else:
                    self.assertIn("- **Total bytes (dry-run):** `3000`", int_md)
                    self.assertIn("| FAIL | 2000 |", int_md)
                self.assertEqual(
                    int_report["ephemeral_datasets_deleted"],
                    int_report["ephemeral_datasets_created"],
                )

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

    def test_budget_exhaustion_stops_early_and_clamps_per_command_timeout(self) -> None:
        recorded: list[tuple[list[str], float]] = []
        clock = [1000.0]

        def fake_monotonic() -> float:
            return clock[0]

        def slow_runner(
            cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
        ) -> subprocess.CompletedProcess[str]:
            recorded.append((list(cmd), timeout))
            if "mk" in cmd:
                clock[0] += 5.0
            elif "query" in cmd and "--dry_run" in cmd:
                clock[0] += 2.5
            elif "query" in cmd and "--dry_run" not in cmd:
                # Advance past max_duration_s after first live bootstrap query.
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
                timeout_s=120.0,
                max_duration_s=20.0,
                runner=slow_runner,
            )
        self.assertFalse(report["ok"])
        self.assertIn("budget_error", report)
        self.assertEqual(report["statements_checked"], 1)
        self.assertEqual(
            report["ephemeral_datasets_deleted"],
            report["ephemeral_datasets_created"],
        )
        # Verify per-command timeouts were clamped to remaining budget (20 -> 15 -> 12.5)
        # while teardown rm uses min(timeout_s, 60.0).
        mk_timeout = [t for c, t in recorded if "mk" in c][0]
        dry_timeout = [t for c, t in recorded if "query" in c and "--dry_run" in c][0]
        exec_timeout = [t for c, t in recorded if "query" in c and "--dry_run" not in c][0]
        rm_timeout = [t for c, t in recorded if "rm" in c][0]
        self.assertEqual(mk_timeout, 20.0)
        self.assertEqual(dry_timeout, 15.0)
        self.assertEqual(exec_timeout, 12.5)
        self.assertEqual(rm_timeout, sql_dry_run._MAX_TEARDOWN_TIMEOUT_S)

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

    def test_teardown_failure_and_exceptions_still_delete_remaining_datasets(self) -> None:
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

        # Raised TimeoutExpired or OSError on first split dataset must still delete the second.
        for exc_factory in (
            lambda cmd, t: subprocess.TimeoutExpired(cmd=list(cmd), timeout=t),
            lambda cmd, t: OSError("temporary bq failure"),
        ):
            with self.subTest(exc=exc_factory(["bq"], 1.0).__class__.__name__):
                rm_count = [0]
                rm_timeouts: list[float] = []

                def rm_exc_runner(
                    cmd: Sequence[str], *, input_text: str | None = None, timeout: float = 120.0
                ) -> subprocess.CompletedProcess[str]:
                    if "rm" in cmd:
                        rm_count[0] += 1
                        rm_timeouts.append(timeout)
                        if rm_count[0] == 1:
                            raise exc_factory(cmd, timeout)
                        return _completed(cmd, returncode=0)
                    return _completed(
                        cmd, returncode=0, stdout='{"statistics":{"totalBytesProcessed":"0"}}'
                    )

                split_report = sql_dry_run.run_validation(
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
                    split_datasets=True,
                    bq_bin="/fake/bq",
                    timeout_s=120.0,
                    runner=rm_exc_runner,
                )
                self.assertFalse(split_report["ok"])
                self.assertEqual(rm_count[0], 2)
                self.assertEqual(len(split_report["teardown_errors"]), 1)
                self.assertEqual(
                    split_report["ephemeral_datasets_deleted"],
                    [split_report["raw_dataset"]],
                )
                self.assertEqual(
                    rm_timeouts,
                    [sql_dry_run._MAX_TEARDOWN_TIMEOUT_S, sql_dry_run._MAX_TEARDOWN_TIMEOUT_S],
                )


class TestSqlDryRunWorkflow(unittest.TestCase):
    """Static security, allowlist, and preflight guards for antigravity-sql-dry-run.yml."""

    @staticmethod
    def _extract_run_blocks(lines: Sequence[str]) -> list[tuple[str, str]]:
        """Extracts ``(step_name, script_text)`` for every multiline ``run: |`` block."""
        blocks: list[tuple[str, str]] = []
        current_name = ""
        i = 0
        n = len(lines)
        while i < n:
            stripped = lines[i].lstrip()
            name_m = re.match(r"^(?:-\s+)?name:\s*(.+?)\s*$", stripped)
            if name_m:
                current_name = name_m.group(1).strip("'\"")
            run_m = re.match(r"^(?:-\s+)?run:\s*[|>][+-]?(?:\s+#.*)?$", stripped)
            if run_m:
                run_indent = len(lines[i]) - len(stripped)
                i += 1
                body_lines: list[str] = []
                body_indent: int | None = None
                while i < n:
                    raw = lines[i]
                    if raw.strip() == "":
                        body_lines.append("")
                        i += 1
                        continue
                    indent = len(raw) - len(raw.lstrip())
                    if indent <= run_indent:
                        break
                    if body_indent is None:
                        body_indent = indent
                    body_lines.append(raw[min(indent, body_indent) :])
                    i += 1
                blocks.append((current_name, "\n".join(body_lines)))
                continue
            i += 1
        return blocks

    def test_workflow_exists_and_meets_security_invariants(self) -> None:
        self.assertTrue(_WORKFLOW_PATH.is_file(), f"Missing {_WORKFLOW_PATH}")
        text = _WORKFLOW_PATH.read_text(encoding="utf-8")
        lines = text.splitlines()

        # 1. Apache-2.0 header in first 25 lines.
        header = "\n".join(lines[:25])
        self.assertIn("Copyright", header)
        self.assertIn("Licensed under the Apache License, Version 2.0", header)

        # 2. Strict allowlist: top-level `on:` MUST contain ONLY `workflow_dispatch`.
        on_keys: set[str] = set()
        in_on = False
        for line in lines:
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            indent = len(line) - len(line.lstrip())
            if indent == 0:
                if re.match(r"^on:\s*(?:#.*)?$", line):
                    in_on = True
                    continue
                if in_on:
                    break
            elif in_on and indent == 2:
                key_m = re.match(r"^([A-Za-z0-9_-]+)\s*:", line.lstrip())
                if key_m:
                    on_keys.add(key_m.group(1))
        self.assertEqual(on_keys, {"workflow_dispatch"})

        # 3. Least-privilege permissions (strict allowlist) and safe concurrency.
        self.assertIn("permissions: {}", text)
        self.assertIn("cancel-in-progress: false", text)
        job_perms: dict[str, str] = {}
        in_job_perms = False
        perms_indent = 0
        for line in lines:
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            indent = len(line) - len(line.lstrip())
            if in_job_perms and indent <= perms_indent:
                in_job_perms = False
            if indent > 0 and re.match(r"^permissions:\s*(?:#.*)?$", line.lstrip()):
                in_job_perms = True
                perms_indent = indent
                continue
            if in_job_perms:
                perm_m = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*([A-Za-z0-9_-]+)", line.lstrip())
                if perm_m:
                    job_perms[perm_m.group(1)] = perm_m.group(2)
        self.assertEqual(job_perms, {"contents": "read", "id-token": "write"})

        # 4. Timeout budget: timeout-minutes leaves explicit headroom above --max-duration
        # for Cloud SDK setup plus up to 4 bounded (60s) split reconcile/delete calls.
        tm_match = re.search(r"(?m)^\s+timeout-minutes:\s*(\d+)\b", text)
        self.assertIsNotNone(tm_match, "Job must declare timeout-minutes")
        timeout_minutes = int(tm_match.group(1))
        md_match = re.search(r"--max-duration\s+(\d+)\b", text)
        self.assertIsNotNone(md_match, "Live step must declare --max-duration")
        max_duration = int(md_match.group(1))
        self.assertGreaterEqual(
            timeout_minutes * 60,
            max_duration + int(4 * sql_dry_run._MAX_TEARDOWN_TIMEOUT_S) + 120,
            "timeout-minutes must leave headroom for setup + up to four bounded teardown calls",
        )

        # 5. Every `uses:` action must be pinned to a full 40-char commit SHA.
        uses_matches = re.findall(r"(?m)^\s*-?\s*uses:\s*([^\s#]+)", text)
        self.assertGreaterEqual(len(uses_matches), 4)
        sha_re = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}\Z")
        for ref in uses_matches:
            self.assertRegex(ref, sha_re, f"Action must be pinned to a 40-char SHA: {ref}")

        # 6. Checkout disables persisted credentials; pinned setup-gcloud runs BEFORE auth.
        self.assertIn("persist-credentials: false", text)
        gcloud_idx = text.index("google-github-actions/setup-gcloud@")
        auth_idx = text.index("google-github-actions/auth@")
        self.assertLess(
            gcloud_idx,
            auth_idx,
            "setup-gcloud must run BEFORE google-github-actions/auth so downloads never run with WIF creds on disk",
        )
        self.assertRegex(
            text[gcloud_idx:auth_idx],
            r'(?m)^\s+version:\s*"\d+\.\d+\.\d+"',
            "setup-gcloud must pin an explicit Cloud SDK version",
        )

        # 7. Live run step uses `exec python3 -B "${args[@]}"` and passes `--queries-only`
        # for existing-dataset mode so documented viewer IAM matches live execution.
        blocks = self._extract_run_blocks(lines)
        self.assertEqual(len(blocks), 2)
        preflight_script = blocks[0][1]
        live_script = blocks[1][1]
        live_non_empty = [ln.strip() for ln in live_script.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        self.assertEqual(live_non_empty[-1], 'exec python3 -B "${args[@]}"')
        self.assertIn("--dataset bqaa_preflight_reporting --raw-dataset bqaa_preflight_raw", preflight_script)
        self.assertIn("--queries-only", live_script)

        # 8. No direct `${{ inputs.* }}` or `${{ github.event.inputs.* }}` inside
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

    @unittest.skipIf(os.name == "nt", "POSIX bash preflight execution test")
    def test_workflow_preflight_ignores_dataset_inputs_when_ephemeral(self) -> None:
        bash_bin = shutil.which("bash")
        if not bash_bin:
            self.skipTest("bash not available on PATH")
        lines = _WORKFLOW_PATH.read_text(encoding="utf-8").splitlines()
        preflight_script = self._extract_run_blocks(lines)[0][1]

        env = os.environ.copy()
        env.update({
            "BQAA_PROJECT": "demo-project",
            "BQAA_DATASET": "bad dataset!",
            "BQAA_RAW_DATASET": "--not-valid",
            "BQAA_TABLE": "agent_events",
            "BQAA_LOCATION": "US",
            "BQAA_BOOTSTRAP_EPHEMERAL": "true",
            "BQAA_SPLIT_DATASETS": "true",
            "BQAA_WIF_CONFIGURED": "true",
        })
        proc = subprocess.run(
            [bash_bin, "-c", preflight_script],
            cwd=str(_REPO_ROOT),
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("Antigravity SQL dry-run [offline]: OK", proc.stdout)

        # WIF fail-closed branch: missing WIF secrets exits 1 with clear error annotation.
        env_no_wif = dict(env)
        env_no_wif["BQAA_WIF_CONFIGURED"] = "false"
        proc_no_wif = subprocess.run(
            [bash_bin, "-c", preflight_script],
            cwd=str(_REPO_ROOT),
            env=env_no_wif,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(proc_no_wif.returncode, 1)
        self.assertIn("::error::Configure BQAA_SQL_WIF_PROVIDER", proc_no_wif.stdout)

        # Split-without-ephemeral guard: exits 2 before running sql_dry_run.py.
        env_bad_split = dict(env)
        env_bad_split["BQAA_BOOTSTRAP_EPHEMERAL"] = "false"
        env_bad_split["BQAA_SPLIT_DATASETS"] = "true"
        proc_bad_split = subprocess.run(
            [bash_bin, "-c", preflight_script],
            cwd=str(_REPO_ROOT),
            env=env_bad_split,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(proc_bad_split.returncode, 2)
        self.assertIn("::error::split_datasets=true requires bootstrap_ephemeral=true", proc_bad_split.stdout)


if __name__ == "__main__":
    unittest.main()
