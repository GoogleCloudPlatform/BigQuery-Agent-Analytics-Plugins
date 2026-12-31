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

"""Unit and loopback E2E tests for ``bqaa_agy.py init-views`` and view REST APIs."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import errno
import http.server
import io
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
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


def _symlink_or_skip(
    test_case: unittest.TestCase,
    src: Path,
    dst: Path,
    *,
    target_is_directory: bool = False,
) -> None:
    """Create a symlink; raise on POSIX failures, skip only on unprivileged Windows."""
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
        winerr = getattr(exc, "winerror", None)
        if winerr == 1314 or exc.errno in (errno.EPERM, errno.ENOSYS):
            test_case.skipTest(f"Unprivileged Windows symlink creation unavailable: {exc}")
        raise


def _remove_symlink(path: Path) -> None:
    """Safely remove a file or directory symlink before TemporaryDirectory teardown."""
    try:
        os.lstat(path)
    except FileNotFoundError:
        return
    if os.name == "nt":
        try:
            os.rmdir(path)
            return
        except OSError:
            pass
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def _deny_os_open(target: Path, on_open: Any = None) -> Any:
    """Patch ``os.open`` to fail with EACCES for ``target``, as Windows does
    for a directory; other paths open normally.

    The patched ``os.open`` is not in ``os.supports_dir_fd``, so readers take
    the plain-path branch that Windows uses. ``on_open`` runs just before the
    error to model an entry swapped after the reader's ``lstat``.
    """
    real_open = os.open
    names = (target, target.resolve())

    def _fake_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        if Path(path) in names:
            if on_open is not None:
                on_open()
            raise PermissionError(errno.EACCES, "Permission denied", str(path))
        return real_open(path, flags, *args, **kwargs)

    return mock.patch.object(os, "open", side_effect=_fake_open)


def _lstat_as_symlink_when(target: Path, active: list[bool]) -> Any:
    """Patch ``os.lstat`` to report ``target`` as a symlink once ``active`` is set."""
    real_lstat = os.lstat
    names = (target, target.resolve())

    def _fake_lstat(path: Any, *args: Any, **kwargs: Any) -> Any:
        if active and Path(path) in names:
            return SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_reparse_tag=0)
        return real_lstat(path, *args, **kwargs)

    return mock.patch.object(os, "lstat", side_effect=_fake_lstat)


_EXPECTED_VIEW_ORDER: tuple[str, ...] = (
    "v_antigravity_events_dedup",
    "v_antigravity_daily_usage_by_project",
    "v_antigravity_daily_usage_by_model",
    "v_antigravity_daily_usage_by_user",
    "v_antigravity_tool_health",
)


class LoopbackViewServer:
    """Loopback BigQuery REST v2 server recording view POST/GET/PATCH calls."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.requests: list[dict[str, Any]] = []
        # Map of (dataset, view_name) -> resource dict (e.g. {"type": "VIEW" | "TABLE"})
        self.existing: dict[tuple[str, str], dict[str, Any]] = {}
        # Optional overrides keyed by (method, dataset, view_name_or_empty)
        self.status_overrides: dict[tuple[str, str, str], list[tuple[int, Any]]] = {}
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

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)

    def _pop_override(
        self, method: str, dataset: str, table_id: str
    ) -> tuple[int, Any] | None:
        for key in (
            (method, dataset, table_id),
            (method, dataset, ""),
            (method, "", ""),
        ):
            queue = self.status_overrides.get(key)
            if queue:
                return queue.pop(0)
        return None

    def _make_handler(self) -> type[http.server.BaseHTTPRequestHandler]:
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _write_json(self, status: int, body: Any) -> None:
                encoded = (
                    body if isinstance(body, str) else json.dumps(body)
                ).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def _parse_path(self) -> tuple[str, str, str]:
                # /bigquery/v2/projects/{p}/datasets/{d}/tables[/{t}]
                m = re.match(
                    r"^/bigquery/v2/projects/([^/]+)/datasets/([^/]+)/tables(?:/([^/?]+))?$",
                    self.path,
                )
                if not m:
                    return "", "", ""
                return m.group(1), m.group(2), m.group(3) or ""

            def _read_body(self) -> dict[str, Any]:
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length) if length > 0 else b""
                if not raw:
                    return {}
                parsed = json.loads(raw.decode("utf-8"))
                return parsed if isinstance(parsed, dict) else {}

            def do_POST(self) -> None:  # noqa: N802
                project, dataset, _ = self._parse_path()
                body = self._read_body()
                ref = body.get("tableReference") if isinstance(body.get("tableReference"), dict) else {}
                table_id = str(ref.get("tableId") or "")
                with parent._lock:
                    parent.requests.append({
                        "method": "POST",
                        "path": self.path,
                        "auth": self.headers.get("Authorization", ""),
                        "project": project,
                        "dataset": dataset,
                        "table_id": table_id,
                        "body": body,
                    })
                    override = parent._pop_override("POST", dataset, table_id)
                    if override is not None:
                        status, resp_body = override
                    elif (dataset, table_id) in parent.existing:
                        status = 409
                        resp_body = {
                            "error": {
                                "code": 409,
                                "message": f"Already Exists: Table {project}:{dataset}.{table_id}",
                                "errors": [{"reason": "duplicate", "message": "Already Exists"}],
                            }
                        }
                    else:
                        parent.existing[(dataset, table_id)] = {
                            "type": "VIEW",
                            "tableReference": ref,
                            "description": body.get("description", ""),
                            "view": body.get("view", {}),
                        }
                        status = 200
                        resp_body = parent.existing[(dataset, table_id)]
                self._write_json(status, resp_body)

            def do_GET(self) -> None:  # noqa: N802
                project, dataset, table_id = self._parse_path()
                with parent._lock:
                    parent.requests.append({
                        "method": "GET",
                        "path": self.path,
                        "auth": self.headers.get("Authorization", ""),
                        "project": project,
                        "dataset": dataset,
                        "table_id": table_id,
                        "body": {},
                    })
                    override = parent._pop_override("GET", dataset, table_id)
                    if override is not None:
                        status, resp_body = override
                    elif (dataset, table_id) in parent.existing:
                        status = 200
                        resp_body = parent.existing[(dataset, table_id)]
                    else:
                        status = 404
                        resp_body = {
                            "error": {
                                "code": 404,
                                "message": f"Not found: Table {project}:{dataset}.{table_id}",
                            }
                        }
                self._write_json(status, resp_body)

            def do_PATCH(self) -> None:  # noqa: N802
                project, dataset, table_id = self._parse_path()
                body = self._read_body()
                if_match = self.headers.get("If-Match")
                with parent._lock:
                    parent.requests.append({
                        "method": "PATCH",
                        "path": self.path,
                        "auth": self.headers.get("Authorization", ""),
                        "project": project,
                        "dataset": dataset,
                        "table_id": table_id,
                        "body": body,
                        "if_match": if_match,
                    })
                    override = parent._pop_override("PATCH", dataset, table_id)
                    current = parent.existing.get((dataset, table_id))
                    if override is not None:
                        status, resp_body = override
                    elif (
                        current is not None
                        and if_match is not None
                        and if_match != current.get("etag")
                    ):
                        status = 412
                        resp_body = {
                            "error": {"code": 412, "message": "Precondition check failed."}
                        }
                    elif (dataset, table_id) in parent.existing:
                        updated = dict(parent.existing[(dataset, table_id)])
                        updated["view"] = body.get("view", updated.get("view", {}))
                        if "description" in body:
                            updated["description"] = body["description"]
                        parent.existing[(dataset, table_id)] = updated
                        status = 200
                        resp_body = updated
                    else:
                        status = 404
                        resp_body = {"error": {"code": 404, "message": "Not found"}}
                self._write_json(status, resp_body)

        return Handler


class ViewValidationAndParsingTests(unittest.TestCase):
    """Tests for identifier validation, SQL DDL parsing, placeholders, and symlinks."""

    def test_valid_identifiers_accepted(self) -> None:
        self.assertEqual(bigquery_rest.validate_gcp_project("my-gcp-project"), "my-gcp-project")
        self.assertEqual(bigquery_rest.validate_gcp_project("demo-gcp"), "demo-gcp")
        self.assertEqual(
            bigquery_rest.validate_gcp_project("example.com:my-proj-1"),
            "example.com:my-proj-1",
        )
        self.assertEqual(bigquery_rest.validate_dataset_id("agent_analytics"), "agent_analytics")
        self.assertEqual(bigquery_rest.validate_dataset_id("_raw_2026"), "_raw_2026")
        self.assertEqual(bigquery_rest.validate_table_id("agent_events"), "agent_events")
        self.assertEqual(bigquery_rest.validate_table_id("agent-events_v2"), "agent-events_v2")
        self.assertEqual(
            bigquery_rest.validate_view_id("v_antigravity_events_dedup"),
            "v_antigravity_events_dedup",
        )

    def test_invalid_identifiers_rejected(self) -> None:
        bad_projects: list[Any] = [
            None,
            "",
            "   ",
            123,
            "My-Project",
            "-leading-dash",
            "trailing-dash-",
            "proj` UNION SELECT 1 --",
            "proj; DROP TABLE x",
            "../other-proj",
            "proj/datasets/x",
            "proj?alt=json",
            "proj#frag",
            "demo-gcp\n",
            "a..b:my-proj",
            ":my-proj",
            "example.com:",
            "proj_underscore",
            "proj_é",
        ]
        for val in bad_projects:
            with self.subTest(project=val):
                with self.assertRaises(ValueError):
                    bigquery_rest.validate_gcp_project(val)

        bad_datasets: list[Any] = [
            None,
            "",
            "   ",
            42,
            "agent-analytics",  # hyphens are illegal in BigQuery dataset IDs
            "ds.evil",
            "ds`x`",
            "../ds",
            "ds/sub",
            "agent_analytics\n",
            "dataset_٦٠",  # Unicode digits must be rejected
            "ds; SELECT 1",
        ]
        for val in bad_datasets:
            with self.subTest(dataset=val):
                with self.assertRaises(ValueError):
                    bigquery_rest.validate_dataset_id(val)

        bad_tables: list[Any] = [
            None,
            "",
            "   ",
            True,
            "-leading-hyphen",
            "--sql-comment",
            "agent_events` --",
            "agent_events; DROP TABLE x",
            "ds.table",
            "../table",
            "agent_events\n",
            "table_٦٠",
        ]
        for val in bad_tables:
            with self.subTest(table=val):
                with self.assertRaises(ValueError):
                    bigquery_rest.validate_table_id(val)

    def test_render_all_five_canonical_views_single_and_recipe_c(self) -> None:
        single = bigquery_rest.render_canonical_views(
            "demo-gcp", "agent_analytics", "agent_events", plugin_root=_PLUGIN_ROOT
        )
        self.assertEqual(tuple(v.name for v in single), _EXPECTED_VIEW_ORDER)
        for v in single:
            self.assertEqual(v.dataset, "agent_analytics")
            self.assertTrue(v.description)
            self.assertFalse(v.query.upper().startswith("CREATE "))
            self.assertTrue(v.query.upper().startswith("WITH "))
            self.assertFalse(v.query.endswith(";"))
            for placeholder in ("{PROJECT}", "{DATASET}", "{RAW_DATASET}", "{TABLE}"):
                self.assertNotIn(placeholder, v.query)
                self.assertNotIn(placeholder, v.description)
            self.assertIsNone(re.search(r"\{[A-Za-z_][A-Za-z0-9_]*\}", v.query))

        self.assertIn("`demo-gcp.agent_analytics.agent_events`", single[0].query)
        for rollup in single[1:]:
            self.assertIn(
                "`demo-gcp.agent_analytics.v_antigravity_events_dedup`", rollup.query
            )

        recipe_c = bigquery_rest.render_canonical_views(
            "example.com:corp-proj",
            "raw_ds",
            "custom_events",
            views_dataset="reporting_ds",
            plugin_root=_PLUGIN_ROOT,
        )
        self.assertEqual(tuple(v.name for v in recipe_c), _EXPECTED_VIEW_ORDER)
        self.assertEqual(recipe_c[0].dataset, "raw_ds")
        self.assertEqual(
            recipe_c[0].full_id, "example.com:corp-proj.raw_ds.v_antigravity_events_dedup"
        )
        self.assertIn("`example.com:corp-proj.raw_ds.custom_events`", recipe_c[0].query)
        for rollup in recipe_c[1:]:
            self.assertEqual(rollup.dataset, "reporting_ds")
            self.assertIn(
                "`example.com:corp-proj.raw_ds.v_antigravity_events_dedup`",
                rollup.query,
            )
            self.assertNotIn(
                "`example.com:corp-proj.reporting_ds.v_antigravity_events_dedup`",
                rollup.query,
            )

    def test_parse_view_sql_template_escaped_quotes_and_options_edge_cases(self) -> None:
        sql = """
        -- Header comment with 'unclosed quote and AS keyword
        /* Block comment with OPTIONS (description = 'ignored') AS */
        CREATE OR REPLACE VIEW `{PROJECT}.{DATASET}.v_test_view`
        OPTIONS (
          friendly_name = 'Ignored',
          description = 'Team''s ''daily'' view (v2) AS summary with \\'backslash\\' quote.'
        )
        AS
        SELECT 1 AS ok FROM `{PROJECT}.{RAW_DATASET}.v_antigravity_events_dedup`;
        """
        desc, query = bigquery_rest.parse_view_sql_template(
            sql, expected_view_name="v_test_view"
        )
        self.assertEqual(
            desc, "Team's 'daily' view (v2) AS summary with 'backslash' quote."
        )
        self.assertEqual(
            query,
            "SELECT 1 AS ok FROM `{PROJECT}.{RAW_DATASET}.v_antigravity_events_dedup`",
        )

    def test_parse_view_sql_template_rejects_malformed_or_multi_statement(self) -> None:
        with self.assertRaises(ValueError):
            bigquery_rest.parse_view_sql_template(
                "CREATE OR REPLACE VIEW `{PROJECT}.{DATASET}.v_a` AS SELECT 1; DROP TABLE x;",
                expected_view_name="v_a",
            )
        with self.assertRaises(ValueError):
            bigquery_rest.parse_view_sql_template(
                "CREATE OR REPLACE VIEW `{PROJECT}.{DATASET}.v_wrong` AS SELECT 1;",
                expected_view_name="v_expected",
            )
        with self.assertRaises(ValueError):
            bigquery_rest.parse_view_sql_template(
                "SELECT 1;",
                expected_view_name="v_a",
            )

    def test_unresolved_placeholder_in_template_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plugin_copy = Path(tmp) / "plugin"
            views_dir = plugin_copy / "sql" / "views"
            shutil.copytree(_PLUGIN_ROOT / "sql" / "views", views_dir)
            target = views_dir / "v_antigravity_tool_health.sql"
            text = target.read_text(encoding="utf-8")
            target.write_text(
                text.replace(
                    "WHERE event_type = 'TOOL_COMPLETED'",
                    "WHERE event_type = '{UNKNOWN_TOKEN}'",
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "Unresolved SQL placeholder"):
                bigquery_rest.render_canonical_views(
                    "demo-gcp", "agent_analytics", "agent_events", plugin_root=plugin_copy
                )

    def test_symlinked_sql_template_and_dirs_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            symlinks_to_clean: list[Path] = []
            try:
                # 1. Symlinked SQL template file inside sql/views/
                plugin_sym_file = root / "plugin_sym_file"
                shutil.copytree(_PLUGIN_ROOT / "sql" / "views", plugin_sym_file / "sql" / "views")
                outside = root / "outside.sql"
                outside.write_text(
                    (_PLUGIN_ROOT / "sql" / "views" / "v_antigravity_tool_health.sql").read_text(
                        encoding="utf-8"
                    ),
                    encoding="utf-8",
                )
                victim = plugin_sym_file / "sql" / "views" / "v_antigravity_tool_health.sql"
                victim.unlink()
                _symlink_or_skip(self, outside, victim, target_is_directory=False)
                symlinks_to_clean.append(victim)
                with self.assertRaisesRegex(ValueError, "Refusing symlink"):
                    bigquery_rest.render_canonical_views(
                        "demo-gcp", "agent_analytics", "agent_events", plugin_root=plugin_sym_file
                    )

                # 2. Symlinked sql/views directory
                plugin_sym_dir = root / "plugin_sym_dir"
                (plugin_sym_dir / "sql").mkdir(parents=True)
                real_views = root / "real_views"
                shutil.copytree(_PLUGIN_ROOT / "sql" / "views", real_views)
                views_link = plugin_sym_dir / "sql" / "views"
                _symlink_or_skip(self, real_views, views_link, target_is_directory=True)
                symlinks_to_clean.append(views_link)
                with self.assertRaisesRegex(ValueError, "Refusing symlink"):
                    bigquery_rest.render_canonical_views(
                        "demo-gcp", "agent_analytics", "agent_events", plugin_root=plugin_sym_dir
                    )

                # 2b. Symlinked sql/ parent directory
                plugin_sym_sql = root / "plugin_sym_sql"
                plugin_sym_sql.mkdir(parents=True)
                real_sql = root / "real_sql"
                shutil.copytree(_PLUGIN_ROOT / "sql" / "views", real_sql / "views")
                sql_link = plugin_sym_sql / "sql"
                _symlink_or_skip(self, real_sql, sql_link, target_is_directory=True)
                symlinks_to_clean.append(sql_link)
                with self.assertRaisesRegex(ValueError, "Refusing symlink"):
                    bigquery_rest.render_canonical_views(
                        "demo-gcp", "agent_analytics", "agent_events", plugin_root=plugin_sym_sql
                    )

                # 3. Symlinked plugin_root pointing to a real plugin dir IS allowed (README Option 2)
                real_plugin = root / "real_plugin"
                shutil.copytree(_PLUGIN_ROOT / "sql" / "views", real_plugin / "sql" / "views")
                linked_plugin = root / "linked_plugin"
                _symlink_or_skip(self, real_plugin, linked_plugin, target_is_directory=True)
                symlinks_to_clean.append(linked_plugin)
                views = bigquery_rest.render_canonical_views(
                    "demo-gcp", "agent_analytics", "agent_events", plugin_root=linked_plugin
                )
                self.assertEqual(len(views), 5)
            finally:
                for link in reversed(symlinks_to_clean):
                    _remove_symlink(link)

    def test_windows_junction_and_confinement_and_symlink_loop_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plugin_copy = Path(tmp) / "plugin"
            shutil.copytree(_PLUGIN_ROOT / "sql" / "views", plugin_copy / "sql" / "views")
            views_dir = plugin_copy.resolve() / "sql" / "views"
            sql_dir = plugin_copy.resolve() / "sql"

            # 1. os.path.isjunction returning True on sql/views is refused
            with mock.patch.object(
                os.path,
                "isjunction",
                side_effect=lambda p: Path(p) == views_dir,
                create=True,
            ):
                with self.assertRaisesRegex(ValueError, "Refusing symlink or junction"):
                    bigquery_rest.render_canonical_views(
                        "demo-gcp", "agent_analytics", "agent_events", plugin_root=plugin_copy
                    )

            # 2. Windows IO_REPARSE_TAG_MOUNT_POINT (0xA0000003) on sql/ is refused
            real_lstat = os.lstat

            def _fake_junction_lstat(path: Any, *args: Any, **kwargs: Any) -> Any:
                st = real_lstat(path, *args, **kwargs)
                if Path(path) == sql_dir:
                    return SimpleNamespace(
                        st_mode=stat.S_IFDIR | 0o755,
                        st_reparse_tag=0xA0000003,
                    )
                return st

            with mock.patch.object(os, "lstat", side_effect=_fake_junction_lstat):
                with self.assertRaisesRegex(ValueError, "Refusing symlink or junction"):
                    bigquery_rest.render_canonical_views(
                        "demo-gcp", "agent_analytics", "agent_events", plugin_root=plugin_copy
                    )

            # 3. Cross-drive / outside-root escape caught by canonical containment
            with mock.patch.object(
                os.path, "commonpath", side_effect=ValueError("Paths don't have the same drive")
            ):
                with self.assertRaisesRegex(ValueError, "escapes canonical root"):
                    bigquery_rest.render_canonical_views(
                        "demo-gcp", "agent_analytics", "agent_events", plugin_root=plugin_copy
                    )

            # 4. Python 3.9-3.12 RuntimeError('Symlink loop') from Path.resolve becomes ValueError
            with mock.patch.object(
                Path, "resolve", side_effect=RuntimeError("Symlink loop from /fake")
            ):
                with self.assertRaisesRegex(ValueError, "Refusing symlink loop"):
                    bigquery_rest.render_canonical_views(
                        "demo-gcp", "agent_analytics", "agent_events", plugin_root=plugin_copy
                    )

    def test_utf8_bom_invalid_utf8_and_non_regular_templates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. Byte-0 UTF-8 BOM is stripped before SQL parsing
            plugin_bom = root / "plugin_bom"
            shutil.copytree(_PLUGIN_ROOT / "sql" / "views", plugin_bom / "sql" / "views")
            bom_target = plugin_bom / "sql" / "views" / "v_antigravity_events_dedup.sql"
            bom_target.write_bytes(b"\xef\xbb\xbf" + bom_target.read_bytes())
            rendered = bigquery_rest.render_canonical_views(
                "demo-gcp", "agent_analytics", "agent_events", plugin_root=plugin_bom
            )
            self.assertEqual(len(rendered), 5)
            self.assertFalse(rendered[0].query.startswith("\ufeff"))

            # 2. Invalid UTF-8 bytes produce a clear ValueError naming the file
            plugin_bad_utf8 = root / "plugin_bad_utf8"
            shutil.copytree(_PLUGIN_ROOT / "sql" / "views", plugin_bad_utf8 / "sql" / "views")
            bad_target = plugin_bad_utf8 / "sql" / "views" / "v_antigravity_tool_health.sql"
            bad_target.write_bytes(b"\xff\xfe\x00invalid-utf8")
            with self.assertRaisesRegex(ValueError, "v_antigravity_tool_health.sql.*not valid UTF-8"):
                bigquery_rest.render_canonical_views(
                    "demo-gcp", "agent_analytics", "agent_events", plugin_root=plugin_bad_utf8
                )

            # 3. Directory in place of a .sql template is refused as non-regular
            plugin_dir_leaf = root / "plugin_dir_leaf"
            shutil.copytree(_PLUGIN_ROOT / "sql" / "views", plugin_dir_leaf / "sql" / "views")
            dir_target = plugin_dir_leaf / "sql" / "views" / "v_antigravity_tool_health.sql"
            dir_target.unlink()
            dir_target.mkdir()
            with self.assertRaisesRegex(ValueError, "Refusing non-regular"):
                bigquery_rest.render_canonical_views(
                    "demo-gcp", "agent_analytics", "agent_events", plugin_root=plugin_dir_leaf
                )

            # 4. POSIX FIFO in place of a .sql template is refused without hanging
            if hasattr(os, "mkfifo"):
                plugin_fifo = root / "plugin_fifo"
                shutil.copytree(_PLUGIN_ROOT / "sql" / "views", plugin_fifo / "sql" / "views")
                fifo_target = plugin_fifo / "sql" / "views" / "v_antigravity_tool_health.sql"
                fifo_target.unlink()
                os.mkfifo(fifo_target)
                with self.assertRaisesRegex(ValueError, "Refusing non-regular"):
                    bigquery_rest.render_canonical_views(
                        "demo-gcp", "agent_analytics", "agent_events", plugin_root=plugin_fifo
                    )

    def test_denied_template_open_is_reclassified_with_lstat(self) -> None:
        # Windows os.open() fails with EACCES on a directory instead of opening
        # it, so fstat() never sees it. Only a real permission problem on a
        # regular file may surface as PermissionError.
        name = "v_antigravity_tool_health.sql"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def _plugin_copy(label: str) -> tuple[Path, Path]:
                plugin = root / label
                shutil.copytree(_PLUGIN_ROOT / "sql" / "views", plugin / "sql" / "views")
                return plugin, plugin / "sql" / "views" / name

            def _render(plugin: Path) -> Any:
                return bigquery_rest.render_canonical_views(
                    "demo-gcp", "agent_analytics", "agent_events", plugin_root=plugin
                )

            with self.subTest(case="directory"):
                plugin, target = _plugin_copy("plugin_dir")
                target.unlink()
                target.mkdir()
                with _deny_os_open(target) as fake_open:
                    with self.assertRaisesRegex(
                        ValueError, "Refusing non-regular SQL view template: " + re.escape(name)
                    ):
                        _render(plugin)
                # Refused from lstat() alone, before os.open() is tried.
                opened = {Path(c.args[0]) for c in fake_open.call_args_list}
                self.assertFalse(opened & {target, target.resolve()})

            with self.subTest(case="directory_swapped_in"):
                plugin, target = _plugin_copy("plugin_dir_swap")

                def _swap_to_dir() -> None:
                    target.unlink()
                    target.mkdir()

                with _deny_os_open(target, on_open=_swap_to_dir):
                    with self.assertRaisesRegex(
                        ValueError, "Refusing non-regular SQL view template: " + re.escape(name)
                    ):
                        _render(plugin)

            with self.subTest(case="symlink_swapped_in"):
                plugin, target = _plugin_copy("plugin_swap")
                swapped: list[bool] = []
                with _lstat_as_symlink_when(target, swapped), _deny_os_open(
                    target, on_open=lambda: swapped.append(True)
                ):
                    with self.assertRaisesRegex(
                        ValueError, "Refusing symlink SQL view template: " + re.escape(name)
                    ):
                        _render(plugin)

            with self.subTest(case="regular_file"):
                plugin, target = _plugin_copy("plugin_denied")
                with _deny_os_open(target):
                    with self.assertRaises(PermissionError) as ctx:
                        _render(plugin)
                self.assertEqual(ctx.exception.errno, errno.EACCES)

            with self.subTest(case="vanished"):
                plugin, target = _plugin_copy("plugin_vanished")
                with _deny_os_open(target, on_open=target.unlink):
                    with self.assertRaises(PermissionError) as ctx:
                        _render(plugin)
                self.assertEqual(ctx.exception.errno, errno.EACCES)

    def test_mutation_response_requires_view_type_and_full_table_reference(self) -> None:
        # A 2xx insert/patch body only counts as success when it names a VIEW
        # and the exact project, dataset, and table that were requested.
        ref = {"projectId": "demo-gcp", "datasetId": "agent_analytics", "tableId": "v_x"}

        def _without(key: str) -> dict[str, Any]:
            return {k: v for k, v in ref.items() if k != key}

        def _validate(body: dict[str, Any], operation: str) -> str | None:
            return bigquery_rest._validate_view_mutation_response(
                body,
                expected_project="demo-gcp",
                expected_dataset="agent_analytics",
                expected_view="v_x",
                operation=operation,
                status=200,
            )

        bad_bodies: tuple[tuple[str, dict[str, Any], str], ...] = (
            ("missing_type", {"tableReference": ref}, "expected VIEW resource type"),
            ("null_type", {"type": None, "tableReference": ref}, "expected VIEW resource type"),
            (
                "table_id_only",
                {"tableReference": {"tableId": "v_x"}},
                "missing tableReference.datasetId",
            ),
            (
                "missing_dataset_id",
                {"type": "VIEW", "tableReference": _without("datasetId")},
                "missing tableReference.datasetId",
            ),
            (
                "empty_dataset_id",
                {"type": "VIEW", "tableReference": {**ref, "datasetId": " "}},
                "missing tableReference.datasetId",
            ),
            (
                "missing_project_id",
                {"type": "VIEW", "tableReference": _without("projectId")},
                "missing tableReference.projectId",
            ),
            (
                "non_string_project_id",
                {"type": "VIEW", "tableReference": {**ref, "projectId": 7}},
                "missing tableReference.projectId",
            ),
        )
        for operation in ("tables.insert", "tables.patch"):
            for label, body, expected in bad_bodies:
                with self.subTest(operation=operation, case=label):
                    reason = _validate(body, operation)
                    self.assertIsNotNone(reason)
                    self.assertIn(f"invalid {operation} response body", str(reason))
                    self.assertIn(expected, str(reason))
            with self.subTest(operation=operation, case="valid"):
                self.assertIsNone(_validate({"type": "VIEW", "tableReference": ref}, operation))
                self.assertIsNone(
                    _validate(
                        {
                            "kind": "bigquery#table",
                            "type": "view",
                            "tableReference": {
                                "projectId": "Demo-GCP",
                                "datasetId": "Agent_Analytics",
                                "tableId": "V_X",
                            },
                        },
                        operation,
                    )
                )

    def test_googlesql_hash_comments_triple_quotes_and_trailing_comments(self) -> None:
        # 1. GoogleSQL # line comments, triple-quoted OPTIONS description with interior quotes & ';',
        #    triple-quoted query literal with ';', and trailing SQL comments after final ';'.
        sql = '''
# Leading hash comment; ignored
CREATE OR REPLACE VIEW `{PROJECT}.{DATASET}.v_g_sql`
OPTIONS (
  # hash comment inside OPTIONS
  description = """View for "agent_events"; v2"""
)
AS
# hash comment before query; ignored
SELECT
  """triple "quoted"; literal""" AS a,
  \'\'\'single \'triple\'; literal\'\'\' AS b  # donor's note; todo
FROM `{PROJECT}.{RAW_DATASET}.agent_events`;
-- trailing dash comment
# trailing hash comment
/* trailing block comment */
'''
        desc, query = bigquery_rest.parse_view_sql_template(
            sql, expected_view_name="v_g_sql"
        )
        self.assertEqual(desc, 'View for "agent_events"; v2')
        self.assertTrue(query.lstrip().startswith("# hash comment"))
        self.assertFalse(query.rstrip().endswith(";"))
        self.assertIn('"""triple "quoted"; literal"""', query)
        self.assertNotIn("trailing dash comment", query)

        # 2. Trailing comment followed by a second statement is still rejected
        with self.assertRaisesRegex(ValueError, "single SELECT/WITH"):
            bigquery_rest.parse_view_sql_template(
                "CREATE VIEW v_two AS SELECT 1; -- ok\nSELECT 2;",
                expected_view_name="v_two",
            )

        # 3. Trailing duplicate semicolon is rejected
        with self.assertRaisesRegex(ValueError, "single SELECT/WITH"):
            bigquery_rest.parse_view_sql_template(
                "CREATE VIEW v_dup AS SELECT 1; ;",
                expected_view_name="v_dup",
            )

        # 4. Unterminated triple-quoted string is rejected
        with self.assertRaisesRegex(ValueError, "Unterminated triple-quoted"):
            bigquery_rest.parse_view_sql_template(
                'CREATE VIEW v_bad AS SELECT """unterminated;',
                expected_view_name="v_bad",
            )

        # 5. Unterminated block comment after final ';' is rejected
        with self.assertRaisesRegex(ValueError, "Unterminated block comment"):
            bigquery_rest.parse_view_sql_template(
                "CREATE VIEW v_c AS SELECT 1; /* oops",
                expected_view_name="v_c",
            )

    def test_api_base_rejects_query_fragment_and_userinfo(self) -> None:
        bad_bases = (
            "https://bigquery.googleapis.com/bigquery/v2?foo=bar",
            "https://bigquery.googleapis.com/bigquery/v2?",
            "https://bigquery.googleapis.com/bigquery/v2#frag",
            "https://bigquery.googleapis.com/bigquery/v2#",
            "https://user:pass@bigquery.googleapis.com/bigquery/v2",
            "https://@bigquery.googleapis.com/bigquery/v2",
            "http://user@127.0.0.1:8080/bigquery/v2",
            "http://127.0.0.1:8080/bigquery/v2?x=1",
        )
        for bad in bad_bases:
            with self.subTest(api_base=bad):
                with self.assertRaises(bigquery_rest.TransportError):
                    bigquery_rest._validate_view_api_base(bad)


class InitViewsCliAndRestTests(unittest.TestCase):
    """Loopback HTTP and subprocess CLI tests for ``bqaa_agy.py init-views``."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.workspace = self.root / "work" / "demo-app"
        self.workspace.mkdir(parents=True)
        self.config_path = self.home / ".gemini" / "config" / "bqaa.json"
        self.spool_dir = self.root / "spool"
        self.server = LoopbackViewServer()
        for patcher in (
            mock.patch.object(os, "fsync", lambda _fd: None),
            mock.patch.object(state, "_fsync_dir", lambda _path: None),
            mock.patch.object(spool, "_fsync_dir", lambda _path: None),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def tearDown(self) -> None:
        self.server.close()
        self.tmp.cleanup()

    def _write_config(
        self,
        *,
        gcp_project: str = "demo-gcp",
        dataset: str = "agent_analytics",
        table: str = "agent_events",
        dry_run: bool = False,
        extra_defaults: dict[str, Any] | None = None,
    ) -> None:
        defaults: dict[str, Any] = {
            "enabled": True,
            "gcp_project": gcp_project,
            "dataset": dataset,
            "table": table,
            "dry_run": dry_run,
        }
        if extra_defaults:
            defaults.update(extra_defaults)
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps({"version": 1, "defaults": defaults, "projects": {}}, indent=2),
            encoding="utf-8",
        )

    def _run_cli(
        self,
        args: list[str],
        *,
        extra_env: dict[str, str] | None = None,
        include_token: bool = True,
        include_api_base: bool = True,
        in_process: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        (self.root / "tmp").mkdir(exist_ok=True)
        env: dict[str, str] = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(self.home),
            "TMPDIR": str(self.root / "tmp"),
            "PYTHONDONTWRITEBYTECODE": "1",
            "BQAA_SPOOL_DIR": str(self.spool_dir),
            "BQAA_DISABLE_PLUGIN_DATA_DISCOVERY": "1",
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
        if include_token:
            env["BQAA_ACCESS_TOKEN"] = "test-loopback-init-views-token"
        if include_api_base:
            env["BQAA_BIGQUERY_API_BASE"] = self.server.base_url
        if extra_env:
            env.update(extra_env)
        if not in_process or not self.workspace.is_dir():
            return subprocess.run(
                [sys.executable, "-B", str(_CLI_PATH), *args],
                capture_output=True,
                text=True,
                env=env,
                cwd=str(self.workspace),
                check=False,
            )
        prev_cwd = os.getcwd()
        out, err = io.StringIO(), io.StringIO()
        try:
            os.chdir(str(self.workspace))
            with (
                mock.patch.dict(os.environ, env, clear=True),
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

    def test_single_dataset_create_dependency_order_and_idempotent_update(self) -> None:
        self._write_config(gcp_project="demo-gcp", dataset="agent_analytics", table="agent_events")

        # 1. Fresh creation: POST 200 for all 5 views in exact dependency order.
        proc1 = self._run_cli(["init-views", "--json"], in_process=False)
        self.assertEqual(proc1.returncode, 0, proc1.stdout + proc1.stderr)
        data1 = json.loads(proc1.stdout)
        self.assertTrue(data1["ok"])
        self.assertFalse(data1["dry_run"])
        self.assertEqual(data1["action"], "init-views")
        self.assertEqual(data1["raw_dataset"], "agent_analytics")
        self.assertEqual(data1["views_dataset"], "agent_analytics")
        self.assertEqual(
            tuple(v["name"] for v in data1["views"]),
            _EXPECTED_VIEW_ORDER,
        )
        self.assertTrue(all(v["status"] == "created" for v in data1["views"]))

        post_reqs = [r for r in self.server.requests if r["method"] == "POST"]
        self.assertEqual(len(post_reqs), 5)
        self.assertEqual(tuple(r["table_id"] for r in post_reqs), _EXPECTED_VIEW_ORDER)
        for req in post_reqs:
            self.assertEqual(req["auth"], "Bearer test-loopback-init-views-token")
            self.assertEqual(
                req["path"], "/bigquery/v2/projects/demo-gcp/datasets/agent_analytics/tables"
            )
            self.assertIs(req["body"]["view"]["useLegacySql"], False)
            self.assertTrue(req["body"]["description"])
            self.assertFalse(req["body"]["view"]["query"].upper().startswith("CREATE "))

        # 2. Re-run: idempotent update (POST 409 -> GET verify type==VIEW -> PATCH 200).
        self.server.requests.clear()
        proc2 = self._run_cli(["init-views", "--json"])
        self.assertEqual(proc2.returncode, 0, proc2.stdout + proc2.stderr)
        data2 = json.loads(proc2.stdout)
        self.assertTrue(data2["ok"])
        self.assertEqual(tuple(v["name"] for v in data2["views"]), _EXPECTED_VIEW_ORDER)
        self.assertTrue(all(v["status"] == "updated" for v in data2["views"]))

        # Verify exact sequence per view: POST -> GET -> PATCH
        self.assertEqual(len(self.server.requests), 15)
        for i, view_name in enumerate(_EXPECTED_VIEW_ORDER):
            chunk = self.server.requests[i * 3 : (i + 1) * 3]
            self.assertEqual([c["method"] for c in chunk], ["POST", "GET", "PATCH"])
            self.assertEqual([c["table_id"] for c in chunk], [view_name, view_name, view_name])
            self.assertIs(chunk[2]["body"]["view"]["useLegacySql"], False)
            self.assertTrue(chunk[2]["body"]["description"])

    def test_refuses_to_overwrite_base_table_on_409(self) -> None:
        self._write_config(gcp_project="demo-gcp", dataset="agent_analytics", table="agent_events")
        # Seed a base TABLE colliding with v_antigravity_daily_usage_by_project.
        self.server.existing[("agent_analytics", "v_antigravity_daily_usage_by_project")] = {
            "type": "TABLE",
            "tableReference": {
                "projectId": "demo-gcp",
                "datasetId": "agent_analytics",
                "tableId": "v_antigravity_daily_usage_by_project",
            },
        }

        proc = self._run_cli(["init-views", "--json"])
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertFalse(data["ok"])
        self.assertIn("TABLE", data["error"])
        self.assertIn("expected VIEW", data["error"])
        # Dedup succeeded, then collision failed fast before remaining 3 rollups.
        self.assertEqual(len(data["views"]), 2)
        self.assertEqual(data["views"][0]["status"], "created")
        self.assertEqual(data["views"][1]["name"], "v_antigravity_daily_usage_by_project")
        self.assertEqual(data["views"][1]["status"], "error")
        # Crucially: ZERO PATCH requests issued!
        patch_reqs = [r for r in self.server.requests if r["method"] == "PATCH"]
        self.assertEqual(patch_reqs, [])

    def test_refuses_to_overwrite_materialized_view_or_missing_type_on_409(self) -> None:
        for existing_resource in (
            {"type": "MATERIALIZED_VIEW"},
            {"type": "EXTERNAL"},
            {"type": 123},
            {},
        ):
            with self.subTest(resource=existing_resource):
                self.server.requests.clear()
                self.server.existing.clear()
                self.server.existing[("agent_analytics", "v_antigravity_events_dedup")] = (
                    existing_resource
                )
                self._write_config()
                proc = self._run_cli(["init-views", "--json"])
                self.assertEqual(proc.returncode, 1)
                data = json.loads(proc.stdout)
                self.assertFalse(data["ok"])
                self.assertEqual(len(data["views"]), 1)
                self.assertEqual(data["views"][0]["status"], "error")
                self.assertIn("Refusing to overwrite", data["views"][0]["error"])
                self.assertEqual(
                    [r for r in self.server.requests if r["method"] == "PATCH"], []
                )

    def test_recipe_c_views_dataset_split(self) -> None:
        self._write_config(
            gcp_project="demo-gcp",
            dataset="agent_analytics_raw",
            table="agent_events_v2",
        )
        proc = self._run_cli(
            ["init-views", "--views-dataset", "agent_analytics_reporting", "--json"]
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["raw_dataset"], "agent_analytics_raw")
        self.assertEqual(data["views_dataset"], "agent_analytics_reporting")
        self.assertEqual(data["views"][0]["dataset"], "agent_analytics_raw")
        for v in data["views"][1:]:
            self.assertEqual(v["dataset"], "agent_analytics_reporting")
        self.assertTrue(data.get("notes"))
        self.assertIn("Recipe C", data["notes"][0])

        post_reqs = [r for r in self.server.requests if r["method"] == "POST"]
        self.assertEqual(len(post_reqs), 5)
        self.assertEqual(post_reqs[0]["dataset"], "agent_analytics_raw")
        self.assertIn(
            "`demo-gcp.agent_analytics_raw.agent_events_v2`",
            post_reqs[0]["body"]["view"]["query"],
        )
        for req in post_reqs[1:]:
            self.assertEqual(req["dataset"], "agent_analytics_reporting")
            self.assertIn(
                "`demo-gcp.agent_analytics_raw.v_antigravity_events_dedup`",
                req["body"]["view"]["query"],
            )
            self.assertNotIn(
                "`demo-gcp.agent_analytics_reporting.v_antigravity_events_dedup`",
                req["body"]["view"]["query"],
            )

    def test_dry_run_flag_and_config_dry_run_make_zero_token_or_network_calls(self) -> None:
        # 1. --dry-run flag with NO token, malformed access_token_command, and empty PATH.
        self._write_config(
            gcp_project="demo-gcp",
            dataset="agent_analytics",
            table="agent_events",
            dry_run=False,
            extra_defaults={"access_token_command": "unterminated 'quote"},
        )
        proc = self._run_cli(
            ["--json", "init-views", "--dry-run", "--print-sql"],
            include_token=False,
            extra_env={"PATH": ""},
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["ok"])
        self.assertTrue(data["dry_run"])
        self.assertEqual(tuple(v["name"] for v in data["views"]), _EXPECTED_VIEW_ORDER)
        for v in data["views"]:
            self.assertEqual(v["status"], "planned")
            self.assertTrue(v.get("query"))
            self.assertNotIn("{PROJECT}", v["query"])
        self.assertEqual(self.server.requests, [])

        # 2. cfg.dry_run=True without passing --dry-run flag (text output).
        self._write_config(
            gcp_project="demo-gcp",
            dataset="agent_analytics",
            table="agent_events",
            dry_run=True,
            extra_defaults={"access_token_command": "unterminated 'quote"},
        )
        proc_txt = self._run_cli(
            ["init-views"],
            include_token=False,
            extra_env={"PATH": ""},
        )
        self.assertEqual(proc_txt.returncode, 0, proc_txt.stdout + proc_txt.stderr)
        self.assertIn("Init views (dry-run)", proc_txt.stdout)
        self.assertIn("[planned] demo-gcp.agent_analytics.v_antigravity_events_dedup", proc_txt.stdout)
        self.assertEqual(self.server.requests, [])

    def test_init_views_reports_config_warnings(self) -> None:
        """init-views lists the resolved config's warnings, as status does."""
        # A malformed dry_run fails closed to a dry run, and the warning says why.
        self._write_config(extra_defaults={"dry_run": "flase"})
        proc = self._run_cli(["init-views", "--json"], include_token=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["dry_run"])
        self.assertTrue(data["warnings"])
        self.assertTrue(all("dry_run" in w for w in data["warnings"]), data["warnings"])
        proc_txt = self._run_cli(["init-views"], include_token=False)
        self.assertEqual(proc_txt.returncode, 0, proc_txt.stdout + proc_txt.stderr)
        self.assertIn("  warning: Invalid dry_run value", proc_txt.stdout)
        self.assertEqual(self.server.requests, [])
        # A clean config reports none.
        self._write_config(dry_run=True)
        clean = self._run_cli(["init-views", "--json"], include_token=False)
        self.assertEqual(clean.returncode, 0, clean.stdout + clean.stderr)
        self.assertEqual(json.loads(clean.stdout)["warnings"], [])
        clean_txt = self._run_cli(["init-views"], include_token=False)
        self.assertEqual(clean_txt.returncode, 0, clean_txt.stdout + clean_txt.stderr)
        self.assertNotIn("warning:", clean_txt.stdout)

    def test_init_views_keeps_config_warnings_when_validation_fails(self) -> None:
        """A failed check still lists the warnings that explain the config."""
        # The workspace names a project the global config does not allow it to
        # set, so the project stays empty and the views cannot be rendered.
        self._write_config(gcp_project="")
        local = self.workspace / ".agents" / "bqaa.json"
        local.parent.mkdir(parents=True)
        local.write_text(json.dumps({"gcp_project": "ws-proj"}), encoding="utf-8")
        ignored = "Ignored workspace-local destination override key: gcp_project"
        argv = ["init-views", "--workspace", str(self.workspace), "--dry-run"]
        proc = self._run_cli([*argv, "--json"], include_token=False)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        data = json.loads(proc.stdout)
        self.assertFalse(data["ok"])
        self.assertTrue(data["error"])
        self.assertTrue(any(ignored in w for w in data.get("warnings", [])), data)
        proc_txt = self._run_cli(argv, include_token=False)
        self.assertEqual(proc_txt.returncode, 1, proc_txt.stdout + proc_txt.stderr)
        self.assertEqual(proc_txt.stdout, "")
        self.assertTrue(proc_txt.stderr.startswith("error: "), proc_txt.stderr)
        self.assertIn(f"\n  warning: {ignored}", proc_txt.stderr)
        self.assertEqual(self.server.requests, [])

    def test_invalid_or_missing_config_and_views_dataset_rejected_before_network(self) -> None:
        # Missing gcp_project
        self._write_config(gcp_project="", dataset="agent_analytics", table="agent_events")
        proc_missing = self._run_cli(["init-views", "--json"])
        self.assertEqual(proc_missing.returncode, 1)
        self.assertFalse(json.loads(proc_missing.stdout)["ok"])
        self.assertEqual(self.server.requests, [])

        # Malicious table identifier
        self._write_config(
            gcp_project="demo-gcp",
            dataset="agent_analytics",
            table="agent_events` UNION SELECT 1 --",
        )
        proc_bad_tbl = self._run_cli(["init-views", "--json"])
        self.assertEqual(proc_bad_tbl.returncode, 1)
        self.assertFalse(json.loads(proc_bad_tbl.stdout)["ok"])
        self.assertEqual(self.server.requests, [])

        # Empty or invalid --views-dataset
        self._write_config(gcp_project="demo-gcp", dataset="agent_analytics", table="agent_events")
        for bad_arg in ("", "   ", "bad-hyphen", "../escape"):
            with self.subTest(views_dataset=bad_arg):
                proc_bad_vd = self._run_cli(["init-views", "--views-dataset", bad_arg, "--json"])
                self.assertEqual(proc_bad_vd.returncode, 1)
                self.assertFalse(json.loads(proc_bad_vd.stdout)["ok"])
                self.assertEqual(self.server.requests, [])

    def test_http_error_redacts_tokens_and_strips_ansi(self) -> None:
        self._write_config()
        leaked_token = "ya29" + ".super_secret_oauth_token_abcdef123456"
        self.server.status_overrides[("POST", "agent_analytics", "v_antigravity_events_dedup")] = [
            (
                403,
                {
                    "error": {
                        "code": 403,
                        "message": (
                            f"\x1b[31mAccess Denied\x1b[0m for Bearer {leaked_token} "
                            f"access_token={leaked_token}"
                        ),
                    }
                },
            )
        ]

        # JSON output
        proc_json = self._run_cli(["init-views", "--json"])
        self.assertEqual(proc_json.returncode, 1)
        self.assertNotIn(leaked_token, proc_json.stdout + proc_json.stderr)
        self.assertNotIn("\x1b[", proc_json.stdout)
        data = json.loads(proc_json.stdout)
        self.assertFalse(data["ok"])
        self.assertEqual(data["views"][0]["status"], "error")
        # A value that is already a redaction marker keeps it.
        self.assertIn("access_token=[REDACTED:google-oauth-token]", data["error"])

        # Re-arm override for text output
        self.server.status_overrides[("POST", "agent_analytics", "v_antigravity_events_dedup")] = [
            (
                403,
                {
                    "error": {
                        "code": 403,
                        "message": f"\x1b[31mDenied\x1b[0m Bearer {leaked_token}",
                    }
                },
            )
        ]
        proc_txt = self._run_cli(["init-views"])
        self.assertEqual(proc_txt.returncode, 1)
        self.assertNotIn(leaked_token, proc_txt.stdout + proc_txt.stderr)
        self.assertNotIn("\x1b[", proc_txt.stdout)
        self.assertIn("[error]", proc_txt.stdout)

    def test_401_triggers_single_token_refresh_and_succeeds(self) -> None:
        self.server.status_overrides[("POST", "agent_analytics", "v_antigravity_events_dedup")] = [
            (401, {"error": {"code": 401, "message": "Invalid Credentials"}})
        ]
        tokens = ["stale-token-1", "fresh-token-2"]
        provider = bigquery_rest.TokenProvider(token_fetcher=lambda: tokens.pop(0))
        client = bigquery_rest.BigQueryRestClient(
            token_provider=provider, api_base=self.server.base_url
        )
        views = bigquery_rest.render_canonical_views(
            "demo-gcp", "agent_analytics", "agent_events", plugin_root=_PLUGIN_ROOT
        )
        results = client.init_views(views)
        self.assertEqual(len(results), 5)
        self.assertTrue(all(r.status == "created" for r in results))
        self.assertEqual(self.server.requests[0]["auth"], "Bearer stale-token-1")
        self.assertEqual(self.server.requests[1]["auth"], "Bearer fresh-token-2")

    def test_refuses_insecure_non_loopback_http_api_base(self) -> None:
        self._write_config()
        proc = self._run_cli(
            ["init-views", "--json"],
            include_api_base=False,
            extra_env={"BQAA_BIGQUERY_API_BASE": "http://bigquery.example.com/bigquery/v2"},
        )
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertFalse(data["ok"])
        self.assertIn("non-HTTPS", data["error"])
        self.assertEqual(self.server.requests, [])

    def test_cli_refuses_symlinked_sql_template_via_plugin_root(self) -> None:
        self._write_config()
        bad_plugin = self.root / "bad_plugin"
        shutil.copytree(_PLUGIN_ROOT / "sql" / "views", bad_plugin / "sql" / "views")
        external = self.root / "ext.sql"
        external.write_text(
            (_PLUGIN_ROOT / "sql" / "views" / "v_antigravity_events_dedup.sql").read_text(
                encoding="utf-8"
            ),
            encoding="utf-8",
        )
        victim = bad_plugin / "sql" / "views" / "v_antigravity_events_dedup.sql"
        victim.unlink()
        _symlink_or_skip(self, external, victim, target_is_directory=False)
        self.addCleanup(_remove_symlink, victim)

        proc = self._run_cli(
            ["init-views", "--dry-run", "--plugin-root", str(bad_plugin), "--json"]
        )
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertFalse(data["ok"])
        self.assertIn("symlink", data["error"].lower())
        self.assertEqual(self.server.requests, [])

    def test_409_get_and_patch_error_paths_and_invalid_200_body(self) -> None:
        self._write_config()

        # 1. Proxy HTML 200 on POST must NOT be treated as created.
        self.server.status_overrides[("POST", "agent_analytics", "v_antigravity_events_dedup")] = [
            (200, "<html>proxy login</html>")
        ]
        proc_html = self._run_cli(["init-views", "--json"])
        self.assertEqual(proc_html.returncode, 1)
        data_html = json.loads(proc_html.stdout)
        self.assertFalse(data_html["ok"])
        self.assertIn("invalid tables.insert response body", data_html["error"])

        # 2. 409 followed by GET 500 must fail without calling PATCH.
        self.server.requests.clear()
        self.server.existing[("agent_analytics", "v_antigravity_events_dedup")] = {"type": "VIEW"}
        self.server.status_overrides[("GET", "agent_analytics", "v_antigravity_events_dedup")] = [
            (500, {"error": {"code": 500, "message": "backendError"}})
        ]
        proc_get_err = self._run_cli(["init-views", "--json"])
        self.assertEqual(proc_get_err.returncode, 1)
        self.assertFalse(json.loads(proc_get_err.stdout)["ok"])
        self.assertEqual([r for r in self.server.requests if r["method"] == "PATCH"], [])

        # 3. 409 -> GET VIEW -> PATCH 403 fails cleanly with redacted error.
        self.server.requests.clear()
        self.server.status_overrides[("PATCH", "agent_analytics", "v_antigravity_events_dedup")] = [
            (403, {"error": {"code": 403, "message": "bigquery.datasets.update required"}})
        ]
        proc_patch_err = self._run_cli(["init-views", "--json"])
        self.assertEqual(proc_patch_err.returncode, 1)
        data_patch = json.loads(proc_patch_err.stdout)
        self.assertFalse(data_patch["ok"])
        self.assertEqual(data_patch["views"][0]["status"], "error")
        self.assertIn("bigquery.datasets.update required", data_patch["error"])

        # 4. 409 -> GET VIEW -> Proxy HTML 200 on PATCH must NOT be treated as updated.
        self.server.requests.clear()
        self.server.status_overrides[("PATCH", "agent_analytics", "v_antigravity_events_dedup")] = [
            (200, "<html>proxy login</html>")
        ]
        proc_patch_html = self._run_cli(["init-views", "--json"])
        self.assertEqual(proc_patch_html.returncode, 1)
        data_patch_html = json.loads(proc_patch_html.stdout)
        self.assertFalse(data_patch_html["ok"])
        self.assertIn("invalid tables.patch response body", data_patch_html["error"])

    def test_malformed_token_transport_error_redacted_json_and_text(self) -> None:
        self._write_config()
        secret_tok = "ya29" + ".header_injection_secret_987654321"
        opaque_secret = "opaque_secret_token_987654321"
        refresh_like = "1//0g_opaque_refresh_secret_xyz"
        cases = (
            ("ya29_newline", f"x\n{secret_tok}", (secret_tok,)),
            (
                "opaque_crlf_header_inject",
                f"{opaque_secret}\r\nX-Injected: canary_hdr_val",
                (opaque_secret, "canary_hdr_val", "X-Injected"),
            ),
            (
                "opaque_refresh_like_lf",
                f"{refresh_like}\nInjected: 1",
                (refresh_like, "Injected"),
            ),
            (
                "opaque_esc_control",
                f"{opaque_secret}\x1b[31mtail_secret",
                (opaque_secret, "tail_secret"),
            ),
            (
                "opaque_space",
                f"{opaque_secret} injected_space_tail",
                (opaque_secret, "injected_space_tail"),
            ),
            (
                "opaque_tab",
                f"{opaque_secret}\tinjected_tab_tail",
                (opaque_secret, "injected_tab_tail"),
            ),
            (
                "opaque_non_ascii",
                f"{opaque_secret}\u00e9nonascii_tail",
                (opaque_secret, "nonascii_tail"),
            ),
            (
                "opaque_unicode_line_sep",
                f"{opaque_secret}\u2028linesep_tail",
                (opaque_secret, "linesep_tail"),
            ),
        )
        expected_msg = (
            "Invalid OAuth access token (contains disallowed whitespace, "
            "control, or non-ASCII characters)"
        )
        for label, bad_token, forbidden_substrings in cases:
            with self.subTest(case=label):
                self.server.requests.clear()
                proc_json = self._run_cli(
                    ["init-views", "--json"], extra_env={"BQAA_ACCESS_TOKEN": bad_token}
                )
                self.assertEqual(proc_json.returncode, 1)
                self.assertEqual(self.server.requests, [])
                combined_json = proc_json.stdout + proc_json.stderr
                for needle in forbidden_substrings:
                    self.assertNotIn(needle, combined_json)
                data = json.loads(proc_json.stdout)
                self.assertFalse(data["ok"])
                self.assertIn(expected_msg, data["error"])

                proc_txt = self._run_cli(
                    ["init-views"], extra_env={"BQAA_ACCESS_TOKEN": bad_token}
                )
                self.assertEqual(proc_txt.returncode, 1)
                self.assertEqual(self.server.requests, [])
                combined_txt = proc_txt.stdout + proc_txt.stderr
                for needle in forbidden_substrings:
                    self.assertNotIn(needle, combined_txt)
                self.assertIn(expected_msg, combined_txt)

        # In-process TokenProvider and direct client calls reject CR/LF, NUL,
        # space/tab, and non-ASCII tokens without echoing any token text.
        for bad_direct, needle in (
            (f"{opaque_secret}\r\nX-Injected: canary_direct", "canary_direct"),
            (f"{opaque_secret}\x00nul_secret_direct", "nul_secret_direct"),
            (f"{opaque_secret} space_secret_direct", "space_secret_direct"),
            (f"{opaque_secret}\ttab_secret_direct", "tab_secret_direct"),
            (f"{opaque_secret}\u00e9nonascii_direct", "nonascii_direct"),
        ):
            with self.subTest(direct_case=needle):
                tp = bigquery_rest.TokenProvider(env={"BQAA_ACCESS_TOKEN": bad_direct})
                with self.assertRaises(bigquery_rest.TokenError) as cm:
                    tp.get_token()
                self.assertIn(expected_msg, str(cm.exception))
                self.assertNotIn(opaque_secret, str(cm.exception))
                self.assertNotIn(needle, str(cm.exception))

                client = bigquery_rest.BigQueryRestClient(api_base=self.server.base_url)
                res, _ = client.create_or_update_view(
                    "demo-gcp",
                    "agent_analytics",
                    "v_antigravity_events_dedup",
                    "SELECT 1",
                    token=bad_direct,
                )
                self.assertEqual(res.status, "error")
                self.assertIn(expected_msg, res.error)
                self.assertNotIn(opaque_secret, res.error)
                self.assertNotIn(needle, res.error)
                self.assertEqual(self.server.requests, [])

    def test_strict_dry_run_truthiness_and_empty_plugin_root(self) -> None:
        self._write_config()
        # 1. Empty or whitespace-only --plugin-root is rejected before any network call
        for bad_root in ("", "   "):
            with self.subTest(plugin_root=bad_root):
                proc = self._run_cli(
                    ["init-views", "--dry-run", "--plugin-root", bad_root, "--json"]
                )
                self.assertEqual(proc.returncode, 1)
                data = json.loads(proc.stdout)
                self.assertFalse(data["ok"])
                self.assertIn("--plugin-root must not be empty", data["error"])
                self.assertEqual(self.server.requests, [])

        # 2. Non-bool truthy cfg.dry_run ("false") must NOT silently activate dry-run.
        # Clear os.environ hermetically so ambient BQAA_HTTP_ENDPOINT /
        # BQAA_BIGQUERY_API_BASE in a developer shell can never send real POSTs.
        fake_cfg = SimpleNamespace(
            gcp_project="demo-gcp",
            dataset="agent_analytics",
            table="agent_events",
            dry_run="false",
            http_endpoint=self.server.base_url,
            access_token_command=[],
            access_token_command_malformed=False,
        )
        args = argparse.Namespace(
            workspace=str(self.workspace),
            config=str(self.config_path),
            plugin_data=None,
            views_dataset=None,
            plugin_root=str(_PLUGIN_ROOT),
            dry_run=False,
            print_sql=False,
            json=True,
        )
        emitted: list[dict[str, Any]] = []
        hermetic_env = {
            "BQAA_ACCESS_TOKEN": "test-loopback-token",
            "HOME": str(self.home),
            "TMPDIR": str(self.root / "tmp"),
        }
        if os.name == "nt":
            hermetic_env["USERPROFILE"] = str(self.home)
            hermetic_env["TEMP"] = str(self.root / "tmp")
            hermetic_env["TMP"] = str(self.root / "tmp")
        with mock.patch.dict(os.environ, hermetic_env, clear=True), mock.patch.object(
            bqaa_agy, "_get_resolved_config", return_value=fake_cfg
        ), mock.patch.object(
            bqaa_agy,
            "_emit",
            side_effect=lambda payload, **_kw: emitted.append(payload),
        ):
            rc = bqaa_agy._cmd_init_views(args)
        self.assertEqual(rc, 0)
        self.assertEqual(len(emitted), 1)
        self.assertFalse(emitted[0]["dry_run"])
        self.assertTrue(emitted[0]["ok"])
        self.assertEqual(len([r for r in self.server.requests if r["method"] == "POST"]), 5)

    def test_explicit_config_fails_closed_before_auth_and_env_only_works(self) -> None:
        ambient_env = {
            "GOOGLE_CLOUD_PROJECT": "ambient-env-proj",
            "BQAA_DATASET": "ambient_ds",
            "BQAA_TABLE": "ambient_events",
        }

        # (a) Missing explicit --config must fail closed (both JSON and text), zero HTTP.
        missing_cfg = self.root / "does_not_exist.json"
        for as_json in (True, False):
            self.server.requests.clear()
            cmd = ["init-views", "--config", str(missing_cfg)]
            if as_json:
                cmd.append("--json")
            proc = self._run_cli(cmd, extra_env=ambient_env)
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(self.server.requests, [])
            if as_json:
                data = json.loads(proc.stdout)
                self.assertFalse(data["ok"])
                self.assertIn("not found", data["error"].lower())
            else:
                self.assertIn("error:", proc.stderr.lower())
                self.assertNotIn("Traceback", proc.stderr)

        # (b) Malformed JSON (trailing comma) must fail closed (both JSON and text), zero HTTP.
        bad_json_cfg = self.root / "trailing_comma.json"
        bad_json_cfg.write_text(
            '{"version": 1, "defaults": {"gcp_project": "demo-gcp",},}\n',
            encoding="utf-8",
        )
        for as_json in (True, False):
            self.server.requests.clear()
            cmd = ["init-views", "--config", str(bad_json_cfg)]
            if as_json:
                cmd.append("--json")
            proc = self._run_cli(cmd, extra_env=ambient_env)
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(self.server.requests, [])
            if as_json:
                data = json.loads(proc.stdout)
                self.assertFalse(data["ok"])
                self.assertIn("invalid json", data["error"].lower())
            else:
                self.assertIn("invalid json", proc.stderr.lower())
                self.assertNotIn("Traceback", proc.stderr)

        # (c) Non-JSON-object, non-UTF-8, deeply nested (both iterative cap >64
        #     and 15000-deep), oversized (> 1 MiB), directory, empty/whitespace,
        #     and unresolvable ~user --config all fail closed.
        array_cfg = self.root / "array.json"
        array_cfg.write_text('["not", "an", "object"]\n', encoding="utf-8")

        non_utf8_cfg = self.root / "non_utf8.json"
        non_utf8_cfg.write_bytes(
            b'{"version": 1, "defaults": {"gcp_project": "bad\xffproj"}}\n'
        )

        moderate_deep_cfg = self.root / "depth70.json"
        moderate_deep_cfg.write_text(
            '{"a":' * 70 + "1" + "}" * 70, encoding="utf-8"
        )

        deep_cfg = self.root / "deep.json"
        deep_cfg.write_text('{"a":' * 15000 + "1" + "}" * 15000, encoding="utf-8")

        huge_cfg = self.root / "huge.json"
        huge_cfg.write_bytes(b'{"pad":"' + b"x" * (1024 * 1024) + b'"}')

        dir_cfg = self.root / "cfg_dir"
        dir_cfg.mkdir()

        # Direct boundary checks on _exceeds_json_depth (64 allowed, 65 rejected).
        depth64 = json.loads('{"a":' * 64 + "1" + "}" * 64)
        depth65 = json.loads('{"a":' * 65 + "1" + "}" * 65)
        list65 = json.loads("[" * 65 + "1" + "]" * 65)
        self.assertFalse(bqaa_agy._exceeds_json_depth(depth64, 64))
        self.assertTrue(bqaa_agy._exceeds_json_depth(depth65, 64))
        self.assertTrue(bqaa_agy._exceeds_json_depth(list65, 64))

        bad_cases: list[tuple[str, str, str]] = [
            ("non_object", str(array_cfg), "json object"),
            ("non_utf8", str(non_utf8_cfg), "utf-8"),
            ("depth_cap_70", str(moderate_deep_cfg), "invalid json"),
            ("deep_nesting", str(deep_cfg), "invalid json"),
            ("oversized", str(huge_cfg), "exceeds"),
            ("directory", str(dir_cfg), "non-regular"),
            ("empty", "", "--config must not be empty"),
            ("whitespace", "   ", "--config must not be empty"),
        ]
        if os.name != "nt":
            bad_cases.append(
                (
                    "unresolvable_tilde",
                    "~nouser_bqaa_nonexistent/bqaa.json",
                    "invalid --config",
                )
            )
        for label, bad_arg, expected_frag in bad_cases:
            with self.subTest(case=label):
                self.server.requests.clear()
                proc = self._run_cli(
                    ["init-views", "--config", bad_arg, "--json"],
                    extra_env=ambient_env,
                )
                self.assertEqual(proc.returncode, 1)
                self.assertEqual(self.server.requests, [])
                data = json.loads(proc.stdout)
                self.assertFalse(data["ok"])
                self.assertIn(expected_frag, data["error"].lower())

        # (d) Windows junction on explicit --config is refused in-process.
        real_cfg = self.root / "real_bqaa.json"
        real_cfg.write_text(
            json.dumps({"version": 1, "defaults": {"gcp_project": "demo-gcp"}}),
            encoding="utf-8",
        )
        with mock.patch.object(
            os.path,
            "isjunction",
            side_effect=lambda p: Path(p) == real_cfg,
            create=True,
        ):
            with self.assertRaisesRegex(ValueError, "symlink or junction"):
                bqaa_agy._validate_explicit_config_file(real_cfg)

        # (e) Unreadable explicit --config is refused before auth/network (non-root POSIX).
        if os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() != 0:
            unreadable_cfg = self.root / "unreadable.json"
            unreadable_cfg.write_text('{"version": 1}\n', encoding="utf-8")
            os.chmod(unreadable_cfg, 0o000)
            try:
                self.server.requests.clear()
                proc_perm = self._run_cli(
                    ["init-views", "--config", str(unreadable_cfg), "--json"],
                    extra_env=ambient_env,
                )
                self.assertEqual(proc_perm.returncode, 1)
                self.assertEqual(self.server.requests, [])
                self.assertFalse(json.loads(proc_perm.stdout)["ok"])
            finally:
                os.chmod(unreadable_cfg, 0o600)

        # (f) Environment-only use (NO --config passed and no global config file) still works!
        if self.config_path.exists():
            self.config_path.unlink()
        self.server.requests.clear()
        proc_env_only = self._run_cli(["init-views", "--json"], extra_env=ambient_env)
        self.assertEqual(proc_env_only.returncode, 0, proc_env_only.stdout + proc_env_only.stderr)
        data_env = json.loads(proc_env_only.stdout)
        self.assertTrue(data_env["ok"])
        self.assertEqual(data_env["gcp_project"], "ambient-env-proj")
        self.assertEqual(data_env["raw_dataset"], "ambient_ds")
        self.assertEqual(data_env["table"], "ambient_events")
        self.assertEqual(len([r for r in self.server.requests if r["method"] == "POST"]), 5)

        # (g) Symlinked explicit --config is refused before auth/network.
        # Kept last because unprivileged Windows may skip symlink creation.
        link_cfg = self.root / "link_bqaa.json"
        _symlink_or_skip(self, real_cfg, link_cfg, target_is_directory=False)
        self.addCleanup(_remove_symlink, link_cfg)
        self.server.requests.clear()
        proc_sym = self._run_cli(
            ["init-views", "--config", str(link_cfg), "--json"],
            extra_env=ambient_env,
        )
        self.assertEqual(proc_sym.returncode, 1)
        self.assertEqual(self.server.requests, [])
        self.assertIn("symlink", json.loads(proc_sym.stdout)["error"].lower())

    def test_explicit_config_denied_open_is_reclassified_with_lstat(self) -> None:
        # Windows os.open() fails with EACCES on a directory, so an entry
        # swapped after the validator's lstat must still be classified.
        def _config(label: str) -> Path:
            cfg = self.root / f"{label}.json"
            cfg.write_text('{"version": 1}\n', encoding="utf-8")
            return cfg

        with self.subTest(case="directory"):
            static_dir = self.root / "static_dir.json"
            static_dir.mkdir()
            for source in ("--config", "BQAA_CONFIG_PATH"):
                with _deny_os_open(static_dir) as fake_open:
                    with self.assertRaisesRegex(
                        ValueError, f"Refusing non-regular {re.escape(source)} file"
                    ):
                        bqaa_agy._validate_explicit_config_file(static_dir, label=source)
                # Refused from lstat() alone, before os.open() is tried.
                self.assertEqual(fake_open.call_count, 0)

        with self.subTest(case="directory_swapped_in"):
            dir_cfg = _config("swap_to_dir")

            def _swap_to_dir() -> None:
                dir_cfg.unlink()
                dir_cfg.mkdir()

            with _deny_os_open(dir_cfg, on_open=_swap_to_dir):
                with self.assertRaisesRegex(ValueError, "Refusing non-regular --config file"):
                    bqaa_agy._validate_explicit_config_file(dir_cfg)

        with self.subTest(case="symlink_swapped_in"):
            link_cfg = _config("swap_to_link")
            swapped: list[bool] = []
            with _lstat_as_symlink_when(link_cfg, swapped), _deny_os_open(
                link_cfg, on_open=lambda: swapped.append(True)
            ):
                with self.assertRaisesRegex(
                    ValueError, "Refusing symlink or junction --config file"
                ):
                    bqaa_agy._validate_explicit_config_file(link_cfg)

        with self.subTest(case="regular_file"):
            denied_cfg = _config("denied")
            with _deny_os_open(denied_cfg):
                with self.assertRaisesRegex(
                    ValueError, "Cannot read explicit --config file"
                ) as ctx:
                    bqaa_agy._validate_explicit_config_file(denied_cfg)
            self.assertIsInstance(ctx.exception.__cause__, PermissionError)

        with self.subTest(case="vanished"):
            gone_cfg = _config("vanished")
            with _deny_os_open(gone_cfg, on_open=gone_cfg.unlink):
                with self.assertRaisesRegex(
                    ValueError, "Cannot read explicit --config file"
                ) as ctx:
                    bqaa_agy._validate_explicit_config_file(gone_cfg)
            self.assertIsInstance(ctx.exception.__cause__, PermissionError)

    def test_bqaa_config_path_fails_closed_before_auth(self) -> None:
        # A config file named by BQAA_CONFIG_PATH is as explicit as --config:
        # it must never fall back to ambient GOOGLE_CLOUD_PROJECT and deploy.
        ambient_env = {
            "GOOGLE_CLOUD_PROJECT": "ambient-env-proj",
            "BQAA_DATASET": "ambient_ds",
            "BQAA_TABLE": "ambient_events",
        }
        missing_cfg = self.root / "env_missing.json"
        malformed_cfg = self.root / "env_trailing_comma.json"
        malformed_cfg.write_text(
            '{"version": 1, "defaults": {"gcp_project": "demo-gcp",},}\n', encoding="utf-8"
        )
        array_cfg = self.root / "env_array.json"
        array_cfg.write_text('["not", "an", "object"]\n', encoding="utf-8")
        dir_cfg = self.root / "env_cfg_dir"
        dir_cfg.mkdir()
        for label, cfg_file, expected_frag in (
            ("missing", missing_cfg, "not found"),
            ("malformed", malformed_cfg, "invalid json"),
            ("non_object", array_cfg, "json object"),
            ("directory", dir_cfg, "non-regular"),
        ):
            for as_json in (True, False):
                with self.subTest(case=label, json=as_json):
                    self.server.requests.clear()
                    proc = self._run_cli(
                        ["init-views", "--json"] if as_json else ["init-views"],
                        extra_env={**ambient_env, "BQAA_CONFIG_PATH": str(cfg_file)},
                    )
                    self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                    self.assertEqual(self.server.requests, [])
                    self.assertNotIn("Traceback", proc.stderr)
                    if as_json:
                        data = json.loads(proc.stdout)
                        self.assertFalse(data["ok"])
                        error = data["error"]
                    else:
                        error = proc.stderr
                    self.assertIn("BQAA_CONFIG_PATH", error)
                    self.assertIn(expected_frag, error.lower())

        # A valid BQAA_CONFIG_PATH file is used as-is.
        env_cfg = self.root / "env_valid.json"
        env_cfg.write_text(
            json.dumps(
                {
                    "version": 1,
                    "defaults": {
                        "gcp_project": "env-file-proj",
                        "dataset": "env_file_ds",
                        "table": "env_file_events",
                    },
                }
            ),
            encoding="utf-8",
        )
        self.server.requests.clear()
        proc_ok = self._run_cli(
            ["init-views", "--json"], extra_env={"BQAA_CONFIG_PATH": str(env_cfg)}
        )
        self.assertEqual(proc_ok.returncode, 0, proc_ok.stdout + proc_ok.stderr)
        data_ok = json.loads(proc_ok.stdout)
        self.assertTrue(data_ok["ok"])
        self.assertEqual(data_ok["gcp_project"], "env-file-proj")
        self.assertEqual(data_ok["raw_dataset"], "env_file_ds")
        self.assertEqual(data_ok["table"], "env_file_events")
        post_reqs = [r for r in self.server.requests if r["method"] == "POST"]
        self.assertEqual(len(post_reqs), 5)
        self.assertTrue(all(r["project"] == "env-file-proj" for r in post_reqs))

        # --config still takes precedence over BQAA_CONFIG_PATH.
        self.server.requests.clear()
        proc_prec = self._run_cli(
            ["init-views", "--config", str(env_cfg), "--dry-run", "--json"],
            extra_env={"BQAA_CONFIG_PATH": str(missing_cfg)},
        )
        self.assertEqual(proc_prec.returncode, 0, proc_prec.stdout + proc_prec.stderr)
        self.assertEqual(json.loads(proc_prec.stdout)["gcp_project"], "env-file-proj")
        self.assertEqual(self.server.requests, [])

        # A symlinked BQAA_CONFIG_PATH file is refused before auth/network.
        # Kept last because unprivileged Windows may skip symlink creation.
        link_cfg = self.root / "env_link.json"
        _symlink_or_skip(self, env_cfg, link_cfg, target_is_directory=False)
        self.addCleanup(_remove_symlink, link_cfg)
        self.server.requests.clear()
        proc_sym = self._run_cli(
            ["init-views", "--json"],
            extra_env={**ambient_env, "BQAA_CONFIG_PATH": str(link_cfg)},
        )
        self.assertEqual(proc_sym.returncode, 1, proc_sym.stdout + proc_sym.stderr)
        self.assertEqual(self.server.requests, [])
        self.assertIn("symlink", json.loads(proc_sym.stdout)["error"].lower())

    def test_config_file_is_resolved_from_validated_contents(self) -> None:
        # The config file is read once: what was validated is what is used,
        # even if the file is replaced right after validation.
        def _contents(gcp_project: str, dry_run: bool) -> str:
            defaults = {
                "gcp_project": gcp_project,
                "dataset": "agent_analytics",
                "table": "agent_events",
                "dry_run": dry_run,
            }
            return json.dumps({"version": 1, "defaults": defaults})

        real_validate = bqaa_agy._validate_explicit_config_file
        (self.root / "tmp").mkdir(exist_ok=True)
        for source in ("--config", "BQAA_CONFIG_PATH"):
            with self.subTest(source=source):
                cfg_file = self.root / f"validated_{source.strip('-').lower()}.json"
                cfg_file.write_text(_contents("validated-proj", True), encoding="utf-8")
                validated: list[Path] = []

                def _validate_then_swap(
                    path: Path,
                    *a: Any,
                    _cfg: Path = cfg_file,
                    _seen: list[Path] = validated,
                    **kw: Any,
                ) -> Any:
                    result = real_validate(path, *a, **kw)
                    _seen.append(Path(path))
                    _cfg.write_text(_contents("swapped-proj", False), encoding="utf-8")
                    return result

                env = {
                    "BQAA_ACCESS_TOKEN": "test-loopback-token",
                    "BQAA_BIGQUERY_API_BASE": self.server.base_url,
                    "BQAA_SPOOL_DIR": str(self.spool_dir),
                    "HOME": str(self.home),
                    "TMPDIR": str(self.root / "tmp"),
                }
                if os.name == "nt":
                    env["USERPROFILE"] = str(self.home)
                    env["TEMP"] = str(self.root / "tmp")
                    env["TMP"] = str(self.root / "tmp")
                if source == "BQAA_CONFIG_PATH":
                    env["BQAA_CONFIG_PATH"] = str(cfg_file)
                args = argparse.Namespace(
                    workspace=str(self.workspace),
                    config=str(cfg_file) if source == "--config" else None,
                    plugin_data=None,
                    views_dataset=None,
                    plugin_root=str(_PLUGIN_ROOT),
                    dry_run=False,
                    print_sql=False,
                    json=True,
                )
                emitted: list[dict[str, Any]] = []
                self.server.requests.clear()
                with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(
                    bqaa_agy, "_validate_explicit_config_file", side_effect=_validate_then_swap
                ), mock.patch.object(
                    bqaa_agy,
                    "_emit",
                    side_effect=lambda payload, _out=emitted, **_kw: _out.append(payload),
                ):
                    rc = bqaa_agy._cmd_init_views(args)
                self.assertEqual(validated, [cfg_file])
                self.assertEqual(rc, 0)
                self.assertEqual(len(emitted), 1)
                self.assertEqual(emitted[0]["gcp_project"], "validated-proj")
                self.assertTrue(emitted[0]["dry_run"])
                self.assertEqual(self.server.requests, [])

    def test_empty_or_malformed_json_2xx_post_and_patch_rejected(self) -> None:
        self._write_config()
        valid_ref = {
            "projectId": "demo-gcp",
            "datasetId": "agent_analytics",
            "tableId": "v_antigravity_events_dedup",
        }
        bad_post_bodies: tuple[tuple[str, dict[str, Any], str], ...] = (
            ("empty_dict", {}, "invalid tables.insert response body"),
            ("missing_table_ref", {"status": "ok"}, "missing tableReference"),
            ("empty_table_ref", {"tableReference": {}}, "missing tableReference.tableId"),
            (
                "wrong_table_id",
                {"tableReference": {**valid_ref, "tableId": "wrong_view"}, "type": "VIEW"},
                "tableReference.tableId mismatch",
            ),
            (
                "wrong_dataset_id",
                {"tableReference": {**valid_ref, "datasetId": "other_ds"}, "type": "VIEW"},
                "tableReference.datasetId mismatch",
            ),
            (
                "wrong_project_id",
                {"tableReference": {**valid_ref, "projectId": "other-proj"}, "type": "VIEW"},
                "tableReference.projectId mismatch",
            ),
            (
                "wrong_type_table",
                {"tableReference": valid_ref, "type": "TABLE"},
                "expected VIEW",
            ),
            (
                "wrong_kind",
                {"kind": "bigquery#dataset", "tableReference": valid_ref, "type": "VIEW"},
                "unexpected resource kind",
            ),
            ("missing_type", {"tableReference": valid_ref}, "expected VIEW"),
            (
                "table_id_only",
                {"tableReference": {"tableId": "v_antigravity_events_dedup"}},
                "missing tableReference.datasetId",
            ),
            (
                "missing_project_id",
                {
                    "tableReference": {
                        "datasetId": "agent_analytics",
                        "tableId": "v_antigravity_events_dedup",
                    },
                    "type": "VIEW",
                },
                "missing tableReference.projectId",
            ),
        )
        for label, resp_body, expected_err in bad_post_bodies:
            with self.subTest(post_case=label):
                self.server.requests.clear()
                self.server.existing.clear()
                self.server.status_overrides[
                    ("POST", "agent_analytics", "v_antigravity_events_dedup")
                ] = [(200, resp_body)]
                proc = self._run_cli(["init-views", "--json"])
                self.assertEqual(proc.returncode, 1)
                data = json.loads(proc.stdout)
                self.assertFalse(data["ok"])
                self.assertEqual(len(data["views"]), 1)
                self.assertEqual(data["views"][0]["status"], "error")
                self.assertIn(expected_err, data["error"])

        # Empty, partial, non-VIEW, and mismatched 200 responses on PATCH must also fail cleanly.
        for label, resp_body, expected_err in (
            ("patch_empty_dict", {}, "invalid tables.patch response body"),
            ("patch_missing_type", {"tableReference": valid_ref}, "expected VIEW"),
            (
                "patch_table_id_only",
                {"tableReference": {"tableId": "v_antigravity_events_dedup"}},
                "missing tableReference.datasetId",
            ),
            (
                "patch_missing_dataset_id",
                {
                    "tableReference": {
                        "projectId": "demo-gcp",
                        "tableId": "v_antigravity_events_dedup",
                    },
                    "type": "VIEW",
                },
                "missing tableReference.datasetId",
            ),
            (
                "patch_wrong_type",
                {"tableReference": valid_ref, "type": "TABLE"},
                "expected VIEW",
            ),
            (
                "patch_wrong_project_id",
                {"tableReference": {**valid_ref, "projectId": "other-proj"}, "type": "VIEW"},
                "tableReference.projectId mismatch",
            ),
        ):
            with self.subTest(patch_case=label):
                self.server.requests.clear()
                self.server.existing.clear()
                self.server.existing[("agent_analytics", "v_antigravity_events_dedup")] = {
                    "type": "VIEW",
                    "tableReference": valid_ref,
                }
                self.server.status_overrides[
                    ("PATCH", "agent_analytics", "v_antigravity_events_dedup")
                ] = [(200, resp_body)]
                proc = self._run_cli(["init-views", "--json"])
                self.assertEqual(proc.returncode, 1)
                data = json.loads(proc.stdout)
                self.assertFalse(data["ok"])
                self.assertEqual(len(data["views"]), 1)
                self.assertEqual(data["views"][0]["status"], "error")
                self.assertIn(expected_err, data["error"])

    def test_409_update_sends_if_match_with_the_get_etag(self) -> None:
        self._write_config()
        dataset, view = "agent_analytics", "v_antigravity_events_dedup"
        ref = {"projectId": "demo-gcp", "datasetId": dataset, "tableId": view}

        def _patches() -> list[dict[str, Any]]:
            return [r for r in self.server.requests if r["method"] == "PATCH"]

        # 1. The etag from the 409 GET is sent back as If-Match on the PATCH.
        self.server.existing[(dataset, view)] = {
            "type": "VIEW", "tableReference": ref, "etag": "etag-123=="
        }
        proc = self._run_cli(["init-views", "--json"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["views"][0]["status"], "updated")
        self.assertEqual([r["if_match"] for r in _patches()], ["etag-123=="])

        # 2. Without an etag (absent or empty) the PATCH carries no If-Match header.
        # Clear the views that the previous run created so only one view is patched.
        for no_etag in ({}, {"etag": ""}):
            with self.subTest(no_etag=no_etag):
                self.server.requests.clear()
                self.server.existing.clear()
                self.server.existing[(dataset, view)] = {
                    "type": "VIEW", "tableReference": ref, **no_etag
                }
                proc_no_etag = self._run_cli(["init-views", "--json"])
                self.assertEqual(
                    proc_no_etag.returncode, 0, proc_no_etag.stdout + proc_no_etag.stderr
                )
                self.assertEqual([r["if_match"] for r in _patches()], [None])

        # 3. The view changed after the GET: HTTP 412 is an error, never "updated".
        self.server.requests.clear()
        self.server.existing.clear()
        self.server.existing[(dataset, view)] = {
            "type": "VIEW", "tableReference": ref, "etag": "etag-new"
        }
        self.server.status_overrides[("GET", dataset, view)] = [
            (200, {"type": "VIEW", "tableReference": ref, "etag": "etag-old"})
        ]
        proc_412 = self._run_cli(["init-views", "--json"])
        self.assertEqual(proc_412.returncode, 1)
        data_412 = json.loads(proc_412.stdout)
        self.assertFalse(data_412["ok"])
        self.assertEqual(len(data_412["views"]), 1)
        self.assertEqual(data_412["views"][0]["status"], "error")
        self.assertEqual(data_412["views"][0]["status_code"], 412)
        self.assertIn("HTTP 412", data_412["error"])
        self.assertEqual([r["if_match"] for r in _patches()], ["etag-old"])

        # 4. An etag that is not a safe header value fails closed with no PATCH.
        for bad_etag in ("bad\r\nX-Injected: 1", "has space", "\u00e9tag", 12345, " "):
            with self.subTest(etag=repr(bad_etag)):
                self.server.requests.clear()
                self.server.existing.clear()
                self.server.existing[(dataset, view)] = {
                    "type": "VIEW", "tableReference": ref, "etag": bad_etag
                }
                proc_bad = self._run_cli(["init-views", "--json"])
                self.assertEqual(proc_bad.returncode, 1)
                data_bad = json.loads(proc_bad.stdout)
                self.assertEqual(data_bad["views"][0]["status"], "error")
                self.assertIn("invalid etag", data_bad["error"])
                self.assertNotIn("X-Injected", proc_bad.stdout + proc_bad.stderr)
                self.assertEqual(_patches(), [])

        # 5. A 401 refresh retries the PATCH with the same If-Match header.
        self.server.requests.clear()
        self.server.existing[(dataset, view)] = {
            "type": "VIEW", "tableReference": ref, "etag": "etag-123=="
        }
        self.server.status_overrides[("PATCH", dataset, view)] = [
            (401, {"error": {"code": 401, "message": "Invalid Credentials"}})
        ]
        tokens = ["stale-token-1", "fresh-token-2"]
        client = bigquery_rest.BigQueryRestClient(
            token_provider=bigquery_rest.TokenProvider(token_fetcher=lambda: tokens.pop(0)),
            api_base=self.server.base_url,
        )
        res, _ = client.create_or_update_view("demo-gcp", dataset, view, "SELECT 1")
        self.assertEqual(res.status, "updated", res.error)
        self.assertEqual([r["if_match"] for r in _patches()], ["etag-123==", "etag-123=="])
        self.assertEqual(
            [r["auth"] for r in _patches()],
            ["Bearer stale-token-1", "Bearer fresh-token-2"],
        )

    def test_unresolvable_plugin_root_preserves_json_output(self) -> None:
        self._write_config()
        # Platform-independent check: _safe_expanduser converts RuntimeError to ValueError.
        with mock.patch.object(
            bqaa_agy,
            "_expand_user_path",
            side_effect=RuntimeError("Could not determine home directory."),
        ):
            with self.assertRaisesRegex(ValueError, "Invalid --plugin-root path"):
                bqaa_agy._safe_expanduser("~nouser/x", label="--plugin-root")
            with self.assertRaisesRegex(ValueError, "Invalid --config path"):
                bqaa_agy._safe_expanduser("~nouser/bqaa.json", label="--config")

        if os.name == "nt":
            # On Windows, os.path.expanduser("~nouser/x") does not raise RuntimeError;
            # verify the CLI still fails closed with valid JSON and zero traceback.
            bad_root = str(self.root / "missing_plugin_root_win")
            proc_win = self._run_cli(
                ["init-views", "--dry-run", "--plugin-root", bad_root, "--json"]
            )
            self.assertEqual(proc_win.returncode, 1)
            self.assertEqual(self.server.requests, [])
            self.assertNotIn("Traceback", proc_win.stderr)
            self.assertFalse(json.loads(proc_win.stdout)["ok"])
            return

        bad_root = "~nouser_bqaa_nonexistent/x"

        proc_json = self._run_cli(
            ["init-views", "--dry-run", "--plugin-root", bad_root, "--json"]
        )
        self.assertEqual(proc_json.returncode, 1)
        self.assertEqual(self.server.requests, [])
        self.assertNotIn("Traceback", proc_json.stderr)
        data = json.loads(proc_json.stdout)
        self.assertFalse(data["ok"])
        self.assertIn("--plugin-root", data["error"])

        proc_txt = self._run_cli(
            ["init-views", "--dry-run", "--plugin-root", bad_root]
        )
        self.assertEqual(proc_txt.returncode, 1)
        self.assertEqual(self.server.requests, [])
        self.assertNotIn("Traceback", proc_txt.stderr)
        self.assertIn("--plugin-root", proc_txt.stderr)

    def test_case_only_differing_views_dataset_preserves_case_and_warns(self) -> None:
        self._write_config(
            gcp_project="demo-gcp",
            dataset="analytics",
            table="agent_events",
        )
        proc = self._run_cli(
            ["init-views", "--views-dataset", "Analytics", "--json"]
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["raw_dataset"], "analytics")
        self.assertEqual(data["views_dataset"], "Analytics")
        self.assertEqual(data["views"][0]["dataset"], "analytics")
        for v in data["views"][1:]:
            self.assertEqual(v["dataset"], "Analytics")
        self.assertTrue(data.get("notes"))
        note = data["notes"][0]
        self.assertIn("differ only in case", note)
        self.assertIn("case-sensitive by default", note)
        self.assertIn("is_case_insensitive=TRUE", note)
        self.assertIn("Recipe C", note)

        post_reqs = [r for r in self.server.requests if r["method"] == "POST"]
        self.assertEqual(len(post_reqs), 5)
        self.assertEqual(post_reqs[0]["dataset"], "analytics")
        for req in post_reqs[1:]:
            self.assertEqual(req["dataset"], "Analytics")
            self.assertIn(
                "`demo-gcp.analytics.v_antigravity_events_dedup`",
                req["body"]["view"]["query"],
            )

    def test_domain_scoped_project_and_text_output_with_print_sql(self) -> None:
        self._write_config(
            gcp_project="example.com:corp-proj",
            dataset="agent_analytics",
            table="agent_events",
        )
        proc = self._run_cli(["init-views", "--print-sql"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("Init views (ok): 5/5 view(s)", proc.stdout)
        self.assertIn("[created] example.com:corp-proj.agent_analytics.v_antigravity_events_dedup", proc.stdout)
        self.assertIn("--- SQL: example.com:corp-proj.agent_analytics.v_antigravity_tool_health ---", proc.stdout)
        post_reqs = [r for r in self.server.requests if r["method"] == "POST"]
        self.assertEqual(len(post_reqs), 5)
        self.assertEqual(
            post_reqs[0]["path"],
            "/bigquery/v2/projects/example.com%3Acorp-proj/datasets/agent_analytics/tables",
        )

    def test_init_views_unresolvable_tilde_fails_closed(self) -> None:
        """init-views rejects unresolvable tilde paths across flags/env before auth or HTTP."""
        import contextlib  # noqa: PLC0415
        import io  # noqa: PLC0415

        self._write_config(
            gcp_project="demo-gcp",
            dataset="agent_analytics",
            table="agent_events",
        )
        valid_cfg = self.config_path
        valid_ws = self.root / "tilde_valid_ws"
        valid_ws.mkdir(parents=True, exist_ok=True)
        planted_cwd = self.root / "tilde_init_views_cwd"
        planted_cwd.mkdir(parents=True, exist_ok=True)
        cases = (
            (["init-views", "--workspace", "~/ws", "--config", str(valid_cfg), "--dry-run"], {}),
            (["init-views", "--workspace", str(valid_ws), "--config", "~/bqaa.json", "--dry-run"], {}),
            (["init-views", "--workspace", str(valid_ws), "--dry-run"], {"BQAA_CONFIG_PATH": "~/bqaa.json"}),
            (["init-views", "--workspace", str(valid_ws), "--config", str(valid_cfg), "--plugin-root", "~/plug", "--dry-run"], {}),
            (["init-views", "--workspace", str(valid_ws), "--config", str(valid_cfg), "--plugin-data", "~/pd", "--dry-run"], {}),
            (["init-views", "--workspace", str(valid_ws), "--config", str(valid_cfg), "--dry-run"], {"PLUGIN_DATA": "~/pd"}),
        )
        orig_cwd = os.getcwd()
        try:
            os.chdir(planted_cwd)
            with mock.patch.object(
                Path,
                "home",
                side_effect=RuntimeError("Could not determine home directory."),
            ), _patch_passwd_home(None):
                for base_args, extra_env in cases:
                    env_row = {
                        "BQAA_DISABLE_PLUGIN_DATA_DISCOVERY": "1",
                        "TMPDIR": str(self.root),
                        **extra_env,
                    }
                    for as_json in (True, False):
                        argv = [*base_args, "--json"] if as_json else list(base_args)
                        with self.subTest(argv=argv, extra_env=extra_env):
                            self.server.requests.clear()
                            out_buf = io.StringIO()
                            err_buf = io.StringIO()
                            with mock.patch.dict(os.environ, env_row, clear=True):
                                with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                                    rc = bqaa_agy.main(argv)
                            self.assertEqual(rc, 1)
                            self.assertEqual(self.server.requests, [])
                            if as_json:
                                data = json.loads(out_buf.getvalue())
                                self.assertFalse(data["ok"])
                                self.assertTrue(data.get("error"))
                            else:
                                self.assertTrue(err_buf.getvalue().strip())
                                self.assertNotIn("Traceback", err_buf.getvalue())
                            self.assertFalse((planted_cwd / "~").exists())
        finally:
            os.chdir(orig_cwd)

    def test_init_views_default_config_path_needs_a_home_dir(self) -> None:
        """Without --config, init-views refuses a home it cannot find before any request.

        A blank, relative or unset HOME leaves the default config path with an
        unexpanded ~. init-views must then fail like the other commands, not
        skip the global config and create views from an ambient project variable.
        """
        import contextlib  # noqa: PLC0415
        import io  # noqa: PLC0415

        self._write_config(gcp_project="cfg-proj", dataset="cfg_dataset")
        ws = self.root / "default_cfg_ws"
        ws.mkdir()
        cwd = self.root / "default_cfg_cwd"
        cwd.mkdir()
        base_env = {
            "BQAA_DISABLE_PLUGIN_DATA_DISCOVERY": "1",
            "BQAA_SPOOL_DIR": str(self.spool_dir),
            "TMPDIR": str(self.root),
            "BQAA_ACCESS_TOKEN": "test-loopback-init-views-token",
            "BQAA_BIGQUERY_API_BASE": self.server.base_url,
        }

        def run(env_row: dict[str, str], argv: list[str]) -> tuple[int, str, str]:
            self.server.requests.clear()
            out_buf, err_buf = io.StringIO(), io.StringIO()
            with mock.patch.dict(os.environ, env_row, clear=True):
                with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                    rc = bqaa_agy.main(argv)
            return rc, out_buf.getvalue(), err_buf.getvalue()

        orig_cwd = os.getcwd()
        try:
            os.chdir(cwd)
            with _patch_passwd_home(None):
                for home in ("", "rel_home", None):
                    for var in ("GOOGLE_CLOUD_PROJECT", "GCP_PROJECT_ID", "BQAA_PROJECT_ID"):
                        env_row = {**base_env, var: "ambient-proj"}
                        if home is not None:
                            env_row["HOME"] = home
                        for as_json in (True, False):
                            argv = ["init-views", "--workspace", str(ws)]
                            if as_json:
                                argv.append("--json")
                            with self.subTest(home=home, var=var, as_json=as_json):
                                rc, out, err = run(env_row, argv)
                                self.assertEqual(rc, 1, out + err)
                                self.assertEqual(self.server.requests, [])
                                if as_json:
                                    data = json.loads(out)
                                    self.assertFalse(data["ok"])
                                    message = data["error"]
                                else:
                                    message = err
                                    self.assertNotIn("Traceback", err)
                                self.assertIn(
                                    "Cannot resolve home directory for default config path",
                                    message,
                                )
                self.assertEqual(os.listdir(cwd), [])

                # A home that can be found still reads the default config.
                env_row = {**base_env, "HOME": str(self.home), "GOOGLE_CLOUD_PROJECT": "p"}
                if os.name == "nt":
                    env_row["USERPROFILE"] = str(self.home)
                    env_row["TEMP"] = str(self.root)
                    env_row["TMP"] = str(self.root)
                rc, out, err = run(env_row, ["init-views", "--workspace", str(ws), "--json"])
                self.assertEqual(rc, 0, out + err)
                self.assertEqual(json.loads(out)["raw_dataset"], "cfg_dataset")
                self.assertEqual(
                    len([r for r in self.server.requests if r["method"] == "POST"]), 5
                )
        finally:
            os.chdir(orig_cwd)


if __name__ == "__main__":
    unittest.main()
