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

"""Unit and loopback HTTP tests for bigquery_rest.py, spool.py, drainer.py, and SQL."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import contextlib
import dataclasses
import errno
import http.server
import json
import os
import re
import shlex
import socket
import stat
import subprocess
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

_TESTS_DIR = Path(__file__).resolve().parent
_PLUGIN_ROOT = _TESTS_DIR.parent
_SCRIPTS_DIR = _PLUGIN_ROOT / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import bigquery_rest  # noqa: E402
import config  # noqa: E402
import drainer  # noqa: E402
import spool  # noqa: E402

EXPECTED_17_COLUMNS = [
    "timestamp",
    "event_id",
    "event_type",
    "agent",
    "session_id",
    "invocation_id",
    "user_id",
    "trace_id",
    "span_id",
    "parent_span_id",
    "content",
    "content_parts",
    "attributes",
    "latency_ms",
    "status",
    "error_message",
    "is_truncated",
]


@dataclasses.dataclass
class FakeConfig:
    enabled: bool = True
    dry_run: bool = False
    agy_project: str = "demo-proj"
    gcp_project: str = "test-gcp-proj"
    dataset: str = "agent_analytics"
    table: str = "agent_events"
    location: str = "US"
    privacy_mode: str = "full"
    tags: dict[str, str] = dataclasses.field(default_factory=dict)
    auto_create_table: bool = True
    user_id: str = "dev"
    record_hostname: bool = False
    access_token_command: list[str] = dataclasses.field(default_factory=list)
    spool_dir: str = ""
    state_dir: str = ""
    batch_size: int = 200
    max_batch_bytes: int = 3 * 1024 * 1024
    max_row_bytes: int = 512 * 1024
    max_retry_age_s: int = 86400
    http_timeout_s: float = 5.0
    source_chain: list[str] = dataclasses.field(default_factory=list)
    http_endpoint: str = ""
    config_path: str = ""


def make_sample_row(event_id: str = "evt-0001", event_type: str = "LLM_RESPONSE") -> dict[str, Any]:
    return {
        "timestamp": "2026-12-01T08:00:00.000000Z",
        "event_id": event_id,
        "event_type": event_type,
        "agent": "demo-proj",
        "session_id": "conv-123",
        "invocation_id": "inv-1",
        "user_id": "dev",
        "trace_id": "a" * 32,
        "span_id": "b" * 16,
        "parent_span_id": "c" * 16,
        "content": json.dumps({"text": "hello"}),
        "content_parts": [],
        "attributes": json.dumps({
            "agy_project": "demo-proj",
            "writer": {
                "plugin": "bigquery-agent-analytics-antigravity",
                "version": "0.1.0",
                "mode": "hook+transcript",
            },
        }),
        "latency_ms": json.dumps({"total_ms": 42}),
        "status": "OK",
        "error_message": None,
        "is_truncated": False,
    }


class MockBigQueryServer:
    """Thread-safe local loopback BigQuery REST v2 server."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._insert_responses: list[tuple[int, str]] = []
        self._create_responses: list[tuple[int, str]] = []
        self._get_responses: list[tuple[int, str]] = []
        self._require_dataset_metadata_view = False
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

    def queue_insert(self, status: int, body: Any) -> None:
        text = body if isinstance(body, str) else json.dumps(body)
        with self._lock:
            self._insert_responses.append((status, text))

    def queue_create(self, status: int, body: Any) -> None:
        text = body if isinstance(body, str) else json.dumps(body)
        with self._lock:
            self._create_responses.append((status, text))

    def queue_get(self, status: int, body: Any) -> None:
        text = body if isinstance(body, str) else json.dumps(body)
        with self._lock:
            self._get_responses.append((status, text))

    def require_dataset_metadata_view(self, enabled: bool = True) -> None:
        with self._lock:
            self._require_dataset_metadata_view = enabled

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
                    parent.requests.append({
                        "method": "GET",
                        "path": self.path,
                        "auth": self.headers.get("Authorization"),
                        "body": None,
                        "raw": "",
                    })
                    if (
                        parent._require_dataset_metadata_view
                        and "/datasets/" in self.path
                        and "/tables/" not in self.path
                        and "datasetView=METADATA" not in self.path
                    ):
                        status, text = (
                            403,
                            json.dumps({
                                "error": {
                                    "code": 403,
                                    "status": "PERMISSION_DENIED",
                                    "message": "bigquery.datasets.getIamPolicy required without datasetView=METADATA",
                                }
                            }),
                        )
                    elif parent._get_responses:
                        status, text = parent._get_responses.pop(0)
                    else:
                        status, text = (200, "{}")
                encoded = text.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                try:
                    self.wfile.write(encoded)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length) if length > 0 else b""
                parsed = None
                try:
                    parsed = json.loads(raw.decode("utf-8")) if raw else None
                except ValueError:
                    parsed = None
                with parent._lock:
                    parent.requests.append({
                        "method": "POST",
                        "path": self.path,
                        "auth": self.headers.get("Authorization"),
                        "body": parsed,
                        "raw": raw.decode("utf-8", errors="replace"),
                    })
                    if self.path.endswith("/insertAll"):
                        status, text = (
                            parent._insert_responses.pop(0)
                            if parent._insert_responses
                            else (200, "{}")
                        )
                    elif self.path.endswith("/tables"):
                        status, text = (
                            parent._create_responses.pop(0)
                            if parent._create_responses
                            else (200, "{}")
                        )
                    else:
                        status, text = (404, '{"error":{"message":"unknown endpoint"}}')
                encoded = text.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                try:
                    self.wfile.write(encoded)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        return Handler


class BigQueryRestAndDrainerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.spool_root = Path(self.tmp.name) / "spool"
        self.server = MockBigQueryServer()
        self.tokens = ["tok-initial", "tok-refreshed", "tok-third"]
        self.token_calls = 0

        def _fetch() -> str:
            idx = min(self.token_calls, len(self.tokens) - 1)
            self.token_calls += 1
            return self.tokens[idx]

        self.provider = bigquery_rest.TokenProvider(token_fetcher=_fetch)
        self.client = bigquery_rest.BigQueryRestClient(
            token_provider=self.provider,
            api_base=self.server.base_url,
            http_timeout_s=5.0,
        )
        self.cfg = FakeConfig(
            spool_dir=str(self.spool_root),
            http_endpoint=self.server.base_url,
        )

    def tearDown(self) -> None:
        self.server.close()
        self.tmp.cleanup()

    def test_insert_all_happy_path_payload_and_headers(self) -> None:
        self.server.queue_insert(200, {})
        row = make_sample_row("evt-happy-1")
        outcome = self.client.insert_rows("test-gcp-proj", "agent_analytics", "agent_events", [row])
        self.assertEqual(outcome.kind, "ok")
        self.assertEqual(len(self.server.requests), 1)
        req = self.server.requests[0]
        self.assertEqual(req["auth"], "Bearer tok-initial")
        self.assertTrue(req["path"].endswith("/projects/test-gcp-proj/datasets/agent_analytics/tables/agent_events/insertAll"))
        body = req["body"]
        self.assertTrue(body["skipInvalidRows"])
        self.assertTrue(body["ignoreUnknownValues"])
        self.assertEqual(body["rows"][0]["insertId"], "evt-happy-1")
        self.assertEqual(list(body["rows"][0]["json"].keys()), EXPECTED_17_COLUMNS)

    def test_check_access_uses_metadata_dataset_view(self) -> None:
        self.assertEqual(
            bigquery_rest.dataset_url("p", "d", api_base="https://example.invalid/bigquery/v2"),
            "https://example.invalid/bigquery/v2/projects/p/datasets/d",
        )
        self.assertEqual(
            bigquery_rest.dataset_url(
                "p",
                "d",
                api_base="https://example.invalid/bigquery/v2",
                dataset_view="METADATA",
            ),
            "https://example.invalid/bigquery/v2/projects/p/datasets/d?datasetView=METADATA",
        )

        # Simulate a fine-grained ACL dataset that rejects GET without datasetView=METADATA.
        self.server.require_dataset_metadata_view(True)
        self.server.queue_get(200, {"kind": "bigquery#dataset"})
        self.server.queue_get(200, {"kind": "bigquery#table"})

        res = self.client.check_access("test-gcp-proj", "agent_analytics", "agent_events")
        self.assertEqual(
            res,
            {
                "token_ok": True,
                "dataset_exists": True,
                "table_exists": True,
                "error": None,
            },
        )
        self.assertEqual(len(self.server.requests), 2)
        ds_req, tbl_req = self.server.requests
        self.assertEqual(ds_req["method"], "GET")
        self.assertEqual(ds_req["auth"], "Bearer tok-initial")
        self.assertTrue(
            ds_req["path"].endswith(
                "/projects/test-gcp-proj/datasets/agent_analytics?datasetView=METADATA"
            ),
            f"Unexpected dataset GET path: {ds_req['path']!r}",
        )
        self.assertEqual(tbl_req["method"], "GET")
        self.assertTrue(
            tbl_req["path"].endswith(
                "/projects/test-gcp-proj/datasets/agent_analytics/tables/agent_events"
            ),
            f"Unexpected table GET path: {tbl_req['path']!r}",
        )

        # Missing table (404) still reports dataset_exists=True, table_exists=False, error=None.
        self.server.requests.clear()
        self.server.queue_get(200, {"kind": "bigquery#dataset"})
        self.server.queue_get(
            404,
            {"error": {"code": 404, "message": "Not found: Table test-gcp-proj:agent_analytics.agent_events"}},
        )
        res_missing_tbl = self.client.check_access(
            "test-gcp-proj", "agent_analytics", "agent_events"
        )
        self.assertEqual(
            res_missing_tbl,
            {
                "token_ok": True,
                "dataset_exists": True,
                "table_exists": False,
                "error": None,
            },
        )

    def test_404_table_missing_auto_creates_17_col_table_and_retries(self) -> None:
        self.server.queue_insert(
            404,
            {"error": {"code": 404, "message": "Not found: Table test-gcp-proj:agent_analytics.agent_events"}},
        )
        self.server.queue_create(200, {"id": "created"})
        self.server.queue_insert(200, {})

        outcome = self.client.insert_rows(
            "test-gcp-proj",
            "agent_analytics",
            "agent_events",
            [make_sample_row("evt-404")],
            auto_create_table=True,
        )
        self.assertEqual(outcome.kind, "ok")
        self.assertEqual(len(self.server.requests), 3)
        create_req = self.server.requests[1]
        self.assertTrue(create_req["path"].endswith("/projects/test-gcp-proj/datasets/agent_analytics/tables"))
        create_body = create_req["body"]
        fields = [f["name"] for f in create_body["schema"]["fields"]]
        self.assertEqual(fields, EXPECTED_17_COLUMNS)
        self.assertEqual(create_body["timePartitioning"], {"type": "DAY", "field": "timestamp"})
        self.assertEqual(create_body["clustering"], {"fields": ["event_type", "agent", "user_id"]})

    def test_404_table_create_409_already_exists_is_idempotent(self) -> None:
        self.server.queue_insert(
            404,
            {"error": {"code": 404, "message": "Not found: Table test-gcp-proj:agent_analytics.agent_events"}},
        )
        self.server.queue_create(409, {"error": {"code": 409, "message": "Already Exists: Table"}})
        self.server.queue_insert(200, {})

        outcome = self.client.insert_rows(
            "test-gcp-proj",
            "agent_analytics",
            "agent_events",
            [make_sample_row("evt-409")],
        )
        self.assertEqual(outcome.kind, "ok")
        self.assertEqual(len(self.server.requests), 3)

    def test_404_dataset_missing_quarantines_without_create_table(self) -> None:
        self.server.queue_insert(
            404,
            {"error": {"code": 404, "message": "Not found: Dataset test-gcp-proj:agent_analytics"}},
        )
        spool.enqueue_rows(self.cfg, [make_sample_row("evt-ds404")])
        dest = spool.destination_dir(self.cfg)
        res = drainer.drain_destination(dest, self.cfg, once=True, client=self.client)
        self.assertEqual(res["outcome"], "rejected")
        self.assertEqual(res["rows_dead_lettered"], 1)
        self.assertEqual(res["pending_remaining"], 0)
        # Must NOT have attempted tables.insert!
        self.assertEqual(len(self.server.requests), 1)
        self.assertEqual(len(spool.list_dead_letter_files(dest)), 1)

    def test_403_classification_matrix(self) -> None:
        # 1) 403 rateLimitExceeded -> retry (stays in spool, NOT dead-lettered)
        self.server.queue_insert(
            403,
            {
                "error": {
                    "code": 403,
                    "message": "Exceeded rate limits: too many api requests",
                    "errors": [{"reason": "rateLimitExceeded", "message": "rate limit"}],
                }
            },
        )
        spool.enqueue_rows(self.cfg, [make_sample_row("evt-403-rl")])
        dest = spool.destination_dir(self.cfg)
        res = drainer.drain_destination(dest, self.cfg, once=True, client=self.client)
        self.assertEqual(res["outcome"], "retry")
        self.assertEqual(res["rows_dead_lettered"], 0)
        self.assertEqual(res["pending_remaining"], 1)
        self.assertEqual(len(spool.list_dead_letter_files(dest)), 0)

        # 2) 403 quotaExceeded on SECOND entry in errors[] -> retry!
        resp_second_quota = bigquery_rest.HttpResponse(
            status=403,
            text=json.dumps({
                "error": {
                    "code": 403,
                    "status": "PERMISSION_DENIED",
                    "message": "Request denied",
                    "errors": [
                        {"reason": "forbidden", "message": "denied"},
                        {"reason": "quotaExceeded", "message": "Quota exceeded for streaming"},
                    ],
                }
            }),
        )
        outcome_second = bigquery_rest.classify_insert_response(resp_second_quota, row_count=1)
        self.assertEqual(outcome_second.kind, "retry")

        # 3) 403 rate-limit marker in message without structured errors[] -> retry!
        resp_msg_quota = bigquery_rest.HttpResponse(
            status=403,
            text=json.dumps({"error": {"code": 403, "message": "Streaming quota exceeded for project"}}),
        )
        self.assertEqual(
            bigquery_rest.classify_insert_response(resp_msg_quota, row_count=1).kind,
            "retry",
        )

        # 4) 403 accessDenied / PERMISSION_DENIED -> rejected + permission=True -> dead-letter!
        fake_oauth_token = "ya29" + ".secret_token_value_123456"
        self.server.queue_insert(
            403,
            {
                "error": {
                    "code": 403,
                    "status": "PERMISSION_DENIED",
                    "message": (
                        "Access Denied: Table test-gcp-proj:agent_analytics.agent_events "
                        f"(Bearer {fake_oauth_token})"
                    ),
                    "errors": [{"reason": "accessDenied", "message": "Access Denied"}],
                }
            },
        )
        res_perm = drainer.drain_destination(
            dest, self.cfg, once=True, ignore_backoff=True, client=self.client
        )
        self.assertEqual(res_perm["outcome"], "rejected")
        self.assertEqual(res_perm["rows_dead_lettered"], 1)
        self.assertEqual(res_perm["pending_remaining"], 0)
        dl_files = spool.list_dead_letter_files(dest)
        self.assertEqual(len(dl_files), 1)
        dl_env = spool.read_envelope(dl_files[0])
        self.assertNotIn(fake_oauth_token, dl_env["reason"])
        self.assertIn("[REDACTED", dl_env["reason"])

    def test_401_refreshes_once_and_does_not_loop_infinitely(self) -> None:
        # First 401 refreshes token and succeeds on retry.
        self.server.queue_insert(401, {"error": {"code": 401, "message": "Invalid Credentials"}})
        self.server.queue_insert(200, {})
        outcome = self.client.insert_rows(
            "test-gcp-proj", "agent_analytics", "agent_events", [make_sample_row("evt-401-ok")]
        )
        self.assertEqual(outcome.kind, "ok")
        self.assertEqual(len(self.server.requests), 2)
        self.assertEqual(self.server.requests[0]["auth"], "Bearer tok-initial")
        self.assertEqual(self.server.requests[1]["auth"], "Bearer tok-refreshed")

        # Two consecutive 401s stop after 1 refresh and classify as retry (no infinite loop).
        self.server.queue_insert(401, {"error": {"code": 401, "message": "Invalid Credentials"}})
        self.server.queue_insert(401, {"error": {"code": 401, "message": "Still Invalid"}})
        outcome2 = self.client.insert_rows(
            "test-gcp-proj", "agent_analytics", "agent_events", [make_sample_row("evt-401-fail")]
        )
        self.assertEqual(outcome2.kind, "retry")
        self.assertEqual(outcome2.status_code, 401)
        self.assertEqual(len(self.server.requests), 4)

    def test_2xx_malformed_html_error_or_bad_index_classified_as_retry(self) -> None:
        bad_bodies = [
            "<html><body>Captive Portal Login</body></html>",
            "not json at all",
            "[]",
            json.dumps({"error": {"code": 500, "message": "wrapped error"}}),
            json.dumps({"insertErrors": "not-a-list"}),
            json.dumps({"insertErrors": [{"index": 5, "errors": [{"reason": "invalid"}]}]}),
            json.dumps({"insertErrors": [{"index": -1, "errors": [{"reason": "invalid"}]}]}),
            json.dumps({"insertErrors": [{"index": True, "errors": [{"reason": "invalid"}]}]}),
        ]
        for body in bad_bodies:
            with self.subTest(body=body[:40]):
                outcome = bigquery_rest.classify_insert_response(
                    bigquery_rest.HttpResponse(status=200, text=body), row_count=2
                )
                self.assertEqual(outcome.kind, "retry")

    def test_200_partial_insert_errors_splits_accepted_retry_and_dead_letter(self) -> None:
        rows = [
            make_sample_row("evt-ok"),
            make_sample_row("evt-retry"),
            make_sample_row("evt-bad"),
        ]
        self.server.queue_insert(
            200,
            {
                "kind": "bigquery#tableDataInsertAllResponse",
                "insertErrors": [
                    {"index": 1, "errors": [{"reason": "backendError", "message": "transient"}]},
                    {"index": 2, "errors": [{"reason": "invalid", "message": "bad schema value"}]},
                ],
            },
        )
        spool.enqueue_rows(self.cfg, rows)
        dest = spool.destination_dir(self.cfg)
        res = drainer.drain_destination(dest, self.cfg, once=True, client=self.client)
        self.assertEqual(res["outcome"], "partial")
        self.assertEqual(res["rows_sent"], 1)
        self.assertEqual(res["rows_dead_lettered"], 1)
        self.assertEqual(res["pending_remaining"], 1)

        pending_files = spool.list_pending_files(dest)
        self.assertEqual(len(pending_files), 1)
        pending_env = spool.read_envelope(pending_files[0])
        self.assertEqual([r["event_id"] for r in pending_env["rows"]], ["evt-retry"])
        self.assertEqual(pending_env["attempts"], 1)

        dl_files = spool.list_dead_letter_files(dest)
        self.assertEqual(len(dl_files), 1)
        dl_env = spool.read_envelope(dl_files[0])
        self.assertEqual([r["event_id"] for r in dl_env["rows"]], ["evt-bad"])

    def test_slow_drip_header_and_body_enforces_total_wall_clock_deadline(self) -> None:
        # Drip 1 byte every 0.03s in status line + headers (~2.2s for 72 bytes)
        # and chunked body (~1.3s for 43 bytes) if per-recv timeout were reset
        # on each byte. Must abort well under 1.0s with timeout_s=0.2!
        def _run_drip_server(
            payload: bytes,
        ) -> tuple[socket.socket, int, threading.Thread, threading.Event]:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", 0))
            srv.listen(4)
            port = srv.getsockname()[1]

            stop_ev = threading.Event()

            def _serve() -> None:
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                with conn:
                    conn.settimeout(2.0)
                    try:
                        conn.recv(4096)
                    except OSError:
                        pass
                    for byte in payload:
                        try:
                            conn.sendall(bytes([byte]))
                        except OSError:
                            break
                        if stop_ev.wait(0.03):
                            break

            t = threading.Thread(target=_serve, daemon=True)
            t.start()
            return srv, port, t, stop_ev

        # Phase A: slow-drip status line & headers
        header_drip = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
        srv1, port1, t1, stop1 = _run_drip_server(header_drip)
        try:
            start = time.monotonic()
            with self.assertRaises(bigquery_rest.DeadlineExceededError):
                bigquery_rest.http_request(
                    "POST",
                    f"http://127.0.0.1:{port1}/insertAll",
                    body=b"{}",
                    timeout_s=0.2,
                )
            elapsed = time.monotonic() - start
            self.assertLess(elapsed, 1.0, f"Header drip took {elapsed:.2f}s (deadline 0.2s)")
        finally:
            stop1.set()
            srv1.close()
            t1.join(timeout=2.0)

        # Phase B: instant headers, slow-drip chunked body
        srv2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv2.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv2.bind(("127.0.0.1", 0))
        srv2.listen(4)
        port2 = srv2.getsockname()[1]
        stop2 = threading.Event()

        def _serve_body_drip() -> None:
            try:
                conn, _ = srv2.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(2.0)
                try:
                    conn.recv(4096)
                except OSError:
                    pass
                try:
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                        b"Transfer-Encoding: chunked\r\n\r\n"
                    )
                    for ch in b'{"status":"' + b"x" * 30 + b'"}':
                        conn.sendall(f"1\r\n".encode("ascii") + bytes([ch]) + b"\r\n")
                        if stop2.wait(0.03):
                            break
                    if not stop2.is_set():
                        conn.sendall(b"0\r\n\r\n")
                except OSError:
                    pass

        t2 = threading.Thread(target=_serve_body_drip, daemon=True)
        t2.start()
        try:
            start = time.monotonic()
            with self.assertRaises(bigquery_rest.DeadlineExceededError):
                bigquery_rest.http_request(
                    "POST",
                    f"http://127.0.0.1:{port2}/insertAll",
                    body=b"{}",
                    timeout_s=0.2,
                )
            elapsed = time.monotonic() - start
            self.assertLess(elapsed, 1.0, f"Body drip took {elapsed:.2f}s (deadline 0.2s)")
        finally:
            stop2.set()
            srv2.close()
            t2.join(timeout=2.0)

    def test_per_op_timeout_before_overall_deadline_is_transient_not_deadline(self) -> None:
        # Server accepts connection and stalls silently for 1.5s.
        # per_op_timeout_s=0.15 < timeout_s=2.0 -> TransientTimeoutError, NOT DeadlineExceededError!
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(2)
        port = srv.getsockname()[1]
        stop_ev = threading.Event()

        def _stall() -> None:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                stop_ev.wait(timeout=2.0)

        t = threading.Thread(target=_stall, daemon=True)
        t.start()
        try:
            with self.assertRaises(bigquery_rest.TransientTimeoutError):
                bigquery_rest.http_request(
                    "GET",
                    f"http://127.0.0.1:{port}/stall",
                    timeout_s=2.0,
                    per_op_timeout_s=0.15,
                )
        finally:
            stop_ev.set()
            srv.close()
            t.join(timeout=2.0)

    def test_404_after_table_create_classified_as_retry_for_metadata_lag(self) -> None:
        # Table missing -> tables.insert succeeds (200 or 409) -> immediate retry
        # insertAll STILL returns 404 due to streaming metadata propagation lag ->
        # must stay in spool as retryable (NOT dead-lettered!), then succeed on next drain.
        for create_status, create_body in (
            (200, {"id": "created"}),
            (409, {"error": {"code": 409, "message": "Already Exists: Table"}}),
        ):
            with self.subTest(create_status=create_status):
                self.server.requests.clear()
                self.server.queue_insert(
                    404,
                    {"error": {"code": 404, "message": "Not found: Table test-gcp-proj:agent_analytics.agent_events"}},
                )
                self.server.queue_create(create_status, create_body)
                self.server.queue_insert(
                    404,
                    {"error": {"code": 404, "message": "Not found: Table test-gcp-proj:agent_analytics.agent_events"}},
                )
                spool.enqueue_rows(self.cfg, [make_sample_row(f"evt-lag-{create_status}")])
                dest = spool.destination_dir(self.cfg)
                res1 = drainer.drain_destination(dest, self.cfg, once=True, client=self.client)
                self.assertEqual(res1["outcome"], "retry")
                self.assertEqual(res1["rows_dead_lettered"], 0)
                self.assertEqual(res1["pending_remaining"], 1)
                self.assertEqual(len(spool.list_dead_letter_files(dest)), 0)

                # Once streaming metadata propagates, subsequent drain succeeds.
                self.server.queue_insert(200, {})
                res2 = drainer.drain_destination(
                    dest, self.cfg, once=True, ignore_backoff=True, client=self.client
                )
                self.assertEqual(res2["outcome"], "ok")
                self.assertEqual(res2["rows_sent"], 1)
                self.assertEqual(res2["pending_remaining"], 0)

    def test_ssl_watchdog_attribute_error_race_returns_retryable_deadline(self) -> None:
        # Simulate an SSLSocket/HTTPResponse teardown race where the watchdog fires
        # and read() raises AttributeError instead of OSError/TimeoutError.
        def _racing_getresponse(conn_self: Any) -> Any:
            conn_self.abort_for_deadline()
            raise AttributeError("'NoneType' object has no attribute 'read'")

        with mock.patch.object(
            bigquery_rest._DeadlineHTTPConnection,
            "getresponse",
            _racing_getresponse,
        ):
            with self.assertRaises(bigquery_rest.DeadlineExceededError):
                bigquery_rest.http_request(
                    "POST",
                    f"{self.server.base_url}/projects/p/datasets/d/tables/t/insertAll",
                    body=b"{}",
                    timeout_s=2.0,
                )
            outcome = self.client.insert_rows(
                "test-gcp-proj",
                "agent_analytics",
                "agent_events",
                [make_sample_row("evt-ssl-race")],
            )
            self.assertEqual(outcome.kind, "retry")
            self.assertIn("deadline", outcome.message.lower())

    def test_ensure_drainer_propagates_config_path_and_access_token_command(self) -> None:
        custom_cfg_path = Path(self.tmp.name) / "custom_bqaa.json"
        custom_cfg_path.write_text(
            json.dumps({
                "version": 1,
                "defaults": {
                    "enabled": True,
                    "gcp_project": "test-gcp-proj",
                    "dataset": "agent_analytics",
                    "table": "agent_events",
                    "http_timeout_s": 25.0,
                    "batch_size": 150,
                    "max_retry_age_s": 7200,
                },
                "projects": {},
            }),
            encoding="utf-8",
        )
        token_cmd = [sys.executable, "-c", "print('tok-from-workspace-cmd')"]
        cfg_custom = FakeConfig(
            spool_dir=str(self.spool_root),
            http_endpoint=self.server.base_url,
            config_path=str(custom_cfg_path),
            access_token_command=token_cmd,
            http_timeout_s=7.5,
            batch_size=42,
            max_batch_bytes=123456,
            max_retry_age_s=3600,
        )

        # 1. Verify ensure_drainer passes --config, tuning flags, BQAA_ACCESS_TOKEN_COMMAND,
        #    and BQAA_HTTP_ENDPOINT to subprocess.Popen.
        captured: dict[str, Any] = {}

        def _fake_popen(cmd: list[str], **kwargs: Any) -> mock.MagicMock:
            captured["cmd"] = list(cmd)
            captured["env"] = dict(kwargs.get("env") or {})
            return mock.MagicMock()

        with mock.patch.object(drainer.subprocess, "Popen", side_effect=_fake_popen):
            started = drainer.ensure_drainer(cfg_custom)
        self.assertTrue(started)
        cmd = captured["cmd"]
        self.assertIn("--config", cmd)
        self.assertEqual(cmd[cmd.index("--config") + 1], str(custom_cfg_path))
        self.assertEqual(cmd[cmd.index("--http-timeout") + 1], "7.5")
        self.assertEqual(cmd[cmd.index("--batch-size") + 1], "42")
        self.assertEqual(cmd[cmd.index("--max-retry-age") + 1], "3600")
        self.assertEqual(cmd[cmd.index("--max-batch-bytes") + 1], "123456")
        self.assertEqual(captured["env"]["BQAA_ACCESS_TOKEN_COMMAND"], shlex.join(token_cmd))
        self.assertEqual(captured["env"]["BQAA_HTTP_ENDPOINT"], self.server.base_url)

        # 2. Verify _load_drainer_config applies CLI overrides EVEN when sibling config.py loads!
        with mock.patch.dict(
            os.environ,
            {
                "BQAA_ACCESS_TOKEN_COMMAND": shlex.join(token_cmd),
                "BQAA_HTTP_ENDPOINT": self.server.base_url,
            },
            clear=False,
        ):
            loaded = drainer._load_drainer_config(
                config_path=str(custom_cfg_path),
                http_timeout=7.5,
                max_retry_age=3600,
                batch_size=42,
                max_batch_bytes=123456,
            )
        self.assertEqual(loaded.http_timeout_s, 7.5)
        self.assertEqual(loaded.max_retry_age_s, 3600)
        self.assertEqual(loaded.batch_size, 42)
        self.assertEqual(loaded.max_batch_bytes, 123456)
        self.assertEqual(loaded.access_token_command, token_cmd)

        # 3. End-to-end detached spawn drains spooled row with custom access_token_command!
        self.server.requests.clear()
        self.server.queue_insert(200, {})
        spool.enqueue_rows(cfg_custom, [make_sample_row("evt-detached-cmd")])
        dest = spool.destination_dir(cfg_custom)
        env_no_static_tok = dict(os.environ)
        env_no_static_tok.pop("BQAA_ACCESS_TOKEN", None)
        with mock.patch.dict(os.environ, env_no_static_tok, clear=True):
            # Run drainer.py with the exact forwarded cmd & env from ensure_drainer (+ --once)
            proc_env = dict(captured["env"])
            proc_env.pop("BQAA_ACCESS_TOKEN", None)
            proc = subprocess.run(
                [*captured["cmd"], "--once", "--idle-exit", "0.1"],
                env=proc_env,
                capture_output=True,
                text=True,
                timeout=10.0,
                check=False,
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(len(spool.list_pending_files(dest)), 0)
        self.assertEqual(len(self.server.requests), 1)
        self.assertEqual(self.server.requests[0]["auth"], "Bearer tok-from-workspace-cmd")

    def test_drainer_fallback_handles_malformed_access_token_command_without_crashing(
        self,
    ) -> None:
        root = Path(self.tmp.name)
        cfg_path = root / "drainer_malformed_cmd.json"
        cfg_path.write_text(
            json.dumps({
                "defaults": {
                    "access_token_command": 'helper --secret "unclosed_json_quote',
                }
            }),
            encoding="utf-8",
        )
        orig_import = drainer._import_sibling

        def _without_config(name: str) -> Any:
            if name == "config":
                return None
            return orig_import(name)

        with mock.patch.object(drainer, "_import_sibling", side_effect=_without_config):
            # 1. Malformed BQAA_ACCESS_TOKEN_COMMAND in env must not raise ValueError
            #    and must never store a raw string.
            with mock.patch.dict(
                os.environ,
                {"BQAA_ACCESS_TOKEN_COMMAND": 'helper --api-key "unclosed_env_quote'},
                clear=False,
            ):
                loaded_env = drainer._load_drainer_config(
                    config_path=str(cfg_path),
                    http_timeout=None,
                    max_retry_age=None,
                    batch_size=None,
                    max_batch_bytes=None,
                )
            self.assertIsInstance(loaded_env.access_token_command, list)
            self.assertEqual(loaded_env.access_token_command, [])
            self.assertTrue(loaded_env.access_token_command_malformed)
            client_drainer = bigquery_rest.BigQueryRestClient.from_config(
                loaded_env, env={}
            )
            with self.assertRaises(bigquery_rest.TokenError) as ctx_dr:
                client_drainer.token_provider.get_token()
            self.assertIn("invalid shell quoting", str(ctx_dr.exception).lower())

            # 2. Malformed string access_token_command in fallback JSON defaults.
            clean_env = {
                k: v for k, v in os.environ.items() if k != "BQAA_ACCESS_TOKEN_COMMAND"
            }
            with mock.patch.dict(os.environ, clean_env, clear=True):
                loaded_json = drainer._load_drainer_config(
                    config_path=str(cfg_path),
                    http_timeout=None,
                    max_retry_age=None,
                    batch_size=None,
                    max_batch_bytes=None,
                )
            self.assertIsInstance(loaded_json.access_token_command, list)
            self.assertEqual(loaded_json.access_token_command, [])
            self.assertTrue(loaded_json.access_token_command_malformed)

            # 3. BigQueryRestClient.from_config fails closed on raw str and wrong-type access_token_command.
            for bad_attr in ('gcloud auth print-access-token', 123, True, {"a": 1}, [123], [""]):
                with self.subTest(bad_from_config=bad_attr):
                    raw_bad_cfg = types.SimpleNamespace(
                        access_token_command=bad_attr,
                        http_timeout_s=5.0,
                    )
                    client = bigquery_rest.BigQueryRestClient.from_config(raw_bad_cfg, env={})
                    self.assertEqual(client.token_provider._access_token_command, [])
                    self.assertTrue(client.token_provider._access_token_command_malformed)
                    with self.assertRaises(bigquery_rest.TokenError) as ctx_raw:
                        client.token_provider.get_token()
                    self.assertIn("malformed", str(ctx_raw.exception).lower())

    def test_load_drainer_config_fallback_clamps_and_http_endpoint(self) -> None:
        """Pins all drainer._load_drainer_config fallback defaults, clamps, and endpoint parsing."""
        root = Path(self.tmp.name)
        orig_import = drainer._import_sibling

        def _without_config(name: str) -> Any:
            return None if name == "config" else orig_import(name)

        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("BQAA_ACCESS_TOKEN_COMMAND", "BQAA_HTTP_ENDPOINT", "BQAA_BIGQUERY_API_BASE")
        }

        def _load(defaults_obj: dict[str, Any], *, extra_env: dict[str, str] | None = None) -> Any:
            cfg_p = root / "drainer_clamp_cfg.json"
            cfg_p.write_text(json.dumps({"defaults": defaults_obj}), encoding="utf-8")
            env_map = dict(clean_env)
            if extra_env:
                env_map.update(extra_env)
            with (
                mock.patch.object(drainer, "_import_sibling", side_effect=_without_config),
                mock.patch.dict(os.environ, env_map, clear=True),
            ):
                return drainer._load_drainer_config(
                    config_path=str(cfg_p),
                    http_timeout=None,
                    max_retry_age=None,
                    batch_size=None,
                    max_batch_bytes=None,
                )

        # 1. Defaults when omitted.
        d_def = _load({})
        self.assertEqual(d_def.http_timeout_s, 15.0)
        self.assertEqual(d_def.max_retry_age_s, 86_400)
        self.assertEqual(d_def.batch_size, 200)
        self.assertEqual(d_def.max_batch_bytes, 3 * 1024 * 1024)
        self.assertEqual(d_def.http_endpoint, "")

        # 2. Lower clamps.
        d_lo = _load({
            "http_timeout_s": 0.001,
            "max_retry_age_s": 1,
            "batch_size": 0,
            "max_batch_bytes": 128,
        })
        self.assertEqual(d_lo.http_timeout_s, 0.1)
        self.assertEqual(d_lo.max_retry_age_s, 60)
        self.assertEqual(d_lo.batch_size, 1)
        self.assertEqual(d_lo.max_batch_bytes, 4096)

        # 3. Upper clamps.
        d_hi = _load({
            "http_timeout_s": 9999.0,
            "max_retry_age_s": 99_999_999,
            "batch_size": 99_999,
            "max_batch_bytes": 999_999_999,
        })
        self.assertEqual(d_hi.http_timeout_s, 300.0)
        self.assertEqual(d_hi.max_retry_age_s, 7 * 86_400)
        self.assertEqual(d_hi.batch_size, 5000)
        self.assertEqual(d_hi.max_batch_bytes, 10 * 1024 * 1024)

        # 4. In-range pass-through.
        d_mid = _load({
            "http_timeout_s": 42.5,
            "max_retry_age_s": 3600,
            "batch_size": 250,
            "max_batch_bytes": 2 * 1024 * 1024,
            "http_endpoint": "https://bq.example.test///",
        })
        self.assertEqual(d_mid.http_timeout_s, 42.5)
        self.assertEqual(d_mid.max_retry_age_s, 3600)
        self.assertEqual(d_mid.batch_size, 250)
        self.assertEqual(d_mid.max_batch_bytes, 2 * 1024 * 1024)
        self.assertEqual(d_mid.http_endpoint, "https://bq.example.test")

        # 5. Booleans, strings, non-finite floats, and slash-only endpoints are ignored.
        d_bad = _load(
            {
                "http_timeout_s": True,
                "max_retry_age_s": False,
                "batch_size": True,
                "max_batch_bytes": True,
                "http_endpoint": "///",
            },
            extra_env={"BQAA_HTTP_ENDPOINT": "   ///   "},
        )
        self.assertEqual(d_bad.http_timeout_s, 15.0)
        self.assertEqual(d_bad.max_retry_age_s, 86_400)
        self.assertEqual(d_bad.batch_size, 200)
        self.assertEqual(d_bad.max_batch_bytes, 3 * 1024 * 1024)
        self.assertEqual(d_bad.http_endpoint, "")

        # String timeout and float max_retry_age_s are ignored (type-checked).
        d_types = _load(
            {
                "http_timeout_s": "12.5",
                "max_retry_age_s": 120.5,
            },
            extra_env={"BQAA_BIGQUERY_API_BASE": "https://bq-base.example.test///"},
        )
        self.assertEqual(d_types.http_timeout_s, 15.0)
        self.assertEqual(d_types.max_retry_age_s, 86_400)
        # As in config.py, BQAA_BIGQUERY_API_BASE sets no endpoint: the client puts
        # it above the endpoint.
        self.assertEqual(d_types.http_endpoint, "")
        self.assertEqual(
            bigquery_rest.BigQueryRestClient.from_config(
                d_types, env={"BQAA_BIGQUERY_API_BASE": "https://bq-base.example.test///"}
            ).api_base,
            "https://bq-base.example.test/bigquery/v2",
        )

        # bigquery_rest.resolve_api_base ignores slash-only env vars and falls through to cfg.
        cfg_ep_obj = types.SimpleNamespace(http_endpoint="https://cfg.example.test///")
        self.assertEqual(
            bigquery_rest.resolve_api_base(
                cfg_ep_obj, env={"BQAA_HTTP_ENDPOINT": "///"}
            ),
            "https://cfg.example.test/bigquery/v2",
        )
        self.assertEqual(
            bigquery_rest.resolve_api_base(
                cfg_ep_obj, env={"BQAA_BIGQUERY_API_BASE": "   ///   "}
            ),
            "https://cfg.example.test/bigquery/v2",
        )
        self.assertEqual(
            bigquery_rest.resolve_api_base(
                cfg_ep_obj, api_base="///", env={}
            ),
            "https://cfg.example.test/bigquery/v2",
        )

        # Non-finite timeout strings/floats keep default 15.0.
        cfg_nan = root / "drainer_nan_cfg.json"
        cfg_nan.write_text('{"defaults": {"http_timeout_s": NaN}}', encoding="utf-8")
        with (
            mock.patch.object(drainer, "_import_sibling", side_effect=_without_config),
            mock.patch.dict(os.environ, clean_env, clear=True),
        ):
            d_nan = drainer._load_drainer_config(
                config_path=str(cfg_nan),
                http_timeout=None,
                max_retry_age=None,
                batch_size=None,
                max_batch_bytes=None,
            )
        self.assertEqual(d_nan.http_timeout_s, 15.0)

    def test_project_rule_http_endpoint_beats_bqaa_http_endpoint(self) -> None:
        """BQAA_HTTP_ENDPOINT does not override a project rule's http_endpoint.

        The config resolves http_endpoint from a project rule before the
        variable, and the client keeps that order. BQAA_BIGQUERY_API_BASE and
        an explicit api_base still win, and the variable applies when the
        config has no endpoint.
        """
        root = Path(self.tmp.name)
        ws = root / "routed_ws"
        ws.mkdir()
        cfg_path = root / "bqaa_endpoint_rule.json"
        cfg_path.write_text(
            json.dumps({
                "defaults": {"http_endpoint": "https://defaults.example.test"},
                "projects": {str(ws): {"http_endpoint": "https://proj.example.test/"}},
            }),
            encoding="utf-8",
        )
        env = {
            "HOME": str(root),
            "TMPDIR": str(root),
            "BQAA_HTTP_ENDPOINT": "https://env.example.test",
        }
        cfg = config.resolve_config(
            workspace_paths=[str(ws)], config_path=str(cfg_path), env=env
        )
        self.assertEqual(cfg.http_endpoint, "https://proj.example.test")
        self.assertEqual(
            bigquery_rest.BigQueryRestClient.from_config(cfg, env=env).api_base,
            "https://proj.example.test/bigquery/v2",
        )
        # Without a project rule, the variable is above "defaults" in the config.
        unrouted = config.resolve_config(
            workspace_paths=[str(root / "unrouted_ws")], config_path=str(cfg_path), env=env
        )
        self.assertEqual(
            bigquery_rest.BigQueryRestClient.from_config(unrouted, env=env).api_base,
            "https://env.example.test/bigquery/v2",
        )
        with_base = {**env, "BQAA_BIGQUERY_API_BASE": "https://base.example.test"}
        self.assertEqual(
            bigquery_rest.BigQueryRestClient.from_config(cfg, env=with_base).api_base,
            "https://base.example.test/bigquery/v2",
        )

        resolve = bigquery_rest.resolve_api_base
        project = types.SimpleNamespace(http_endpoint="https://proj.example.test")
        env_only = {"BQAA_HTTP_ENDPOINT": "https://env.example.test"}
        self.assertEqual(
            resolve(project, env=env_only), "https://proj.example.test/bigquery/v2"
        )
        self.assertEqual(
            resolve(
                types.SimpleNamespace(http_endpoint="https://bigquery.googleapis.com"),
                env={**env_only, "BQAA_BIGQUERY_API_BASE": "https://base.example.test"},
            ),
            "https://base.example.test/bigquery/v2",
        )
        self.assertEqual(
            resolve(project, api_base="https://explicit.example.test", env=with_base),
            "https://explicit.example.test/bigquery/v2",
        )
        blank_env = {"BQAA_HTTP_ENDPOINT": " /// ", "BQAA_BIGQUERY_API_BASE": "///"}
        for no_endpoint in (
            None,
            types.SimpleNamespace(),
            types.SimpleNamespace(http_endpoint=None),
            types.SimpleNamespace(http_endpoint=""),
            types.SimpleNamespace(http_endpoint="///"),
        ):
            with self.subTest(cfg=no_endpoint):
                self.assertEqual(
                    resolve(no_endpoint, env=env_only), "https://env.example.test/bigquery/v2"
                )
                self.assertEqual(
                    resolve(no_endpoint, api_base=" / ", env=blank_env),
                    bigquery_rest.DEFAULT_API_BASE,
                )
                self.assertEqual(resolve(no_endpoint, env={}), bigquery_rest.DEFAULT_API_BASE)

    def test_resolve_api_base_skips_values_that_are_not_strings(self) -> None:
        """An api_base or variable that is not a string is skipped, as a blank one is."""
        resolve = bigquery_rest.resolve_api_base
        cfg = types.SimpleNamespace(http_endpoint="https://cfg.example.test")
        env_only = {"BQAA_HTTP_ENDPOINT": "https://env.example.test"}
        for bad in (None, 123, True, b"https://bytes.example.test", ["https://list.example.test"]):
            with self.subTest(bad=bad):
                try:
                    via_api_base = resolve(cfg, api_base=bad, env={})
                    via_base_variable = resolve(cfg, env={"BQAA_BIGQUERY_API_BASE": bad})
                    via_endpoint_variable = resolve(None, env={"BQAA_HTTP_ENDPOINT": bad})
                    client = bigquery_rest.BigQueryRestClient(api_base=bad, env=env_only)
                except (AttributeError, TypeError) as exc:
                    self.fail(f"{bad!r} raised {exc!r}")
                self.assertEqual(via_api_base, "https://cfg.example.test/bigquery/v2")
                self.assertEqual(via_base_variable, "https://cfg.example.test/bigquery/v2")
                self.assertEqual(via_endpoint_variable, bigquery_rest.DEFAULT_API_BASE)
                self.assertEqual(client.api_base, "https://env.example.test/bigquery/v2")

    def test_detached_drainer_resolves_the_api_base_its_caller_does(self) -> None:
        """The drainer that ensure_drainer starts sends rows where its caller would.

        It resolves config without a workspace, so a project rule's http_endpoint
        reaches it only through what ensure_drainer passes on. There too,
        BQAA_BIGQUERY_API_BASE must beat that endpoint, and the endpoint must beat
        BQAA_HTTP_ENDPOINT, as in the caller's client, with or without config.py.
        """
        root = Path(self.tmp.name)
        ws = root / "parity_ws"
        ws.mkdir()
        orig_import = drainer._import_sibling
        ambient_envs = (
            {},
            {"BQAA_HTTP_ENDPOINT": "https://ambient-env.example.test"},
            {"BQAA_BIGQUERY_API_BASE": "https://api-base.example.test"},
            {
                "BQAA_HTTP_ENDPOINT": "https://ambient-env.example.test",
                "BQAA_BIGQUERY_API_BASE": "https://api-base.example.test",
            },
        )

        def check(label: str, caller_cfg: Any, env: dict[str, str]) -> None:
            with self.subTest(label):
                with mock.patch.dict(os.environ, env, clear=True):
                    expected = bigquery_rest.BigQueryRestClient.from_config(caller_cfg).api_base
                captured: dict[str, Any] = {}

                def _fake_popen(cmd: list[str], **kwargs: Any) -> mock.MagicMock:
                    captured["argv"] = list(cmd[2:])
                    captured["env"] = dict(kwargs.get("env") or {})
                    return mock.MagicMock()

                with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(
                    drainer.subprocess, "Popen", side_effect=_fake_popen
                ):
                    self.assertTrue(drainer.ensure_drainer(caller_cfg))
                child_env = captured["env"]
                self.assertEqual(
                    child_env.get("BQAA_BIGQUERY_API_BASE"), env.get("BQAA_BIGQUERY_API_BASE")
                )
                for without_config in (False, True):
                    seen: dict[str, str] = {}

                    def _import(name: str, without_config: bool = without_config) -> Any:
                        return None if without_config and name == "config" else orig_import(name)

                    def _fake_drain(dest_dir: Any, cfg: Any, **kwargs: Any) -> dict[str, Any]:
                        # As drain_destination builds its client.
                        seen["api_base"] = bigquery_rest.BigQueryRestClient.from_config(
                            cfg
                        ).api_base
                        return {"outcome": "ok"}

                    with mock.patch.dict(os.environ, child_env, clear=True), mock.patch.object(
                        drainer, "_import_sibling", side_effect=_import
                    ), mock.patch.object(drainer, "drain_destination", side_effect=_fake_drain):
                        self.assertEqual(drainer.main(captured["argv"]), 0)
                    self.assertEqual(seen["api_base"], expected, f"without config.py: {without_config}")

        # The project rule names the default endpoint, another one, or none, for a
        # table of its own: ensure_drainer starts no drainer for a table that
        # configs with different endpoints share (see drainer.route_queues).
        for index, rule_ep in enumerate(
            ("https://bigquery.googleapis.com", "https://proj.example.test/", None)
        ):
            cfg_path = root / f"bqaa_parity_{index}.json"
            rule = {"dataset": "ws_ds"}
            if rule_ep is not None:
                rule["http_endpoint"] = rule_ep
            cfg_path.write_text(
                json.dumps({
                    "defaults": {
                        "enabled": True,
                        "gcp_project": "demo-gcp",
                        "dataset": "agent_analytics",
                        "spool_dir": str(self.spool_root),
                        "http_endpoint": "https://defaults.example.test",
                    },
                    "projects": {str(ws): rule},
                }),
                encoding="utf-8",
            )
            for ambient in ambient_envs:
                env = {"HOME": str(root), "TMPDIR": str(root), **ambient}
                caller_cfg = config.resolve_config(
                    workspace_paths=[str(ws)], config_path=str(cfg_path), env=env
                )
                check(f"rule={rule_ep!r} env={sorted(ambient)}", caller_cfg, env)
        # An endpoint of only slashes is none, so the variables pass on unchanged.
        for ambient in ambient_envs:
            env = {"HOME": str(root), "TMPDIR": str(root), **ambient}
            slashes = FakeConfig(spool_dir=str(self.spool_root), http_endpoint="///")
            check(f"http_endpoint='///' env={sorted(ambient)}", slashes, env)

    def test_ensure_drainer_fails_closed_on_malformed_access_token_command(
        self,
    ) -> None:
        root = Path(self.tmp.name)
        ws = root / "ws_malformed_proj"
        ws.mkdir()
        spool_dir = root / "spool_malformed_proj"
        cfg_path = root / "bqaa_malformed_proj.json"
        cfg_path.write_text(
            json.dumps({
                "defaults": {
                    "enabled": True,
                    "gcp_project": "demo-gcp",
                    "dataset": "agent_analytics",
                    "spool_dir": str(spool_dir),
                },
                "projects": {
                    str(ws): {
                        "access_token_command": 'tok-cmd --sa "unclosed',
                    }
                },
            }),
            encoding="utf-8",
        )
        # (a) Malformed project rule + no token env vars -> refuses to spawn Popen.
        base_env = {
            "HOME": str(root),
            "TMPDIR": str(root),
            "BQAA_CONFIG_PATH": str(cfg_path),
        }
        resolved_a = config.resolve_config(
            workspace_paths=[str(ws)], config_path=str(cfg_path), env=base_env
        )
        self.assertTrue(resolved_a.access_token_command_malformed)
        self.assertEqual(resolved_a.access_token_command, [])
        with mock.patch.dict(os.environ, base_env, clear=True):
            with mock.patch.object(
                subprocess,
                "Popen",
                side_effect=AssertionError("must not spawn drainer when command is malformed"),
            ):
                self.assertFalse(drainer.ensure_drainer(resolved_a))

        # (b) Malformed cfg + lower-precedence BQAA_ACCESS_TOKEN_COMMAND in env -> still refuses to spawn.
        env_with_cmd = {**base_env, "BQAA_ACCESS_TOKEN_COMMAND": "env-cmd --x"}
        with mock.patch.dict(os.environ, env_with_cmd, clear=True):
            with mock.patch.object(
                subprocess,
                "Popen",
                side_effect=AssertionError("must not spawn drainer with inherited env command"),
            ):
                self.assertFalse(drainer.ensure_drainer(resolved_a))

        # (c) Explicit BQAA_ACCESS_TOKEN overrides malformed command -> spawns and strips stale BQAA_ACCESS_TOKEN_COMMAND.
        env_with_tok = {
            **env_with_cmd,
            "BQAA_ACCESS_TOKEN": "explicit-tok-override",
        }
        captured_env: dict[str, Any] = {}

        def _capture_popen(cmd: list[str], **kwargs: Any) -> Any:
            captured_env["cmd"] = cmd
            captured_env["env"] = kwargs.get("env", {})
            return mock.MagicMock()

        with mock.patch.dict(os.environ, env_with_tok, clear=True):
            with mock.patch.object(subprocess, "Popen", side_effect=_capture_popen):
                self.assertTrue(drainer.ensure_drainer(resolved_a))
        self.assertNotIn("BQAA_ACCESS_TOKEN_COMMAND", captured_env["env"])
        self.assertEqual(
            captured_env["env"].get("BQAA_ACCESS_TOKEN"),
            "explicit-tok-override",
        )

    def test_default_config_reaches_builtin_adc_refresh_without_gcloud(self) -> None:
        oauth_bodies: list[str] = []

        class OAuthHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                oauth_bodies.append(self.rfile.read(length).decode("utf-8"))
                body = json.dumps({"access_token": "tok-from-adc-refresh"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        oauth = http.server.ThreadingHTTPServer(("127.0.0.1", 0), OAuthHandler)
        oauth_thread = threading.Thread(
            target=oauth.serve_forever,
            kwargs={"poll_interval": 0.01},
            daemon=True,
        )
        oauth_thread.start()
        try:
            root = Path(self.tmp.name)
            empty_bin = root / "empty_bin"
            empty_bin.mkdir()
            home = root / "home_adc"
            home.mkdir()
            adc_file = root / "adc.json"
            adc_file.write_text(
                json.dumps({
                    "type": "authorized_user",
                    "client_id": "test-client",
                    "client_secret": "test-client-secret",
                    "refresh_token": "test-refresh-token",
                }),
                encoding="utf-8",
            )
            # ADC file present, no gcloud on PATH, nothing configured.
            env = {
                "HOME": str(home),
                "TMPDIR": str(root),
                "PATH": str(empty_bin),
                "GOOGLE_APPLICATION_CREDENTIALS": str(adc_file),
            }
            cfg = config.resolve_config(env=env)
            client = bigquery_rest.BigQueryRestClient.from_config(cfg, env=env)
            host, port = oauth.server_address
            client.token_provider._oauth_token_url = f"http://{host}:{port}/token"
            try:
                token = client.token_provider.get_token()
            except bigquery_rest.TokenError as exc:
                self.fail(f"built-in credential chain was not reached: {exc}")
            self.assertEqual(token, "tok-from-adc-refresh")
            self.assertEqual(len(oauth_bodies), 1)
            self.assertIn("grant_type=refresh_token", oauth_bodies[0])
        finally:
            oauth.shutdown()
            oauth.server_close()
            oauth_thread.join(timeout=2.0)

    def test_ensure_drainer_exports_no_token_command_for_default_config(self) -> None:
        root = Path(self.tmp.name)
        cfg = config.resolve_config(
            env={
                "HOME": str(root / "home_default"),
                "TMPDIR": str(root),
                "BQAA_TRACE_ENABLED": "true",
                "BQAA_PROJECT_ID": "test-gcp-proj",
                "BQAA_DATASET": "agent_analytics",
                "BQAA_SPOOL_DIR": str(self.spool_root),
            }
        )
        self.assertTrue(cfg.enabled)
        captured: dict[str, Any] = {}

        def _fake_popen(cmd: list[str], **kwargs: Any) -> mock.MagicMock:
            captured["env"] = dict(kwargs.get("env") or {})
            return mock.MagicMock()

        parent_env = {
            k: v for k, v in os.environ.items() if k != "BQAA_ACCESS_TOKEN_COMMAND"
        }
        with mock.patch.dict(os.environ, parent_env, clear=True), mock.patch.object(
            drainer.subprocess, "Popen", side_effect=_fake_popen
        ):
            self.assertTrue(drainer.ensure_drainer(cfg))
        # The detached drainer resolves the same built-in chain on its own.
        self.assertIsNone(captured["env"].get("BQAA_ACCESS_TOKEN_COMMAND"))

    def test_drainer_stops_immediately_on_initial_or_late_dry_run_envelope(self) -> None:
        # 1. Initial locked whole-queue scan catches a dry_run envelope sorting
        #    after a live envelope BEFORE sending anything.
        dest_init = self.spool_root / "dest-init-dry"
        dest_init.mkdir(parents=True, mode=0o700)
        spool.write_envelope_atomic(
            dest_init,
            {
                "version": 1,
                "destination": {
                    "project": "test-gcp-proj",
                    "dataset": "agent_analytics",
                    "table": "agent_events",
                },
                "rows": [make_sample_row("evt-live-first")],
            },
            filename="001-live.json",
        )
        spool.write_envelope_atomic(
            dest_init,
            {
                "version": 1,
                "dry_run": True,
                "destination": {
                    "project": "test-gcp-proj",
                    "dataset": "agent_analytics",
                    "table": "agent_events",
                },
                "rows": [make_sample_row("evt-dry-second")],
            },
            filename="002-dry.json",
        )
        spool.write_drain_status(
            dest_init,
            {
                "last_run_at": 1.0,
                "outcome": "ok",
                "rows_sent": 5,
                "rows_dead_lettered": 0,
                "files_drained": 1,
                "files_retried": 0,
                "pending_remaining": 0,
                "last_error": None,
            },
        )
        res_init = drainer.drain_destination(
            dest_init, self.cfg, once=True, client=self.client
        )
        self.assertTrue(res_init.get("dry_run"))
        self.assertEqual(res_init["outcome"], "dry_run")
        self.assertEqual(res_init["rows_sent"], 0)
        self.assertEqual(res_init["pending_remaining"], 2)
        self.assertEqual(res_init["pending_files"], 2)
        self.assertEqual(self.server.requests, [])
        self.assertEqual(
            [p.name for p in spool.list_pending_files(dest_init)],
            ["001-live.json", "002-dry.json"],
        )
        persisted_init = spool.read_drain_status(dest_init)
        self.assertIsNotNone(persisted_init)
        self.assertEqual(persisted_init["outcome"], "dry_run")
        self.assertEqual(persisted_init["last_error"], "dry_run_envelope_detected")
        self.assertEqual(persisted_init["pending_remaining"], 2)

        # 2. Per-envelope guard during a running drain: if a dry_run envelope is
        #    copied into dest_dir while a drain is already running, it is left
        #    pending untouched and the drain stops immediately.
        dest_late = self.spool_root / "dest-late-dry"
        dest_late.mkdir(parents=True, mode=0o700)
        spool.write_envelope_atomic(
            dest_late,
            {
                "version": 1,
                "destination": {
                    "project": "test-gcp-proj",
                    "dataset": "agent_analytics",
                    "table": "agent_events",
                },
                "rows": [make_sample_row("evt-live-before-copy")],
            },
            filename="001-live.json",
        )
        self.server.queue_insert(200, {})
        real_insert = self.client.insert_rows
        copied = [False]

        def _insert_and_copy_dry(*args: Any, **kwargs: Any) -> Any:
            out = real_insert(*args, **kwargs)
            if not copied[0]:
                copied[0] = True
                spool.write_envelope_atomic(
                    dest_late,
                    {
                        "version": 1,
                        "dry_run": True,
                        "destination": {
                            "project": "test-gcp-proj",
                            "dataset": "agent_analytics",
                            "table": "agent_events",
                        },
                        "rows": [make_sample_row("evt-copied-dry")],
                    },
                    filename="002-copied-dry.json",
                )
                spool.write_envelope_atomic(
                    dest_late,
                    {
                        "version": 1,
                        "destination": {
                            "project": "test-gcp-proj",
                            "dataset": "agent_analytics",
                            "table": "agent_events",
                        },
                        "rows": [make_sample_row("evt-after-dry")],
                    },
                    filename="003-after-dry.json",
                )
            return out

        with mock.patch.object(self.client, "insert_rows", side_effect=_insert_and_copy_dry):
            res_late = drainer.drain_destination(
                dest_late,
                self.cfg,
                once=False,
                idle_exit_s=0.3,
                deadline_s=5.0,
                client=self.client,
            )
        self.assertTrue(res_late.get("dry_run"))
        self.assertEqual(res_late["outcome"], "dry_run")
        self.assertEqual(res_late["rows_sent"], 1)
        self.assertEqual(res_late["pending_remaining"], 2)
        self.assertEqual(res_late["pending_files"], 2)
        self.assertEqual(len(self.server.requests), 1)
        self.assertEqual(
            [p.name for p in spool.list_pending_files(dest_late)],
            ["002-copied-dry.json", "003-after-dry.json"],
        )

    def test_quarantine_and_drainer_never_unlink_unreadable_envelope(self) -> None:
        dest = self.spool_root / "dest-unreadable"
        dest.mkdir(parents=True, mode=0o700)
        unreadable = spool.write_envelope_atomic(
            dest,
            {
                "version": 1,
                "destination": {
                    "project": "test-gcp-proj",
                    "dataset": "agent_analytics",
                    "table": "agent_events",
                },
                "rows": [make_sample_row("evt-protected-data")],
            },
            filename="001-unreadable.json",
        )
        original_bytes = unreadable.read_bytes()

        # (a) Direct quarantine_corrupt_file on an unreadable file raises OSError,
        #     leaves the original intact, and writes no dead-letter stub.
        real_open = spool._open_regular_nofollow_read

        def _fail_unreadable(path: Path) -> bytes:
            if path == unreadable:
                raise spool.SpoolSecurityError("Cannot safely open: Permission denied")
            return real_open(path)

        with mock.patch.object(spool, "_open_regular_nofollow_read", side_effect=_fail_unreadable):
            with self.assertRaises(OSError):
                spool.quarantine_corrupt_file(dest, unreadable, "simulated")
        self.assertTrue(unreadable.exists())
        self.assertEqual(unreadable.read_bytes(), original_bytes)
        self.assertEqual(spool.list_dead_letter_files(dest), [])

        # (b) On POSIX non-root, real chmod 0o000 also preserves original during
        #     full drain_destination while still draining a healthy sibling file.
        healthy = spool.write_envelope_atomic(
            dest,
            {
                "version": 1,
                "destination": {
                    "project": "test-gcp-proj",
                    "dataset": "agent_analytics",
                    "table": "agent_events",
                },
                "rows": [make_sample_row("evt-healthy-sibling")],
            },
            filename="002-healthy.json",
        )
        corrupt = dest / "003-corrupt.json"
        corrupt.write_text("{invalid-json", encoding="utf-8")
        self.server.queue_insert(200, {})

        use_real_chmod = os.name == "posix" and getattr(os, "geteuid", lambda: 0)() != 0
        if use_real_chmod:
            os.chmod(unreadable, 0o000)
        try:
            if use_real_chmod:
                res = drainer.drain_destination(
                    dest, self.cfg, once=True, client=self.client
                )
            else:
                with mock.patch.object(
                    spool, "_open_regular_nofollow_read", side_effect=_fail_unreadable
                ):
                    res = drainer.drain_destination(
                        dest, self.cfg, once=True, client=self.client
                    )
        finally:
            if use_real_chmod:
                os.chmod(unreadable, 0o600)

        self.assertEqual(res["outcome"], "partial")
        self.assertEqual(res["rows_sent"], 1)
        self.assertEqual(res["files_retried"], 1)
        self.assertEqual(res["files_dead_lettered"], 1)
        self.assertEqual(res["pending_remaining"], 1)
        self.assertTrue(unreadable.exists())
        self.assertEqual(unreadable.read_bytes(), original_bytes)
        self.assertFalse(healthy.exists())
        self.assertFalse(corrupt.exists())
        dl_files = spool.list_dead_letter_files(dest)
        self.assertEqual(len(dl_files), 1)
        dl_env = spool.read_envelope(dl_files[0])
        self.assertEqual(dl_env["original_file"], "003-corrupt.json")
        self.assertIn("{invalid-json", dl_env["preview"])

    def test_unreadable_envelope_uses_exponential_backoff_and_skips_until_due(
        self,
    ) -> None:
        dest = self.spool_root / "dest-unreadable-backoff"
        dest.mkdir(parents=True, mode=0o700)
        # Healthy sibling sorts BEFORE the unreadable file so its slow upload
        # advances the clock past pass-start before the unreadable file fails.
        sibling = spool.write_envelope_atomic(
            dest,
            {
                "version": 1,
                "destination": {
                    "project": "test-gcp-proj",
                    "dataset": "agent_analytics",
                    "table": "agent_events",
                },
                "rows": [make_sample_row("evt-slow-healthy-first")],
            },
            filename="001-slow-healthy.json",
        )
        unreadable = spool.write_envelope_atomic(
            dest,
            {
                "version": 1,
                "destination": {
                    "project": "test-gcp-proj",
                    "dataset": "agent_analytics",
                    "table": "agent_events",
                },
                "rows": [make_sample_row("evt-unreadable-exp")],
            },
            filename="002-unreadable.json",
        )
        self.server.queue_insert(200, {})
        self.server.queue_insert(200, {})

        # Distinct wall and monotonic epochs catch any accidental clock-domain mixup.
        fake_wall = [1_700_000_000.0]
        fake_mono = [100.0]
        unreadable_read_times: list[float] = []
        uniform_bounds: list[tuple[float, float]] = []
        real_read = spool.read_envelope
        real_insert = self.client.insert_rows
        first_upload_done = [False]

        def _slow_first_insert(*args: Any, **kwargs: Any) -> Any:
            if not first_upload_done[0]:
                first_upload_done[0] = True
                # Simulate a 2.5s upload for 001-slow-healthy.json before
                # 002-unreadable.json is attempted in the same pass.
                fake_mono[0] += 2.5
                fake_wall[0] += 2.5
            return real_insert(*args, **kwargs)

        def _controlled_read(path: Path) -> dict[str, Any]:
            if path == unreadable:
                unreadable_read_times.append(fake_mono[0])
                # Fail initial dry-run scan (read #1) + first 3 drain attempts
                # (reads #2..#4), then succeed on drain attempt #4 (read #5).
                if len(unreadable_read_times) <= 4:
                    raise spool.SpoolSecurityError("Permission denied")
            return real_read(path)

        def _upper_bound_uniform(lo: float, hi: float) -> float:
            uniform_bounds.append((lo, hi))
            return hi

        def _advancing_sleep(seconds: float) -> None:
            fake_mono[0] += seconds
            fake_wall[0] += seconds

        with mock.patch.object(self.client, "insert_rows", side_effect=_slow_first_insert):
            with mock.patch.object(spool, "read_envelope", side_effect=_controlled_read):
                with mock.patch.object(
                    drainer.random, "uniform", side_effect=_upper_bound_uniform
                ):
                    with mock.patch.object(
                        drainer.time, "time", side_effect=lambda: fake_wall[0]
                    ):
                        with mock.patch.object(
                            drainer.time, "monotonic", side_effect=lambda: fake_mono[0]
                        ):
                            with mock.patch.object(
                                drainer.time, "sleep", side_effect=_advancing_sleep
                            ):
                                res = drainer.drain_destination(
                                    dest,
                                    self.cfg,
                                    once=False,
                                    idle_exit_s=0.1,
                                    deadline_s=30.0,
                                    client=self.client,
                                )

        # Read #1 happens during pass-0 dry-run scan at t=100.0.
        # Drain attempts happen after the 2.5s healthy upload at t=102.5,
        # then after exponential delays 1.0s (103.5), 2.0s (105.5), 4.0s (109.5).
        self.assertEqual(unreadable_read_times[0], 100.0)
        drain_read_times = unreadable_read_times[1:]
        self.assertEqual(drain_read_times, [102.5, 103.5, 105.5, 109.5])
        actual_delays = [
            b - a for a, b in zip(drain_read_times, drain_read_times[1:])
        ]
        self.assertEqual(actual_delays, [1.0, 2.0, 4.0])
        self.assertEqual(uniform_bounds, [(0.5, 1.0), (1.0, 2.0), (2.0, 4.0)])
        self.assertEqual(res["files_retried"], 3)
        self.assertEqual(res["rows_sent"], 2)
        self.assertEqual(res["pending_remaining"], 0)
        self.assertFalse(unreadable.exists())
        self.assertFalse(sibling.exists())

    def test_continuous_drainer_retries_unreadable_preflight_without_skipping_dry_run_guard(
        self,
    ) -> None:
        # (a) First scandir fails with PermissionError, second succeeds and
        # reveals a dry_run envelope after a live envelope: continuous drainer
        # MUST retry preflight and abort on dry_run without uploading live rows.
        dest = self.spool_root / "dest-preflight-retry"
        dest.mkdir(parents=True, mode=0o700)
        spool.write_envelope_atomic(
            dest,
            {
                "version": 1,
                "destination": {
                    "project": "test-gcp-proj",
                    "dataset": "agent_analytics",
                    "table": "agent_events",
                },
                "rows": [make_sample_row("evt-live-behind-perm")],
            },
            filename="001-live.json",
        )
        spool.write_envelope_atomic(
            dest,
            {
                "version": 1,
                "dry_run": True,
                "destination": {
                    "project": "test-gcp-proj",
                    "dataset": "agent_analytics",
                    "table": "agent_events",
                },
                "rows": [make_sample_row("evt-dry-behind-perm")],
            },
            filename="002-dry.json",
        )
        real_scandir = spool.os.scandir
        dest_stat = os.stat(dest)
        scandir_calls = [0]
        fake_mono = [500.0]

        def _matches_dir(path: Any, target: Path, target_stat: os.stat_result) -> bool:
            if isinstance(path, int):
                st_fd = os.fstat(path)
                return (st_fd.st_dev, st_fd.st_ino) == (target_stat.st_dev, target_stat.st_ino)
            return Path(path) == target

        def _fail_first_scandir(path: Any = "."):
            if _matches_dir(path, dest, dest_stat):
                scandir_calls[0] += 1
                if scandir_calls[0] == 1:
                    raise PermissionError(13, "Permission denied", str(dest))
            return real_scandir(path)

        def _advancing_sleep(seconds: float) -> None:
            fake_mono[0] += seconds

        with mock.patch.object(spool.os, "scandir", side_effect=_fail_first_scandir):
            with mock.patch.object(drainer.time, "monotonic", side_effect=lambda: fake_mono[0]):
                with mock.patch.object(drainer.time, "sleep", side_effect=_advancing_sleep):
                    res = drainer.drain_destination(
                        dest,
                        self.cfg,
                        once=False,
                        idle_exit_s=0.1,
                        deadline_s=10.0,
                        client=self.client,
                    )
        self.assertEqual(scandir_calls[0], 2)
        self.assertTrue(res.get("dry_run"))
        self.assertEqual(res["outcome"], "dry_run")
        self.assertEqual(res["rows_sent"], 0)
        self.assertEqual(res["pending_remaining"], 2)
        self.assertEqual(res["pending_files"], 2)
        self.assertEqual(self.server.requests, [])
        st = spool.read_drain_status(dest)
        self.assertIsNotNone(st)
        self.assertEqual(st["outcome"], "dry_run")

        # (b) Persistent PermissionError until deadline fails closed with
        # outcome='error' and overwrites any stale 'ok' status.
        dest_err = self.spool_root / "dest-preflight-perm-err"
        dest_err.mkdir(parents=True, mode=0o700)
        spool.write_drain_status(
            dest_err,
            {
                "last_run_at": 1.0,
                "outcome": "ok",
                "rows_sent": 10,
                "rows_dead_lettered": 0,
                "files_drained": 1,
                "files_retried": 0,
                "pending_remaining": 0,
                "last_error": None,
            },
        )
        fake_mono_err = [600.0]
        dest_err_stat = os.stat(dest_err)

        def _always_deny_scandir(path: Any = "."):
            if _matches_dir(path, dest_err, dest_err_stat):
                raise PermissionError(13, "Permission denied", str(dest_err))
            return real_scandir(path)

        def _advancing_sleep_err(seconds: float) -> None:
            fake_mono_err[0] += seconds

        with mock.patch.object(spool.os, "scandir", side_effect=_always_deny_scandir):
            with mock.patch.object(
                drainer.time, "monotonic", side_effect=lambda: fake_mono_err[0]
            ):
                with mock.patch.object(
                    drainer.time, "sleep", side_effect=_advancing_sleep_err
                ):
                    res_err = drainer.drain_destination(
                        dest_err,
                        self.cfg,
                        once=False,
                        idle_exit_s=0.1,
                        deadline_s=3.0,
                        client=self.client,
                    )
        self.assertEqual(res_err["outcome"], "error")
        self.assertIn("queue_dir_unreadable", res_err["last_error"])
        self.assertEqual(res_err["rows_sent"], 0)
        st_err = spool.read_drain_status(dest_err)
        self.assertIsNotNone(st_err)
        self.assertEqual(st_err["outcome"], "error")
        self.assertIn("queue_dir_unreadable", st_err["last_error"])

    def test_atomic_write_fsync_failure_dir_fsync_and_dead_letter_dry_run_marker(
        self,
    ) -> None:
        dest = self.spool_root / "dest-durability-and-dl-dry"
        dest.mkdir(parents=True, mode=0o700)
        corrupt = dest / "001-corrupt.json"
        corrupt.write_text("{bad-json", encoding="utf-8")

        # (a) Failed file fsync propagates and prevents unlinking the original.
        with mock.patch.object(
            spool.os, "fsync", side_effect=OSError(errno.EIO, "disk I/O error")
        ):
            with self.assertRaises(OSError) as cm:
                spool.quarantine_corrupt_file(dest, corrupt, "bad json")
        self.assertEqual(cm.exception.errno, errno.EIO)
        self.assertTrue(corrupt.exists())
        self.assertEqual(corrupt.read_text(encoding="utf-8"), "{bad-json")
        self.assertEqual(spool.list_dead_letter_files(dest), [])
        dl_dir = spool.dead_letter_dir(dest)
        self.assertEqual([p.name for p in dl_dir.iterdir()], [])

        # (b) Normal atomic write fsyncs the temp file BEFORE os.replace, then
        # fsyncs the parent directory AFTER os.replace. Pin descriptor types
        # and inode identities via os.fstat rather than relying on call counts.
        real_fsync = spool.os.fsync
        real_replace = spool.os.replace
        dest_stat = os.lstat(dest)
        events: list[tuple[Any, ...]] = []

        def _recording_fsync(fd: int) -> None:
            st = os.fstat(fd)
            if stat.S_ISREG(st.st_mode):
                events.append(("fsync_file", (st.st_dev, st.st_ino)))
            elif stat.S_ISDIR(st.st_mode):
                events.append(("fsync_dir", (st.st_dev, st.st_ino)))
            else:
                events.append(("fsync_other", st.st_mode))
            real_fsync(fd)

        def _recording_replace(src: str, dst: str) -> None:
            src_st = os.lstat(src)
            events.append(("replace", (src_st.st_dev, src_st.st_ino), dst))
            real_replace(src, dst)

        with mock.patch.object(spool.os, "fsync", side_effect=_recording_fsync):
            with mock.patch.object(spool.os, "replace", side_effect=_recording_replace):
                written = spool.write_envelope_atomic(
                    dest, {"version": 1, "rows": []}, filename="002-ok.json"
                )
        self.assertTrue(written.exists())
        if os.name == "posix":
            written_stat = os.lstat(written)
            self.assertEqual(
                [e[0] for e in events],
                ["fsync_file", "replace", "fsync_dir"],
            )
            self.assertEqual(events[0][1], (written_stat.st_dev, written_stat.st_ino))
            self.assertEqual(events[1][1], (written_stat.st_dev, written_stat.st_ino))
            self.assertEqual(events[1][2], str(written))
            self.assertEqual(events[2][1], (dest_stat.st_dev, dest_stat.st_ino))

            for ignored_err in (errno.EINVAL, errno.EBADF):
                seen_dir_fsync = [False]

                def _dir_unsupported_fsync(fd: int) -> None:
                    if stat.S_ISDIR(os.fstat(fd).st_mode):
                        seen_dir_fsync[0] = True
                        raise OSError(ignored_err, "dir fsync unsupported")
                    real_fsync(fd)

                with mock.patch.object(spool.os, "fsync", side_effect=_dir_unsupported_fsync):
                    p = spool.write_envelope_atomic(
                        dest, {"version": 1, "rows": []}, filename=f"003-{ignored_err}.json"
                    )
                self.assertTrue(seen_dir_fsync[0])
                self.assertTrue(p.exists())
                p.unlink()

            seen_dir_eio = [False]

            def _dir_eio_fsync(fd: int) -> None:
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    seen_dir_eio[0] = True
                    raise OSError(errno.EIO, "dir fsync I/O error")
                real_fsync(fd)

            # Pre-rename file fsync EIO must raise, leave zero dead-letter
            # files, and keep the corrupt original untouched.
            def _file_eio_fsync(fd: int) -> None:
                if stat.S_ISREG(os.fstat(fd).st_mode):
                    raise OSError(errno.EIO, "file fsync I/O error")
                real_fsync(fd)

            with mock.patch.object(spool.os, "fsync", side_effect=_file_eio_fsync):
                with self.assertRaises(OSError) as file_cm:
                    spool.quarantine_corrupt_file(dest, corrupt, "bad json")
            self.assertEqual(file_cm.exception.errno, errno.EIO)
            self.assertTrue(corrupt.exists())
            self.assertEqual(spool.list_dead_letter_files(dest), [])

            # Post-rename dir fsync EIO is best-effort once os.replace commits:
            # dead-letter copy is published and corrupt original is removed.
            with mock.patch.object(spool.os, "fsync", side_effect=_dir_eio_fsync):
                dl_written = spool.quarantine_corrupt_file(dest, corrupt, "bad json")
            self.assertTrue(seen_dir_eio[0])
            self.assertIsNotNone(dl_written)
            self.assertFalse(corrupt.exists())
            self.assertEqual(len(spool.list_dead_letter_files(dest)), 1)

            # Mode-0300 write-only dead-letter directory also publishes stub and
            # unlinks the corrupt original without leaving both files behind.
            if getattr(os, "geteuid", lambda: 0)() != 0:
                corrupt_0300 = dest / "004-corrupt-0300.json"
                corrupt_0300.write_text("{broken-0300", encoding="utf-8")
                os.chmod(dl_dir, 0o300)
                try:
                    dl_0300 = spool.quarantine_corrupt_file(
                        dest, corrupt_0300, "bad json 0300"
                    )
                finally:
                    os.chmod(dl_dir, 0o700)
                self.assertIsNotNone(dl_0300)
                self.assertFalse(corrupt_0300.exists())
                self.assertEqual(len(spool.list_dead_letter_files(dest)), 2)
        else:
            corrupt.unlink()

        written.unlink()

        # (c) Dead-letter quarantine + replay preserve dry_run: true so backfill
        # cannot deliver a marked dry-run envelope into a live destination.
        dl_dest = self.spool_root / "dest-dl-dry-run"
        dl_dest.mkdir(parents=True, mode=0o700)
        dry_envelope = {
            "version": 1,
            "dry_run": True,
            "destination": {
                "project": "test-gcp-proj",
                "dataset": "agent_analytics",
                "table": "agent_events",
            },
            "rows": [make_sample_row("evt-dry-dl-row")],
        }
        dl_path = spool.quarantine_rows(
            dl_dest, dry_envelope, dry_envelope["rows"], "rejected_for_test"
        )
        self.assertTrue(spool.read_envelope(dl_path).get("dry_run"))

        replayed = spool.replay_dead_letters(dl_dest)
        self.assertEqual(replayed["replayed_files"], 1)
        self.assertEqual(replayed["replayed_rows"], 1)
        pending_after = spool.list_pending_files(dl_dest)
        self.assertEqual(len(pending_after), 1)
        self.assertTrue(spool.read_envelope(pending_after[0]).get("dry_run"))

        res_backfill = drainer.drain_destination(
            dl_dest, self.cfg, once=True, ignore_backoff=True, client=self.client
        )
        self.assertTrue(res_backfill.get("dry_run"))
        self.assertEqual(res_backfill["outcome"], "dry_run")
        self.assertEqual(res_backfill["rows_sent"], 0)
        self.assertEqual(res_backfill["pending_remaining"], 1)
        self.assertEqual(res_backfill["pending_files"], 1)
        self.assertEqual(self.server.requests, [])
        self.assertEqual(len(spool.list_pending_files(dl_dest)), 1)

    def test_post_rename_dir_fsync_failure_never_duplicates_replay_or_partial_insert(
        self,
    ) -> None:
        if os.name != "posix":
            self.skipTest("POSIX directory fsync / mode-0300 semantics")

        import argparse  # noqa: PLC0415
        import bqaa_agy  # noqa: PLC0415
        import contextlib  # noqa: PLC0415
        import io  # noqa: PLC0415

        real_fsync = spool.os.fsync

        def _inserted_ids() -> list[str]:
            ids: list[str] = []
            for req in self.server.requests:
                if req["path"].endswith("/insertAll") and isinstance(req["body"], dict):
                    for r in req["body"].get("rows", []):
                        ids.append(str(r.get("insertId") or ""))
            return ids

        def _dir_eio_fsync(fd: int) -> None:
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(errno.EIO, "dir fsync I/O error")
            real_fsync(fd)

        def _file_eio_fsync(fd: int) -> None:
            if stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError(errno.EIO, "file fsync I/O error")
            real_fsync(fd)

        base_env = {
            "version": 1,
            "destination": {
                "project": "test-gcp-proj",
                "dataset": "agent_analytics",
                "table": "agent_events",
            },
            "rows": [make_sample_row("evt-1")],
        }

        # (a) Post-rename dir fsync EIO during replay_dead_letters still unlinks
        # the dead-letter source once os.replace commits, so a drain running
        # between two backfill/replay attempts delivers evt-1 exactly once.
        dest_eio = self.spool_root / "dest-replay-eio"
        dest_eio.mkdir(parents=True, mode=0o700)
        dl_path = spool.quarantine_rows(dest_eio, base_env, base_env["rows"], "transient")
        self.assertTrue(dl_path.exists())

        with mock.patch.object(spool.os, "fsync", side_effect=_dir_eio_fsync):
            replayed_first = spool.replay_dead_letters(dest_eio)
        self.assertEqual(replayed_first["replayed_files"], 1)
        self.assertEqual(replayed_first["replayed_rows"], 1)
        self.assertFalse(dl_path.exists())
        self.assertEqual(len(spool.list_pending_files(dest_eio)), 1)

        drain1 = drainer.drain_destination(
            dest_eio, self.cfg, once=True, ignore_backoff=True, client=self.client
        )
        self.assertEqual(drain1["outcome"], "ok")
        self.assertEqual(drain1["rows_sent"], 1)

        # Second backfill/replay + drain after the intervening drain sends 0 rows.
        replayed_second = spool.replay_dead_letters(dest_eio)
        self.assertEqual(replayed_second["replayed_files"], 0)
        drain2 = drainer.drain_destination(
            dest_eio, self.cfg, once=True, ignore_backoff=True, client=self.client
        )
        self.assertEqual(drain2["rows_sent"], 0)
        self.assertEqual(_inserted_ids(), ["evt-1"])

        # (b) Pre-rename file fsync EIO during replay_dead_letters still raises
        # cleanly before os.replace, leaving the dead-letter intact for retry.
        self.server.requests.clear()
        dest_pre = self.spool_root / "dest-replay-pre-eio"
        dest_pre.mkdir(parents=True, mode=0o700)
        env_pre = {**base_env, "rows": [make_sample_row("evt-pre")]}
        dl_pre = spool.quarantine_rows(dest_pre, env_pre, env_pre["rows"], "transient")
        with mock.patch.object(spool.os, "fsync", side_effect=_file_eio_fsync):
            with self.assertRaises(OSError) as pre_cm:
                spool.replay_dead_letters(dest_pre)
        self.assertEqual(pre_cm.exception.errno, errno.EIO)
        self.assertTrue(dl_pre.exists())
        self.assertEqual(spool.list_pending_files(dest_pre), [])
        replayed_pre = spool.replay_dead_letters(dest_pre)
        self.assertEqual(replayed_pre["replayed_files"], 1)
        self.assertFalse(dl_pre.exists())

        # (c) Mode-0300 queue directory (write+exec, no read): replay publishes
        # the pending envelope and unlinks the dead letter without raising on
        # directory open EACCES.
        if getattr(os, "geteuid", lambda: 0)() != 0:
            self.server.requests.clear()
            dest_perm = self.spool_root / "dest-replay-0300"
            dest_perm.mkdir(parents=True, mode=0o700)
            env2 = {**base_env, "rows": [make_sample_row("evt-2")]}
            dl2 = spool.quarantine_rows(dest_perm, env2, env2["rows"], "transient")
            os.chmod(dest_perm, 0o300)
            try:
                replayed2 = spool.replay_dead_letters(dest_perm)
                self.assertEqual(replayed2["replayed_files"], 1)
                self.assertFalse(dl2.exists())
            finally:
                os.chmod(dest_perm, 0o700)
            res2 = drainer.drain_destination(
                dest_perm, self.cfg, once=True, ignore_backoff=True, client=self.client
            )
            self.assertEqual(res2["rows_sent"], 1)
            self.assertEqual(_inserted_ids(), ["evt-2"])

        # (d) Partial insert followed by a post-rename dir fsync EIO in
        # dead-letter/ must NOT resend the already-accepted row or write a
        # second dead letter on the next drain.
        self.server.requests.clear()
        dest_partial = self.spool_root / "dest-partial-dir-eio"
        dest_partial.mkdir(parents=True, mode=0o700)
        partial_env = {
            **base_env,
            "rows": [make_sample_row("evt-accepted"), make_sample_row("evt-rejected")],
        }
        spool.write_envelope_atomic(dest_partial, partial_env, filename="001-partial.json")
        self.server.queue_insert(
            200,
            {"insertErrors": [{"index": 1, "errors": [{"reason": "invalid", "message": "bad row"}]}]},
        )
        with mock.patch.object(spool.os, "fsync", side_effect=_dir_eio_fsync):
            part_res1 = drainer.drain_destination(
                dest_partial, self.cfg, once=True, ignore_backoff=True, client=self.client
            )
        self.assertEqual(part_res1["outcome"], "partial")
        self.assertEqual(part_res1["rows_sent"], 1)
        self.assertEqual(part_res1["rows_dead_lettered"], 1)
        self.assertEqual(spool.list_pending_files(dest_partial), [])
        self.assertEqual(len(spool.list_dead_letter_files(dest_partial)), 1)

        part_res2 = drainer.drain_destination(
            dest_partial, self.cfg, once=True, ignore_backoff=True, client=self.client
        )
        self.assertEqual(part_res2["outcome"], "idle")
        self.assertEqual(part_res2["rows_sent"], 0)
        self.assertEqual(_inserted_ids(), ["evt-accepted", "evt-rejected"])
        self.assertEqual(len(spool.list_dead_letter_files(dest_partial)), 1)

        # (e) End-to-end bqaa_agy._cmd_backfill under post-rename dir fsync EIO
        # delivers evt-backfill-1 once even if an intervening drain or second
        # backfill runs afterwards.
        self.server.requests.clear()
        cfg_bf = FakeConfig(
            spool_dir=str(self.spool_root / "bf-spool"),
            http_endpoint=self.server.base_url,
        )
        bf_dest = spool.destination_dir(cfg_bf)
        bf_dest.mkdir(parents=True, mode=0o700)
        bf_env = {**base_env, "rows": [make_sample_row("evt-backfill-1")]}
        bf_dl = spool.quarantine_rows(bf_dest, bf_env, bf_env["rows"], "transient")
        ws_dir = Path(self.tmp.name) / "ws-bf"
        ws_dir.mkdir(exist_ok=True)
        bf_args = argparse.Namespace(
            workspace=str(ws_dir),
            config=str(Path(self.tmp.name) / "bf-config.json"),
            no_flush=False,
            timeout=15.0,
            json=True,
            _resolved_cfg=cfg_bf,
        )
        with mock.patch.dict(os.environ, {"BQAA_ACCESS_TOKEN": "tok-bf"}, clear=False):
            with mock.patch.object(spool.os, "fsync", side_effect=_dir_eio_fsync):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = bqaa_agy._cmd_backfill(bf_args)
        self.assertEqual(rc, 0, buf.getvalue())
        self.assertFalse(bf_dl.exists())
        parsed_bf = json.loads(buf.getvalue())
        self.assertTrue(parsed_bf["ok"])
        self.assertEqual(parsed_bf["replayed"]["replayed_files"], 1)
        self.assertEqual(parsed_bf["drain"]["rows_sent"], 1)
        self.assertEqual(_inserted_ids(), ["evt-backfill-1"])

        # Running backfill a second time sends nothing.
        with mock.patch.dict(os.environ, {"BQAA_ACCESS_TOKEN": "tok-bf"}, clear=False):
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = bqaa_agy._cmd_backfill(bf_args)
        self.assertEqual(rc2, 0, buf2.getvalue())
        self.assertEqual(_inserted_ids(), ["evt-backfill-1"])

    def test_partial_insert_dead_letter_sync_failure_does_not_resend_accepted_row(
        self,
    ) -> None:
        base_dest = {
            "project": "test-gcp-proj",
            "dataset": "agent_analytics",
            "table": "agent_events",
        }
        real_write_atomic = spool._write_bytes_atomic

        def _inserted_ids() -> list[str]:
            ids: list[str] = []
            for req in self.server.requests:
                if req["path"].endswith("/insertAll") and isinstance(req["body"], dict):
                    for r in req["body"].get("rows", []):
                        ids.append(str(r.get("insertId") or ""))
            return ids

        # (a) 2-row batch: row 0 accepted, row 1 rejected permanently; dead-letter
        # write fails on pre-rename sync during Drain #1. Drain #2 must dead-letter
        # row 1 without making any insertAll call or resending row 0.
        dest2 = self.spool_root / "dest-partial-dl-fail-2"
        dest2.mkdir(parents=True, mode=0o700)
        dl_dir2 = spool.dead_letter_dir(dest2)
        spool.write_envelope_atomic(
            dest2,
            {
                "version": 1,
                "destination": base_dest,
                "rows": [make_sample_row("evt-acc-2"), make_sample_row("evt-rej-2")],
            },
            filename="001-two.json",
        )
        self.server.queue_insert(
            200,
            {"insertErrors": [{"index": 1, "errors": [{"reason": "invalid", "message": "bad"}]}]},
        )

        def _fail_dl_write2(target_dir: Path, filename: str, data: bytes) -> Path:
            if target_dir == dl_dir2:
                raise OSError(errno.EIO, "dead-letter file fsync failed")
            return real_write_atomic(target_dir, filename, data)

        with mock.patch.object(spool, "_write_bytes_atomic", side_effect=_fail_dl_write2):
            res1 = drainer.drain_destination(
                dest2, self.cfg, once=True, ignore_backoff=True, client=self.client
            )
        self.assertEqual(res1["outcome"], "partial")
        self.assertEqual(res1["rows_sent"], 1)
        self.assertEqual(res1["rows_dead_lettered"], 0)
        self.assertEqual(res1["files_retried"], 1)
        self.assertEqual(len(spool.list_pending_files(dest2)), 1)
        self.assertEqual(spool.list_dead_letter_files(dest2), [])
        self.assertEqual(_inserted_ids(), ["evt-acc-2", "evt-rej-2"])

        # Clear fault: Drain #2 flushes the pending dead-letter with ZERO insertAll calls.
        req_count_before = len(self.server.requests)
        res2 = drainer.drain_destination(
            dest2, self.cfg, once=True, ignore_backoff=True, client=self.client
        )
        self.assertEqual(len(self.server.requests), req_count_before)
        self.assertEqual(res2["rows_sent"], 0)
        self.assertEqual(res2["rows_dead_lettered"], 1)
        self.assertEqual(spool.list_pending_files(dest2), [])
        dl_files2 = spool.list_dead_letter_files(dest2)
        self.assertEqual(len(dl_files2), 1)
        dl_env2 = spool.read_envelope(dl_files2[0])
        self.assertEqual([r["event_id"] for r in dl_env2["rows"]], ["evt-rej-2"])

        # (b) 3-row batch: row 0 accepted, row 1 permanent error, row 2 retryable;
        # dead-letter write fails on Drain #1. Drain #2 dead-letters row 1 and
        # resends ONLY row 2 (never row 0).
        self.server.requests.clear()
        dest3 = self.spool_root / "dest-partial-dl-fail-3"
        dest3.mkdir(parents=True, mode=0o700)
        dl_dir3 = spool.dead_letter_dir(dest3)
        spool.write_envelope_atomic(
            dest3,
            {
                "version": 1,
                "destination": base_dest,
                "rows": [
                    make_sample_row("evt-acc-3"),
                    make_sample_row("evt-rej-3"),
                    make_sample_row("evt-retry-3"),
                ],
            },
            filename="001-three.json",
        )
        self.server.queue_insert(
            200,
            {
                "insertErrors": [
                    {"index": 1, "errors": [{"reason": "invalid", "message": "bad"}]},
                    {"index": 2, "errors": [{"reason": "rateLimitExceeded", "message": "slow down"}]},
                ]
            },
        )
        self.server.queue_insert(200, {})

        def _fail_dl_write3(target_dir: Path, filename: str, data: bytes) -> Path:
            if target_dir == dl_dir3:
                raise OSError(errno.EIO, "dead-letter file fsync failed")
            return real_write_atomic(target_dir, filename, data)

        with mock.patch.object(spool, "_write_bytes_atomic", side_effect=_fail_dl_write3):
            r3_1 = drainer.drain_destination(
                dest3, self.cfg, once=True, ignore_backoff=True, client=self.client
            )
        self.assertEqual(r3_1["rows_sent"], 1)
        self.assertEqual(r3_1["files_retried"], 1)

        r3_2 = drainer.drain_destination(
            dest3, self.cfg, once=True, ignore_backoff=True, client=self.client
        )
        self.assertEqual(r3_2["rows_sent"], 1)
        self.assertEqual(r3_2["rows_dead_lettered"], 1)
        self.assertEqual(spool.list_pending_files(dest3), [])
        self.assertEqual(len(spool.list_dead_letter_files(dest3)), 1)
        # First insertAll sent all 3; second sent ONLY evt-retry-3 (evt-acc-3 sent once).
        self.assertEqual(
            _inserted_ids(),
            ["evt-acc-3", "evt-rej-3", "evt-retry-3", "evt-retry-3"],
        )

    def test_partial_progress_hitting_deadline_reports_timeout_and_exits_nonzero(
        self,
    ) -> None:
        dest = self.spool_root / "dest-partial-timeout"
        dest.mkdir(parents=True, mode=0o700)
        for idx in range(2):
            spool.write_envelope_atomic(
                dest,
                {
                    "version": 1,
                    "destination": {
                        "gcp_project": self.cfg.gcp_project,
                        "dataset": self.cfg.dataset,
                        "table": self.cfg.table,
                        "auto_create_table": False,
                    },
                    "enqueued_at": time.time(),
                    "attempts": 0,
                    "next_attempt_at": 0.0,
                    "rows": [make_sample_row(f"evt-pt-{idx}")],
                },
                filename=f"00{idx}-pt.json",
            )

        fake_mono = [100.0]

        class _SlowOkClient:
            def insert_rows(self, *args: Any, **kwargs: Any) -> Any:
                fake_mono[0] += 0.06
                return bigquery_rest.InsertOutcome(kind="ok")

        with mock.patch.object(drainer.time, "monotonic", side_effect=lambda: fake_mono[0]):
            res = drainer.drain_destination(
                dest,
                self.cfg,
                once=False,
                deadline_s=0.05,
                idle_exit_s=0.01,
                client=_SlowOkClient(),
            )
        self.assertEqual(res["outcome"], "timeout")
        self.assertEqual(res["rows_sent"], 1)
        self.assertEqual(res["files_drained"], 1)
        self.assertEqual(res["pending_remaining"], 1)
        self.assertEqual(res["last_error"], "drain_timeout")
        persisted = spool.read_drain_status(dest)
        self.assertIsNotNone(persisted)
        self.assertEqual(persisted["outcome"], "timeout")
        self.assertEqual(persisted["last_error"], "drain_timeout")

        # Verify drainer.main also exits 1 on partial-progress timeout (as started
        # by ensure_drainer, which has checked the queue's endpoint).
        with mock.patch.object(drainer, "drain_destination", return_value=res):
            with mock.patch.object(drainer, "_load_drainer_config", return_value=self.cfg):
                rc = drainer.main(["--dest-dir", str(dest), "--routed"])
        self.assertEqual(rc, 1)

        # Even if an earlier envelope recorded a non-timeout error, hitting the
        # deadline with pending files remaining must report last_error='drain_timeout'.
        dest_stale = self.spool_root / "dest-partial-timeout-stale-err"
        dest_stale.mkdir(parents=True, mode=0o700)
        for idx in range(2):
            spool.write_envelope_atomic(
                dest_stale,
                {
                    "version": 1,
                    "destination": {
                        "gcp_project": self.cfg.gcp_project,
                        "dataset": self.cfg.dataset,
                        "table": self.cfg.table,
                        "auto_create_table": False,
                    },
                    "enqueued_at": time.time(),
                    "attempts": 0,
                    "next_attempt_at": 0.0,
                    "rows": [make_sample_row(f"evt-stale-{idx}")],
                },
                filename=f"00{idx}-stale.json",
            )
        fake_mono2 = [200.0]

        class _SlowRejectedClient:
            def insert_rows(self, *args: Any, **kwargs: Any) -> Any:
                fake_mono2[0] += 0.06
                return bigquery_rest.InsertOutcome(kind="rejected", message="bad schema")

        with mock.patch.object(drainer.time, "monotonic", side_effect=lambda: fake_mono2[0]):
            res_stale = drainer.drain_destination(
                dest_stale,
                self.cfg,
                once=False,
                deadline_s=0.05,
                idle_exit_s=0.01,
                client=_SlowRejectedClient(),
            )
        self.assertEqual(res_stale["outcome"], "timeout")
        self.assertEqual(res_stale["last_error"], "drain_timeout")
        persisted_stale = spool.read_drain_status(dest_stale)
        self.assertIsNotNone(persisted_stale)
        self.assertEqual(persisted_stale["last_error"], "drain_timeout")

        # Also verify once=True records outcome='timeout' when deadline expires
        # after inserting the first envelope while a second remains pending.
        dest_once = self.spool_root / "dest-partial-timeout-once"
        dest_once.mkdir(parents=True, mode=0o700)
        for idx in range(2):
            spool.write_envelope_atomic(
                dest_once,
                {
                    "version": 1,
                    "destination": {
                        "gcp_project": self.cfg.gcp_project,
                        "dataset": self.cfg.dataset,
                        "table": self.cfg.table,
                        "auto_create_table": False,
                    },
                    "enqueued_at": time.time(),
                    "attempts": 0,
                    "next_attempt_at": 0.0,
                    "rows": [make_sample_row(f"evt-once-{idx}")],
                },
                filename=f"00{idx}-once.json",
            )
        fake_mono_once = [300.0]

        class _SlowOnceClient:
            def insert_rows(self, *args: Any, **kwargs: Any) -> Any:
                fake_mono_once[0] += 0.06
                return bigquery_rest.InsertOutcome(kind="ok")

        with mock.patch.object(
            drainer.time, "monotonic", side_effect=lambda: fake_mono_once[0]
        ):
            res_once = drainer.drain_destination(
                dest_once,
                self.cfg,
                once=True,
                deadline_s=0.05,
                ignore_backoff=True,
                client=_SlowOnceClient(),
            )
        self.assertEqual(res_once["outcome"], "timeout")
        self.assertEqual(res_once["rows_sent"], 1)
        self.assertEqual(res_once["pending_remaining"], 1)
        self.assertEqual(res_once["last_error"], "drain_timeout")

    def test_full_disk_partial_accept_aborts_drain_without_resending_accepted_rows(
        self,
    ) -> None:
        dest = self.spool_root / "dest-full-disk-partial"
        dest.mkdir(parents=True, mode=0o700)
        spool.write_envelope_atomic(
            dest,
            {
                "version": 1,
                "destination": {
                    "project": self.cfg.gcp_project,
                    "dataset": self.cfg.dataset,
                    "table": self.cfg.table,
                    "auto_create_table": False,
                },
                "enqueued_at": time.time(),
                "attempts": 0,
                "next_attempt_at": 0.0,
                "rows": [make_sample_row("evt-fd-acc"), make_sample_row("evt-fd-rej")],
            },
            filename="001-partial.json",
        )
        insert_calls = [0]
        fake_mono = [300.0]

        class _PartialAcceptClient:
            def insert_rows(self, *args: Any, **kwargs: Any) -> Any:
                insert_calls[0] += 1
                return bigquery_rest.InsertOutcome(
                    kind="partial",
                    rejected_rows={1: "invalid: bad"},
                    retry_rows=[],
                )

        # Simulate a full disk: both dead-letter write and reduced-envelope rewrite
        # fail with ENOSPC. Over a 2.5s budget, the drainer must stop immediately
        # after the rewrite failure instead of resending the accepted row.
        with mock.patch.object(
            spool, "_write_bytes_atomic", side_effect=OSError(errno.ENOSPC, "No space left on device")
        ):
            with mock.patch.object(drainer.time, "monotonic", side_effect=lambda: fake_mono[0]):
                with mock.patch.object(
                    drainer.time, "sleep", side_effect=lambda s: fake_mono.__setitem__(0, fake_mono[0] + s)
                ):
                    res = drainer.drain_destination(
                        dest,
                        self.cfg,
                        once=False,
                        deadline_s=2.5,
                        idle_exit_s=0.1,
                        client=_PartialAcceptClient(),
                    )
        self.assertEqual(insert_calls[0], 1)
        self.assertEqual(res["outcome"], "error")
        self.assertEqual(res["rows_sent"], 1)
        self.assertIn("spool_rewrite_error", str(res.get("last_error") or ""))

    def test_pending_dead_letters_flush_sets_last_error_for_rejected_outcome(
        self,
    ) -> None:
        dest = self.spool_root / "dest-pdl-last-error"
        dest.mkdir(parents=True, mode=0o700)
        spool.write_envelope_atomic(
            dest,
            {
                "version": 1,
                "destination": {
                    "gcp_project": self.cfg.gcp_project,
                    "dataset": self.cfg.dataset,
                    "table": self.cfg.table,
                    "auto_create_table": False,
                },
                "enqueued_at": time.time(),
                "attempts": 1,
                "next_attempt_at": 0.0,
                "rows": [],
                "pending_dead_letters": [
                    {
                        "reason": "partial_insert_non_retryable",
                        "row_errors": {"0": "invalid: bad"},
                        "rows": [make_sample_row("evt-pdl-bad")],
                    }
                ],
            },
            filename="001-pdl.json",
        )
        res = drainer.drain_destination(
            dest, self.cfg, once=True, ignore_backoff=True, client=self.client
        )
        self.assertEqual(res["outcome"], "rejected")
        self.assertEqual(res["rows_dead_lettered"], 1)
        self.assertEqual(res["pending_remaining"], 0)
        self.assertEqual(res["last_error"], "invalid: bad")
        self.assertEqual(len(spool.list_dead_letter_files(dest)), 1)
        self.assertEqual(self.server.requests, [])

        # Empty string in row_errors must fall back to dl_reason instead of None.
        spool.write_envelope_atomic(
            dest,
            {
                "version": 1,
                "destination": {
                    "gcp_project": self.cfg.gcp_project,
                    "dataset": self.cfg.dataset,
                    "table": self.cfg.table,
                    "auto_create_table": False,
                },
                "enqueued_at": time.time(),
                "attempts": 1,
                "next_attempt_at": 0.0,
                "rows": [],
                "pending_dead_letters": [
                    {
                        "reason": "partial_insert_non_retryable",
                        "row_errors": {"0": ""},
                        "rows": [make_sample_row("evt-pdl-empty-msg")],
                    }
                ],
            },
            filename="002-pdl-empty.json",
        )
        res_empty = drainer.drain_destination(
            dest, self.cfg, once=True, ignore_backoff=True, client=self.client
        )
        self.assertEqual(res_empty["outcome"], "rejected")
        self.assertEqual(res_empty["last_error"], "partial_insert_non_retryable")

    def test_drain_status_keeps_last_error_until_a_row_is_delivered(self) -> None:
        """A drain that delivers no row leaves the last refusal in the drain status."""
        refusal = "Access Denied: Streaming insert is not allowed in the free tier"
        self.server.queue_insert(
            403,
            {
                "error": {
                    "code": 403,
                    "status": "PERMISSION_DENIED",
                    "message": refusal,
                    "errors": [{"reason": "accessDenied", "message": refusal}],
                }
            },
        )
        dest = spool.destination_dir(self.cfg)

        def _drain(**kwargs: Any) -> tuple[str, Any, str, Any]:
            res = drainer.drain_destination(
                dest, self.cfg, once=True, ignore_backoff=True, client=self.client, **kwargs
            )
            status = spool.read_drain_status(dest)
            self.assertIsNotNone(status)
            return res["outcome"], res["last_error"], status["outcome"], status["last_error"]

        spool.enqueue_rows(self.cfg, [make_sample_row("evt-refused")])
        reason = f"HTTP 403: {refusal}"
        self.assertEqual(_drain(), ("rejected", reason, "rejected", reason))

        # The result of a drain describes that drain; only the status keeps the reason.
        with self.subTest("nothing queued"):
            self.assertEqual(_drain(), ("idle", None, "idle", reason))
        with self.subTest("an envelope without rows"):
            spool.write_envelope_atomic(dest, {"version": 1, "rows": []})
            self.assertEqual(_drain(), ("ok", None, "ok", reason))
        if drainer.fcntl is not None:
            with self.subTest("another drainer holds the lock"):
                with drainer.acquire_dest_lock(dest) as holder:
                    self.assertTrue(holder)
                    self.assertEqual(
                        _drain(deadline_s=0.05), ("locked", None, "locked", reason)
                    )
        with self.subTest("a row is delivered"):
            spool.enqueue_rows(self.cfg, [make_sample_row("evt-delivered")])
            self.assertEqual(_drain(), ("ok", None, "ok", None))

    def test_idle_drain_leaves_a_drain_status_it_cannot_read(self) -> None:
        """One failed status read does not let a drain that sends nothing erase the refusal.

        It holds for the ordinary write and for both writes made without
        .drain_status.lock. A drain that delivers a row still replaces the status.
        """
        self.server.queue_insert(
            403,
            {"error": {"code": 403, "status": "PERMISSION_DENIED", "message": "Access Denied"}},
        )
        dest = spool.destination_dir(self.cfg)
        real_open = os.open
        real_status_lock = drainer._acquire_status_lock
        failed_reads: list[str] = []
        released: list[bool] = []

        def _fail_first_status_read(path: Any, *args: Any, **kwargs: Any) -> int:
            if str(path) == str(spool.status_file(dest)) and not failed_reads:
                failed_reads.append(str(path))
                raise OSError(errno.EIO, "read failed")
            return real_open(path, *args, **kwargs)

        def _drain() -> str:
            return drainer.drain_destination(
                dest, self.cfg, once=True, ignore_backoff=True, client=self.client
            )["outcome"]

        def _drain_with_one_failed_read(status_lock: Any) -> str:
            failed_reads.clear()
            with mock.patch.object(drainer, "_acquire_status_lock", side_effect=status_lock):
                with mock.patch.object(spool.os, "open", side_effect=_fail_first_status_read):
                    outcome = _drain()
            self.assertEqual(len(failed_reads), 1)
            return outcome

        @contextlib.contextmanager
        def _ordinary(d: Path, **kwargs: Any) -> Any:
            with real_status_lock(d, **kwargs) as acquired:
                yield acquired
                # .drainer.lock goes first, so no other drainer records "locked" now.
                released.append(not drainer.is_drainer_locked(d))

        @contextlib.contextmanager
        def _busy(d: Path, **kwargs: Any) -> Any:
            yield False
            released.append(not drainer.is_drainer_locked(d))

        spool.enqueue_rows(self.cfg, [make_sample_row("evt-refused")])
        self.assertEqual(_drain(), "rejected")
        refused = spool.read_drain_status(dest)
        self.assertEqual(refused["last_error"], "HTTP 403: Access Denied")

        for label, status_lock, releases in (
            ("ordinary write", _ordinary, [True]),
            ("status lock busy", _busy, [True]),
            ("status lock error", OSError(errno.EIO, "lock failed"), []),
        ):
            with self.subTest(label):
                released.clear()
                self.assertEqual(_drain_with_one_failed_read(status_lock), "idle")
                self.assertEqual(spool.read_drain_status(dest), refused)
                self.assertEqual(released, releases)

        self.assertEqual(_drain(), "idle")
        status = spool.read_drain_status(dest)
        self.assertEqual((status["outcome"], status["last_error"]), ("idle", refused["last_error"]))
        spool.enqueue_rows(self.cfg, [make_sample_row("evt-delivered")])
        self.assertEqual(_drain_with_one_failed_read(_ordinary), "ok")
        status = spool.read_drain_status(dest)
        self.assertEqual((status["outcome"], status["last_error"]), ("ok", None))

    def test_empty_envelope_unlink_error_fails_closed_without_spinning(
        self,
    ) -> None:
        base_empty = {
            "version": 1,
            "destination": {
                "project": self.cfg.gcp_project,
                "dataset": self.cfg.dataset,
                "table": self.cfg.table,
                "auto_create_table": False,
            },
            "enqueued_at": time.time(),
            "attempts": 0,
            "next_attempt_at": 0.0,
            "rows": [],
        }
        real_unlink = Path.unlink

        # (a) once=True with PermissionError on empty-envelope unlink fails
        # closed with outcome='error', files_drained=0, pending_remaining=1.
        dest_once = self.spool_root / "dest-empty-unlink-once"
        dest_once.mkdir(parents=True, mode=0o700)
        env_once = spool.write_envelope_atomic(
            dest_once, base_empty, filename="001-empty.json"
        )
        once_calls = [0]

        def _deny_once(p: Path, *args: Any, **kwargs: Any) -> None:
            if p == env_once:
                once_calls[0] += 1
                raise PermissionError(errno.EACCES, "Permission denied", str(p))
            return real_unlink(p, *args, **kwargs)

        with mock.patch.object(Path, "unlink", autospec=True, side_effect=_deny_once):
            res_once = drainer.drain_destination(
                dest_once, self.cfg, once=True, ignore_backoff=True, client=self.client
            )
        self.assertEqual(res_once["outcome"], "error")
        self.assertEqual(res_once["files_drained"], 0)
        self.assertEqual(res_once["pending_remaining"], 1)
        self.assertIn("spool_unlink_error", str(res_once.get("last_error") or ""))
        self.assertEqual(once_calls[0], 1)
        self.assertTrue(env_once.exists())

        # (b) once=False daemon loop with PermissionError exits immediately
        # after a single unlink attempt instead of spinning until deadline.
        dest_daemon = self.spool_root / "dest-empty-unlink-daemon"
        dest_daemon.mkdir(parents=True, mode=0o700)
        env_daemon = spool.write_envelope_atomic(
            dest_daemon, base_empty, filename="001-empty.json"
        )
        daemon_calls = [0]

        def _deny_daemon(p: Path, *args: Any, **kwargs: Any) -> None:
            if p == env_daemon:
                daemon_calls[0] += 1
                raise PermissionError(errno.EACCES, "Permission denied", str(p))
            return real_unlink(p, *args, **kwargs)

        with mock.patch.object(Path, "unlink", autospec=True, side_effect=_deny_daemon):
            res_daemon = drainer.drain_destination(
                dest_daemon,
                self.cfg,
                once=False,
                deadline_s=0.1,
                idle_exit_s=0.01,
                ignore_backoff=True,
                client=self.client,
            )
        self.assertEqual(res_daemon["outcome"], "error")
        self.assertEqual(res_daemon["files_drained"], 0)
        self.assertEqual(res_daemon["pending_remaining"], 1)
        self.assertIn("spool_unlink_error", str(res_daemon.get("last_error") or ""))
        self.assertEqual(daemon_calls[0], 1)
        self.assertTrue(env_daemon.exists())

        # (c) Concurrent FileNotFoundError on empty-envelope unlink still
        # succeeds cleanly with outcome='ok', files_drained=1, last_error=None.
        dest_race = self.spool_root / "dest-empty-unlink-enoent"
        dest_race.mkdir(parents=True, mode=0o700)
        env_race = spool.write_envelope_atomic(
            dest_race, base_empty, filename="001-empty.json"
        )

        def _enoent_race(p: Path, *args: Any, **kwargs: Any) -> None:
            if p == env_race:
                real_unlink(p)
                raise FileNotFoundError(errno.ENOENT, "No such file", str(p))
            return real_unlink(p, *args, **kwargs)

        with mock.patch.object(Path, "unlink", autospec=True, side_effect=_enoent_race):
            res_race = drainer.drain_destination(
                dest_race, self.cfg, once=True, ignore_backoff=True, client=self.client
            )
        self.assertEqual(res_race["outcome"], "ok")
        self.assertEqual(res_race["files_drained"], 1)
        self.assertEqual(res_race["pending_remaining"], 0)
        self.assertIsNone(res_race["last_error"])

    def test_corrupt_quarantine_unlink_error_fails_closed_without_spinning(
        self,
    ) -> None:
        real_unlink = Path.unlink

        # (a) once=True with PermissionError on corrupt_path.unlink() fails
        # closed with outcome='error', files_dead_lettered=0, pending_remaining=1.
        dest_once = self.spool_root / "dest-corrupt-unlink-once"
        dest_once.mkdir(parents=True, mode=0o700)
        corrupt_once = dest_once / "001-corrupt.json"
        corrupt_once.write_text("{not valid json", encoding="utf-8")
        once_calls = [0]

        def _deny_once(p: Path, *args: Any, **kwargs: Any) -> None:
            if p == corrupt_once or (
                p.parent == dest_once
                and p.name.startswith(drainer._CORRUPT_CLAIM_PREFIX)
                and p.name.endswith(corrupt_once.name)
            ):
                once_calls[0] += 1
                raise PermissionError(errno.EACCES, "Permission denied", str(p))
            return real_unlink(p, *args, **kwargs)

        with mock.patch.object(Path, "unlink", autospec=True, side_effect=_deny_once):
            res_once = drainer.drain_destination(
                dest_once, self.cfg, once=True, ignore_backoff=True, client=self.client
            )
        self.assertEqual(res_once["outcome"], "error")
        self.assertEqual(res_once["files_dead_lettered"], 0)
        self.assertEqual(res_once["pending_remaining"], 1)
        self.assertIn("spool_quarantine_error", str(res_once.get("last_error") or ""))
        self.assertEqual(once_calls[0], 1)
        self.assertTrue(corrupt_once.exists())

        # (b) once=False daemon mode exits immediately after 1 failed unlink
        # instead of spinning until deadline.
        dest_daemon = self.spool_root / "dest-corrupt-unlink-daemon"
        dest_daemon.mkdir(parents=True, mode=0o700)
        corrupt_daemon = dest_daemon / "001-corrupt.json"
        corrupt_daemon.write_text("{not valid json", encoding="utf-8")
        daemon_calls = [0]

        def _deny_daemon(p: Path, *args: Any, **kwargs: Any) -> None:
            if p == corrupt_daemon or (
                p.parent == dest_daemon
                and p.name.startswith(drainer._CORRUPT_CLAIM_PREFIX)
                and p.name.endswith(corrupt_daemon.name)
            ):
                daemon_calls[0] += 1
                raise PermissionError(errno.EACCES, "Permission denied", str(p))
            return real_unlink(p, *args, **kwargs)

        with mock.patch.object(Path, "unlink", autospec=True, side_effect=_deny_daemon):
            res_daemon = drainer.drain_destination(
                dest_daemon,
                self.cfg,
                once=False,
                deadline_s=0.1,
                idle_exit_s=0.01,
                ignore_backoff=True,
                client=self.client,
            )
        self.assertEqual(res_daemon["outcome"], "error")
        self.assertEqual(res_daemon["files_dead_lettered"], 0)
        self.assertEqual(res_daemon["pending_remaining"], 1)
        self.assertIn("spool_quarantine_error", str(res_daemon.get("last_error") or ""))
        self.assertEqual(daemon_calls[0], 1)
        self.assertTrue(corrupt_daemon.exists())

        # (c) Concurrent FileNotFoundError on corrupt_path.unlink() still
        # quarantines cleanly without error.
        dest_race = self.spool_root / "dest-corrupt-unlink-enoent"
        dest_race.mkdir(parents=True, mode=0o700)
        corrupt_race = dest_race / "001-corrupt.json"
        corrupt_race.write_text("{not valid json", encoding="utf-8")

        def _enoent_race(p: Path, *args: Any, **kwargs: Any) -> None:
            if p == corrupt_race:
                real_unlink(p)
                raise FileNotFoundError(errno.ENOENT, "No such file", str(p))
            return real_unlink(p, *args, **kwargs)

        with mock.patch.object(Path, "unlink", autospec=True, side_effect=_enoent_race):
            res_race = drainer.drain_destination(
                dest_race, self.cfg, once=True, ignore_backoff=True, client=self.client
            )
        self.assertEqual(res_race["files_dead_lettered"], 1)
        self.assertEqual(res_race["pending_remaining"], 0)
        self.assertEqual(len(spool.list_dead_letter_files(dest_race)), 1)

    def test_replay_dead_letters_unlink_error_rolls_back_and_fails_backfill(
        self,
    ) -> None:
        import argparse  # noqa: PLC0415
        import bqaa_agy  # noqa: PLC0415
        import contextlib  # noqa: PLC0415
        import io  # noqa: PLC0415

        dl_envelope = {
            "version": 1,
            "destination": {
                "project": self.cfg.gcp_project,
                "dataset": self.cfg.dataset,
                "table": self.cfg.table,
                "auto_create_table": False,
            },
            "rows": [make_sample_row("evt-replay-unlink-err")],
        }
        real_os_unlink = os.unlink
        real_path_unlink = Path.unlink

        # (a) PermissionError on dead-letter unlink raises PermissionError,
        # rolls back newly created pending replay-*.json, and causes backfill
        # to exit 1 with ok=False and zero BigQuery inserts.
        for use_fd in (True, False):
            dest = self.spool_root / f"dest-replay-unlink-err-{use_fd}"
            dl_dir = spool.dead_letter_dir(dest)
            dl_dir.mkdir(parents=True, mode=0o700)
            dl_file = dl_dir / "001-dl.json"
            dl_file.write_text(json.dumps(dl_envelope), encoding="utf-8")

            seen_dir_fds: list[Any] = []
            seen_path_unlinks: list[Path] = []

            def _deny_os_unlink(path: Any, *args: Any, **kwargs: Any) -> None:
                if str(path).endswith("001-dl.json"):
                    seen_dir_fds.append(kwargs.get("dir_fd"))
                    raise PermissionError(errno.EACCES, "Permission denied", str(path))
                return real_os_unlink(path, *args, **kwargs)

            def _deny_path_unlink(p: Path, *args: Any, **kwargs: Any) -> None:
                if p == dl_file:
                    seen_path_unlinks.append(p)
                    raise PermissionError(errno.EACCES, "Permission denied", str(p))
                return real_path_unlink(p, *args, **kwargs)

            effective_scandir_fd = use_fd and spool._SCANDIR_SUPPORTS_FD
            expect_dir_fd = (
                effective_scandir_fd
                and os.name == "posix"
                and spool._OPEN_SUPPORTS_DIR_FD
                and spool._UNLINK_SUPPORTS_DIR_FD
            )
            with mock.patch.object(
                spool,
                "_SCANDIR_SUPPORTS_FD",
                effective_scandir_fd,
            ):
                with mock.patch.object(spool.os, "unlink", side_effect=_deny_os_unlink):
                    with mock.patch.object(
                        Path, "unlink", autospec=True, side_effect=_deny_path_unlink
                    ):
                        with self.assertRaises(PermissionError):
                            spool.replay_dead_letters(dest)
            if expect_dir_fd:
                self.assertEqual(len(seen_dir_fds), 1)
                self.assertIsInstance(seen_dir_fds[0], int)
                self.assertEqual(seen_path_unlinks, [])
            else:
                self.assertEqual(seen_path_unlinks, [dl_file])
            # Pending replay copy must be rolled back so a background drainer
            # cannot duplicate inserts while 001-dl.json stays in dead-letter/.
            self.assertEqual(spool.list_pending_files(dest), [])
            self.assertTrue(dl_file.exists())

        # End-to-end bqaa_agy._cmd_backfill fails closed with rc=1, ok=False,
        # drain=None, and zero BigQuery requests.
        dest_cli = self.spool_root / "dest-backfill-unlink-err"
        dl_cli = spool.dead_letter_dir(dest_cli)
        dl_cli.mkdir(parents=True, mode=0o700)
        dl_cli_file = dl_cli / "001-dl.json"
        dl_cli_file.write_text(json.dumps(dl_envelope), encoding="utf-8")
        self.server.requests.clear()

        def _deny_cli_os_unlink(path: Any, *args: Any, **kwargs: Any) -> None:
            if str(path).endswith("001-dl.json"):
                raise PermissionError(errno.EACCES, "Permission denied", str(path))
            return real_os_unlink(path, *args, **kwargs)

        def _deny_cli_path_unlink(p: Path, *args: Any, **kwargs: Any) -> None:
            if p == dl_cli_file:
                raise PermissionError(errno.EACCES, "Permission denied", str(p))
            return real_path_unlink(p, *args, **kwargs)

        bf_args = argparse.Namespace(
            workspace=None,
            config=None,
            json=True,
            no_flush=False,
            timeout=10.0,
        )
        out_buf = io.StringIO()
        with mock.patch.object(bqaa_agy, "_get_resolved_config", return_value=self.cfg):
            with mock.patch.object(bqaa_agy._spool, "destination_dir", return_value=dest_cli):
                with mock.patch.object(spool.os, "unlink", side_effect=_deny_cli_os_unlink):
                    with mock.patch.object(
                        Path, "unlink", autospec=True, side_effect=_deny_cli_path_unlink
                    ):
                        with contextlib.redirect_stdout(out_buf):
                            rc = bqaa_agy._cmd_backfill(bf_args)
        self.assertEqual(rc, 1)
        bf_payload = json.loads(out_buf.getvalue())
        self.assertFalse(bf_payload["ok"])
        self.assertIsNone(bf_payload["drain"])
        self.assertIn("replay_dead_letters_error", bf_payload["error"])
        self.assertEqual(self.server.requests, [])
        self.assertEqual(spool.list_pending_files(dest_cli), [])
        self.assertTrue(dl_cli_file.exists())

        # (b) Concurrent FileNotFoundError on dead-letter unlink still succeeds
        # cleanly and leaves the replayed pending envelope intact.
        dest_race = self.spool_root / "dest-replay-unlink-enoent"
        dl_race = spool.dead_letter_dir(dest_race)
        dl_race.mkdir(parents=True, mode=0o700)
        dl_race_file = dl_race / "001-dl.json"
        dl_race_file.write_text(json.dumps(dl_envelope), encoding="utf-8")

        def _enoent_os_unlink(path: Any, *args: Any, **kwargs: Any) -> None:
            if str(path).endswith("001-dl.json"):
                real_os_unlink(path, *args, **kwargs)
                raise FileNotFoundError(errno.ENOENT, "No such file", str(path))
            return real_os_unlink(path, *args, **kwargs)

        def _enoent_path_unlink(p: Path, *args: Any, **kwargs: Any) -> None:
            if p == dl_race_file:
                real_path_unlink(p)
                raise FileNotFoundError(errno.ENOENT, "No such file", str(p))
            return real_path_unlink(p, *args, **kwargs)

        with mock.patch.object(spool.os, "unlink", side_effect=_enoent_os_unlink):
            with mock.patch.object(
                Path, "unlink", autospec=True, side_effect=_enoent_path_unlink
            ):
                rep = spool.replay_dead_letters(dest_race)
        self.assertEqual(rep["replayed_files"], 1)
        self.assertEqual(rep["replayed_rows"], 1)
        self.assertEqual(len(spool.list_pending_files(dest_race)), 1)

    def test_replay_dead_letters_and_backfill_fail_closed_on_unsearchable_dest_dir(
        self,
    ) -> None:
        if os.name != "posix" or getattr(os, "geteuid", lambda: 0)() == 0:
            self.skipTest("Requires non-root POSIX directory search permissions")

        import argparse  # noqa: PLC0415
        import bqaa_agy  # noqa: PLC0415
        import contextlib  # noqa: PLC0415
        import io  # noqa: PLC0415

        dest = self.spool_root / "dest-unsearchable-backfill"
        dl_dir = spool.dead_letter_dir(dest)
        dl_dir.mkdir(parents=True, mode=0o700)
        (dl_dir / "001-dl.json").write_text(
            json.dumps({
                "version": 1,
                "destination": {
                    "project": self.cfg.gcp_project,
                    "dataset": self.cfg.dataset,
                    "table": self.cfg.table,
                },
                "rows": [make_sample_row("evt-hidden-dl")],
            }),
            encoding="utf-8",
        )
        # Mode 0o600 removes search (+x) permission so lstat(dest/dead-letter) raises EACCES.
        os.chmod(dest, 0o600)
        try:
            with self.assertRaises(PermissionError):
                spool.replay_dead_letters(dest)

            bf_args = argparse.Namespace(
                workspace=None,
                config=None,
                json=True,
                no_flush=False,
                timeout=10.0,
            )
            out_buf = io.StringIO()
            with mock.patch.object(bqaa_agy, "_get_resolved_config", return_value=self.cfg):
                with mock.patch.object(bqaa_agy._spool, "destination_dir", return_value=dest):
                    with contextlib.redirect_stdout(out_buf):
                        rc = bqaa_agy._cmd_backfill(bf_args)
            self.assertEqual(rc, 1)
            payload = json.loads(out_buf.getvalue())
            self.assertFalse(payload["ok"])
            self.assertIsNone(payload["drain"])
            self.assertIn("replay_dead_letters_error", payload["error"])
        finally:
            os.chmod(dest, 0o700)

    def test_replay_dead_letters_and_backfill_fail_closed_on_unreadable_dead_letter_file(
        self,
    ) -> None:
        if os.name != "posix" or getattr(os, "geteuid", lambda: 0)() == 0:
            self.skipTest("Requires non-root POSIX file read permissions")

        import argparse  # noqa: PLC0415
        import bqaa_agy  # noqa: PLC0415
        import contextlib  # noqa: PLC0415
        import io  # noqa: PLC0415

        valid_dl_envelope = {
            "version": 1,
            "destination": {
                "project": self.cfg.gcp_project,
                "dataset": self.cfg.dataset,
                "table": self.cfg.table,
                "auto_create_table": False,
            },
            "rows": [make_sample_row("evt-unreadable-dl")],
        }
        corrupt_stub = {
            "version": 1,
            "destination": {},
            "reason": "corrupt_envelope: bad json",
            "original_file": "bad.json",
            "rows": [],
        }

        for use_fd in (True, False):
            dest = self.spool_root / f"dest-unreadable-dl-{use_fd}"
            dl_dir = spool.dead_letter_dir(dest)
            dl_dir.mkdir(parents=True, mode=0o700)
            unreadable = dl_dir / "001-unreadable.json"
            unreadable.write_text(json.dumps(valid_dl_envelope), encoding="utf-8")
            empty_stub = dl_dir / "002-corrupt-stub.json"
            empty_stub.write_text(json.dumps(corrupt_stub), encoding="utf-8")
            bad_json = dl_dir / "003-bad-json.json"
            bad_json.write_text("{not valid json", encoding="utf-8")
            os.chmod(unreadable, 0o000)
            try:
                effective_scandir_fd = use_fd and spool._SCANDIR_SUPPORTS_FD
                with mock.patch.object(
                    spool, "_SCANDIR_SUPPORTS_FD", effective_scandir_fd
                ):
                    rep = spool.replay_dead_letters(dest)
                self.assertEqual(rep["replayed_files"], 0)
                self.assertEqual(rep["replayed_rows"], 0)
                self.assertEqual(rep["skipped_files"], 2)
                self.assertEqual(rep["failed_files"], 1)
                self.assertTrue(unreadable.exists())

                self.server.requests.clear()
                bf_args = argparse.Namespace(
                    workspace=None,
                    config=None,
                    json=True,
                    no_flush=False,
                    timeout=10.0,
                )
                out_buf = io.StringIO()
                with mock.patch.object(
                    spool, "_SCANDIR_SUPPORTS_FD", effective_scandir_fd
                ):
                    with mock.patch.object(
                        bqaa_agy, "_get_resolved_config", return_value=self.cfg
                    ):
                        with mock.patch.object(
                            bqaa_agy._spool, "destination_dir", return_value=dest
                        ):
                            with contextlib.redirect_stdout(out_buf):
                                rc = bqaa_agy._cmd_backfill(bf_args)
                self.assertEqual(rc, 1)
                payload = json.loads(out_buf.getvalue())
                self.assertFalse(payload["ok"])
                self.assertEqual(payload["replayed"]["failed_files"], 1)
                self.assertEqual(payload["replayed"]["skipped_files"], 2)
                self.assertIsNone(payload["drain"])
                self.assertIn("replay_dead_letters_error", payload["error"])
                self.assertEqual(self.server.requests, [])
            finally:
                os.chmod(unreadable, 0o600)

        # With only empty-rows stubs / invalid JSON (no open/read errors),
        # skipped_files are non-fatal and backfill still succeeds cleanly.
        dest_skip_only = self.spool_root / "dest-skip-only-dl"
        dl_skip = spool.dead_letter_dir(dest_skip_only)
        dl_skip.mkdir(parents=True, mode=0o700)
        (dl_skip / "001-corrupt-stub.json").write_text(
            json.dumps(corrupt_stub), encoding="utf-8"
        )
        (dl_skip / "002-bad-json.json").write_text("{broken", encoding="utf-8")
        rep_skip = spool.replay_dead_letters(dest_skip_only)
        self.assertEqual(rep_skip["failed_files"], 0)
        self.assertEqual(rep_skip["skipped_files"], 2)
        bf_args_ok = argparse.Namespace(
            workspace=None,
            config=None,
            json=True,
            no_flush=False,
            timeout=10.0,
        )
        out_ok = io.StringIO()
        with mock.patch.object(
            bqaa_agy, "_get_resolved_config", return_value=self.cfg
        ):
            with mock.patch.object(
                bqaa_agy._spool, "destination_dir", return_value=dest_skip_only
            ):
                with contextlib.redirect_stdout(out_ok):
                    rc_ok = bqaa_agy._cmd_backfill(bf_args_ok)
        self.assertEqual(rc_ok, 0)
        ok_payload = json.loads(out_ok.getvalue())
        self.assertTrue(ok_payload["ok"])
        self.assertEqual(ok_payload["replayed"]["failed_files"], 0)
        self.assertEqual(ok_payload["replayed"]["skipped_files"], 2)

        # A dead-letter file that vanishes between scandir and open (ENOENT)
        # must not be counted as failed_files.
        dest_vanish = self.spool_root / "dest-vanish-dl"
        dl_vanish = spool.dead_letter_dir(dest_vanish)
        dl_vanish.mkdir(parents=True, mode=0o700)
        vanish_file = dl_vanish / "001-vanish.json"
        vanish_file.write_text(json.dumps(valid_dl_envelope), encoding="utf-8")
        real_open_read = spool._open_regular_nofollow_read

        def _vanish_on_read(path: Path, *, dir_fd: int | None = None) -> bytes:
            if path.name == "001-vanish.json":
                raise spool.SpoolSecurityError("vanished") from FileNotFoundError(
                    errno.ENOENT, "No such file", str(path)
                )
            return real_open_read(path, dir_fd=dir_fd)

        with mock.patch.object(
            spool, "_open_regular_nofollow_read", side_effect=_vanish_on_read
        ):
            rep_vanish = spool.replay_dead_letters(dest_vanish)
        self.assertEqual(rep_vanish["failed_files"], 0)
        self.assertEqual(rep_vanish["skipped_files"], 0)
        self.assertEqual(rep_vanish["replayed_files"], 0)

    def test_replay_dead_letters_and_backfill_fail_closed_on_dead_letter_symlink(
        self,
    ) -> None:
        if os.name != "posix":
            self.skipTest("POSIX symlink semantics")

        import argparse  # noqa: PLC0415
        import bqaa_agy  # noqa: PLC0415
        import contextlib  # noqa: PLC0415
        import io  # noqa: PLC0415

        outside = Path(self.tmp.name) / "outside_dl_symlink_target"
        outside.mkdir(mode=0o700)
        victim = outside / "victim.json"
        victim_content = json.dumps({
            "version": 1,
            "destination": {
                "project": self.cfg.gcp_project,
                "dataset": self.cfg.dataset,
                "table": self.cfg.table,
                "auto_create_table": False,
            },
            "rows": [make_sample_row("evt-dl-symlink-victim")],
        })
        victim.write_text(victim_content, encoding="utf-8")

        for use_fd in (True, False):
            dest = self.spool_root / f"dest-dl-symlink-{use_fd}"
            dl_dir = spool.dead_letter_dir(dest)
            dl_dir.mkdir(parents=True, mode=0o700)
            sym_live = dl_dir / "001-sym-live.json"
            sym_dangling = dl_dir / "002-sym-dangling.json"
            os.symlink(victim, sym_live)
            os.symlink(outside / "does-not-exist.json", sym_dangling)

            effective_scandir_fd = use_fd and spool._SCANDIR_SUPPORTS_FD
            with mock.patch.object(
                spool, "_SCANDIR_SUPPORTS_FD", effective_scandir_fd
            ):
                rep = spool.replay_dead_letters(dest)
            self.assertEqual(rep["replayed_files"], 0)
            self.assertEqual(rep["replayed_rows"], 0)
            self.assertEqual(rep["skipped_files"], 0)
            self.assertEqual(rep["failed_files"], 2)
            self.assertEqual(spool.list_pending_files(dest), [])
            self.assertTrue(victim.exists())
            self.assertEqual(victim.read_text(encoding="utf-8"), victim_content)

            self.server.requests.clear()
            bf_args = argparse.Namespace(
                workspace=None,
                config=None,
                json=True,
                no_flush=False,
                timeout=10.0,
            )
            out_buf = io.StringIO()
            with mock.patch.object(
                spool, "_SCANDIR_SUPPORTS_FD", effective_scandir_fd
            ):
                with mock.patch.object(
                    bqaa_agy, "_get_resolved_config", return_value=self.cfg
                ):
                    with mock.patch.object(
                        bqaa_agy._spool, "destination_dir", return_value=dest
                    ):
                        with contextlib.redirect_stdout(out_buf):
                            rc = bqaa_agy._cmd_backfill(bf_args)
            self.assertEqual(rc, 1)
            payload = json.loads(out_buf.getvalue())
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["replayed"]["failed_files"], 2)
            self.assertIsNone(payload["drain"])
            self.assertIn("replay_dead_letters_error", payload["error"])
            self.assertEqual(self.server.requests, [])
            self.assertTrue(victim.exists())
            self.assertTrue(os.path.islink(sym_live))
            self.assertTrue(os.path.islink(sym_dangling))


class TokenCommandStderrDiagnosticTests(unittest.TestCase):
    """Subprocess stderr decoding and diagnostic redaction tests without loopback bind."""

    def test_token_command_stderr_utf16_bom_invalid_utf8_and_nul_retry_flags(
        self,
    ) -> None:
        """Helper stderr with UTF-16 BOM, raw invalid UTF-8 bytes, or NUL-delimited
        argv flags never raises UnicodeDecodeError, redacts secrets, and keeps
        diagnostic flags intact across retry and error-log passes."""
        import state as state_mod  # noqa: PLC0415

        cmd_env: dict[str, str] = {}
        if os.name == "nt":
            want_upper = {
                "SYSTEMROOT",
                "SYSTEMDRIVE",
                "COMSPEC",
                "PATHEXT",
                "WINDIR",
                "TEMP",
                "TMP",
            }
            seen_upper: set[str] = set()
            for key, val in os.environ.items():
                ku = key.upper()
                if ku in want_upper and ku not in seen_upper:
                    cmd_env[key] = val
                    seen_upper.add(ku)

        # 1. Real subprocess emitting UTF-16LE BOM, UTF-16BE BOM, and raw invalid UTF-8.
        binary_cases = (
            (
                "utf16le_bom",
                b"\xff\xfe" + "Authorization: Bearer utf16le_secret_999".encode("utf-16-le"),
                "utf16le_secret_999",
            ),
            (
                "utf16be_bom",
                b"\xfe\xff" + "Authorization: Bearer utf16be_secret_888".encode("utf-16-be"),
                "utf16be_secret_888",
            ),
            (
                "raw_invalid_utf8",
                b"\x80\xff helper failed --api-key=raw_bad_utf8_secret_777 \xfe\x81",
                "raw_bad_utf8_secret_777",
            ),
        )
        for label, raw_bytes, secret in binary_cases:
            with self.subTest(stderr_case=label):
                cmd = [
                    sys.executable,
                    "-c",
                    f"import sys; sys.stderr.buffer.write({raw_bytes!r}); sys.exit(1)",
                ]
                tp = bigquery_rest.TokenProvider(access_token_command=cmd, env=cmd_env)
                with self.assertRaises(bigquery_rest.TokenError) as cm:
                    tp.get_token(force_refresh=True)
                msg = str(cm.exception)
                self.assertNotIn(secret, msg)
                self.assertIn("[REDACTED]", msg)

        # 2. NUL-delimited helper stderr survives retry pass + append_error_log intact.
        nul_stderr = b"--api-key=SUPER_SECRET_KEY\x00--project=demo\x00--verbose\x00requests=7"
        cmd_nul = [
            sys.executable,
            "-c",
            f"import sys; sys.stderr.buffer.write({nul_stderr!r}); sys.exit(1)",
        ]
        tp_nul = bigquery_rest.TokenProvider(access_token_command=cmd_nul, env=cmd_env)
        with self.assertRaises(bigquery_rest.TokenError) as cm_nul:
            tp_nul.get_token(force_refresh=True)
        pass1_msg = str(cm_nul.exception)
        pass2_msg = bigquery_rest.redact_diagnostic(pass1_msg, max_chars=300)
        for msg in (pass1_msg, pass2_msg):
            self.assertNotIn("SUPER_SECRET_KEY", msg)
            self.assertIn("--api-key=[REDACTED] --project=demo --verbose requests=7", msg)
        with tempfile.TemporaryDirectory(prefix="bqaa_nul_retry_") as td:
            state_mod.append_error_log(Path(td), pass2_msg)
            log_txt = (Path(td) / "errors.log").read_text(encoding="utf-8")
            self.assertNotIn("SUPER_SECRET_KEY", log_txt)
            self.assertIn("--api-key=[REDACTED] --project=demo --verbose requests=7", log_txt)

        # 3. UTF-8 BOM stripped cleanly while preserving UTF-32/16 BOM priority
        # and replacement characters for truncated/invalid byte sequences.
        self.assertEqual(
            bigquery_rest._decode_process_output(b"\xef\xbb\xbftok\n").strip(),
            "tok",
        )
        self.assertEqual(
            bigquery_rest._decode_process_output(
                b"\xff\xfe\x00\x00" + "ok32".encode("utf-32-le")
            ),
            "ok32",
        )
        self.assertIn(
            "\ufffd",
            bigquery_rest._decode_process_output(
                b"\xff\xfe" + "ok".encode("utf-16-le") + b"\x41"
            ),
        )
        self.assertIn(
            "\ufffd",
            bigquery_rest._decode_process_output(b"\x80\xffinvalid"),
        )
        cmd_utf8_bom = [
            sys.executable,
            "-c",
            r"import sys; sys.stdout.buffer.write(b'\xef\xbb\xbfbom_tok_123\n')",
        ]
        tp_bom = bigquery_rest.TokenProvider(access_token_command=cmd_utf8_bom, env=cmd_env)
        self.assertEqual(tp_bom.get_token(force_refresh=True), "bom_tok_123")


class RedactDiagnosticTests(unittest.TestCase):
    def test_redact_diagnostic_runs_sanitize_and_fallback_patterns(self) -> None:
        raw_oauth = "ya29" + ".secret_token_987654321"
        nul_split_oauth = "ya29" + "\x00.nul_split_secret_987654"
        password_val = "supersecretvalue"
        token_val = "abcd1234567890"

        payload = (
            f"\x1b[31merr:\x1b[0m {raw_oauth} "
            f"split={nul_split_oauth} "
            f"password: {password_val} "
            f"token: {token_val}"
        )
        redacted = bigquery_rest.redact_diagnostic(payload, max_chars=500)

        self.assertNotIn("secret_token_987654321", redacted)
        self.assertNotIn("nul_split_secret_987654", redacted)
        self.assertNotIn(password_val, redacted)
        self.assertNotIn(token_val, redacted)
        self.assertNotIn("\x1b", redacted)
        self.assertNotIn("\x00", redacted)
        self.assertIn("[REDACTED", redacted)
        self.assertIn("password=[REDACTED]", redacted)
        self.assertIn("token=[REDACTED]", redacted)

        # Also verify truncation applies after redaction and enforces max_chars.
        long_payload = ("ok " * 30) + f"password: {password_val} token: {token_val} " + ("tail " * 20)
        truncated = bigquery_rest.redact_diagnostic(long_payload, max_chars=120)
        self.assertLessEqual(len(truncated), 120)
        self.assertTrue(truncated.endswith("..."))
        self.assertNotIn(password_val, truncated)
        self.assertNotIn(token_val, truncated)

    def test_redact_diagnostic_fails_closed_when_sanitize_raises(self) -> None:
        sanitize_mod = bigquery_rest._import_sibling("sanitize")
        self.assertIsNotNone(sanitize_mod)
        raw = "Cookie: sid=CookieCanary123; Path=/billing/123456"
        with mock.patch.object(
            sanitize_mod, "redact_diagnostic", side_effect=ValueError("boom")
        ), mock.patch.object(
            sanitize_mod, "redact_text", side_effect=ValueError("boom")
        ):
            self.assertEqual(bigquery_rest.redact_diagnostic(raw), "[REDACTED]")
            msg = bigquery_rest.format_api_error(401, raw)
        self.assertEqual(msg, "HTTP 401: [REDACTED]")
        self.assertNotIn("CookieCanary123", msg)
        # Without sanitize.py the linear fallback patterns still run.
        with mock.patch.object(bigquery_rest, "_import_sibling", return_value=None):
            fallback = bigquery_rest.redact_diagnostic("err token=abcd1234567890 x")
        self.assertEqual(fallback, "err token=[REDACTED] x")

    def test_diagnostic_without_sanitize_reads_each_part_of_a_quoted_secret(self) -> None:
        """A shell joins strings and words that touch into one value, so all of them are
        masked. The key of the next entry is no part of it, and neither is the end of a
        contraction."""
        red = "[REDACTED]"
        for text, want in (
            ("""password='S3cr3tVal1'"S3cr3tVal2" x""", f"password={red} x"),
            ("""password: 'S3cr3tVal1'"S3cr3tVal2" x""", f"password={red} x"),
            ("password='S3cr3tVal1'S3cr3tVal2== x", f"password={red} x"),
            ("""password='!'"S3cr3tVal1" x""", f"password={red} x"),
            ("password='!'S3cr3tVal1 x", f"password={red} x"),
            ("""password=''"S3cr3tVal1" x""", f"password={red} x"),
            ("""password='S3cr3tVal1'""'S3cr3tVal2' err="cut""", f'password={red} err="cut'),
            # The value of the last key may start after the last quote.
            ("""password='S3cr3tVal1'"S3cr3tVal2; token=" x""", f"password={red}"),
            ("""password='S3cr3tVal1'"token"="S3cr3tVal2" x""", f"password={red} x"),
            (
                """password='S3cr3tVal1'"c"d&--api-key "S3cr3tVal2" x=1""",
                f"password={red}&--api-key {red} x=1",
            ),
            ("""password="S3cr3tVal1"'ll stay""", f"password={red}'ll stay"),
            # The word before the last quote is the value of `token`, not a key.
            ("""--token '''token: S3cr3tVal1='3""", f"--token {red}"),
            ("password='v1w token: S3cr3tVal1='3 x", f"password={red} x"),
            (
                "password='v1 token= api_key='S3cr3tVal1 y' x",
                f"password={red} api_key={red} x",
            ),
            (
                r"password='S3cr3tVal1 token:\n host='db1' x",
                rf"password={red}\n host='db1' x",
            ),
            # The second string would end in front of a key in quotes.
            (
                """password='S3cr3tVal1'"a "host": "db1" x""",
                f"""password={red}"a "host": "db1" x""",
            ),
        ):
            self._assert_masked_alone(text, want)

    def test_diagnostic_without_sanitize_finds_the_quote_that_opens_a_secret(self) -> None:
        """A quote after a secret key may close a string that ends in this key, or open
        the value. The value that it may open is masked, and JSON stays valid."""
        red = "[REDACTED]"
        for text, want in (
            ("""token=" & api_key="v' password="+S3cr3tVal1" x""", f"token={red} x"),
            (
                'token=" ' + '& api_key="v' * 9 + ' password="S3cr3tVal1" x',
                f"token={red} password={red} x",
            ),
            ('token=" & credentials=":740261:" x', f"token={red} x"),
            (
                """grep "token=" f; curl -d '{"a": 1}' a.com; mysql --password=".S3cr3tVal1" x""",
                f"""grep "token=" f; curl -d '{{"a": 1}}' a.com; mysql --password={red} x""",
            ),
            ('password=" & token="password=""" x', f"password={red} x"),
            ('password=" & token="password=" "" x', f'password={red} "" x'),
            ('password=" & token="password="\'S3cr3tVal1\' x', f"password={red} x"),
            # Only the quote of a string that is open around the value ends it.
            (r'''\"token='S3cr3tVal1 \"''', rf'''\"token={red}\"'''),
            (r"""echo \"token='S3cr3tVal1\",' x""", rf"""echo \"token={red} x"""),
            (r"""echo \"token='S3cr3tVal1\"' x""", rf"""echo \"token={red} x"""),
            (r"""echo \"token='\"}S3cr3tVal1' x""", rf"""echo \"token={red} x"""),
            ("""token='S3cr3tVal1","' x""", f"token={red} x"),
            # So does the one of JSON in JSON, but not one in the value.
            (
                r"""{"w": "[\"token='S3cr3tVal1\", \"it's x\"]", "k": 1}""",
                rf"""{{"w": "[\"token={red}\", \"it's x\"]", "k": 1}}""",
            ),
            (
                r"""{"w": "[\"token='S3cr3tVal1 S3cr3tVal2\", \"it's x\"]", "k": 1}""",
                rf"""{{"w": "[\"token={red}\", \"it's x\"]", "k": 1}}""",
            ),
            (
                r"""{"c": "5\" token='S3cr3tVal1\", \"S3cr3tVal2' x", "k": 1}""",
                rf"""{{"c": "5\" token={red} x", "k": 1}}""",
            ),
            (
                r"""{"c": "5\" token='{\"a\": \"S3cr3tVal1\", \"b\": \"S3cr3tVal2\"}' x", "k": 1}""",
                rf"""{{"c": "5\" token={red} x", "k": 1}}""",
            ),
            # An apostrophe in the string of the next secret does not end the value.
            ("""token=' & password="it's S3cr3tVal1" x""", f"token={red} x"),
            ("""token=" & password='5" S3cr3tVal1' x""", f"token={red} x"),
            (r'''"token=\'"S3cr3tVal1" x''', f'"token={red}'),
            (r'''"password=\'"S3cr3tVal1", "b"''', f'"password={red}'),
            (r"""\"token='\"\","\":S3cr3tVal1' x""", rf"""\"token={red} x"""),
            ("""password='token="S3cr3tVal1' a"b""", f"""password={red} a"b"""),
            # So does the end of the text, after any backslashes.
            ("token=\\\\\\", "token=\\\\\\"),
            ("--token ' S3cr3tVal1\\\n --host b", f"--token {red}\\ --host b"),
            # Bare credentials may be the name of something else.
            ("credentials=x_token= S3cr3tVal1 x", f"credentials=x_token={red} x"),
            ("credentials=--api-key S3cr3tVal1 x", f"credentials=--api-key {red} x"),
            ('{"msg": "token=db.password=", "k": 1}', f'{{"msg": "token={red}", "k": 1}}'),
            ('{"msg": "token=db.password="}', f'{{"msg": "token={red}"}}'),
        ):
            self._assert_masked_alone(text, want)
        # Each of these quotes comes after a key, and the next one opens a value too.
        text = "grep 'password=' f; mysql --password ' v --token ' +S3cr3tVal1' x"
        start, end = text.index("' f"), text.index(" v --token")
        self.assertEqual(
            bigquery_rest._diag_end_after_key_text(text, start, end, 0, {}), len(text) - 2
        )
        self._assert_masked_alone(text, f"grep 'password={red} x")

    def test_standalone_diagnostic_list_flags_bundles_and_joined_quotes(self) -> None:
        """Standalone fallback redaction handles consecutive list flags, wrapped and
        swapped credentials bundles, JSON documents, joined quotes, and 48 KB '' runs."""
        with mock.patch.object(bigquery_rest, "_import_sibling", return_value=None):
            for raw, want in (
                (
                    "['--password', '--token', 'S3cr3tTok1', '--host', 'db1']",
                    "['--password', '--token', '[REDACTED]', '--host', 'db1']",
                ),
                (
                    "['app', '--credentials', 'S3cr3tTok1', '--host', 'db1']",
                    "['app', '--credentials', '[REDACTED]', '--host', 'db1']",
                ),
                (
                    "['app', '--passphrase', 'S3cr3tTok1', '--host', 'db1']",
                    "['app', '--passphrase', '[REDACTED]', '--host', 'db1']",
                ),
                (
                    "['mysql', '--password', 'hunter2_secret'",
                    "['mysql', '--password', '[REDACTED]'",
                ),
                (
                    "add_argument('--password', '-p')",
                    "add_argument('--password', '-p')",
                ),
                (
                    '--password="v1Sec"tail|grep keep_ok',
                    "--password=[REDACTED]|grep keep_ok",
                ),
                (
                    '--password="v1Sec"tail>out.txt',
                    "--password=[REDACTED]>out.txt",
                ),
            ):
                out = bigquery_rest.redact_diagnostic(raw, 0)
                self.assertEqual(out, want)
                self.assertEqual(bigquery_rest.redact_diagnostic(out, 0), out)

            for mapping_val in ('""S3cr3t1', '"{}"S3cr3t1', '"  "S3cr3t1'):
                enc = json.dumps({"c": f"tr -d '\"' f\napi_key: {mapping_val} host=db1", "k": 1})
                out_map = bigquery_rest.redact_diagnostic(enc, 0)
                self.assertNotIn("S3cr3t1", out_map)
                self.assertIn("host=db1", json.loads(out_map)["c"])

            for bundle in (
                "credentials: 'password=\"don't print BLUEBIRD\"\notp=\"1234",
                "credentials: 'password=\"don't print BLUEBIRD\"\r\notp=\"1234",
                "credentials: \"password='5\" print BLUEBIRD' otp='1234",
                "credentials: 'password=\"don't print BLUEBIRD",
            ):
                body = json.dumps(
                    {"error": {"code": 403, "message": bundle, "status": "PERMISSION_DENIED"}}
                )
                err = bigquery_rest.format_api_error(403, body)
                self.assertNotIn("BLUEBIRD", err)
                self.assertNotIn("1234", err)

            doc = json.dumps(
                {
                    "stderr": "credentials: 'password=\"don't print BLUEBIRD\" otp=\"1234",
                    "note": "it's fine",
                    "cmd": "API_KEY='.S3cr3tTail' ./run",
                    "rc": 1,
                }
            )
            parsed_doc = json.loads(bigquery_rest.redact_diagnostic(doc, 0))
            self.assertNotIn("BLUEBIRD", parsed_doc["stderr"])
            self.assertNotIn("1234", parsed_doc["stderr"])
            self.assertEqual(parsed_doc["note"], "it's fine")
            self.assertNotIn("S3cr3tTail", parsed_doc["cmd"])
            self.assertIn("./run", parsed_doc["cmd"])
            self.assertEqual(parsed_doc["rc"], 1)

            joined_doc = json.dumps(
                {"command": """mysql --password="it's"'"S3cr3tTail' -h db""", "rc": 1}
            )
            parsed_joined = json.loads(bigquery_rest.redact_diagnostic(joined_doc, 0))
            self.assertEqual(parsed_joined["command"], "mysql --password=[REDACTED] -h db")

            shlex_cmd = (
                'grep \'token=\' app.log; echo "done"; PASSWORD='
                + shlex.quote("Zq7Kx9'S3cr3tTail")
                + " ./run.sh"
            )
            out_shlex = bigquery_rest.redact_diagnostic(shlex_cmd, 0)
            self.assertNotIn("Zq7Kx9", out_shlex)
            self.assertNotIn("S3cr3tTail", out_shlex)
            self.assertIn("./run.sh", out_shlex)

            sq_json = json.dumps({"c": 'password="S3cr3t1"' + "''" * 24000})
            t0 = time.process_time()
            out_sq = bigquery_rest.redact_diagnostic(sq_json, 0)
            spent = time.process_time() - t0
            self.assertNotIn("S3cr3t1", out_sq)
            self.assertLess(spent, 0.5)

    def _assert_masked_alone(self, text: str, want: str) -> None:
        """Checks that `text` is redacted to `want` when sanitize.py cannot be loaded,
        but for quotes around a marker, and that a second pass changes nothing."""
        with self.subTest(case=text), mock.patch.object(
            bigquery_rest, "_import_sibling", return_value=None
        ):
            once = bigquery_rest.redact_diagnostic(text, 0)
            self.assertEqual(re.sub(r"""(["'])(\[REDACTED\])\1""", r"\2", once), want)
            self.assertEqual(bigquery_rest.redact_diagnostic(once, 0), once)

    def test_redact_diagnostic_fails_closed_when_only_diag_sanitizer_fails(
        self,
    ) -> None:
        sanitize_mod = bigquery_rest._import_sibling("sanitize")
        self.assertIsNotNone(sanitize_mod)
        raw = "Cookie: sid=CookieCanary123; Path=/billing/123456"
        failures = (
            ("raises", {"side_effect": ValueError("boom")}),
            ("returns_non_str", {"return_value": None}),
        )
        for label, kwargs in failures:
            with self.subTest(case=label):
                # The row sanitizer still works, but its result must not be
                # used in place of a failed diagnostic sanitizer.
                with mock.patch.object(
                    sanitize_mod, "redact_diagnostic", **kwargs
                ):
                    out = bigquery_rest.redact_diagnostic(raw)
                    msg = bigquery_rest.format_api_error(401, raw)
                self.assertEqual(out, "[REDACTED]")
                self.assertEqual(msg, "HTTP 401: [REDACTED]")
        # A sanitize module without redact_diagnostic still uses redact_text.
        with mock.patch.object(sanitize_mod, "redact_diagnostic", None):
            row_only = bigquery_rest.redact_diagnostic(raw)
        self.assertNotIn("CookieCanary123", row_only)
        self.assertTrue(
            row_only.startswith("Cookie: sid=[REDACTED]"), row_only
        )

    def test_redact_diagnostic_row_sanitizer_tuple_needs_text_first(
        self,
    ) -> None:
        sanitize_mod = bigquery_rest._import_sibling("sanitize")
        self.assertIsNotNone(sanitize_mod)
        raw = "Cookie: sid=CookieCanary123; Path=/billing/123456"
        # Without redact_diagnostic, a row sanitizer tuple is a result only
        # when its first item is the text; anything else fails closed.
        bad_results = (
            ("empty_tuple", ()),
            ("none_first", (None,)),
            ("bytes_first", (raw.encode(),)),
            ("int_first", (7, True)),
        )
        for label, res in bad_results:
            with self.subTest(case=label):
                with mock.patch.object(
                    sanitize_mod, "redact_diagnostic", None
                ), mock.patch.object(
                    sanitize_mod, "redact_text", return_value=res
                ):
                    out = bigquery_rest.redact_diagnostic(raw)
                    msg = bigquery_rest.format_api_error(401, raw)
                self.assertEqual(out, "[REDACTED]")
                self.assertEqual(msg, "HTTP 401: [REDACTED]")
        with mock.patch.object(
            sanitize_mod, "redact_diagnostic", None
        ), mock.patch.object(
            sanitize_mod,
            "redact_text",
            return_value=("Cookie: sid=[REDACTED]", True),
        ):
            out = bigquery_rest.redact_diagnostic(raw)
        self.assertEqual(out, "Cookie: sid=[REDACTED]")

    def test_format_api_error_drops_body_status_prefix_when_body_fails_closed(
        self,
    ) -> None:
        """Locks the message for a response body that starts with its own
        status (`HTTP 403: ...`) when sanitize.py fails on the body: the
        body fails closed to a bare redaction marker, so the message carries
        only the response's status, as when both passes fail. A direct call
        that fails closed keeps the text's status prefix unless asked not
        to, and a body that does not fail keeps its text."""
        sanitize_mod = bigquery_rest._import_sibling("sanitize")
        self.assertIsNotNone(sanitize_mod)
        real = sanitize_mod.redact_diagnostic
        raw = "HTTP 403: SessionCanary123"
        body = json.dumps({"error": {"code": 403, "message": raw}})

        def failing_calls(fails: set[int]) -> Any:
            calls = []

            def side_effect(text: str, *args: Any, **kwargs: Any) -> str:
                calls.append(text)
                if len(calls) in fails:
                    raise ValueError("boom")
                return real(text, *args, **kwargs)

            return side_effect

        for label, fails in (("body_pass", {1}), ("both_passes", {1, 2})):
            for src_label, src in (("raw", raw), ("json", body)):
                with self.subTest(case=label, body=src_label):
                    with mock.patch.object(
                        sanitize_mod,
                        "redact_diagnostic",
                        side_effect=failing_calls(fails),
                    ):
                        msg = bigquery_rest.format_api_error(502, src)
                    self.assertEqual(msg, "HTTP 502: [REDACTED]")
        with mock.patch.object(
            sanitize_mod, "redact_diagnostic", side_effect=ValueError("boom")
        ):
            kept = bigquery_rest.redact_diagnostic(raw)
            bare = bigquery_rest.redact_diagnostic(
                raw, keep_status_prefix=False
            )
        self.assertEqual(kept, "HTTP 403: [REDACTED]")
        self.assertEqual(bare, "[REDACTED]")
        self.assertEqual(
            bigquery_rest.format_api_error(502, "HTTP 403: quota exceeded"),
            "HTTP 502: HTTP 403: quota exceeded",
        )

    def test_format_api_error_keeps_status_and_method_after_cookie_lines(
        self,
    ) -> None:
        """Locks `status=401; method=GET` on the line after a cookie header
        line and a sibling sensitive header line: `format_api_error` runs
        `redact_diagnostic` on the body and again on the message, and the
        second pass keeps the fields that the first one joined after the
        masked values, while a cookie pair there stays masked."""
        lines = ("Cookie: sid=demo", "X-Api-Key: sample")
        masked = "Cookie: sid=[REDACTED] X-Api-Key: [REDACTED]"
        cases = (
            (
                "status_method",
                "status=401; method=GET",
                masked + " status=401; method=GET",
            ),
            ("cookie_pair", "status=401; sid=CookieCanary123", masked),
        )
        for brk_label, brk in (("lf", "\n"), ("crlf", "\r\n")):
            for label, tail, expect in cases:
                raw = brk.join(lines + (tail,))
                body = json.dumps({"error": {"code": 401, "message": raw}})
                with self.subTest(case=label, line_break=brk_label):
                    once = bigquery_rest.redact_diagnostic(raw, max_chars=900)
                    self.assertEqual(once, expect)
                    self.assertEqual(
                        bigquery_rest.redact_diagnostic(once, max_chars=900),
                        once,
                    )
                    for src in (raw, body):
                        msg = bigquery_rest.format_api_error(401, src)
                        self.assertEqual(msg, "HTTP 401: " + expect)
                        for sec in ("demo", "sample", "CookieCanary123"):
                            self.assertNotIn(sec, msg)

    def test_format_api_error_masks_repeated_cookie_value(self) -> None:
        """Locks the diagnostic line after a cookie header line and a sibling
        sensitive header line when it repeats the cookie value
        (`error="denied ..."`): `format_api_error` returns only the masked
        headers, with the line indented like the header or not."""
        repeated = 'status=403; error="Permission denied CookieCanary123"'
        for name in ("Cookie", "Set-Cookie"):
            hdr = f"{name}: sid=CookieCanary123"
            red = f"{name}: sid=[REDACTED]"
            for label, raw in (
                ("repeated", f"{hdr}\nX-Api-Key: sample\n{repeated}"),
                (
                    "repeated_indented",
                    f"{hdr}\n  X-Api-Key: sample\n  {repeated}",
                ),
            ):
                for brk_label, brk in (("lf", "\n"), ("crlf", "\r\n")):
                    text = raw.replace("\n", brk)
                    body = json.dumps({"error": {"code": 403, "message": text}})
                    for src in (text, body):
                        with self.subTest(
                            header=name, case=label, line_break=brk_label
                        ):
                            self.assertEqual(
                                bigquery_rest.format_api_error(403, src),
                                f"HTTP 403: {red} X-Api-Key: [REDACTED]",
                            )

    def test_format_api_error_keeps_diagnostic_tail_after_masked_headers(
        self,
    ) -> None:
        """Locks the diagnostic fields on the line after a cookie header line
        and a sibling sensitive header line: `error`, `request_id`, and
        `method` with `path`, parted by `;`, `,` or a line break. The first
        `redact_diagnostic` pass joins them after the masked values, and the
        second one, which `format_api_error` runs, keeps every field. A
        cookie pair or flag among those fields still masks all of them."""
        kept = (
            ("error", 'status=403; error="Permission denied"'),
            ("request_id", "status=403; request_id=req-1234"),
            (
                "error_request_id",
                'status=403; error="Permission denied"; request_id=req-1234',
            ),
            ("method_path", "status=403; method=GET; path=/api/v1/query"),
            ("method_path_semicolon", "method=GET; path=/api/v1/query"),
            ("method_path_comma", "method=GET, path=/api/v1/query"),
            ("method_path_lines", "method=GET\npath=/api/v1/query"),
        )
        masked = (
            ("pair", "status=403; sid=CookieCanary123"),
            ("flag", "status=403; Secure"),
            ("numeric_pair", "status=403; otp=123456"),
            (
                "pair_after_error",
                'status=403; error="Permission denied"; sid=CookieCanary123',
            ),
            (
                "pair_in_error",
                'status=403; error="Permission denied; sid=CookieCanary123"',
            ),
            ("flag_after_id", "status=403; request_id=req-1234; Secure"),
            ("otp_after_id", "status=403; request_id=req-1234; otp=123456"),
            (
                "comma_pair_after_id",
                "status=403; request_id=req-1234, sid=CookieCanary123",
            ),
            (
                "pair_after_path",
                "method=GET; path=/api/v1/query; theme=CookieCanary123",
            ),
        )
        for name in ("Cookie", "Set-Cookie"):
            head = f"{name}: sid=[REDACTED] X-Api-Key: [REDACTED]"
            cases = [
                (label, tail, f"{head} " + tail.replace("\n", " "))
                for label, tail in kept
            ]
            cases += [(label, tail, head) for label, tail in masked]
            for label, tail, expect in cases:
                for brk_label, brk in (("lf", "\n"), ("crlf", "\r\n")):
                    raw = f"{name}: sid=demo\nX-Api-Key: sample\n{tail}"
                    raw = raw.replace("\n", brk)
                    body = json.dumps({"error": {"code": 403, "message": raw}})
                    with self.subTest(
                        header=name, case=label, line_break=brk_label
                    ):
                        once = bigquery_rest.redact_diagnostic(
                            raw, max_chars=900
                        )
                        self.assertEqual(once, expect)
                        self.assertEqual(
                            bigquery_rest.redact_diagnostic(
                                once, max_chars=900
                            ),
                            once,
                        )
                        for src in (raw, body):
                            msg = bigquery_rest.format_api_error(403, src)
                            self.assertEqual(msg, "HTTP 403: " + expect)
                            for sec in (
                                "demo",
                                "sample",
                                "CookieCanary123",
                                "123456",
                            ):
                                self.assertNotIn(sec, msg)

    def test_redact_diagnostic_keeps_secret_values_already_redacted(
        self,
    ) -> None:
        """A secret key whose value is already a redaction marker keeps it,
        quotes and all, with or without sanitize.py: the diagnostic pattern
        pass leaves no dangling quote and a second pass changes nothing.
        Text glued to a marker is still masked."""
        kept = (
            'api_key: "[REDACTED]"',
            "api_key: '[REDACTED]'",
            "client_secret: [REDACTED]",
            "token=[REDACTED:github-token]",
            'password: "[REDACTED]", token: [REDACTED]',
            '\\"password: [REDACTED]\\"',
            '{"cfg": "password: [REDACTED]\\nhost: x"}',
        )

        def _check(mode: str) -> None:
            for raw in kept:
                body = json.dumps({"error": {"code": 403, "message": raw}})
                with self.subTest(mode=mode, case=raw):
                    self.assertEqual(
                        bigquery_rest.redact_diagnostic(raw, max_chars=0), raw
                    )
                    self.assertEqual(
                        bigquery_rest.format_api_error(401, raw),
                        "HTTP 401: " + raw,
                    )
                    self.assertEqual(
                        bigquery_rest.format_api_error(403, body),
                        "HTTP 403: " + raw,
                    )
            with self.subTest(mode=mode, case="glued"):
                self.assertEqual(
                    bigquery_rest.redact_diagnostic(
                        "password: [REDACTED]tail_secret", max_chars=0
                    ),
                    "password=[REDACTED]",
                )

        _check("sanitize")
        with mock.patch.object(
            bigquery_rest, "_import_sibling", return_value=None
        ):
            _check("fallback")
        # With sanitize.py a YAML secret value is masked inside its quotes.
        for quote in ('"', "'"):
            raw = f"api_key: {quote}yaml_secret_123{quote}"
            body = json.dumps({"error": {"code": 401, "message": raw}})
            for label, src in (("raw", raw), ("json", body)):
                with self.subTest(quote=quote, body=label):
                    self.assertEqual(
                        bigquery_rest.format_api_error(401, src),
                        f"HTTP 401: api_key: {quote}[REDACTED]{quote}",
                    )

    def test_redact_diagnostic_keeps_brackets_around_secret_values(
        self,
    ) -> None:
        """A secret value inside brackets or parentheses is masked without
        the closing bracket that it never opened, with or without
        sanitize.py, and a redaction marker already in its place keeps its
        brackets. Text glued to a marker is still masked, and a second pass
        changes nothing."""
        cases = (
            ("error (api_key=[REDACTED])", "error (api_key=[REDACTED])"),
            ("[api_key: [REDACTED]]", "[api_key: [REDACTED]]"),
            ("(api_key: [REDACTED])", "(api_key: [REDACTED])"),
            ("[password=[REDACTED:api-key]]", "[password=[REDACTED:api-key]]"),
            (
                "keys (token=[REDACTED]) and (password=[REDACTED])",
                "keys (token=[REDACTED]) and (password=[REDACTED])",
            ),
            ("(api_key=abcd1234)", "(api_key=[REDACTED])"),
            ("[token: abcd1234]", "[token=[REDACTED]]"),
            ("f(g(api_key=abcd1234))", "f(g(api_key=[REDACTED]))"),
            ("x [a (token=abcd1234)] y", "x [a (token=[REDACTED])] y"),
            ("(password=p@ss)w0rd_tail)", "(password=[REDACTED])"),
            ("api_key=abcd1234)", "api_key=[REDACTED])"),
            ("password: [REDACTED])tail_secret", "password=[REDACTED]"),
            ("password: [REDACTED]]tail_secret", "password=[REDACTED]"),
        )

        def _check(mode: str) -> None:
            for raw, want in cases:
                body = json.dumps({"error": {"code": 403, "message": raw}})
                with self.subTest(mode=mode, case=raw):
                    once = bigquery_rest.redact_diagnostic(raw, max_chars=0)
                    self.assertEqual(once, want)
                    self.assertEqual(
                        bigquery_rest.redact_diagnostic(once, max_chars=0), once
                    )
                    self.assertEqual(
                        bigquery_rest.format_api_error(401, raw),
                        "HTTP 401: " + want,
                    )
                    self.assertEqual(
                        bigquery_rest.format_api_error(403, body),
                        "HTTP 403: " + want,
                    )
            with self.subTest(mode=mode, case="quoted marker"):
                out = bigquery_rest.redact_diagnostic(
                    'error (api_key="[REDACTED]")', max_chars=0
                )
                self.assertIn("[REDACTED]", out)
                self.assertTrue(out.endswith(")"), out)

        _check("sanitize")
        with mock.patch.object(
            bigquery_rest, "_import_sibling", return_value=None
        ):
            _check("fallback")

    def test_redact_diagnostic_masks_text_after_a_marker_and_backslash(
        self,
    ) -> None:
        """Without sanitize.py, text that a backslash glues to a redaction
        marker in a secret value (`[REDACTED]\\tail`, `"[REDACTED]\\tail"`)
        is masked and a second pass changes nothing; sanitize.py masks it
        too. So is text, or an escaped backslash, between a marker and the
        quote that closes the string around the value. Escaped quotes that
        close a marker stay as they are, with or without sanitize.py, and so
        does an escaped line break before the next YAML line without it."""
        masked = (
            ("api_key=[REDACTED]\\leaked_secret_999", "api_key=[REDACTED]"),
            ('api_key="[REDACTED]\\leaked_secret_999"', 'api_key="[REDACTED]"'),
            ('api_key="[REDACTED]\\nleaked_secret_999"', 'api_key="[REDACTED]"'),
            ("password=[REDACTED:secret]\\secret_999", "password=[REDACTED]"),
            (
                "error: api_key=[REDACTED]\\super_secret_tail_999",
                "error: api_key=[REDACTED]",
            ),
            (
                'error: (api_key="[REDACTED]\\super_secret_tail_999")',
                'error: (api_key="[REDACTED]")',
            ),
            (
                "error: api_key=[REDACTED]\\\\super_secret_tail_999",
                "error: api_key=[REDACTED]",
            ),
            ("api_key=[REDACTED]\\tsuper_secret_tail_999", "api_key=[REDACTED]"),
            ('msg="api_key=[REDACTED]abc_999"', 'msg="api_key=[REDACTED]"'),
            ('msg="api_key=[REDACTED]\\\\"', 'msg="api_key=[REDACTED]"'),
        )
        kept = (
            '{"msg": "api_key=\\"[REDACTED]\\""}',
            'api_key=\\"[REDACTED]\\"',
            "api_key=[REDACTED], next=1",
        )
        kept_without_sanitize = (
            'api_key="[REDACTED]"',
            "api_key=[REDACTED]\\n- item",
            "api_key=[REDACTED]\\nhost: x",
        )

        def _check_kept(mode: str, cases: tuple[str, ...]) -> None:
            for raw in cases:
                body = json.dumps({"error": {"code": 403, "message": raw}})
                with self.subTest(mode=mode, case=raw):
                    self.assertEqual(
                        bigquery_rest.redact_diagnostic(raw, max_chars=0), raw
                    )
                    self.assertEqual(
                        bigquery_rest.format_api_error(401, raw),
                        "HTTP 401: " + raw,
                    )
                    self.assertEqual(
                        bigquery_rest.format_api_error(403, body),
                        "HTTP 403: " + raw,
                    )

        with mock.patch.object(
            bigquery_rest, "_import_sibling", return_value=None
        ):
            for raw, want in masked:
                with self.subTest(mode="fallback", case=raw):
                    once = bigquery_rest.redact_diagnostic(raw, max_chars=0)
                    self.assertEqual(once, want)
                    self.assertEqual(
                        bigquery_rest.redact_diagnostic(once, max_chars=0), once
                    )
                    self.assertEqual(
                        bigquery_rest.format_api_error(401, raw),
                        "HTTP 401: " + want,
                    )
            _check_kept("fallback", kept + kept_without_sanitize)
        for raw, _ in masked:
            with self.subTest(mode="sanitize", case=raw):
                once = bigquery_rest.redact_diagnostic(raw, max_chars=0)
                self.assertIn("[REDACTED", once)
                self.assertNotIn("_999", once)
                self.assertNotIn("_999", bigquery_rest.format_api_error(401, raw))
        _check_kept("sanitize", kept)

    def test_redact_diagnostic_masks_values_in_escaped_quotes(self) -> None:
        """Without sanitize.py, a secret value in escaped quotes, as in a
        JSON string (`api_key=\\"value\\"`), is masked inside its quotes and
        a second pass changes nothing. A value that opens with an escaped
        quote but ends at a plain one is masked up to that quote. With
        sanitize.py the values are masked too."""
        cases = (
            ('api_key=\\"abc_secret_999\\"', 'api_key=\\"[REDACTED]\\"'),
            ("api_key=\\'abc_secret_999\\'", "api_key=\\'[REDACTED]\\'"),
            (
                'api_key=\\\\\\"abc_secret_999\\\\\\"',
                'api_key=\\\\\\"[REDACTED]\\\\\\"',
            ),
            (
                'token: \\"abc_secret_999\\", next=1',
                'token=\\"[REDACTED]\\", next=1',
            ),
            (
                'error: {"msg": "password=\\"abc_secret_999\\" next"}',
                'error: {"msg": "password=\\"[REDACTED]\\" next"}',
            ),
            ('api_key=\\"abc_secret_999"', 'api_key=[REDACTED]"'),
        )
        with mock.patch.object(
            bigquery_rest, "_import_sibling", return_value=None
        ):
            for raw, want in cases:
                body = json.dumps({"error": {"code": 403, "message": raw}})
                with self.subTest(mode="fallback", case=raw):
                    once = bigquery_rest.redact_diagnostic(raw, max_chars=0)
                    self.assertEqual(once, want)
                    self.assertEqual(
                        bigquery_rest.redact_diagnostic(once, max_chars=0), once
                    )
                    self.assertEqual(
                        bigquery_rest.format_api_error(401, raw),
                        "HTTP 401: " + want,
                    )
                    self.assertEqual(
                        bigquery_rest.format_api_error(403, body),
                        "HTTP 403: " + want,
                    )
        for raw, _ in cases:
            body = json.dumps({"error": {"code": 403, "message": raw}})
            for out in (
                bigquery_rest.redact_diagnostic(raw, max_chars=0),
                bigquery_rest.format_api_error(401, raw),
                bigquery_rest.format_api_error(403, body),
            ):
                with self.subTest(mode="sanitize", case=raw):
                    self.assertIn("[REDACTED", out)
                    self.assertNotIn("abc_secret_999", out)

    def test_redact_diagnostic_masks_keys_split_by_escapes_without_sanitize(
        self,
    ) -> None:
        """Without sanitize.py, a key or a token that a terminal escape or a
        control character splits is masked, and so is a key right after a
        control character. The escapes are dropped and a second pass changes
        nothing. sanitize.py masks the same text."""
        cases = (
            (
                "host: ok\tclient_\x1b[31msecret: raw_tab_secret_999",
                "host: ok client_secret=[REDACTED]",
            ),
            ("pass\x1b[31mword=hunter22_secret", "password=[REDACTED]"),
            (
                "pass\x1b]8;;http://x\x07word: hunter22_secret",
                "password=[REDACTED]",
            ),
            ("pass\x9bword=hunter22_secret", "password=[REDACTED]"),
            ("ya29" + "\x00.nul_split_secret_987654", "[REDACTED]"),
            ("\x1b[1mtoken\x1b[0m: abcd1234567890 ok", "token=[REDACTED] ok"),
            ("x\x00password=hunter22_secret", "xpassword=[REDACTED]"),
            ("err\x1b[0m: ok", "err: ok"),
        )
        secrets = (
            "raw_tab_secret_999",
            "hunter22_secret",
            "nul_split_secret_987654",
            "abcd1234567890",
        )
        with mock.patch.object(
            bigquery_rest, "_import_sibling", return_value=None
        ):
            for raw, want in cases:
                body = json.dumps({"error": {"code": 403, "message": raw}})
                with self.subTest(mode="fallback", case=raw):
                    once = bigquery_rest.redact_diagnostic(raw, max_chars=0)
                    self.assertEqual(once, want)
                    self.assertEqual(
                        bigquery_rest.redact_diagnostic(once, max_chars=0), once
                    )
                    self.assertEqual(
                        bigquery_rest.format_api_error(401, raw),
                        "HTTP 401: " + want,
                    )
                    self.assertEqual(
                        bigquery_rest.format_api_error(403, body),
                        "HTTP 403: " + want,
                    )
        for raw, _ in cases:
            body = json.dumps({"error": {"code": 403, "message": raw}})
            for out in (
                bigquery_rest.format_api_error(401, raw),
                bigquery_rest.format_api_error(403, body),
            ):
                with self.subTest(mode="sanitize", case=raw):
                    self.assertNotIn("\x1b", out)
                    for secret in secrets:
                        self.assertNotIn(secret, out)

    def _diag_outputs(self, raw: str) -> tuple[str, str, str]:
        """Returns what redact_diagnostic and both format_api_error forms
        give for `raw`, with the status prefixes checked and removed."""
        body = json.dumps({"error": {"code": 403, "message": raw}})
        outs = [bigquery_rest.redact_diagnostic(raw, max_chars=0)]
        for status, text in ((401, raw), (403, body)):
            out = bigquery_rest.format_api_error(status, text)
            prefix = f"HTTP {status}: "
            self.assertTrue(out.startswith(prefix), out)
            outs.append(out[len(prefix):])
        return outs[0], outs[1], outs[2]

    def test_redact_diagnostic_stops_secret_values_at_escaped_line_breaks(
        self,
    ) -> None:
        """A secret value in a JSON string ends at an escaped line break or
        tab. The text after it stays, and a secret key on the next line has
        its own value masked, with or without sanitize.py. A word glued to
        the break that is no secret key stays inside the masked value. JSON
        stays valid and a second pass changes nothing."""
        cases = (
            # (raw text, output without sanitize.py, text that must stay)
            (
                '{"cfg": "api_key: secret_val_999\\n\\"host\\": \\"ok\\""}',
                '{"cfg": "api_key=[REDACTED]\\n\\"host\\": \\"ok\\""}',
                '\\n\\"host\\": \\"ok\\"',
            ),
            (
                '{"cfg": "api_key: secret_val_999\\n\\nhost: ok"}',
                '{"cfg": "api_key=[REDACTED]\\n\\nhost: ok"}',
                "\\n\\nhost: ok",
            ),
            (
                '{"cfg": "api_key: secret_val_999\\n# prod comment"}',
                '{"cfg": "api_key=[REDACTED]\\n# prod comment"}',
                "\\n# prod comment",
            ),
            (
                '{"cfg": "api_key: secret_val_999\\n{host: ok}"}',
                '{"cfg": "api_key=[REDACTED]\\n{host: ok}"}',
                "\\n{host: ok}",
            ),
            (
                '{"cfg": "api_key: secret_val_999\\r\\nhost: ok"}',
                '{"cfg": "api_key=[REDACTED]\\r\\nhost: ok"}',
                "\\r\\nhost: ok",
            ),
            (
                '{"msg": "password: [REDACTED]\\nhost: myhost"}',
                '{"msg": "password: [REDACTED]\\nhost: myhost"}',
                "\\nhost: myhost",
            ),
            (
                json.dumps({"msg": "password: [REDACTED]\napi_key: super_secret_999"}),
                '{"msg": "password: [REDACTED]\\napi_key=[REDACTED]"}',
                "",
            ),
            (
                json.dumps(
                    {"msg": "password: [REDACTED]\r\npassword: super_secret_999"}
                ),
                '{"msg": "password: [REDACTED]\\r\\npassword=[REDACTED]"}',
                "",
            ),
            (
                json.dumps({"msg": "password: [REDACTED]\tapi_key: super_secret_999"}),
                '{"msg": "password: [REDACTED]\\tapi_key=[REDACTED]"}',
                "",
            ),
            (
                json.dumps(
                    {"msg": "password: [REDACTED]\nclient_secret: super_secret_999"}
                ),
                '{"msg": "password: [REDACTED]\\nclient_secret=[REDACTED]"}',
                "",
            ),
            (
                json.dumps(
                    {"msg": "password: raw_secret_111\napi_key: raw_secret_222"}
                ),
                '{"msg": "password=[REDACTED]\\napi_key=[REDACTED]"}',
                "",
            ),
            (
                '{"err": "api_key=[REDACTED]\\npassword: my_secret_999"}',
                '{"err": "api_key=[REDACTED]\\npassword=[REDACTED]"}',
                "",
            ),
            (
                '{"err": "api_key=[REDACTED]\\tpassword: my_secret_999"}',
                '{"err": "api_key=[REDACTED]\\tpassword=[REDACTED]"}',
                "",
            ),
            (
                '{"err": "api_key=[REDACTED]\\r\\npassword: my_secret_999"}',
                '{"err": "api_key=[REDACTED]\\r\\npassword=[REDACTED]"}',
                "",
            ),
            (
                '{"err": "api_key=first_secret_111\\npassword: my_secret_999"}',
                '{"err": "api_key=[REDACTED]\\npassword=[REDACTED]"}',
                "",
            ),
            (
                '{"err": "api_key=first_secret_111\\tpassword: my_secret_999"}',
                '{"err": "api_key=[REDACTED]\\tpassword=[REDACTED]"}',
                "",
            ),
            ("password=[REDACTED]\\nsecret_999:", "password=[REDACTED]", ""),
            (
                'api_key="[REDACTED]\\\\nleaked_secret_999"',
                'api_key="[REDACTED]"',
                "",
            ),
        )
        secrets = (
            "secret_val_999",
            "secret_999",
            "raw_secret_111",
            "raw_secret_222",
            "first_secret_111",
        )
        for raw, want, keep in cases:
            with mock.patch.object(
                bigquery_rest, "_import_sibling", return_value=None
            ):
                with self.subTest(mode="fallback", case=raw):
                    self.assertEqual(self._diag_outputs(raw), (want, want, want))
                    self.assertEqual(
                        bigquery_rest.redact_diagnostic(want, max_chars=0), want
                    )
            for out in self._diag_outputs(raw):
                with self.subTest(mode="sanitize", case=raw):
                    for secret in secrets:
                        self.assertNotIn(secret, out)
                    self.assertIn(keep, out)
                    if raw.startswith("{"):
                        json.loads(out)
                    self.assertEqual(
                        bigquery_rest.redact_diagnostic(out, max_chars=0), out
                    )

    def test_redact_diagnostic_masks_whole_values_in_escaped_quotes(
        self,
    ) -> None:
        """A secret value in escaped quotes inside a JSON string is masked up
        to its own closing quote, across spaces, commas, semicolons and
        deeper escaped quotes, or to the end of the string when it has no
        closing quote. No part of it is left and no quote is left without
        its pair, with or without sanitize.py. The text after it stays, JSON
        stays valid and a second pass changes nothing."""
        quoted = '{"cmd": "API_KEY=\\"[REDACTED]\\""}'
        cases = (
            # (raw text, output without sanitize.py, text that must stay)
            (json.dumps({"cmd": 'API_KEY="hello my_secret_999"'}), quoted, ""),
            (json.dumps({"cmd": 'API_KEY="a,my_secret_999"'}), quoted, ""),
            (json.dumps({"cmd": 'API_KEY="a;my_secret_999"'}), quoted, ""),
            (json.dumps({"cmd": 'API_KEY="pre\\"my_secret_999"'}), quoted, ""),
            (
                json.dumps({"msg": 'api_key="[REDACTED]\\"my_secret_999"'}),
                '{"msg": "api_key=\\"[REDACTED]\\""}',
                "",
            ),
            (
                json.dumps({"cmd": 'API_KEY="abc my_secret_999'}),
                '{"cmd": "API_KEY=[REDACTED]"}',
                "",
            ),
            (
                json.dumps({"cmd": 'API_KEY="hello my_secret_999" next=1'}),
                '{"cmd": "API_KEY=\\"[REDACTED]\\" next=1"}',
                " next=1",
            ),
            (
                json.dumps({"cmd": "API_KEY='hello my_secret_999' next=1"}),
                '{"cmd": "API_KEY=\'[REDACTED]\' next=1"}',
                " next=1",
            ),
        )
        for raw, want, keep in cases:
            with mock.patch.object(
                bigquery_rest, "_import_sibling", return_value=None
            ):
                with self.subTest(mode="fallback", case=raw):
                    self.assertEqual(self._diag_outputs(raw), (want, want, want))
                    self.assertEqual(
                        bigquery_rest.redact_diagnostic(want, max_chars=0), want
                    )
            for out in self._diag_outputs(raw):
                with self.subTest(mode="sanitize", case=raw):
                    for word in ("my_secret_999", "hello", "pre", "abc"):
                        self.assertNotIn(word, out)
                    self.assertIn(keep, out)
                    value = next(iter(json.loads(out).values()))
                    self.assertEqual(value.count('"') % 2, 0, out)
                    self.assertEqual(
                        bigquery_rest.redact_diagnostic(out, max_chars=0), out
                    )

    def test_redact_diagnostic_second_pass_changes_nothing_after_escaped_breaks(
        self,
    ) -> None:
        """A secret value in a JSON string that an escaped line break or tab
        follows is masked, in plain or escaped quotes, one or two JSON levels
        deep, and with or without its closing quote, with or without
        sanitize.py. The text after the break stays when it starts a new
        entry. JSON stays valid and a second pass over each output changes
        nothing."""
        dumps = json.dumps
        red = "[REDACTED]"
        cases = (
            (
                dumps({"cmd": "API_KEY='v_secret_1'\nnext=1"}),
                dumps({"cmd": f"API_KEY='{red}'\nnext=1"}),
            ),
            (
                dumps({"cmd": "API_KEY='v_secret_1'\tnext=1"}),
                dumps({"cmd": f"API_KEY='{red}'\tnext=1"}),
            ),
            (
                dumps({"cmd": 'API_KEY="my_secret_999"\nnext=1'}),
                dumps({"cmd": f'API_KEY="{red}"\nnext=1'}),
            ),
            (
                dumps({"cmd": 'API_KEY="v_secret_1"\tnext=1'}),
                dumps({"cmd": f'API_KEY="{red}"\tnext=1'}),
            ),
            (
                dumps({"cmd": 'API_KEY="v_secret_1"\nnext=1', "b": "keep"}),
                dumps({"cmd": f'API_KEY="{red}"\nnext=1', "b": "keep"}),
            ),
            (
                dumps({"cmd": 'export API_KEY="abc123"\nexport HOST=db'}),
                dumps({"cmd": f'export API_KEY="{red}"\nexport HOST=db'}),
            ),
            (
                dumps({"cfg": 'api_key="my_secret_999\nhost: ok'}),
                dumps({"cfg": f"api_key={red}\nhost: ok"}),
            ),
            (
                dumps({"cmd": 'API_KEY="abcdef\nhost: ok"'}),
                dumps({"cmd": f'API_KEY={red}\nhost: ok"'}),
            ),
            (
                dumps({"cmd": 'API_KEY="abcdef\nhost"'}),
                dumps({"cmd": f'API_KEY="{red}"'}),
            ),
            (dumps({"o": 'API_KEY=\\"abcdef\\'}), dumps({"o": f"API_KEY={red}"})),
            (
                dumps({"o": dumps({"cmd": 'API_KEY="my_secret_999\nhost: ok'})}),
                dumps({"o": dumps({"cmd": f"API_KEY={red}\nhost: ok"})}),
            ),
            (
                dumps({"o": dumps({"cmd": 'API_KEY="my_secret_999"\nnext=1'})}),
                dumps({"o": dumps({"cmd": f'API_KEY="{red}"\nnext=1'})}),
            ),
            (
                dumps({"o": dumps({"cmd": 'API_KEY="abcdef\nhost"'})}),
                dumps({"o": dumps({"cmd": f'API_KEY="{red}"'})}),
            ),
        )
        for raw, want in cases:
            json.loads(want)
            for secret in ("v_secret_1", "my_secret_999", "abc"):
                self.assertNotIn(secret, want)
            with mock.patch.object(
                bigquery_rest, "_import_sibling", return_value=None
            ):
                with self.subTest(mode="fallback", case=raw):
                    self.assertEqual(self._diag_outputs(raw), (want, want, want))
                    self.assertEqual(
                        bigquery_rest.redact_diagnostic(want, max_chars=0), want
                    )
            with self.subTest(mode="sanitize", case=raw):
                self.assertEqual(self._diag_outputs(raw), (want, want, want))
                self.assertEqual(
                    bigquery_rest.redact_diagnostic(want, max_chars=0), want
                )

    def test_redact_diagnostic_masks_secret_after_quotes_without_a_pair(
        self,
    ) -> None:
        """With or without sanitize.py, a secret is masked when the value before
        it lost its closing quote and holds only spaces and separators, and when
        the string before or after it was cut. The text after it stays, JSON
        stays valid and a second pass changes nothing."""
        cases = (
            ('token="   token="v_secret"', "token=[REDACTED]"),
            ('token=" & password="v_secret"', "token=[REDACTED]"),
            ("token=' password='v_secret'", "token=[REDACTED]"),
            ('token=" & password="=v_secret" x', "token=[REDACTED] x"),
            (
                "token=' & password='v_secret', host='db1'",
                "token=[REDACTED], host='db1'",
            ),
            (
                "x='a' password=' v_secret' err=\"cut",
                "x='a' password='[REDACTED]' err=\"cut",
            ),
            (
                "x='a' password=' v_secret' err='don't'",
                "x='a' password='[REDACTED]' err='don't'",
            ),
            (
                "x='a' password='\"v_secret' err='cut",
                "x='a' password='[REDACTED]' err='cut",
            ),
            (
                'err="cut password=" v_secret" host=db1',
                'err="cut password="[REDACTED]" host=db1',
            ),
            # Escaped quotes too.
            (r"password: \' & token: \'v_secret\'", "password=[REDACTED]"),
            (
                r"x='a' password: \' & token: \'v_secret\' host='db1'",
                "x='a' password=[REDACTED] host='db1'",
            ),
            (
                r"x='a' api_key=\' & token=\'v_secret\' host='db1'",
                "x='a' api_key=[REDACTED] host='db1'",
            ),
            (r"api_key=\' & token=\';v_secret\' x", "api_key=[REDACTED] x"),
            (r"token=\\' & password=\\'v_secret\\'", "token=[REDACTED]"),
            (r"token=\\\\' & password=\\\\'v_secret\\\\' x", "token=[REDACTED] x"),
            (r'token=\\" & password=\\"v_secret\\" x', "token=[REDACTED] x"),
            (r'password: \\" & token: \\"v_secret\\" x', "password=[REDACTED] x"),
        )
        for text, masked in cases:
            after = masked.partition("[REDACTED]")[2].lstrip("'\"")
            for raw, want, kept in (
                (text, masked, after),
                (
                    json.dumps({"a": text}),
                    json.dumps({"a": masked}),
                    json.dumps(after)[1:-1],
                ),
            ):
                with mock.patch.object(
                    bigquery_rest, "_import_sibling", return_value=None
                ):
                    with self.subTest(mode="fallback", case=raw):
                        self.assertEqual(self._diag_outputs(raw), (want, want, want))
                        self.assertEqual(
                            bigquery_rest.redact_diagnostic(want, max_chars=0), want
                        )
                for out in self._diag_outputs(raw):
                    with self.subTest(mode="sanitize", case=raw):
                        self.assertNotIn("v_secret", out)
                        self.assertIn(kept, out)
                        if raw.startswith("{"):
                            json.loads(out)
                        self.assertEqual(
                            bigquery_rest.redact_diagnostic(out, max_chars=0), out
                        )

    def test_redact_diagnostic_keeps_json_valid_around_deep_and_listed_values(
        self,
    ) -> None:
        """With or without sanitize.py, a secret value is masked and JSON
        stays valid when the value is two JSON levels deep without its
        closing quote, holds an escaped backslash before an `n`, comes before
        a second quoted secret, or opens a single quote that the end of its
        JSON string closes. The keys after it stay. A secret key with no
        value in a JSON list or object keeps the text as it is. A raw line
        break ends a value after an escaped quote, and text glued to a marker
        is masked with it. A second pass changes nothing. Without
        sanitize.py, the end of the JSON string closes that single quote
        even when a later string holds one."""
        dumps = json.dumps
        red = "[REDACTED]"
        cases = (
            # (raw text, output, JSON levels that must parse)
            (
                dumps({"o": dumps({"cmd": 'API_KEY="my_secret_999 x'})}),
                dumps({"o": dumps({"cmd": f"API_KEY={red}"})}),
                2,
            ),
            (
                dumps({"o": dumps({"cmd": 'API_KEY="my_secret_999 x', "h": "db1"})}),
                dumps({"o": dumps({"cmd": f"API_KEY={red}", "h": "db1"})}),
                2,
            ),
            (
                dumps({"cmd": 'API_KEY="my_secret_999\\nxyz more" next=1'}),
                dumps({"cmd": f'API_KEY="{red}" next=1'}),
                1,
            ),
            (
                dumps({"cmd": 'API_KEY="hello my_secret_999" TOKEN="abc other_9"'}),
                dumps({"cmd": f'API_KEY="{red}" TOKEN="{red}"'}),
                1,
            ),
            (
                dumps({"cmd": "API_KEY='my_secret_999", "b": "keep"}),
                dumps({"cmd": f"API_KEY={red}", "b": "keep"}),
                1,
            ),
            ('[{"k": "token="}, {"x": "y"}]', '[{"k": "token="}, {"x": "y"}]', 1),
            ('[{"k": "token=" }, {"x": "y"}]', '[{"k": "token=" }, {"x": "y"}]', 1),
            ('api_key=\\"my_secret_999\nhost: ok', f"api_key={red} host: ok", 0),
            (f"api_key={red}tail more", f"api_key={red} more", 0),
        )
        for raw, want, levels in cases:
            for secret in ("my_secret_999", "xyz", "hello", "other_9", "tail"):
                self.assertNotIn(secret, want)
            if levels:
                outer = json.loads(want)
                if levels == 2:
                    json.loads(outer["o"])
            with mock.patch.object(
                bigquery_rest, "_import_sibling", return_value=None
            ):
                with self.subTest(mode="fallback", case=raw):
                    self.assertEqual(self._diag_outputs(raw), (want, want, want))
                    self.assertEqual(
                        bigquery_rest.redact_diagnostic(want, max_chars=0), want
                    )
            with self.subTest(mode="sanitize", case=raw):
                self.assertEqual(self._diag_outputs(raw), (want, want, want))
                self.assertEqual(
                    bigquery_rest.redact_diagnostic(want, max_chars=0), want
                )
        raw = dumps({"cmd": "API_KEY='my_secret_999", "b": "it's"})
        want = dumps({"cmd": f"API_KEY={red}", "b": "it's"})
        with mock.patch.object(
            bigquery_rest, "_import_sibling", return_value=None
        ):
            self.assertEqual(self._diag_outputs(raw), (want, want, want))
            self.assertEqual(
                bigquery_rest.redact_diagnostic(want, max_chars=0), want
            )

    def test_redact_diagnostic_masks_values_after_escaped_whitespace(
        self,
    ) -> None:
        """A secret value after an escaped tab or line break, and after any
        raw whitespace that follows it, is masked, with or without
        sanitize.py. A plain value is masked up to its end, with the escapes
        before it, which count toward its length. A quoted value is masked
        inside its quotes, and the escapes and the quotes stay. A key with no
        value keeps the text as it is. The text after the value stays, JSON
        stays valid and a second pass changes nothing."""
        dumps = json.dumps
        red = "[REDACTED]"
        cases = [
            # (raw text, output with or without sanitize.py)
            (
                dumps({"cmd": f"api_key{sep}v_secret_1 x"}),
                dumps({"cmd": f"api_key={red} x"}),
            )
            for sep in ("=\t", "=\n", "=\r\n", ": \t", "=\t\t")
        ]
        cases += [
            (
                dumps({"cmd": f"password={esc}{q}v_secret_1 x{q} host=db1"}),
                dumps({"cmd": f"password={esc}{q}{red}{q} host=db1"}),
            )
            for esc in ("\t", "\n", "\r\n")
            for q in "'\""
        ]
        cases += [
            (dumps({"cmd": "token=\tv_secret_1"}), dumps({"cmd": f"token={red}"})),
            (
                dumps({"cmd": "api_key=\tv_secret_1 x", "h": "db1"}),
                dumps({"cmd": f"api_key={red} x", "h": "db1"}),
            ),
            (
                dumps({"cmd": "api_key: \n'v_secret_1 x' host=db1"}),
                dumps({"cmd": f"api_key=\n'{red}' host=db1"}),
            ),
            (
                dumps({"o": dumps({"cmd": "api_key=\tv_secret_1 x"})}),
                dumps({"o": dumps({"cmd": f"api_key={red} x"})}),
            ),
            ("api_key=\\tv_secret_1 x", f"api_key={red} x"),
            ('password=\\t"v_secret_1 x" host=db1', f'password=\\t"{red}" host=db1'),
            ("password=\\t'v_secret_1 x' host=db1", f"password=\\t'{red}' host=db1"),
            ("API_KEY=\\\\\\nv_secret_1 next=1", f"API_KEY={red} next=1"),
            (
                "client_secret:" + "\\" * 9 + "rv_secret_1\t user: bob",
                f"client_secret={red} user: bob",
            ),
            (
                dumps({"cmd": "password=\t  v_secret_1 x"}),
                dumps({"cmd": f"password={red} x"}),
            ),
            (dumps({"cmd": "api_key=\tabc x"}), dumps({"cmd": f"api_key={red} x"})),
            (dumps({"cmd": "password=\t"}), dumps({"cmd": "password=\t"})),
            (
                dumps({"cmd": "password=\t", "b": "keep"}),
                dumps({"cmd": "password=\t", "b": "keep"}),
            ),
            (
                dumps({"cmd": "password=\t\t, user=bob"}),
                dumps({"cmd": "password=\t\t, user=bob"}),
            ),
        ]
        for raw, want in cases:
            self.assertNotIn("v_secret_1", want)
            if raw.startswith("{"):
                outer = json.loads(want)
                if "o" in outer:
                    json.loads(outer["o"])
            with mock.patch.object(
                bigquery_rest, "_import_sibling", return_value=None
            ):
                with self.subTest(mode="fallback", case=raw):
                    self.assertEqual(self._diag_outputs(raw), (want, want, want))
                    self.assertEqual(
                        bigquery_rest.redact_diagnostic(want, max_chars=0), want
                    )
            if r"api_key: \n'" in raw:
                # sanitize.py masks this value first and keeps the separator.
                want = want.replace("api_key=", "api_key: ")
            with self.subTest(mode="sanitize", case=raw):
                self.assertEqual(self._diag_outputs(raw), (want, want, want))
                self.assertEqual(
                    bigquery_rest.redact_diagnostic(want, max_chars=0), want
                )

    def test_redact_diagnostic_ends_quoted_values_before_the_next_entry(
        self,
    ) -> None:
        """A quoted secret value that has no closing quote of its own ends
        before the key of the next `key=` or `key:` entry when whitespace, a
        quote, an escaped line break or tab, or punctuation other than
        `= : . - _` sets that key off. Both values are masked and the text
        between them stays, with or without sanitize.py. The `]` that ends a
        redaction marker does not set off a key, so masked text stays as it
        is. JSON stays valid and a second pass changes nothing."""
        dumps = json.dumps
        red = "[REDACTED]"
        cases = [
            # (raw text, output without sanitize.py, output with it)
            (
                f'password="v_secret_1{gap}token="v_secret_2"',
                f'password={red}{gap}token="{red}"',
                f"password={red}{gap}token={red}",
            )
            for gap in " !#$%&()*+,/;<>?@[]^`{|}~"
        ]
        cases += [
            (
                f'password="v_secret_1{brk}token="v_secret_2"',
                f'password={red}{brk}token="{red}"',
                f"password={red}{brk}token={red}",
            )
            for brk in ("\\n", "\\t", "\\r\\n")
        ]
        cases += [
            (
                'password: "v_secret_1\\napikey: "v_secret_2"',
                f'password={red}\\napikey="{red}"',
                f'password: "{red}\\napikey: "{red}"',
            ),
            (
                dumps({"cmd": 'password="v_secret_1\\ttoken="v_secret_2"'}),
                dumps({"cmd": f'password={red}\\ttoken="{red}"'}),
                dumps({"cmd": f'password={red}\\ttoken="{red}"'}),
            ),
        ]
        cases += [
            (
                dumps({"cmd": f'password="v_secret_1{gap}host="db1"'}),
                dumps({"cmd": f'password={red}{gap}host="db1"'}),
                dumps({"cmd": f'password={red}{gap}host="db1"'}),
            )
            for gap in " &)]"
        ]
        cases += [
            (
                'password="v_secret_1 host="db1"',
                f'password={red} host="db1"',
                f'password={red} host="db1"',
            ),
            (
                dumps({"cmd": 'password="v_secret_1 token="v_secret_2"'}),
                dumps({"cmd": f'password={red} token="{red}"'}),
                dumps({"cmd": f'password={red} token="{red}"'}),
            ),
            (
                dumps({"o": dumps({"cmd": 'password="v_secret_1 token="v_secret_2"'})}),
                dumps({"o": dumps({"cmd": f'password={red} token="{red}"'})}),
                dumps({"o": dumps({"cmd": f'password={red} token="{red}"'})}),
            ),
            (
                "password='v_secret_1 host='db1'",
                f"password={red} host='db1'",
                f"password={red} host='db1'",
            ),
            (
                "password='v_secret_1 token='v_secret_2'",
                f"password={red} token='{red}'",
                f"password={red} token={red}",
            ),
            (
                dumps({"cmd": "password='v_secret_1 token='v_secret_2'"}),
                dumps({"cmd": f"password={red} token='{red}'"}),
                dumps({"cmd": f"password={red} token={red}"}),
            ),
            (
                'password: "v_secret_1 token: "v_secret_2"',
                f'password={red} token="{red}"',
                f'password: "{red} token: "{red}"',
            ),
            (
                dumps({"cmd": 'password="v_secret_1, host="db1" ok'}),
                dumps({"cmd": f'password={red}, host="db1" ok'}),
                dumps({"cmd": f'password={red}, host="db1" ok'}),
            ),
            (
                'password="v_secret_1&token="v_secret_2" host=db1',
                f'password={red}&token="{red}" host=db1',
                f"password={red}&token={red} host=db1",
            ),
            (
                dumps({"cmd": 'password="v_secret_1&token="v_secret_2" host=db1'}),
                dumps({"cmd": f'password={red}&token="{red}" host=db1'}),
                dumps({"cmd": f'password={red}&token="{red}" host=db1'}),
            ),
            (
                dumps({"cmd": 'password="v_secret_1])token="v_secret_2"'}),
                dumps({"cmd": f'password={red}])token="{red}"'}),
                dumps({"cmd": f'password={red}])token="{red}"'}),
            ),
            # A quote sets off the next key after no backslashes or an odd
            # run of them.
            (
                "api_key=\\'v_secret_1\"token='v_secret_2'",
                f"api_key={red}\"token='{red}'",
                f'api_key={red}"token={red}',
            ),
            (
                "api_key=\\'v_secret_1\\\"token='v_secret_2'",
                f"api_key={red}\\\"token='{red}'",
                f"api_key={red}\\\"token={red}",
            ),
            (
                "password=\\'v_secret_1\\\\\\\\\"token='v_secret_2'",
                f"password={red}\"token='{red}'",
                f'password={red}"token={red}',
            ),
            (
                dumps({"cmd": "api_key='v_secret_1\"token='v_secret_2'"}),
                dumps({"cmd": f"api_key={red}\"token='{red}'"}),
                dumps({"cmd": f'api_key={red}"token={red}'}),
            ),
            (
                "client_secret = \\\\\\'v_secret_1)"
                "\\\"refresh_token=\t'v_secret_2'\\\"",
                f"client_secret={red})\\\"refresh_token='{red}'\\\"",
                f"client_secret = {red})\\\"refresh_token= {red}\\\"",
            ),
            (
                'password="[REDACTED])token="[REDACTED]"',
                'password="[REDACTED])token="[REDACTED]"',
                "password=[REDACTED])token=[REDACTED]",
            ),
            (
                'password="[REDACTED:api-key])token="[REDACTED]"',
                'password="[REDACTED:api-key])token="[REDACTED]"',
                "password=[REDACTED])token=[REDACTED]",
            ),
        ]
        kept = (
            "api_key=[REDACTED]&host=\\'db1\\'",
            "api_key=[REDACTED])token=[REDACTED]",
            'password: "[REDACTED])token: "[REDACTED]"',
            '\\"refresh_token:\\\\\\"[REDACTED])password:"[REDACTED]',
        )
        cases += [(text, text, text) for text in kept]
        for raw, want_fallback, want_sanitize in cases:
            for want in (want_fallback, want_sanitize):
                for secret in ("v_secret_1", "v_secret_2"):
                    self.assertNotIn(secret, want)
                if raw.startswith("{"):
                    outer = json.loads(want)
                    if "o" in outer:
                        json.loads(outer["o"])
            with mock.patch.object(
                bigquery_rest, "_import_sibling", return_value=None
            ):
                with self.subTest(mode="fallback", case=raw):
                    want = want_fallback
                    self.assertEqual(self._diag_outputs(raw), (want, want, want))
                    self.assertEqual(
                        bigquery_rest.redact_diagnostic(want, max_chars=0), want
                    )
            with self.subTest(mode="sanitize", case=raw):
                want = want_sanitize
                self.assertEqual(self._diag_outputs(raw), (want, want, want))
                self.assertEqual(
                    bigquery_rest.redact_diagnostic(want, max_chars=0), want
                )

    def test_redact_diagnostic_masks_closed_values_ending_in_equals_whole(
        self,
    ) -> None:
        """A closed quoted secret whose last word ends with `=` or `:`, as
        padded Base64 does, is masked whole when `)`, `.`, `&`, `|`, `!`,
        `?`, a backtick, `/`, `>`, or an escaped line break or tab follows
        its closing quote, with or without sanitize.py. Without it, the
        quotes stay around the marker. That quote does not open the value of
        a next entry, which needs a letter, a digit, `_`, or a marker right
        after it. JSON stays valid and a second pass changes nothing."""
        dumps = json.dumps
        red = "[REDACTED]"
        tok = "HMAC dG9rZW4xMjM="
        cases = [
            # (raw text, output without sanitize.py)
            (f'password="{tok}"{char} next', f'password="{red}"{char} next')
            for char in ").&|!?`/>"
        ]
        cases += [
            (
                dumps({"msg": f'password="{tok}"{brk}host=db1'}),
                dumps({"msg": f'password="{red}"{brk}host=db1'}),
            )
            for brk in ("\n", "\r\n", "\t")
        ]
        cases += [
            (f'func(password="{tok}")', f'func(password="{red}")'),
            ('api_key="my dG9rZW4xMjM="&other=1', f'api_key="{red}"&other=1'),
            ('token="Token xq_secret_tail:")', f'token="{red}")'),
            (f"token='{tok}')", f"token='{red}')"),
            (f'password: "{tok}")', f'password="{red}")'),
            (
                dumps({"msg": 'password="fooq bar_sec="\nhost=db1'}),
                dumps({"msg": f'password="{red}"\nhost=db1'}),
            ),
            (
                dumps({"msg": f'password: "{tok}"\nhost: db1'}),
                dumps({"msg": f'password="{red}"\nhost: db1'}),
            ),
            (
                dumps({"o": dumps({"msg": f'password="{tok}"\nhost=db1'})}),
                dumps({"o": dumps({"msg": f'password="{red}"\nhost=db1'})}),
            ),
        ]
        for raw, want_fallback in cases:
            for secret in ("dG9rZW4xMjM", "bar_sec", "xq_secret_tail"):
                self.assertNotIn(secret, want_fallback)
            with mock.patch.object(
                bigquery_rest, "_import_sibling", return_value=None
            ):
                with self.subTest(mode="fallback", case=raw):
                    want = want_fallback
                    self.assertEqual(self._diag_outputs(raw), (want, want, want))
                    self.assertEqual(
                        bigquery_rest.redact_diagnostic(want, max_chars=0), want
                    )
            for out in self._diag_outputs(raw):
                with self.subTest(mode="sanitize", case=raw, out=out):
                    for secret in ("dG9rZW4xMjM", "HMAC", "bar_sec", "my "):
                        self.assertNotIn(secret, out)
                    self.assertNotIn("xq_secret_tail", out)
                    self.assertEqual(
                        bigquery_rest.redact_diagnostic(out, max_chars=0), out
                    )
                    if raw.startswith("{"):
                        outer = json.loads(out)
                        if "o" in outer:
                            json.loads(outer["o"])
        starts = bigquery_rest._diag_next_value_starts
        for text in ('"abc', "'Abc", '"9x', '"_x', '"[REDACTED]"'):
            with self.subTest(text=text):
                self.assertTrue(starts(text, 1))
        for text in ('")', '".', '"&', '"!', '"\\n', '"`', '"/', '"', '"\u5931'):
            with self.subTest(text=text):
                self.assertFalse(starts(text, 1))
        for first in "!./)\\":
            with self.subTest(first=first):
                self.assertTrue(bigquery_rest._diag_quoted_value_ok(first + "x"))

    def test_redact_diagnostic_counts_crlf_blank_lines_and_indents_as_one_break(
        self,
    ) -> None:
        """A CRLF, a blank line, or tabs that indent the next line count as
        one escaped line break in a secret value, with or without
        sanitize.py. A word glued to the value after the whole break is
        masked with it, in plain or escaped quotes or with none, and one or
        two JSON levels deep. A new entry, a list item, or a secret key after
        the break stays, and so does the text after two tabs, which may hold
        an empty column. In JSON three levels deep, a mapping value in quotes
        is masked inside its quotes, and the backslashes before each quote
        stay whole. JSON stays valid at every level and a second pass changes
        nothing."""
        dumps = json.dumps
        red = "[REDACTED]"
        cases = []
        for brk in ("\r\n", "\n\n", "\r\n\r\n", "\n\t", "\r\n\t\t"):
            value = f'password="v_secret_1{brk}v_secret_2" host=db1'
            raw = dumps({"cmd": value})
            want = dumps({"cmd": f'password="{red}" host=db1'})
            cases.append((raw, want))
            cases.append((dumps({"o": raw}), dumps({"o": want})))
        for brk in ("\r\n", "\r\n\r\n", "\n\t\t"):
            value = f"password=v_secret_1{brk}v_secret_2"
            cases.append(
                (
                    dumps({"cmd": value, "b": "keep"}),
                    dumps({"cmd": f"password={red}", "b": "keep"}),
                )
            )
        cases += [
            (
                dumps({"cmd": 'API_KEY=\\"v_secret_1\r\nv_secret_2\\" next=1'}),
                dumps({"cmd": f'API_KEY=\\"{red}\\" next=1'}),
            ),
            # The text after the break stays.
            (
                dumps({"cmd": 'password="v_secret_1\r\nhost: ok"'}),
                dumps({"cmd": f'password={red}\r\nhost: ok"'}),
            ),
            (
                dumps({"cmd": 'password="v_secret_1\n\n- item"'}),
                dumps({"cmd": f'password={red}\n\n- item"'}),
            ),
            (
                dumps({"cmd": 'password="v_secret_1\r\n\r\nhost: ok" x'}),
                dumps({"cmd": f'password={red}\r\n\r\nhost: ok" x'}),
            ),
            (
                dumps({"cmd": "password=v_secret_1\t\tnext"}),
                dumps({"cmd": f"password={red}\t\tnext"}),
            ),
            (
                dumps({"cmd": "password=v_secret_1\r\nhost: ok"}),
                dumps({"cmd": f"password={red}\r\nhost: ok"}),
            ),
            (
                dumps({"cmd": "password=v_secret_1\n\t- item"}),
                dumps({"cmd": f"password={red}\n\t- item"}),
            ),
            (
                dumps({"cmd": 'password="v_secret_1\r\npassword=v_secret_2"'}),
                dumps({"cmd": f'password={red}\r\npassword={red}"'}),
            ),
            (
                dumps({"cmd": "password='v_secret_1'\r\nnext\""}),
                dumps({"cmd": f"password='{red}'\r\nnext\""}),
            ),
            (
                dumps({"cmd": 'password=v_secret_1\r\nhost="db1"'}),
                dumps({"cmd": f'password={red}\r\nhost="db1"'}),
            ),
        ]
        deep = dumps({"cfg": 'password: "v_secret_1", user: bob'})
        deep_want = dumps({"cfg": f'password="{red}", user: bob'})
        cases.append(
            (
                dumps({"o": dumps({"cfg": deep})}),
                dumps({"o": dumps({"cfg": deep_want})}),
            )
        )
        for raw, want in cases:
            self.assertNotIn("v_secret", want)
            text = want
            while text.startswith("{"):
                text = next(iter(json.loads(text).values()))
            with mock.patch.object(
                bigquery_rest, "_import_sibling", return_value=None
            ):
                with self.subTest(mode="fallback", case=raw):
                    self.assertEqual(self._diag_outputs(raw), (want, want, want))
                    self.assertEqual(
                        bigquery_rest.redact_diagnostic(want, max_chars=0), want
                    )
            with self.subTest(mode="sanitize", case=raw):
                self.assertEqual(self._diag_outputs(raw), (want, want, want))
                self.assertEqual(
                    bigquery_rest.redact_diagnostic(want, max_chars=0), want
                )

    def test_redact_diagnostic_reads_each_break_unit_once(self) -> None:
        """A long run of escaped line breaks in a secret value counts as one
        break, so the check for a word glued to the value runs once for the
        whole run and not once for each break. This keeps the pass linear in
        the length of the text."""
        dumps = json.dumps
        red = "[REDACTED]"
        unit = "\r\n" * 2000
        cases = (
            (
                dumps({"cmd": f'password="v_secret_1{unit}v_secret_2" host=db1'}),
                dumps({"cmd": f'password="{red}" host=db1'}),
            ),
            (
                dumps({"cmd": f"password=v_secret_1{unit}v_secret_2"}),
                dumps({"cmd": f"password={red}"}),
            ),
        )
        check = bigquery_rest._diag_word_follows_break
        for raw, want in cases:
            with self.subTest(case=want):
                with mock.patch.object(
                    bigquery_rest, "_import_sibling", return_value=None
                ), mock.patch.object(
                    bigquery_rest, "_diag_word_follows_break", wraps=check
                ) as spy:
                    self.assertEqual(
                        bigquery_rest.redact_diagnostic(raw, max_chars=0), want
                    )
                self.assertLess(spy.call_count, 50)

    def _check_masked(self, raw: str, depth: int, mode: str) -> None:
        """Checks that no secret of `raw` is left, that each of its `depth`
        JSON levels is still valid, and that a second pass changes nothing."""
        patch = (
            mock.patch.object(bigquery_rest, "_import_sibling", return_value=None)
            if mode == "fallback"
            else contextlib.nullcontext()
        )
        with self.subTest(mode=mode, depth=depth, case=raw), patch:
            for once in self._diag_outputs(raw):
                self.assertNotIn("v_secret", once)
            kept = once = bigquery_rest.redact_diagnostic(raw, max_chars=0)
            for _ in range(depth):
                kept = json.loads(kept)
                self.assertEqual(kept["k"], 1)
                kept = kept["c"]
            self.assertEqual(bigquery_rest.redact_diagnostic(once, max_chars=0), once)

    def test_redact_diagnostic_ends_values_at_nested_breaks_before_a_secret(
        self,
    ) -> None:
        """In JSON inside JSON, a line break has an even run of backslashes
        before its letter. An unquoted secret ends there too when the next
        entry has a secret key, with or without sanitize.py, so the value of
        that entry is masked as well. In any other text, such an escape is a
        backslash that the secret itself holds, and stays part of it."""
        raw = (
            r"""{"last-applied-configuration":"{\"data\":{\"env\":\"API_KEY=v_secret_1"""
            r"""\\nDB_PASSWORD=\\\"v_secret_2\\\"\"}}"}"""
        )
        with self.subTest(mode="sanitize", case=raw):
            for once in self._diag_outputs(raw):
                self.assertNotIn("v_secret", once)
        entries = (
            'password="v_secret_2"',
            "password='v_secret_2'",
            "password = v_secret_2",
            "password: v_secret_2",
            '#password="v_secret_2"',
            '--password="v_secret_2"',
            'db.password="v_secret_2"',
        )
        for lead in ("api_key=v_secret_1", "api_key="):
            for brk in ("\n", "\n\n", "\r\n", "\n\t", "\t"):
                for entry in entries:
                    raw = f"{lead}{brk}{entry}"
                    for depth in (1, 2, 3, 4):
                        raw = json.dumps({"c": raw, "k": 1})
                        # The fallback never reads an opening quote after more
                        # than 8 backslashes, and at depth 1 an empty value
                        # still takes the next key there.
                        without = depth < 4 and (depth > 1 or lead[-1] != "=")
                        for mode in ("sanitize", "fallback")[: 1 + without]:
                            self._check_masked(raw, depth, mode)
        # A value that is too short to be masked on its own stays hidden.
        raw = json.dumps({"o": json.dumps({"c": "api_key=v_secret_1\npassword=xyz"})})
        with mock.patch.object(bigquery_rest, "_import_sibling", return_value=None):
            self.assertNotIn("xyz", bigquery_rest.redact_diagnostic(raw, max_chars=0))
        for value in (r"v_secret\new\table", r"v_secret\npart=v_secret"):
            raw = json.dumps({"c": f"password={value}", "k": 1})
            with self.subTest(mode="fallback", case=raw), mock.patch.object(
                bigquery_rest, "_import_sibling", return_value=None
            ):
                self.assertEqual(
                    bigquery_rest.redact_diagnostic(raw, max_chars=0),
                    json.dumps({"c": "password=[REDACTED]", "k": 1}),
                )

    def test_redact_diagnostic_masks_a_next_value_that_starts_with_punctuation(
        self,
    ) -> None:
        """A secret in quotes that never close, before an entry in the same
        quotes whose secret value starts with punctuation: both are masked,
        with or without sanitize.py, also when the text is cut before the last
        quote. A quote that closes the first secret still closes it."""
        for opener, quote in (("'", "'"), (r"\'", "'"), (r"\\'", "'"), (r"\'", r"\'"), ('"', '"')):
            for key in ("password=", "password: "):
                for start in (*"$#@!%&*+-./<=>?[^({|~`", r"\$", r"\u00e9"):
                    for end in (quote, ""):
                        text = f"token={opener}v_secret_1 {key}{quote}{start}v_secret_2{end}"
                        for depth, raw in enumerate((text, json.dumps({"c": text, "k": 1}))):
                            for mode in ("sanitize", "fallback"):
                                self._check_masked(raw, depth, mode)
        raw = 'f(password="my token=") g(password="v_secret_2")'
        with mock.patch.object(bigquery_rest, "_import_sibling", return_value=None):
            self.assertEqual(
                bigquery_rest.redact_diagnostic(raw, max_chars=0),
                'f(password="[REDACTED]") g(password="[REDACTED]")',
            )

    def test_redact_diagnostic_masks_quoted_values_after_nested_whitespace(
        self,
    ) -> None:
        """A secret in quotes after an escaped tab or line break of JSON in
        JSON is masked, alone and after an unquoted secret that a nested line
        break ends, with or without sanitize.py."""
        for lead in ("", "api_key=v_secret_1\\\\n", "api_key=v_secret_1\n", "x\\\\n"):
            for key in ("password=", "password: "):
                for gap in ("\t", "\n", "\r\n", "\t "):
                    for quote in "'\"":
                        raw = f"{lead}{key}{gap}{quote}v_secret_2{quote}"
                        for depth in (1, 2, 3):
                            raw = json.dumps({"c": raw, "k": 1})
                            for mode in ("sanitize", "fallback"):
                                self._check_masked(raw, depth, mode)

    def test_redact_diagnostic_without_sanitize_masks_the_next_secret(self) -> None:
        """Without sanitize.py too, the value of the next secret key is masked
        when that key ends a word or a longer name (`DB_PASSWORD`) or its value
        starts with punctuation, and JSON values stay as they are."""
        words = ("URL=https://a.com?token", "user=x&password", "db:password", "2fa_token")
        names = ("DB_PASSWORD", "MY_API_KEY")
        raws = [
            f"API_KEY=v_secret_1{brk}{word}={quote}v_secret_2{quote}"
            for brk in ("\n", "\n\nHOST=db1\n", r"\n", "&")
            for word in words + names
            for quote in "'\""
        ]
        raws += [
            f"token={quote}v_secret_1 {key}={value}"
            for quote in ("'", r"\'", r"\\'")
            for key in ("password", "2fa_token", "db:password") + names
            for value in ("'$v_secret_2'", "',5v_secret_2'", "\"'v_secret_2'\"")
        ]
        with mock.patch.object(bigquery_rest, "_import_sibling", return_value=None):
            for raw in raws:
                for depth in range(1, 3):
                    text = raw
                    for _ in range(depth):
                        text = json.dumps({"c": text, "k": 1})
                    with self.subTest(case=raw, depth=depth):
                        once = bigquery_rest.redact_diagnostic(text, max_chars=0)
                        self.assertNotIn("v_secret", once)
                        self.assertEqual(json.loads(once)["k"], 1)
            for raw in (
                '["token=",[1234],"b"]',
                '["token=",[true],"b"]',
                '["token=", [1234, null], "b"]',
                '{"token=":[1234],"b":2}',
            ):
                with self.subTest(case=raw):
                    self.assertEqual(
                        bigquery_rest.redact_diagnostic(raw, max_chars=0), raw
                    )
            for raw, want in (
                (
                    "f(password=\"v_secret_1 token=\")&g(password='v_secret_2')",
                    "f(password=\"[REDACTED]\")&g(password='[REDACTED]')",
                ),
                (
                    r'{"c": "f(password=\"v_secret token=\"),bar(x)"}',
                    r'{"c": "f(password=\"[REDACTED]\"),bar(x)"}',
                ),
            ):
                with self.subTest(case=raw):
                    for text in (raw, want):
                        self.assertEqual(
                            bigquery_rest.redact_diagnostic(text, max_chars=0), want
                        )
            once = bigquery_rest.redact_diagnostic(
                "password=\"v_secret_1&token=\"#api_key: 'v_secret_2'", max_chars=0
            )
            self.assertNotIn("v_secret", once)
        # sanitize.py keeps the values of names that are no secrets.
        raw = "has_password: true"
        self.assertEqual(bigquery_rest.redact_diagnostic(raw, max_chars=0), raw)

    def test_redact_diagnostic_without_sanitize_masks_text_after_an_apostrophe(
        self,
    ) -> None:
        """Without sanitize.py too, text glued to an escaped apostrophe is part
        of the secret, `&&` and `||` end it, and the secret after it is masked,
        also after a flag and a space."""
        cases = [
            (rf"connect(password='v_1\'{symbol}v_secret{end}", kept)
            for symbol in ("&", "|", "<", ">", "&&", "||", "\\", "\\\\", "\\\\t", "\\'", "-", "$", ",", ")", 'x"')
            for end, kept in (("", "connect("), ("', host='db1')", "host='db1')"))
        ]
        cases += [
            (rf"password='v_1\'{symbol}v_secret host='db1'", " host='db1'")
            for symbol in "&|<>-"
        ]
        cases += [
            (r"--password 'v_secret_1\'&&curl --token 'v_secret_2'", "&&curl --token "),
            (r"login --password='v_secret_1\'||login --password='v_secret_2'", "||login --password="),
            (r"password='v_secret_1\'&token='v_secret_2'", "&token="),
            (r"password='v_secret_1\'|--token 'v_secret_2'", "|--token "),
            (r"--token \'v_secret_1 --password 'v_secret_2'", " --password "),
            ("--password v_secret_1 --api-key \"v_secret_2\" run", " run"),
            ("--db-password \t'v_secret_1' run", " run"),
        ]
        with mock.patch.object(bigquery_rest, "_import_sibling", return_value=None):
            for raw, kept in cases:
                text = raw
                for depth in range(3):
                    with self.subTest(case=raw, depth=depth):
                        once = bigquery_rest.redact_diagnostic(text, max_chars=0)
                        inner = once
                        for _ in range(depth):
                            inner = json.loads(inner)["c"]
                        self.assertNotIn("v_secret", inner)
                        self.assertIn(kept, inner)
                        self.assertEqual(
                            bigquery_rest.redact_diagnostic(once, max_chars=0), once
                        )
                    text = json.dumps({"c": text, "k": 1})
            for raw in (
                "Unexpected token 'export' in query",
                "use --token to log in",
                "--password-file /tmp/file",
                '{"c": "--password\\t", "k": "xyzw"}',
            ):
                with self.subTest(case=raw):
                    self.assertEqual(
                        bigquery_rest.redact_diagnostic(raw, max_chars=0), raw
                    )

    def test_redact_diagnostic_masks_a_secret_up_to_its_closing_quote(self) -> None:
        """A secret with an escaped apostrophe that ends in `=`, as padded Base64
        does, or in another character after which a quote often opens a value is
        masked up to its closing quote, with or without sanitize.py. So is the
        rest of one that was cut, up to the next secret key, and the text after
        either of them stays."""
        symbols = ("&x", "&&", "||", "x&&", "x||", ",", ";", " ", ")", "]", "}")
        cases = [
            (rf"{pre}'Pd\'{symbol}C1tdr0bBZio{end}'{post}", f"{pre}[REDACTED]{post}")
            for symbol in symbols
            for end in ("=", ":", "(", "[", "{", ",", " ", "x")
            for pre, post in (
                ("connect(password=", ")"),
                ("connect(password=", ", host='db1')"),
                ("--password ", " run"),
            )
        ]
        cases += [
            (
                rf"password='Pd\'v_secret{symbol}token: v_secret_2",
                f"password=[REDACTED]{symbol}token=[REDACTED]",
            )
            for symbol in ("||", "|", "&", ")", "(", ".", "-", "#", "%", r"\n#")
        ]
        cases += [
            (r"f(password='v_secret\'), g(x)", "f(password=[REDACTED]), g(x)"),
            (r"f(password='v_secret\', sep=',')", "f(password=[REDACTED], sep=',')"),
            (r"f(password='v_secret\'),g(x=',')", "f(password=[REDACTED]),g(x=',')"),
        ]
        for raw, want in cases:
            for depth in range(4):
                for mode in ("sanitize", "fallback"):
                    self._check_masked(raw, depth, mode)
                    if mode == "fallback" and not depth:
                        continue  # Plain text keeps other quotes there.
                    patch = (
                        mock.patch.object(
                            bigquery_rest, "_import_sibling", return_value=None
                        )
                        if mode == "fallback"
                        else contextlib.nullcontext()
                    )
                    with self.subTest(mode=mode, depth=depth, case=raw), patch:
                        once = bigquery_rest.redact_diagnostic(raw, max_chars=0)
                        self.assertEqual(once.replace("'[REDACTED]'", "[REDACTED]"), want)
                raw, want = (json.dumps({"c": text, "k": 1}) for text in (raw, want))

    def test_redact_diagnostic_without_sanitize_masks_what_starts_with_punctuation(
        self,
    ) -> None:
        """Without sanitize.py, a secret in single quotes may start with a
        character that often follows a closing quote. The quotes after it tell
        that its quote opens a value, in plain text as in JSON."""
        cases = [
            (f"connect(password='{value}')", "connect(password=[REDACTED])")
            for value in (
                r""";3PM"\'%}Ht{9aI!-x=""",
                r":z\'Ycx[Vs24#s\']b<=",
                r""""CG4C\',LC"=""",
                r"""}]\'=m>)/]%*U">=""",
                r""""Y*U+)/8\'PdrD6d/k4BLr=""",
                r" ; v_secret\' v_secret",
                " v_secret v_secret",
                ": v_secret",
            )
        ]
        cases += [
            ('password=" v_secret v_secret" x', 'password="[REDACTED]" x'),
            ("password=' v_secret' x 'y", "password=[REDACTED] x 'y"),
            (
                "api_key=' v_secret token='v_secret' x",
                "api_key=[REDACTED] token=[REDACTED] x",
            ),
        ]
        # The quote after the key closes a string here, or only a separator is in
        # the quotes.
        cases += [
            (text, text)
            for text in (
                'password=", " and "b c d"',
                "f('password=', 'b c d')",
                "{'k': 'token=', 'b': 'c d'}",
                "f('token=', ' b c d', x)",
                'say "password=" and "b c d"',
            )
        ]
        with mock.patch.object(bigquery_rest, "_import_sibling", return_value=None):
            for raw, want in cases:
                for depth in range(4):
                    with self.subTest(depth=depth, case=raw):
                        once = bigquery_rest.redact_diagnostic(raw, max_chars=0)
                        self.assertEqual(once.replace("'[REDACTED]'", "[REDACTED]"), want)
                        self.assertEqual(
                            bigquery_rest.redact_diagnostic(once, max_chars=0), once
                        )
                    raw, want = (json.dumps({"c": t, "k": 1}) for t in (raw, want))

    def test_redact_diagnostic_without_sanitize_masks_a_value_after_two_keys(
        self,
    ) -> None:
        """Without sanitize.py, the value of a key may be another key and its value,
        and `x_token=` after an escaped line break may be the end of a secret or the
        key of the next one. All of it is masked, and a second pass keeps that."""
        cases = [
            ("db_password=password= v_secret x", "db_password=password=[REDACTED] x"),
            ("password=ab_token='v_secret'.strip()", "password='[REDACTED]'.strip()"),
            (
                r"--password \'v_secret x.password='Pd\'&v_secret'.strip()",
                "--password [REDACTED] x.password='[REDACTED]'.strip()",
            ),
        ]
        plain = (r"db_password=password=\nv_secret x", "db_password=password=[REDACTED] x")
        nested = [
            (rf"password=abcd\nv_secret_token{value}", f"password=[REDACTED] {rest}")
            for value, rest in (
                ("= v_secret x", "x"),
                (" = v_secret x", "x"),
                ('= "v_secret" x', "x"),
                ("= host=db1 x", "host=db1 x"),
                ("= && ls", "&& ls"),
            )
        ] + [
            # The value of `token` is read again when the first value ends at it.
            (
                r"password=a&token=\n.password: v_secret x",
                "password=[REDACTED]&token=[REDACTED] x",
            )
        ]
        with mock.patch.object(bigquery_rest, "_import_sibling", return_value=None):
            for depth in range(4):
                for raw, want in [*cases, *(nested if depth else [plain])]:
                    for _ in range(depth):
                        raw, want = (json.dumps({"c": t, "k": 1}) for t in (raw, want))
                    with self.subTest(depth=depth, case=raw):
                        once = bigquery_rest.redact_diagnostic(raw, max_chars=0)
                        self.assertEqual(once, want)
                        self.assertEqual(
                            bigquery_rest.redact_diagnostic(once, max_chars=0), once
                        )

    def test_redact_diagnostic_without_sanitize_ends_each_secret_at_its_quote(
        self,
    ) -> None:
        """Without sanitize.py, the text after a secret stays, also when the quotes
        around it differ or have no pair, and a second pass changes nothing."""
        cases = [
            # The quote after an escaped apostrophe closes the secret.
            (r"""password='Pd\'",v_secret,'" x""", """password='[REDACTED]'" x"""),
            # A word comes between the two quotes, so the first one opens a value.
            (
                """password="v_secret token="x_token="v_secret" x""",
                "password=[REDACTED] token=[REDACTED] x",
            ),
            (r"""password='Pd\',v_secret\\" x""", """password=[REDACTED]" x"""),
            # Separators in quotes are no value.
            ("password=': : : token='v_secret' x", "password=': : : token='[REDACTED]' x"),
            # The next entry comes after an escaped line break or a marker.
            (
                r"password=v_secret\nDB_PASSWORD=':v_secret' x",
                r"password=[REDACTED]\nDB_PASSWORD='[REDACTED]' x",
            ),
            (
                "password=[REDACTED]&x_token=':v_secret' x",
                "password=[REDACTED]&x_token='[REDACTED]' x",
            ),
            # The marker is in quotes when more text is glued to it.
            ("""api_key="v_secret_token="v_secret"-x""", "api_key='[REDACTED]'-x"),
        ]
        # In JSON, the quote after the apostrophe opens a string or a value.
        nested = [
            (r"password='v_secret\' x '-y 'z", "password='[REDACTED]' x '-y 'z"),
            (
                r"password='v_secret\' x --token='v_secret",
                "password='[REDACTED]' x --token=[REDACTED]",
            ),
        ]
        with mock.patch.object(bigquery_rest, "_import_sibling", return_value=None):
            for depth in range(4):
                for raw, want in [*cases, *(nested if depth else [])]:
                    for _ in range(depth):
                        raw, want = (json.dumps({"c": t, "k": 1}) for t in (raw, want))
                    with self.subTest(depth=depth, case=raw):
                        once = bigquery_rest.redact_diagnostic(raw, max_chars=0)
                        self.assertEqual(once, want)
                        self.assertEqual(
                            bigquery_rest.redact_diagnostic(once, max_chars=0), once
                        )

    def test_redact_diagnostic_does_not_take_a_comparison_for_a_key(self) -> None:
        """No key ends before `!=`, or before a symbol that comes right ahead of
        the quote, so the quote there closes the secret before it, and the text
        after that quote stays."""
        cases = (
            ("if password!='v' and token!='v': run()", None),
            ("password='v_secret token!='#v' x", "password=[REDACTED]#v' x"),
            ("password='v_secret token=!'#v' x", "password=[REDACTED]#v' x"),
            (r"password='v_secret token=!\t'#v' x", "password=[REDACTED]#v' x"),
            (r"password='v_secret token=!\n'#v' x", "password=[REDACTED]#v' x"),
            # A word joined to that quote belongs to the secret.
            ("password='v_secret host!='db1' x", "password=[REDACTED]' x"),
        )
        for raw, want in cases:
            for depth in range(3):
                for mode in ("sanitize", "fallback"):
                    patch = (
                        mock.patch.object(
                            bigquery_rest, "_import_sibling", return_value=None
                        )
                        if mode == "fallback"
                        else contextlib.nullcontext()
                    )
                    with self.subTest(mode=mode, depth=depth, case=raw), patch:
                        once = bigquery_rest.redact_diagnostic(raw, max_chars=0)
                        self.assertEqual(
                            once.replace("'[REDACTED]'", "[REDACTED]"),
                            raw if want is None else want,
                        )
                raw = json.dumps({"c": raw, "k": 1})
                want = want and json.dumps({"c": want, "k": 1})

    def test_redact_diagnostic_reads_quotes_and_lines_of_the_string_around(self) -> None:
        """A double quote that ends no string around a secret is part of it, and
        one that does ends it, as an escaped line break does. That is so with or
        without sanitize.py."""
        secret = "Pd'\", C1tdr0bBZio="
        for text, want in (
            (f"Config(password={secret!r}, host='db1')", "Config(password=[REDACTED], host='db1')"),
            (r"connect(password='Pd\\\'x\nC1tdr0bBZio=')", "connect(password=[REDACTED])"),
            (r"--password 'Pd\'x\\nC1tdr0bBZio run", "--password [REDACTED] run"),
            (r"connect(password='Pd\'x\r\n\t\tC1tdr0bBZio", "connect(password=[REDACTED]"),
            ("password='v_secret\\', x\nhost='", "password=[REDACTED], x\nhost='"),
            ("password='v_secret\\', x\\\\\nhost='", "password=[REDACTED], x\\\\\nhost='"),
            ("password='Pd\\'x||C1tdr0bBZio\\\\\nhost: ok", "password=[REDACTED]\nhost: ok"),
            (r"""--password 'v_secret\'x "it's" fine""", """--password [REDACTED] "it's" fine"""),
            (r"""connect(password='Pd\'x&"C1""", """connect(password=[REDACTED]"C1"""),
            (r"""password='Pd\'||C1tdr0bBZio"x y""", "password=[REDACTED] y"),
            (r"password='Pd\'x&&C1tdr0bBZio\'x y", "password=[REDACTED] y"),
            (r"""password='v_secret\'x&host="db1" y""", """password=[REDACTED]&host="db1" y"""),
            (r"password='v_secret\'x\nhost: ok", r"password=[REDACTED]\nhost: ok"),
        ):
            for depth in range(1, 4):
                raw, out = text, want
                for _ in range(depth):
                    raw, out = (
                        json.dumps({"c": raw, "k": "the users', x"}),
                        json.dumps({"c": out, "k": "the users', x"}),
                    )
                for mode in ("sanitize", "fallback"):
                    patch = (
                        mock.patch.object(
                            bigquery_rest, "_import_sibling", return_value=None
                        )
                        if mode == "fallback"
                        else contextlib.nullcontext()
                    )
                    with self.subTest(mode=mode, depth=depth, case=text), patch:
                        once = bigquery_rest.redact_diagnostic(raw, max_chars=0)
                        self.assertEqual(once.replace("'[REDACTED]'", "[REDACTED]"), out)
        # Backslashes that the secret holds before another escaped apostrophe, or
        # where it was cut, and a shell operator in it before a quote.
        for raw, want in (
            (r"""--password 'Pd\'&&C1tdr0bBZio"x host='db1'""", "--password [REDACTED] host='db1'"),
            (r"password='Pd\'C1tdr0bBZio\\\' x", r"password=[REDACTED]\' x"),
            (r"password='Pd\'C1tdr0bBZio\\ x", "password=[REDACTED] x"),
            (r"password='Pd\'C1tdr0bBZio\ x", "password=[REDACTED] x"),
            (r"""password='Pd\'C1tdr0bBZio\\\" x""", r"""password=[REDACTED]\" x"""),
            ("connect(password='Pd\\')C1tdr0bBZio\\", "connect(password=[REDACTED]\\"),
        ):
            for depth in range(4):
                with self.subTest(depth=depth, case=raw), mock.patch.object(
                    bigquery_rest, "_import_sibling", return_value=None
                ):
                    self.assertEqual(
                        bigquery_rest.redact_diagnostic(raw, max_chars=0), want
                    )
                raw, want = json.dumps({"c": raw}), json.dumps({"c": want})

    def test_redact_diagnostic_without_sanitize_masks_keys_with_a_hyphen(self) -> None:
        """Without sanitize.py, `api-key` and `client-secret` are secret keys too, as
        flags, in headers, and in a URL. The words alone are none."""
        for raw, want in (
            ("--api-key=v_secret x", "--api-key=[REDACTED] x"),
            ('--client-secret="v_secret" x', '--client-secret="[REDACTED]" x'),
            ("--client-secret='v_secret 1' x", "--client-secret='[REDACTED]' x"),
            ("--x-api-key v_secret x", "--x-api-key [REDACTED] x"),
            ("x-api-key: v_secret host: db1", "x-api-key=[REDACTED] host: db1"),
            ("run?api-key=v_secret x", "run?api-key=[REDACTED] x"),
            ("the api-key was not found", "the api-key was not found"),
            ("use --api-key to set it", "use --api-key to set it"),
        ):
            for depth in range(4):
                with self.subTest(depth=depth, case=raw), mock.patch.object(
                    bigquery_rest, "_import_sibling", return_value=None
                ):
                    once = bigquery_rest.redact_diagnostic(raw, max_chars=0)
                    self.assertEqual(once, want)
                    self.assertEqual(bigquery_rest.redact_diagnostic(once, max_chars=0), once)
                raw, want = (json.dumps({"c": t, "k": 1}) for t in (raw, want))
        # sanitize.py keeps such a word in prose, and the diagnostics do too.
        raw = "Missing api-key: please set it"
        self.assertEqual(bigquery_rest.redact_diagnostic(raw, max_chars=0), raw)

    def test_redact_diagnostic_without_sanitize_masks_the_value_on_the_next_line(
        self,
    ) -> None:
        """Without sanitize.py, the text after a secret key that has no value on its
        line may be the secret or the next entry. When that entry has a secret key
        too, its value is masked in both cases, whatever it looks like, and the next
        field stays."""
        for value in (
            "v_secret",
            "user:v_secret",
            "abc=v_secret",
            "postgres://u:v_secret@h/d",
            "-v_secret",
            '"v_secret 1"',
            "'v_secret 1'",
            '"/v_secret"',
            '":v_secret:"',
            '"+v_secret',
        ):
            for gap in ("\n", "\r\n", "\n  ", " \n\t", " ", ""):
                for sep in (": ", "= ", "=", " = ", " =", " :", ":\n  "):
                    for key in ("db.password", "db_password", "db-token", "password"):
                        if not gap and key == "db_password":
                            # The word may be a value too.
                            continue
                        raw = f"auth_token:{gap}{key}{sep}{value}\nhost: db1"
                        with self.subTest(case=raw), mock.patch.object(
                            bigquery_rest, "_import_sibling", return_value=None
                        ):
                            once = bigquery_rest.redact_diagnostic(raw, max_chars=0)
                            self.assertRegex(
                                once,
                                r"""^auth_token(?:: ?password)?=(['"]?)\[REDACTED\]\1 host: db1$""",
                            )
                            self.assertEqual(
                                bigquery_rest.redact_diagnostic(once, max_chars=0), once
                            )

    def test_redact_diagnostic_without_sanitize_masks_strings_with_an_apostrophe(self) -> None:
        """An apostrophe in a string that a quoted value holds does not close the
        value. One in the string after a value does not make the value longer, and one
        in the value itself does not make it shorter."""
        red = "[REDACTED]"
        for text, want in (
            ("""credentials: 'password="it's v_1" otp="v_2"' y""", f"credentials={red} y"),
            ("""api_key='password="it's v_1"' host=db1""", f"api_key={red} host=db1"),
            (r"""5" api-key='token: "a\'b v_1"' y""", f'5" api-key={red} y'),
            ("""5" credentials: "password='5" v_1'" y""", f'5" credentials={red} y'),
            (r"""x="a" api_key='token="a\"b v_1" otp="it's v_2"' y""", f'x="a" api_key={red} y'),
            ("""password="v 'a'" user="it's" y""", f"""password="{red}" user="it's" y"""),
            ("""password="v 'a" user="it's"x y""", f"""password="{red}" user="it's"x y"""),
            ("""password="it's" user='b' note="it's" y""", f"""password="{red}" user='b' note="it's" y"""),
            ("""token="it's & api_key='x "'v_1' y""", f"token={red} y"),
            # A quote without a pair in the value takes in no field after it.
            ("""password="v_1 'a" user="it's" host="db1\"""", f"""password="{red}" user="it's" host="db1\""""),
            ("""password="v_1 'a" note="don't fail" y""", f"""password="{red}" note="don't fail" y"""),
            ("""password="v_1 token='a" user="it's" y""", f"""password="{red}" user="it's" y"""),
            ("""password="v_1 token='a", user="it's" y""", f"""password="{red}", user="it's" y"""),
            ("""password="v_1 token='a"&user="it's" y""", f"""password="{red}"&user="it's" y"""),
            ("""password="v_1 'a" "it's" host="db1\"""", f"""password="{red}" "it's" host="db1\""""),
            # That quote is an apostrophe when a word or another string is glued to it.
            ("""password="'a"it's v_secret_1" host="db1\"""", f"""password={red} host="db1\""""),
            ("""api_key="user='v_1"' otp='v_2'" host="db1\"""", f"""api_key={red} host="db1\""""),
        ):
            for raw, masked in ((text, want), (json.dumps({"c": text}), json.dumps({"c": want}))):
                with self.subTest(case=raw), mock.patch.object(
                    bigquery_rest, "_import_sibling", return_value=None
                ):
                    once = bigquery_rest.redact_diagnostic(raw, max_chars=0)
                    self.assertEqual(once, masked)
                    self.assertEqual(bigquery_rest.redact_diagnostic(once, max_chars=0), once)

    def test_redact_diagnostic_without_sanitize_reads_strings_around_a_value(self) -> None:
        """A value after an escaped backslash and a quote is not in the string that
        seems to be open at a deeper level, so the quote after the next key opens
        a value. So does the one after a key that is the whole value of another key,
        also when it may close the string around both."""
        for text, want in (
            ('echo "token=token="/v_secret x', 'echo "token=token=[REDACTED] x'),
            (r'x=\"cut token=\\"& password=\"&v_secret x', r'x=\"cut token=[REDACTED]'),
            (r'x=\"cut token=\\"password=\"&v_secret\" x', r'x=\"cut token=[REDACTED] x'),
        ):
            with self.subTest(case=text), mock.patch.object(
                bigquery_rest, "_import_sibling", return_value=None
            ):
                once = bigquery_rest.redact_diagnostic(text, max_chars=0)
                self.assertEqual(once, want)
                self.assertEqual(bigquery_rest.redact_diagnostic(once, max_chars=0), once)

    def test_redact_diagnostic_without_sanitize_masks_joined_words(self) -> None:
        """A shell joins a word to the quoted text before it, also to one in
        escaped quotes. The key of the next entry is no such word, nor is code."""
        red = "[REDACTED]"
        for text, want in (
            (r"api_key=\"v_secret_1\"v_secret_2 host='db1'", f"api_key={red} host='db1'"),
            (r"api_key=\"v_secret_1\"v_secret_2\' x", rf"api_key={red}\' x"),
            ("api_key='v_secret_1'v_secret_2 x", f"api_key={red} x"),
            ("""api_key='v_secret_1'"v_secret_2" x""", f"api_key={red} x"),
            (r"""api_key='v_secret_1'\''v_secret_2' x""", f"api_key={red} x"),
            ("""api_key='v_secret_1'"'"'v_secret_2' x""", f"api_key={red} x"),
            ("""--password 'v_secret_1'"v_secret_2" 'x'""", f"--password {red} 'x'"),
            ("api_key='v_secret_1'x&token:\nv_secret_2 x", f"api_key='{red}'&token={red} x"),
            ("api_key='v_secret_1'x&token: user:v_secret_2 x", f"api_key='{red}'&token={red} x"),
            ("api_key='v_secret_1'x&my_token:\nv_secret_2 x", f"api_key='{red}'&my_token={red} x"),
            ("--token v_secret_1\u00e9token= x", f"--token {red} x"),
            ("--token &my_token=\nv_secret_2 x", f"--token &my_token={red} x"),
            ("api_key='v_secret_1'x&user: v w", f"api_key={red} v w"),
            ("--token v_secret_1&db.password=\n'v_secret_2' x", f"--token {red}&db.password='{red}' x"),
            ("""api_key='v_secret_1' "x" y""", f"""api_key='{red}' "x" y"""),
            ('password=ab_token="v_secret_1"v_secret_2 x', f"password={red} x"),
            ("""api_key="v_secret_1"host='db1'""", f"""api_key="{red}"host='db1'"""),
            ("""api_key='v_secret_1'"host": "db1" x""", f"""api_key='{red}'"host": "db1" x"""),
            ("""api_key='v_secret_1''host': "db1" x""", f"""api_key='{red}''host': "db1" x"""),
            (r"""api_key='v_secret_1'\''host': 'db1' x""", rf"""api_key='{red}'\''host': 'db1' x"""),
            ("""api_key='v_secret_1''s--token "v_secret_2 w" x""", f"""api_key='{red}''s--token "{red}" x"""),
            ("""api_key='v_secret_1's--token "v_secret_2 w" x""", f"""api_key='{red}'s--token "{red}" x"""),
            ("""api_key='v_secret_1's--host "db1 w" x""", f"""api_key={red} "db1 w" x"""),
            ("password=ab_token= 5 rows", f"password={red} 5 rows"),
            (r"\'api_key=\'+\'keep1\'", r"\'api_key=\'+\'keep1\'"),
            (r'print("x_token=\"+\"keep1\")', r'print("x_token=\"+\"keep1\")'),
            ('print("x_token="+f("keep1"))', 'print("x_token="+f("keep1"))'),
            ('''password='v_secret_1'v_secret_2&a_password="v_secret_3\'''', f"password={red}"),
        ):
            with self.subTest(case=text), mock.patch.object(
                bigquery_rest, "_import_sibling", return_value=None
            ):
                once = bigquery_rest.redact_diagnostic(text, max_chars=0)
                self.assertEqual(once, want)
                self.assertEqual(bigquery_rest.redact_diagnostic(once, max_chars=0), once)

    def test_redact_diagnostic_without_sanitize_masks_deeply_nested_json(self) -> None:
        """Each JSON string that a text is in doubles the backslashes before its
        quotes. The secret is masked in up to six of them, also when it was cut, and
        code between two strings stays."""
        for quote in ('"', "'"):
            raw = f"api_key={quote}v_secret_1{quote} host=db1"
            for depth in range(7):
                if quote == "'":
                    escaped = "\\" * (2**depth - 1) + quote
                    raw = f"api_key={escaped}v_secret_1{escaped} host=db1"
                with self.subTest(quote=quote, depth=depth), mock.patch.object(
                    bigquery_rest, "_import_sibling", return_value=None
                ):
                    once = bigquery_rest.redact_diagnostic(raw, max_chars=0)
                    self.assertNotIn("v_secret", once)
                    self.assertIn("host=db1", once)
                    self.assertEqual(bigquery_rest.redact_diagnostic(once, max_chars=0), once)
                    if quote == '"':
                        for _ in range(depth):
                            once = json.loads(once)["c"]
                if quote == '"':
                    raw = json.dumps({"c": raw, "k": 1})
        for raw, want in (
            (r'{"c": "api_key=\"v_secret_1 v_secret_2"}', '{"c": "api_key=[REDACTED]"}'),
            ('f("x_token=" if a else "keep1")', None),
        ):
            for depth in range(6):
                with self.subTest(case=raw, depth=depth), mock.patch.object(
                    bigquery_rest, "_import_sibling", return_value=None
                ):
                    once = bigquery_rest.redact_diagnostic(raw, max_chars=0)
                    self.assertEqual(once, want or raw)
                    self.assertEqual(bigquery_rest.redact_diagnostic(once, max_chars=0), once)
                raw = json.dumps({"c": raw, "k": 1})
                want = want and json.dumps({"c": want, "k": 1})
        # Behind that many backslashes, the quotes go with the secret.
        raw, want = 'api_key="v_secret_1" host=db1', "api_key=[REDACTED] host=db1"
        for _ in range(4):
            raw, want = json.dumps(raw), json.dumps(want)
        with mock.patch.object(bigquery_rest, "_import_sibling", return_value=None):
            self.assertEqual(bigquery_rest.redact_diagnostic(raw, max_chars=0), want)

    def test_redact_diagnostic_without_sanitize_scales_with_apostrophes(self) -> None:
        """Without sanitize.py, the search for the closing quote of a secret
        reads each part of the text once: four times the text takes less than
        six times as long."""
        shapes = {
            "closed secrets": lambda n: json.dumps(r"connect(password='a\'&b=') " * n),
            "separators": lambda n: json.dumps(r"password='a\'b='" + ", '" * (6 * n) + "x"),
            "commas": lambda n: json.dumps(r"password='a\'b='" + "," * (9 * n)),
            "secrets and words": lambda n: json.dumps(r"password='a\' b, " * n),
            "escaped quotes": lambda n: json.dumps(r"password='a\' " + r"\' " * (6 * n) + "=')"),
            "double quotes": lambda n: json.dumps(r"password='a\'" + 'b", ' * (5 * n) + "c=')"),
            "keys that stay": lambda n: json.dumps(r"password='abc\'b)token: c " * n),
            "a long name": lambda n: json.dumps(r"password='a\'" + "b" * (9 * n) + ".token: c"),
            "line breaks": lambda n: json.dumps(r"password='a\'b" + r"\n" * (9 * n) + "cdef"),
            "line breaks without JSON": lambda n: r"password='a\'b" + r"\n" * (9 * n),
            "backslashes": lambda n: json.dumps(r"password='a\'b" + "\\" * (6 * n) + "=')"),
            "strings after a secret": lambda n: r"f(password='a\'b=', ' AND 1=1') " * n,
            "a line of strings": lambda n: r"password='a\'b='" + ", ' b'" * (3 * n) + ", 'c",
            "secrets that end in a flag": lambda n: r"f(password='a\' b --token ', x='c') " * n,
            "unquoted secrets that end in a key": lambda n: "password=!a_token= b=c " * n,
            "one secret of many values": lambda n: "password=" + "a_token = " * (2 * n) + "b",
            "values that end in a marker": lambda n: "&token=[REDACTED].x" * n,
            "quotes without a pair": lambda n: r"""password='a\'b=" c' """ * n,
            "secrets that start with a space": lambda n: "password=' ab cd' " * n,
            "keys in unquoted secrets": lambda n: r"password=a_token=\'b\' " * n,
            "keys before a backslash": lambda n: r"password=a_token=\\'b\\' " * n,
            "spaces after a key": lambda n: r"password=\'ab token=\' &token=" + " " * (9 * n),
            "numbers in quotes": lambda n: 'password=":740261:" ' * n,
            "pairs in one value": lambda n: "credentials: '" + 'password="a" ' * n,
            "keys after an apostrophe": lambda n: "'" + r"\\'secret= secret=" * n,
            "two keys before each quote": lambda n: '{"c": "' + r"x_token=x_token=\\'k=" * n,
            "joined words": lambda n: "password='ab'cd" + "'ab'cd" * (3 * n),
            "escaped quotes that close nothing": lambda n: r"password='a\' token=\"x' " * n,
            "escaped quotes before a line break": lambda n: r"password='a\' token=\"x' \n" * n,
            "quotes that open the next value": lambda n: "token: " + 'api_key: "' * (2 * n) + "password='password=\\'",
            "joined strings": lambda n: "password='ab'" + """"cd"'ab'\\''ef'""" * (2 * n),
            "keys glued to a secret": lambda n: """--password 'ab'"token": "cd" """ * n,
            "keys in the next string": lambda n: '5" ' + """token="ab"'c; password="d" """ * n,
            "keys after other fields": lambda n: """password="ab"'c="d" token="e"; ' """ * n,
            "open strings after a secret": lambda n: """password='ab'"c 'd' """ * n,
            "strings in a joined one": lambda n: "password='ab'\"" + "c='d' " * (4 * n) + '"',
            "line breaks in a joined string": lambda n: "password='ab'\"c:" + "\\n " * (8 * n) + '"',
            "escaped quotes in joined strings": lambda n: "5' password=\"ab\"" + "'\\'" * (8 * n) + "'",
            "strings that hold a key": lambda n: "'password=' x --token ' " * n,
            "values that a quote starts": lambda n: """password="'a" token='"b' """ * n,
            "values that end in a quote": lambda n: """password="a '" """ * n,
            "keys without a value": lambda n: "token:\ndb.password =\n" * n,
        }

        # Windows counts CPU time in steps of 1/64 s, longer than most calls take, so
        # calls are timed for four of them there.
        least = 0.06 if os.name == "nt" else 0.02

        def cost(text: str) -> float:
            """Returns the CPU time of one call, timed from the start of a step."""
            before = start = time.process_time()
            while start == before:
                start = time.process_time()
            calls = 0
            while calls == 0 or (spent := time.process_time() - start) < least:
                bigquery_rest.redact_diagnostic(text, max_chars=0)
                calls += 1
            return spent / calls

        with mock.patch.object(bigquery_rest, "_import_sibling", return_value=None):
            for name, shape in shapes.items():
                with self.subTest(shape=name):
                    texts = [shape(n) for n in (600, 2400)]
                    # Other work on the host can slow a call down, so a miss is
                    # timed again.
                    for _ in range(3):
                        small, large = (cost(text) for text in texts)
                        if large < 6 * small + 0.004:
                            break
                    self.assertLess(large, 6 * small + 0.004)

    def test_redact_diagnostic_masks_the_secret_after_one_that_ends_in_a_key(
        self,
    ) -> None:
        """The quote after `token=` closes the secret it is in when another
        secret key comes before the next quote, with or without sanitize.py."""
        for mode in ("sanitize", "fallback"):
            for quote, other in (('"', "'"), ("'", '"')):
                for value in (
                    ":v_secret_2",
                    ",v_secret_2",
                    ";v_secret_2",
                    "}v_secret_2",
                    "&v_secret_2",
                    f"{other}v_secret_2{other}",
                ):
                    for key in ("token", "DB_PASSWORD", "db:password"):
                        raw = f"password={quote}v_secret_1 token={quote}&{key}={quote}{value}{quote}"
                        for depth in range(3):
                            self._check_masked(raw, depth, mode)
                            raw = json.dumps({"c": raw, "k": 1})

    def test_redact_diagnostic_keeps_an_entry_after_an_escaped_break(self) -> None:
        """A masked entry on the next line and the line after it are kept, on
        a second pass too, with or without sanitize.py."""
        for key in ("db:password", "DB_PASSWORD", "password"):
            text = f"token='v_secret_1'\n{key}='v_secret_2'\nERROR: connection refused"
            for raw in (text, json.dumps({"c": text})):
                for mode in ("sanitize", "fallback"):
                    out = [raw]
                    for _ in range(2):
                        if mode == "sanitize":
                            out.append(bigquery_rest.redact_diagnostic(out[-1], max_chars=0))
                            continue
                        with mock.patch.object(
                            bigquery_rest, "_import_sibling", return_value=None
                        ):
                            out.append(bigquery_rest.redact_diagnostic(out[-1], max_chars=0))
                    with self.subTest(case=raw, mode=mode):
                        self.assertNotIn("v_secret", out[1])
                        self.assertEqual(out[1].count("[REDACTED]"), 2)
                        self.assertIn(f"{key}=", out[1])
                        self.assertIn("ERROR: connection refused", out[1])
                        self.assertEqual(out[2], out[1])

    def test_redact_diagnostic_reads_nested_breaks_once(self) -> None:
        """A long run of nested line breaks in a secret value is searched for
        the next entry once, which keeps the pass linear."""
        text = json.dumps(json.dumps({"c": "password=v_secret_1" + "\n" * 4000 + "v_secret_2"}))
        check = bigquery_rest._diag_break_end
        with mock.patch.object(
            bigquery_rest, "_import_sibling", return_value=None
        ), mock.patch.object(bigquery_rest, "_diag_break_end", wraps=check) as spy:
            once = bigquery_rest.redact_diagnostic(text, max_chars=0)
        self.assertEqual(json.loads(json.loads(once)), {"c": "password=[REDACTED]"})
        self.assertLess(spy.call_count, 50)

    def test_redact_diagnostic_masks_long_values_of_split_first_column_keys(
        self,
    ) -> None:
        """A first-column secret key that ANSI or NUL characters split, at
        the start of the text or of a line, has its one-word value masked
        however long the value is, with or without sanitize.py. The column
        after the tab stays."""
        for size in (1010, 5000):
            sec = ("s0_secret_" + "a9B8c7D6" * 700)[:size]
            for raw in (
                f"client_\x1b[31msecret: {sec}\tother: ok",
                f"pass\x00word: {sec}\tother: ok",
                f"host: ok\nclient_\x1b[31msecret: {sec}\tother: ok",
                f"host: ok\\nclient_\x1b[31msecret: {sec}\tother: ok",
            ):
                with mock.patch.object(
                    bigquery_rest, "_import_sibling", return_value=None
                ):
                    fallback = self._diag_outputs(raw)
                for mode, outs in (
                    ("fallback", fallback),
                    ("sanitize", self._diag_outputs(raw)),
                ):
                    for out in outs:
                        with self.subTest(mode=mode, size=size, case=raw[:32]):
                            self.assertNotIn("s0_secret_", out)
                            self.assertNotIn("a9B8c7D6a9B8c7D6", out)
                            self.assertIn("other: ok", out)

    def test_redact_diagnostic_ends_shell_escaped_single_quotes_in_json(
        self,
    ) -> None:
        """A secret value that opens with a shell-escaped single quote in a
        JSON string (`token=\\'v`) is masked, with or without sanitize.py,
        up to its matching quote or, when it has none, up to the double
        quote that closes the JSON string. A double quote that the string
        escapes is part of the value, and so is one escaped in plain text
        when the value opens with no backslash. In plain text, an even run
        of backslashes before the opening quote is escaped backslashes, and
        the value runs up to its closing quote. The text after the value
        stays, JSON stays valid at every level, and a second pass changes
        nothing. Without sanitize.py, a value that its own quote closes
        keeps both quotes around the marker."""
        dumps = json.dumps
        red = "[REDACTED]"
        bs3 = "\\" * 3
        closed = r"token=\'my_secret_999\' host=db1"
        closed3 = f"token={bs3}'my_secret_999\" tail{bs3}' host=db1"
        plain = "echo password='my \\\"x\\\" secret_999'"
        raw_sq = "password=\\\\'secret_999 value' rest"
        cases = (
            # (raw text, output with sanitize.py, output without it)
            (
                dumps({"cmd": r"token=\'my_secret_999", "keep": "ok"}),
                dumps({"cmd": f"token={red}", "keep": "ok"}),
                dumps({"cmd": f"token={red}", "keep": "ok"}),
            ),
            (
                dumps({"cmd": closed, "keep": "ok"}),
                dumps({"cmd": f"token={red} host=db1", "keep": "ok"}),
                dumps({"cmd": f"token=\\'{red}\\' host=db1", "keep": "ok"}),
            ),
            (
                dumps({"cmd": "token=\\'my_secret_999\\", "keep": "ok"}),
                dumps({"cmd": f"token={red}", "keep": "ok"}),
                dumps({"cmd": f"token={red}", "keep": "ok"}),
            ),
            (
                dumps({"o": dumps({"cmd": r"token=\'my_secret_999"})}),
                dumps({"o": dumps({"cmd": f"token={red}"})}),
                dumps({"o": dumps({"cmd": f"token={red}"})}),
            ),
            (
                dumps({"o": dumps({"cmd": closed})}),
                dumps({"o": dumps({"cmd": f"token={red} host=db1"})}),
                dumps({"o": dumps({"cmd": f"token=\\'{red}\\' host=db1"})}),
            ),
            (
                dumps({"cmd": 'token=\\\'my_secret_999" tail x', "k": 1}),
                dumps({"cmd": f"token={red}", "k": 1}),
                dumps({"cmd": f"token={red}", "k": 1}),
            ),
            (
                dumps({"cmd": f"token={bs3}'my_secret_999\" tail x", "k": 1}),
                dumps({"cmd": f"token={red}", "k": 1}),
                dumps({"cmd": f"token={red}", "k": 1}),
            ),
            (
                dumps({"cmd": closed3}),
                dumps({"cmd": f"token={red} host=db1"}),
                dumps({"cmd": f"token={bs3}'{red}{bs3}' host=db1"}),
            ),
            (
                dumps({"cmd": plain + " x"}),
                dumps({"cmd": f"echo password={red} x"}),
                dumps({"cmd": f"echo password='{red}' x"}),
            ),
            (plain, f"echo password={red}", f"echo password='{red}'"),
            (raw_sq, f"password={red}' rest", f"password={red}' rest"),
            (
                "echo password=\\\\'secret_999' && ls",
                f"echo password={red}' && ls",
                f"echo password={red}' && ls",
            ),
            (
                "token=\\\\'secret_999 v\\\\' tail",
                f"token={red} tail",
                f"token=\\\\'{red}\\\\' tail",
            ),
            (
                dumps({"cmd": raw_sq, "k": 1}),
                dumps({"cmd": f"password={red}' rest", "k": 1}),
                dumps({"cmd": f"password={red}' rest", "k": 1}),
            ),
        )
        for raw, want_sanitize, want_fallback in cases:
            for want in (want_sanitize, want_fallback):
                self.assertNotIn("secret_999", want)
                if want.startswith("{"):
                    outer = json.loads(want)
                    if "o" in outer:
                        json.loads(outer["o"])
            with mock.patch.object(
                bigquery_rest, "_import_sibling", return_value=None
            ):
                with self.subTest(mode="fallback", case=raw):
                    want = want_fallback
                    self.assertEqual(
                        self._diag_outputs(raw), (want, want, want)
                    )
                    self.assertEqual(
                        bigquery_rest.redact_diagnostic(want, max_chars=0), want
                    )
            with self.subTest(mode="sanitize", case=raw):
                want = want_sanitize
                self.assertEqual(self._diag_outputs(raw), (want, want, want))
                self.assertEqual(
                    bigquery_rest.redact_diagnostic(want, max_chars=0), want
                )

    def test_redact_diagnostic_keeps_text_glued_to_closed_values(self) -> None:
        """A closed secret in plain quotes keeps them, with the marker
        inside, when text other than whitespace, `,`, `;`, a closing
        bracket, a quote, or an escaped quote is glued to its closing quote.
        So the glued text stays, with or without sanitize.py, and a second
        pass changes nothing."""
        red = "[REDACTED]"
        tok = "HMAC dG9rZW4xMjM="
        kept = (
            f'password="{tok}"&next=1',
            f'<auth password="{tok}">body</auth>',
            f'password="{tok}"| next',
            f'password="{tok}"#frag',
            f'password="{tok}".next',
            f'password="{tok}".',
            f"token='{tok}'&x=1",
            f'GET /a?api_key="{tok}"&x=1',
            f'password="{tok}"\\x',
            json.dumps({"cmd": f"access_token='{tok}'&next=1\nhost=\"db1\""}),
        )
        for raw in kept:
            want = raw.replace(tok, red)
            with mock.patch.object(
                bigquery_rest, "_import_sibling", return_value=None
            ):
                with self.subTest(mode="fallback", case=raw):
                    self.assertEqual(
                        self._diag_outputs(raw), (want, want, want)
                    )
                    self.assertEqual(
                        bigquery_rest.redact_diagnostic(want, max_chars=0), want
                    )
            with self.subTest(mode="sanitize", case=raw):
                self.assertEqual(self._diag_outputs(raw), (want, want, want))
                self.assertEqual(
                    bigquery_rest.redact_diagnostic(want, max_chars=0), want
                )

    def _assert_json_kept(self, raw: str, want: str) -> None:
        """Checks that each string of `raw` that holds a JSON object still
        holds one in `want`, at every level."""
        try:
            raw_obj = json.loads(raw)
        except ValueError:
            return
        pairs = [(raw_obj, json.loads(want))]
        while pairs:
            before, after = pairs.pop()
            if isinstance(before, dict):
                self.assertIsInstance(after, dict)
                self.assertEqual(set(before), set(after))
                pairs.extend((before[key], after[key]) for key in before)
            elif isinstance(before, str) and before.startswith("{"):
                try:
                    inner = json.loads(before)
                except ValueError:
                    continue
                pairs.append((inner, json.loads(after)))

    def _assert_diag_cases(
        self,
        cases: list[tuple[str, str, str]],
        secrets: tuple[str, ...],
    ) -> None:
        """Checks each `(raw, output with sanitize.py, output without it)`
        case on redact_diagnostic and both format_api_error forms, that a
        second pass changes nothing, and that each wanted text holds no
        secret and keeps JSON valid at every level."""
        for raw, want_sanitize, want_fallback in cases:
            for want in (want_sanitize, want_fallback):
                for secret in secrets:
                    self.assertNotIn(secret, want)
                self._assert_json_kept(raw, want)
            with mock.patch.object(
                bigquery_rest, "_import_sibling", return_value=None
            ):
                with self.subTest(mode="fallback", case=raw):
                    want = want_fallback
                    self.assertEqual(
                        self._diag_outputs(raw), (want, want, want)
                    )
                    self.assertEqual(
                        bigquery_rest.redact_diagnostic(want, max_chars=0), want
                    )
            with self.subTest(mode="sanitize", case=raw):
                want = want_sanitize
                self.assertEqual(self._diag_outputs(raw), (want, want, want))
                self.assertEqual(
                    bigquery_rest.redact_diagnostic(want, max_chars=0), want
                )

    def test_redact_diagnostic_keeps_shell_escaped_quotes_before_glued_text(
        self,
    ) -> None:
        """A closed secret value in shell-escaped single quotes
        (`key=\\'v\\'` in a JSON string, at any JSON level, or
        `key=\\\\'v\\\\'` in plain text) keeps its quotes, with the marker
        inside, when text is glued to its closing quote, with or without
        sanitize.py. So that text stays, and a second pass changes nothing.
        Before whitespace, `,`, `;`, a closing bracket, or a quote,
        sanitize.py masks the value whole as before."""
        red = "[REDACTED]"
        dumps = json.dumps
        deep = dumps({"cmd": r"api_key=\'my_secret_999\'&o=1", "k": 1})
        kept = (
            dumps({"cmd": r"token=\'my_secret_999\'&other=1", "keep": "ok"}),
            dumps({"cmd": r"<auth password=\'my_secret_999\'>body</auth>"}),
            dumps({"cmd": "token=\\'my_secret_999\\'&next=1\nhost=\"db1\""}),
            dumps({"cmd": "token=\\'my_secret_999\\'\nnext=1"}),
            dumps({"cmd": r"password=\'my_secret_999\'| next"}),
            dumps({"cmd": r"run --password=\'my_secret_999\'&next=1"}),
            dumps({"cmd": r"token=\\'my_secret_999\\'&other=1", "k": 1}),
            dumps({"o": dumps({"cmd": r"token=\'my_secret_999\'&o=1"})}),
            dumps({"p": dumps({"o": deep})}),
            r"token=\\'my_secret_999\\'&other=1",
        )
        cases = []
        for raw in kept:
            want = raw.replace("my_secret_999", red)
            cases.append((raw, want, want))
        cases += [
            (
                dumps({"cmd": r"token=\'my_secret_999\',x=1"}),
                dumps({"cmd": f"token={red},x=1"}),
                dumps({"cmd": f"token=\\'{red}\\',x=1"}),
            ),
            (
                r"token=\\'my_secret_999\\';x=1",
                f"token={red};x=1",
                f"token=\\\\'{red}\\\\';x=1",
            ),
        ]
        self._assert_diag_cases(cases, ("my_secret_999",))

    def test_redact_diagnostic_ends_shell_escaped_value_at_the_next_entry(
        self,
    ) -> None:
        """A secret value in shell-escaped single quotes with no closing
        quote of its own ends before the next `key=` entry whose value
        opens with the same quote (`password=\\'abc token=\\'v\\'` in a
        JSON string), with or without sanitize.py, so that quote opens the
        next value and does not close this one. The text after the values
        stays, and a second pass changes nothing. Without sanitize.py, a
        first value shorter than four characters stays, as any value that
        short does."""
        red = "[REDACTED]"
        dumps = json.dumps
        two = r"password=\'abcd_pw token=\'my_secret_999\'"
        both = f"password={red} token={red}"
        kept = f"password={red} token=\\'{red}\\'"
        cases = [
            (
                dumps({"cmd": two, "keep": "ok"}),
                dumps({"cmd": both, "keep": "ok"}),
                dumps({"cmd": kept, "keep": "ok"}),
            ),
            (
                dumps({"cmd": r"password=\'abc token=\'my_secret_999\'"}),
                dumps({"cmd": both}),
                dumps({"cmd": f"password=\\'abc token=\\'{red}\\'"}),
            ),
            (
                dumps({"cmd": r"password=\'abcd_pw&token=\'my_secret_999\'&x"}),
                dumps({"cmd": f"password={red}&token=\\'{red}\\'&x"}),
                dumps({"cmd": f"password={red}&token=\\'{red}\\'&x"}),
            ),
            (
                dumps({"o": dumps({"cmd": two, "keep": "ok"})}),
                dumps({"o": dumps({"cmd": both, "keep": "ok"})}),
                dumps({"o": dumps({"cmd": kept, "keep": "ok"})}),
            ),
            (
                r"password=\\'abcd_pw token=\\'my_secret_999\\' rest",
                f"{both} rest",
                f"password={red} token=\\\\'{red}\\\\' rest",
            ),
        ]
        self._assert_diag_cases(cases, ("my_secret_999", "abcd_pw"))

    def test_redact_diagnostic_masks_a_quoted_value_that_starts_with_punctuation(
        self,
    ) -> None:
        """A quoted secret may start with punctuation, alone or after a secret
        in shell-escaped single quotes with no closing quote, with or without
        sanitize.py. A quote that closes a JSON string before a comma or a
        bracket still closes it."""
        for start in ":,;}]":
            for raw in (
                f'msg="x password="{start}v_secret_2" end"',
                f'password="{start}v_secret_2"',
                f'password=\\"{start}v_secret_2\\"',
                rf"""msg="token=\\'v_secret_1 password="{start}v_secret_2" end" """,
                rf"""x="\"token=\\\\'v_secret_1 password=\"{start}v_secret_2\" tail" """,
            ):
                for mode in ("sanitize", "fallback"):
                    patch = (
                        mock.patch.object(
                            bigquery_rest, "_import_sibling", return_value=None
                        )
                        if mode == "fallback"
                        else contextlib.nullcontext()
                    )
                    with self.subTest(mode=mode, case=raw), patch:
                        for once in self._diag_outputs(raw):
                            self.assertNotIn("v_secret", once)
        text = r"token=\'v_secret_1 password="
        for doc in (
            {"c": text, "k": 1},
            {"k": 1, "c": [text, True, "x"]},
            {"k": 1, "o": [{"c": [text]}], "d": None, "e": "x"},
        ):
            raw = json.dumps(doc)
            with self.subTest(case=raw), mock.patch.object(
                bigquery_rest, "_import_sibling", return_value=None
            ):
                once = bigquery_rest.redact_diagnostic(raw, max_chars=0)
                self.assertNotIn("v_secret", once)
                self.assertEqual(json.loads(once)["k"], 1)
                self.assertEqual(
                    bigquery_rest.redact_diagnostic(once, max_chars=0), once
                )

    def test_redact_diagnostic_masks_a_value_that_an_outer_quote_opens(
        self,
    ) -> None:
        """A secret value in shell-escaped single quotes with no closing
        quote, in a double-quoted string: when the double quote that would
        end it opens the value of the next entry instead, the value ends
        before that entry and the next value is masked too, with or without
        sanitize.py."""
        for sep in ("=", ": "):
            for raw in (
                rf"""msg="token{sep}\\'v_secret_1 api_key="v_secret_2" end""",
                rf"""msg="token{sep}\\'v_secret_1 api_key="$v_secret_2" end""",
                rf"""x="\"token{sep}\\\\'v_secret_1 api_key=\"v_secret_2\" tail" """,
            ):
                for mode in ("sanitize", "fallback"):
                    patch = (
                        mock.patch.object(
                            bigquery_rest, "_import_sibling", return_value=None
                        )
                        if mode == "fallback"
                        else contextlib.nullcontext()
                    )
                    with self.subTest(mode=mode, case=raw), patch:
                        for once in self._diag_outputs(raw):
                            self.assertNotIn("v_secret", once)
                            self.assertRegex(once, r"token\W+\[REDACTED\]")

    def test_redact_diagnostic_masks_colon_mapped_shell_escaped_values(
        self,
    ) -> None:
        """A secret value after `key:` that opens with a shell-escaped
        single quote (`token: \\'v` in a JSON string, at any JSON level, or
        `token: \\\\'v` in plain text) is masked with or without
        sanitize.py, up to its own closing quote or, with none, up to the
        end of the string around it. sanitize.py keeps the key and both
        quotes; without it, `key=` takes the place of `key:`, as for any
        such value. The text after it stays, JSON stays valid at every
        level, and a second pass changes nothing."""
        red = "[REDACTED]"
        dumps = json.dumps
        opened = r"token: \'my_secret_999"
        closed = r"token: \'my_secret_999\' host: db1"
        masked = f"token: \\'{red}\\' host: db1"
        fallback = f"token=\\'{red}\\' host: db1"
        cases = [
            (
                dumps({"msg": opened, "keep": "ok"}),
                dumps({"msg": f"token: \\'{red}", "keep": "ok"}),
                dumps({"msg": f"token={red}", "keep": "ok"}),
            ),
            (
                dumps({"msg": closed, "keep": "ok"}),
                dumps({"msg": masked, "keep": "ok"}),
                dumps({"msg": fallback, "keep": "ok"}),
            ),
            (
                dumps({"o": dumps({"msg": opened, "keep": "ok"})}),
                dumps({"o": dumps({"msg": f"token: \\'{red}", "keep": "ok"})}),
                dumps({"o": dumps({"msg": f"token={red}", "keep": "ok"})}),
            ),
            (
                dumps({"o": dumps({"msg": closed, "keep": "ok"})}),
                dumps({"o": dumps({"msg": masked, "keep": "ok"})}),
                dumps({"o": dumps({"msg": fallback, "keep": "ok"})}),
            ),
            (
                r"token: \\'my_secret_999\\' host: db1",
                f"token: \\\\'{red}\\\\' host: db1",
                f"token=\\\\'{red}\\\\' host: db1",
            ),
            (
                dumps({"msg": r"token: \\'my_secret_999", "keep": "ok"}),
                dumps({"msg": f"token: \\\\'{red}", "keep": "ok"}),
                dumps({"msg": f"token={red}", "keep": "ok"}),
            ),
        ]
        self._assert_diag_cases(cases, ("my_secret_999",))

    def test_redact_diagnostic_ends_shell_escaped_value_at_open_strings(
        self,
    ) -> None:
        """A double quote ends a secret value in shell-escaped single quotes
        only when it closes a string that is open around the value, with
        or without sanitize.py. In plain text, or after a string that is
        closed again, the value runs past it up to its closing quote, so
        text in double quotes inside the value stays masked, even when the
        text before that quote is short. In a JSON string, at any level,
        in escaped JSON with no quote around it, or in double quotes in
        plain text, the quote that closes that string still ends the
        value. The same holds for a value in plain single quotes. A raw
        line break closes every string, a quote that closes a string
        closes the strings inside it too, and backslashes in escaped pairs
        before a quote leave it a plain quote. The text after the value
        stays, JSON stays valid at every level, and a second pass changes
        nothing."""
        red = "[REDACTED]"
        dumps = json.dumps
        sq = "password=\\\\'abcd \"my_secret_999\" value' rest"
        short = "password=\\\\'a \"my_secret_999\" value' rest"
        want = f"password={red}' rest"
        cases = [
            (sq, want, want),
            (short, want, want),
            ('say "hi" then ' + sq, 'say "hi" then ' + want, None),
            (dumps({"cmd": sq, "k": 1}), dumps({"cmd": want, "k": 1}), None),
            (dumps({"cmd": short}), dumps({"cmd": want}), None),
            (
                dumps({"o": dumps({"cmd": sq, "keep": "ok"})}),
                dumps({"o": dumps({"cmd": want, "keep": "ok"})}),
                None,
            ),
        ]
        opened = r"token=\'my_secret_999"
        snippet = dumps(dumps({"cmd": opened, "keep": "ok"}))[1:-1]
        deep_want = dumps({"cmd": f"token={red}", "k": 1})
        cases += [
            (
                "echo \"token=\\\\'my_secret_999 x\" rest",
                f'echo "token={red}" rest',
                None,
            ),
            (
                "Error: " + snippet,
                "Error: " + snippet.replace(r"\\\\'my_secret_999", red),
                None,
            ),
            (
                dumps({"cmd": r"token=\\'my_secret_999", "keep": "ok"}),
                dumps({"cmd": f"token={red}", "keep": "ok"}),
                None,
            ),
            (
                dumps({"o": dumps({"cmd": r"token=\\'my_secret_999"})}),
                dumps({"o": dumps({"cmd": f"token={red}"})}),
                None,
            ),
            (
                dumps({"p": dumps({"o": dumps({"cmd": opened, "k": 1})})}),
                dumps({"p": dumps({"o": deep_want})}),
                None,
            ),
            (
                "echo password='abcd \"my_secret_999\" value' rest",
                f"echo password={red} rest",
                f"echo password='{red}' rest",
            ),
        ]
        plain = "password='abcd \"my_secret_999\" value' rest"
        inner = 'abcd "my_secret_999" value'
        cmd = f"echo password=\\\\'{inner}\\\\' rest"
        path = r'dir C:\\"tmp '
        four = r"password=\\\\'abcd \"my_secret_999\" value\\\\' rest"
        cases += [
            ('say "hi\n' + sq, f"say \"hi password={red}' rest", None),
            (
                'say "hi\r\n' + plain,
                f'say "hi password={red} rest',
                f"say \"hi password='{red}' rest",
            ),
            (
                dumps({"o": '{"p": "cut', "cmd": cmd}),
                dumps({"o": '{"p": "cut', "cmd": f"echo password={red} rest"}),
                dumps({"o": '{"p": "cut', "cmd": cmd.replace(inner, red)}),
            ),
            (
                path + four,
                path + f"password={red} rest",
                path + four.replace(r'abcd \"my_secret_999\" value', red),
            ),
        ]
        self._assert_diag_cases(
            [(raw, san, san if fb is None else fb) for raw, san, fb in cases],
            ("my_secret_999",),
        )

    def test_redact_diagnostic_issue265_r2_parity_and_list_flags(self) -> None:
        """Standalone fallback and sanitize parity for clipped bundles, list flags, and empty quotes."""
        bundles = (
            """credentials: 'password="don't print BLUEBIRD" otp="1234""",
            """credentials: 'password="don't print BLUEBIRD" otp="1234"'""",
            "credentials:\n'password=\"don't print BLUEBIRD\" otp=\"1234",
            "credentials: 'password=\"don't print BLUEBIRD\"\notp=\"1234",
        )
        for raw in bundles:
            san_err = bigquery_rest.format_api_error(403, raw)
            self.assertNotIn("BLUEBIRD", san_err)
            self.assertNotIn("1234", san_err)
            with mock.patch.object(bigquery_rest, "_import_sibling", return_value=None):
                fb_err = bigquery_rest.format_api_error(403, raw)
                self.assertNotIn("BLUEBIRD", fb_err)
                self.assertNotIn("1234", fb_err)
                fb_diag = bigquery_rest.redact_diagnostic(raw, 0)
                self.assertNotIn("BLUEBIRD", fb_diag)
                self.assertNotIn("1234", fb_diag)
                self.assertEqual(bigquery_rest.redact_diagnostic(fb_diag, 0), fb_diag)

        cases = [
            (
                """tr -d ':"' f; password='val1_secret", "val2_secret", "z_tail' host=db1""",
                """tr -d ':"' f; password=[REDACTED] host=db1""",
                """tr -d ':"' f; password='[REDACTED]' host=db1""",
            ),
            (
                """tr -d ':"' f; password='val1_secret", "val2_secret' host=db1""",
                """tr -d ':"' f; password=[REDACTED] host=db1""",
                """tr -d ':"' f; password='[REDACTED]' host=db1""",
            ),
            (
                """grep "token=" f; password=''"val1_secret" host=db1""",
                """grep "token=[REDACTED]; password=[REDACTED] host=db1""",
                """grep "token=" f; password=[REDACTED] host=db1""",
            ),
            (
                """grep "token=" f; password=""val1_secret host=db1""",
                """grep "token=[REDACTED]; password=[REDACTED] host=db1""",
                """grep "token=" f; password=[REDACTED] host=db1""",
            ),
            (
                """password=' & --password=''"val1_secret" host=db1""",
                """password=[REDACTED] host=db1""",
                None,
            ),
            (
                '{"cmd": "token=\\" & api_key=\\"v1\' password=\\"\\"\'val1_secret\' host=db1", "k": 1}',
                '{"cmd": "token=[REDACTED] host=db1", "k": 1}',
                None,
            ),
            (
                """IFS='=' password=''val1_secret host=db1""",
                """IFS='=' password=[REDACTED] host=db1""",
                None,
            ),
            (
                "Command '['mysql', '--password', 'val1_secret', '--host', 'db1']' returned 1.",
                "Command '['mysql', '--password', '[REDACTED]', '--host', 'db1']' returned 1.",
                None,
            ),
            (
                """--password="val1_secret"tail&&echo keep_ok""",
                """--password=[REDACTED]&&echo keep_ok""",
                None,
            ),
            (
                '''Command '['mysql', '--password="val1_secret"', '']' returned 1.''',
                '''Command '['mysql', '--password=[REDACTED]', '']' returned 1.''',
                '''Command '['mysql', '--password="[REDACTED]"', '']' returned 1.''',
            ),
        ]
        self._assert_diag_cases(
            [(raw, san, san if fb is None else fb) for raw, san, fb in cases],
            ("val1_secret",),
        )


class InvalidDestinationNameTests(unittest.TestCase):
    """How the project, dataset, table, and location checks show an invalid value."""

    _CHECKS = (
        "validate_gcp_project", "validate_dataset_id", "validate_table_id", "validate_location",
    )

    def _error(self, check: str, value: str) -> str:
        with self.assertRaises(ValueError) as ctx:
            getattr(bigquery_rest, check)(value)
        return str(ctx.exception)

    def test_a_secret_is_hidden_whatever_splits_it(self) -> None:
        secret = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        splits = (
            "", "\x00", "\x07", "\t", "\n", "\r\n", "\x1b", "\x1b[31m", "\x1b]0;x\x07",
            "\x1b\u200b[31m", "\x7f", "\x85", "\xa0", "\xad", "\u034f", "\u200b", "\u200b\x07",
            "\u2028", "\u202e", "\u2060", "\u3164", "\ue000", "\ufe0f", "\ufeff", "\ud800",
            "\U000e0041", " ", "\u00e9",
        )
        for check in self._CHECKS:
            for split in splits:
                for value in (f"ghp_{split}{secret}!", f"x! ghp_{secret[:9]}{split}{secret[9:]}"):
                    with self.subTest(check=check, split=ascii(split), value=ascii(value)):
                        message = self._error(check, value)
                        self.assertIn("'[REDACTED]'", message)
                        for part in (secret[:9], secret[-9:]):
                            self.assertNotIn(part, message)

    def test_a_secret_is_hidden_whatever_separates_it_from_the_text_before(self) -> None:
        """Leaving a separator out would glue the secret to that text and hide its start."""
        separators = (
            " ", "\t", "\n", "\r\n", "\x0b", "\x0c", "\x1c", "\x85", "\xa0", "\u2003", "\u2028",
            "\u2029", "\x00", "\x07", "\x1b", "\x1b[31m", "\x1b]0;x\x07", "\x7f", "\xad", "\u034f",
            "\u200b", "\u202e", "\u3164", "\ue000", "\ufeff", "\ud800",
        )
        token = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        # Looks like a secret only after the word that says so.
        opaque = "zq81LmN0pQrS7tUvWx52"
        for check in self._CHECKS:
            for sep in separators:
                for value, secret in (
                    (f"rpt{sep}ghp_{token}", token),
                    (f"{sep}rpt{sep}ghp_{token}{sep}!", token),
                    (f"Bearer{sep}{opaque}", opaque),
                    (f"--api-key{sep}{opaque}", opaque),
                    (f"-----BEGIN{sep}PRIVATE KEY-----{sep}{opaque}", opaque),
                ):
                    with self.subTest(check=check, value=ascii(value)):
                        message = self._error(check, value)
                        self.assertIn("'[REDACTED]'", message)
                        for part in (secret[:8], secret[-8:]):
                            self.assertNotIn(part, message)
        # One character separates the secret and another one splits it.
        for sep in separators:
            for split in ("\t", "\n", "\x07", "\x1b[31m", "\xa0", "\u034f", "\u200b", "\u2028"):
                value = f"rpt{sep}ghp_{token[:9]}{split}{token[9:]}"
                with self.subTest(value=ascii(value)):
                    message = self._error("validate_dataset_id", value)
                    self.assertIn("'[REDACTED]'", message)
                    for part in (token[:9], token[-9:]):
                        self.assertNotIn(part, message)

    def test_a_value_too_long_to_check_is_not_shown(self) -> None:
        for check in self._CHECKS:
            with self.subTest(check=check), mock.patch.object(
                bigquery_rest, "redact_diagnostic", side_effect=AssertionError
            ):
                self.assertIn("'[REDACTED]'", self._error(check, "a b" * 30_000))

    def test_characters_that_cannot_be_shown_are_left_out_and_said_to_be(self) -> None:
        note = "(without characters that cannot be shown)"
        for check in self._CHECKS:
            for hidden in ("\x07", "\n", "\x1b[31m", "\u200b", "\u2028", "\ufeff"):
                with self.subTest(check=check, hidden=ascii(hidden)):
                    message = self._error(check, f"na{hidden}me")
                    self.assertIn(f"'name' {note}", message)
                    self.assertTrue(message.isprintable(), ascii(message))
                    self.assertNotIn("\\", message)
            with self.subTest(check=check):
                message = self._error(check, "donn\u00e9es !")
                self.assertIn("'donn\u00e9es !'", message)
                self.assertNotIn(note, message)

    def test_a_long_value_is_cut_to_80_characters(self) -> None:
        for check in self._CHECKS:
            with self.subTest(check=check):
                message = self._error(check, "a b" * 2000)
                shown = message.split("'")[1]
                self.assertEqual((len(shown), shown[-3:]), (80, "..."))
                self.assertLess(len(message), 400)

    def test_location_names(self) -> None:
        for value in ("US", "EU", "us-central1", "northamerica-northeast1"):
            with self.subTest(value=value):
                self.assertEqual(bigquery_rest.validate_location(value), value)
        for bad in (None, "", 7, "U", "-us", "us-", "us--central1", "US;id", "US\n", "\u0660\u0661"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                bigquery_rest.validate_location(bad)


class SpoolSecurityAndLockTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.spool_root = Path(self.tmp.name) / "spool"
        self.cfg = FakeConfig(spool_dir=str(self.spool_root))

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_dot_tilde_spool_drain_and_credential_paths_are_in_the_cwd(self) -> None:
        """./~ spool, drain, and credential paths name ~ in the current directory.

        pathlib drops a leading ./, which would leave a ~ path: a spool or drain
        dir in the home directory, or a credentials file that is never found.
        """
        import contextlib  # noqa: PLC0415

        root = Path(os.path.realpath(self.tmp.name))
        home = root / "home"
        cwd = root / "dot_tilde_cwd"
        for holder in (home, cwd / "~"):
            holder.mkdir(parents=True)
            (holder / "adc.json").write_text("{}", encoding="utf-8")
        (cwd / "adc.json").write_text("{}", encoding="utf-8")
        env = {"HOME": str(home), "USERPROFILE": str(home)}
        real_import = bigquery_rest.importlib.import_module
        real_sibling = spool._import_sibling

        def _no_config_import(name: str, *args: Any, **kwargs: Any) -> Any:
            if name == "config" or name.endswith(".config"):
                raise ImportError("no config")
            return real_import(name, *args, **kwargs)

        def _no_config_sibling(name: str) -> Any:
            return None if name == "config" else real_sibling(name)

        old_cwd = os.getcwd()
        os.chdir(cwd)
        try:
            here = os.getcwd()
            for hide_config in (False, True):
                with contextlib.ExitStack() as stack:
                    label = "no config" if hide_config else "config"
                    stack.enter_context(self.subTest(config=label))
                    stack.enter_context(mock.patch.dict(os.environ, env, clear=True))
                    if hide_config:
                        stack.enter_context(
                            mock.patch.object(
                                spool, "_import_sibling", side_effect=_no_config_sibling
                            )
                        )
                        stack.enter_context(
                            mock.patch.object(
                                bigquery_rest.importlib,
                                "import_module",
                                side_effect=_no_config_import,
                            )
                        )
                    self.assertEqual(
                        spool._spool_root(FakeConfig(spool_dir="./~/spool")),
                        Path(here, "~", "spool"),
                    )
                    adc_env = {**env, "GOOGLE_APPLICATION_CREDENTIALS": "./~/adc.json"}
                    self.assertEqual(
                        bigquery_rest._find_adc_path(adc_env), Path(here, "~", "adc.json")
                    )
                    # A ".." is kept for the system to resolve.
                    up_env = {**env, "GOOGLE_APPLICATION_CREDENTIALS": "./~/../adc.json"}
                    self.assertEqual(
                        bigquery_rest._find_adc_path(up_env), Path(here, "~", "..", "adc.json")
                    )
                    if os.name == "posix":
                        # ~missing does not exist, so this names no file, though
                        # adc.json is here. (Windows drops name\.. before a lookup.)
                        gone = {**env, "GOOGLE_APPLICATION_CREDENTIALS": "./~missing/../adc.json"}
                        self.assertIsNone(bigquery_rest._find_adc_path(gone))
                    self.assertEqual(
                        drainer._expand_path_with_env(
                            "./~/dest", env, config_mod=None if hide_config else config
                        ),
                        Path(here, "~", "dest"),
                    )
        finally:
            os.chdir(old_cwd)

    def test_0700_permissions_and_symlink_rejection(self) -> None:
        written = spool.enqueue_rows(self.cfg, [make_sample_row("evt-sec-1")])
        self.assertEqual(len(written), 1)
        dest = spool.destination_dir(self.cfg)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.lstat(dest).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(written[0]).st_mode), 0o600)

        # Symlink spool root and envelope file must be rejected!
        with self.subTest("symlinks"):
            if not hasattr(os, "symlink"):
                self.skipTest("symlinks unavailable")
            real_target = Path(self.tmp.name) / "real_target"
            real_target.mkdir()
            sym_spool = Path(self.tmp.name) / "sym_spool"
            try:
                os.symlink(real_target, sym_spool)
            except OSError as exc:
                if os.name != "nt" or getattr(exc, "winerror", None) != 1314:
                    raise
                self.skipTest(f"symlink privilege unavailable: {exc}")
            bad_cfg = FakeConfig(spool_dir=str(sym_spool))
            with self.assertRaises(spool.SpoolSecurityError):
                spool.enqueue_rows(bad_cfg, [make_sample_row("evt-sym")])

            # Symlink envelope file must be rejected on read!
            sym_file = dest / "evil.json"
            try:
                os.symlink(written[0], sym_file)
            except OSError as exc:
                if os.name != "nt" or getattr(exc, "winerror", None) != 1314:
                    raise
                self.skipTest(f"symlink privilege unavailable: {exc}")
            with self.assertRaises(spool.SpoolSecurityError):
                spool.read_envelope(sym_file)

    def test_dry_run_isolates_spool_and_never_spawns_drainer(self) -> None:
        dry_cfg = FakeConfig(spool_dir=str(self.spool_root), dry_run=True)
        written = spool.enqueue_rows(dry_cfg, [make_sample_row("evt-dry-1")])
        self.assertEqual(len(written), 1)
        self.assertIn("/dry-run/", written[0].as_posix())
        env = spool.read_envelope(written[0])
        self.assertTrue(env.get("dry_run"))
        self.assertFalse(drainer.ensure_drainer(dry_cfg))

    def test_concurrent_atomic_enqueue_and_single_instance_flock(self) -> None:
        errors: list[Exception] = []

        def _worker(idx: int) -> None:
            try:
                spool.enqueue_rows(self.cfg, [make_sample_row(f"evt-conc-{idx}")])
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)
        self.assertEqual(errors, [])

        dest = spool.destination_dir(self.cfg)
        pending = spool.list_pending_files(dest)
        self.assertEqual(len(pending), 10)

        # Hold exclusive lock and prove a second acquire returns False immediately.
        if drainer.fcntl is not None:
            with drainer.acquire_dest_lock(dest, wait_s=0.0) as first_ok:
                self.assertTrue(first_ok)
                with drainer.acquire_dest_lock(dest, wait_s=0.0) as second_ok:
                    self.assertFalse(second_ok)
                self.assertFalse(drainer.ensure_drainer(self.cfg))

    def test_symlink_dead_letter_and_queue_dirs_rejected_without_touching_outside_files(
        self,
    ) -> None:
        if os.name != "posix":
            self.skipTest("POSIX symlink semantics")

        tmp_root = Path(self.tmp.name)
        outside = tmp_root / "outside_victim_dir"
        outside.mkdir(mode=0o700)
        victim = outside / "victim.json"
        victim.write_text(
            json.dumps({
                "version": 1,
                "destination": {
                    "gcp_project": "proj-sec",
                    "dataset": "agent_analytics",
                    "table": "agent_events",
                },
                "rows": [make_sample_row("evt-outside-victim")],
            }),
            encoding="utf-8",
        )

        # (a) Symlinked dead-letter directory -> outside/: replay_dead_letters and
        # list_dead_letter_files must fail closed and NEVER read or delete victim.
        dest = tmp_root / "dest_symlink_dl"
        dest.mkdir(mode=0o700)
        os.symlink(outside, dest / "dead-letter")
        with self.assertRaises(spool.SpoolSecurityError):
            spool.list_dead_letter_files(dest)
        with self.assertRaises(spool.SpoolSecurityError):
            spool.replay_dead_letters(dest)
        self.assertTrue(victim.exists())
        self.assertEqual(spool.list_pending_files(dest), [])

        # (b) Symlinked queue directory -> outside/: open_dir_entries and
        # list_pending_files must fail closed with SpoolSecurityError.
        symlink_queue = tmp_root / "symlink_queue_dir"
        os.symlink(outside, symlink_queue)
        with self.assertRaises(spool.SpoolSecurityError):
            with spool.open_dir_entries(symlink_queue) as it:
                list(it)
        with self.assertRaises(spool.SpoolSecurityError):
            spool.list_pending_files(symlink_queue)
        self.assertTrue(victim.exists())

        # (c) Real dead-letter directory replays cleanly in both dir_fd mode and
        # path-fallback mode (_SCANDIR_SUPPORTS_FD=False).
        for use_fd in (True, False):
            dest_ok = tmp_root / f"dest_replay_ok_{use_fd}"
            dl_ok = spool.dead_letter_dir(dest_ok)
            dl_ok.mkdir(parents=True, mode=0o700)
            (dl_ok / "001-dl.json").write_text(
                json.dumps({
                    "version": 1,
                    "destination": {
                        "project": "proj-sec",
                        "dataset": "agent_analytics",
                        "table": "agent_events",
                    },
                    "rows": [make_sample_row(f"evt-dl-{use_fd}")],
                }),
                encoding="utf-8",
            )
            with mock.patch.object(
                spool,
                "_SCANDIR_SUPPORTS_FD",
                use_fd and spool._SCANDIR_SUPPORTS_FD,
            ):
                rep = spool.replay_dead_letters(dest_ok)
            self.assertEqual(rep["replayed_files"], 1)
            self.assertEqual(rep["replayed_rows"], 1)
            self.assertEqual(spool.list_dead_letter_files(dest_ok), [])
            self.assertEqual(len(spool.list_pending_files(dest_ok)), 1)

    def test_multibatch_enqueue_enospc_on_second_fsync_publishes_zero_partial_batches(
        self,
    ) -> None:
        if os.name != "posix":
            self.skipTest("POSIX file fsync semantics")

        rows = [make_sample_row(f"evt-mb-{i}") for i in range(201)]
        dest = spool.destination_dir(self.cfg)
        real_fsync = spool.os.fsync
        reg_fsyncs = [0]

        def _enospc_on_second_reg(fd: int) -> None:
            if stat.S_ISREG(os.fstat(fd).st_mode):
                reg_fsyncs[0] += 1
                if reg_fsyncs[0] == 2:
                    raise OSError(errno.ENOSPC, "No space left on device")
            real_fsync(fd)

        with mock.patch.object(spool.os, "fsync", side_effect=_enospc_on_second_reg):
            with self.assertRaises(OSError):
                spool.enqueue_rows(self.cfg, rows)
        self.assertEqual(reg_fsyncs[0], 2)
        self.assertEqual(spool.list_pending_files(dest), [])
        self.assertEqual([p for p in dest.iterdir() if p.name.endswith(".tmp")], [])

        written = spool.enqueue_rows(self.cfg, rows)
        self.assertEqual(len(written), 2)
        total_rows = sum(len(spool.read_envelope(p)["rows"]) for p in spool.list_pending_files(dest))
        self.assertEqual(total_rows, 201)

    def test_enqueue_marks_events_a_later_file_of_the_same_import_supersedes(self) -> None:
        self.cfg.batch_size = 2
        rows = [make_sample_row(f"evt-{name}") for name in ("b", "a", "a", "a", "b", "c")]

        def _marks(paths: list[Path]) -> list[Any]:
            return [spool.read_envelope(p).get("superseded_event_ids") for p in paths]

        # Files: [b, a], [a, a], [b, c]. The last file an event is in has no
        # mark for it, also when it holds the event more than once.
        self.assertEqual(
            _marks(spool.enqueue_rows(self.cfg, rows, transcript_import=True)),
            [["evt-a", "evt-b"], None, None],
        )
        # Each import is looked at on its own, and only an import is.
        self.assertEqual(
            _marks(spool.enqueue_rows(self.cfg, rows[:2], transcript_import=True)), [None]
        )
        self.assertEqual(_marks(spool.enqueue_rows(self.cfg, rows)), [None, None, None])

    def test_list_pending_entries_metadata_safe_after_dir_fd_closes(self) -> None:
        for use_fd in (True, False):
            dest = Path(self.tmp.name) / f"dest_entries_post_close_{use_fd}"
            dest.mkdir(mode=0o700)
            f = dest / "001-pending.json"
            f.write_text('{"version":1,"rows":[]}', encoding="utf-8")

            with mock.patch.object(
                spool,
                "_SCANDIR_SUPPORTS_FD",
                use_fd and spool._SCANDIR_SUPPORTS_FD,
            ):
                entries = spool.list_pending_entries(dest)
            self.assertEqual(len(entries), 1)
            entry = entries[0]
            self.assertEqual(entry.name, "001-pending.json")
            self.assertEqual(Path(entry.path), f)
            # Calling stat/is_file/is_symlink/is_dir/inode after open_dir_entries
            # has closed dir_fd must work cleanly instead of raising EBADF.
            st = entry.stat(follow_symlinks=False)
            self.assertTrue(stat.S_ISREG(st.st_mode))
            expected_ino = (
                os.lstat(entry.path).st_ino
                if os.name == "nt" and not isinstance(entry, spool._ScopedDirEntry)
                else st.st_ino
            )
            self.assertEqual(entry.inode(), expected_ino)
            self.assertTrue(entry.is_file(follow_symlinks=False))
            self.assertFalse(entry.is_symlink())
            self.assertFalse(entry.is_dir(follow_symlinks=False))

            # Only the fd-backed _ScopedDirEntry wrapper falls back to live
            # path stat after dir_fd closes; native path-based os.DirEntry
            # caches d_type on non-fd platforms.
            if isinstance(entry, spool._ScopedDirEntry):
                f.unlink()
                self.assertFalse(entry.is_file(follow_symlinks=False))
                self.assertFalse(entry.is_symlink())
                self.assertFalse(entry.is_dir(follow_symlinks=False))

    def test_enqueue_rows_refreshes_zero_inode_direntry_via_lstat(self) -> None:
        import contextlib  # noqa: PLC0415

        rows = [make_sample_row(f"evt-win-ino-{i}") for i in range(3)]
        cfg_small = FakeConfig(spool_dir=str(self.spool_root), batch_size=1)
        first_paths = spool.enqueue_rows(cfg_small, rows, batch_id="bid-win-ino")
        self.assertEqual(len(first_paths), 3)

        real_open_entries = spool.open_dir_entries

        class _ZeroInoDirEntry:
            def __init__(self, inner: Any) -> None:
                self._inner = inner
                self.name = inner.name
                self.path = inner.path

            def is_symlink(self) -> bool:
                return self._inner.is_symlink()

            def stat(self, *, follow_symlinks: bool = True) -> os.stat_result:
                st = self._inner.stat(follow_symlinks=follow_symlinks)
                vals = list(st)
                vals[stat.ST_INO] = 0
                vals[stat.ST_DEV] = 0
                return os.stat_result(vals)

        @contextlib.contextmanager
        def _zero_ino_entries(dest_dir: Path):
            with real_open_entries(dest_dir) as it:
                yield (_ZeroInoDirEntry(e) for e in it)

        cfg_large = FakeConfig(spool_dir=str(self.spool_root), batch_size=10)
        with mock.patch.object(spool, "open_dir_entries", side_effect=_zero_ino_entries):
            second_paths = spool.enqueue_rows(cfg_large, rows, batch_id="bid-win-ino")
        self.assertEqual(len(second_paths), 1)
        self.assertTrue(first_paths[0].exists())
        self.assertFalse(first_paths[1].exists())
        self.assertFalse(first_paths[2].exists())

    def test_deterministic_batch_id_retry_ignores_batch_count_and_cleans_stale_higher_indices(
        self,
    ) -> None:
        dest = spool.destination_dir(self.cfg)
        rows = [make_sample_row(f"evt-det-{i}") for i in range(3)]

        # Unrelated batch_id file in dest must never be touched by cleanup.
        other_written = spool.enqueue_rows(
            self.cfg, [make_sample_row("evt-other-bid")], batch_id="bid-other-99"
        )
        self.assertEqual(len(other_written), 1)

        # First publish splits 3 rows across 3 batch files (batch_size=1).
        cfg_small = FakeConfig(spool_dir=str(self.spool_root), batch_size=1)
        first_paths = spool.enqueue_rows(cfg_small, rows, batch_id="bid-stable-1")
        self.assertEqual(len(first_paths), 3)
        first_b000_name = first_paths[0].name
        self.assertEqual(len(spool.list_pending_files(dest)), 4)

        # Place a filename containing a non-ASCII Unicode digit ('\u00b2', where
        # str.isdigit() is True but int() raises ValueError) to ensure stale
        # cleanup skips non-ASCII indices cleanly without crashing.
        unicode_decoy = dest / f"bid-stable-1-b\u00b2-{'a' * 16}.json"
        unicode_decoy.write_text('{"version":1,"rows":[]}\n', encoding="utf-8")

        # Retrying the same batch_id with a larger batch_size (1 batch) reuses
        # the exact b000 filename and deletes stale b001/b002 files cleanly.
        cfg_large = FakeConfig(spool_dir=str(self.spool_root), batch_size=10)
        second_paths = spool.enqueue_rows(cfg_large, rows, batch_id="bid-stable-1")
        self.assertEqual(len(second_paths), 1)
        self.assertEqual(second_paths[0].name, first_b000_name)
        self.assertFalse(first_paths[1].exists())
        self.assertFalse(first_paths[2].exists())
        self.assertTrue(other_written[0].exists())
        self.assertTrue(unicode_decoy.exists())
        unicode_decoy.unlink()

        pending = spool.list_pending_files(dest)
        self.assertEqual(len(pending), 2)
        all_ids = [
            str(r.get("event_id") or "")
            for p in pending
            for r in spool.read_envelope(p).get("rows", [])
        ]
        self.assertEqual(
            sorted(all_ids),
            ["evt-det-0", "evt-det-1", "evt-det-2", "evt-other-bid"],
        )

    def test_legacy_digest_upgrade_retry_cleans_duplicates_and_rechecks_inode(
        self,
    ) -> None:
        """Upgrade-crossing retries remove legacy sha256(batch_id:idx:total)
        files for both same-index and higher-index siblings without touching
        unrelated colliding-prefix batches or files replaced before unlink."""
        import hashlib  # noqa: PLC0415

        dest = spool.destination_dir(self.cfg)
        dest.mkdir(parents=True, exist_ok=True)
        bid = "bid:legacy/upgrade-1"
        clean_bid = "bidlegacyupgrade-1"
        rows = [
            make_sample_row("evt-leg-0"),
            make_sample_row("evt-leg-1"),
            make_sample_row("evt-leg-2"),
        ]
        # Seed legacy-format files written by an older version with total=3.
        legacy_files: list[Path] = []
        for idx, row in enumerate(rows):
            old_dig = hashlib.sha256(
                f"{bid}:{idx}:3".encode("utf-8")
            ).hexdigest()[:16]
            lpath = dest / f"{clean_bid}-b{idx:03d}-{old_dig}.json"
            lpath.write_text(
                json.dumps({
                    "version": 1,
                    "destination": {"project": "p", "dataset": "d", "table": "t"},
                    "rows": [row],
                }),
                encoding="utf-8",
            )
            legacy_files.append(lpath)

        # Unrelated batch_id whose sanitized clean_bid collides must stay untouched.
        other_bid = "bid:legacy_upgrade-1"
        other_clean = "".join(
            ch for ch in other_bid if ch.isalnum() or ch in ("-", "_")
        )[:48]
        self.assertNotEqual(other_bid, bid)
        # Force an exact clean_bid collision using punctuation stripped by sanitizer.
        colliding_bid = "bid!legacy/upgrade-1"
        colliding_dig = hashlib.sha256(
            f"{colliding_bid}:0:1".encode("utf-8")
        ).hexdigest()[:16]
        colliding_file = dest / f"{clean_bid}-b000-{colliding_dig}.json"
        colliding_file.write_text(
            json.dumps({
                "version": 1,
                "destination": {"project": "p", "dataset": "d", "table": "t"},
                "rows": [make_sample_row("evt-colliding-unrelated")],
            }),
            encoding="utf-8",
        )

        # Retry under new version with batch_size=200 (writes 1 new b000 file).
        published = spool.enqueue_rows(self.cfg, rows, batch_id=bid)
        self.assertEqual(len(published), 1)
        for lp in legacy_files:
            self.assertFalse(lp.exists(), f"Legacy file left behind: {lp.name}")
        self.assertTrue(published[0].exists())
        self.assertTrue(colliding_file.exists())

        # Inode recheck guard: if a stale sibling is replaced with a fresh inode
        # between directory scan and unlink, the new file must NOT be unlinked.
        if os.name == "posix":
            stale_dig = hashlib.sha256(f"{bid}:5".encode("utf-8")).hexdigest()[:16]
            stale_path = dest / f"{clean_bid}-b005-{stale_dig}.json"
            stale_path.write_text('{"rows":[]}', encoding="utf-8")
            real_lstat = os.lstat
            swapped = [False]

            def _swap_before_recheck(path: Any, *args: Any, **kwargs: Any) -> Any:
                if (
                    not swapped[0]
                    and str(path) == str(stale_path)
                ):
                    swapped[0] = True
                    replacement = dest / ".swap_new_inode.tmp"
                    replacement.write_text('{"rows":[{"event_id":"keep"}]}', encoding="utf-8")
                    os.replace(replacement, stale_path)
                return real_lstat(path, *args, **kwargs)

            with mock.patch.object(spool.os, "lstat", side_effect=_swap_before_recheck):
                spool.enqueue_rows(self.cfg, rows, batch_id=bid)
            self.assertTrue(swapped[0])
            self.assertTrue(
                stale_path.exists(),
                "Inode-swapped file should not have been unlinked",
            )
            stale_path.unlink()
        del other_clean

    def test_legacy_digest_cleanup_handles_old_total_above_4096_with_bounded_probes(
        self,
    ) -> None:
        """Legacy upgrade-crossing sibling cleanup removes files whose
        old_total > 4096 (including partially drained high-index batches and
        when an unrelated colliding-prefix file has a larger index) without
        unbounded scanning."""
        import hashlib  # noqa: PLC0415

        dest = spool.destination_dir(self.cfg)
        dest.mkdir(parents=True, exist_ok=True)
        bid = "bid:legacy/large-5000"
        clean_bid = "bidlegacylarge-5000"
        rows = [make_sample_row("evt-large-0"), make_sample_row("evt-large-1")]

        # 1. Legacy batch with old_total=5000 (>4096) where b000 and b4990
        #    survive (trailing siblings 4991..4999 already drained), plus an
        #    unrelated colliding-prefix file at a huge index b999999.
        old_total = 5000
        legacy_high: list[Path] = []
        for idx in (0, 4990):
            dig = hashlib.sha256(
                f"{bid}:{idx}:{old_total}".encode("utf-8")
            ).hexdigest()[:16]
            lpath = dest / f"{clean_bid}-b{idx:03d}-{dig}.json"
            lpath.write_text(
                json.dumps({
                    "version": 1,
                    "destination": {"project": "p", "dataset": "d", "table": "t"},
                    "rows": [make_sample_row(f"evt-old-{idx}")],
                }),
                encoding="utf-8",
            )
            legacy_high.append(lpath)

        unrelated_bid = "bid!legacy/large-5000"
        unrelated_dig = hashlib.sha256(
            f"{unrelated_bid}:999999:1000000".encode("utf-8")
        ).hexdigest()[:16]
        unrelated_file = dest / f"{clean_bid}-b999999-{unrelated_dig}.json"
        unrelated_file.write_text(
            json.dumps({
                "version": 1,
                "destination": {"project": "p", "dataset": "d", "table": "t"},
                "rows": [make_sample_row("evt-unrelated-huge")],
            }),
            encoding="utf-8",
        )

        published = spool.enqueue_rows(self.cfg, rows, batch_id=bid)
        self.assertEqual(len(published), 1)
        for lp in legacy_high:
            self.assertFalse(lp.exists(), f"Legacy >4096 file left behind: {lp.name}")
        self.assertTrue(published[0].exists())
        self.assertTrue(
            unrelated_file.exists(),
            "Unrelated colliding-prefix file must remain untouched",
        )

    def test_legacy_digest_cleanup_handles_mid_batch_survivors_and_high_index_decoys(
        self,
    ) -> None:
        """Contiguous extended probing resolves old_total=5000 when survivors
        sit >63 below old_total (e.g. idx 2500 or 4935), and running the
        default-range pass first prevents high-index decoy floods from starving
        low-index legacy cleanup."""
        import hashlib  # noqa: PLC0415

        dest = spool.destination_dir(self.cfg)
        dest.mkdir(parents=True, exist_ok=True)

        # 1. old_total=5000 with survivors > 63 below old_total: (0, 2500) and (0, 4935).
        for label, survivor_indices in (
            ("mid_2500", (0, 2500)),
            ("gap65_4935", (0, 4935)),
        ):
            with self.subTest(survivors=label):
                bid = f"bid:legacy/{label}"
                clean_bid = f"bidlegacy{label}"
                old_total = 5000
                legacy_files: list[Path] = []
                for idx in survivor_indices:
                    dig = hashlib.sha256(
                        f"{bid}:{idx}:{old_total}".encode("utf-8")
                    ).hexdigest()[:16]
                    lpath = dest / f"{clean_bid}-b{idx:03d}-{dig}.json"
                    lpath.write_text(
                        json.dumps({
                            "version": 1,
                            "destination": {"project": "p", "dataset": "d", "table": "t"},
                            "rows": [make_sample_row(f"evt-{label}-{idx}")],
                        }),
                        encoding="utf-8",
                    )
                    legacy_files.append(lpath)

                published = spool.enqueue_rows(
                    self.cfg, [make_sample_row(f"evt-new-{label}")], batch_id=bid
                )
                self.assertEqual(len(published), 1)
                for lp in legacy_files:
                    self.assertFalse(
                        lp.exists(),
                        f"Legacy survivor {lp.name} left behind for {label}",
                    )
                self.assertTrue(published[0].exists())

        # 2. High-index decoy flood (160 non-matching files b10000..b10159,
        #    which would exceed the 8192-probe cap if probed first at 64 each)
        #    must NOT starve default-range cleanup of a low-index legacy file.
        with self.subTest(case="high_index_decoys_do_not_starve_low_index"):
            bid = "bid:legacy/decoyflood"
            clean_bid = "bidlegacydecoyflood"
            old_total = 10
            low_dig = hashlib.sha256(
                f"{bid}:0:{old_total}".encode("utf-8")
            ).hexdigest()[:16]
            low_legacy = dest / f"{clean_bid}-b000-{low_dig}.json"
            low_legacy.write_text(
                json.dumps({
                    "version": 1,
                    "destination": {"project": "p", "dataset": "d", "table": "t"},
                    "rows": [make_sample_row("evt-low-legacy")],
                }),
                encoding="utf-8",
            )
            decoy_files: list[Path] = []
            for d_idx in range(10000, 10160):
                d_dig = hashlib.sha256(
                    f"other!batch:{d_idx}:999999".encode("utf-8")
                ).hexdigest()[:16]
                dpath = dest / f"{clean_bid}-b{d_idx:03d}-{d_dig}.json"
                dpath.write_text('{"version":1,"rows":[]}', encoding="utf-8")
                decoy_files.append(dpath)

            published = spool.enqueue_rows(
                self.cfg, [make_sample_row("evt-new-decoy")], batch_id=bid
            )
            self.assertEqual(len(published), 1)
            self.assertFalse(
                low_legacy.exists(),
                "Low-index legacy file was starved by high-index decoys",
            )
            self.assertTrue(all(dp.exists() for dp in decoy_files))

        # 3. Pass 3 top-3-by-index round-robin sharing: cleans survivors with
        #    1 or 2 higher-index decoys (including near-index decoy b9950 above
        #    survivor b9900 at old_total=12000, {0, 4935} + {50000, 99999}, and
        #    {0, 4500} + {9000, 12000}).
        for label, survivors, old_total, decoy_idxs in (
            ("single_high_decoy_99999", (0, 2500), 5000, (99999,)),
            ("near_decoy_9950_survivor_9900", (0, 100, 9900), 12000, (9950,)),
            ("high_4935_two_spread_decoys", (0, 4935), 5000, (50000, 99999)),
            ("high_4500_two_spread_decoys", (0, 4500), 7000, (9000, 12000)),
        ):
            with self.subTest(pass3_decoy_case=label):
                bid = f"bid:legacy/{label}"
                clean_bid = f"bidlegacy{label}"
                legacy_mid: list[Path] = []
                for idx in survivors:
                    dig = hashlib.sha256(
                        f"{bid}:{idx}:{old_total}".encode("utf-8")
                    ).hexdigest()[:16]
                    lpath = dest / f"{clean_bid}-b{idx:03d}-{dig}.json"
                    lpath.write_text(
                        json.dumps({
                            "version": 1,
                            "destination": {"project": "p", "dataset": "d", "table": "t"},
                            "rows": [make_sample_row(f"evt-p3-{label}-{idx}")],
                        }),
                        encoding="utf-8",
                    )
                    legacy_mid.append(lpath)
                high_decoys: list[Path] = []
                for d_idx in decoy_idxs:
                    decoy_dig = hashlib.sha256(
                        f"other!batch:{d_idx}:1000000".encode("utf-8")
                    ).hexdigest()[:16]
                    hpath = dest / f"{clean_bid}-b{d_idx:03d}-{decoy_dig}.json"
                    hpath.write_text('{"version":1,"rows":[]}', encoding="utf-8")
                    high_decoys.append(hpath)

                published = spool.enqueue_rows(
                    self.cfg, [make_sample_row(f"evt-new-{label}")], batch_id=bid
                )
                self.assertEqual(len(published), 1)
                for lp in legacy_mid:
                    self.assertFalse(
                        lp.exists(),
                        f"Legacy survivor {lp.name} starved under {label}",
                    )
                self.assertTrue(all(hp.exists() for hp in high_decoys))

        # 3b. Bounded O(1) 3-slot cap: >= 3 higher-index decoys above all
        #     survivors exceed Pass 3's 3-slot cap without unbounded probing
        #     (strictly <= 8192 legacy probes) and leave unrelated decoys intact.
        with self.subTest(case="three_high_decoys_respect_o1_3slot_bound"):
            bid = "bid:legacy/threehighbound"
            clean_bid = "bidlegacythreehighbound"
            old_total = 5000
            for idx in (0, 2500):
                dig = hashlib.sha256(
                    f"{bid}:{idx}:{old_total}".encode("utf-8")
                ).hexdigest()[:16]
                (dest / f"{clean_bid}-b{idx:03d}-{dig}.json").write_text(
                    '{"version":1,"rows":[]}', encoding="utf-8"
                )
            bound_decoys: list[Path] = []
            for d_idx in (99997, 99998, 99999):
                d_dig = hashlib.sha256(
                    f"other!batch:{d_idx}:1000000".encode("utf-8")
                ).hexdigest()[:16]
                dp = dest / f"{clean_bid}-b{d_idx:03d}-{d_dig}.json"
                dp.write_text('{"version":1,"rows":[]}', encoding="utf-8")
                bound_decoys.append(dp)
            orig_sha256 = hashlib.sha256
            legacy_probes = [0]

            def _count_legacy_probes(data: bytes = b"") -> Any:
                if isinstance(data, (bytes, bytearray)) and data.count(b":") >= 3:
                    legacy_probes[0] += 1
                return orig_sha256(data)

            with mock.patch.object(spool.hashlib, "sha256", side_effect=_count_legacy_probes):
                published = spool.enqueue_rows(
                    self.cfg, [make_sample_row("evt-new-3bound")], batch_id=bid
                )
            self.assertEqual(len(published), 1)
            self.assertLessEqual(legacy_probes[0], 8192)
            self.assertTrue(all(dp.exists() for dp in bound_decoys))

        # 4. Pass 3 interleaved max_seen_idx window reach: a lone low-index
        #    survivor (idx=0) with old_total=10000 paired with a near-top
        #    decoy/sibling (idx=9950) must resolve via Pass 3's interleaved
        #    [max_seen_idx + 1, max_seen_idx + 64] window (active for <= 3
        #    candidates) well under the 8192-probe cap.
        with self.subTest(
            case="pass3_interleaved_max_seen_idx_window_idx0_total10000_decoy9950"
        ):
            bid = "bid:legacy/maxseen10k"
            clean_bid = "bidlegacymaxseen10k"
            old_total = 10000
            surv_dig = hashlib.sha256(
                f"{bid}:0:{old_total}".encode("utf-8")
            ).hexdigest()[:16]
            surv_0 = dest / f"{clean_bid}-b000-{surv_dig}.json"
            surv_0.write_text(
                json.dumps({
                    "version": 1,
                    "destination": {"project": "p", "dataset": "d", "table": "t"},
                    "rows": [make_sample_row("evt-maxseen-0")],
                }),
                encoding="utf-8",
            )
            decoy_dig = hashlib.sha256(
                b"other!batch:9950:999999"
            ).hexdigest()[:16]
            decoy_9950 = dest / f"{clean_bid}-b9950-{decoy_dig}.json"
            decoy_9950.write_text('{"version":1,"rows":[]}', encoding="utf-8")

            published = spool.enqueue_rows(
                self.cfg, [make_sample_row("evt-new-maxseen")], batch_id=bid
            )
            self.assertEqual(len(published), 1)
            self.assertFalse(
                surv_0.exists(),
                "Lone idx=0 survivor with old_total=10000 and decoy=9950 was missed",
            )
            self.assertTrue(decoy_9950.exists())

        # 4b. Pass-3 max_seen_idx window gating (> 3 candidates): larger
        #     legacy batches (including {0..6, 2500} with/without decoy 99999
        #     and {0..11, 2500} at old_total=5000, D=64) must not burn Pass-3
        #     probe budget on per-candidate max_seen_idx windows, while small
        #     sets ({0, 9950}, {0, 9900} + decoy 9950, {0, 4935}) still
        #     resolve cleanly.
        for label, surv_idxs, decoy_idxs, old_total in (
            ("pass3_budget_b0_6_2500_t5000", list(range(7)) + [2500], [], 5000),
            (
                "pass3_budget_b0_6_2500_decoy99999_t5000",
                list(range(7)) + [2500],
                [99999],
                5000,
            ),
            ("pass3_budget_b0_11_2500_t5000", list(range(12)) + [2500], [], 5000),
            ("small_batch_b0_9950_t10000", [0, 9950], [], 10000),
            ("small_batch_b0_9900_decoy9950_t10000", [0, 9900], [9950], 10000),
            ("small_batch_b0_4935_t5000", [0, 4935], [], 5000),
        ):
            with self.subTest(case=label):
                bid = f"bid:legacy/{label}"
                clean_bid = f"bidlegacy{label}"
                surv_paths: list[Path] = []
                for idx in surv_idxs:
                    dig = hashlib.sha256(
                        f"{bid}:{idx}:{old_total}".encode("utf-8")
                    ).hexdigest()[:16]
                    sp = dest / f"{clean_bid}-b{idx:03d}-{dig}.json"
                    sp.write_text('{"version":1,"rows":[]}', encoding="utf-8")
                    surv_paths.append(sp)
                decoy_paths: list[Path] = []
                for d_idx in decoy_idxs:
                    d_dig = hashlib.sha256(
                        f"other!batch:{d_idx}:999999".encode("utf-8")
                    ).hexdigest()[:16]
                    dp = dest / f"{clean_bid}-b{d_idx:03d}-{d_dig}.json"
                    dp.write_text('{"version":1,"rows":[]}', encoding="utf-8")
                    decoy_paths.append(dp)

                published = spool.enqueue_rows(
                    self.cfg, [make_sample_row(f"evt-{label}")], batch_id=bid
                )
                self.assertEqual(len(published), 1)
                for sp in surv_paths:
                    self.assertFalse(
                        sp.exists(),
                        f"Legacy survivor {sp.name} left uncleaned under {label}",
                    )
                self.assertTrue(all(dp.exists() for dp in decoy_paths))

        # 4c. Pass-3 interleaved max_seen_idx window parity: interleaving
        #     slot > 0's [max_seen_idx + 1, max_seen_idx + 64] window into its
        #     own Pass-3 round-robin turns preserves full Pass-3 reach for
        #     slot 0 across all zero-decoy partial legacy batches under the
        #     shared 8192-probe cap, including the two-sibling idx=(0, 100),
        #     old_total=4196 boundary, high-index pairs, 3-sibling batches,
        #     and high-len(rows) batches leaving < 192 probes entering Pass 3.
        for label, bid, clean_bid, surv_idxs, decoy_idxs, old_total, n_rows in (
            (
                "pass3_interleave_budget_idx0_100_t4196",
                "bid:legacy/pass3-interleave-budget-0-100",
                "bidlegacypass3-interleave-budget-0-100",
                [0, 100],
                [],
                4196,
                1,
            ),
            (
                "pass3_interleave_budget_idx100_200_t4296",
                "bid:legacy/pass3-interleave-budget-100-200",
                "bidlegacypass3-interleave-budget-100-200",
                [100, 200],
                [],
                4296,
                1,
            ),
            (
                "pass3_interleave_budget_idx0_9950_t14046",
                "bid:legacy/pass3-interleave-budget-0-9950",
                "bidlegacypass3-interleave-budget-0-9950",
                [0, 9950],
                [],
                14046,
                1,
            ),
            (
                "pass3_interleave_budget_three_siblings_0_100_200_t2931",
                "bid:legacy/pass3-interleave-budget-3sib",
                "bidlegacypass3-interleave-budget-3sib",
                [0, 100, 200],
                [],
                2931,
                1,
            ),
            (
                "pass3_interleave_budget_low0_decoy100_t4096",
                "bid:legacy/pass3-interleave-budget-low0-d100",
                "bidlegacypass3-interleave-budget-low0-d100",
                [0],
                [100],
                4096,
                1,
            ),
            (
                "pass3_interleave_d4000_0_1_4050_t4157",
                "bid:legacy/pass3-d4000-4157",
                "bidlegacypass3-d4000-4157",
                [0, 1, 4050],
                [],
                4157,
                4000,
            ),
            (
                "pass3_interleave_d4000_0_1_4050_t4120",
                "bid:legacy/pass3-d4000-4120",
                "bidlegacypass3-d4000-4120",
                [0, 1, 4050],
                [],
                4120,
                4000,
            ),
            (
                "pass3_interleave_d4032_0_1_4050_t4136",
                "bid:legacy/pass3-d4032-4136",
                "bidlegacypass3-d4032-4136",
                [0, 1, 4050],
                [],
                4136,
                4032,
            ),
            (
                "pass3_interleave_d4032_0_1_4050_t4115",
                "bid:legacy/pass3-d4032-4115",
                "bidlegacypass3-d4032-4115",
                [0, 1, 4050],
                [],
                4115,
                4032,
            ),
            (
                "pass3_interleave_d4032_12_37_7640_t7742",
                "bid:legacy/pass3-d4032-7742",
                "bidlegacypass3-d4032-7742",
                [12, 37, 7640],
                [],
                7742,
                4032,
            ),
        ):
            with self.subTest(case=label):
                surv_paths = []
                for idx in surv_idxs:
                    dig = hashlib.sha256(
                        f"{bid}:{idx}:{old_total}".encode("utf-8")
                    ).hexdigest()[:16]
                    sp = dest / f"{clean_bid}-b{idx:03d}-{dig}.json"
                    sp.write_text(
                        json.dumps({"version": 1, "rows": [{"event_id": f"old-{idx}"}]}),
                        encoding="utf-8",
                    )
                    surv_paths.append(sp)
                decoy_paths = []
                for d_idx in decoy_idxs:
                    d_dig = hashlib.sha256(
                        f"other!batch:{d_idx}:999999".encode("utf-8")
                    ).hexdigest()[:16]
                    dp = dest / f"{clean_bid}-b{d_idx:03d}-{d_dig}.json"
                    dp.write_text('{"version":1,"rows":[]}', encoding="utf-8")
                    decoy_paths.append(dp)

                legacy_probe_hashes = [0]
                real_sha256 = spool.hashlib.sha256
                bid_prefix = f"{bid}:".encode("utf-8")

                def _count_probe_sha256(
                    data: bytes = b"",
                    *,
                    _real: Any = real_sha256,
                    _prefix: bytes = bid_prefix,
                    _cnt: list[int] = legacy_probe_hashes,
                ) -> Any:
                    if isinstance(data, (bytes, bytearray)) and data.startswith(_prefix):
                        if data.count(b":") >= 3:
                            _cnt[0] += 1
                    return _real(data)

                new_rows = [make_sample_row(f"evt-{label}-{i}") for i in range(n_rows)]
                with mock.patch.object(
                    spool.hashlib, "sha256", side_effect=_count_probe_sha256
                ):
                    published = spool.enqueue_rows(
                        self.cfg, new_rows, batch_id=bid
                    )
                if n_rows == 1:
                    self.assertEqual(len(published), 1)
                else:
                    self.assertGreaterEqual(len(published), 1)
                # Probe loop stays <= 8192 plus at most (len(candidates) - 1)
                # O(1) final verification hashes once matched_legacy_total hits.
                self.assertLessEqual(
                    legacy_probe_hashes[0],
                    8192 + max(0, len(surv_idxs) + len(decoy_idxs) - 1),
                )
                for sp in surv_paths:
                    self.assertFalse(
                        sp.exists(),
                        f"Legacy survivor {sp.name} left uncleaned under {label}",
                    )
                self.assertTrue(all(dp.exists() for dp in decoy_paths))

        # 4d. Interleaved max_seen_idx pigeonhole boundary under the fixed
        #     8192-probe cap: with len(rows)=1, idx=0, and colliding-prefix
        #     decoy idx=4096, Pass 1 (64) + Pass 2 (64) leave 8064 Pass-3
        #     probes (4032 turns/slot). Spending 64 of slot 1's turns on
        #     [4097..4160] leaves slot 1 with 3968 contiguous Pass-3 turns
        #     above 64 (exact reach 4032), so old_total=4032 cleans while
        #     old_total=4096 stops at the 8192-probe cap.
        for label, bid, clean_bid, old_total, expect_cleaned in (
            (
                "pass3_interleave_decoy4096_boundary_t4032_cleans",
                "bid:legacy/decoy4096-b4032",
                "bidlegacydecoy4096-b4032",
                4032,
                True,
            ),
            (
                "pass3_interleave_decoy4096_boundary_t4096_bounded_at_8192",
                "bid:legacy/decoy4096-b4096",
                "bidlegacydecoy4096-b4096",
                4096,
                False,
            ),
        ):
            with self.subTest(case=label):
                surv_dig = hashlib.sha256(
                    f"{bid}:0:{old_total}".encode("utf-8")
                ).hexdigest()[:16]
                surv_p = dest / f"{clean_bid}-b000-{surv_dig}.json"
                surv_p.write_text(
                    json.dumps({"version": 1, "rows": [{"event_id": "old-0"}]}),
                    encoding="utf-8",
                )
                decoy_dig = hashlib.sha256(
                    b"other!batch:4096:999999"
                ).hexdigest()[:16]
                decoy_p = dest / f"{clean_bid}-b4096-{decoy_dig}.json"
                decoy_p.write_text('{"version":1,"rows":[]}', encoding="utf-8")

                legacy_probe_hashes = [0]
                real_sha256 = spool.hashlib.sha256
                bid_prefix = f"{bid}:".encode("utf-8")

                def _count_boundary_sha256(
                    data: bytes = b"",
                    *,
                    _real: Any = real_sha256,
                    _prefix: bytes = bid_prefix,
                    _cnt: list[int] = legacy_probe_hashes,
                ) -> Any:
                    if isinstance(data, (bytes, bytearray)) and data.startswith(_prefix):
                        if data.count(b":") >= 3:
                            _cnt[0] += 1
                    return _real(data)

                with mock.patch.object(
                    spool.hashlib, "sha256", side_effect=_count_boundary_sha256
                ):
                    published = spool.enqueue_rows(
                        self.cfg, [make_sample_row(f"evt-{label}")], batch_id=bid
                    )
                self.assertEqual(len(published), 1)
                self.assertEqual(legacy_probe_hashes[0], 8192)
                self.assertTrue(decoy_p.exists())
                if expect_cleaned:
                    self.assertFalse(
                        surv_p.exists(),
                        f"Legacy survivor {surv_p.name} left uncleaned at boundary old_total={old_total}",
                    )
                else:
                    self.assertTrue(
                        surv_p.exists(),
                        f"Expected old_total={old_total} to stay bounded at 8192-probe cap",
                    )

        # 5. Pass 2b default-range resume isolation: Pass 3 (including its
        #    interleaved max_seen_idx window) starts above
        #    default_max_legacy_total after Pass 2b, so all four subcases below
        #    require Pass 2b (and d4096_b30_margin_with_high_decoy pins that
        #    low-index max_seen_idx probes do not starve Pass 2b under D=4096 +
        #    b99999 + b40 + b0..b9).
        for label, n_rows, decoy_idxs, survivor_idx, old_total in (
            ("d4096_decoys_0_2_survivor_1", 4096, (0, 2), 1, 100),
            ("d1024_decoys_0_9_survivor_5", 1024, (0, 1, 2, 3, 4, 6, 7, 8, 9), 5, 500),
            ("d2048_decoys_0_4_survivor_1", 2048, (0, 2, 3, 4), 1, 1500),
            (
                "d4096_b30_margin_with_high_decoy",
                4096,
                (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 40, 99999),
                30,
                3000,
            ),
        ):
            with self.subTest(pass2b_case=label):
                bid = f"bid:legacy/{label}"
                clean_bid = f"bidlegacy{label}"
                surv_dig = hashlib.sha256(
                    f"{bid}:{survivor_idx}:{old_total}".encode("utf-8")
                ).hexdigest()[:16]
                surv_path = dest / f"{clean_bid}-b{survivor_idx:03d}-{surv_dig}.json"
                surv_path.write_text(
                    json.dumps({
                        "version": 1,
                        "destination": {"project": "p", "dataset": "d", "table": "t"},
                        "rows": [make_sample_row(f"evt-surv-{label}")],
                    }),
                    encoding="utf-8",
                )
                decoys: list[Path] = []
                for d_idx in decoy_idxs:
                    d_dig = hashlib.sha256(
                        f"other!batch:{d_idx}:777777".encode("utf-8")
                    ).hexdigest()[:16]
                    dpath = dest / f"{clean_bid}-b{d_idx:03d}-{d_dig}.json"
                    dpath.write_text('{"version":1,"rows":[]}', encoding="utf-8")
                    decoys.append(dpath)

                re_rows = [make_sample_row(f"evt-{label}-{i}") for i in range(n_rows)]
                published = spool.enqueue_rows(self.cfg, re_rows, batch_id=bid)
                self.assertGreaterEqual(len(published), 1)
                self.assertFalse(
                    surv_path.exists(),
                    f"Low-index survivor {surv_path.name} missed under {label}",
                )
                self.assertTrue(all(dp.exists() for dp in decoys))

    def test_followup_repair_single_read_guard_empty_lease_and_oserror_fallback(
        self,
    ) -> None:
        """Follow-up status repair checks the lease atomically on its single
        build read, never repairs another lease when holder_lease is empty,
        and runs safely on the OSError fallback arm."""
        import contextlib  # noqa: PLC0415
        import drainer  # noqa: PLC0415

        real_read = spool.read_drain_status
        real_write = spool.write_drain_status
        timeout_stats: dict[str, Any] = {
            "outcome": "timeout",
            "rows_sent": 0,
            "rows_dead_lettered": 0,
            "files_drained": 0,
            "files_retried": 0,
            "pending_remaining": 1,
            "pending_count_complete": False,
            "scan_timed_out": True,
            "last_error": "drain_timeout",
        }

        # 1a. Interleaved newer-holder race during follow-up repair: repair
        #     performs a single read inside _build_record (eliminating the
        #     two-read TOCTOU window); if a second read ever occurred and saw a
        #     newer holder, the newer holder's record must win.
        with self.subTest(case="followup_repair_no_two_read_toctou"):
            dest_race = Path(self.tmp.name) / "repair_toctou_dest"
            dest_race.mkdir(mode=0o700)
            acq_n = [0]
            in_repair = [False]
            repair_reads = [0]
            injected_newer = [False]

            @contextlib.contextmanager
            def _miss_then_locked(d: Path, *, wait_s: float = 0.5) -> Any:
                acq_n[0] += 1
                if acq_n[0] == 1:
                    yield False
                    return
                real_write(
                    dest_race,
                    {
                        "last_run_at": time.time(),
                        "status_seq": 2,
                        "outcome": "locked",
                        "rows_sent": 0,
                        "rows_dead_lettered": 0,
                        "files_drained": 0,
                        "files_retried": 0,
                        "pending_remaining": 1,
                        "pending_count_complete": True,
                        "scan_timed_out": False,
                        "last_error": None,
                        "lease_id": "lease-old-a",
                    },
                )
                in_repair[0] = True
                try:
                    yield True
                finally:
                    in_repair[0] = False

            def _watch_repair_reads(d: Path, **kwargs: Any) -> Any:
                if d == dest_race and in_repair[0]:
                    repair_reads[0] += 1
                    if repair_reads[0] == 2:
                        injected_newer[0] = True
                        real_write(
                            dest_race,
                            {
                                "last_run_at": time.time(),
                                "status_seq": 3,
                                "outcome": "ok",
                                "rows_sent": 9,
                                "rows_dead_lettered": 0,
                                "files_drained": 1,
                                "files_retried": 0,
                                "pending_remaining": 0,
                                "pending_count_complete": True,
                                "scan_timed_out": False,
                                "last_error": None,
                                "lease_id": "lease-newer-b",
                            },
                        )
                return real_read(d, **kwargs)

            with mock.patch.object(
                drainer, "_acquire_status_lock", side_effect=_miss_then_locked
            ):
                with mock.patch.object(
                    spool, "read_drain_status", side_effect=_watch_repair_reads
                ):
                    ok = drainer._persist_drain_status(
                        dest_race,
                        timeout_stats,
                        lease_id="lease-old-a",
                        deadline=time.monotonic() - 0.1,
                    )
            self.assertTrue(ok)
            final_st = real_read(dest_race)
            self.assertIsNotNone(final_st)
            if injected_newer[0]:
                self.assertEqual(final_st["lease_id"], "lease-newer-b")
                self.assertEqual(final_st["outcome"], "ok")
            else:
                self.assertEqual(repair_reads[0], 1)
                self.assertEqual(final_st["lease_id"], "lease-old-a")
                self.assertEqual(final_st["outcome"], "timeout")

        # 1b. Empty holder_lease must NOT repair another lease's locked record,
        #     while an unlabeled locked record is still repaired.
        for label, cur_lease_id, expect_outcome, expect_lease in (
            ("foreign_lease_preserved", "other-holder-lease", "locked", "other-holder-lease"),
            ("unlabeled_locked_repaired", "", "timeout", None),
        ):
            with self.subTest(empty_holder_case=label):
                dest_empty = Path(self.tmp.name) / f"repair_empty_{label}"
                dest_empty.mkdir(mode=0o700)
                acq_n = [0]

                @contextlib.contextmanager
                def _miss_then_inject(
                    d: Path,
                    *,
                    wait_s: float = 0.5,
                    _dst: Path = dest_empty,
                    _lid: str = cur_lease_id,
                    _cnt: list[int] = acq_n,
                ) -> Any:
                    _cnt[0] += 1
                    if _cnt[0] == 1:
                        yield False
                        return
                    rec: dict[str, Any] = {
                        "last_run_at": time.time(),
                        "status_seq": 1,
                        "outcome": "locked",
                        "rows_sent": 0,
                        "rows_dead_lettered": 0,
                        "files_drained": 0,
                        "files_retried": 0,
                        "pending_remaining": 1,
                        "pending_count_complete": True,
                        "scan_timed_out": False,
                        "last_error": None,
                    }
                    if _lid:
                        rec["lease_id"] = _lid
                    real_write(_dst, rec)
                    yield True

                with mock.patch.object(
                    drainer, "_acquire_status_lock", side_effect=_miss_then_inject
                ):
                    ok = drainer._persist_drain_status(
                        dest_empty,
                        timeout_stats,
                        lease_id="",
                        deadline=time.monotonic() - 0.1,
                    )
                self.assertTrue(ok)
                st_res = real_read(dest_empty)
                self.assertIsNotNone(st_res)
                self.assertEqual(st_res["outcome"], expect_outcome)
                self.assertEqual(st_res.get("lease_id"), expect_lease)

        # 2. OSError fallback arm: transient OSError triggers follow-up repair
        #    and fixes a delayed locked overwrite; persistent OSError still
        #    returns True cleanly after releasing dest_lock_release.
        for label, persistent in (("transient_oserror_repairs", False), ("persistent_oserror_safe", True)):
            with self.subTest(oserror_case=label):
                dest_os = Path(self.tmp.name) / f"repair_{label}"
                dest_os.mkdir(mode=0o700)
                acq_n = [0]
                released = [False]

                @contextlib.contextmanager
                def _oserror_acq(
                    d: Path,
                    *,
                    wait_s: float = 0.5,
                    _dst: Path = dest_os,
                    _persist: bool = persistent,
                    _cnt: list[int] = acq_n,
                ) -> Any:
                    _cnt[0] += 1
                    if _cnt[0] == 1 or _persist:
                        raise OSError("transient lock open failure")
                    real_write(
                        _dst,
                        {
                            "last_run_at": time.time(),
                            "status_seq": 2,
                            "outcome": "locked",
                            "rows_sent": 0,
                            "rows_dead_lettered": 0,
                            "files_drained": 0,
                            "files_retried": 0,
                            "pending_remaining": 1,
                            "pending_count_complete": True,
                            "scan_timed_out": False,
                            "last_error": None,
                            "lease_id": "lease-os-1",
                        },
                    )
                    yield True

                with mock.patch.object(
                    drainer, "_acquire_status_lock", side_effect=_oserror_acq
                ):
                    ok = drainer._persist_drain_status(
                        dest_os,
                        timeout_stats,
                        dest_lock_release=lambda: released.__setitem__(0, True),
                        lease_id="lease-os-1",
                        deadline=time.monotonic() - 0.1,
                    )
                self.assertTrue(ok)
                self.assertTrue(released[0])
                self.assertEqual(acq_n[0], 2)
                st_os = real_read(dest_os)
                self.assertIsNotNone(st_os)
                self.assertEqual(st_os["outcome"], "timeout")
                self.assertEqual(st_os["lease_id"], "lease-os-1")
                if not persistent:
                    self.assertGreater(st_os["status_seq"], 2)

        # 3. Active newer holder in .drainer.lock aborts follow-up repair even
        #    before the newer holder has flushed .drain_status.json.
        with self.subTest(case="live_drainer_lock_newer_lease_aborts_repair"):
            dest_live = Path(self.tmp.name) / "repair_live_lock_dest"
            dest_live.mkdir(mode=0o700)
            acq_n = [0]

            @contextlib.contextmanager
            def _miss_then_new_lock_holder(d: Path, *, wait_s: float = 0.5) -> Any:
                acq_n[0] += 1
                if acq_n[0] == 1:
                    yield False
                    return
                real_write(
                    dest_live,
                    {
                        "last_run_at": time.time(),
                        "status_seq": 2,
                        "outcome": "locked",
                        "rows_sent": 0,
                        "rows_dead_lettered": 0,
                        "files_drained": 0,
                        "files_retried": 0,
                        "pending_remaining": 1,
                        "pending_count_complete": True,
                        "scan_timed_out": False,
                        "last_error": None,
                        "lease_id": "lease-old-a",
                    },
                )
                spool.lock_file(dest_live).write_text("lease-newer-live\n", encoding="ascii")
                yield True

            with mock.patch.object(
                drainer, "_acquire_status_lock", side_effect=_miss_then_new_lock_holder
            ):
                ok = drainer._persist_drain_status(
                    dest_live,
                    timeout_stats,
                    lease_id="lease-old-a",
                    deadline=time.monotonic() - 0.1,
                )
            self.assertTrue(ok)
            st_live = real_read(dest_live)
            self.assertIsNotNone(st_live)
            self.assertEqual(st_live["outcome"], "locked")
            self.assertEqual(st_live["status_seq"], 2)

        # 4. Real open/read OSError (chmod 0o000 on non-root POSIX + mocked
        #    os.open EACCES/EIO cross-platform) through spool.read_drain_status
        #    with raise_on_read_error=True fails closed without overwriting
        #    .drain_status.json, while missing and corrupt JSON still repair.
        with self.subTest(case="repair_real_open_read_oserror_fails_closed"):
            import errno  # noqa: PLC0415

            for err_label, err_exc in (
                ("os_open_eacces", PermissionError(errno.EACCES, "Permission denied")),
                ("os_open_eio", OSError(errno.EIO, "Input/output error")),
            ):
                with self.subTest(err=err_label):
                    dest_err = Path(self.tmp.name) / f"repair_{err_label}_dest"
                    dest_err.mkdir(mode=0o700)
                    acq_n = [0]
                    in_repair = [False]

                    @contextlib.contextmanager
                    def _miss_then_repair_lock(
                        d: Path,
                        *,
                        wait_s: float = 0.5,
                        _dst: Path = dest_err,
                        _cnt: list[int] = acq_n,
                        _flag: list[bool] = in_repair,
                    ) -> Any:
                        _cnt[0] += 1
                        if _cnt[0] == 1:
                            yield False
                            return
                        real_write(
                            _dst,
                            {
                                "last_run_at": time.time(),
                                "status_seq": 3,
                                "outcome": "ok",
                                "rows_sent": 4,
                                "rows_dead_lettered": 0,
                                "files_drained": 1,
                                "files_retried": 0,
                                "pending_remaining": 0,
                                "pending_count_complete": True,
                                "scan_timed_out": False,
                                "last_error": None,
                                "lease_id": "lease-newer-x",
                            },
                        )
                        _flag[0] = True
                        try:
                            yield True
                        finally:
                            _flag[0] = False

                    real_os_open = os.open

                    def _fail_status_open(
                        path: Any,
                        flags: int,
                        mode: int = 0o777,
                        *,
                        dir_fd: int | None = None,
                        _dst: Path = dest_err,
                        _flag: list[bool] = in_repair,
                        _exc: OSError = err_exc,
                    ) -> int:
                        if _flag[0] and str(path) == str(spool.status_file(_dst)):
                            raise _exc
                        if dir_fd is not None:
                            return real_os_open(path, flags, mode, dir_fd=dir_fd)
                        return real_os_open(path, flags, mode)

                    with mock.patch.object(
                        drainer,
                        "_acquire_status_lock",
                        side_effect=_miss_then_repair_lock,
                    ):
                        with mock.patch.object(
                            spool.os, "open", side_effect=_fail_status_open
                        ):
                            ok = drainer._persist_drain_status(
                                dest_err,
                                timeout_stats,
                                lease_id="lease-old-a",
                                deadline=time.monotonic() - 0.1,
                            )
                    self.assertTrue(ok)
                    st_err = real_read(dest_err)
                    self.assertIsNotNone(st_err)
                    self.assertEqual(st_err["outcome"], "ok")
                    self.assertEqual(st_err["lease_id"], "lease-newer-x")

            # Real chmod 0o000 unreadable file test on non-root POSIX.
            if os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() != 0:
                dest_chmod = Path(self.tmp.name) / "repair_chmod000_dest"
                dest_chmod.mkdir(mode=0o700)
                status_p = spool.status_file(dest_chmod)
                acq_c = [0]

                @contextlib.contextmanager
                def _miss_then_chmod000(d: Path, *, wait_s: float = 0.5) -> Any:
                    acq_c[0] += 1
                    if acq_c[0] == 1:
                        yield False
                        return
                    real_write(
                        dest_chmod,
                        {
                            "last_run_at": time.time(),
                            "status_seq": 3,
                            "outcome": "ok",
                            "rows_sent": 5,
                            "rows_dead_lettered": 0,
                            "files_drained": 1,
                            "files_retried": 0,
                            "pending_remaining": 0,
                            "pending_count_complete": True,
                            "scan_timed_out": False,
                            "last_error": None,
                            "lease_id": "lease-newer-chmod",
                        },
                    )
                    os.chmod(status_p, 0o000)
                    yield True

                try:
                    with mock.patch.object(
                        drainer,
                        "_acquire_status_lock",
                        side_effect=_miss_then_chmod000,
                    ):
                        ok = drainer._persist_drain_status(
                            dest_chmod,
                            timeout_stats,
                            lease_id="lease-old-a",
                            deadline=time.monotonic() - 0.1,
                        )
                    self.assertTrue(ok)
                    # read_drain_status(raise_on_read_error=True) raises PermissionError,
                    # default raise_on_read_error=False still returns None.
                    self.assertIsNone(real_read(dest_chmod))
                    with self.assertRaises(PermissionError):
                        real_read(dest_chmod, raise_on_read_error=True)
                finally:
                    if status_p.exists():
                        os.chmod(status_p, 0o600)
                st_chmod = real_read(dest_chmod)
                self.assertIsNotNone(st_chmod)
                self.assertEqual(st_chmod["outcome"], "ok")
                self.assertEqual(st_chmod["lease_id"], "lease-newer-chmod")

            # Lock-loser guard (require_dest_lock_held=True) also fails closed
            # on non-ENOENT read errors so a transient EACCES/EIO cannot let a
            # lock loser overwrite the holder's terminal status with "locked".
            if drainer.fcntl is not None:
                dest_loser_err = Path(self.tmp.name) / "loser_guard_eacces_dest"
                dest_loser_err.mkdir(mode=0o700)
                with drainer.acquire_dest_lock(dest_loser_err, wait_s=0.0) as held:
                    self.assertTrue(held)
                    held_lease = held.holder_lease_id
                    real_write(
                        dest_loser_err,
                        {
                            "last_run_at": time.time(),
                            "status_seq": 2,
                            "outcome": "ok",
                            "rows_sent": 4,
                            "rows_dead_lettered": 0,
                            "files_drained": 1,
                            "files_retried": 0,
                            "pending_remaining": 0,
                            "pending_count_complete": True,
                            "scan_timed_out": False,
                            "last_error": None,
                            "lease_id": held_lease,
                        },
                    )
                    loser_status_p = spool.status_file(dest_loser_err)
                    real_os_open = spool.os.open

                    def _fail_loser_status_open(
                        path: Any, flags: int, mode: int = 0o777, *, dir_fd: Any = None
                    ) -> int:
                        if str(path) == str(loser_status_p):
                            raise PermissionError(errno.EACCES, "simulated EACCES")
                        if dir_fd is not None:
                            return real_os_open(path, flags, mode, dir_fd=dir_fd)
                        return real_os_open(path, flags, mode)

                    with mock.patch.object(
                        spool.os, "open", side_effect=_fail_loser_status_open
                    ):
                        wrote = drainer._persist_drain_status(
                            dest_loser_err,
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
                            expected_lease_id=held_lease,
                        )
                    self.assertFalse(wrote)
                st_loser = real_read(dest_loser_err)
                self.assertIsNotNone(st_loser)
                self.assertEqual(st_loser["outcome"], "ok")
                self.assertEqual(st_loser["lease_id"], held_lease)

        # 5. Missing, corrupt, and deeply nested JSON (RecursionError) status
        #    files return None under raise_on_read_error=False/True and trigger
        #    follow-up repair cleanly.
        for label, setup_mode in (
            ("missing_status_repairs", "missing"),
            ("corrupt_json_repairs", "corrupt"),
            ("deeply_nested_json_recursion_error_repairs", "nested"),
        ):
            with self.subTest(repair_missing_or_corrupt=label):
                dest_mc = Path(self.tmp.name) / f"repair_{label}_dest"
                dest_mc.mkdir(mode=0o700)
                if setup_mode == "nested":
                    spool.status_file(dest_mc).write_text("[" * 20000, encoding="utf-8")
                    self.assertIsNone(real_read(dest_mc, raise_on_read_error=False))
                    self.assertIsNone(real_read(dest_mc, raise_on_read_error=True))
                    with mock.patch.object(
                        spool.json, "loads", side_effect=RecursionError("max depth")
                    ):
                        self.assertIsNone(real_read(dest_mc, raise_on_read_error=False))
                        self.assertIsNone(real_read(dest_mc, raise_on_read_error=True))
                acq_mc = [0]

                @contextlib.contextmanager
                def _miss_then_corrupt_or_remove(
                    d: Path,
                    *,
                    wait_s: float = 0.5,
                    _dst: Path = dest_mc,
                    _mode: str = setup_mode,
                    _cnt: list[int] = acq_mc,
                ) -> Any:
                    _cnt[0] += 1
                    if _cnt[0] == 1:
                        yield False
                        return
                    sp = spool.status_file(_dst)
                    if _mode == "missing":
                        if sp.exists():
                            sp.unlink()
                    elif _mode == "nested":
                        sp.write_text("[" * 20000, encoding="utf-8")
                    else:
                        sp.write_text("{corrupt-json", encoding="utf-8")
                    yield True

                with mock.patch.object(
                    drainer,
                    "_acquire_status_lock",
                    side_effect=_miss_then_corrupt_or_remove,
                ):
                    ok = drainer._persist_drain_status(
                        dest_mc,
                        timeout_stats,
                        lease_id="lease-repair-mc",
                        deadline=time.monotonic() - 0.1,
                    )
                self.assertTrue(ok)
                st_mc = real_read(dest_mc, raise_on_read_error=True)
                self.assertIsNotNone(st_mc)
                self.assertEqual(st_mc["outcome"], "timeout")
                self.assertEqual(st_mc["lease_id"], "lease-repair-mc")

    def test_quarantine_and_replay_preserve_bounded_replay_provenance(self) -> None:
        dest = Path(self.tmp.name) / "replay_provenance_dest"
        dest.mkdir(mode=0o700)
        base_dest = {"gcp_project": "p", "dataset": "d", "table": "t"}
        row = make_sample_row("evt-prov")

        # Ordinary non-replayed envelope adds no provenance fields.
        ordinary_dl = spool.quarantine_rows(
            dest,
            {"version": 1, "destination": base_dest, "rows": [row]},
            [row],
            "schema_mismatch",
        )
        ordinary_env = spool.read_envelope(ordinary_dl)
        self.assertNotIn("replayed_origins", ordinary_env)
        self.assertNotIn("replayed_job_ids", ordinary_env)
        ordinary_dl.unlink()

        # Multi-hop provenance preserves replayed_origins and replayed_job_ids across
        # quarantine_rows and replay_dead_letters, capping at _MAX_REPLAY_PROVENANCE
        # while retaining the newest entries.
        prior_origins = [f"dl-old-{i:02d}.json" for i in range(20)]
        prior_jobs = [f"bqaa-old-{i:02d}" for i in range(20)]
        src_env = {
            "version": 1,
            "destination": base_dest,
            "rows": [row],
            "replayed_from": "lu-latest.json",
            "replayed_origins": prior_origins,
            "quarantined_at": 1700000000.0,
            "job_id": "bqaa-latest",
            "replayed_job_ids": prior_jobs,
        }
        dl_path = spool.quarantine_rows(dest, src_env, [row], "streaming_reject")
        dl_env = spool.read_envelope(dl_path)
        self.assertEqual(len(dl_env["replayed_origins"]), spool._MAX_REPLAY_PROVENANCE)
        self.assertEqual(dl_env["replayed_origins"][-1], "lu-latest.json")
        self.assertEqual(
            dl_env["replayed_origins"][0],
            prior_origins[-(spool._MAX_REPLAY_PROVENANCE - 1)],
        )
        self.assertEqual(len(dl_env["replayed_job_ids"]), spool._MAX_REPLAY_PROVENANCE)
        self.assertEqual(dl_env["replayed_job_ids"][-1], "bqaa-latest")

        res = spool.replay_dead_letters(dest)
        self.assertEqual(res["replayed_rows"], 1)
        (replayed_path,) = spool.list_pending_files(dest)
        replayed_env = spool.read_envelope(replayed_path)
        self.assertEqual(replayed_env["replayed_from"], dl_path.name)
        self.assertEqual(replayed_env["replayed_origins"], dl_env["replayed_origins"])
        self.assertEqual(replayed_env["replayed_job_ids"], dl_env["replayed_job_ids"])


class _ScriptedDrainerClock:
    """Stands in for drainer's ``time`` module with a scripted monotonic clock.

    ``sleep`` advances the clock instead of blocking, then runs the callbacks
    scheduled with ``at`` whose offsets it has reached, so lock-wait races
    replay deterministically and instantly.
    """

    def __init__(self, start: float = 1000.0) -> None:
        self.start = start
        self.now = start
        self.sleeps: list[float] = []
        self._events: list[tuple[float, Any]] = []

    def at(self, offset_s: float, callback: Any) -> None:
        self._events.append((round(self.start + offset_s, 6), callback))
        self._events.sort(key=lambda event: event[0])

    def monotonic(self) -> float:
        return self.now

    def time(self) -> float:
        return time.time()

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        # Rounding keeps repeated 50 ms polls landing exactly on scheduled offsets.
        self.now = round(self.now + max(0.0, float(seconds)), 6)
        while self._events and self._events[0][0] <= self.now:
            _, callback = self._events.pop(0)
            callback()

    def elapsed(self) -> float:
        return round(self.now - self.start, 6)


class FlushWaitDrainerTests(unittest.TestCase):
    """Lock waits behind ``flush --wait``: one bounded budget, no spinning."""

    BASE_KEYS = frozenset({
        "outcome",
        "dest_dir",
        "rows_sent",
        "rows_dead_lettered",
        "files_drained",
        "files_retried",
        "files_dead_lettered",
        "pending_remaining",
        "pending_count_complete",
        "scan_timed_out",
        "last_error",
    })

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.spool_root = Path(self.tmp.name) / "spool"
        self.server = MockBigQueryServer()
        self.client = bigquery_rest.BigQueryRestClient(
            token_provider=bigquery_rest.TokenProvider(token_fetcher=lambda: "tok-wait"),
            api_base=self.server.base_url,
            http_timeout_s=5.0,
        )
        self.clock = _ScriptedDrainerClock()

    def tearDown(self) -> None:
        self.server.close()
        self.tmp.cleanup()

    def _require_flock(self) -> None:
        if drainer.fcntl is None:
            self.skipTest("holding .drainer.lock needs fcntl.flock")

    def _queue(self, dataset: str, envelopes: int) -> tuple[FakeConfig, Path]:
        cfg = FakeConfig(
            spool_dir=str(self.spool_root),
            dataset=dataset,
            http_endpoint=self.server.base_url,
        )
        for idx in range(envelopes):
            spool.enqueue_rows(cfg, [make_sample_row(f"evt-{dataset}-{idx}")])
        return cfg, spool.destination_dir(cfg)

    def _inserted_ids(self) -> list[str]:
        ids: list[str] = []
        for req in self.server.requests:
            if req["method"] == "POST" and req["path"].endswith("/insertAll"):
                ids.extend(row["insertId"] for row in req["body"]["rows"])
        return sorted(ids)

    def _wait_drain(
        self,
        dest: Path,
        cfg: Any,
        budget_s: float,
        clock: _ScriptedDrainerClock | None = None,
    ) -> dict[str, Any]:
        with mock.patch.object(drainer, "time", clock or self.clock):
            return drainer.drain_destination(
                dest,
                cfg,
                once=True,
                ignore_backoff=True,
                deadline_s=budget_s,
                wait_for_lock=True,
                client=self.client,
            )

    def test_skipped_destination_result_counts_the_queue_without_draining_it(self) -> None:
        """A queue that ``flush`` or ``drain`` leaves for a reason is only counted.

        No lock, request, or drain status: queued rows give an error naming the
        reason, an empty or missing queue is idle, and a queue that cannot be
        listed is an error with an incomplete count.
        """
        _, dest = self._queue("ds_held", 2)
        empty = self.spool_root / "dest-0000000000000000"
        empty.mkdir(mode=0o700)
        missing = self.spool_root / "dest-1111111111111111"
        reason = "endpoint_conflict: held in a test"
        with mock.patch.object(
            drainer, "acquire_dest_lock", side_effect=AssertionError("lock touched")
        ):
            for wait in (False, True):
                with self.subTest(wait=wait):
                    keys = self.BASE_KEYS | (
                        {"lock_wait_s", "lock_wait_timed_out"} if wait else set()
                    )
                    held = drainer.skipped_destination_result(dest, reason, wait_for_lock=wait)
                    self.assertEqual(set(held), keys)
                    self.assertEqual(
                        [held[k] for k in ("outcome", "last_error", "pending_remaining", "dest_dir")],
                        ["error", reason, 2, str(dest)],
                    )
                    self.assertIs(held["pending_count_complete"], True)
                    if wait:
                        self.assertEqual(
                            (held["lock_wait_s"], held["lock_wait_timed_out"]), (0.0, False)
                        )
                    for idle_dir in (empty, missing):
                        idle = drainer.skipped_destination_result(
                            idle_dir, reason, wait_for_lock=wait
                        )
                        self.assertEqual(set(idle), keys)
                        self.assertEqual(
                            [idle[k] for k in ("outcome", "last_error", "pending_remaining")],
                            ["idle", None, 0],
                        )
            with mock.patch.object(
                drainer._spool, "list_pending_files",
                side_effect=PermissionError(13, "Permission denied"),
            ):
                unreadable = drainer.skipped_destination_result(dest, reason)
        self.assertEqual(unreadable["outcome"], "error")
        self.assertIs(unreadable["pending_count_complete"], False)
        self.assertTrue(
            unreadable["last_error"].startswith(f"{reason}; queue_dir_unreadable: "), unreadable
        )
        self.assertEqual(len(spool.list_pending_files(dest)), 2)
        self.assertFalse(spool.status_file(dest).exists())
        self.assertFalse(missing.exists())
        self.assertEqual(self.server.requests, [])

    def test_wait_drains_each_destination_with_the_config_given_for_it(self) -> None:
        """A queue in ``cfg_by_dest`` is sent with that config, to its http_endpoint."""
        server_b = MockBigQueryServer()
        self.addCleanup(server_b.close)
        cfg_a, dest_a = self._queue("ds_route_a", 1)
        cfg_b, dest_b = self._queue("ds_route_b", 1)
        cfg_b.http_endpoint = server_b.base_url
        env = {
            k: v for k, v in os.environ.items()
            if k not in ("BQAA_BIGQUERY_API_BASE", "BQAA_HTTP_ENDPOINT")
        }
        env["BQAA_ACCESS_TOKEN"] = "tok-route"
        with mock.patch.dict(os.environ, env, clear=True):
            results = drainer.drain_destinations_with_wait(
                [dest_a, dest_b], cfg_a, timeout_s=30, cfg_by_dest={dest_b: cfg_b}
            )
        self.assertEqual([r["outcome"] for r in results], ["ok", "ok"])

        def insert_paths(server: MockBigQueryServer) -> list[str]:
            return [
                req["path"] for req in server.requests
                if req["method"] == "POST" and req["path"].endswith("/insertAll")
            ]

        (path_a,) = insert_paths(self.server)
        (path_b,) = insert_paths(server_b)
        self.assertIn("/datasets/ds_route_a/", path_a)
        self.assertIn("/datasets/ds_route_b/", path_b)
        self.assertEqual(spool.list_pending_files(dest_a) + spool.list_pending_files(dest_b), [])

    def test_validate_wait_timeout_accepts_finite_non_negative_seconds_only(self) -> None:
        for value, expected in (
            (0, "0.0"),
            (0.0, "0.0"),
            (-0.0, "0.0"),
            (2, "2.0"),
            (0.25, "0.25"),
            (1e6, "1000000.0"),
        ):
            with self.subTest(value=value):
                self.assertEqual(repr(drainer.validate_wait_timeout_s(value)), expected)
        for bad in (
            float("nan"),
            float("inf"),
            float("-inf"),
            -1,
            -0.001,
            True,
            False,
            None,
            "5",
            10**400,
        ):
            with self.subTest(bad=repr(bad)[:24]):
                with self.assertRaisesRegex(ValueError, r"finite number of seconds >= 0"):
                    drainer.validate_wait_timeout_s(bad)

    def test_wait_rejects_invalid_budgets_before_touching_the_lock(self) -> None:
        cfg, dest = self._queue("ds_invalid", 1)
        with mock.patch.object(
            drainer, "acquire_dest_lock", side_effect=AssertionError("lock touched")
        ):
            for bad in (float("nan"), float("inf"), -1.0):
                with self.subTest(budget=bad):
                    with self.assertRaisesRegex(ValueError, r"finite number of seconds >= 0"):
                        drainer.drain_destination(
                            dest,
                            cfg,
                            once=True,
                            deadline_s=bad,
                            wait_for_lock=True,
                            client=self.client,
                        )
                    with self.assertRaisesRegex(ValueError, r"finite number of seconds >= 0"):
                        drainer.drain_destinations_with_wait(
                            [dest], cfg, timeout_s=bad, client=self.client
                        )
        self.assertEqual(self.server.requests, [])
        self.assertEqual(len(spool.list_pending_files(dest)), 1)

    def test_default_drain_keeps_its_short_lock_wait_and_result_keys(self) -> None:
        self._require_flock()
        cfg, dest = self._queue("ds_default", 2)
        with drainer.acquire_dest_lock(dest) as holder:
            self.assertTrue(holder)
            with mock.patch.object(drainer, "time", self.clock):
                res = drainer.drain_destination(
                    dest, cfg, once=True, ignore_backoff=True, deadline_s=30.0, client=self.client
                )
        self.assertEqual((res["outcome"], res["last_error"]), ("locked", None))
        self.assertEqual(res["pending_remaining"], 2)
        self.assertEqual(set(res), self.BASE_KEYS)
        self.assertGreaterEqual(self.clock.elapsed(), 2.0)
        self.assertLess(self.clock.elapsed(), 2.1)
        self.assertEqual(self.server.requests, [])

        unlocked = drainer.drain_destination(
            dest, cfg, once=True, ignore_backoff=True, client=self.client
        )
        self.assertEqual((unlocked["outcome"], unlocked["rows_sent"]), ("ok", 2))
        self.assertEqual(set(unlocked), self.BASE_KEYS)
        missing = drainer.drain_destination(self.spool_root / "dest-missing", cfg, once=True)
        self.assertEqual(missing["outcome"], "idle")
        self.assertEqual(set(missing), self.BASE_KEYS)

    def test_wait_reports_idle_when_the_holder_already_drained_everything(self) -> None:
        self._require_flock()
        cfg, dest = self._queue("ds_idle", 3)
        with drainer.acquire_dest_lock(dest) as holder:
            self.assertTrue(holder)

            def _holder_finishes() -> None:
                for path in spool.list_pending_files(dest):
                    path.unlink()
                holder.release()

            self.clock.at(0.3, _holder_finishes)
            res = self._wait_drain(dest, cfg, 30.0)
        self.assertEqual((res["outcome"], res["last_error"]), ("idle", None))
        self.assertEqual((res["rows_sent"], res["pending_remaining"]), (0, 0))
        self.assertFalse(res["lock_wait_timed_out"])
        self.assertGreaterEqual(res["lock_wait_s"], 0.3)
        self.assertLess(res["lock_wait_s"], 0.4)
        self.assertEqual(self.server.requests, [])

    def test_wait_drains_rows_still_queued_when_the_lock_frees(self) -> None:
        self._require_flock()
        cfg, dest = self._queue("ds_rest", 3)
        with drainer.acquire_dest_lock(dest) as holder:
            self.assertTrue(holder)
            self.clock.at(0.5, holder.release)
            res = self._wait_drain(dest, cfg, 30.0)
        self.assertEqual((res["outcome"], res["rows_sent"]), ("ok", 3))
        self.assertEqual(res["pending_remaining"], 0)
        self.assertFalse(res["lock_wait_timed_out"])
        self.assertGreaterEqual(res["lock_wait_s"], 0.5)
        self.assertLess(res["lock_wait_s"], 0.6)
        self.assertEqual(self._inserted_ids(), [f"evt-ds_rest-{idx}" for idx in range(3)])
        self.assertEqual(spool.read_drain_status(dest)["outcome"], "ok")

    def test_wait_gives_up_at_the_deadline_when_the_lock_stays_held(self) -> None:
        self._require_flock()
        cfg, dest = self._queue("ds_held", 2)
        with drainer.acquire_dest_lock(dest) as holder:
            self.assertTrue(holder)
            res = self._wait_drain(dest, cfg, 2.0)
            status = spool.read_drain_status(dest)
        self.assertEqual((res["outcome"], res["last_error"]), ("locked", "lock_wait_timeout"))
        self.assertTrue(res["lock_wait_timed_out"])
        self.assertEqual(res["lock_wait_s"], 2.0)
        self.assertEqual(res["pending_remaining"], 2)
        self.assertLess(self.clock.elapsed(), 2.1)
        self.assertEqual(self.server.requests, [])
        self.assertIsNotNone(status)
        self.assertEqual((status["outcome"], status["last_error"]), ("locked", "lock_wait_timeout"))

    def _refuse_queued_rows(self, cfg: Any, dest: Path) -> str:
        """Drains `dest` while BigQuery refuses its rows; returns the recorded reason."""
        self.server.queue_insert(
            403,
            {"error": {"code": 403, "status": "PERMISSION_DENIED", "message": "Access Denied"}},
        )
        res = drainer.drain_destination(
            dest, cfg, once=True, ignore_backoff=True, client=self.client
        )
        self.assertEqual((res["outcome"], res["last_error"]), ("rejected", "HTTP 403: Access Denied"))
        return str(res["last_error"])

    def test_a_lock_wait_timeout_does_not_replace_a_refusal_or_outlive_the_wait(self) -> None:
        """The drain that gave up says why; the status keeps a refusal, and only that."""
        self._require_flock()
        for refused in (False, True):
            with self.subTest(refused=refused):
                cfg, dest = self._queue(f"ds_wait_{refused}", 1)
                if refused:
                    reason = self._refuse_queued_rows(cfg, dest)
                else:
                    reason = None
                    for path in spool.list_pending_files(dest):
                        path.unlink()
                with drainer.acquire_dest_lock(dest) as holder:
                    self.assertTrue(holder)
                    res = self._wait_drain(dest, cfg, 0.05, _ScriptedDrainerClock())
                    waited = spool.read_drain_status(dest)
                    # As the drain that holds the lock ends, with nothing sent.
                    drainer._persist_drain_status(
                        dest,
                        drainer._new_drain_stats(dest),
                        dest_lock_release=holder.release,
                        lease_id=holder.holder_lease_id,
                    )
                    held = spool.read_drain_status(dest)
                self.assertEqual((res["outcome"], res["last_error"]), ("locked", "lock_wait_timeout"))
                self.assertEqual(
                    (waited["outcome"], waited["last_error"]),
                    ("locked", reason or "lock_wait_timeout"),
                )
                self.assertEqual((held["outcome"], held["last_error"]), ("idle", reason))
                later = drainer.drain_destination(dest, cfg, once=True, client=self.client)
                self.assertEqual((later["outcome"], later["last_error"]), ("idle", None))
                self.assertEqual(spool.read_drain_status(dest)["last_error"], reason)

    def test_the_status_repair_keeps_the_last_error_it_first_wrote(self) -> None:
        """A late "locked" record does not change last_error in the record put back over it."""
        for refused in (False, True):
            for late_error in (None, "lock_wait_timeout"):
                with self.subTest(refused=refused, late_error=late_error):
                    cfg, dest = self._queue(f"ds_repair_{refused}_{late_error}", 1)
                    reason = self._refuse_queued_rows(cfg, dest) if refused else None
                    calls: list[Path] = []

                    @contextlib.contextmanager
                    def _busy_then_overwritten(d: Path, **kwargs: Any) -> Any:
                        calls.append(d)
                        if len(calls) == 1:
                            yield False
                            return
                        written = spool.read_drain_status(d)
                        self.assertEqual((written["outcome"], written["last_error"]), ("idle", reason))
                        spool.write_drain_status(
                            d, {**written, "outcome": "locked", "last_error": late_error}
                        )
                        yield True

                    with drainer.acquire_dest_lock(dest) as holder, mock.patch.object(
                        drainer, "_acquire_status_lock", side_effect=_busy_then_overwritten
                    ):
                        self.assertTrue(
                            drainer._persist_drain_status(
                                dest,
                                drainer._new_drain_stats(dest),
                                dest_lock_release=holder.release,
                                lease_id=holder.holder_lease_id,
                            )
                        )
                    self.assertEqual(len(calls), 2)
                    status = spool.read_drain_status(dest)
                    self.assertEqual((status["outcome"], status["last_error"]), ("idle", reason))

    def test_all_destinations_share_one_deadline_while_every_lock_stays_held(self) -> None:
        self._require_flock()
        cfg, dest_a = self._queue("ds_a", 2)
        _, dest_b = self._queue("ds_b", 3)
        with drainer.acquire_dest_lock(dest_a) as hold_a, drainer.acquire_dest_lock(
            dest_b
        ) as hold_b:
            self.assertTrue(hold_a and hold_b)
            with mock.patch.object(drainer, "time", self.clock):
                res_a, res_b = drainer.drain_destinations_with_wait(
                    [dest_a, dest_b], cfg, timeout_s=3.0, client=self.client
                )
        self.assertEqual((res_a["outcome"], res_a["last_error"]), ("locked", "lock_wait_timeout"))
        self.assertEqual(res_a["lock_wait_s"], 3.0)
        # The budget is spent before dest_b: its queue is reported, not waited on.
        self.assertEqual((res_b["outcome"], res_b["last_error"]), ("timeout", "drain_timeout"))
        self.assertEqual(res_b["pending_remaining"], 3)
        self.assertEqual((res_b["lock_wait_s"], res_b["lock_wait_timed_out"]), (0.0, False))
        self.assertIsNone(spool.read_drain_status(dest_b))
        self.assertLess(self.clock.elapsed(), 3.1)
        self.assertEqual(self.server.requests, [])

    def test_all_destinations_split_the_budget_left_after_an_earlier_wait(self) -> None:
        self._require_flock()
        cfg, dest_a = self._queue("ds_c", 2)
        _, dest_b = self._queue("ds_d", 1)
        with drainer.acquire_dest_lock(dest_a) as hold_a, drainer.acquire_dest_lock(
            dest_b
        ) as hold_b:
            self.assertTrue(hold_a and hold_b)
            self.clock.at(1.0, hold_a.release)
            with mock.patch.object(drainer, "time", self.clock):
                res_a, res_b = drainer.drain_destinations_with_wait(
                    [dest_a, dest_b], cfg, timeout_s=3.0, client=self.client
                )
        self.assertEqual((res_a["outcome"], res_a["rows_sent"]), ("ok", 2))
        self.assertEqual(res_a["lock_wait_s"], 1.0)
        self.assertEqual((res_b["outcome"], res_b["last_error"]), ("locked", "lock_wait_timeout"))
        self.assertEqual(res_b["lock_wait_s"], 2.0)
        self.assertEqual(res_b["pending_remaining"], 1)
        self.assertLess(self.clock.elapsed(), 3.1)
        self.assertEqual(self._inserted_ids(), ["evt-ds_c-0", "evt-ds_c-1"])

    def test_lock_freed_only_at_the_deadline_reports_the_queue_unsent(self) -> None:
        self._require_flock()
        for dataset, queued, outcome, last_error in (
            ("ds_edge", 2, "timeout", "drain_timeout"),
            ("ds_edge_empty", 0, "idle", None),
        ):
            with self.subTest(queued=queued):
                cfg, dest = self._queue(dataset, max(queued, 1))
                if not queued:
                    for path in spool.list_pending_files(dest):
                        path.unlink()
                clock = _ScriptedDrainerClock()
                with drainer.acquire_dest_lock(dest) as holder:
                    self.assertTrue(holder)
                    clock.at(0.99, holder.release)
                    res = self._wait_drain(dest, cfg, 1.0, clock=clock)
                self.assertEqual((res["outcome"], res["last_error"]), (outcome, last_error))
                self.assertEqual(res["pending_remaining"], queued)
                self.assertTrue(res["pending_count_complete"])
                self.assertFalse(res["scan_timed_out"])
                self.assertFalse(res["lock_wait_timed_out"])
        self.assertEqual(self.server.requests, [])

    def test_zero_budget_reports_queues_without_locking_sleeping_or_sending(self) -> None:
        cfg, dest = self._queue("ds_zero", 2)
        missing = self.spool_root / "dest-missing"
        with mock.patch.object(
            drainer, "acquire_dest_lock", side_effect=AssertionError("lock touched")
        ):
            with mock.patch.object(drainer, "time", self.clock):
                res, res_missing = drainer.drain_destinations_with_wait(
                    [dest, missing], cfg, timeout_s=0, client=self.client
                )
        self.assertEqual(
            (res["outcome"], res["last_error"], res["pending_remaining"]),
            ("timeout", "drain_timeout", 2),
        )
        self.assertEqual((res["lock_wait_s"], res["lock_wait_timed_out"]), (0.0, False))
        self.assertEqual((res_missing["outcome"], res_missing["pending_remaining"]), ("idle", 0))
        self.assertIsNone(spool.read_drain_status(dest))
        self.assertEqual(self.clock.sleeps, [])
        self.assertEqual(self.server.requests, [])
        self.assertEqual(len(spool.list_pending_files(dest)), 2)

    def test_lockless_platforms_drain_without_waiting_or_spinning(self) -> None:
        cfg, dest = self._queue("ds_lockless", 2)
        with mock.patch.object(drainer, "fcntl", None):
            res = self._wait_drain(dest, cfg, 30.0)
            with mock.patch.object(drainer, "time", self.clock):
                (again,) = drainer.drain_destinations_with_wait(
                    [dest], cfg, timeout_s=30.0, client=self.client
                )
        self.assertEqual(self.clock.sleeps, [])
        self.assertEqual(self.clock.elapsed(), 0.0)
        self.assertEqual((res["outcome"], res["rows_sent"]), ("ok", 2))
        self.assertEqual((res["lock_wait_s"], res["lock_wait_timed_out"]), (0.0, False))
        self.assertEqual((again["outcome"], again["pending_remaining"]), ("idle", 0))

    def test_wait_still_refuses_to_send_dry_run_envelopes(self) -> None:
        self._require_flock()
        cfg, dest = self._queue("ds_dry", 1)
        (env_path,) = spool.list_pending_files(dest)
        envelope = spool.read_envelope(env_path)
        envelope["dry_run"] = True
        spool.write_envelope_atomic(dest, envelope, filename=env_path.name)
        with drainer.acquire_dest_lock(dest) as holder:
            self.assertTrue(holder)
            self.clock.at(0.2, holder.release)
            res = self._wait_drain(dest, cfg, 30.0)
        self.assertEqual(
            (res["outcome"], res["last_error"]), ("dry_run", "dry_run_envelope_detected")
        )
        self.assertEqual(res["pending_remaining"], 1)
        self.assertFalse(res["lock_wait_timed_out"])
        self.assertEqual(self.server.requests, [])
        self.assertEqual(len(spool.list_pending_files(dest)), 1)


class SqlArtifactsTests(unittest.TestCase):
    def test_ddl_has_exact_17_columns_partition_and_cluster(self) -> None:
        ddl = (_PLUGIN_ROOT / "sql" / "agent_events_ddl.sql").read_text(encoding="utf-8")
        self.assertIn("Licensed under the Apache License, Version 2.0", "\n".join(ddl.splitlines()[:25]))
        for col in EXPECTED_17_COLUMNS:
            self.assertRegex(ddl, rf"(?m)^\s+{re.escape(col)}\s+")
        self.assertIn("PARTITION BY DATE(timestamp)", ddl)
        self.assertIn("CLUSTER BY event_type, agent, user_id;", ddl)
        self.assertIn("ADD COLUMN IF NOT EXISTS event_id STRING;", ddl)

    def test_sample_queries_cte_names_do_not_shadow_columns(self) -> None:
        sql = (_PLUGIN_ROOT / "sql" / "sample_queries.sql").read_text(encoding="utf-8")
        self.assertIn("Licensed under the Apache License, Version 2.0", "\n".join(sql.splitlines()[:25]))
        self.assertIn("bigquery-agent-analytics-antigravity", sql)
        cte_names = re.findall(r"(?i)(?:\bWITH|,)\s+([A-Za-z_][A-Za-z0-9_]*)\s+AS\s*\(", sql)
        self.assertGreaterEqual(len(cte_names), 5)
        reserved_cols = {c.lower() for c in EXPECTED_17_COLUMNS} | {
            "agy_project",
            "model",
            "tool_name",
            "turns",
            "events",
            "responses",
            "tools",
        }
        for name in cte_names:
            self.assertTrue(
                name.lower().endswith("_cte"),
                f"CTE name {name!r} should end with '_cte' to avoid column shadowing",
            )
            self.assertNotIn(
                name.lower(),
                reserved_cols,
                f"CTE name {name!r} shadows a column or common alias",
            )

    def test_sample_queries_collapse_provisional_transcript_pending_tool_rows(self) -> None:
        sql = (_PLUGIN_ROOT / "sql" / "sample_queries.sql").read_text(encoding="utf-8")
        # Split into individual SQL statements (ignoring comment-only trailers).
        statements = [
            stmt.strip()
            for stmt in sql.split(";")
            if any(
                line.strip() and not line.strip().startswith("--")
                for line in stmt.splitlines()
            )
        ]
        self.assertEqual(len(statements), 7)

        tool_touching_checked = 0
        for idx, stmt in enumerate(statements, 1):
            # Every query deduplicates by event_id first.
            self.assertIn("PARTITION BY event_id", stmt, f"Query {idx} missing event_id dedup")
            # Queries restricted strictly to LLM_RESPONSE do not touch TOOL_COMPLETED.
            if "WHERE event_type = 'LLM_RESPONSE'" in stmt:
                continue
            tool_touching_checked += 1
            self.assertIn(
                "JSON_VALUE(attributes, '$.step_index')",
                stmt,
                f"Query {idx} missing step_index collapse for TOOL_COMPLETED",
            )
            self.assertIn(
                "JSON_VALUE(attributes, '$.transcript_pending') = 'true'",
                stmt,
                f"Query {idx} missing transcript_pending preference rule",
            )
            self.assertRegex(
                stmt,
                r"PARTITION BY\s+session_id,\s*event_type,\s*JSON_VALUE\(attributes,\s*'\$\.step_index'\)",
                f"Query {idx} missing canonical (session_id, event_type, step_index) partition",
            )
            self.assertRegex(
                stmt,
                r"CASE\s+WHEN\s+JSON_VALUE\(attributes,\s*'\$\.transcript_pending'\)\s*=\s*'true'\s+THEN\s+1\s+ELSE\s+0\s+END\s+ASC",
                f"Query {idx} must prefer authoritative row (0) over transcript_pending (1)",
            )
        # Queries 1, 4, 5, 6, 7 all touch TOOL_COMPLETED rows.
        self.assertEqual(tool_touching_checked, 5)


if __name__ == "__main__":
    unittest.main()
