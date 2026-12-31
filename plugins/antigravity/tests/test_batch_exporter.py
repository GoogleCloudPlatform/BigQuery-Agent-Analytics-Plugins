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

"""Tests for the opt-in load-job transport in ``batch_exporter``.

A loopback server plays the BigQuery endpoints the exporter calls (the
multipart ``jobs.insert`` upload, ``jobs.get``, ``datasets.get`` and
``tables.insert``) and records every request. Clocks and ``sleep`` are
injected fakes: no test sleeps, and none asserts on elapsed time.
"""

from __future__ import annotations

import atexit
import collections
import contextlib
import dataclasses
import email.parser
import email.policy
import errno
import hashlib
import http.server
import inspect
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from typing import Any
from unittest import mock
from urllib.parse import parse_qs, urlsplit

_SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import batch_exporter  # noqa: E402
import bigquery_rest  # noqa: E402
import drainer  # noqa: E402
import sanitize  # noqa: E402
import schema  # noqa: E402
import spool  # noqa: E402
import state  # noqa: E402

BatchPass = batch_exporter.BatchPass
JobOutcome = batch_exporter.JobOutcome

_PROJECT = "test-gcp-proj"
_DATASET = "agent_analytics"
_TABLE = "agent_events"
_SEAL = "0123456789abcdef0123456789abcdef"
_JOB0 = f"bqaa_agy_{_SEAL}_a0"
_JOB1 = f"bqaa_agy_{_SEAL}_a1"
_ATTRIBUTION = "bigquery-agent-analytics-antigravity/0.1.0"
_TIMESTAMP = "2026-12-01T08:00:00.000000Z"
_DESTINATION = {
    "project": _PROJECT,
    "dataset": _DATASET,
    "table": _TABLE,
    "location": "EU",
    "auto_create_table": True,
}
# Built from two pieces: no file of the repository holds a contiguous token-shaped literal.
_FAKE_OAUTH_TOKEN = "ya29" + ".a0AfH6SMBsecretvalue1234567"
_SECRET_TEXT = f"Bearer abc.def.ghi-secret-1234 {_FAKE_OAUTH_TOKEN} password=hunter2-secret"
_SECRETS = ("abc.def.ghi-secret-1234", _FAKE_OAUTH_TOKEN, "hunter2-secret")
_IO_NAMES = (
    "_http_post", "_save_manifest", "_drop_manifest", "_unlink", "_write_dead_letter",
    "_write_uncertain", "_save_completed", "_rewrite_pending", "_move_aside", "_give_back",
)
_TABLE_404 = f"Not found: Table {_PROJECT}:{_DATASET}.{_TABLE}"
_DATASET_404 = f"Not found: Dataset {_PROJECT}:{_DATASET}"
# Spelled out here, as the file names above: a change of either is a change of the
# layout on disk.
_UNCERTAIN_DIR = "load-uncertain"
_COMPLETED = ".load_completed.json"

# The NDJSON line of _row("a-0") and the jobs.insert resource of _JOB0, spelled
# out here so that a change of the wire format fails a test instead of being
# copied from the module under test.
_LINE_A0 = (
    b'{"timestamp":"2026-12-01T08:00:00.000000Z","event_id":"a-0",'
    b'"event_type":"LLM_RESPONSE","agent":"demo-proj","session_id":"conv-123",'
    b'"invocation_id":"inv-1","trace_id":"'
    + b"a" * 32
    + b'","span_id":"'
    + b"b" * 16
    + b'","content":{"text":"hello"},"content_parts":[],'
    b'"attributes":{"model":"test-model"},"latency_ms":{"total_ms":5},'
    b'"status":"OK","is_truncated":false}\n'
)
# The id of _row("a-0") in the table above: 24 hex digits of the SHA-256 of
# b"test-gcp-proj\0agent_analytics\0agent_events\0e\0a-0". Spelled out as well.
_ID_A0 = "b2662c43033c8782b5d91100"
_JOB0_JSON = (
    b'{"configuration":{"labels":{"bqaa_plugin":"antigravity",'
    b'"bqaa_plugin_version":"0-1-0"},"load":{"autodetect":false,'
    b'"createDisposition":"CREATE_NEVER","destinationTable":{"datasetId":'
    b'"agent_analytics","projectId":"test-gcp-proj","tableId":"agent_events"},'
    b'"ignoreUnknownValues":true,"maxBadRecords":0,'
    b'"sourceFormat":"NEWLINE_DELIMITED_JSON","writeDisposition":"WRITE_APPEND"}},'
    b'"jobReference":{"jobId":"bqaa_agy_0123456789abcdef0123456789abcdef_a0",'
    b'"location":"EU","projectId":"test-gcp-proj"}}'
)


def _row(event_id: str, **overrides: Any) -> dict[str, Any]:
    """A full 17-column spooled row, JSON columns as JSON text."""
    row: dict[str, Any] = {
        "timestamp": _TIMESTAMP,
        "event_id": event_id,
        "event_type": "LLM_RESPONSE",
        "agent": "demo-proj",
        "session_id": "conv-123",
        "invocation_id": "inv-1",
        "user_id": None,
        "trace_id": "a" * 32,
        "span_id": "b" * 16,
        "parent_span_id": None,
        "content": json.dumps({"text": "hello"}),
        "content_parts": [],
        "attributes": json.dumps({"model": "test-model"}),
        "latency_ms": json.dumps({"total_ms": 5}),
        "status": "OK",
        "error_message": None,
        "is_truncated": False,
    }
    row.update(overrides)
    return row


def _rows(prefix: str, n: int, **overrides: Any) -> list[dict[str, Any]]:
    return [_row(f"{prefix}-{i}", **overrides) for i in range(n)]


def _big_rows(prefix: str, n: int, chars: int) -> list[dict[str, Any]]:
    return _rows(prefix, n, content=json.dumps({"text": "x" * chars}))


def _rows_sha256(rows: list[dict[str, Any]]) -> str:
    """The digest a manifest and the record of ended batches keep for these rows."""
    lines = b"".join(batch_exporter.ndjson_line(row) for row in rows)
    return hashlib.sha256(lines).hexdigest()


def _row_id(event_id: str, table: str = _TABLE) -> str:
    """The id a manifest and the record keep for the row of one event."""
    key = f"{_PROJECT}\0{_DATASET}\0{table}\0e\0{event_id}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]


def _row_ids(rows: list[dict[str, Any]]) -> str:
    return "".join(_row_id(row["event_id"]) for row in rows)


def _row_digests(rows: list[dict[str, Any]]) -> str:
    return "".join(
        hashlib.sha256(batch_exporter.ndjson_line(row)).hexdigest()[:16] for row in rows
    )


def _seal_job(n: int) -> str:
    """The first job id of the nth batch a test seals."""
    return _JOB0 if n == 1 else f"bqaa_agy_{n:032x}_a0"


def _extract(envelope: dict[str, Any], cfg: Any) -> tuple[Any, ...]:
    """Stand-in for the drainer's ``_extract_destination``: envelope metadata only."""
    meta = envelope.get("destination") or {}
    return (
        meta.get("project"),
        meta.get("dataset"),
        meta.get("table"),
        bool(meta.get("auto_create_table", True)),
        meta.get("partition_expiration_days"),
    )


def _error(code: int, message: str, reason: str) -> dict[str, Any]:
    return {
        "error": {
            "code": code,
            "message": message,
            "errors": [{"reason": reason, "message": message}],
        }
    }


def _resp(status: int, body: Any) -> Any:
    text = body if isinstance(body, str) else json.dumps(body)
    return bigquery_rest.HttpResponse(status=status, text=text)


class _Crash(BaseException):
    """Stands for the process dying at one point of a call."""


class _Clock:
    """Fake wall and monotonic clocks; ``sleep`` only moves them."""

    def __init__(self) -> None:
        self.wall = 1_800_000_000.0
        self.mono = 1_000.0
        self.sleeps: list[float] = []

    def now(self) -> float:
        return self.wall

    def monotonic(self) -> float:
        return self.mono

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.advance(seconds)

    def advance(self, seconds: float) -> None:
        self.wall += seconds
        self.mono += seconds


_ROUTES = (
    ("POST", "upload", re.compile(r"(.*)/upload/bigquery/v2/projects/([^/]+)/jobs")),
    ("POST", "tables", re.compile(r"(.*)/bigquery/v2/projects/([^/]+)/datasets/([^/]+)/tables")),
    ("POST", "probe", re.compile(r"(.*)/bigquery/v2/probe")),
    ("GET", "job", re.compile(r"(.*)/bigquery/v2/projects/([^/]+)/jobs/([^/]+)")),
    ("GET", "dataset", re.compile(r"(.*)/bigquery/v2/projects/([^/]+)/datasets/([^/]+)")),
)


def _parse_upload(content_type: str, body: bytes) -> dict[str, Any]:
    """The job and rows of a multipart/related upload, or ``{"bad": why}``."""
    head = b"Content-Type: " + content_type.encode("latin-1") + b"\r\nMIME-Version: 1.0\r\n\r\n"
    message = email.parser.BytesParser(policy=email.policy.compat32).parsebytes(head + body)
    if not message.is_multipart():
        return {"bad": "not multipart"}
    parts = message.get_payload()
    if len(parts) != 2:
        return {"bad": f"{len(parts)} parts"}
    if [p.get_content_type() for p in parts] != ["application/json", "application/octet-stream"]:
        return {"bad": "part types"}
    try:
        job = json.loads(parts[0].get_payload(decode=True).decode("utf-8"))
        payload = parts[1].get_payload(decode=True)
        lines = payload.split(b"\n")
        if lines[-1] != b"":
            return {"bad": "the rows do not end with a newline"}
        rows = [json.loads(line.decode("utf-8")) for line in lines[:-1]]
    except (ValueError, AttributeError) as exc:
        return {"bad": str(exc)}
    return {"job": job, "payload": payload, "rows": rows}


class _FakeJobs:
    """Loopback stand-in for the BigQuery endpoints of a load job.

    Faults are queued per route: ``("status", code, body)`` answers without
    doing anything; ``("redirect", url)`` answers 302; ``("drop",)`` does the
    work, then closes the connection without a reply.
    """

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.reset()
        fake = self

        class Handler(http.server.BaseHTTPRequestHandler):
            disable_nagle_algorithm = True

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

            def do_GET(self) -> None:  # noqa: N802
                fake._serve(self)

            def do_POST(self) -> None:  # noqa: N802
                fake._serve(self)

        class _LoopbackHTTPServer(http.server.ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

            def server_bind(self) -> None:
                http.server.socketserver.TCPServer.server_bind(self)
                self.server_name, self.server_port = self.server_address[:2]

        self.httpd = _LoopbackHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.origin = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(
            target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self.thread.start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=10)

    def reset(self) -> None:
        with self.lock:
            self.requests = []
            self.table = []
            self.jobs = {}
            self.faults = collections.defaultdict(list)
            self.next_job_errors = []
            self.table_exists = True
            self.tables_insert_creates = True
            self.dataset_exists = True
            self.location = "EU"
            self.running_gets = 2
            self.reply_done = False
            self.output_rows = None
            self.omit_statistics = False
            self.hide = 0

    def of(self, route: str) -> list[dict[str, Any]]:
        with self.lock:
            return [r for r in self.requests if r["route"] == route]

    def _serve(self, handler: Any) -> None:
        split = urlsplit(handler.path)
        length = int(handler.headers.get("Content-Length") or 0)
        body = handler.rfile.read(length) if length else b""
        headers: dict[str, list[str]] = {}
        for name, value in handler.headers.items():
            headers.setdefault(name.lower(), []).append(value)
        route, match = "other", None
        for method, name, pattern in _ROUTES:
            found = pattern.fullmatch(split.path)
            if found and method == handler.command:
                route, match = name, found
                break
        record: dict[str, Any] = {
            "method": handler.command,
            "path": split.path,
            "query": parse_qs(split.query),
            "headers": headers,
            "body": body,
            "route": route,
        }
        if route == "upload":
            record["upload"] = _parse_upload((headers.get("content-type") or [""])[0], body)
        with self.lock:
            self.requests.append(record)
            queue = self.faults.get(route)
            fault = queue.pop(0) if queue else None
            if fault is None or fault[0] == "drop":
                status, payload = self._process(route, match, record)
            elif fault[0] == "status":
                status, payload = fault[1], fault[2]
            else:
                status, payload = 302, fault[1]
        if fault is not None and fault[0] == "drop":
            handler.close_connection = True
            return
        if fault is not None and fault[0] == "redirect":
            handler.send_response(302)
            handler.send_header("Location", payload)
            handler.send_header("Content-Length", "0")
            handler.end_headers()
            return
        self._reply(handler, status, payload)

    def dispatch(
        self,
        method: str,
        url: str,
        *,
        headers: Any = None,
        body: bytes | None = None,
    ) -> bigquery_rest.HttpResponse:
        """In-process equivalent of ``_serve`` avoiding loopback sockets and threads."""
        split = urlsplit(url)
        raw_body = body or b""
        hdrs: dict[str, list[str]] = {}
        for name, value in (headers or {}).items():
            hdrs.setdefault(name.lower(), []).append(value)
        route, match = "other", None
        for route_method, name, pattern in _ROUTES:
            found = pattern.fullmatch(split.path)
            if found and route_method == method.upper():
                route, match = name, found
                break
        record: dict[str, Any] = {
            "method": method.upper(),
            "path": split.path,
            "query": parse_qs(split.query),
            "headers": hdrs,
            "body": raw_body,
            "route": route,
        }
        if route == "upload":
            record["upload"] = _parse_upload((hdrs.get("content-type") or [""])[0], raw_body)
        with self.lock:
            self.requests.append(record)
            queue = self.faults.get(route)
            fault = queue.pop(0) if queue else None
            if fault is None or fault[0] == "drop":
                status, payload = self._process(route, match, record)
            elif fault[0] == "status":
                status, payload = fault[1], fault[2]
            else:
                status, payload = 302, fault[1]
        if fault is not None and fault[0] == "drop":
            raise bigquery_rest.TransportError("Remote end closed connection without response")
        if fault is not None and fault[0] == "redirect":
            return bigquery_rest.HttpResponse(
                status=302, text="", headers={"location": str(payload), "content-length": "0"}
            )
        if isinstance(payload, (dict, list)):
            text = json.dumps(payload)
            content_type = "application/json; charset=UTF-8"
        else:
            text = str(payload)
            content_type = "text/html; charset=UTF-8"
        return bigquery_rest.HttpResponse(
            status=status,
            text=text,
            headers={
                "content-type": content_type,
                "content-length": str(len(text.encode("utf-8"))),
            },
        )

    @staticmethod
    def _reply(handler: Any, status: int, payload: Any) -> None:
        if isinstance(payload, (dict, list)):
            data = json.dumps(payload).encode("utf-8")
            content_type = "application/json; charset=UTF-8"
        else:
            data = str(payload).encode("utf-8")
            content_type = "text/html; charset=UTF-8"
        handler.send_response(status)
        handler.send_header("Content-Type", content_type)
        handler.send_header("Content-Length", str(len(data)))
        handler.end_headers()
        handler.wfile.write(data)

    def _process(self, route: str, match: Any, record: dict[str, Any]) -> tuple[int, Any]:
        if route == "upload":
            return self._upload(record["upload"])
        if route == "job":
            return self._get_job(match.group(2), match.group(3))
        if route == "dataset":
            if not self.dataset_exists:
                return 404, _error(404, _DATASET_404, "notFound")
            reference = {"projectId": match.group(2), "datasetId": match.group(3)}
            body: dict[str, Any] = {"kind": "bigquery#dataset", "datasetReference": reference}
            if self.location is not None:
                body["location"] = self.location
            return 200, body
        if route == "tables":
            if self.tables_insert_creates:
                self.table_exists = True
            return 200, {"kind": "bigquery#table"}
        if route == "probe":
            return 200, {}
        return 404, _error(404, "Not found: " + record["path"], "notFound")

    def _upload(self, parsed: dict[str, Any]) -> tuple[int, Any]:
        if "bad" in parsed:
            return 400, _error(400, "bad upload: " + parsed["bad"], "invalid")
        reference = parsed["job"].get("jobReference") or {}
        job_id = reference.get("jobId")
        if job_id in self.jobs:
            message = f"Already Exists: Job {reference.get('projectId')}:{job_id}"
            return 409, _error(409, message, "duplicate")
        if self.next_job_errors:
            error = self.next_job_errors.pop(0)
        elif not self.table_exists:
            error = ("notFound", _TABLE_404)
        else:
            error = None
        if error is None:
            self.table.extend(parsed["rows"])  # one job, one commit: all rows or none
        self.jobs[job_id] = {
            "reference": reference,
            "rows": len(parsed["rows"]),
            "gets": 0,
            "error": error,
        }
        return 200, self._job_body(job_id, "DONE" if self.reply_done else "PENDING")

    def _get_job(self, project: str, job_id: str) -> tuple[int, Any]:
        missing = _error(404, f"Not found: Job {project}:{job_id}", "notFound")
        job = self.jobs.get(job_id)
        if job is None:
            return 404, missing
        if self.hide > 0:
            self.hide -= 1
            return 404, missing
        job["gets"] += 1
        if job["gets"] > self.running_gets:
            state = "DONE"
        elif job["gets"] == 1:
            state = "PENDING"
        else:
            state = "RUNNING"
        return 200, self._job_body(job_id, state)

    def _job_body(self, job_id: str, state: str) -> dict[str, Any]:
        job = self.jobs[job_id]
        status: dict[str, Any] = {"state": state}
        body: dict[str, Any] = {
            "kind": "bigquery#job",
            "jobReference": job["reference"],
            "status": status,
        }
        if state != "DONE":
            return body
        if job["error"] is not None:
            reason, message = job["error"]
            status["errorResult"] = {"reason": reason, "message": message}
            status["errors"] = [{"reason": reason, "message": message}]
        elif not self.omit_statistics:
            rows = str(job["rows"]) if self.output_rows is None else self.output_rows
            body["statistics"] = {"load": {"outputRows": rows}}
        return body


class _IoTap:
    """Wraps the eight I/O functions: counts their calls, and can crash at one."""

    def __init__(self, test: unittest.TestCase) -> None:
        self.calls = collections.Counter()
        self.target = None
        self.fired = 0
        for name in _IO_NAMES:
            wrapper = self._wrap(name, getattr(batch_exporter, name))
            patcher = mock.patch.object(batch_exporter, name, wrapper)
            patcher.start()
            test.addCleanup(patcher.stop)

    def _wrap(self, name: str, real: Any) -> Any:
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            self.calls[name] += 1
            spot = (name, self.calls[name])
            armed = self.target is not None and self.target[:2] == spot
            if armed and self.target[2] == "before":
                self.fired += 1
                raise _Crash(f"before {name} call {spot[1]}")
            result = real(*args, **kwargs)
            if armed:
                self.fired += 1
                raise _Crash(f"after {name} call {spot[1]}")
            return result

        return wrapper

    def arm(self, name: str, n: int, when: str) -> None:
        """Crash once, ``when`` ("before" or "after") the nth call of ``name``."""
        self.calls.clear()
        self.fired = 0
        self.target = (name, n, when)

    def count_only(self) -> None:
        self.calls.clear()
        self.fired = 0
        self.target = None


_MODULE_SERVER: _FakeJobs | None = None


def _get_module_server() -> _FakeJobs:
    global _MODULE_SERVER
    if _MODULE_SERVER is None:
        _MODULE_SERVER = _FakeJobs()
    return _MODULE_SERVER


def _close_module_server() -> None:
    global _MODULE_SERVER
    server = _MODULE_SERVER
    _MODULE_SERVER = None
    if server is not None:
        server.close()


atexit.register(_close_module_server)


def tearDownModule() -> None:  # noqa: N802
    _close_module_server()


class _ExporterTestBase(unittest.TestCase):
    """A destination directory, a fake BigQuery, a fake clock and a client."""

    _shared_server: _FakeJobs | None = None
    _use_real_http: bool = False

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        server = _get_module_server()
        cls._shared_server = server
        # Throwaway tempdirs in unit tests do not need hardware disk barriers; skipping
        # per-write fsync keeps CI well within runner time limits on virtualized disks.
        for target, attr in ((os, "fsync"), (spool, "_fsync_dir")):
            patcher = mock.patch.object(target, attr, lambda *_args, **_kwargs: None)
            patcher.start()
            cls.addClassCleanup(patcher.stop)
        if not cls._use_real_http:
            real_http_request = bigquery_rest.http_request
            origin_prefix = server.origin + "/"

            def fast_http_request(
                method: str,
                url: str,
                *,
                headers: Any = None,
                body: bytes | None = None,
                timeout_s: float = bigquery_rest.DEFAULT_HTTP_TIMEOUT_S,
                per_op_timeout_s: float | None = None,
                ssl_context: Any = None,
                max_response_bytes: int = bigquery_rest.MAX_RESPONSE_BYTES,
            ) -> bigquery_rest.HttpResponse:
                if url.startswith(origin_prefix):
                    return server.dispatch(method, url, headers=headers, body=body)
                return real_http_request(
                    method,
                    url,
                    headers=headers,
                    body=body,
                    timeout_s=timeout_s,
                    per_op_timeout_s=per_op_timeout_s,
                    ssl_context=ssl_context,
                    max_response_bytes=max_response_bytes,
                )

            http_patcher = mock.patch.object(bigquery_rest, "http_request", fast_http_request)
            http_patcher.start()
            cls.addClassCleanup(http_patcher.stop)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._shared_server = None
        super().tearDownClass()

    def setUp(self) -> None:
        batch_exporter._MEMORY_BACKOFF.clear()
        self.addCleanup(batch_exporter._MEMORY_BACKOFF.clear)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        server = self._shared_server
        if server is None:
            server = _FakeJobs()
            self.addCleanup(server.close)
        else:
            server.reset()
            self.addCleanup(server.reset)
        self.server = server
        self.tokens = 0
        self.client = self._client()
        self.cfg = types.SimpleNamespace(
            load_job_interval_s=300,
            load_job_max_bytes=batch_exporter.DEFAULT_MAX_BYTES,
            load_job_project="",
        )
        self.dests = 0
        self._fresh()
        # The state machine is tested on every OS of the matrix, also without fcntl.
        lock = mock.patch.object(batch_exporter, "_EXCLUSIVE_LOCK", True)
        lock.start()
        self.addCleanup(lock.stop)

    def _client(self, fetch: Any = None) -> Any:
        def next_token() -> str:
            self.tokens += 1
            return f"tok-secret-{self.tokens:04d}"

        provider = bigquery_rest.TokenProvider(token_fetcher=fetch or next_token)
        return bigquery_rest.BigQueryRestClient(
            token_provider=provider,
            api_base=self.server.origin + "/bigquery/v2",
            http_timeout_s=5.0,
        )

    def _fresh(self) -> None:
        """A new destination directory, server state, clock and seal sequence."""
        self.dests += 1
        self.dest = self.root / f"dest-{self.dests}"
        self.dest.mkdir(mode=0o700)
        self.server.reset()
        self.clock = _Clock()
        self.seals = 0
        self.stats = drainer._new_drain_stats(self.dest)
        batch_exporter._MEMORY_BACKOFF.clear()

    def _new_seal(self) -> str:
        self.seals += 1
        return _SEAL if self.seals == 1 else f"{self.seals:032x}"

    # -- envelopes -----------------------------------------------------------

    def _envelope_dict(
        self, rows: Any, destination: Any = None, age: float = 400.0, **extra: Any
    ) -> dict[str, Any]:
        envelope: dict[str, Any] = {
            "version": spool.SPOOL_VERSION,
            "destination": dict(_DESTINATION if destination is None else destination),
            "enqueued_at": self.clock.wall - age,
            "attempts": 0,
            "rows": rows,
        }
        envelope.update(extra)
        return envelope

    def _envelope(
        self, name: str, rows: Any, destination: Any = None, age: float = 400.0, **extra: Any
    ) -> Path:
        """Write (or rewrite in place) a pending envelope ``age`` seconds old."""
        envelope = self._envelope_dict(rows, destination, age, **extra)
        spool.write_envelope_atomic(self.dest, envelope, filename=name)
        return self._age(self.dest / name, age)

    def _write_raw(self, name: str, data: bytes, age: float = 400.0) -> Path:
        path = self.dest / name
        path.write_bytes(data)
        return self._age(path, age)

    def _age(self, path: Path, age: float) -> Path:
        mtime = self.clock.wall - age
        os.utime(path, (mtime, mtime))
        return path

    # -- what happened ---------------------------------------------------------

    def _pending(self) -> list[Path]:
        return spool.list_pending_files(self.dest)

    def _pending_names(self) -> list[str]:
        return [path.name for path in self._pending()]

    def _manifest(self) -> Any:
        path = self.dest / batch_exporter.MANIFEST_FILENAME
        if not os.path.lexists(path):
            return None
        return json.loads(path.read_bytes())

    def _dead_letters(self, prefix: str = "dl-") -> list[dict[str, Any]]:
        folder = self.dest / spool.DEAD_LETTER_DIRNAME
        if not folder.is_dir():
            return []
        return [
            json.loads(path.read_bytes())
            for path in sorted(folder.iterdir())
            if path.name.startswith(prefix)
        ]

    def _uncertain_files(self) -> list[Path]:
        folder = self.dest / _UNCERTAIN_DIR
        return sorted(folder.iterdir()) if folder.is_dir() else []

    def _uncertain(self) -> list[dict[str, Any]]:
        return [json.loads(path.read_bytes()) for path in self._uncertain_files()]

    def _record(self) -> Any:
        """The record of ended batches as it is on disk, or None."""
        path = self.dest / _COMPLETED
        if not os.path.lexists(path):
            return None
        return json.loads(path.read_bytes())

    def _record_jobs(self) -> list[tuple[str, str, list[str]]]:
        """(job id, outcome, file names) of each batch in the record, oldest first."""
        record = self._record()
        return [
            (batch["job_id"], batch["outcome"], [entry["name"] for entry in batch["files"]])
            for batch in (record["batches"] if record is not None else [])
        ]

    def _uploads(self) -> list[dict[str, Any]]:
        return [record["upload"] for record in self.server.of("upload")]

    def _upload_ids(self) -> list[str]:
        return [u["job"]["jobReference"]["jobId"] for u in self._uploads() if "job" in u]

    def _table_ids(self) -> list[str]:
        with self.server.lock:
            return [row["event_id"] for row in self.server.table]

    def _job_ids_seen(self) -> set[str]:
        seen = set(self._upload_ids())
        seen.update(record["path"].rsplit("/", 1)[1] for record in self.server.of("job"))
        return seen

    def _assert_loaded_once(self, ids: list[str]) -> None:
        self.assertEqual(sorted(self._table_ids()), sorted(ids))

    def _upload_rows(self) -> list[list[str]]:
        """The event ids of the rows of each upload, in the order the uploads came."""
        return [[row["event_id"] for row in upload["rows"]] for upload in self._uploads()]

    def _rows_of(self, name: str) -> list[str]:
        """The event ids of the rows a pending file holds now."""
        envelope = json.loads((self.dest / name).read_bytes())
        return [row["event_id"] for row in envelope["rows"]]

    def _handled(self) -> tuple[int, int]:
        """What the last call took out because the record of ended batches lists it:
        (rows out of pending files, pending files removed)."""
        return (
            self.stats.get("rows_already_handled", 0),
            self.stats.get("files_already_handled", 0),
        )

    def _due_now(self) -> Any:
        """What a call returns that dropped a manifest and left files of it pending.

        The next call seals them again, and it is due at once: ``wake_at`` is
        now, not None, which would tell the caller that nothing waits.
        """
        return BatchPass((), frozenset(), self.clock.mono, True, True)

    def _files_containing(self, needle: bytes) -> list[str]:
        found = []
        for folder, _, names in os.walk(self.root):
            for name in names:
                path = Path(folder) / name
                if needle in path.read_bytes():
                    found.append(str(path))
        return found

    # -- calls -------------------------------------------------------------------

    def _run(
        self,
        *,
        enabled: bool = True,
        force: bool = False,
        deadline_in: float = 600.0,
        max_retry_age_s: float = 0,
        ignore_backoff: bool = False,
        pending: Any = None,
        extract: Any = None,
        new_seal_id: Any = None,
    ) -> Any:
        self.stats = drainer._new_drain_stats(self.dest)
        return batch_exporter.process_pending(
            self._pending() if pending is None else pending,
            self.dest,
            self.cfg,
            self.client,
            enabled=enabled,
            extract_destination=extract or _extract,
            deadline=self.clock.mono + deadline_in,
            max_retry_age_s=max_retry_age_s,
            stats=self.stats,
            force=force,
            ignore_backoff=ignore_backoff,
            now=self.clock.now,
            monotonic=self.clock.monotonic,
            sleep=self.clock.sleep,
            new_seal_id=new_seal_id or self._new_seal,
        )

    def _until_quiet(self, max_calls: int = 12, **kwargs: Any) -> Any:
        for _ in range(max_calls):
            result = self._run(**kwargs)
            if self._manifest() is None and (not self._pending_names() or not result.did_work):
                return result
            self.clock.advance(700)
        self.fail("the exporter never settled")

    def _run_through_crash(self) -> None:
        for _ in range(20):
            try:
                self._run(force=True)
            except _Crash:
                batch_exporter._MEMORY_BACKOFF.clear()
            if self._manifest() is None and not self._pending_names():
                return
            self.clock.advance(700)
        self.fail("the exporter never finished after a crash")

    # -- local faults --------------------------------------------------------------

    def _unreadable(self, name: str) -> dict[str, bool]:
        """While ``on`` is set, opening ``name`` fails as when no file descriptor is left."""
        real = spool._open_regular_nofollow_read
        switch = {"on": False}

        def flaky(path: Path, *args: Any, **kwargs: Any) -> bytes:
            if switch["on"] and Path(path).name == name:
                cause = OSError(errno.EMFILE, "Too many open files")
                raise spool.SpoolSecurityError(f"Cannot safely open {path}: {cause}") from cause
            return real(path, *args, **kwargs)

        patcher = mock.patch.object(spool, "_open_regular_nofollow_read", flaky)
        patcher.start()
        self.addCleanup(patcher.stop)
        return switch

    def _failing_io(self, name: str, nth: int) -> Any:
        """Makes the nth call of one I/O function fail as on a full disk."""
        real = getattr(batch_exporter, name)
        calls: list[int] = []

        def failing(*args: Any, **kwargs: Any) -> Any:
            calls.append(1)
            if len(calls) == nth:
                raise OSError(errno.ENOSPC, "No space left on device")
            return real(*args, **kwargs)

        return mock.patch.object(batch_exporter, name, failing)


_OK_INSERT = {"jobReference": {"jobId": _JOB0}, "status": {"state": "PENDING"}}
_INVALID_INSERT = "HTTP 200 with an invalid jobs.insert reply"
_INVALID_JOB = "HTTP 200 with an invalid job resource"


def _job_text(**status: Any) -> str:
    return json.dumps({"jobReference": {"jobId": _JOB0}, "status": status})


def _done_text(rows: Any) -> str:
    return json.dumps({
        "jobReference": {"jobId": _JOB0},
        "status": {"state": "DONE"},
        "statistics": {"load": {"outputRows": rows}},
    })


class PureHelperTest(unittest.TestCase):
    """The pure helpers: rows, the job resource, the body, URLs and reply rules."""

    def test_t2_ndjson_line_decodes_the_json_columns(self) -> None:
        text = "line1\nline2 \u2713 \u00e9"
        line = batch_exporter.ndjson_line(
            _row("r-1", content=json.dumps({"text": text}), attributes="null")
        )
        self.assertTrue(line.endswith(b"\n"))
        self.assertEqual(line.count(b"\n"), 1)
        self.assertIn("\u2713 \u00e9".encode("utf-8"), line)
        self.assertNotIn(b"\\u2713", line)
        self.assertIn(b"line1\\nline2", line)
        decoded = json.loads(line)
        self.assertEqual(decoded["content"], {"text": text})
        for key in ("attributes", "user_id", "parent_span_id", "error_message"):
            self.assertNotIn(key, decoded)
        self.assertEqual(decoded["latency_ms"], {"total_ms": 5})
        self.assertEqual(decoded["content_parts"], [])
        self.assertIs(decoded["is_truncated"], False)
        self.assertEqual(batch_exporter.ndjson_line(_row("a-0")), _LINE_A0)

    def test_t2_ndjson_line_refuses_rows_one_job_should_not_carry(self) -> None:
        no_timestamp = _row("t")
        del no_timestamp["timestamp"]
        bad_key = _row("k")
        bad_key[1] = "x"
        cases = {
            "not an object": ["x"],
            "a string": "row",
            "no timestamp": no_timestamp,
            "empty timestamp": _row("t", timestamp=""),
            "timestamp not a string": _row("t", timestamp=5),
            "content_parts": _row("p", content_parts=[{"text": "part"}]),
            "content not text": _row("c", content={"text": "x"}),
            "content not JSON": _row("c", content="{"),
            "content a bare JSON string": _row("c", content='"bare"'),
            "latency_ms not text": _row("l", latency_ms=5),
            "lone surrogate in JSON text": _row("s", content='{"k":"\\ud800"}'),
            "lone surrogate": _row("s", status="\ud800"),
            "NaN in JSON text": _row("n", content='{"k":NaN}'),
            "NaN": _row("n", score=float("nan")),
            "key not a string": bad_key,
        }
        for name, row in cases.items():
            with self.subTest(name):
                with self.assertRaises(ValueError):
                    batch_exporter.ndjson_line(row)

    def test_t2_ndjson_line_drops_null_parts_and_null_json(self) -> None:
        decoded = json.loads(
            batch_exporter.ndjson_line(
                _row("n", content_parts=None, content="null", latency_ms="5")
            )
        )
        self.assertNotIn("content", decoded)
        self.assertNotIn("content_parts", decoded)
        self.assertEqual(decoded["latency_ms"], 5)

    def test_t2_json_columns_match_the_table_schema(self) -> None:
        fields = schema.AGENT_EVENTS_TABLE_SCHEMA["fields"]

        def json_paths(items: Any, prefix: str) -> list[str]:
            found = []
            for field in items:
                path = prefix + field["name"]
                if field.get("type") == "JSON":
                    found.append(path)
                found.extend(json_paths(field.get("fields") or [], path + "."))
            return found

        paths = json_paths(fields, "")
        self.assertEqual(tuple(p for p in paths if "." not in p), batch_exporter.JSON_COLUMNS)
        self.assertEqual([p for p in paths if "." in p], ["content_parts.object_ref.details"])
        self.assertEqual(set(_row("x")), {field["name"] for field in fields})

    def test_job_resource_is_exact_and_sends_no_schema(self) -> None:
        job = batch_exporter.job_resource(
            job_id=_JOB0,
            job_project="billing-proj-1",
            location="asia-northeast1",
            project=_PROJECT,
            dataset=_DATASET,
            table=_TABLE,
        )
        self.assertEqual(job, {
            "jobReference": {
                "projectId": "billing-proj-1",
                "jobId": _JOB0,
                "location": "asia-northeast1",
            },
            "configuration": {
                "labels": {"bqaa_plugin": "antigravity", "bqaa_plugin_version": "0-1-0"},
                "load": {
                    "destinationTable": {
                        "projectId": _PROJECT,
                        "datasetId": _DATASET,
                        "tableId": _TABLE,
                    },
                    "sourceFormat": "NEWLINE_DELIMITED_JSON",
                    "writeDisposition": "WRITE_APPEND",
                    "createDisposition": "CREATE_NEVER",
                    "ignoreUnknownValues": True,
                    "maxBadRecords": 0,
                    "autodetect": False,
                },
            },
        })
        self.assertNotIn("schema", json.dumps(job))

    def test_label_version_is_a_valid_label_value(self) -> None:
        self.assertEqual(bigquery_rest.CLIENT_ATTRIBUTION, _ATTRIBUTION)
        self.assertEqual(batch_exporter._label_version(), "0-1-0")
        with mock.patch.object(bigquery_rest, "CLIENT_ATTRIBUTION", "x/1.2.3-RC+build.7"):
            self.assertEqual(batch_exporter._label_version(), "1-2-3-rc-build-7")

    def test_multipart_body_layout(self) -> None:
        body = batch_exporter.multipart_body({"b": 1, "a": "\u00e9"}, b"x\ny\n", "bnd")
        self.assertEqual(
            body,
            b"--bnd\r\ncontent-type: application/json; charset=UTF-8\r\n\r\n"
            b'{"a":"\\u00e9","b":1}\r\n'
            b"--bnd\r\ncontent-type: application/octet-stream\r\n\r\n"
            b"x\ny\n\r\n--bnd--",
        )

    def test_classify_insert(self) -> None:
        conflict = f"Already Exists: Job {_PROJECT}:{_JOB0}"
        denied = "Access Denied: Table p:d.t: Permission denied"
        quota_message = "Quota exceeded: Your table exceeded quota for imports"
        rate = "Exceeded rate limits: too many table update operations"
        auth = "Request had invalid authentication credentials."
        cases = [
            ("accepted", 200, _OK_INSERT, "accepted", False, ""),
            ("html", 200, "<html>ok</html>", "unknown", False, _INVALID_INSERT),
            (
                "wrong job id",
                200,
                {"jobReference": {"jobId": "other"}, "status": {"state": "DONE"}},
                "unknown",
                False,
                _INVALID_INSERT,
            ),
            ("no status", 200, {"jobReference": {"jobId": _JOB0}}, "unknown", False,
             _INVALID_INSERT),
            ("unknown state", 200, json.loads(_job_text(state="LOST")), "unknown", False,
             _INVALID_INSERT),
            ("error field", 200, dict(_OK_INSERT, error={"message": "x"}), "unknown", False,
             _INVALID_INSERT),
            ("409", 409, _error(409, conflict, "duplicate"), "conflict", False,
             f"HTTP 409: {conflict}"),
            ("401", 401, _error(401, auth, "authError"), "auth", False, f"HTTP 401: {auth}"),
            ("429", 429, _error(429, rate, "rateLimitExceeded"), "quota", False,
             f"HTTP 429: {rate}"),
            ("403 rate reason", 403, _error(403, rate, "rateLimitExceeded"), "quota", False,
             f"HTTP 403: {rate}"),
            ("403 quota message", 403, _error(403, quota_message, "accessDenied"), "quota",
             False, f"HTTP 403: {quota_message}"),
            ("403 quota text", 403, "rateLimitExceeded", "quota", False,
             "HTTP 403: rateLimitExceeded"),
            ("403 denied", 403, _error(403, denied, "accessDenied"), "denied", False,
             f"HTTP 403: {denied}"),
            ("404 table", 404, _error(404, _TABLE_404, "notFound"), "not_found", False,
             f"HTTP 404: {_TABLE_404}"),
            ("404 dataset", 404, _error(404, _DATASET_404, "notFound"), "not_found", True,
             f"HTTP 404: {_DATASET_404}"),
            ("400", 400, _error(400, "Invalid job configuration", "invalid"), "rejected",
             False, "HTTP 400: Invalid job configuration"),
            ("408", 408, "timeout", "unknown", False, "HTTP 408: timeout"),
            ("500", 500, _error(500, "Backend error", "backendError"), "unknown", False,
             "HTTP 500: Backend error"),
            ("503", 503, "<html>unavailable</html>", "unknown", False,
             "HTTP 503: <html>unavailable</html>"),
            ("302", 302, "", "unknown", False, "HTTP 302:"),
        ]
        # A 4xx that a proxy can answer proves nothing about the job: tried again.
        for status in (402, 405, 407, 413, 421, 425, 499):
            cases.append((str(status), status, "proxy says no", "unknown", False,
                          f"HTTP {status}: proxy says no"))
        for name, status, body, kind, dataset_missing, message in cases:
            with self.subTest(name):
                self.assertEqual(
                    batch_exporter.classify_insert(_resp(status, body), _JOB0),
                    JobOutcome(kind, message, dataset_missing=dataset_missing),
                )

    def test_classify_job(self) -> None:
        missing = f"Not found: Job {_PROJECT}:{_JOB0}"
        invalid = JobOutcome("unknown", _INVALID_JOB)
        cases = [
            ("404", 404, json.dumps(_error(404, missing, "notFound")),
             JobOutcome("missing", f"HTTP 404: {missing}")),
            ("503", 503, "busy", JobOutcome("unknown", "HTTP 503: busy")),
            ("html", 200, "<html>", invalid),
            ("wrong job id", 200,
             json.dumps({"jobReference": {"jobId": "x"}, "status": {"state": "DONE"}}),
             invalid),
            ("status not an object", 200,
             json.dumps({"jobReference": {"jobId": _JOB0}, "status": "DONE"}), invalid),
            ("unknown state", 200, _job_text(state="LOST"), invalid),
            ("error field", 200,
             json.dumps({"error": {}, "jobReference": {"jobId": _JOB0},
                         "status": {"state": "DONE"}}),
             invalid),
            ("errorResult not an object", 200, _job_text(state="DONE", errorResult="bad"),
             invalid),
            ("pending", 200, _job_text(state="PENDING"), JobOutcome("running")),
            ("running", 200, _job_text(state="RUNNING"), JobOutcome("running")),
            ("done without statistics", 200, _job_text(state="DONE"), JobOutcome("done")),
            ("count text", 200, _done_text("3"), JobOutcome("done", output_rows=3)),
            ("count", 200, _done_text(3), JobOutcome("done", output_rows=3)),
            ("count with zeros", 200, _done_text("00012"), JobOutcome("done", output_rows=12)),
            ("count null", 200, _done_text(None), JobOutcome("done")),
        ]
        for value in (True, "-1", "abc", -5, 1.5, "3.0"):
            cases.append((f"not a count {value!r}", 200, _done_text(value),
                          JobOutcome("done", output_rows=-1)))
        for name, status, text, expected in cases:
            with self.subTest(name):
                self.assertEqual(batch_exporter.classify_job(status, text, _JOB0), expected)

    def test_classify_job_failed_outcomes(self) -> None:
        def failed(reason: Any, message: str, **extra: Any) -> JobOutcome:
            error: dict[str, Any] = {"message": message}
            if reason is not None:
                error["reason"] = reason
            status: dict[str, Any] = dict(state="DONE", errorResult=error, **extra)
            return batch_exporter.classify_job(200, _job_text(**status), _JOB0)

        self.assertEqual(
            failed("notFound", _DATASET_404),
            JobOutcome("failed", f"notFound: {_DATASET_404}", dataset_missing=True,
                       reason="notFound"),
        )
        self.assertEqual(
            failed("notFound", "Not found", errors=[{"message": _DATASET_404}]),
            JobOutcome("failed", "notFound: Not found", dataset_missing=True,
                       reason="notFound"),
        )
        self.assertEqual(
            failed("backendError", "Backend error"),
            JobOutcome("failed", "backendError: Backend error", reason="backendError"),
        )
        self.assertEqual(failed(None, "Something broke"),
                         JobOutcome("failed", "error: Something broke"))
        secret = failed("invalid", _SECRET_TEXT)
        self.assertEqual((secret.kind, secret.reason), ("failed", "invalid"))
        self.assertTrue(secret.message.startswith("invalid: "))
        for value in _SECRETS:
            self.assertNotIn(value, secret.message)

    def test_upload_and_job_urls(self) -> None:
        upload, job = batch_exporter.upload_url, batch_exporter.job_url
        for base in (
            "https://bigquery.googleapis.com/bigquery/v2",
            "https://bigquery.googleapis.com/bigquery/v2/",
        ):
            self.assertEqual(
                upload(base, "example.com:proj"),
                "https://bigquery.googleapis.com/upload/bigquery/v2/projects/"
                "example.com%3Aproj/jobs?uploadType=multipart",
            )
        self.assertEqual(
            upload("https://example.test/prefix/bigquery/v2", "p"),
            "https://example.test/prefix/upload/bigquery/v2/projects/p/jobs?uploadType=multipart",
        )
        self.assertEqual(
            upload("http://127.0.0.1:8123/bigquery/v2", "p"),
            "http://127.0.0.1:8123/upload/bigquery/v2/projects/p/jobs?uploadType=multipart",
        )
        self.assertEqual(
            job("https://bigquery.googleapis.com/bigquery/v2", "p", _JOB0, "asia-northeast1"),
            f"https://bigquery.googleapis.com/bigquery/v2/projects/p/jobs/{_JOB0}"
            "?location=asia-northeast1",
        )
        bad_bases = (
            None,
            "",
            "http://example.com/bigquery/v2",
            "http://127.0.0.2/bigquery/v2",
            "https://user:pw@example.com/bigquery/v2",
            "https://example.com/bigquery/v2?x=1",
            "https://example.com/bigquery/v2#f",
            "https://example.com/other",
            "https://example.com/bigquery/v22",
            "ftp://example.com/bigquery/v2",
            "https:///bigquery/v2",
        )
        for base in bad_bases:
            with self.subTest(base=base):
                with self.assertRaises(bigquery_rest.TransportError):
                    upload(base, "p")
                with self.assertRaises(bigquery_rest.TransportError):
                    job(base, "p", _JOB0, "EU")

    def test_constants_and_backoff_bounds(self) -> None:
        be = batch_exporter
        self.assertEqual(be.MANIFEST_FILENAME, ".load_batch.json")
        self.assertEqual(be.FLUSH_MARKER_FILENAME, ".load_flush")
        self.assertEqual((be.DEFAULT_INTERVAL_S, be.MIN_INTERVAL_S, be.MAX_INTERVAL_S),
                         (3600, 300, 21_600))
        self.assertEqual(be.DEFAULT_MAX_BYTES, 4 * 1024 * 1024)
        self.assertEqual(be.HARD_MAX_BYTES, 5 * 1024 * 1024 - 64 * 1024)
        self.assertFalse(hasattr(be, "MAX_JOB_ATTEMPTS"))  # the retry age is the limit
        self.assertEqual((be.MIN_UPLOAD_BUDGET_S, be.MIN_REQUEST_BUDGET_S), (15.0, 2.0))
        self.assertEqual((be.GET_MISS_LIMIT, be.GET_MISS_GRACE_S), (3, 600.0))
        self.assertEqual((be.TABLE_CREATE_GRACE_S, be.TABLE_CREATE_RETRY_S), (600.0, 30.0))
        self.assertEqual(be.JSON_COLUMNS, ("content", "attributes", "latency_ms"))
        job_only = {"jobBackendError", "jobInternalError", "jobRateLimitExceeded", "badGateway"}
        self.assertEqual(be.QUOTA_REASONS, {
            "quotaExceeded", "rateLimitExceeded", "userRateLimitExceeded", "jobRateLimitExceeded",
        })
        self.assertEqual(be.JOB_RETRYABLE_REASONS, set(bigquery_rest.RETRYABLE_REASONS) | job_only)
        self.assertEqual(len(be.JOB_RETRYABLE_REASONS), len(bigquery_rest.RETRYABLE_REASONS) + 4)
        self.assertLessEqual(be.QUOTA_REASONS, be.JOB_RETRYABLE_REASONS)
        self.assertEqual(be.MANIFEST_VERSION, 2)
        self.assertEqual((be.COMPLETED_FILENAME, be.COMPLETED_VERSION), (_COMPLETED, 2))
        self.assertEqual((be.COMPLETED_KEEP_S, be.COMPLETED_MAX_FILES), (90 * 86400.0, 2_000))
        self.assertEqual((be.COMPLETED_MAX_ROWS, be.ROW_ID_HEX), (20_000, 24))
        self.assertEqual(be.UNCERTAIN_DIRNAME, _UNCERTAIN_DIR)
        self.assertNotEqual(be.UNCERTAIN_DIRNAME, spool.DEAD_LETTER_DIRNAME)
        self.assertEqual(be.uncertain_dir(Path("x")), Path("x") / _UNCERTAIN_DIR)
        self.assertFalse(spool._is_pending_filename(be.MANIFEST_FILENAME))
        self.assertFalse(spool._is_pending_filename(be.FLUSH_MARKER_FILENAME))
        self.assertFalse(spool._is_pending_filename(be.COMPLETED_FILENAME))
        with mock.patch("random.uniform", side_effect=lambda low, high: (low, high)):
            for n in range(1, 14):
                base = min(300.0, 2.0 ** min(n - 1, 9))
                self.assertEqual(be._backoff_s(n), (0.5 * base, base))
            for n in range(1, 16):  # the back-off between jobs has a higher cap
                base = min(3600.0, 2.0 ** min(n - 1, 12))
                self.assertEqual(be._backoff_s(n, 3600.0), (0.5 * base, base))
        self.assertEqual([be._quota_backoff_s(n) for n in range(1, 7)],
                         [600.0, 1200.0, 2400.0, 3600.0, 3600.0, 3600.0])

    def test_process_pending_signature(self) -> None:
        params = inspect.signature(batch_exporter.process_pending).parameters
        self.assertEqual(list(params), [
            "pending", "dest_dir", "cfg", "client", "enabled", "extract_destination",
            "deadline", "max_retry_age_s", "stats", "force", "ignore_backoff", "now",
            "monotonic", "sleep", "new_seal_id",
        ])
        self.assertEqual(
            [n for n, p in params.items() if p.kind is p.POSITIONAL_OR_KEYWORD],
            ["pending", "dest_dir", "cfg", "client"],
        )
        self.assertEqual(
            [n for n, p in params.items() if p.default is p.empty],
            ["pending", "dest_dir", "cfg", "client", "enabled", "extract_destination",
             "deadline", "max_retry_age_s", "stats"],
        )
        self.assertIs(params["force"].default, False)
        self.assertIs(params["ignore_backoff"].default, False)
        self.assertIs(params["now"].default, time.time)
        self.assertIs(params["monotonic"].default, time.monotonic)
        self.assertIs(params["sleep"].default, time.sleep)
        self.assertIs(params["new_seal_id"].default, batch_exporter._new_seal_id)
        self.assertRegex(batch_exporter._new_seal_id(), r"\A[0-9a-f]{32}\Z")
        self.assertEqual(list(inspect.signature(batch_exporter.request_flush).parameters),
                         ["dest_dir"])

    def test_t20_every_shared_name_exists(self) -> None:
        shared = {
            bigquery_rest: (
                "http_request", "HttpResponse", "TransportError", "TokenError",
                "CLIENT_ATTRIBUTION", "redact_diagnostic", "format_api_error",
                "_validate_bearer_token", "_parse_json_object", "_validate_view_api_base",
                "validate_gcp_project", "validate_dataset_id", "validate_table_id",
                "dataset_url", "RETRYABLE_REASONS", "_is_retryable_error_entry",
                "_has_retryable_marker", "is_dataset_missing", "MAX_PARTITION_EXPIRATION_DAYS",
            ),
            spool: (
                "_open_regular_nofollow_read", "write_envelope_atomic", "dead_letter_dir",
                "ensure_secure_dir", "SPOOL_VERSION", "quarantine_corrupt_file",
                "SpoolSecurityError", "_fsync_dir", "_is_pending_filename",
                "_stage_bytes_temp", "_write_bytes_atomic", "_validate_dir_no_symlink", "_euid",
            ),
        }
        for module, names in shared.items():
            for name in names:
                with self.subTest(module=module.__name__, name=name):
                    self.assertTrue(hasattr(module, name))
        client = bigquery_rest.BigQueryRestClient(
            token_provider=bigquery_rest.TokenProvider(token_fetcher=lambda: "tok"),
            api_base="https://bigquery.googleapis.com/bigquery/v2",
            http_timeout_s=5.0,
        )
        for name in ("token_provider", "api_base", "http_timeout_s", "per_op_timeout_s",
                     "ssl_context", "_authed_request", "ensure_table"):
            with self.subTest(client=name):
                self.assertTrue(hasattr(client, name))
        self.assertTrue(callable(client.token_provider.invalidate))
        # A table create swaps these two on the instances, and puts back that they
        # are not instance attributes.
        self.assertNotIn("_authed_request", vars(client))
        self.assertNotIn("get_token", vars(client.token_provider))

        def accepts(fn: Any, name: str) -> bool:
            return name in inspect.signature(fn).parameters

        self.assertTrue(accepts(client.token_provider.get_token, "force_refresh"))
        self.assertTrue(accepts(client._authed_request, "token"))
        self.assertTrue(accepts(spool.ensure_secure_dir, "root_boundary"))
        self.assertTrue(accepts(spool.write_envelope_atomic, "filename"))
        self.assertTrue(accepts(client.ensure_table, "partition_expiration_days"))
        self.assertTrue(accepts(bigquery_rest.dataset_url, "dataset_view"))
        self.assertTrue(accepts(bigquery_rest.http_request, "per_op_timeout_s"))
        self.assertTrue(accepts(bigquery_rest._validate_bearer_token, "exc_cls"))
        self.assertTrue(issubclass(spool.SpoolSecurityError, OSError))
        self.assertEqual(
            [f.name for f in dataclasses.fields(BatchPass)],
            [
                "delegate",
                "held",
                "wake_at",
                "waiting",
                "did_work",
                "rows_already_loaded",
                "delegated_digests",
            ],
        )
        for name in _IO_NAMES:
            self.assertTrue(callable(getattr(batch_exporter, name)))

    def test_t25_read_failure_tells_a_replaced_file_from_a_passing_error(self) -> None:
        def wrapped(cause: OSError) -> OSError:
            exc = spool.SpoolSecurityError(f"Cannot safely open x: {cause}")
            exc.__cause__ = cause  # as ``raise ... from`` in spool
            return exc

        cases = [
            (FileNotFoundError(errno.ENOENT, "No such file"), "gone"),
            (wrapped(FileNotFoundError(errno.ENOENT, "No such file")), "gone"),
            (spool.SpoolSecurityError("Refusing non-regular file: x"), "changed"),
            (spool.SpoolSecurityError("File x owned by another uid"), "changed"),
            (wrapped(OSError(errno.EMFILE, "Too many open files")), "unreadable"),
            (wrapped(OSError(errno.ENFILE, "Too many open files in system")), "unreadable"),
            (wrapped(PermissionError(errno.EACCES, "Permission denied")), "unreadable"),
            (OSError(errno.EIO, "Input/output error"), "unreadable"),
            (OSError("no errno"), "unreadable"),
        ]
        for name in ("ELOOP", "EMLINK", "ENXIO"):
            code = getattr(errno, name, None)
            if code is not None:
                cases.append((wrapped(OSError(code, name)), "changed"))
        for exc, kind in cases:
            with self.subTest(exc=repr(exc), cause=repr(exc.__cause__)):
                self.assertEqual(batch_exporter._read_failure(exc), kind)

    def test_t39_only_a_bigquery_not_found_names_a_missing_job_or_table(self) -> None:
        def body(error: Any) -> str:
            return json.dumps({"error": error})

        cases = {
            "the BigQuery error": (json.dumps(_error(404, "Not found: Job p:j", "notFound")), True),
            "the page of a proxy": ("<html><body><h1>404 Not Found</h1></body></html>", False),
            "an empty body": ("", False),
            "a JSON list": ("[]", False),
            "a status and no entries": (
                body({"code": 404, "status": "NOT_FOUND", "message": "Not found"}),
                False,
            ),
            "another reason": (json.dumps(_error(404, "Not found", "invalid")), False),
            "entries that are not objects": (body({"errors": ["notFound", 5]}), False),
            "a reason that is not text": (body({"errors": [{"reason": ["notFound"]}]}), False),
        }
        for name, (text, named) in cases.items():
            with self.subTest(name):
                self.assertIs(batch_exporter._names_not_found(text), named)
                job = batch_exporter.classify_job(404, text, _JOB0)
                self.assertEqual(job.kind, "missing" if named else "unknown")
                self.assertTrue(job.message.startswith("HTTP 404"), job.message)
                insert = batch_exporter.classify_insert(_resp(404, text), _JOB0)
                self.assertEqual(insert.kind, "not_found" if named else "no_upload")
                self.assertTrue(insert.message.startswith("HTTP 404"), insert.message)
        # What is missing is still told apart: only a table is created.
        for message, dataset in ((_TABLE_404, False), (_DATASET_404, True)):
            outcome = batch_exporter.classify_insert(
                _resp(404, _error(404, message, "notFound")), _JOB0
            )
            self.assertEqual((outcome.kind, outcome.dataset_missing), ("not_found", dataset))

    def test_t39_a_403_with_a_reason_only_a_job_gets_is_tried_again(self) -> None:
        def kind(reason: Any) -> str:
            entry = {"reason": reason, "message": "Refused"}
            error = {"error": {"code": 403, "message": "Refused", "errors": [entry]}}
            return str(batch_exporter.classify_insert(_resp(403, error), _JOB0).kind)

        self.assertEqual(kind("jobRateLimitExceeded"), "quota")
        for reason in sorted(batch_exporter.JOB_RETRYABLE_REASONS):
            with self.subTest(reason=reason):
                self.assertEqual(kind(reason), "quota")
        self.assertEqual(kind("accessDenied"), "denied")
        # A reason that is not text is none: it is not looked up, and nothing is raised.
        for reason in (["jobRateLimitExceeded"], {"jobRateLimitExceeded": 1}, None, 5):
            with self.subTest(reason=reason):
                self.assertEqual(kind(reason), "denied")

    def test_dataclass_defaults_are_python311_safe_and_batch_pass_default_digests(self) -> None:
        # Python 3.11 rejects unhashable dataclass field defaults (including
        # MappingProxyType, which only became hashable in Python 3.12). Every
        # dataclass in batch_exporter must use either primitive immutable
        # defaults or default_factory.
        safe_default_types = (type(None), bool, int, float, str, bytes, tuple, frozenset)
        dc_classes = [
            cls
            for _name, cls in inspect.getmembers(batch_exporter, inspect.isclass)
            if dataclasses.is_dataclass(cls) and cls.__module__ == batch_exporter.__name__
        ]
        self.assertGreaterEqual(len(dc_classes), 5, dc_classes)
        for cls in dc_classes:
            for field in dataclasses.fields(cls):
                if field.default is not dataclasses.MISSING:
                    self.assertIn(
                        type(field.default),
                        safe_default_types,
                        f"{cls.__name__}.{field.name} default {type(field.default)!r} "
                        "must use default_factory for Python 3.11 compatibility",
                    )

        default_pass = batch_exporter.BatchPass((), frozenset(), None, False, False)
        self.assertIsInstance(default_pass.delegated_digests, types.MappingProxyType)
        self.assertIs(default_pass.delegated_digests, batch_exporter._EMPTY_MAPPING)
        self.assertEqual(dict(default_pass.delegated_digests), {})
        with self.assertRaises(TypeError):
            default_pass.delegated_digests["a.json"] = "0" * 64  # type: ignore[index]
        # compare=False is preserved on delegated_digests.
        with_digests = batch_exporter.BatchPass(
            (),
            frozenset(),
            None,
            False,
            False,
            delegated_digests=types.MappingProxyType({"a.json": "0" * 64}),
        )
        self.assertEqual(default_pass, with_digests)


class WireTest(_ExporterTestBase):
    """T1: the requests on the wire, byte for byte."""

    _use_real_http = True

    def test_t1_upload_request_line_headers_and_body(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        result = self._run()
        self.assertEqual(result, BatchPass((), frozenset(), None, False, True))
        self.assertEqual([r["route"] for r in self.server.requests],
                         ["dataset", "upload", "job", "job", "job"])
        for record in self.server.requests:
            self.assertEqual(record["headers"]["user-agent"], [_ATTRIBUTION])
            self.assertEqual(record["headers"]["x-goog-api-client"], [_ATTRIBUTION])
            self.assertEqual(record["headers"]["authorization"], ["Bearer tok-secret-0001"])
        (upload,) = self.server.of("upload")
        self.assertEqual(upload["path"], f"/upload/bigquery/v2/projects/{_PROJECT}/jobs")
        self.assertEqual(upload["query"], {"uploadType": ["multipart"]})
        headers = upload["headers"]
        for name, values in headers.items():
            self.assertEqual(len(values), 1, name)
        boundary = f"bqaa_{_SEAL}"
        self.assertEqual(headers["accept"], ["application/json"])
        self.assertEqual(headers["content-type"], [f'multipart/related; boundary="{boundary}"'])
        delimiter = f"--{boundary}\r\n".encode("ascii")
        self.assertEqual(
            upload["body"],
            delimiter
            + b"content-type: application/json; charset=UTF-8\r\n\r\n"
            + _JOB0_JSON
            + b"\r\n"
            + delimiter
            + b"content-type: application/octet-stream\r\n\r\n"
            + _LINE_A0
            + b"\r\n"
            + f"--{boundary}--".encode("ascii"),
        )
        self.assertEqual(upload["upload"]["rows"], [json.loads(_LINE_A0)])
        (dataset,) = self.server.of("dataset")
        self.assertEqual(dataset["path"], f"/bigquery/v2/projects/{_PROJECT}/datasets/{_DATASET}")
        self.assertEqual(dataset["query"], {"datasetView": ["METADATA"]})
        for get in self.server.of("job"):
            self.assertEqual(get["path"], f"/bigquery/v2/projects/{_PROJECT}/jobs/{_JOB0}")
            self.assertEqual(get["query"], {"location": ["EU"]})
        self.assertEqual(self.clock.sleeps, [1.0, 2.0, 3.0])
        self.assertEqual((self.stats["rows_sent"], self.stats["files_drained"]), (1, 1))
        self.assertIsNone(self.stats["load_job"])
        self.assertIsNone(self.stats["last_error"])
        self._assert_loaded_once(["a-0"])
        self.assertEqual(self._pending_names(), [])
        self.assertIsNone(self._manifest())
        # The upload sends the headers _authed_request sends, but its own Content-Type.
        self.client._authed_request(
            "POST", self.server.origin + "/bigquery/v2/probe", body=b"{}", token="tok-secret-0001"
        )
        (probe,) = self.server.of("probe")
        self.assertEqual(set(probe["headers"]), set(headers))
        for name in set(headers) - {"content-type", "content-length"}:
            self.assertEqual(probe["headers"][name], headers[name], name)

    def test_t1_billing_project_runs_the_job(self) -> None:
        self.cfg.load_job_project = "billing-proj-1"
        self._envelope("a.json", [_row("a-0")])
        self._run()
        (upload,) = self.server.of("upload")
        self.assertEqual(upload["path"], "/upload/bigquery/v2/projects/billing-proj-1/jobs")
        job = upload["upload"]["job"]
        self.assertEqual(job["jobReference"],
                         {"projectId": "billing-proj-1", "jobId": _JOB0, "location": "EU"})
        self.assertEqual(job["configuration"]["load"]["destinationTable"],
                         {"projectId": _PROJECT, "datasetId": _DATASET, "tableId": _TABLE})
        for get in self.server.of("job"):
            self.assertEqual(get["path"], f"/bigquery/v2/projects/billing-proj-1/jobs/{_JOB0}")
        (dataset,) = self.server.of("dataset")
        self.assertEqual(dataset["path"], f"/bigquery/v2/projects/{_PROJECT}/datasets/{_DATASET}")
        self._assert_loaded_once(["a-0"])

    def test_t1_sealed_manifest_is_exact_and_private(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        result = self._run(deadline_in=10)
        self.assertEqual(
            result, BatchPass((), frozenset({"a.json"}), self.clock.mono + 10, True, True)
        )
        self.assertEqual([r["route"] for r in self.server.requests], ["dataset"])
        self.assertEqual(self._manifest(), {
            "version": 2,
            "state": "sealed",
            "seal_id": _SEAL,
            "job_id": _JOB0,
            "attempt": 0,
            "job_project": _PROJECT,
            "location": "EU",
            "destination": {"project": _PROJECT, "dataset": _DATASET, "table": _TABLE},
            "auto_create_table": True,
            "partition_expiration_days": None,
            "table_ensured_at": 0.0,
            # The digest is of the lines the job carries, not of the envelope file.
            "files": [{
                "name": "a.json",
                "rows_sha256": hashlib.sha256(_LINE_A0).hexdigest(),
                "rows": 1,
                "row_ids": _ID_A0,
                "row_digests": hashlib.sha256(_LINE_A0).hexdigest()[:16],
            }],
            "payload_sha256": hashlib.sha256(_LINE_A0).hexdigest(),
            "payload_bytes": len(_LINE_A0),
            "row_count": 1,
            "attempts_total": 0,
            "retries": 0,
            "retry_age_s": 0.0,
            "last_failure_at": 0.0,
            "next_attempt_at": 0.0,
            "get_misses": 0,
            "first_miss_at": 0.0,
            "job_seen": False,
            "failure_reason": "",
            "last_error": "",
        })
        self.assertEqual(self.stats["load_job"], {
            "job_id": _JOB0, "state": "sealed", "attempt": 0, "rows": 1,
            "bytes": len(_LINE_A0), "retry_age_s": 0.0,
        })
        if os.name == "posix":
            path = self.dest / batch_exporter.MANIFEST_FILENAME
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(self._files_containing(b"tok-secret"), [])


class CrashAndRecoveryTest(_ExporterTestBase):
    """T3-T6, T16, T21, T24, T25: crashes, lost replies, hidden jobs, changed files."""

    def _five_envelopes(self) -> list[str]:
        """Five envelopes that make three batches: [a, b], [c, d], [e]."""
        self.cfg.load_job_max_bytes = 65536
        ids = []
        for name in "abcde":
            rows = _big_rows(name, 3, 10000)
            self._envelope(f"{name}.json", rows)
            ids.extend(row["event_id"] for row in rows)
        return ids

    def test_t3_clean_run_counts(self) -> None:
        tap = _IoTap(self)
        ids = self._five_envelopes()
        tap.count_only()
        self.assertEqual(self._run(force=True), BatchPass((), frozenset(), None, False, True))
        # Three saves a batch: the seal, the write-ahead, and the job seen running.
        # A batch that ends well is listed once in the record, and its manifest is
        # not saved again for that.
        self.assertEqual(dict(tap.calls), {
            "_http_post": 3, "_save_manifest": 9, "_drop_manifest": 3, "_move_aside": 5,
            "_unlink": 5, "_save_completed": 3,
        })
        self.assertGreaterEqual(sum(tap.calls.values()), 12)
        self.assertEqual([len(u["rows"]) for u in self._uploads()], [6, 6, 3])
        self._assert_loaded_once(ids)

    def test_t3_crash_before_and_after_every_io_call(self) -> None:
        tap = _IoTap(self)
        self._five_envelopes()
        tap.count_only()
        self._run(force=True)
        counts = dict(tap.calls)
        self.assertGreaterEqual(sum(counts.values()), 12)
        swept = 0
        for name in _IO_NAMES:
            for n in range(1, counts.get(name, 0) + 1):
                for when in ("before", "after"):
                    with self.subTest(io=name, call=n, when=when):
                        self._fresh()
                        ids = self._five_envelopes()
                        tap.arm(name, n, when)
                        self._run_through_crash()
                        self.assertEqual(tap.fired, 1)
                        self._assert_loaded_once(ids)
                        self.assertEqual(self._pending_names(), [])
                        self.assertIsNone(self._manifest())
                        self.assertEqual(self._dead_letters(prefix=""), [])
                    swept += 1
        self.assertEqual(swept, 2 * sum(counts.values()))

    def test_t4_lost_reply_is_followed_not_resent(self) -> None:
        self._envelope("a.json", _rows("a", 2))
        self.server.faults["upload"].append(("drop",))
        result = self._run()
        manifest = self._manifest()
        self.assertEqual((manifest["state"], manifest["job_id"], manifest["attempts_total"]),
                         ("submitted", _JOB0, 1))
        self.assertTrue(manifest["last_error"].startswith("load_job_upload_unknown: "))
        self.assertEqual(self.stats["last_error"], manifest["last_error"])
        self.assertEqual((result.delegate, result.held, result.waiting), ((), {"a.json"}, False))
        self.assertGreaterEqual(result.wake_at, self.clock.mono + 0.5)
        self.assertLessEqual(result.wake_at, self.clock.mono + 1.0)
        self.assertEqual(self.stats["files_retried"], 1)
        self.clock.advance(700)
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        self.assertEqual(self._upload_ids(), [_JOB0])
        self.assertEqual(self._job_ids_seen(), {_JOB0})
        self._assert_loaded_once(["a-0", "a-1"])
        self.assertEqual(self._pending_names(), [])
        self.assertIsNone(self._manifest())

    def test_t5_hidden_job_is_reposted_once_under_the_same_id(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].append(("drop",))  # the job is made, its reply is lost
        result = self._run()
        self.assertEqual(result.held, frozenset({"a.json"}))
        self.server.hide = 2
        self.clock.advance(700)
        self._run()
        self.assertEqual(self._upload_ids(), [_JOB0, _JOB0])
        self.assertEqual(self.stats["last_error"],
                         "load_job_status_unknown: jobs.get answered 404")
        manifest = self._manifest()
        self.assertEqual((manifest["state"], manifest["job_id"], manifest["attempt"]),
                         ("submitted", _JOB0, 0))
        self.clock.advance(700)
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        self.assertEqual(self._upload_ids(), [_JOB0, _JOB0])
        self.assertEqual(self._job_ids_seen(), {_JOB0})
        self._assert_loaded_once(["a-0"])

    def test_t5_failed_gets_change_nothing(self) -> None:
        bodies = {
            503: _error(503, "Backend unavailable", "backendError"),
            403: _error(403, "Access Denied: Job", "accessDenied"),
        }
        for status, body in bodies.items():
            with self.subTest(status=status):
                self._fresh()
                self._envelope("a.json", [_row("a-0")])
                self.server.faults["job"].append(("status", status, body))
                self._run()
                manifest = self._manifest()
                self.assertEqual((manifest["state"], manifest["job_id"], manifest["attempt"]),
                                 ("submitted", _JOB0, 0))
                self.assertTrue(self.stats["last_error"].startswith(
                    f"load_job_status_unknown: HTTP {status}: "
                ))
                self.clock.advance(700)
                self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
                self.assertEqual(self._upload_ids(), [_JOB0])
                self.assertEqual(self._job_ids_seen(), {_JOB0})
                self._assert_loaded_once(["a-0"])

    def test_t6_job_running_at_the_deadline_is_resumed(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.running_gets = 12
        result = self._run(deadline_in=40)
        self.assertEqual(
            result, BatchPass((), frozenset({"a.json"}), self.clock.mono + 5, True, True)
        )
        self.assertEqual(self.clock.sleeps, [1.0, 2.0, 3.0] + [5.0] * 6)
        self.assertEqual(len(self.server.of("job")), 9)
        self.assertEqual(self.stats["load_job"], {
            "job_id": _JOB0, "state": "submitted", "attempt": 0, "rows": 1,
            "bytes": len(_LINE_A0), "retry_age_s": 0.0,
        })
        self.assertIsNone(self.stats["last_error"])
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        self.assertEqual(self._upload_ids(), [_JOB0])
        self.assertEqual(self._job_ids_seen(), {_JOB0})
        self._assert_loaded_once(["a-0"])

    def test_t16a_envelope_rewritten_before_the_post_drops_the_batch(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self._run(deadline_in=10)
        self.assertEqual(self._manifest()["state"], "sealed")
        self._envelope("a.json", _rows("n", 2))
        self.assertEqual(self._run(), self._due_now())
        self.assertIsNone(self._manifest())
        self.assertEqual([r["route"] for r in self.server.requests], ["dataset"])
        self.assertEqual(self._pending_names(), ["a.json"])
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        self.assertEqual(self._upload_ids(), [f"bqaa_agy_{2:032x}_a0"])
        self._assert_loaded_once(["n-0", "n-1"])

    def test_t16a_envelope_removed_before_the_post_drops_the_batch(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self._envelope("b.json", [_row("b-0")])
        self._run(deadline_in=10)
        os.unlink(self.dest / "b.json")
        self.assertEqual(self._run(), self._due_now())
        self.assertIsNone(self._manifest())
        self.assertEqual(self.server.of("upload"), [])
        self._until_quiet()
        self._assert_loaded_once(["a-0"])

    def test_t16b_envelope_rewritten_after_the_post_stays_pending(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self._envelope("b.json", [_row("b-0")])
        self.server.running_gets = 12
        self._run(deadline_in=40)
        self.assertEqual(self._manifest()["state"], "submitted")
        self._envelope("b.json", [_row("b-new")])
        # The rewritten file is due by age; it is left to the next call, which may come now.
        self.assertEqual(self._run(), BatchPass((), frozenset(), self.clock.mono, True, True))
        self.assertIsNone(self._manifest())
        self.assertEqual(self._pending_names(), ["b.json"])
        self.assertEqual((self.stats["rows_sent"], self.stats["files_drained"]), (2, 1))
        self._assert_loaded_once(["a-0", "b-0"])
        self.server.running_gets = 2
        self._until_quiet()
        self._assert_loaded_once(["a-0", "b-0", "b-new"])
        self.assertEqual(self._pending_names(), [])

    def test_t16c_crash_right_after_the_post_then_a_rewrite(self) -> None:
        tap = _IoTap(self)
        self._envelope("a.json", [_row("a-0")])
        self._envelope("b.json", [_row("b-0")])
        tap.arm("_http_post", 1, "after")
        with self.assertRaises(_Crash):
            self._run()
        self.assertEqual(self._manifest()["state"], "submitted")
        self._envelope("b.json", [_row("b-new")])
        self.clock.advance(700)
        self._until_quiet()
        self._assert_loaded_once(["a-0", "b-0", "b-new"])
        self.assertEqual(self._upload_ids(), [_JOB0, f"bqaa_agy_{2:032x}_a0"])
        self.assertEqual(self._pending_names(), [])

    def test_t16d_envelope_removed_after_the_post(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self._envelope("b.json", [_row("b-0")])
        self.server.running_gets = 12
        self._run(deadline_in=40)
        os.unlink(self.dest / "b.json")
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        self.assertEqual(self.stats["files_drained"], 1)
        self._assert_loaded_once(["a-0", "b-0"])
        self.assertEqual(self._pending_names(), [])
        self.assertIsNone(self._manifest())

    def test_t16e_missing_job_and_a_changed_file_drop_the_manifest_late(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self._envelope("b.json", [_row("b-0")])
        self.server.faults["upload"].append(
            ("status", 503, _error(503, "Backend unavailable", "backendError"))
        )
        self._run()
        self.assertEqual(self._manifest()["state"], "submitted")
        self.assertTrue(self.stats["last_error"].startswith("load_job_upload_unknown: HTTP 503: "))
        self._envelope("b.json", [_row("b-new")])
        for misses in (1, 2):
            self.clock.advance(700)
            self._run()
            self.assertEqual(self._manifest()["get_misses"], misses)
            self.assertEqual(
                self.stats["last_error"],
                "load_job_status_unknown: jobs.get answered 404 and a listed file changed",
            )
        self.clock.advance(700)
        self.assertEqual(self._run(), self._due_now())
        self.assertIsNone(self._manifest())
        self.assertTrue(self.stats["last_error"].startswith("load_job_manifest_dropped: "))
        self.assertEqual(self._upload_ids(), [_JOB0])
        self._until_quiet()
        self._assert_loaded_once(["a-0", "b-new"])
        self.assertEqual(self._pending_names(), [])

    def test_t21_a_409_ends_the_reposts_and_the_back_off_grows(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].append(("drop",))  # the job is made, its reply is lost
        self.server.hide = 100  # jobs.get misses the job until this is set back to 0
        retries, delays = [], []
        with mock.patch("random.uniform", side_effect=lambda low, high: high):
            self._run()
            self.assertEqual(self._upload_ids(), [_JOB0])
            for _ in range(5):
                self.clock.advance(self._manifest()["next_attempt_at"] - self.clock.wall + 1)
                self._run()
                manifest = self._manifest()
                retries.append(manifest["retries"])
                delays.append(manifest["next_attempt_at"] - self.clock.wall)
        self.assertEqual(self._upload_ids(), [_JOB0, _JOB0])
        self.assertEqual(retries, [2, 3, 4, 5, 6])
        self.assertEqual(delays, [2.0, 4.0, 8.0, 16.0, 32.0])
        self.assertEqual(
            (manifest["state"], manifest.get("job_seen"), manifest["get_misses"]),
            ("submitted", True, 1),
        )
        self.assertEqual(self.stats["last_error"],
                         "load_job_status_unknown: jobs.get answered 404")
        self.server.hide = 0
        self.clock.advance(100)
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        self.assertEqual(self._upload_ids(), [_JOB0, _JOB0])
        self.assertEqual(self._job_ids_seen(), {_JOB0})
        self._assert_loaded_once(["a-0"])

    def test_t24_ignore_backoff_clears_the_back_off_of_a_sent_batch(self) -> None:
        rate = "Exceeded rate limits: too many table update operations"
        fault = ("status", 429, _error(429, rate, "rateLimitExceeded"))
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].append(fault)
        self._run()
        manifest = self._manifest()
        self.assertEqual((manifest["state"], manifest["retries"]), ("sealed", 1))
        self.assertEqual(manifest["next_attempt_at"], self.clock.wall + 600)
        self.server.running_gets = 12
        self._run(ignore_backoff=True, deadline_in=40)
        manifest = self._manifest()
        self.assertEqual((manifest["state"], manifest["next_attempt_at"], manifest["retries"]),
                         ("submitted", 0.0, 0))
        self.server.running_gets = 0
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        self.assertEqual(self._upload_ids(), [_JOB0, _JOB0])
        self._assert_loaded_once(["a-0"])

    def test_t24_a_running_job_clears_a_stale_back_off(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.running_gets = 100
        self._run(deadline_in=40)
        manifest = self._manifest()
        manifest.update(next_attempt_at=self.clock.wall + 3000, retries=6)
        path = self.dest / batch_exporter.MANIFEST_FILENAME
        path.write_bytes(json.dumps(manifest).encode("ascii"))
        self._run(ignore_backoff=True, deadline_in=40)
        manifest = self._manifest()
        self.assertEqual((manifest["next_attempt_at"], manifest["retries"]), (0.0, 0))
        self.server.running_gets = 0
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        self.assertEqual(self._upload_ids(), [_JOB0])
        self._assert_loaded_once(["a-0"])

    def test_t24_an_early_send_clears_the_back_off_before_the_upload(self) -> None:
        rate = "Exceeded rate limits: too many table update operations"
        fault = ("status", 429, _error(429, rate, "rateLimitExceeded"))
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].append(fault)
        self._run()
        self.assertEqual(self._manifest()["next_attempt_at"], self.clock.wall + 600)
        tap = _IoTap(self)
        tap.arm("_http_post", 1, "before")
        with self.assertRaises(_Crash):
            self._run(ignore_backoff=True)
        manifest = self._manifest()
        self.assertEqual((manifest["state"], manifest["next_attempt_at"]), ("submitted", 0.0))
        tap.count_only()
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        self.assertEqual(self._upload_ids(), [_JOB0, _JOB0])
        self._assert_loaded_once(["a-0"])

    def test_t25_an_unreadable_file_keeps_a_sealed_batch(self) -> None:
        switch = self._unreadable("a.json")
        self._envelope("a.json", [_row("a-0")])
        self.server.next_job_errors = [("backendError", "Backend error")]
        self._run()
        manifest = self._manifest()
        self.assertEqual((manifest["state"], manifest["job_id"]), ("sealed", _JOB1))
        switch["on"] = True
        self.clock.advance(700)
        result = self._run()
        manifest = self._manifest()
        self.assertIsNotNone(manifest)
        self.assertEqual((manifest["state"], manifest["job_id"]), ("sealed", _JOB1))
        self.assertEqual((result.held, result.waiting), (frozenset({"a.json"}), False))
        self.assertTrue(self.stats["last_error"].startswith("load_job_read_error: "))
        self.assertEqual(len(self.server.of("upload")), 1)
        switch["on"] = False
        self.clock.advance(700)
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        self.assertEqual(self._upload_ids(), [_JOB0, _JOB1])
        self._assert_loaded_once(["a-0"])

    def test_t25_an_unreadable_file_keeps_a_done_batch_until_it_is_unlinked(self) -> None:
        switch = self._unreadable("b.json")
        self._envelope("a.json", [_row("a-0")])
        self._envelope("b.json", [_row("b-0")])
        self.server.running_gets = 12
        self._run(deadline_in=40)
        self.assertEqual(self._manifest()["state"], "submitted")
        switch["on"] = True
        self.server.running_gets = 0
        result = self._run()
        manifest = self._manifest()
        self.assertIsNotNone(manifest)
        # The job is done and only local work is left: the manifest says so.
        self.assertEqual(manifest["state"], "completing")
        self.assertEqual(self.stats["load_job"]["state"], "completing")
        self.assertEqual(result.held, frozenset({"a.json", "b.json"}))
        self.assertEqual(self._pending_names(), ["b.json"])
        self.assertEqual((self.stats["rows_sent"], self.stats["files_drained"]), (0, 1))
        self.assertTrue(self.stats["last_error"].startswith("load_job_read_error: "))
        switch["on"] = False
        self.clock.advance(700)
        polls = len(self.server.of("job"))
        self.server.faults["job"].append(_UNAVAILABLE)  # a jobs.get would not get through
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        self.assertEqual(len(self.server.of("job")), polls)  # and none is sent
        self.assertEqual((self.stats["rows_sent"], self.stats["files_drained"]), (2, 1))
        self.assertIsNone(self._manifest())
        self.assertEqual(self._pending_names(), [])
        self.assertEqual(self._upload_ids(), [_JOB0])
        self._assert_loaded_once(["a-0", "b-0"])

    def test_t25_an_unreadable_file_keeps_a_failed_batch(self) -> None:
        switch = self._unreadable("a.json")
        self._envelope("a.json", [_row("a-0")])
        self.server.next_job_errors = [("accessDenied", "Access Denied: Table")]
        disk_full = OSError("disk full")
        with mock.patch.object(batch_exporter, "_write_dead_letter", side_effect=disk_full):
            self._run()
        self.assertEqual(self._manifest()["state"], "failed")
        switch["on"] = True
        self.clock.advance(700)
        self._run()
        manifest = self._manifest()
        self.assertIsNotNone(manifest)
        self.assertEqual(manifest["state"], "failed")
        self.assertEqual(self._dead_letters(), [])
        self.assertEqual(self._pending_names(), ["a.json"])
        self.assertTrue(self.stats["last_error"].startswith("load_job_read_error: "))
        switch["on"] = False
        self.clock.advance(700)
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        (entry,) = self._dead_letters()
        self.assertEqual(entry["reason"], "accessDenied: Access Denied: Table")
        self.assertEqual(entry["rows"], [_row("a-0")])
        self.assertEqual(self._upload_ids(), [_JOB0])
        self.assertEqual(self._pending_names(), [])
        self.assertIsNone(self._manifest())


class FailureTest(_ExporterTestBase):
    """T7-T14 and T22: failed jobs, refused uploads, a missing table, auth and reply checks."""

    def test_t7_retryable_failure_takes_the_next_id(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.next_job_errors = [("backendError", "Backend error")]
        result = self._run()
        manifest = self._manifest()
        self.assertEqual((manifest["state"], manifest["attempt"], manifest["job_id"]),
                         ("sealed", 1, _JOB1))
        self.assertEqual(manifest["last_error"], "backendError: Backend error")
        self.assertEqual(self.stats["last_error"], "backendError: Backend error")
        self.assertEqual((result.delegate, result.held, result.waiting, result.did_work),
                         ((), {"a.json"}, False, True))
        self.assertEqual(self._table_ids(), [])
        self.clock.advance(700)
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        self.assertEqual(self._upload_ids(), [_JOB0, _JOB1])
        self._assert_loaded_once(["a-0"])
        self.assertEqual(self._pending_names(), [])
        self.assertIsNone(self._manifest())

    def test_t7_retryable_job_failures_are_not_limited_by_a_count(self) -> None:
        self._envelope("a.json", _rows("a", 2))
        self.server.next_job_errors = [("backendError", "Backend error")] * 11
        delays = []
        with mock.patch("random.uniform", side_effect=lambda low, high: high):
            for _ in range(11):
                self._run(max_retry_age_s=86400)
                manifest = self._manifest()
                self.assertIsNotNone(manifest)
                self.assertEqual(self._dead_letters(prefix=""), [])
                delays.append(manifest["next_attempt_at"] - self.clock.wall)
                self.clock.advance(delays[-1] + 1)
            result = self._run(max_retry_age_s=86400)
        # Each job waits twice as long as the one before, although every job was
        # seen running in between, and longer than the 300 s of other back-offs.
        self.assertEqual(delays, [float(2**n) for n in range(11)])
        self.assertEqual(result, BatchPass((), frozenset(), None, False, True))
        self.assertEqual(self._upload_ids(), [f"bqaa_agy_{_SEAL}_a{n}" for n in range(12)])
        self._assert_loaded_once(["a-0", "a-1"])
        self.assertEqual(self._dead_letters(prefix=""), [])
        self.assertEqual(self._pending_names(), [])

    def test_t7_job_level_quota_failures_wait_longer_each_time(self) -> None:
        quota = ("quotaExceeded", "Quota exceeded: Your table exceeded quota for imports")
        self._envelope("a.json", [_row("a-0")])
        self.server.next_job_errors = [quota] * 5
        delays = []
        for _ in range(5):
            self._run(max_retry_age_s=86400)
            manifest = self._manifest()
            self.assertIsNotNone(manifest)
            self.assertEqual(self._dead_letters(prefix=""), [])
            delays.append(manifest["next_attempt_at"] - self.clock.wall)
            self.clock.advance(delays[-1] + 1)
        self.assertEqual(delays, [600.0, 1200.0, 2400.0, 3600.0, 3600.0])
        self.assertEqual(self._run(max_retry_age_s=86400),
                         BatchPass((), frozenset(), None, False, True))
        self.assertEqual(self._upload_ids(), [f"bqaa_agy_{_SEAL}_a{n}" for n in range(6)])
        self._assert_loaded_once(["a-0"])
        self.assertEqual(self._dead_letters(prefix=""), [])

    def test_t7_job_failures_past_the_retry_age_dead_letter_with_the_cause(self) -> None:
        self._envelope("a.json", _rows("a", 2))
        self.server.next_job_errors = [("backendError", "Backend error")] * 9
        self._until_quiet(max_retry_age_s=1000)
        self.assertEqual(self._upload_ids(), [f"bqaa_agy_{_SEAL}_a{n}" for n in range(3)])
        entries = self._dead_letters()
        self.assertEqual([entry["rows"] for entry in entries], [_rows("a", 2)])
        self.assertEqual(entries[0]["reason"],
                         "max_retry_age_exceeded: backendError: Backend error")
        self.assertEqual(
            (self.stats["rows_dead_lettered"], self.stats["files_dead_lettered"]), (2, 1)
        )
        self.assertEqual(len(self.server.next_job_errors), 6)
        self.assertEqual(self._table_ids(), [])
        self.assertEqual(self._pending_names(), [])
        self.assertIsNone(self._manifest())

    def test_t8_failure_for_good_dead_letters_every_file_redacted(self) -> None:
        self._envelope("a.json", _rows("a", 2))
        self._envelope("b.json", [_row("b-0")])
        self.server.next_job_errors = [("accessDenied", "Access Denied: Table: " + _SECRET_TEXT)]
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        entries = self._dead_letters()
        self.assertEqual(sorted(len(entry["rows"]) for entry in entries), [1, 2])
        for entry in entries:
            self.assertTrue(entry["reason"].startswith("accessDenied: Access Denied: Table: "))
            for value in _SECRETS:
                self.assertNotIn(value, entry["reason"])
        self.assertEqual(
            (self.stats["rows_dead_lettered"], self.stats["files_dead_lettered"],
             self.stats["rows_sent"]),
            (3, 2, 0),
        )
        self.assertEqual(self._table_ids(), [])
        self.assertEqual(self._pending_names(), [])
        self.assertIsNone(self._manifest())
        for value in _SECRETS:
            self.assertEqual(self._files_containing(value.encode("ascii")), [])
        requests = len(self.server.requests)
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, False))
        self.assertEqual(len(self.server.requests), requests)

    def test_t9_replayed_rows_get_a_new_job_id_and_load_once(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.next_job_errors = [("accessDenied", "Access Denied: Table")]
        self._run()
        self.assertEqual(len(self._dead_letters()), 1)
        self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_files"], 1)
        (replayed,) = self._pending()
        self._age(replayed, 400)
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        self.assertEqual(self._upload_ids(), [_JOB0, f"bqaa_agy_{2:032x}_a0"])
        self._assert_loaded_once(["a-0"])
        self.assertEqual(self._dead_letters(), [])
        self.assertEqual(self._pending_names(), [])

    def test_t10_a_denied_first_upload_is_handed_over(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].append(_NO_JOBS)
        result = self._run()
        # No job exists, and insertAll needs no permission to make one: it takes the file.
        self.assertEqual(result, BatchPass((self.dest / "a.json",), frozenset(), None, False, True))
        manifest = self._manifest()
        self.assertEqual((manifest["state"], manifest["job_id"], manifest["failure_reason"]),
                         ("delegated", _JOB0, _NO_JOBS_REASON))
        self.assertEqual(
            self.stats["last_error"],
            f"load_job_handed_over: {_NO_JOBS_REASON}; the pending rows of this destination "
            "go through insertAll",
        )
        self.assertEqual(self.stats["load_job"]["state"], "delegated")
        self.assertEqual(self._dead_letters(prefix=""), [])
        self.assertEqual(self._uncertain_files(), [])
        self.assertIsNone(self._record())
        self.assertEqual(self._upload_ids(), [_JOB0])
        self.assertEqual(self.server.of("job"), [])
        self.assertEqual(self._table_ids(), [])
        self.assertEqual(self._pending_names(), ["a.json"])
        os.unlink(self.dest / "a.json")  # the insertAll path sent it
        self.assertEqual(self._run(), _DONE)
        self.assertIsNone(self._manifest())
        self.assertEqual(self._upload_ids(), [_JOB0])

    def test_t10_quota_keeps_the_rows_and_the_id(self) -> None:
        rate = "Exceeded rate limits: too many table update operations"
        quota = "Quota exceeded: Your table exceeded quota for imports or query appends"
        faults = {
            "429": ("status", 429, _error(429, rate, "rateLimitExceeded")),
            "403 quotaExceeded": ("status", 403, _error(403, quota, "quotaExceeded")),
        }
        for name, fault in faults.items():
            with self.subTest(name):
                self._fresh()
                self._envelope("a.json", [_row("a-0")])
                self.server.faults["upload"].append(fault)
                wall, mono = self.clock.wall, self.clock.mono
                held = frozenset({"a.json"})
                self.assertEqual(self._run(), BatchPass((), held, mono + 600, False, True))
                manifest = self._manifest()
                self.assertEqual((manifest["state"], manifest["job_id"]), ("sealed", _JOB0))
                self.assertEqual(manifest["next_attempt_at"], wall + 600)
                self.assertTrue(manifest["last_error"].startswith(f"HTTP {fault[1]}: "))
                self.assertEqual(self._table_ids(), [])
                self.clock.advance(300)
                self.assertEqual(self._run(), BatchPass((), held, mono + 600, False, False))
                self.assertEqual(self._upload_ids(), [_JOB0])
                self.clock.advance(400)
                self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
                self.assertEqual(self._upload_ids(), [_JOB0, _JOB0])
                self._assert_loaded_once(["a-0"])

    def test_t10_past_max_retry_age_dead_letters(self) -> None:
        rate = "Exceeded rate limits: too many table update operations"
        fault = ("status", 429, _error(429, rate, "rateLimitExceeded"))
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].extend([fault] * 3)
        self._run(max_retry_age_s=1000)
        self.assertEqual(self._manifest()["state"], "sealed")
        self.clock.advance(700)
        self._run(max_retry_age_s=1000)
        # The rows are 1,100 s old by now, but the batch has failed for 700 s only.
        manifest = self._manifest()
        self.assertIsNotNone(manifest)
        self.assertEqual((manifest["state"], manifest.get("retry_age_s")), ("sealed", 700.0))
        self.assertEqual(self._dead_letters(prefix=""), [])
        self.clock.advance(1300)
        self.assertEqual(self._run(max_retry_age_s=1000),
                         BatchPass((), frozenset(), None, False, True))
        entries = self._dead_letters()
        self.assertEqual([entry["rows"] for entry in entries], [[_row("a-0")]])
        self.assertEqual(entries[0]["reason"], f"max_retry_age_exceeded: HTTP 429: {rate}")
        self.assertEqual(self._upload_ids(), [_JOB0] * 3)
        self.assertEqual(self._table_ids(), [])
        self.assertIsNone(self._manifest())

    def test_t11_missing_table_in_the_job_is_created_once_then_a1(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.table_exists = False
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        self.assertEqual(len(self.server.of("tables")), 1)
        self.assertEqual(self._upload_ids(), [_JOB0, _JOB1])
        self._assert_loaded_once(["a-0"])

    def test_t11_upload_404_creates_the_table_then_the_same_id(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].append(("status", 404, _error(404, _TABLE_404, "notFound")))
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        self.assertEqual(len(self.server.of("tables")), 1)
        self.assertEqual(self._upload_ids(), [_JOB0, _JOB0])
        self._assert_loaded_once(["a-0"])

    def test_t11_lost_table_create_reply_retries_later(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].append(("status", 404, _error(404, _TABLE_404, "notFound")))
        self.server.faults["tables"].append(("drop",))
        result = self._run()
        manifest = self._manifest()
        self.assertEqual(
            (manifest["state"], manifest["job_id"], manifest.get("table_ensured_at")),
            ("sealed", _JOB0, 0.0),
        )
        self.assertTrue(manifest["last_error"])
        self.assertEqual(result.held, frozenset({"a.json"}))
        self.clock.advance(700)
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        self.assertEqual(self._upload_ids(), [_JOB0, _JOB0])
        self.assertEqual(len(self.server.of("tables")), 1)
        self._assert_loaded_once(["a-0"])

    def test_t11_dead_letter_when_no_table_may_be_created(self) -> None:
        dataset_404 = ("status", 404, _error(404, _DATASET_404, "notFound"))
        no_create = dict(_DESTINATION, auto_create_table=False)
        cases = [
            ("no auto-create", no_create, False, [], None, f"notFound: {_TABLE_404}"),
            ("dataset gone, job", None, True, [("notFound", _DATASET_404)], None,
             f"notFound: {_DATASET_404}"),
            ("dataset gone, upload", None, True, [], dataset_404, f"HTTP 404: {_DATASET_404}"),
        ]
        for name, destination, table_exists, job_errors, upload_fault, reason in cases:
            with self.subTest(name):
                self._fresh()
                self._envelope("a.json", [_row("a-0")], destination)
                self.server.table_exists = table_exists
                self.server.next_job_errors = list(job_errors)
                if upload_fault is not None:
                    self.server.faults["upload"].append(upload_fault)
                self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
                (entry,) = self._dead_letters()
                self.assertEqual(entry["reason"], reason)
                self.assertEqual(self.server.of("tables"), [])
                self.assertEqual(self._upload_ids(), [_JOB0])
                self.assertEqual(self._table_ids(), [])
                self.assertEqual(self._pending_names(), [])

    def test_t11_table_still_missing_after_one_create_dead_letters(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.table_exists = False
        self.server.tables_insert_creates = False
        self._run()
        # Created a moment ago: load jobs may not see the table yet, so one more job follows.
        manifest = self._manifest()
        self.assertIsNotNone(manifest)
        self.assertEqual((manifest["state"], manifest["job_id"]),
                         ("sealed", f"bqaa_agy_{_SEAL}_a2"))
        self.assertEqual(self._dead_letters(prefix=""), [])
        self._until_quiet()
        self.assertEqual(len(self.server.of("tables")), 1)
        self.assertEqual(self._upload_ids(), [f"bqaa_agy_{_SEAL}_a{n}" for n in range(3)])
        (entry,) = self._dead_letters()
        self.assertEqual(entry["reason"], f"notFound: {_TABLE_404}")
        self.assertEqual(self._table_ids(), [])

    def test_t12_one_refresh_then_success(self) -> None:
        auth = "Request had invalid authentication credentials."
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].append(("status", 401, _error(401, auth, "authError")))
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        self.assertEqual(
            [record["headers"]["authorization"] for record in self.server.of("upload")],
            [["Bearer tok-secret-0001"], ["Bearer tok-secret-0002"]],
        )
        gets = self.server.of("job")
        self.assertTrue(gets)
        for get in gets:
            self.assertEqual(get["headers"]["authorization"], ["Bearer tok-secret-0002"])
        self.assertEqual(self._upload_ids(), [_JOB0, _JOB0])
        self._assert_loaded_once(["a-0"])
        self.assertEqual(self._files_containing(b"tok-secret"), [])

    def test_t12_second_401_leaves_the_batch_sealed(self) -> None:
        body = _error(401, "Invalid Credentials: Bearer tok-secret-0002", "authError")
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].extend([("status", 401, body)] * 2)
        result = self._run()
        manifest = self._manifest()
        self.assertEqual((manifest["state"], manifest["job_id"]), ("sealed", _JOB0))
        self.assertEqual(manifest["last_error"], "HTTP 401: Invalid Credentials: Bearer [REDACTED]")
        self.assertEqual(self.stats["last_error"], manifest["last_error"])
        self.assertEqual(result.held, frozenset({"a.json"}))
        self.assertEqual(len(self.server.of("upload")), 2)
        self.assertEqual(self._files_containing(b"tok-secret"), [])
        self.clock.advance(700)
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        self._assert_loaded_once(["a-0"])

    def test_t13_job_and_dead_letter_errors_are_stored_redacted(self) -> None:
        saved: list[str] = []
        real_save = batch_exporter._save_manifest

        def recording_save(dest_dir: Path, manifest: Any) -> None:
            saved.append(json.dumps(manifest))
            real_save(dest_dir, manifest)

        patcher = mock.patch.object(batch_exporter, "_save_manifest", recording_save)
        patcher.start()
        self.addCleanup(patcher.stop)
        self._envelope("a.json", [_row("a-0")])
        self.server.next_job_errors = [("accessDenied", _SECRET_TEXT)]
        disk_full = OSError("disk full: " + _SECRET_TEXT)
        with mock.patch.object(batch_exporter, "_write_dead_letter", side_effect=disk_full):
            result = self._run()
        manifest = self._manifest()
        self.assertEqual(manifest["state"], "failed")
        self.assertTrue(manifest["failure_reason"].startswith("accessDenied: "))
        self.assertEqual(
            self.stats["last_error"],
            "load_job_dead_letter_error: disk full: Bearer [REDACTED] "
            "[REDACTED:google-oauth-token] password=[REDACTED]",
        )
        self.assertEqual((result.held, result.did_work), (frozenset({"a.json"}), True))
        self.assertEqual(self._pending_names(), ["a.json"])
        self.assertEqual(self._dead_letters(prefix=""), [])
        self.clock.advance(700)
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        (entry,) = self._dead_letters()
        self.assertTrue(entry["reason"].startswith("accessDenied: "))
        self.assertEqual(self._pending_names(), [])
        self.assertGreaterEqual(len(saved), 3)
        texts = saved + [json.dumps(entry), json.dumps(self.stats, default=str)]
        for value in _SECRETS:
            for text in texts:
                self.assertNotIn(value, text)
            self.assertEqual(self._files_containing(value.encode("ascii")), [])

    def test_t14_invalid_insert_replies_are_not_success(self) -> None:
        bodies = {
            "html": "<html>ok</html>",
            "wrong job id": {"jobReference": {"jobId": "other"}, "status": {"state": "DONE"}},
            "no status": {"jobReference": {"jobId": _JOB0}},
            "unknown state": json.loads(_job_text(state="LOST")),
            "error field": dict(_OK_INSERT, error={"message": "x"}),
        }
        for name, body in bodies.items():
            with self.subTest(name):
                self._fresh()
                self._envelope("a.json", [_row("a-0")])
                self.server.faults["upload"].append(("status", 200, body))
                result = self._run()
                manifest = self._manifest()
                self.assertEqual((manifest["state"], manifest["job_id"]), ("submitted", _JOB0))
                self.assertEqual(manifest["last_error"],
                                 "load_job_upload_unknown: " + _INVALID_INSERT)
                self.assertEqual(result.held, frozenset({"a.json"}))
                self.assertEqual(self._pending_names(), ["a.json"])
                self.assertEqual(self._table_ids(), [])
                self.clock.advance(700)
                self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
                self.assertEqual(self._upload_ids(), [_JOB0, _JOB0])
                self._assert_loaded_once(["a-0"])

    def test_t14_invalid_job_resource_is_not_success(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["job"].append(("status", 200, "<html>"))
        self._run()
        manifest = self._manifest()
        self.assertEqual((manifest["state"], manifest["job_id"]), ("submitted", _JOB0))
        self.assertEqual(manifest["last_error"], "load_job_status_unknown: " + _INVALID_JOB)
        self.assertEqual(self._pending_names(), ["a.json"])
        self.clock.advance(700)
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        self.assertEqual(self._upload_ids(), [_JOB0])
        self._assert_loaded_once(["a-0"])

    def test_t14_row_count_mismatch_is_set_aside_as_uncertain(self) -> None:
        cases = {
            "999": "load_job_row_count_mismatch: 3 rows sealed, the job reports 999",
            "abc": "load_job_row_count_mismatch: 3 rows sealed, "
                   "the job reports a value that is not a count",
        }
        for output_rows, reason in cases.items():
            with self.subTest(output_rows=output_rows):
                self._fresh()
                self._envelope("a.json", _rows("a", 3))
                self.server.output_rows = output_rows
                self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
                # The job ended without an error, so it may have loaded rows: no
                # replay may send these again.
                self.assertEqual(self._dead_letters(prefix=""), [])
                (entry,) = self._uncertain()
                self.assertEqual((entry["reason"], entry["rows"], entry["job_id"]),
                                 (reason, _rows("a", 3), _JOB0))
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(
                    (self.stats["rows_sent"], self.stats["rows_dead_lettered"],
                     self.stats["rows_uncertain"], self.stats["files_uncertain"]),
                    (0, 0, 3, 1),
                )
                self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_files"], 0)
                self.assertEqual(self._pending_names(), [])

    def test_t14_done_without_statistics_is_success(self) -> None:
        self._envelope("a.json", _rows("a", 3))
        self.server.omit_statistics = True
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        self._assert_loaded_once(["a-0", "a-1", "a-2"])
        self.assertEqual(self._dead_letters(prefix=""), [])
        self.assertEqual(self.stats["rows_sent"], 3)

    def _client_whose_fetch_fails(self, n: int) -> Any:
        """A client whose nth token fetch raises ``TokenError``; the others work."""
        fetches: list[int] = []

        def fetch() -> str:
            fetches.append(1)
            if len(fetches) == n:
                raise bigquery_rest.TokenError("token refresh failed")
            return f"tok-secret-{len(fetches):04d}"

        return self._client(fetch=fetch)

    def _commit_then_hide(self, faults: list[Any], **run: Any) -> None:
        """The upload commits but its reply is lost; one GET then misses the job,
        and the repost meets ``faults``."""
        self.server.faults["upload"].append(("drop",))
        self._run(**run)
        self.assertEqual(self._manifest()["state"], "submitted")
        self.server.hide = 1
        self.server.faults["upload"].extend(faults)
        self.clock.advance(700)
        self._run(**run)

    def test_t22_a_refused_repost_stays_submitted(self) -> None:
        rate = "Exceeded rate limits: too many table update operations"
        quota = "Quota exceeded: Your table exceeded quota for imports or query appends"
        auth = ("status", 401, _error(401, "Invalid Credentials", "authError"))
        cases = {
            "429": [("status", 429, _error(429, rate, "rateLimitExceeded"))],
            "403 quotaExceeded": [("status", 403, _error(403, quota, "quotaExceeded"))],
            "401 twice": [auth, auth],
            "401, then a token error": [auth],
        }
        good = self.client
        try:
            for name, faults in cases.items():
                with self.subTest(name):
                    self._fresh()
                    self.client = good
                    if name == "401, then a token error":
                        self.client = self._client_whose_fetch_fails(2)
                    self._envelope("a.json", [_row("a-0")])
                    self._envelope("b.json", [_row("b-0")])
                    self._commit_then_hide(faults)
                    manifest = self._manifest()
                    self.assertEqual((manifest["state"], manifest["job_id"]),
                                     ("submitted", _JOB0))
                    # Rewritten while the batch backs off: it stays pending, the rest loads once.
                    self._envelope("b.json", [_row("b-new")])
                    self._until_quiet()
                    self._assert_loaded_once(["a-0", "b-0", "b-new"])
                    self.assertEqual(self._pending_names(), [])
                    self.assertEqual(self._dead_letters(prefix=""), [])
        finally:
            self.client = good

    def test_t22_a_refused_repost_never_dead_letters_rows_a_job_loaded(self) -> None:
        rate = "Exceeded rate limits: too many table update operations"
        self._envelope("a.json", [_row("a-0")])
        self._commit_then_hide(
            [("status", 429, _error(429, rate, "rateLimitExceeded"))], max_retry_age_s=1000
        )
        self.assertEqual(self._manifest()["state"], "submitted")
        self._until_quiet(max_retry_age_s=1000)
        self.assertEqual(self._dead_letters(prefix=""), [])
        self._assert_loaded_once(["a-0"])
        self.assertEqual(self._upload_ids(), [_JOB0, _JOB0])
        self.assertEqual(self._pending_names(), [])

    def test_t22_a_repost_refused_for_good_fails_after_the_miss_grace(self) -> None:
        unavailable = ("status", 503, _error(503, "Backend unavailable", "backendError"))
        invalid = ("status", 400, _error(400, "Invalid job", "invalid"))
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].extend([unavailable] + [invalid] * 3)
        self._run()
        for misses in (1, 2):
            self.clock.advance(700)
            self._run()
            self.assertEqual(self._dead_letters(), [])
            manifest = self._manifest()
            self.assertEqual((manifest["state"], manifest["get_misses"]), ("submitted", misses))
            self.assertEqual(self.stats["last_error"], "HTTP 400: Invalid job")
        self.clock.advance(700)
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        (entry,) = self._dead_letters()
        self.assertEqual(entry["reason"], "HTTP 400: Invalid job")
        self.assertEqual(self._upload_ids(), [_JOB0] * 4)
        self.assertEqual(self.server.faults["upload"], [])
        self.assertEqual(self._table_ids(), [])
        self.assertEqual(self._pending_names(), [])
        self.assertIsNone(self._manifest())

    def test_t22_a_repost_answered_404_creates_the_table_and_stays_submitted(self) -> None:
        unavailable = ("status", 503, _error(503, "Backend unavailable", "backendError"))
        missing = ("status", 404, _error(404, _TABLE_404, "notFound"))
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].extend([unavailable, missing])
        self._run()
        self.clock.advance(700)
        self._run()
        manifest = self._manifest()
        self.assertIsNotNone(manifest)
        self.assertEqual(
            (manifest["state"], manifest.get("table_ensured_at")),
            ("submitted", self.clock.wall),
        )
        self.assertEqual(len(self.server.of("tables")), 1)
        self.clock.advance(700)
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        self.assertEqual(self._upload_ids(), [_JOB0] * 3)
        self.assertEqual(len(self.server.of("tables")), 1)
        self._assert_loaded_once(["a-0"])


class OriginTest(_ExporterTestBase):
    """T15: where requests go, redirects and the job project."""

    _use_real_http = True

    def _assert_refused(self, result: Any) -> None:
        self.assertEqual(self.server.requests, [])
        self.assertEqual((result.delegate, result.held, result.waiting, result.did_work),
                         ((), frozenset(), False, False))
        self.assertGreaterEqual(result.wake_at, self.clock.mono + 0.5)
        self.assertLessEqual(result.wake_at, self.clock.mono + 1.0)
        self.assertTrue(self.stats["last_error"].startswith("load_job_refused: "))
        self.assertEqual(self.stats["files_retried"], 1)
        self.assertIsNone(self._manifest())
        self.assertEqual(self._pending_names(), ["a.json"])

    def test_t15_unsafe_api_base_is_refused_before_any_request(self) -> None:
        port = self.server.port
        good = self.client.api_base
        bad_bases = (
            f"http://127.0.0.2:{port}/bigquery/v2",
            f"http://user:pw@127.0.0.1:{port}/bigquery/v2",
            f"http://127.0.0.1:{port}/bigquery/v2?x=1",
            f"http://127.0.0.1:{port}/bigquery/v2#f",
            f"http://127.0.0.1:{port}/other",
            None,
        )
        try:
            for base in bad_bases:
                with self.subTest(base=base):
                    self._fresh()
                    self._envelope("a.json", [_row("a-0")])
                    self.client.api_base = base
                    self._assert_refused(self._run())
                    self.assertNotIn("user:pw", self.stats["last_error"])
        finally:
            self.client.api_base = good

    def test_t15_resumed_batch_is_refused_and_left_unchanged(self) -> None:
        good = self.client.api_base
        bad = f"http://127.0.0.2:{self.server.port}/bigquery/v2"
        for state in ("sealed", "submitted"):
            with self.subTest(state=state):
                self._fresh()
                self._envelope("a.json", [_row("a-0")])
                if state == "sealed":
                    self._run(deadline_in=10)
                else:
                    self.server.faults["upload"].append(
                        ("status", 503, _error(503, "Backend unavailable", "backendError"))
                    )
                    self._run()
                path = self.dest / batch_exporter.MANIFEST_FILENAME
                before = path.read_bytes()
                self.assertEqual(json.loads(before)["state"], state)
                requests = len(self.server.requests)
                self.clock.advance(700)
                self.client.api_base = bad
                try:
                    result = self._run()
                finally:
                    self.client.api_base = good
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual(len(self.server.requests), requests)
                self.assertEqual(result.held, frozenset({"a.json"}))
                self.assertTrue(self.stats["last_error"].startswith("load_job_refused: "))
                self.assertEqual(self.stats["files_retried"], 1)
                self.clock.advance(700)
                self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
                self._assert_loaded_once(["a-0"])

    def test_t15_upload_keeps_the_origin_and_path_prefix_of_api_base(self) -> None:
        self.client.api_base = self.server.origin + "/prefix/bigquery/v2"
        self._envelope("a.json", [_row("a-0")])
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        paths = [record["path"] for record in self.server.requests]
        self.assertEqual([r["route"] for r in self.server.requests],
                         ["dataset", "upload", "job", "job", "job"])
        for path in paths:
            self.assertTrue(path.startswith("/prefix/"), path)
        (upload,) = self.server.of("upload")
        self.assertEqual(upload["path"], f"/prefix/upload/bigquery/v2/projects/{_PROJECT}/jobs")
        self._assert_loaded_once(["a-0"])

    def test_t15_a_redirect_is_never_followed(self) -> None:
        other = _FakeJobs()
        self.addCleanup(other.close)
        cases = {
            "upload": (
                "load_job_upload_unknown: HTTP 302:",
                f"{other.origin}/upload/bigquery/v2/projects/{_PROJECT}/jobs",
            ),
            "job": (
                "load_job_status_unknown: HTTP 302:",
                f"{other.origin}/bigquery/v2/projects/{_PROJECT}/jobs/{_JOB0}",
            ),
        }
        for route, (message, location) in cases.items():
            with self.subTest(route=route):
                self._fresh()
                self._envelope("a.json", [_row("a-0")])
                self.server.faults[route].append(("redirect", location))
                result = self._run()
                self.assertEqual(self.stats["last_error"], message)
                self.assertEqual(self._manifest()["state"], "submitted")
                self.assertEqual(result.held, frozenset({"a.json"}))
                self.assertEqual(other.requests, [])
                self.clock.advance(700)
                self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
                self._assert_loaded_once(["a-0"])
                self.assertEqual(self._job_ids_seen(), {_JOB0})
                self.assertEqual(other.requests, [])

    def test_t15_bad_job_project_seals_nothing(self) -> None:
        self.cfg.load_job_project = "Bad Project!"
        self._envelope("a.json", [_row("a-0")])
        self._assert_refused(self._run())


class BatchingTest(_ExporterTestBase):
    """T17-T19, T23, T25: batch limits, budgets, delegation, cadence and the location."""

    def _upload_groups(self) -> list[list[str]]:
        return [[row["event_id"] for row in upload["rows"]] for upload in self._uploads()]

    def test_t17_payload_stays_under_the_limit_unless_one_envelope_alone(self) -> None:
        self.cfg.load_job_max_bytes = 65536
        for name in "abcd":
            self._envelope(f"{name}.json", _big_rows(name, 1, 27000))
        self._envelope("e.json", _big_rows("e", 1, 100000))
        self._envelope("f.json", [_row("f-0")])
        self.assertEqual(self._run(force=True), BatchPass((), frozenset(), None, False, True))
        self.assertEqual(self._upload_groups(),
                         [["a-0", "b-0"], ["c-0", "d-0"], ["e-0"], ["f-0"]])
        sizes = [len(upload["payload"]) for upload in self._uploads()]
        self.assertEqual([size <= 65536 for size in sizes], [True, True, False, True], sizes)
        self._assert_loaded_once(["a-0", "b-0", "c-0", "d-0", "e-0", "f-0"])

    def test_t17_one_batch_one_destination(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self._envelope("b.json", [_row("b-0")], dict(_DESTINATION, table="other_events"))
        self._envelope("c.json", [_row("c-0")], dict(_DESTINATION, auto_create_table=False))
        self._envelope("d.json", [_row("d-0")])
        self.assertEqual(self._run(force=True), BatchPass((), frozenset(), None, False, True))
        self.assertEqual(self._upload_groups(), [["a-0", "d-0"], ["b-0"], ["c-0"]])
        self.assertEqual(
            [u["job"]["configuration"]["load"]["destinationTable"]["tableId"]
             for u in self._uploads()],
            [_TABLE, "other_events", _TABLE],
        )
        self._assert_loaded_once(["a-0", "b-0", "c-0", "d-0"])

    def test_t17_envelopes_a_job_should_not_carry_are_delegated_untouched(self) -> None:
        def env(name: str, **changes: Any) -> bytes:
            envelope = self._envelope_dict([_row(name)])
            envelope.update(changes)
            return json.dumps(envelope).encode("ascii")

        def dest(**changes: Any) -> dict[str, Any]:
            return dict(_DESTINATION, **changes)

        no_rows = self._envelope_dict([])
        del no_rows["rows"]
        raw = {
            "b01.json": b"{not json",
            "b02.json": b"[1, 2]",
            "b03.json": json.dumps(no_rows).encode("ascii"),
            "b04.json": env("b04", rows=[]),
            "b05.json": env("b05", rows={"a": 1}),
            "b06.json": env("b06", pending_dead_letters=[0]),
            "b07.json": env("b07", destination=dest(project="Bad Project!")),
            "b08.json": env("b08", destination=[_PROJECT, _DATASET, _TABLE]),
            "b09.json": env("b09", destination=dest(table="")),
            "b10.json": env("b10", destination=dest(dataset="bad-dataset!")),
            "b11.json": env("b11", rows=[_row("b11", content_parts=[{"text": "part"}])]),
            "b12.json": env("b12", rows=[_row("b12", content={"text": "x"})]),
            "b13.json": env("b13", rows=[_row("b13", content="{")]),
            "b14.json": env("b14", rows=["x"]),
            "b15.json": env("b15", rows=_big_rows("b15", 1, batch_exporter.HARD_MAX_BYTES)),
            "b16.json": env("b16", rows=[_row("b16", status="\ud800")]),
        }
        for name, data in raw.items():
            self._write_raw(name, data)
        self._envelope("g.json", [_row("g-0")])
        delegate = tuple(self.dest / name for name in raw)
        self.assertEqual(self._run(), BatchPass(delegate, frozenset(), None, False, True))
        for name, data in raw.items():
            self.assertEqual((self.dest / name).read_bytes(), data, name)
        self.assertEqual(self._upload_groups(), [["g-0"]])
        self._assert_loaded_once(["g-0"])

    def test_t17_dry_run_ends_the_call_without_sealing(self) -> None:
        for dry, other in (("a.json", "m.json"), ("z.json", "m.json")):
            with self.subTest(dry=dry):
                self._fresh()
                self._envelope(dry, [_row("d-0")], dry_run=True)
                self._envelope(other, [_row("m-0")])
                self.assertEqual(self._run(),
                                 BatchPass((self.dest / dry,), frozenset(), None, False, False))
                self.assertEqual(self.server.requests, [])
                self.assertIsNone(self._manifest())

    def test_t18_not_due_waits_for_the_due_time(self) -> None:
        for age, delay in ((100, 200), (-50, 300)):
            with self.subTest(age=age):
                self._fresh()
                self._envelope("a.json", [_row("a-0")], age=age)
                self.assertEqual(self._run(),
                                 BatchPass((), frozenset(), self.clock.mono + delay, True, False))
                self.assertEqual(self.server.requests, [])
                self.assertEqual(self._pending_names(), ["a.json"])

    def test_t18_age_force_size_and_marker_each_make_a_batch_due(self) -> None:
        for trigger in ("age", "force", "size", "marker"):
            with self.subTest(trigger=trigger):
                self._fresh()
                self.cfg.load_job_max_bytes = 65536
                rows = _big_rows("a", 1, 70000) if trigger == "size" else [_row("a-0")]
                self._envelope("a.json", rows, age=400 if trigger == "age" else 100)
                if trigger == "marker":
                    batch_exporter.request_flush(self.dest)
                result = self._run(force=trigger == "force")
                self.assertEqual(result, BatchPass((), frozenset(), None, False, True))
                self._assert_loaded_once(["a-0"])

    def test_t18_flush_marker_lifecycle(self) -> None:
        marker = self.dest / batch_exporter.FLUSH_MARKER_FILENAME
        batch_exporter.request_flush(self.dest)
        self.assertEqual(json.loads(marker.read_bytes()), {"version": 1})
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(marker.stat().st_mode), 0o600)
        self._envelope("a.json", [_row("a-0")], age=100)
        self.assertNotIn(marker.name, self._pending_names())
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        self.assertFalse(os.path.lexists(marker))
        self._envelope("b.json", [_row("b-0")], age=100)
        self.assertEqual(self._run(),
                         BatchPass((), frozenset(), self.clock.mono + 200, True, False))
        self._assert_loaded_once(["a-0"])

    def test_t18_flush_marker_stays_while_its_batch_runs(self) -> None:
        marker = self.dest / batch_exporter.FLUSH_MARKER_FILENAME
        batch_exporter.request_flush(self.dest)
        self._envelope("a.json", [_row("a-0")], age=100)
        self.server.running_gets = 12
        self.assertEqual(self._run(deadline_in=40).held, frozenset({"a.json"}))
        self.assertTrue(os.path.lexists(marker))
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        self.assertFalse(os.path.lexists(marker))
        self._assert_loaded_once(["a-0"])

    def test_t18_disabled_finishes_the_manifest_and_returns_held(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self._run(deadline_in=10)
        self.assertEqual(self._manifest()["state"], "sealed")
        b = self._envelope("b.json", [_row("b-0")])
        self.server.running_gets = 12
        self.assertEqual(
            self._run(enabled=False, deadline_in=40),
            BatchPass((b,), frozenset({"a.json"}), self.clock.mono + 5, True, True),
        )
        self.assertEqual(self._run(enabled=False), BatchPass((b,), frozenset(), None, False, True))
        self.assertEqual(self._upload_ids(), [_JOB0])
        self._assert_loaded_once(["a-0"])
        self.assertEqual(self._pending_names(), ["b.json"])

    def test_t18_disabled_without_a_manifest_delegates_everything(self) -> None:
        batch_exporter.request_flush(self.dest)
        a = self._envelope("a.json", [_row("a-0")])
        b = self._envelope("b.json", [_row("b-0")])
        self.assertEqual(self._run(enabled=False),
                         BatchPass((a, b), frozenset(), None, False, False))
        self.assertEqual(self.server.requests, [])
        self.assertFalse(os.path.lexists(self.dest / batch_exporter.FLUSH_MARKER_FILENAME))

    def test_t19_location_comes_from_the_dataset(self) -> None:
        self.server.location = "asia-northeast1"
        self._envelope("a.json", [_row("a-0")])
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        (upload,) = self._uploads()
        self.assertEqual(upload["job"]["jobReference"]["location"], "asia-northeast1")
        gets = self.server.of("job")
        self.assertTrue(gets)
        for get in gets:
            self.assertEqual(get["query"], {"location": ["asia-northeast1"]})
        self._assert_loaded_once(["a-0"])

    def test_t19_a_location_is_never_taken_from_the_envelope(self) -> None:
        denied = ("status", 403, _error(403, "Access Denied: Dataset", "accessDenied"))
        no_location = (
            "load_job_location_unknown: datasets.get names no valid location; "
            "these rows go through insertAll"
        )
        cases = {
            "403 accessDenied": "load_job_location_denied: HTTP 403: Access Denied: Dataset; "
                                "these rows go through insertAll",
            "no location field": no_location,
            "malformed location": no_location,
        }
        for case, note in cases.items():
            with self.subTest(case):
                self._fresh()
                if case == "403 accessDenied":
                    self.server.faults["dataset"].append(denied)
                elif case == "no location field":
                    self.server.location = None
                else:
                    self.server.location = "bad location!"
                # A job in the envelope's location would fail for good if the dataset
                # is elsewhere: the rows are left to insertAll, which needs no location.
                a = self._envelope(
                    "a.json", [_row("a-0")], dict(_DESTINATION, location="europe-west3")
                )
                self.assertEqual(self._run(), BatchPass((a,), frozenset(), None, False, False))
                self.assertEqual(self.stats["last_error"], note)
                self.assertEqual([r["route"] for r in self.server.requests], ["dataset"])
                self.assertIsNone(self._manifest())
                self.assertEqual(self._pending_names(), ["a.json"])
                self.assertNotIn(str(self.dest), batch_exporter._MEMORY_BACKOFF)

    def test_t19_other_destinations_are_sealed_after_one_is_left_to_insert_all(self) -> None:
        faults = {
            "404": ("status", 404, _error(404, "Not found: Dataset other_dataset", "notFound")),
            "403": ("status", 403, _error(403, "Access Denied: Dataset", "accessDenied")),
        }
        for case, fault in faults.items():
            with self.subTest(case):
                self._fresh()
                self.server.faults["dataset"].append(fault)  # the first lookup: other_dataset
                a = self._envelope(
                    "a.json", [_row("a-0")], dict(_DESTINATION, dataset="other_dataset")
                )
                self._envelope("b.json", [_row("b-0")])
                self.assertEqual(self._run(), BatchPass((a,), frozenset(), None, False, True))
                self.assertEqual(
                    [r["path"].rsplit("/", 1)[1] for r in self.server.of("dataset")],
                    ["other_dataset", _DATASET],
                )
                self._assert_loaded_once(["b-0"])
                self.assertEqual(self._pending_names(), ["a.json"])
                self.assertIsNone(self._manifest())

    def test_t19_one_lookup_per_dataset_in_a_call(self) -> None:
        self.cfg.load_job_max_bytes = 65536
        self.server.dataset_exists = False
        a = self._envelope("a.json", _big_rows("a", 1, 40000))
        b = self._envelope("b.json", _big_rows("b", 1, 40000))
        # Two batches of one dataset that cannot be located: one request, both left.
        self.assertEqual(self._run(force=True),
                         BatchPass((a, b), frozenset(), None, False, False))
        self.assertEqual([r["route"] for r in self.server.requests], ["dataset"])
        self.assertIsNone(self._manifest())

    def test_t19_missing_dataset_delegates_the_batch(self) -> None:
        self.server.dataset_exists = False
        a = self._envelope("a.json", [_row("a-0")])
        self.assertEqual(self._run(), BatchPass((a,), frozenset(), None, False, False))
        self.assertEqual([r["route"] for r in self.server.requests], ["dataset"])
        self.assertIsNone(self._manifest())

    def test_t19_unknown_location_seals_nothing(self) -> None:
        rate = "Exceeded rate limits: too many dataset metadata operations"
        quota = "Quota exceeded: too many requests"
        faults = {
            "503": ("status", 503, _error(503, "Backend unavailable", "backendError")),
            "html 200": ("status", 200, "<html>ok</html>"),
            "error in a 200": ("status", 200, {"error": {"message": "x"}, "location": "EU"}),
            "403 rateLimitExceeded": ("status", 403, _error(403, rate, "rateLimitExceeded")),
            "403 quotaExceeded": ("status", 403, _error(403, quota, "quotaExceeded")),
        }
        for case, fault in faults.items():
            with self.subTest(case):
                self._fresh()
                self.server.location = "asia-northeast1"
                self.server.faults["dataset"].append(fault)
                # The envelope names another location: it is never used.
                self._envelope(
                    "a.json", [_row("a-0")], dict(_DESTINATION, location="europe-west3")
                )
                result = self._run()
                self.assertEqual((result.delegate, result.held, result.waiting, result.did_work),
                                 ((), frozenset(), False, False))
                self.assertIsNotNone(result.wake_at)
                self.assertGreaterEqual(result.wake_at, self.clock.mono + 0.5)
                self.assertTrue(self.stats["last_error"].startswith("load_job_location_unknown: "))
                self.assertIsNone(self._manifest())
                self.assertEqual([r["route"] for r in self.server.requests], ["dataset"])
                self.assertEqual(self._run(), result)
                self.assertEqual(len(self.server.requests), 1)
                self.clock.advance(700)
                self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
                (upload,) = self._uploads()
                self.assertEqual(upload["job"]["jobReference"]["location"], "asia-northeast1")
                self._assert_loaded_once(["a-0"])

    def _upload_timeouts(self) -> list[float]:
        """Records the ``timeout_s`` of every upload."""
        timeouts: list[float] = []
        real_post = batch_exporter._http_post

        def recording_post(url: str, **kwargs: Any) -> Any:
            timeouts.append(kwargs["timeout_s"])
            return real_post(url, **kwargs)

        patcher = mock.patch.object(batch_exporter, "_http_post", recording_post)
        patcher.start()
        self.addCleanup(patcher.stop)
        return timeouts

    def test_t23_short_calls_upload_with_the_time_left_as_timeout(self) -> None:
        timeouts = self._upload_timeouts()
        cases = (
            ("30 s, one row", 30.0, [_row("a-0")]),
            ("60 s, 3.8 MB", 60.0, _big_rows("a", 4, 950_000)),
        )
        for name, deadline_in, rows in cases:
            with self.subTest(name):
                self._fresh()
                del timeouts[:]
                self._envelope("a.json", rows)
                self.assertEqual(self._run(deadline_in=deadline_in),
                                 BatchPass((), frozenset(), None, False, True))
                self.assertEqual(timeouts, [deadline_in])
                self._assert_loaded_once([row["event_id"] for row in rows])

    def test_t23_an_upload_needs_min_upload_budget_s(self) -> None:
        budget = batch_exporter.MIN_UPLOAD_BUDGET_S
        self.assertEqual(budget, 15.0)
        self._envelope("a.json", [_row("a-0")])
        deadline = self.clock.mono + budget - 0.5
        self.assertEqual(self._run(deadline_in=budget - 0.5),
                         BatchPass((), frozenset({"a.json"}), deadline, True, True))
        self.assertEqual(self._manifest()["state"], "sealed")
        self.assertEqual(self.server.of("upload"), [])
        self.assertEqual(self._run(deadline_in=budget),
                         BatchPass((), frozenset(), None, False, True))
        self._assert_loaded_once(["a-0"])

    def test_t23_a_repost_needs_min_upload_budget_s(self) -> None:
        unavailable = ("status", 503, _error(503, "Backend unavailable", "backendError"))
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].append(unavailable)
        self._run()
        self.clock.advance(700)
        self.assertEqual(self._run(deadline_in=14),
                         BatchPass((), frozenset({"a.json"}), self.clock.mono + 14, True, False))
        manifest = self._manifest()
        self.assertEqual((manifest["state"], manifest["get_misses"]), ("submitted", 0))
        self.assertEqual(len(self.server.of("upload")), 1)
        self.assertEqual(self._run(deadline_in=30), BatchPass((), frozenset(), None, False, True))
        self.assertEqual(self._upload_ids(), [_JOB0, _JOB0])
        self._assert_loaded_once(["a-0"])

    def test_t23_a_slow_token_refresh_defers_the_upload(self) -> None:
        def slow_fetch() -> str:
            self.tokens += 1
            if self.tokens == 2:
                self.clock.advance(20)  # the refresh after the 401 takes 20 s
            return f"tok-secret-{self.tokens:04d}"

        self.client = self._client(fetch=slow_fetch)
        auth = ("status", 401, _error(401, "Invalid Credentials", "authError"))
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].append(auth)
        self._run(deadline_in=30)
        manifest = self._manifest()
        self.assertIsNotNone(manifest)  # no second upload ended the batch
        self.assertEqual((manifest["state"], manifest["job_id"]), ("sealed", _JOB0))
        self.assertEqual(manifest["last_error"],
                         "load_job_upload_deferred: too little time left after a token refresh")
        self.assertEqual(len(self.server.of("upload")), 1)
        self.clock.advance(700)
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        self.assertEqual(self._upload_ids(), [_JOB0, _JOB0])
        self._assert_loaded_once(["a-0"])

    def test_t25_a_backlog_left_after_a_batch_returns_waiting(self) -> None:
        other = dict(_DESTINATION, table="other_events")
        for case in ("under 30 s left", "due by age"):
            with self.subTest(case):
                self._fresh()
                self._envelope("a.json", [_row("a-0")])
                self._envelope("b.json", [_row("b-0")], other)
                if case == "under 30 s left":
                    wake_at = self.clock.mono + 35  # the deadline
                    result = self._run(force=True, deadline_in=35)
                else:
                    result = self._run()
                    wake_at = self.clock.mono  # now
                self.assertEqual(result, BatchPass((), frozenset(), wake_at, True, True))
                self._assert_loaded_once(["a-0"])
                self.assertEqual(self._pending_names(), ["b.json"])
                self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
                self._assert_loaded_once(["a-0", "b-0"])


_IMPORT_PROBE = "\n".join((
    "import json, sys",
    "scripts, mode = sys.argv[1], sys.argv[2]",
    "if mode == 'nofcntl':",
    "    sys.modules['fcntl'] = None",
    "sys.path.insert(0, scripts)",
    "import batch_exporter",
    "names = ('schema', 'sanitize', 'drainer', 'config')",
    "print(json.dumps({'loaded': [n for n in names if n in sys.modules],",
    "                  'lock': batch_exporter._EXCLUSIVE_LOCK}))",
))


class GuardTest(_ExporterTestBase):
    """T20 and the other guards: imports, the lock, the manifest file, seal ids, tokens."""

    def test_t20_import_loads_no_heavy_module_and_needs_fcntl_for_the_lock(self) -> None:
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        has_fcntl = batch_exporter.fcntl is not None
        for mode, lock in (("plain", has_fcntl), ("nofcntl", False)):
            with self.subTest(mode=mode):
                done = subprocess.run(
                    [sys.executable, "-B", "-c", _IMPORT_PROBE, str(_SCRIPTS_DIR), mode],
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=120,
                    check=False,
                )
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertEqual(json.loads(done.stdout), {"loaded": [], "lock": lock})

    @unittest.skipUnless(os.name == "posix", "symlinks need POSIX")
    def test_t20_symlinked_manifest_is_refused(self) -> None:
        target = self.root / "elsewhere.json"
        target.write_bytes(b"{}")
        link = self.dest / batch_exporter.MANIFEST_FILENAME
        os.symlink(target, link)
        self._envelope("a.json", [_row("a-0")])
        self.assertEqual(
            self._run(),
            BatchPass(
                (), frozenset({"a.json"}), self.clock.mono + batch_exporter.HELD_RETRY_WAIT_S,
                False, False,
            ),
        )
        self.assertEqual(self.stats["last_error"], "load_job_manifest_refused: not a regular file")
        self.assertIsNone(self.stats["load_job"])
        self.assertEqual(self.server.requests, [])
        self.assertTrue(os.path.islink(link))
        self.assertEqual(target.read_bytes(), b"{}")

    @unittest.skipUnless(os.name == "posix", "symlinks need POSIX")
    def test_t18_symlinked_flush_marker_is_not_a_request(self) -> None:
        target = self.root / "marker-target"
        target.write_bytes(b'{"version": 1}')
        marker = self.dest / batch_exporter.FLUSH_MARKER_FILENAME
        os.symlink(target, marker)
        self._envelope("a.json", [_row("a-0")], age=100)
        self.assertEqual(self._run(),
                         BatchPass((), frozenset(), self.clock.mono + 200, True, False))
        self.assertEqual(self.server.requests, [])
        self.assertTrue(os.path.islink(marker))

    def test_t20_newer_manifest_is_left_alone(self) -> None:
        data = b'{"version": 3, "state": "something new"}'
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                self._fresh()
                path = self.dest / batch_exporter.MANIFEST_FILENAME
                path.write_bytes(data)
                self._envelope("a.json", [_row("a-0")])
                self._envelope("b.json", [_row("b-0")])
                held = frozenset({"a.json", "b.json"})
                self.assertEqual(
                    self._run(enabled=enabled),
                    BatchPass(
                        (), held, self.clock.mono + batch_exporter.HELD_RETRY_WAIT_S, False, False
                    ),
                )
                self.assertTrue(self.stats["last_error"].startswith(
                    "load_job_manifest_version: version 3 is newer than this plugin"
                ))
                self.assertEqual(path.read_bytes(), data)
                self.assertEqual(self.server.requests, [])
                self.assertEqual(self._dead_letters(prefix=""), [])

    def test_t20_without_the_exclusive_lock_load_jobs_are_off(self) -> None:
        with mock.patch.object(batch_exporter, "_EXCLUSIVE_LOCK", False):
            a = self._envelope("a.json", [_row("a-0")])
            b = self._envelope("b.json", [_row("b-0")])
            self.assertEqual(self._run(), BatchPass((a, b), frozenset(), None, False, False))
            self.assertIn("fcntl", self.stats["last_error"])
            self.assertEqual(self.server.requests, [])
        self._fresh()
        self._envelope("a.json", [_row("a-0")])
        self._run(deadline_in=10)
        self.assertEqual(self._manifest()["state"], "sealed")
        b = self._envelope("b.json", [_row("b-0")])
        with mock.patch.object(batch_exporter, "_EXCLUSIVE_LOCK", False):
            self.assertEqual(self._run(), BatchPass((b,), frozenset(), None, False, True))
            self.assertIn("fcntl", self.stats["last_error"])
        self.assertEqual(self._upload_ids(), [_JOB0])
        self._assert_loaded_once(["a-0"])
        self.assertEqual(self._pending_names(), ["b.json"])

    def test_drainer_extractor_feeds_the_manifest_and_the_table_create(self) -> None:
        destination = dict(_DESTINATION, auto_create_table=False, partition_expiration_days=90)
        envelope = self._envelope_dict([_row("a-0")], destination)
        self.assertEqual(drainer._extract_destination(envelope, self.cfg),
                         (_PROJECT, _DATASET, _TABLE, False, 90))
        self._envelope("a.json", [_row("a-0")], destination)
        self._run(deadline_in=10, extract=drainer._extract_destination)
        manifest = self._manifest()
        self.assertEqual((manifest["auto_create_table"], manifest["partition_expiration_days"]),
                         (False, 90))
        self._fresh()
        self.server.table_exists = False
        self._envelope("a.json", [_row("a-0")], dict(destination, auto_create_table=True))
        real = self.client.ensure_table
        with mock.patch.object(self.client, "ensure_table", wraps=real) as spy:
            result = self._run(extract=drainer._extract_destination)
        self.assertEqual(result, BatchPass((), frozenset(), None, False, True))
        spy.assert_called_once_with(_PROJECT, _DATASET, _TABLE, partition_expiration_days=90)
        self.assertEqual(self._upload_ids(), [_JOB0, _JOB1])
        self._assert_loaded_once(["a-0"])

    def test_invalid_manifest_is_quarantined_and_its_files_sealed_again(self) -> None:
        outside = self.root / "a.json"

        def escape(manifest: dict[str, Any]) -> None:
            manifest["files"][0]["name"] = "../a.json"
            outside.write_bytes(b"outside")

        def older_digest(manifest: dict[str, Any]) -> None:
            entry = manifest["files"][0]  # as a manifest written before rows_sha256
            entry["sha256"] = entry.pop("rows_sha256", "0" * 64)

        def ids(value: Any) -> Any:
            return lambda manifest: manifest["files"][0].update(row_ids=value)

        cases = [
            ("not a JSON object", None, "not a JSON object"),
            ("a file outside the directory", escape, "files"),
            ("the digest key of an older manifest", older_digest, "files"),
            # A manifest of version 1 lists no row ids: its batch cannot be compared
            # with the record, so it is not carried on.
            ("the version before row ids", lambda m: m.update(version=1), "version"),
            ("a file without row ids", lambda m: m["files"][0].pop("row_ids", None), "files"),
            ("row ids that are not text", ids(["0" * 24]), "files"),
            ("an id that is one digit short", ids("0" * 23), "files"),
            ("two ids for one row", ids("0" * 48), "files"),
            ("an id that is not hex", ids("g" * 24), "files"),
            ("an id in upper case", ids("A" * 24), "files"),
            ("the job id of another attempt", lambda m: m.update(job_id=_JOB1), "job_id"),
            ("a negative attempt", lambda m: m.update(attempt=-1), "attempt"),
            ("an unknown state", lambda m: m.update(state="paused"), "state"),
            ("no job_seen", lambda m: m.pop("job_seen", None), "job_seen"),
            ("no table_ensured_at", lambda m: m.pop("table_ensured_at", None),
             "table_ensured_at"),
            ("a retry age that is no number", lambda m: m.update(retry_age_s="1"),
             "retry_age_s"),
            ("a last failure that is not finite",
             lambda m: m.update(last_failure_at=float("inf")), "last_failure_at"),
        ]
        for name, change, problem in cases:
            with self.subTest(name):
                self._fresh()
                self._envelope("a.json", [_row("a-0")])
                self._run(deadline_in=10)
                path = self.dest / batch_exporter.MANIFEST_FILENAME
                manifest = json.loads(path.read_bytes())
                if change is None:
                    path.write_bytes(b"{oops")
                else:
                    change(manifest)
                    path.write_bytes(json.dumps(manifest).encode("ascii"))
                self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
                reason = f"load_job_manifest_invalid: {problem}"
                entries = self._dead_letters(prefix="corrupt-")
                self.assertEqual([entry["reason"] for entry in entries],
                                 [f"corrupt_envelope: {reason}"])
                self.assertEqual(self.stats["last_error"], reason)
                self.assertEqual(self._dead_letters(), [])
                self.assertEqual(self._upload_ids(), [f"bqaa_agy_{2:032x}_a0"])
                self._assert_loaded_once(["a-0"])
                self.assertEqual(self._pending_names(), [])
                if change is escape:
                    self.assertEqual(outside.read_bytes(), b"outside")

    def test_token_error_at_seal_and_on_resume(self) -> None:
        def fail() -> str:
            raise bigquery_rest.TokenError("no credentials: password=hunter2-secret")

        expected = "load_job_token_error: no credentials: password=[REDACTED]"
        good = self.client
        self.client = self._client(fetch=fail)
        self._envelope("a.json", [_row("a-0")])
        result = self._run()
        self.assertEqual((result.delegate, result.held, result.waiting, result.did_work),
                         ((), frozenset(), False, False))
        self.assertEqual(self.stats["last_error"], expected)
        self.assertEqual(self.server.requests, [])
        self.assertIsNone(self._manifest())
        # No manifest yet: the failure backs off in memory.
        key = str(self.dest)
        self.assertEqual(batch_exporter._MEMORY_BACKOFF[key][0], 1)
        self.client = good
        self.clock.advance(700)
        self._run(deadline_in=10)
        self.assertEqual(self._manifest()["state"], "sealed")
        self.assertNotIn(key, batch_exporter._MEMORY_BACKOFF)
        self.client = self._client(fetch=fail)
        self.clock.advance(700)
        self.assertEqual(self._run().held, frozenset({"a.json"}))
        self.assertEqual(self.stats["last_error"], expected)
        # With a manifest the failure is recorded in it, where it counts
        # towards the retry age; nothing is left in memory.
        manifest = self._manifest()
        self.assertEqual(
            (manifest["state"], manifest["last_error"], manifest["retries"],
             manifest["last_failure_at"]),
            ("sealed", expected, 1, self.clock.wall),
        )
        self.assertGreater(manifest["next_attempt_at"], self.clock.wall)
        self.assertEqual(self.stats["files_retried"], 1)
        self.assertNotIn(key, batch_exporter._MEMORY_BACKOFF)
        self.assertEqual(self.server.of("upload"), [])
        self.client = good
        self.clock.advance(700)
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        self._assert_loaded_once(["a-0"])
        self.assertEqual(self._files_containing(b"hunter2"), [])

    def test_seal_ids_that_are_not_32_hex_digits_are_never_used(self) -> None:
        bad = iter([
            None, 5, "", b"0" * 32,
            "0" * 31, "0" * 33, "g" * 32, "A" * 32,
            "0" * 32 + "\n", " " + "0" * 31, "0" * 15 + "-" + "0" * 16, "0x" + "0" * 30,
            "0" * 31 + "G", "0" * 31 + " ", "\u0660" * 32, "\uff10" * 32,
        ])
        self._envelope("a.json", [_row("a-0")])
        for failures in (1, 2):
            result = self._run(new_seal_id=lambda: next(bad))
            self.assertEqual(self.stats["last_error"], "load_job_seal_error: no usable seal id")
            self.assertFalse(result.did_work)
            self.assertIsNone(self._manifest())
            self.assertEqual(self.server.of("upload"), [])
            self.assertEqual(batch_exporter._MEMORY_BACKOFF[str(self.dest)][0], failures)
            self.clock.advance(700)
        self.assertEqual(next(bad, "end"), "end")
        self.assertEqual(self._run(), BatchPass((), frozenset(), None, False, True))
        self.assertEqual(self._upload_ids(), [_JOB0])

    def test_a_seal_id_whose_boundary_is_in_the_payload_is_skipped(self) -> None:
        other = "f" * 32
        seals = iter([_SEAL, other])
        self._envelope("a.json", [_row("a-0", content=json.dumps({"text": "bqaa_" + _SEAL}))])
        self.assertEqual(self._run(new_seal_id=lambda: next(seals)),
                         BatchPass((), frozenset(), None, False, True))
        self.assertEqual(self._upload_ids(), [f"bqaa_agy_{other}_a0"])
        (upload,) = self.server.of("upload")
        self.assertEqual(upload["headers"]["content-type"],
                         [f'multipart/related; boundary="bqaa_{other}"'])
        self._assert_loaded_once(["a-0"])

    def test_t20_no_token_shaped_literal_in_the_module_or_its_tests(self) -> None:
        # Built from pieces, so that the patterns do not match this file itself.
        patterns = (
            re.compile("ya29" + r"\."),
            re.compile("AI" + "za" + r"[0-9A-Za-z_-]{20,}"),
            re.compile("-----BEGIN " + r"[A-Z ]*" + "PRIVATE" + " KEY"),
        )
        for path in (_SCRIPTS_DIR / "batch_exporter.py", Path(__file__).resolve()):
            text = path.read_text(encoding="utf-8")
            for pattern in patterns:
                with self.subTest(file=path.name, pattern=pattern.pattern):
                    self.assertIsNone(pattern.search(text))


_DONE = BatchPass((), frozenset(), None, False, True)
_ACCESS_DENIED = ("accessDenied", "Access Denied: Table")
# The reply to a jobs.insert of a caller without bigquery.jobs.create.
_NO_JOBS_MESSAGE = (
    f"Access Denied: Project {_PROJECT}: User does not have bigquery.jobs.create "
    f"permission in project {_PROJECT}."
)
_NO_JOBS = ("status", 403, _error(403, _NO_JOBS_MESSAGE, "accessDenied"))
_NO_JOBS_REASON = "HTTP 403: " + _NO_JOBS_MESSAGE
_UNAVAILABLE = ("status", 503, _error(503, "Backend unavailable", "backendError"))
_RATE_429 = (
    "status",
    429,
    _error(429, "Exceeded rate limits: too many table update operations", "rateLimitExceeded"),
)


def _run_without_oserror(test: Any, **kwargs: Any) -> Any:
    """One call that must not raise ``OSError``: the caller's drain goes on after it."""
    try:
        return test._run(**kwargs)
    except OSError as exc:
        test.fail(f"process_pending raised {exc!r}")


class _FailedBatchMixin:
    """Helpers for tests that need a batch stopped in the ``failed`` state."""

    def _crash_once_failed(self: Any) -> None:
        """Run one call that dies right after the manifest is saved as ``failed``."""
        real_save = batch_exporter._save_manifest

        def save_then_crash(dest_dir: Path, manifest: Any) -> None:
            real_save(dest_dir, manifest)
            if manifest["state"] == "failed":
                raise _Crash("after the batch failed")

        with mock.patch.object(batch_exporter, "_save_manifest", save_then_crash):
            with self.assertRaises(_Crash):
                self._run()
        self.assertEqual(self._manifest()["state"], "failed")

    def _crash_before_the_source_is_removed(self: Any) -> list[Path]:
        """Run one call that dies after the copy and the record, before the source claim."""
        with mock.patch.object(batch_exporter, "_move_aside", side_effect=_Crash("power cut")):
            with self.assertRaises(_Crash):
                self._run()
        files = self._dead_letter_files()
        self.assertEqual(len(files), 1)
        return files

    def _crash_before_the_record(self: Any) -> list[Path]:
        """Run one call that dies between the dead-letter write and the record."""
        crash = _Crash("power cut")
        with mock.patch.object(batch_exporter, "_save_completed", side_effect=crash):
            with self.assertRaises(_Crash):
                self._run()
        self.assertIsNone(self._record())
        files = self._dead_letter_files()
        self.assertEqual(len(files), 1)
        return files

    def _dead_letter_files(self: Any) -> list[Path]:
        folder = self.dest / spool.DEAD_LETTER_DIRNAME
        return sorted(folder.iterdir()) if folder.is_dir() else []


class RepublishTest(_FailedBatchMixin, _ExporterTestBase):
    """T26: a pending file written again with the same rows is still the sealed file."""

    def _republish(self, name: str, rows: Any) -> None:
        """What outbox recovery does: the same file name and rows, a new ``enqueued_at``."""
        before = (self.dest / name).read_bytes()
        self._envelope(name, rows, age=5)
        self.assertNotEqual((self.dest / name).read_bytes(), before)

    def test_t26_republished_while_the_job_runs_is_removed_once(self) -> None:
        self._envelope("a.json", _rows("a", 2))
        self.server.running_gets = 12
        self._run(deadline_in=40)
        self.assertEqual(self._manifest()["state"], "submitted")
        self._republish("a.json", _rows("a", 2))
        self.server.running_gets = 0
        self.assertEqual(self._run(), _DONE)
        self.assertEqual((self.stats["rows_sent"], self.stats["files_drained"]), (2, 1))
        self.assertEqual(self._pending_names(), [])
        self.assertIsNone(self._manifest())
        self._until_quiet()
        self.assertEqual(self._upload_ids(), [_JOB0])
        self._assert_loaded_once(["a-0", "a-1"])

    def test_t26_republished_before_the_upload_keeps_the_batch(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self._run(deadline_in=10)
        self.assertEqual(self._manifest()["state"], "sealed")
        self._republish("a.json", [_row("a-0")])
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._upload_ids(), [_JOB0])
        (upload,) = self._uploads()
        self.assertEqual(upload["payload"], _LINE_A0)
        self._assert_loaded_once(["a-0"])
        self.assertEqual(self._pending_names(), [])

    def test_t26_republished_before_a_repost_sends_the_same_job_again(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].append(_UNAVAILABLE)
        self._run()
        self.assertEqual(self._manifest()["state"], "submitted")
        self._republish("a.json", [_row("a-0")])
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._upload_ids(), [_JOB0, _JOB0])
        self._assert_loaded_once(["a-0"])
        self.assertEqual(self._pending_names(), [])

    def test_t26_republished_after_the_batch_failed_is_dead_lettered_once(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.next_job_errors = [_ACCESS_DENIED]
        self._crash_once_failed()
        self._republish("a.json", [_row("a-0")])
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        self.assertEqual([entry["rows"] for entry in self._dead_letters()], [[_row("a-0")]])
        self.assertEqual(self._pending_names(), [])
        self.assertIsNone(self._manifest())
        self._until_quiet()
        self.assertEqual(self._upload_ids(), [_JOB0])  # not sealed again as a new batch
        self.assertEqual(self._table_ids(), [])

    def test_t26_changed_rows_are_never_taken_for_the_sealed_ones(self) -> None:
        self._envelope("a.json", _rows("a", 2))
        self._run(deadline_in=10)
        self.assertEqual(self._manifest()["state"], "sealed")
        # The same number of rows, and one of them is another row.
        self._envelope("a.json", [_row("a-0"), _row("n-1")])
        self.assertEqual(self._run(), self._due_now())
        self.assertIsNone(self._manifest())
        self.assertEqual(self.server.of("upload"), [])
        self._until_quiet()
        self.assertEqual(self._upload_ids(), [f"bqaa_agy_{2:032x}_a0"])
        self._assert_loaded_once(["a-0", "n-1"])

    def test_t26_a_changed_file_of_a_failed_batch_is_not_dead_lettered(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self._envelope("b.json", [_row("b-0")])
        self.server.next_job_errors = [_ACCESS_DENIED]
        self._crash_once_failed()
        self._envelope("b.json", [_row("b-new")])
        self.clock.advance(700)
        self._run()
        self.assertEqual([entry["rows"] for entry in self._dead_letters()], [[_row("a-0")]])
        self.assertEqual(self._pending_names(), ["b.json"])
        self.assertIsNone(self._manifest())
        self._until_quiet()
        self._assert_loaded_once(["b-new"])
        self.assertEqual(self._pending_names(), [])

    def test_t41_a_dropped_batch_with_no_file_left_asks_for_no_wake(self) -> None:
        source = self._envelope("a.json", [_row("a-0")])
        self._run(deadline_in=10)
        self.assertEqual(self._manifest()["state"], "sealed")
        os.unlink(source)
        # The manifest is dropped and nothing is pending: no call is due for it.
        self.assertEqual(self._run(), _DONE)
        self.assertIsNone(self._manifest())
        self.assertEqual(self.server.of("upload"), [])


class DeadLetterOnceTest(_FailedBatchMixin, _ExporterTestBase):
    """T27: the rows of a failed batch reach dead-letter exactly once."""

    def _failing(self, names: str = "a") -> None:
        for name in names:
            self._envelope(f"{name}.json", [_row(f"{name}-0")])
        self.server.next_job_errors = [_ACCESS_DENIED]

    def test_t27_a_crash_before_the_source_is_removed_leaves_one_copy(self) -> None:
        self._failing()
        files = self._crash_before_the_source_is_removed()
        before = files[0].read_bytes()
        self.assertEqual(self._manifest()["state"], "failed")
        self.assertEqual(self._pending_names(), ["a.json"])
        # The batch is listed before its first file is removed, and the call that
        # lists it counts what it set aside.
        self.assertEqual(self._record_jobs(), [(_JOB0, "dead_letter", ["a.json"])])
        self.assertEqual(
            (self.stats["rows_dead_lettered"], self.stats["files_dead_lettered"]), (1, 1)
        )
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._dead_letter_files(), files)
        self.assertEqual(files[0].read_bytes(), before)  # found again, not written again
        # The call that goes on finds the batch listed: it counts nothing again.
        self.assertEqual(
            (self.stats["rows_dead_lettered"], self.stats["files_dead_lettered"]), (0, 0)
        )
        self.assertEqual(self._pending_names(), [])
        self.assertIsNone(self._manifest())
        # A replay brings the row back once.
        self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_files"], 1)
        (replayed,) = self._pending()
        self.assertEqual(json.loads(replayed.read_bytes())["rows"], [_row("a-0")])

    def test_t27_crash_before_and_after_every_io_call_of_a_failing_batch(self) -> None:
        tap = _IoTap(self)
        self._failing("ab")
        tap.count_only()
        self.assertEqual(self._run(), _DONE)
        counts = dict(tap.calls)
        self.assertEqual(counts, {
            "_http_post": 1, "_save_manifest": 4, "_write_dead_letter": 2, "_move_aside": 2,
            "_unlink": 2, "_save_completed": 1, "_drop_manifest": 1,
        })
        swept = 0
        for name, calls in counts.items():
            for n in range(1, calls + 1):
                for when in ("before", "after"):
                    with self.subTest(io=name, call=n, when=when):
                        self._fresh()
                        self._failing("ab")
                        tap.arm(name, n, when)
                        self._run_through_crash()
                        self.assertEqual(tap.fired, 1)
                        self.assertEqual(
                            sorted(e["rows"][0]["event_id"] for e in self._dead_letters()),
                            ["a-0", "b-0"],
                        )
                        self.assertEqual(len(self._dead_letter_files()), 2)
                        self.assertEqual(self._table_ids(), [])
                        self.assertEqual(self._pending_names(), [])
                        self.assertIsNone(self._manifest())
                        self.assertEqual(
                            [batch[1:] for batch in self._record_jobs()],
                            [("dead_letter", ["a.json", "b.json"])],
                        )
                    swept += 1
        self.assertEqual(swept, 26)

    def test_t27_a_file_of_that_name_with_other_content_is_written_over(self) -> None:
        other_rows = json.dumps({"rows": [_row("x-0")]}).encode("ascii")
        for name, junk in (("torn", b'{"rows": [{"eve'), ("other rows", other_rows)):
            with self.subTest(name):
                self._fresh()
                self._failing()
                files = self._crash_before_the_record()
                files[0].write_bytes(junk)
                self.clock.advance(700)
                self.assertEqual(self._run(), _DONE)
                self.assertEqual(self._dead_letter_files(), files)
                (entry,) = self._dead_letters()
                self.assertEqual(entry["rows"], [_row("a-0")])
                self.assertEqual(entry["reason"], "accessDenied: Access Denied: Table")
                self.assertEqual(self._pending_names(), [])

    @unittest.skipUnless(os.name == "posix", "symlinks need POSIX")
    def test_t27_a_symlink_at_the_dead_letter_name_is_refused(self) -> None:
        self._failing()
        files = self._crash_before_the_record()
        target = self.root / "elsewhere.json"
        target.write_bytes(b"{}")
        os.unlink(files[0])
        os.symlink(target, files[0])
        self.clock.advance(700)
        result = self._run()
        self.assertEqual(result.held, frozenset({"a.json"}))
        self.assertTrue(self.stats["last_error"].startswith("load_job_dead_letter_error: "))
        self.assertEqual(self._manifest()["state"], "failed")
        self.assertEqual(self._pending_names(), ["a.json"])
        self.assertEqual(target.read_bytes(), b"{}")
        self.assertTrue(os.path.islink(files[0]))
        os.unlink(files[0])
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        (entry,) = self._dead_letters()
        self.assertEqual(entry["rows"], [_row("a-0")])
        self.assertEqual(self._pending_names(), [])

    def test_t27_the_dead_letter_file_is_private_named_by_its_source_and_replayable(self) -> None:
        self._envelope("a.json", _rows("a", 2), attempts=0)
        enqueued_at = self.clock.wall - 400
        self.server.next_job_errors = [_ACCESS_DENIED]
        self.assertEqual(self._run(), _DONE)
        files = self._dead_letter_files()
        self.assertEqual(len(files), 1)
        # The name is made from the source file's name and the digest of its lines.
        lines = b"".join(batch_exporter.ndjson_line(row) for row in _rows("a", 2))
        identity = b"a.json\0" + hashlib.sha256(lines).hexdigest().encode("ascii")
        self.assertEqual(files[0].name, f"dl-{hashlib.sha256(identity).hexdigest()[:32]}.json")
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(files[0].stat().st_mode), 0o600)
        entry = json.loads(files[0].read_bytes())
        self.assertEqual(entry, {
            "version": spool.SPOOL_VERSION,
            "destination": _DESTINATION,
            "enqueued_at": enqueued_at,
            "quarantined_at": self.clock.wall,
            "attempts": 0,
            "reason": "accessDenied: Access Denied: Table",
            "row_errors": {},
            "rows": _rows("a", 2),
        })
        # The same keys as a dead-letter file of the envelope path.
        other = spool.quarantine_rows(
            self.dest, self._envelope_dict([_row("b-0")]), [_row("b-0")], "rejected"
        )
        self.assertEqual(set(entry), set(json.loads(other.read_bytes())))
        self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_files"], 2)

    def test_t27_a_source_that_cannot_be_removed_is_not_copied_again(self) -> None:
        self._failing()
        denied = PermissionError(errno.EACCES, "Permission denied")
        with mock.patch.object(batch_exporter, "_unlink", side_effect=denied):
            result = _run_without_oserror(self)
        self.assertEqual(result.held, frozenset({"a.json"}))
        self.assertTrue(self.stats["last_error"].startswith("load_job_unlink_error: "))
        self.assertEqual(self._manifest()["state"], "failed")
        files = self._dead_letter_files()
        self.assertEqual(len(files), 1)
        before = files[0].read_bytes()
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._dead_letter_files(), files)
        self.assertEqual(files[0].read_bytes(), before)
        self.assertEqual(self._pending_names(), [])
        self.assertIsNone(self._manifest())

    def _replay(self) -> Path:
        """What ``backfill`` does with one dead-letter file: its rows are pending again."""
        self.assertEqual(spool.replay_dead_letters(self.dest), {
            "replayed_files": 1, "replayed_rows": 1, "skipped_files": 0, "failed_files": 0,
        })
        self.assertEqual(self._dead_letter_files(), [])
        (replay,) = [path for path in self._pending() if path.name.startswith("replay-")]
        return self._age(replay, 400)

    def test_t40_a_replay_between_the_copy_and_the_unlink_makes_no_second_copy(self) -> None:
        cases = {
            "the call died before the unlink": self._crash_before_the_source_is_removed,
            "the call died before the record": self._crash_before_the_record,
        }
        tap = _IoTap(self)
        for name, crash in cases.items():
            with self.subTest(name):
                self._fresh()
                self._failing()
                (copy,) = crash()
                self.assertEqual(self._pending_names(), ["a.json"])
                # A backfill runs before this destination is drained again.
                replay = self._replay()
                content = replay.read_bytes()
                self.assertEqual(json.loads(content)["replayed_from"], copy.name)
                self.clock.advance(700)
                tap.count_only()
                # The call goes on with the failed batch and writes no copy: the row
                # is on its way again. The replay file is the caller's, as it is.
                self.assertEqual(
                    self._run(enabled=False),
                    BatchPass((replay,), frozenset(), None, False, True),
                )
                writes = {"_move_aside": 1, "_unlink": 1, "_drop_manifest": 1}
                # The rows are counted by the call that lists the batch: the one
                # that died after the record, or else this one.
                counted = (0, 0)
                if crash == self._crash_before_the_record:
                    writes["_save_completed"] = 1
                    counted = (1, 1)
                self.assertEqual(dict(tap.calls), writes)
                self.assertEqual(self._dead_letter_files(), [])
                self.assertEqual(self._pending_names(), [replay.name])
                self.assertEqual(replay.read_bytes(), content)
                self.assertEqual(
                    (self.stats["rows_dead_lettered"], self.stats["files_dead_lettered"]),
                    counted,
                )
                self.assertEqual(self._record_jobs(), [(_JOB0, "dead_letter", ["a.json"])])
                # The replay file is sent, once, and no file is dead-lettered after it.
                self.assertEqual(self._run(), _DONE)
                self.assertEqual(self._handled(), (0, 0))
                self._assert_loaded_once(["a-0"])
                self.assertEqual(self._dead_letter_files(), [])
                self.assertEqual(self._pending_names(), [])

    def test_t40_a_replay_after_a_crash_at_any_io_call_sends_each_row_once(self) -> None:
        tap = _IoTap(self)
        points = {
            "_http_post": 1, "_save_manifest": 4, "_write_dead_letter": 2, "_save_completed": 1,
            "_move_aside": 2, "_unlink": 2, "_drop_manifest": 1,
        }
        swept = 0
        for name, calls in points.items():
            for n in range(1, calls + 1):
                for when in ("before", "after"):
                    with self.subTest(io=name, call=n, when=when):
                        self._fresh()
                        self._failing("ab")
                        tap.arm(name, n, when)
                        with self.assertRaises(_Crash):
                            self._run()
                        batch_exporter._MEMORY_BACKOFF.clear()
                        # A backfill replays what is in dead-letter at that moment,
                        # before the next drain goes on with the batch ...
                        spool.replay_dead_letters(self.dest)
                        self._run_through_crash()
                        # ... and once more after it, for what went there since.
                        spool.replay_dead_letters(self.dest)
                        self._run_through_crash()
                        self.assertEqual(sorted(self._table_ids()), ["a-0", "b-0"])
                        self.assertEqual(self._dead_letter_files(), [])
                        self.assertEqual(self._pending_names(), [])
                        self.assertIsNone(self._manifest())
                    swept += 1
        self.assertEqual(swept, 26)

    def test_t40_once_the_batch_is_listed_no_copy_is_written_again(self) -> None:
        self._failing()
        self._crash_before_the_source_is_removed()
        self.assertEqual(self._record_jobs(), [(_JOB0, "dead_letter", ["a.json"])])
        # A replay took the copy back to the pending files, and its row was sent
        # before this destination is drained again: nothing tells of the copy now.
        os.unlink(self._replay())
        tap = _IoTap(self)
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(dict(tap.calls), {"_move_aside": 1, "_unlink": 1, "_drop_manifest": 1})
        self.assertEqual(self._dead_letter_files(), [])
        self.assertEqual(self._pending_names(), [])
        self.assertIsNone(self._manifest())

    def test_t40_a_file_that_has_no_copy_is_not_removed_when_the_call_goes_on(self) -> None:
        self._failing("ab")
        self._crash_once_failed()
        self._envelope("b.json", [_row("b-new")])  # rewritten: its sealed row gets no copy
        self.clock.advance(700)
        self._crash_before_the_source_is_removed()
        self.assertEqual(self._record_jobs(), [(_JOB0, "dead_letter", ["a.json"])])
        # Counted by the call that listed the batch: the file with a copy, alone.
        self.assertEqual(
            (self.stats["rows_dead_lettered"], self.stats["files_dead_lettered"]), (1, 1)
        )
        # The hook writes the sealed row of b.json again, under the same name.
        self._envelope("b.json", [_row("b-0")])
        self.clock.advance(700)
        self.assertEqual(self._run(), self._due_now())
        # The record lists a.json alone: b.json is in no copy, and it stays.
        self.assertEqual(self._pending_names(), ["b.json"])
        self.assertIsNone(self._manifest())
        self.assertEqual(
            (self.stats["rows_dead_lettered"], self.stats["files_dead_lettered"]), (0, 0)
        )
        self._until_quiet()
        self.assertEqual(self._table_ids(), ["b-0"])
        self.assertEqual([entry["rows"] for entry in self._dead_letters()], [[_row("a-0")]])

    def test_t40_a_row_of_a_failed_batch_in_another_file_is_sent_as_a_new_row(self) -> None:
        self._failing()
        self._crash_once_failed()
        # The hook wrote the row into another file since. No job loaded it.
        os.unlink(self.dest / "a.json")
        self._envelope("x.json", [_row("a-0"), _row("n-0")])
        self.clock.advance(700)
        self._until_quiet()
        # So it is not looked for in the other files: nothing is set aside or listed
        # for the failed batch, and the file that holds the row now sends it.
        self.assertEqual(self._dead_letter_files(), [])
        self.assertEqual(
            [(outcome, names) for _, outcome, names in self._record_jobs()],
            [("loaded", ["x.json"])],
        )
        self.assertEqual(self._upload_rows(), [["a-0"], ["a-0", "n-0"]])
        self.assertEqual(self._table_ids(), ["a-0", "n-0"])

    def test_t40_a_replay_file_that_cannot_be_read_keeps_the_failed_batch(self) -> None:
        self._failing()
        self._crash_before_the_record()
        replay = self._replay()
        switch = self._unreadable(replay.name)
        switch["on"] = True
        self.clock.advance(700)
        result = _run_without_oserror(self)
        # It may hold the row of a.json: until it is read, no copy is written.
        self.assertEqual(result.held, frozenset({"a.json"}))
        note = self.stats["last_error"] or ""
        self.assertTrue(note.startswith("load_job_dead_letter_error: "), note)
        self.assertEqual(self._manifest()["state"], "failed")
        self.assertEqual(self._dead_letter_files(), [])
        self.assertIsNone(self._record())
        switch["on"] = False
        self.clock.advance(700)
        self.assertEqual(self._run(), self._due_now())
        self.assertEqual(self._dead_letter_files(), [])
        self.assertEqual(self._pending_names(), [replay.name])
        self._until_quiet()
        self._assert_loaded_once(["a-0"])
        self.assertEqual(self._dead_letter_files(), [])

    def test_t42_a_replay_file_with_other_rows_does_not_stand_for_the_copy(self) -> None:
        rows = _rows("a", 2)
        cases = {
            "other rows": [_row("x-0"), _row("x-1")],
            "one of the two rows": [_row("a-1")],
        }
        for name, replayed in cases.items():
            with self.subTest(name):
                self._fresh()
                self._envelope("a.json", rows)
                self.server.next_job_errors = [_ACCESS_DENIED]
                (copy,) = self._crash_before_the_record()
                # The copy is gone, and a pending file names it as a replay of it
                # would: but that file does not hold the rows of a.json.
                os.unlink(copy)
                self._envelope("replay-0.json", replayed, replayed_from=copy.name)
                self.clock.advance(700)
                self._run(enabled=False)
                # So the copy is written: the rows of a.json would be nowhere else.
                self.assertEqual(self._dead_letter_files(), [copy])
                self.assertEqual([entry["rows"] for entry in self._dead_letters()], [rows])
                self.assertEqual(self._record_jobs(), [(_JOB0, "dead_letter", ["a.json"])])
                self.assertEqual(self._pending_names(), ["replay-0.json"])
                self.assertIsNone(self._manifest())

    def test_t42_a_replay_with_the_same_events_stands_for_the_copy_of_a_failed_batch(self) -> None:
        rows = _rows("a", 2)
        self._envelope("a.json", rows)
        self.server.next_job_errors = [_ACCESS_DENIED]
        (copy,) = self._crash_before_the_record()
        # A replay took the copy back, with its rows the other way round: the
        # lines are not the sealed ones, and each event is on its way all the same.
        os.unlink(copy)
        self._envelope("replay-0.json", rows[::-1], replayed_from=copy.name)
        self.clock.advance(700)
        self._run(enabled=False)
        # So no second copy is written, and the file of the batch is removed.
        self.assertEqual(self._dead_letter_files(), [])
        self.assertEqual(self._record_jobs(), [(_JOB0, "dead_letter", ["a.json"])])
        self.assertEqual(self._pending_names(), ["replay-0.json"])
        self.assertIsNone(self._manifest())

    def test_t42_a_file_with_some_rows_of_a_failed_batch_is_not_taken_for_its_copy(self) -> None:
        self._envelope("a.json", _rows("a", 2))
        self.server.next_job_errors = [_ACCESS_DENIED]
        (copy,) = self._crash_before_the_record()
        # Someone cut the copy short, and the hook took its file away since.
        entry = json.loads(copy.read_bytes())
        copy.write_bytes(json.dumps(dict(entry, rows=[_row("a-1")])).encode("ascii"))
        short = copy.read_bytes()
        os.unlink(self.dest / "a.json")
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        # A failed batch writes whole copies only, and no job loaded its rows:
        # nothing is listed for it, and the file is left as it is.
        self.assertIsNone(self._manifest())
        self.assertIsNone(self._record())
        self.assertEqual(copy.read_bytes(), short)

    # -- T45 -------------------------------------------------------------------

    def _counted(self) -> tuple[int, int]:
        """The rows and the files the last call counted as set aside in dead-letter."""
        return self.stats["rows_dead_lettered"], self.stats["files_dead_lettered"]

    def _crash_before_the_manifest_is_dropped(self) -> Path:
        """Run one call that dies after it removed the source, the manifest still on disk."""
        crash = _Crash("power cut")
        with mock.patch.object(batch_exporter, "_drop_manifest", side_effect=crash):
            with self.assertRaises(_Crash):
                self._run()
        self.assertEqual(self._manifest()["state"], "failed")
        self.assertEqual(self._pending_names(), [])
        self.assertEqual(self._counted(), (1, 1))
        (copy,) = self._dead_letter_files()
        return copy

    def test_t45_a_copy_put_back_under_the_name_of_its_rows_is_not_removed(self) -> None:
        self._failing()
        copy = self._crash_before_the_manifest_is_dropped()
        # Someone put the dead-letter file back by hand under the name its rows had,
        # before this destination was drained again.
        os.replace(copy, self.dest / "a.json")
        back = self._age(self.dest / "a.json", 400)
        before = back.read_bytes()
        self.assertIn("quarantined_at", json.loads(before))
        self.clock.advance(700)
        # The call goes on with the batch, which lists that name. The rows are in
        # this file and nowhere else: it stays, and the batch is over.
        self.assertEqual(self._run(), self._due_now())
        self.assertIsNone(self._manifest())
        self.assertEqual(back.read_bytes(), before)
        self.assertEqual(self._dead_letter_files(), [])
        self.assertEqual(self._counted(), (0, 0))
        # It is sent, as someone meant it to be.
        self.assertEqual(self._run(force=True), _DONE)
        self._assert_loaded_once(["a-0"])
        self.assertEqual(self._pending_names(), [])

    def test_t45_the_replay_of_a_copy_under_the_name_of_its_rows_is_not_removed(self) -> None:
        # A replay is sealed, and its batch fails in its turn.
        self._envelope("replay-0.json", [_row("a-0")], replayed_from="dl-0.json")
        self.server.next_job_errors = [_ACCESS_DENIED]
        copy = self._crash_before_the_manifest_is_dropped()
        # The copy is replayed before this destination is drained again, and the
        # replay file has the name the sealed file had.
        rows = json.loads(copy.read_bytes())["rows"]
        os.unlink(copy)
        back = self._envelope("replay-0.json", rows, replayed_from=copy.name)
        before = back.read_bytes()
        self.clock.advance(700)
        # It is the only place the rows are in: it stays.
        self.assertEqual(self._run(), self._due_now())
        self.assertIsNone(self._manifest())
        self.assertEqual(back.read_bytes(), before)
        self.assertEqual(self._dead_letter_files(), [])
        self.assertEqual(self._counted(), (0, 0))

    def test_t45_a_file_sent_on_purpose_is_removed_when_its_batch_fails_in_its_turn(self) -> None:
        cases = {
            "a replay": {"replayed_from": "dl-0.json"},
            "a file put back by hand": {"quarantined_at": 5.0},
        }
        for name, extra in cases.items():
            with self.subTest(name):
                self._fresh()
                self._envelope("a.json", [_row("a-0")], **extra)
                self.server.next_job_errors = [_ACCESS_DENIED]
                # The copy that was made now holds its rows: the sealed file can go.
                self.assertEqual(self._run(), _DONE)
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(
                    [entry["rows"] for entry in self._dead_letters()], [[_row("a-0")]]
                )
                self.assertEqual(self._counted(), (1, 1))

    def test_t45_a_file_sent_on_purpose_is_removed_when_its_copy_was_replayed(self) -> None:
        self._envelope("a.json", [_row("a-0")], quarantined_at=5.0)
        self.server.next_job_errors = [_ACCESS_DENIED]
        (copy,) = self._crash_before_the_source_is_removed()
        self.assertEqual(self._pending_names(), ["a.json"])
        # A backfill runs before this destination is drained again.
        replay = self._replay()
        content = replay.read_bytes()
        self.assertEqual(json.loads(content)["replayed_from"], copy.name)
        self.clock.advance(700)
        # The rows are on their way in the replay: the sealed file goes, and the
        # rows are sent once.
        self.assertEqual(
            self._run(enabled=False), BatchPass((replay,), frozenset(), None, False, True)
        )
        self.assertEqual(self._pending_names(), [replay.name])
        self.assertEqual(replay.read_bytes(), content)
        self.assertEqual(self._dead_letter_files(), [])

    def test_t45_a_file_sent_on_purpose_waits_while_its_copy_cannot_be_read(self) -> None:
        self._envelope("a.json", [_row("a-0")], quarantined_at=5.0)
        self.server.next_job_errors = [_ACCESS_DENIED]
        (copy,) = self._crash_before_the_source_is_removed()
        switch = self._unreadable(copy.name)
        switch["on"] = True
        self.clock.advance(700)
        # The copy may hold the rows or not: until it is read, the file stays.
        result = _run_without_oserror(self)
        self.assertEqual(result.held, frozenset({"a.json"}))
        note = self.stats["last_error"] or ""
        self.assertTrue(note.startswith("load_job_read_error: "), note)
        self.assertEqual(self._manifest()["state"], "failed")
        self.assertEqual(self._pending_names(), ["a.json"])
        switch["on"] = False
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._pending_names(), [])
        self.assertEqual(self._dead_letter_files(), [copy])

    def test_t45_a_file_that_is_not_the_sealed_one_is_left_under_its_name(self) -> None:
        row = _row("a-0")
        cases = {
            "marked as a dry run": {"dry_run": True},
            "for another table": {"destination": dict(_DESTINATION, table="other_events")},
        }
        for name, changes in cases.items():
            for when in ("before the batch is set aside", "right after the batch is listed"):
                with self.subTest(name, when=when):
                    self._fresh()
                    self._failing()
                    self._crash_once_failed()
                    real = batch_exporter._save_completed

                    def save(dest_dir: Path, record: Any) -> None:
                        real(dest_dir, record)
                        self._envelope("a.json", [row], **changes)

                    early = when.startswith("before")
                    if early:
                        self._envelope("a.json", [row], **changes)
                    with mock.patch.object(batch_exporter, "_save_completed", save):
                        self._run()
                    self.assertIsNone(self._manifest())
                    # The same rows, and not the file that was sealed: it stays as it
                    # is, and no copy is made of it.
                    self.assertEqual(self._pending_names(), ["a.json"])
                    envelope = json.loads((self.dest / "a.json").read_bytes())
                    self.assertEqual({key: envelope[key] for key in changes}, changes)
                    copies = 0 if early else 1
                    self.assertEqual(len(self._dead_letter_files()), copies)
                    self.assertEqual(self._counted(), (copies, copies))
                    self.assertEqual(self._record() is None, early)

    @unittest.skipUnless(os.name == "posix", "symbolic links need POSIX")
    def test_t45_a_copy_behind_a_link_does_not_stand_for_a_file_that_is_gone(self) -> None:
        self._failing()
        (copy,) = self._crash_before_the_record()
        # The dead-letter directory is a link now, to a place that has such a copy,
        # and the hook took the sealed file away.
        outside = self.root / "outside"
        outside.mkdir(mode=0o700)
        os.replace(copy, outside / copy.name)
        os.rmdir(copy.parent)
        os.symlink(outside, copy.parent, target_is_directory=True)
        os.unlink(self.dest / "a.json")
        self.clock.advance(700)
        result = _run_without_oserror(self)
        # What is there is not read: the batch waits, and no row is listed as set aside.
        self.assertEqual(result.held, frozenset({"a.json"}))
        note = self.stats["last_error"] or ""
        self.assertTrue(note.startswith("load_job_read_error: "), note)
        self.assertEqual(self._manifest()["state"], "failed")
        self.assertIsNone(self._record())
        self.assertEqual(self._counted(), (0, 0))

    def test_t45_rows_in_a_copy_are_counted_when_the_record_lists_them(self) -> None:
        self._failing()
        (copy,) = self._crash_before_the_record()
        kept = copy.read_bytes()
        self.clock.advance(700)
        # The copy is there, and the record cannot be written: the call did no work.
        with self._failing_io("_save_completed", 1):
            result = _run_without_oserror(self)
        note = self.stats["last_error"] or ""
        self.assertTrue(note.startswith("load_job_completed_record_error: "), note)
        self.assertEqual((result.held, result.did_work), (frozenset({"a.json"}), False))
        self.assertEqual(self._counted(), (0, 0))
        # The hook takes the file away. The copy has its rows: the next call lists
        # the batch, and the rows count then.
        os.unlink(self.dest / "a.json")
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._counted(), (1, 1))
        self.assertEqual(copy.read_bytes(), kept)
        self.assertEqual(self._record_jobs(), [(_JOB0, "dead_letter", ["a.json"])])

    def test_t45_half_a_character_in_a_reply_or_an_envelope_stops_no_write(self) -> None:
        # A lone surrogate, as JSON can escape it: UTF-8 cannot write it.
        destination = dict(_DESTINATION, note="\ud800")
        envelope = self._envelope_dict([_row("a-0")], destination=destination)
        self._write_raw("a.json", json.dumps(envelope).encode("ascii"))
        self.server.next_job_errors = [("accessDenied", "Access Denied: Table \ud800")]
        self.assertEqual(self._run(), _DONE)
        # The note has a "?" in its place, and the copy has the envelope as it was.
        note = self.stats["last_error"]
        self.assertIn("Access Denied: Table ?", note)
        self.assertEqual(note.encode("utf-8").decode("utf-8"), note)
        (copy,) = self._dead_letter_files()
        entry = json.loads(copy.read_bytes())
        self.assertEqual((entry["rows"], entry["destination"]), ([_row("a-0")], destination))
        self.assertIn("Access Denied: Table ?", entry["reason"])
        self.assertEqual(self._pending_names(), [])
        self.assertEqual(self._record_jobs(), [(_JOB0, "dead_letter", ["a.json"])])

    def test_t45_half_a_character_in_a_manifest_stops_no_write(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self._run(deadline_in=10)  # sealed, with too little time left to upload
        manifest = self._manifest()
        self.assertEqual(manifest["state"], "sealed")
        # A lone surrogate, as JSON can escape it, in text that the manifest carries
        # on from one write to the next.
        manifest["last_error"] = "\ud800"
        path = self.dest / batch_exporter.MANIFEST_FILENAME
        path.write_bytes(json.dumps(manifest).encode("ascii"))
        self.server.reply_done = True
        self.assertEqual(self._run(), _DONE)
        self._assert_loaded_once(["a-0"])
        self.assertEqual(self._record_jobs(), [(_JOB0, "loaded", ["a.json"])])

    def test_t45_a_copy_written_now_is_work_done_when_the_record_fails(self) -> None:
        self._failing()
        tap = _IoTap(self)
        tap.arm("_write_dead_letter", 1, "before")
        with self.assertRaises(_Crash):
            self._run()
        tap.count_only()
        self.assertEqual(self._manifest()["state"], "failed")
        self.assertEqual(self._dead_letter_files(), [])
        self.clock.advance(700)
        # This call writes the copy and cannot write the record: it did work, and
        # no row counts before the record lists it.
        with self._failing_io("_save_completed", 1):
            result = _run_without_oserror(self)
        self.assertEqual((result.held, result.did_work), (frozenset({"a.json"}), True))
        self.assertEqual(dict(tap.calls), {"_write_dead_letter": 1})
        self.assertEqual(len(self._dead_letter_files()), 1)
        self.assertEqual(self._counted(), (0, 0))

    def test_t45_a_copy_that_a_replay_holds_is_no_work_when_the_record_fails(self) -> None:
        self._failing()
        (copy,) = self._crash_before_the_record()
        # Someone replays the copy before the next call.
        self._envelope("replay-0.json", [_row("a-0")], replayed_from=copy.name)
        os.unlink(copy)
        self.clock.advance(700)
        tap = _IoTap(self)
        with self._failing_io("_save_completed", 1):
            result = _run_without_oserror(self)
        # No second copy is written, and the record cannot be written: no work.
        self.assertEqual((result.held, result.did_work), (frozenset({"a.json"}), False))
        self.assertEqual(dict(tap.calls), {})
        self.assertEqual(self._dead_letter_files(), [])
        self.assertEqual(self._counted(), (0, 0))


class RetryAgeTest(_ExporterTestBase):
    """T28: max_retry_age_s bounds the time a batch spends failing, not the age of its rows."""

    def test_t28_one_failure_does_not_dead_letter_old_or_fresh_rows(self) -> None:
        # A laptop was closed for two days: one file is older than the retry age.
        self._envelope("a.json", [_row("a-0")], age=200_000)
        self._envelope("b.json", [_row("b-0")])
        self.server.faults["upload"].append(_RATE_429)
        self._run(max_retry_age_s=86400)
        manifest = self._manifest()
        self.assertIsNotNone(manifest)
        self.assertEqual(manifest["state"], "sealed")
        self.assertEqual(self._dead_letters(prefix=""), [])
        self.clock.advance(700)
        # The second try loads both files: the age of the rows ends nothing.
        self.assertEqual(self._run(max_retry_age_s=86400), _DONE)
        self.assertEqual(self._dead_letters(prefix=""), [])
        self._assert_loaded_once(["a-0", "b-0"])
        # The first failure started the retry age; no time had been spent failing.
        self.assertEqual(manifest.get("retry_age_s"), 0.0)

    def test_t28_a_long_pause_between_two_failures_counts_for_an_hour(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].extend([_RATE_429] * 2)
        self._run(max_retry_age_s=86400)
        self.clock.advance(3 * 86400)  # the laptop was closed for three days
        self._run(max_retry_age_s=86400)
        manifest = self._manifest()
        self.assertIsNotNone(manifest)
        self.assertEqual((manifest["state"], manifest.get("retry_age_s")), ("sealed", 3600.0))
        self.assertEqual(self.stats["load_job"]["retry_age_s"], 3600.0)
        self.assertEqual(self._dead_letters(prefix=""), [])
        self.clock.advance(1300)
        self.assertEqual(self._run(max_retry_age_s=86400), _DONE)
        self._assert_loaded_once(["a-0"])

    def test_t28_a_batch_that_cannot_be_followed_is_parked_after_the_retry_age(self) -> None:
        denied = ("status", 403, _error(403, "Access Denied: Job", "accessDenied"))
        cases = {
            "jobs.get is refused": (
                "job", [denied] * 20, 0,
                "load_job_status_unknown: HTTP 403: Access Denied: Job", 1,
            ),
            "the job exists and jobs.get never finds it": (
                "upload", [("drop",)], 100,
                "load_job_status_unknown: jobs.get answered 404", 2,
            ),
            "no upload ever arrives": (
                "upload", [_UNAVAILABLE] * 20, 0,
                "load_job_upload_unknown: HTTP 503: Backend unavailable", 4,
            ),
        }
        for name, (route, faults, hide, last_error, uploads) in cases.items():
            with self.subTest(name):
                self._fresh()
                self._envelope("a.json", [_row("a-0")])
                self.server.faults[route].extend(faults)
                self._run(max_retry_age_s=1500)
                self.server.hide = hide
                for _ in range(2):
                    self.clock.advance(700)
                    self._run(max_retry_age_s=1500)
                    manifest = self._manifest()
                    self.assertIsNotNone(manifest)
                    self.assertEqual(manifest["state"], "submitted")
                    self.assertEqual(self._dead_letters(prefix=""), [])
                self.clock.advance(700)
                self.assertEqual(self._run(max_retry_age_s=1500), _DONE)
                # The job may have loaded the row: it is not in dead-letter, where a
                # replay would send it again.
                self.assertEqual(self._dead_letters(prefix=""), [])
                entries = self._uncertain()
                self.assertEqual([(entry["rows"], entry["job_id"]) for entry in entries],
                                 [([_row("a-0")], _JOB0)])
                reason = (
                    f"load_job_outcome_unknown: job {_JOB0} could not be followed for 2100 s "
                    "and may have loaded these rows; check the job before a replay: "
                    + last_error
                )
                self.assertEqual(entries[0]["reason"], reason)
                self.assertEqual(self.stats["last_error"], reason)
                self.assertEqual(
                    (self.stats["rows_uncertain"], self.stats["files_uncertain"],
                     self.stats["rows_dead_lettered"], self.stats["files_dead_lettered"]),
                    (1, 1, 0, 0),
                )
                self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_files"], 0)
                self.assertEqual(self._upload_ids(), [_JOB0] * uploads)
                self.assertEqual(self._pending_names(), [])
                self.assertIsNone(self._manifest())
                # The destination is not held up for ever: the next file loads.
                self.server.reset()
                self._envelope("b.json", [_row("b-0")])
                self._until_quiet()
                self.assertEqual(self._table_ids(), ["b-0"])

    def test_t28_a_job_known_to_have_failed_is_parked_as_not_loaded(self) -> None:
        # The job failed for a missing table, and the table create keeps failing:
        # no job loaded these rows, and the dead-letter reason does not say otherwise.
        self.server.table_exists = False
        self.server.faults["tables"].extend([_UNAVAILABLE] * 4)
        self._envelope("a.json", [_row("a-0")])
        self._run(max_retry_age_s=1500)
        for _ in range(2):
            self.clock.advance(700)
            self._run(max_retry_age_s=1500)
            self.assertIsNotNone(self._manifest())
            self.assertEqual(self._dead_letters(prefix=""), [])
        self.clock.advance(700)
        self.assertEqual(self._run(max_retry_age_s=1500), _DONE)
        self.assertEqual(self._uncertain_files(), [])  # a replay may send this row
        (entry,) = self._dead_letters()
        self.assertEqual(entry["rows"], [_row("a-0")])
        self.assertEqual(
            entry["reason"], "max_retry_age_exceeded: HTTP 503: Backend unavailable"
        )
        self.assertEqual(self._upload_ids(), [_JOB0])
        self.assertEqual(self._table_ids(), [])

    def test_t28_no_retry_age_means_no_limit(self) -> None:
        denied = ("status", 403, _error(403, "Access Denied: Job", "accessDenied"))
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["job"].extend([denied] * 6)
        for _ in range(6):
            self._run(max_retry_age_s=0)
            self.clock.advance(86400)
        manifest = self._manifest()
        self.assertIsNotNone(manifest)
        self.assertEqual((manifest["state"], manifest.get("retry_age_s")),
                         ("submitted", 5 * 3600.0))
        self.assertEqual(self._dead_letters(prefix=""), [])
        self.assertEqual(self._run(max_retry_age_s=0), _DONE)
        self._assert_loaded_once(["a-0"])


_NO_TABLE = ("status", 404, _error(404, _TABLE_404, "notFound"))
_TABLE_DENIED = ("status", 403, _error(403, "Access Denied: Table", "accessDenied"))
_JOB2 = f"bqaa_agy_{_SEAL}_a2"
_JOB3 = f"bqaa_agy_{_SEAL}_a3"
_SECOND_SEAL_JOB0 = f"bqaa_agy_{2:032x}_a0"
_BAD_ROW = (
    "invalid",
    "Error while reading data, error message: JSON parsing error in row starting at "
    "position 0: No such field: nope. " + _SECRET_TEXT,
)


class SeenJobTest(_ExporterTestBase):
    """T29: a job that was seen is only followed, and a table create ends no batch early."""

    def test_t29_a_job_that_was_seen_is_never_uploaded_again(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.running_gets = 100
        self._run(deadline_in=40)
        self.assertEqual(self._manifest()["state"], "submitted")
        # jobs.get loses sight of the job for a while. One more upload of its id
        # would be refused for a missing table, and the table create would fail.
        self.server.hide = 3
        self.server.running_gets = 0
        self.server.faults["upload"].append(_NO_TABLE)
        self.server.faults["tables"].append(_TABLE_DENIED)
        for _ in range(3):
            self.clock.advance(700)
            self._run()
            manifest = self._manifest()
            self.assertIsNotNone(manifest)
            self.assertEqual((manifest["state"], manifest.get("job_seen")), ("submitted", True))
            self.assertEqual(
                self.stats["last_error"], "load_job_status_unknown: jobs.get answered 404"
            )
        self.assertEqual(self._upload_ids(), [_JOB0])
        self.assertEqual(self.server.of("tables"), [])
        self.assertEqual(self._dead_letters(prefix=""), [])
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        self._assert_loaded_once(["a-0"])
        self.assertEqual(self._pending_names(), [])

    def test_t29_a_new_job_id_starts_unseen(self) -> None:
        # The first job is seen and fails; the upload of the second gets no reply.
        self._envelope("a.json", [_row("a-0")])
        self.server.next_job_errors = [("backendError", "Backend error")]
        self._run()
        manifest = self._manifest()
        self.assertEqual(
            (manifest["state"], manifest["job_id"], manifest.get("job_seen")),
            ("sealed", _JOB1, False),
        )
        self.server.faults["upload"].append(_UNAVAILABLE)
        self.clock.advance(700)
        self._run()
        self.assertEqual(self._manifest()["state"], "submitted")
        # jobs.get finds no second job, so its upload is sent once more.
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._upload_ids(), [_JOB0, _JOB1, _JOB1])
        self._assert_loaded_once(["a-0"])

    def _reposts_meet_a_missing_table(self, reason: str) -> None:
        """No reply to the first upload; each repost is refused for a missing table,
        and the table create then fails with ``reason``."""
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].extend([_UNAVAILABLE] + [_NO_TABLE] * 3)
        self._run()
        self.assertEqual(self._manifest()["state"], "submitted")
        for misses in (1, 2):
            # The first upload may still have made the job: nothing fails yet.
            self.clock.advance(700)
            self._run()
            manifest = self._manifest()
            self.assertIsNotNone(manifest)
            self.assertEqual((manifest["state"], manifest["get_misses"]), ("submitted", misses))
            self.assertEqual(self.stats["last_error"], reason)
            self.assertEqual(self._dead_letters(prefix=""), [])
        # jobs.get has missed the job three times over more than ten minutes.
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        (entry,) = self._dead_letters()
        self.assertEqual((entry["rows"], entry["reason"]), ([_row("a-0")], reason))
        self.assertEqual(self._upload_ids(), [_JOB0] * 4)
        self.assertEqual(self._table_ids(), [])
        self.assertEqual(self._pending_names(), [])

    def test_t29_a_refused_table_create_of_a_repost_waits_for_the_miss_grace(self) -> None:
        self.server.faults["tables"].extend([_TABLE_DENIED] * 3)
        self._reposts_meet_a_missing_table("HTTP 403: Access Denied: Table")
        self.assertEqual(len(self.server.of("tables")), 3)

    def test_t29_a_table_create_that_raises_in_a_repost_waits_for_the_miss_grace(self) -> None:
        bad_name = ValueError("bad table name")
        with mock.patch.object(self.client, "ensure_table", side_effect=bad_name):
            self._reposts_meet_a_missing_table("load_job_table_create_failed: bad table name")
        self.assertEqual(self.server.of("tables"), [])
        # What a table create swaps on the client is put back, also when it raises.
        self.assertNotIn("_authed_request", vars(self.client))
        self.assertNotIn("get_token", vars(self.client.token_provider))

    def test_t29_a_table_created_a_moment_ago_gets_time_to_appear(self) -> None:
        # tables.insert answers 200, and load jobs do not see the table yet.
        self.server.table_exists = False
        self.server.tables_insert_creates = False
        self._envelope("a.json", [_row("a-0")])
        result = self._run()
        manifest = self._manifest()
        self.assertIsNotNone(manifest)
        self.assertEqual((manifest["state"], manifest["job_id"]), ("sealed", _JOB2))
        self.assertEqual(manifest["next_attempt_at"], self.clock.wall + 30.0)
        self.assertEqual(
            result, BatchPass((), frozenset({"a.json"}), self.clock.mono + 30.0, False, True)
        )
        self.assertEqual(self._dead_letters(prefix=""), [])
        # Still not there 31 s later: the next job waits as long again as the
        # table has been waited for.
        self.clock.advance(31)
        self._run()
        manifest = self._manifest()
        self.assertIsNotNone(manifest)
        self.assertEqual((manifest["state"], manifest["job_id"]), ("sealed", _JOB3))
        self.assertEqual(manifest["next_attempt_at"], self.clock.wall + 43.0)
        self.assertEqual(self._dead_letters(prefix=""), [])
        self.server.table_exists = True
        self.clock.advance(44)
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._upload_ids(), [_JOB0, _JOB1, _JOB2, _JOB3])
        self.assertEqual(len(self.server.of("tables")), 1)
        self._assert_loaded_once(["a-0"])

    def test_t29_an_upload_refused_right_after_the_create_is_sent_again(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].extend([_NO_TABLE] * 2)
        result = self._run()
        manifest = self._manifest()
        self.assertIsNotNone(manifest)
        self.assertEqual((manifest["state"], manifest["job_id"]), ("sealed", _JOB0))
        self.assertEqual(manifest["last_error"], f"HTTP 404: {_TABLE_404}")
        self.assertEqual(result.held, frozenset({"a.json"}))
        self.assertEqual(self._dead_letters(prefix=""), [])
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._upload_ids(), [_JOB0] * 3)
        self.assertEqual(len(self.server.of("tables")), 1)
        self._assert_loaded_once(["a-0"])

    def test_t29_a_table_still_missing_after_the_grace_fails_the_batch(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].extend([_NO_TABLE] * 3)
        self._run()
        self.assertEqual(self._dead_letters(prefix=""), [])
        self.clock.advance(700)  # more than the ten minutes a new table is given
        self.assertEqual(self._run(), _DONE)
        (entry,) = self._dead_letters()
        self.assertEqual(
            (entry["rows"], entry["reason"]), ([_row("a-0")], f"HTTP 404: {_TABLE_404}")
        )
        self.assertEqual(len(self.server.of("tables")), 1)
        self.assertEqual(self._table_ids(), [])

    def test_t29_three_misses_inside_the_grace_keep_the_manifest(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self._envelope("b.json", [_row("b-0")])
        self.server.faults["upload"].append(_UNAVAILABLE)
        self._run()
        self.assertEqual(self._manifest()["state"], "submitted")
        self._envelope("b.json", [_row("b-new")])  # the payload cannot be built again
        for misses in (1, 2, 3):
            self.clock.advance(200)
            self._run()
            manifest = self._manifest()
            self.assertIsNotNone(manifest)
            self.assertEqual(manifest["get_misses"], misses)
        # The fourth miss comes 600 s after the first: only now is the manifest dropped.
        self.clock.advance(200)
        self.assertEqual(self._run(), self._due_now())
        self.assertIsNone(self._manifest())
        self.assertTrue(self.stats["last_error"].startswith("load_job_manifest_dropped: "))
        self.assertEqual(self._upload_ids(), [_JOB0])
        self._until_quiet()
        self._assert_loaded_once(["a-0", "b-new"])

    def test_t29_a_table_create_that_fails_for_too_long_on_a_repost_ends_uncertain(self) -> None:
        # No reply to the first upload, so it may have made the job. Each repost is
        # refused for a missing table, and each table create fails in a way that may pass.
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].extend([_UNAVAILABLE] + [_NO_TABLE] * 3)
        self.server.faults["tables"].extend([_UNAVAILABLE] * 3)
        self._run(max_retry_age_s=1500)
        self.assertEqual(self._manifest()["state"], "submitted")
        for _ in range(2):
            self.clock.advance(700)
            self._run(max_retry_age_s=1500)
            self.assertEqual(self._manifest()["state"], "submitted")
            self.assertEqual(self._dead_letters(prefix=""), [])
        self.clock.advance(700)
        # The retry age is over, and no reply said that the first upload made no
        # job: the row is kept out of replay, not dead-lettered.
        self.assertEqual(self._run(max_retry_age_s=1500), _DONE)
        self.assertEqual(self._dead_letters(prefix=""), [])
        (entry,) = self._uncertain()
        self.assertEqual((entry["rows"], entry["job_id"]), ([_row("a-0")], _JOB0))
        self.assertEqual(self._record_jobs(), [(_JOB0, "uncertain", ["a.json"])])
        self.assertEqual(len(self.server.of("tables")), 3)
        self.assertEqual(self._upload_ids(), [_JOB0] * 4)
        self.assertEqual(self._pending_names(), [])
        self.assertEqual(self._table_ids(), [])


class DeadlineTest(_ExporterTestBase):
    """T30: no request, poll sleep or table create goes past the caller's deadline."""

    _use_real_http = True

    def _http_calls(self) -> list[dict[str, Any]]:
        """Records the method and the keyword arguments of every HTTP request."""
        calls: list[dict[str, Any]] = []
        real = bigquery_rest.http_request

        def recording_request(method: str, url: str, **kwargs: Any) -> Any:
            calls.append(dict(kwargs, method=method))
            return real(method, url, **kwargs)

        patcher = mock.patch.object(bigquery_rest, "http_request", recording_request)
        patcher.start()
        self.addCleanup(patcher.stop)
        return calls

    def _slow_uploads(self, seconds: float) -> Any:
        """Makes every upload take ``seconds`` of the fake clock."""
        real_post = batch_exporter._http_post

        def slow_post(url: str, **kwargs: Any) -> Any:
            try:
                return real_post(url, **kwargs)
            finally:
                self.clock.advance(seconds)

        return mock.patch.object(batch_exporter, "_http_post", slow_post)

    def _job_in_flight(self) -> None:
        """Leave a submitted batch whose job keeps running."""
        self._envelope("a.json", [_row("a-0")])
        self.server.running_gets = 100
        self._run(deadline_in=40)
        self.assertEqual(self._manifest()["state"], "submitted")
        del self.clock.sleeps[:]

    def test_t30_no_request_starts_with_too_little_time_left(self) -> None:
        self._job_in_flight()
        path = self.dest / batch_exporter.MANIFEST_FILENAME
        requests, before = len(self.server.requests), path.read_bytes()
        result = self._run(deadline_in=1.0)
        self.assertEqual(
            result, BatchPass((), frozenset({"a.json"}), self.clock.mono + 1.0, True, False)
        )
        self.assertEqual(len(self.server.requests), requests)
        self.assertEqual(self.clock.sleeps, [])
        self.assertEqual(path.read_bytes(), before)

    def test_t30_polling_stops_before_the_deadline(self) -> None:
        self._job_in_flight()
        gets, start = len(self.server.of("job")), self.clock.mono
        result = self._run(deadline_in=7.5)
        # One more sleep, of 3 s, would leave under 2 s for the next jobs.get.
        self.assertEqual(self.clock.sleeps, [1.0, 2.0])
        self.assertEqual(len(self.server.of("job")) - gets, 3)
        self.assertEqual(result, BatchPass((), frozenset({"a.json"}), start + 6.0, True, False))
        self.assertLessEqual(self.clock.mono, start + 7.5)

    def test_t30_a_get_takes_no_longer_than_the_time_left(self) -> None:
        calls = self._http_calls()
        self._job_in_flight()
        del calls[:]
        self._run(deadline_in=3.0)
        self.assertEqual(
            [(call["method"], call["timeout_s"]) for call in calls], [("GET", 3.0), ("GET", 2.0)]
        )
        self.assertEqual(self.client.http_timeout_s, 5.0)
        # The dataset lookup of a new batch is cut in the same way.
        self._fresh()
        self._envelope("a.json", [_row("a-0")])
        del calls[:]
        self._run(deadline_in=4.0)
        self.assertEqual([(call["method"], call["timeout_s"]) for call in calls], [("GET", 4.0)])
        self.assertEqual(self._manifest()["state"], "sealed")
        self.assertEqual(self.client.http_timeout_s, 5.0)

    def test_t30_a_table_create_takes_no_longer_than_the_time_left(self) -> None:
        calls = self._http_calls()
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].append(_NO_TABLE)
        with self._slow_uploads(17.0):
            self._run(deadline_in=20)
        self.assertEqual(len(self.server.of("tables")), 1)
        self.assertEqual((calls[-1]["method"], calls[-1]["timeout_s"]), ("POST", 3.0))
        manifest = self._manifest()
        self.assertEqual((manifest["state"], manifest["job_id"]), ("sealed", _JOB0))
        self.assertEqual(self._upload_ids(), [_JOB0])
        self.assertEqual(self.client.http_timeout_s, 5.0)

    def test_t30_a_table_create_waits_for_the_next_call_when_time_is_short(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].append(_NO_TABLE)
        with self._slow_uploads(19.0):
            self._run(deadline_in=20)
        self.assertEqual(self.server.of("tables"), [])
        manifest = self._manifest()
        self.assertEqual(
            manifest["last_error"],
            "load_job_table_create_deferred: too little time left before the deadline",
        )
        self.assertEqual((manifest["state"], manifest.get("table_ensured_at")), ("sealed", 0.0))
        self.assertEqual(self._dead_letters(prefix=""), [])
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        self._assert_loaded_once(["a-0"])

    def test_t30_nothing_is_sealed_with_too_little_time_left(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        result = self._run(deadline_in=1.0)
        self.assertEqual(result, BatchPass((), frozenset(), self.clock.mono + 1.0, True, False))
        self.assertEqual(self.server.requests, [])
        self.assertIsNone(self._manifest())
        self.assertEqual(self.tokens, 0)  # no token is fetched for a request that cannot start
        self.assertEqual(self._run(), _DONE)
        self._assert_loaded_once(["a-0"])

    def test_t30_a_slow_token_refresh_does_not_send_a_late_request(self) -> None:
        slow = {"on": False}

        def fetch() -> str:
            self.tokens += 1
            if slow["on"]:
                self.clock.advance(9.0)  # the refresh uses up the time of the call
            return f"tok-secret-{self.tokens:04d}"

        self.client = self._client(fetch)
        self._job_in_flight()
        self.server.faults["job"].append(
            ("status", 401, _error(401, "Invalid Credentials", "authError"))
        )
        slow["on"] = True
        gets, start = len(self.server.of("job")), self.clock.mono
        result = self._run(deadline_in=10)
        self.assertEqual(len(self.server.of("job")) - gets, 1)
        self.assertEqual(result.held, frozenset({"a.json"}))
        self.assertLessEqual(self.clock.mono, start + 10)
        self.assertEqual(self._manifest()["state"], "submitted")
        self.assertTrue(
            self.stats["last_error"].startswith("load_job_status_unknown: HTTP 401: "),
            self.stats["last_error"],
        )
        slow["on"] = False
        self.server.running_gets = 0
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        self._assert_loaded_once(["a-0"])

    def test_t30_a_401_with_too_little_time_left_starts_no_token_refresh(self) -> None:
        self._job_in_flight()
        self.server.faults["job"].append(
            ("status", 401, _error(401, "Invalid Credentials", "authError"))
        )
        real = self.client._authed_request

        def slow_request(method: str, url: str, **kwargs: Any) -> Any:
            try:
                return real(method, url, **kwargs)
            finally:
                self.clock.advance(9.0)  # the 401 arrives with 1 s left

        gets, tokens = len(self.server.of("job")), self.tokens
        with mock.patch.object(self.client, "_authed_request", slow_request):
            result = self._run(deadline_in=10)
        self.assertEqual(len(self.server.of("job")) - gets, 1)
        self.assertEqual(self.tokens, tokens)
        self.assertEqual(result.held, frozenset({"a.json"}))
        self.assertEqual(self._manifest()["state"], "submitted")

    def test_t30_an_upload_has_one_budget_for_the_whole_request(self) -> None:
        calls = self._http_calls()
        self._envelope("a.json", [_row("a-0")])
        self.assertEqual(self._run(deadline_in=30), _DONE)
        (upload,) = [call for call in calls if call["method"] == "POST"]
        self.assertEqual((upload["timeout_s"], upload.get("per_op_timeout_s")), (30.0, 30.0))

    _AUTH_401 = ("status", 401, _error(401, "Invalid Credentials", "authError"))
    _CREATE_DEFERRED = "load_job_table_create_deferred: too little time left before the deadline"

    def _slow_table_creates(self, seconds: float) -> Any:
        """Makes every POST of the client (a ``tables.insert``) take ``seconds``."""
        real = self.client._authed_request

        def slow_request(method: str, url: str, **kwargs: Any) -> Any:
            try:
                return real(method, url, **kwargs)
            finally:
                if method == "POST":
                    self.clock.advance(seconds)

        return mock.patch.object(self.client, "_authed_request", slow_request)

    def test_t30_a_401_on_an_upload_with_too_little_time_left_fetches_no_token(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].append(self._AUTH_401)
        with self._slow_uploads(10.0):  # the 401 arrives with 10 s left
            result = self._run(deadline_in=20)
        self.assertEqual(self.tokens, 1)  # the token of the upload, and no second one
        self.assertEqual(len(self.server.of("upload")), 1)
        self.assertEqual(result.held, frozenset({"a.json"}))
        manifest = self._manifest()
        self.assertEqual(
            (manifest["state"], manifest["job_id"], manifest["last_error"]),
            ("sealed", _JOB0, "HTTP 401: Invalid Credentials"),
        )
        # The refused token is not used again: the next call fetches one.
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self.tokens, 2)
        self.assertEqual(self._upload_ids(), [_JOB0, _JOB0])
        self._assert_loaded_once(["a-0"])

    def test_t30_a_401_on_a_table_create_with_too_little_time_left_ends_the_try(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].append(_NO_TABLE)
        self.server.faults["tables"].append(self._AUTH_401)
        with self._slow_table_creates(19.0):  # the 401 arrives with 1 s left
            result = self._run(deadline_in=20)
        # Neither a token fetch nor a second tables.insert starts that late.
        self.assertEqual(self.tokens, 1)
        self.assertEqual(len(self.server.of("tables")), 1)
        self.assertEqual(result.held, frozenset({"a.json"}))
        manifest = self._manifest()
        self.assertEqual(
            (manifest["state"], manifest["last_error"], manifest["table_ensured_at"]),
            ("sealed", self._CREATE_DEFERRED, 0.0),
        )
        self.assertEqual(self._dead_letters(prefix=""), [])
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        self._assert_loaded_once(["a-0"])

    def test_t30_a_second_table_create_gets_the_time_left_after_the_first(self) -> None:
        calls = self._http_calls()
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].append(_NO_TABLE)
        self.server.faults["tables"].append(self._AUTH_401)
        with self._slow_uploads(16.0), self._slow_table_creates(1.5):
            self._run(deadline_in=20)
        # 4 s are left for the first tables.insert, and 2.5 s for the one after the 401.
        timeouts = [call["timeout_s"] for call in calls if call["method"] == "POST"]
        self.assertEqual(timeouts[1:], [4.0, 2.5])
        self.assertEqual(len(self.server.of("tables")), 2)
        self.assertEqual(self.tokens, 2)
        manifest = self._manifest()
        self.assertEqual((manifest["state"], manifest["job_id"]), ("sealed", _JOB0))
        self.assertGreater(manifest["table_ensured_at"], 0.0)
        self.assertEqual(self.client.http_timeout_s, 5.0)

    def test_t30_a_slow_token_refresh_ends_a_table_create(self) -> None:
        def fetch() -> str:
            self.tokens += 1
            if self.tokens == 2:
                self.clock.advance(19.0)  # the refresh after the 401 leaves 1 s
            return f"tok-secret-{self.tokens:04d}"

        self.client = self._client(fetch)
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].append(_NO_TABLE)
        self.server.faults["tables"].append(self._AUTH_401)
        self._run(deadline_in=20)
        self.assertEqual(len(self.server.of("tables")), 1)  # no second request that late
        manifest = self._manifest()
        self.assertEqual(
            (manifest["state"], manifest["last_error"], manifest["table_ensured_at"]),
            ("sealed", self._CREATE_DEFERRED, 0.0),
        )
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        self._assert_loaded_once(["a-0"])

    def test_t30_the_client_is_as_before_after_a_table_create(self) -> None:
        cases = {
            "created": [],
            "refused": [_TABLE_DENIED],
            "raises": None,
        }
        for name, faults in cases.items():
            with self.subTest(name):
                self._fresh()
                self.client = self._client()
                provider = self.client.token_provider
                self._envelope("a.json", [_row("a-0")])
                self.server.faults["upload"].append(_NO_TABLE)
                if faults is None:
                    boom = mock.patch.object(
                        type(self.client), "ensure_table", side_effect=_Crash("power cut")
                    )
                    with boom, self.assertRaises(_Crash):
                        self._run()
                else:
                    self.server.faults["tables"].extend(faults)
                    self._run()
                    self.assertEqual(len(self.server.of("tables")), 1)
                # Nothing is left on the instances: the class attributes are in use again.
                self.assertNotIn("_authed_request", vars(self.client))
                self.assertNotIn("get_token", vars(provider))
                self.assertEqual(self.client.http_timeout_s, 5.0)

    def test_t30_no_token_is_fetched_for_an_upload_that_cannot_start(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self._run(deadline_in=10)  # sealed; too little time left to upload
        self.assertEqual(self._manifest()["state"], "sealed")
        self.client.token_provider.invalidate()
        tokens = self.tokens
        result = self._run(deadline_in=14)
        self.assertEqual(self.tokens, tokens)
        self.assertEqual(
            result, BatchPass((), frozenset({"a.json"}), self.clock.mono + 14, True, False)
        )
        self.assertEqual(self.server.of("upload"), [])
        self.assertEqual(self._run(), _DONE)
        self._assert_loaded_once(["a-0"])

    def test_t30_no_token_is_fetched_for_a_jobs_get_that_cannot_start(self) -> None:
        self._job_in_flight()
        self.client.token_provider.invalidate()
        requests, tokens = len(self.server.requests), self.tokens
        result = self._run(deadline_in=1.0)
        self.assertEqual(self.tokens, tokens)
        self.assertEqual(
            result, BatchPass((), frozenset({"a.json"}), self.clock.mono + 1.0, True, False)
        )
        self.assertEqual(len(self.server.requests), requests)

    def test_t30_a_slow_first_token_sends_no_late_request(self) -> None:
        slow = {"seconds": 0.0}

        def fetch() -> str:
            self.tokens += 1
            self.clock.advance(slow["seconds"])
            return f"tok-secret-{self.tokens:04d}"

        for step in ("seal", "upload", "jobs.get"):
            with self.subTest(step):
                self._fresh()
                slow["seconds"] = 0.0
                self.client = self._client(fetch)
                self._envelope("a.json", [_row("a-0")])
                if step == "upload":
                    self._run(deadline_in=10)
                    self.assertEqual(self._manifest()["state"], "sealed")
                elif step == "jobs.get":
                    self.server.running_gets = 100
                    self._run(deadline_in=40)
                    self.assertEqual(self._manifest()["state"], "submitted")
                self.client.token_provider.invalidate()
                path = self.dest / batch_exporter.MANIFEST_FILENAME
                before = path.read_bytes() if step != "seal" else None
                requests, start = len(self.server.requests), self.clock.mono
                slow["seconds"] = 19.0  # the fetch leaves 1 s of the call
                result = self._run(deadline_in=20)
                self.assertEqual(len(self.server.requests), requests)
                self.assertEqual(result.wake_at, start + 20)
                self.assertTrue(result.waiting)
                if before is None:
                    self.assertIsNone(self._manifest())
                else:
                    self.assertEqual(path.read_bytes(), before)
                slow["seconds"] = 0.0
                self.server.running_gets = 0
                self.assertEqual(self._run(), _DONE)
                self._assert_loaded_once(["a-0"])

    def _use(self, provider: Any) -> Any:
        self.client = bigquery_rest.BigQueryRestClient(
            token_provider=provider,
            api_base=self.server.origin + "/bigquery/v2",
            http_timeout_s=5.0,
        )
        return provider

    def _timed_provider(self, fail: bool = False) -> tuple[Any, list[float]]:
        """A client whose token provider gives each refresh request 100 s.

        Returns the provider, and the list of the timeouts it had while a
        token was fetched; each fetch takes one second.
        """
        seen: list[float] = []

        def fetch() -> str:
            seen.append(provider._http_timeout_s)
            self.clock.advance(1.0)
            self.tokens += 1
            if fail:
                raise bigquery_rest.TokenError("no credentials")
            return f"tok-secret-{self.tokens:04d}"

        provider = bigquery_rest.TokenProvider(token_fetcher=fetch, http_timeout_s=100.0)
        return self._use(provider), seen

    def test_t41_a_token_fetch_takes_no_longer_than_the_time_left(self) -> None:
        cases = [
            # what answers 401 once, seconds to the deadline, the timeout of each fetch
            ("the first token, little time", None, 10, [10.0]),
            ("the first token, ample time", None, 600, [100.0]),
            ("after a 401 of datasets.get", "dataset", 10, [10.0, 9.0]),
            ("after a 401 of the upload", "upload", 40, [40.0, 39.0]),
            ("after a 401 of tables.insert", "tables", 40, [40.0, 39.0]),
        ]
        for name, route, deadline_in, timeouts in cases:
            with self.subTest(name):
                self._fresh()
                provider, seen = self._timed_provider()
                self._envelope("a.json", [_row("a-0")])
                if route is not None:
                    self.server.faults[route].append(self._AUTH_401)
                if route == "tables":
                    self.server.faults["upload"].append(_NO_TABLE)
                self._run(deadline_in=deadline_in)
                self.assertEqual(seen, timeouts)
                # The provider is as it was: the next fetch has its own timeout again.
                self.assertEqual(provider._http_timeout_s, 100.0)
                self._until_quiet()
                self._assert_loaded_once(["a-0"])
                self.assertEqual(seen, timeouts)

    def test_t41_the_token_timeout_is_put_back_when_the_fetch_fails(self) -> None:
        provider, seen = self._timed_provider(fail=True)
        self._envelope("a.json", [_row("a-0")])
        self._run(deadline_in=10)
        self.assertEqual(seen, [10.0])
        self.assertEqual(provider._http_timeout_s, 100.0)
        note = self.stats["last_error"] or ""
        self.assertTrue(note.startswith("load_job_token_error: "), note)
        self.assertEqual(self.server.requests, [])
        self.assertIsNone(self._manifest())

    def test_t41_a_token_provider_that_keeps_no_timeout_is_used_as_it_is(self) -> None:
        test = self

        class Provider:
            """A provider of another make: it has no refresh timeout to cut."""

            def get_token(self, *, force_refresh: bool = False) -> str:
                test.tokens += 1
                during.append(dict(vars(self)))
                return f"tok-secret-{test.tokens:04d}"

            def invalidate(self) -> None:
                pass

        during: list[dict[str, Any]] = []
        provider = self._use(Provider())
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].append(self._AUTH_401)
        self.assertEqual(self._run(deadline_in=40), _DONE)
        self.assertEqual(len(self.server.of("upload")), 2)  # a token was fetched after the 401
        # Nothing was set on the provider, during a fetch or after it.
        self.assertGreater(len(during), 1)
        self.assertEqual([seen for seen in during if seen], [])
        self.assertEqual(vars(provider), {})
        self._assert_loaded_once(["a-0"])

    def test_t42_a_fetch_past_the_deadline_still_has_a_timeout_above_zero(self) -> None:
        provider, seen = self._timed_provider()
        run = batch_exporter._Run(
            [],
            self.dest,
            self.cfg,
            self.client,
            enabled=True,
            extract_destination=_extract,
            deadline=self.clock.mono,
            max_retry_age_s=0,
            stats=self.stats,
            force=False,
            ignore_backoff=False,
            now=self.clock.now,
            monotonic=self.clock.monotonic,
            sleep=self.clock.sleep,
            new_seal_id=self._new_seal,
        )
        # Every caller looks at the time left first, but the clock can pass the
        # deadline before the fetch, or the request, starts. Its timeout is then
        # 0.05 s: never zero or less, which a socket takes for "do not wait".
        requests: list[float] = []
        for left in (-5.0, 0.0, 0.03125, 0.5):
            run.deadline = self.clock.mono + left
            run._get_token(force_refresh=True)
            run.deadline = self.clock.mono + left
            run._within_deadline(lambda: requests.append(self.client.http_timeout_s))
        self.assertEqual(seen, [0.05, 0.05, 0.05, 0.5])
        self.assertEqual(requests, [0.05, 0.05, 0.05, 0.5])
        # Both are as they were afterwards.
        self.assertEqual((provider._http_timeout_s, self.client.http_timeout_s), (100.0, 5.0))


class HandOverTest(_ExporterTestBase):
    """T31: a job that refuses a row leaves its files to insertAll; none is dead-lettered."""

    def _refused_batch(self) -> tuple[Path, Path]:
        """Two files of one batch; the job of that batch will refuse a row."""
        a = self._envelope("a.json", _rows("a", 2))
        b = self._envelope("b.json", [_row("b-0")])
        self.server.next_job_errors = [_BAD_ROW]
        return a, b

    def _state(self) -> Any:
        return (self._manifest() or {}).get("state")

    def test_t31_one_bad_row_dead_letters_no_file(self) -> None:
        a, b = self._refused_batch()
        result = self._run()
        self.assertEqual(result, BatchPass((a, b), frozenset(), None, False, True))
        self.assertEqual(self._dead_letters(prefix=""), [])
        manifest = self._manifest()
        self.assertEqual((manifest["state"], manifest["job_id"]), ("delegated", _JOB0))
        reason = "invalid: Error while reading data"
        self.assertTrue(manifest["failure_reason"].startswith(reason))
        note = self.stats["last_error"]
        self.assertTrue(note.startswith(f"load_job_handed_over: {reason}"), note)
        self.assertTrue(
            note.endswith("; the pending rows of this destination go through insertAll"), note
        )
        self.assertEqual(self.stats["load_job"]["state"], "delegated")
        self.assertEqual((self.stats["rows_dead_lettered"], self.stats["rows_sent"]), (0, 0))
        self.assertEqual(self._pending_names(), ["a.json", "b.json"])
        self.assertEqual(self._upload_ids(), [_JOB0])
        self.assertEqual(self._table_ids(), [])
        for secret in _SECRETS:
            self.assertEqual(self._files_containing(secret.encode("ascii")), [])
            self.assertNotIn(secret, repr(self.stats))

    def test_t31_a_handed_over_batch_is_kept_until_its_files_are_gone(self) -> None:
        a, b = self._refused_batch()
        self._run()
        self.assertEqual(self._state(), "delegated")
        c = self._envelope("c.json", [_row("c-0")])
        requests = len(self.server.requests)
        # A back-off of this destination does not hold the hand-over up.
        batch_exporter._MEMORY_BACKOFF[str(self.dest)] = (3, self.clock.mono + 250)
        for enabled in (True, False):
            self.assertEqual(
                self._run(enabled=enabled, force=True),
                BatchPass((a, b, c), frozenset(), None, False, False),
            )
        os.unlink(a)  # insertAll took the first file
        self.assertEqual(self._run(), BatchPass((b, c), frozenset(), None, False, False))
        self.assertEqual(len(self.server.requests), requests)
        self.assertEqual(self._state(), "delegated")
        os.unlink(b)
        # Every listed file is gone: the manifest goes, and load jobs carry on.
        self.assertEqual(self._run(), _DONE)
        self.assertIsNone(self._manifest())
        self.assertEqual(self._upload_ids(), [_JOB0, _SECOND_SEAL_JOB0])
        self._assert_loaded_once(["c-0"])
        self.assertEqual(self._dead_letters(prefix=""), [])
        self.assertEqual(self._pending_names(), [])

    def test_t31_a_batch_of_one_file_is_handed_over_too(self) -> None:
        a = self._envelope("a.json", [_row("a-0")])
        self.server.next_job_errors = [_BAD_ROW]
        self.assertEqual(self._run(), BatchPass((a,), frozenset(), None, False, True))
        self.assertEqual(self._state(), "delegated")
        self.assertEqual(self._dead_letters(prefix=""), [])
        os.unlink(a)
        self.assertEqual(self._run(), _DONE)
        self.assertIsNone(self._manifest())
        self.assertEqual(self._upload_ids(), [_JOB0])

    def _until_handed_over(self) -> None:
        for _ in range(20):
            try:
                self._run(force=True)
            except _Crash:
                batch_exporter._MEMORY_BACKOFF.clear()
            if self._state() == "delegated":
                return
            self.clock.advance(700)
        self.fail("the batch was never handed over")

    def test_t31_crash_before_and_after_every_io_call_of_a_hand_over(self) -> None:
        tap = _IoTap(self)
        self._refused_batch()
        tap.count_only()
        self._until_handed_over()
        counts = dict(tap.calls)
        # The seal, the write-ahead, the job seen running, and the hand-over.
        self.assertEqual(counts, {"_http_post": 1, "_save_manifest": 4})
        swept = 0
        for name, calls in counts.items():
            for n in range(1, calls + 1):
                for when in ("before", "after"):
                    with self.subTest(io=name, call=n, when=when):
                        self._fresh()
                        self._refused_batch()
                        tap.arm(name, n, when)
                        self._until_handed_over()
                        self.assertEqual(tap.fired, 1)
                        self.assertEqual(self._pending_names(), ["a.json", "b.json"])
                        self.assertEqual(self._dead_letters(prefix=""), [])
                        self.assertEqual(self._table_ids(), [])
                        self.assertEqual(len(self._upload_ids()), 1)
                    swept += 1
        self.assertEqual(swept, 10)


class LocalStateTest(_ExporterTestBase):
    """T32: the back-off in memory, the flush marker, due-ness, and failing local I/O."""

    def test_t32_a_call_that_ignores_the_back_off_and_moves_the_batch_ends_it(self) -> None:
        key = str(self.dest)
        self._envelope("a.json", [_row("a-0")])
        self._run(deadline_in=10)  # sealed, with too little time left to upload
        self.assertEqual(self._manifest()["state"], "sealed")
        self.assertEqual(self._back_off_in_memory(), key)  # local failures left it
        self.server.running_gets = 100
        self._run(ignore_backoff=True, deadline_in=16)
        self.assertEqual(self._manifest()["state"], "submitted")
        self.assertNotIn(key, batch_exporter._MEMORY_BACKOFF)
        # The next plain call is not held up by the old back-off.
        gets = len(self.server.of("job"))
        self.server.running_gets = 0
        self.assertEqual(self._run(), _DONE)
        self.assertGreater(len(self.server.of("job")), gets)
        self._assert_loaded_once(["a-0"])

    def _back_off_in_memory(self) -> str:
        """Leaves the back-off of several local failures in memory; returns its key."""
        key = str(self.dest)
        batch_exporter._MEMORY_BACKOFF[key] = (6, self.clock.mono + 250)
        return key

    def _job_left_running(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.running_gets = 100
        self._run(deadline_in=40)
        self.assertEqual(self._manifest()["state"], "submitted")

    # Each of the next four calls ignores the back-off and takes one step only.

    def test_t32_an_early_call_that_only_seals_ends_the_back_off(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        key = self._back_off_in_memory()
        self._run(ignore_backoff=True, deadline_in=10)  # too little time left to upload
        self.assertEqual(self._manifest()["state"], "sealed")
        self.assertEqual(self.server.of("upload"), [])
        self.assertNotIn(key, batch_exporter._MEMORY_BACKOFF)
        self.assertEqual(self._run(), _DONE)
        self._assert_loaded_once(["a-0"])

    def test_t32_an_early_upload_with_an_unknown_outcome_ends_the_back_off(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self._run(deadline_in=10)  # sealed, with too little time left to upload
        key = self._back_off_in_memory()
        self.server.faults["upload"].append(_UNAVAILABLE)
        self._run(ignore_backoff=True)
        self.assertEqual(self._manifest()["state"], "submitted")
        self.assertEqual(self.server.of("job"), [])
        self.assertNotIn(key, batch_exporter._MEMORY_BACKOFF)

    def test_t32_an_early_call_that_sees_the_job_running_ends_the_back_off(self) -> None:
        self._job_left_running()
        key = self._back_off_in_memory()
        uploads = len(self.server.of("upload"))
        self._run(ignore_backoff=True, deadline_in=5)
        self.assertEqual(self._manifest()["state"], "submitted")
        self.assertEqual(len(self.server.of("upload")), uploads)
        self.assertNotIn(key, batch_exporter._MEMORY_BACKOFF)

    def test_t44_an_early_call_with_the_transport_off_leaves_the_back_off_of_a_batch(self) -> None:
        self._job_left_running()
        key = self._back_off_in_memory()
        gate = batch_exporter._MEMORY_BACKOFF[key]
        gets = len(self.server.of("job"))
        # The batch is not over, so the back-off is still this module's to keep: a
        # call with the transport off does not ask for the job, and ends no back-off.
        result = self._run(enabled=False)
        self.assertEqual(result, BatchPass((), frozenset({"a.json"}), gate[1], False, False))
        self.assertEqual(len(self.server.of("job")), gets)
        self.assertEqual(dict(batch_exporter._MEMORY_BACKOFF), {key: gate})

    def test_t32_an_early_call_that_only_finishes_the_batch_ends_the_back_off(self) -> None:
        self._job_left_running()
        self.server.running_gets = 0
        key = self._back_off_in_memory()
        uploads = len(self.server.of("upload"))
        self.assertEqual(self._run(ignore_backoff=True), _DONE)
        self.assertEqual(len(self.server.of("upload")), uploads)
        self.assertNotIn(key, batch_exporter._MEMORY_BACKOFF)
        self._assert_loaded_once(["a-0"])

    def test_t32_an_early_call_that_finds_the_job_failed_ends_the_back_off(self) -> None:
        cases = {
            "a new job id": (("backendError", "Backend error"), "sealed"),
            "handed over": (_BAD_ROW, "delegated"),
            "dead-lettered": (_ACCESS_DENIED, None),
        }
        for name, (error, state) in cases.items():
            with self.subTest(name):
                self._fresh()
                self.server.next_job_errors = [error]
                self._job_left_running()
                self.server.running_gets = 0
                key = self._back_off_in_memory()
                self._run(ignore_backoff=True)
                # The job was followed to its end: the local failures before it are over.
                self.assertNotIn(key, batch_exporter._MEMORY_BACKOFF)
                self.assertEqual((self._manifest() or {}).get("state"), state)
                self.assertEqual(self._table_ids(), [])

    def test_t32_a_done_batch_that_is_stuck_is_saved_as_completing_once(self) -> None:
        switch = self._unreadable("b.json")
        self._envelope("a.json", [_row("a-0")])
        self._envelope("b.json", [_row("b-0")])
        self.server.running_gets = 100
        self._run(deadline_in=40)
        self.assertEqual(self._manifest()["state"], "submitted")
        self.server.running_gets = 0
        switch["on"] = True
        tap = _IoTap(self)
        self._run()
        self.assertEqual(self._manifest()["state"], "completing")
        self.assertEqual(
            dict(tap.calls),
            {"_save_completed": 1, "_move_aside": 1, "_unlink": 1, "_save_manifest": 1},
        )
        polls = len(self.server.of("job"))
        # Stuck again: the manifest already says so, and nothing is written.
        for _ in range(2):
            tap.calls.clear()
            self.clock.advance(700)
            result = self._run()
            self.assertEqual(result.held, frozenset({"a.json", "b.json"}))
            self.assertEqual(dict(tap.calls), {})
            self.assertEqual(self._manifest()["state"], "completing")
        switch["on"] = False
        tap.calls.clear()
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(dict(tap.calls), {"_move_aside": 1, "_unlink": 1, "_drop_manifest": 1})
        self.assertEqual(len(self.server.of("job")), polls)
        self.assertEqual(self._record_jobs(), [(_JOB0, "loaded", ["a.json", "b.json"])])
        self._assert_loaded_once(["a-0", "b-0"])

    def test_t32_a_completing_batch_is_finished_by_a_disabled_call(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.reply_done = True
        with self._failing_io("_unlink", 1):
            _run_without_oserror(self)
        self.assertEqual(self._manifest()["state"], "completing")
        self.assertEqual(self._pending_names(), ["a.json"])
        requests = len(self.server.requests)
        self.clock.advance(700)
        # The rows are loaded: with the load-job path off, insertAll must not get the file.
        result = self._run(enabled=False)
        self.assertEqual(result.delegate, ())
        self.assertEqual(len(self.server.requests), requests)
        self.assertIsNone(self._manifest())
        self.assertEqual(self._pending_names(), [])
        self._assert_loaded_once(["a-0"])

    def test_t32_a_disabled_call_forgets_the_back_off(self) -> None:
        key = str(self.dest)
        a = self._envelope("a.json", [_row("a-0")])
        batch_exporter._MEMORY_BACKOFF[key] = (4, self.clock.mono + 250)
        result = self._run(enabled=False)
        # No wake-up time is left over from a back-off that no longer applies.
        self.assertEqual(result, BatchPass((a,), frozenset(), None, False, False))
        self.assertNotIn(key, batch_exporter._MEMORY_BACKOFF)
        self.assertEqual(self.server.requests, [])

    def test_t32_a_flush_asked_for_during_the_drain_is_kept(self) -> None:
        marker = self.dest / batch_exporter.FLUSH_MARKER_FILENAME
        self._envelope("a.json", [_row("a-0")], age=100)
        batch_exporter.request_flush(self.dest)
        real_post = batch_exporter._http_post
        asked: list[int] = []

        def post_and_ask_again(url: str, **kwargs: Any) -> Any:
            if not asked:
                # While the batch is on its way, a hook writes a row and asks for a flush.
                asked.append(1)
                self._envelope("b.json", [_row("b-0")], age=0)
                batch_exporter.request_flush(self.dest)
            return real_post(url, **kwargs)

        with mock.patch.object(batch_exporter, "_http_post", post_and_ask_again):
            self.assertEqual(self._run(), _DONE)
        self.assertTrue(marker.exists())
        self._assert_loaded_once(["a-0"])
        self.assertEqual(self._pending_names(), ["b.json"])
        self.assertEqual(self._run(), _DONE)
        self.assertFalse(marker.exists())
        self._assert_loaded_once(["a-0", "b-0"])

    def _assert_the_fresh_file_waits(self, old: Path, requests: list[str]) -> None:
        """``old`` is long due and goes to insertAll; a file 100 s old is not sent with it."""
        self._envelope("b.json", [_row("b-0")], age=100)
        result = self._run()
        self.assertEqual(
            result, BatchPass((old,), frozenset(), self.clock.mono + 200, True, False)
        )
        self.assertEqual([record["route"] for record in self.server.requests], requests)
        self.assertIsNone(self._manifest())
        self.assertEqual(self._pending_names(), ["a.json", "b.json"])

    def test_t32_an_old_file_that_cannot_be_parsed_does_not_make_fresh_rows_due(self) -> None:
        old = self._write_raw("a.json", b"{not json", age=4000)
        self._assert_the_fresh_file_waits(old, [])

    def test_t32_an_old_file_of_a_missing_dataset_does_not_make_fresh_rows_due(self) -> None:
        elsewhere = dict(_DESTINATION, dataset="other_dataset")
        old = self._envelope("a.json", [_row("a-0")], destination=elsewhere, age=4000)
        self.server.faults["dataset"].append(
            ("status", 404, _error(404, f"Not found: Dataset {_PROJECT}:other_dataset", "notFound"))
        )
        self._assert_the_fresh_file_waits(old, ["dataset"])

    def test_t32_a_failing_local_write_or_unlink_does_not_raise(self) -> None:
        other_table = dict(_DESTINATION, table="other_events")
        both = {"a.json", "b.json"}
        cases = (
            ("_save_manifest", 1, "load_job_io_error: ", both),  # the seal
            ("_save_manifest", 2, "load_job_io_error: ", both),  # the write-ahead
            ("_save_manifest", 3, "load_job_io_error: ", both),  # the job seen running
            ("_drop_manifest", 1, "load_job_io_error: ", both),
            ("_unlink", 1, "load_job_unlink_error: ", {"a.json"}),
        )
        for name, nth, prefix, held in cases:
            with self.subTest(io=name, call=nth):
                self._fresh()
                self._envelope("a.json", [_row("a-0")])
                self._envelope("b.json", [_row("b-0")], destination=other_table)
                with self._failing_io(name, nth):
                    result = _run_without_oserror(self)
                note = self.stats["last_error"] or ""
                self.assertTrue(note.startswith(prefix + "[Errno "), note)
                self.assertEqual((result.delegate, result.held), ((), frozenset(held)))
                self.assertIsNotNone(result.wake_at)
                self.clock.advance(700)
                self._until_quiet()
                self._assert_loaded_once(["a-0", "b-0"])
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(self._dead_letters(prefix=""), [])


class EndedBatchTest(_FailedBatchMixin, _ExporterTestBase):
    """T33: a file the hook writes again after its batch is over is not sent again."""

    def _again(self, name: str, rows: Any) -> Path:
        """What outbox recovery does after the batch is over: the same name and rows."""
        self.assertNotIn(name, self._pending_names())
        return self._envelope(name, rows, age=5)

    def _loaded(self, names: str = "a") -> None:
        """Load one batch of one-row files; nothing of it is left but its record."""
        for name in names:
            self._envelope(f"{name}.json", [_row(f"{name}-0")])
        self.server.reply_done = True
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._pending_names(), [])
        self.assertIsNone(self._manifest())

    def _put_record(self, content: Any) -> Path:
        """Put raw bytes, or the JSON of ``content``, in the place of the record."""
        path = self.dest / _COMPLETED
        data = content if isinstance(content, bytes) else json.dumps(content).encode("utf-8")
        path.write_bytes(data)
        os.chmod(path, 0o600)
        return path

    def _failed_before_its_record(self, names: str = "a") -> _IoTap:
        """A failed batch whose rows are in dead-letter; the call died before the record."""
        tap = _IoTap(self)
        for name in names:
            self._envelope(f"{name}.json", [_row(f"{name}-0")])
        self.server.next_job_errors = [_ACCESS_DENIED]
        tap.arm("_save_completed", 1, "before")
        with self.assertRaises(_Crash):
            self._run()
        tap.count_only()
        self.assertEqual(self._manifest()["state"], "failed")
        # No file is removed before the record lists its batch.
        self.assertEqual(self._pending_names(), [f"{name}.json" for name in names])
        self.assertIsNone(self._record())
        self.assertEqual(len(self._dead_letter_files()), len(names))
        return tap

    def test_t33_a_loaded_batch_is_listed_in_the_record(self) -> None:
        self._loaded("ab")
        self.assertEqual(self._record(), {
            "version": 2,
            "batches": [{
                "job_id": _JOB0,
                "outcome": "loaded",
                "completed_at": self.clock.wall,
                "files": [
                    {
                        "name": "a.json",
                        "rows_sha256": hashlib.sha256(_LINE_A0).hexdigest(),
                        "rows": 1,
                        "row_ids": _ID_A0,
                        "row_digests": hashlib.sha256(_LINE_A0).hexdigest()[:16],
                    },
                    {
                        "name": "b.json",
                        "rows_sha256": _rows_sha256([_row("b-0")]),
                        "rows": 1,
                        "row_ids": _row_id("b-0"),
                        "row_digests": _row_digests([_row("b-0")]),
                    },
                ],
            }],
        })
        if os.name == "posix":
            path = self.dest / _COMPLETED
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(self._pending_names(), [])  # the record is not a pending file
        self.assertEqual(self._files_containing(b"tok-secret"), [])

    def test_t33_a_file_written_again_after_its_batch_is_removed_and_not_sent(self) -> None:
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                self._fresh()
                self._loaded()
                record = (self.dest / _COMPLETED).read_bytes()
                requests = len(self.server.requests)
                self._again("a.json", [_row("a-0")])
                self.assertEqual(self._run(enabled=enabled, force=True), _DONE)
                self.assertEqual(self._handled(), (1, 1))
                self.assertEqual((self.stats["rows_sent"], self.stats["files_drained"]), (0, 0))
                self.assertEqual(len(self.server.requests), requests)
                self.assertEqual(self._pending_names(), [])
                self.assertEqual((self.dest / _COMPLETED).read_bytes(), record)
                self._assert_loaded_once(["a-0"])

    def test_t33_a_file_written_again_is_removed_while_another_batch_is_in_flight(self) -> None:
        self._loaded()
        self.server.reply_done = False
        self.server.running_gets = 100
        self._envelope("b.json", [_row("b-0")])
        self._run(deadline_in=40)
        self.assertEqual(self._manifest()["state"], "submitted")
        self._again("a.json", [_row("a-0")])
        result = self._run(deadline_in=5)
        self.assertEqual(result.held, frozenset({"b.json"}))
        self.assertEqual(self.stats["files_already_handled"], 1)
        self.assertEqual(self._pending_names(), ["b.json"])
        self.server.running_gets = 0
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self._upload_ids(), [_JOB0, _SECOND_SEAL_JOB0])
        self._assert_loaded_once(["a-0", "b-0"])

    def test_t33_other_rows_under_the_name_of_an_ended_file_are_a_new_file(self) -> None:
        self._loaded()
        self._again("a.json", [_row("n-0")])
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self.stats.get("files_already_handled", 0), 0)
        self.assertEqual((self.stats["rows_sent"], self.stats["files_drained"]), (1, 1))
        self._assert_loaded_once(["a-0", "n-0"])
        # The record lists the name with both digests now: either file, written
        # again, is removed.
        for rows in ([_row("a-0")], [_row("n-0")]):
            self._again("a.json", rows)
            self.assertEqual(self._run(force=True), _DONE)
            self.assertEqual(self.stats["files_already_handled"], 1)
        self.assertEqual(len(self.server.of("upload")), 2)
        self._assert_loaded_once(["a-0", "n-0"])

    def test_t33_the_record_is_written_before_the_first_file_is_removed(self) -> None:
        seen = []
        real = batch_exporter._move_aside

        def move_aside(dest_dir: Path, filename: str, *args: Any, **kwargs: Any) -> Any:
            seen.append((filename, self._record_jobs()))
            return real(dest_dir, filename, *args, **kwargs)

        self._envelope("a.json", [_row("a-0")])
        self._envelope("b.json", [_row("b-0")])
        with mock.patch.object(batch_exporter, "_move_aside", move_aside):
            self.assertEqual(self._run(), _DONE)
        listed = [(_JOB0, "loaded", ["a.json", "b.json"])]
        self.assertEqual(seen, [("a.json", listed), ("b.json", listed)])

    def test_t33_a_crash_after_the_record_finishes_without_asking_for_the_job(self) -> None:
        tap = _IoTap(self)
        self._envelope("a.json", [_row("a-0")])
        tap.arm("_save_completed", 1, "after")
        with self.assertRaises(_Crash):
            self._run()
        self.assertEqual(self._manifest()["state"], "submitted")
        self.assertEqual(self._pending_names(), ["a.json"])
        self.assertEqual(self._record_jobs(), [(_JOB0, "loaded", ["a.json"])])
        polls = len(self.server.of("job"))
        self.server.faults["job"].append(_UNAVAILABLE)  # a jobs.get would not get through
        tap.count_only()
        # The record says that the job loaded the rows: only local work is left.
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(len(self.server.of("job")), polls)
        self.assertEqual(dict(tap.calls), {"_move_aside": 1, "_unlink": 1, "_drop_manifest": 1})
        self.assertEqual((self.stats["rows_sent"], self.stats["files_drained"]), (1, 1))
        self.assertEqual(self.stats.get("files_already_handled", 0), 0)
        self._assert_loaded_once(["a-0"])

    def test_t33_a_crash_after_the_last_file_keeps_the_older_batches_listed(self) -> None:
        self._loaded()
        tap = _IoTap(self)
        self._envelope("b.json", [_row("b-0")])
        tap.arm("_unlink", 1, "after")
        with self.assertRaises(_Crash):
            self._run()
        # The file is gone and the manifest is not: the next call finds no pending file.
        self.assertEqual(self._manifest()["state"], "submitted")
        self.assertEqual(self._pending_names(), [])
        both = [(_JOB0, "loaded", ["a.json"]), (_SECOND_SEAL_JOB0, "loaded", ["b.json"])]
        self.assertEqual(self._record_jobs(), both)
        polls = len(self.server.of("job"))
        self.server.faults["job"].append(_UNAVAILABLE)  # a jobs.get would not get through
        tap.count_only()
        # The record is read for the manifest alone, and it still says the job is done.
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(len(self.server.of("job")), polls)
        self.assertEqual(dict(tap.calls), {"_drop_manifest": 1})
        self.assertIsNone(self._manifest())
        self.assertEqual(self._record_jobs(), both)
        self._assert_loaded_once(["a-0", "b-0"])

    def test_t33_only_a_loaded_batch_is_finished_without_asking_for_the_job(self) -> None:
        tap = _IoTap(self)
        self._envelope("a.json", [_row("a-0")])
        tap.arm("_http_post", 1, "after")
        with self.assertRaises(_Crash):
            self._run()
        tap.count_only()
        self.assertEqual(self._manifest()["state"], "submitted")
        # A record that lists the job with another outcome does not say that it loaded.
        listed = self._file(
            name="a.json", rows_sha256=_rows_sha256([_row("a-0")]), row_ids=_ID_A0
        )
        self._put_record({
            "version": 2,
            "batches": [self._batch(job_id=_JOB0, outcome="dead_letter", files=[listed])],
        })
        polls = len(self.server.of("job"))
        self.assertEqual(self._run(), _DONE)
        self.assertGreater(len(self.server.of("job")), polls)  # the job was asked for
        self.assertEqual((self.stats["rows_sent"], self.stats["files_drained"]), (1, 1))
        self.assertEqual(
            (self.stats["rows_dead_lettered"], self.stats["files_dead_lettered"]), (0, 0)
        )
        self.assertEqual(self._dead_letter_files(), [])
        self.assertEqual(self._pending_names(), [])
        self.assertEqual(self._record_jobs()[-1], (_JOB0, "loaded", ["a.json"]))
        self._assert_loaded_once(["a-0"])

    def test_t33_a_batch_leaves_the_record_after_the_keep_time(self) -> None:
        keep = mock.patch.object(batch_exporter, "COMPLETED_KEEP_S", 1000.0)
        keep.start()
        self.addCleanup(keep.stop)
        self._loaded("a")
        self.clock.advance(400)
        self._loaded("b")
        self.clock.advance(599)
        self._loaded("c")  # the first batch is 999 s old: it stays
        self.assertEqual([job for job, _, _ in self._record_jobs()],
                         [_seal_job(1), _seal_job(2), _seal_job(3)])
        self.clock.advance(1)
        self._loaded("d")  # 1000 s old: it leaves
        self.assertEqual([names for _, _, names in self._record_jobs()],
                         [["b.json"], ["c.json"], ["d.json"]])
        # Written again after that, the file of the first batch is sent as a new one.
        self._again("a.json", [_row("a-0")])
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self.stats.get("files_already_handled", 0), 0)
        self.assertEqual(self._table_ids().count("a-0"), 2)

    def test_t33_the_record_holds_no_more_files_than_the_cap(self) -> None:
        cap = mock.patch.object(batch_exporter, "COMPLETED_MAX_FILES", 3)
        cap.start()
        self.addCleanup(cap.stop)

        def listed() -> list[list[str]]:
            return [names for _, _, names in self._record_jobs()]

        self._loaded("ab")
        self._loaded("c")
        self.assertEqual(listed(), [["a.json", "b.json"], ["c.json"]])
        self._loaded("d")  # four files: the oldest batch leaves
        self.assertEqual(listed(), [["c.json"], ["d.json"]])
        self._loaded("efgh")  # a batch larger than the cap is listed, alone
        self.assertEqual(listed(), [["e.json", "f.json", "g.json", "h.json"]])
        self._again("h.json", [_row("h-0")])
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self.stats["files_already_handled"], 1)
        self.assertEqual(self._table_ids().count("h-0"), 1)

    def _batch(self, **changes: Any) -> dict[str, Any]:
        """One valid batch of a record, with ``changes``."""
        batch: dict[str, Any] = {
            "job_id": _seal_job(9),
            "outcome": "loaded",
            "completed_at": self.clock.wall - 50,
            "files": [self._file()],
        }
        batch.update(changes)
        return batch

    @staticmethod
    def _file(**changes: Any) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "name": "z.json", "rows_sha256": "0" * 64, "rows": 1, "row_ids": "0" * 24,
        }
        entry.update(changes)
        return entry

    def test_t33_an_invalid_record_is_quarantined_and_the_rows_are_sent(self) -> None:
        def record(**changes: Any) -> dict[str, Any]:
            return {"version": 2, "batches": [self._batch(**changes)]}

        without_ids = self._file()
        del without_ids["row_ids"]
        cases = [
            ("not JSON", b"{oops", "not a JSON object"),
            ("a list", [], "not a JSON object"),
            ("no version", {"batches": []}, "version"),
            ("version 0", {"version": 0, "batches": []}, "version"),
            # A record of version 1 has no row ids: rows written again in other
            # files could not be found in it, so it is not carried on.
            ("the version before row ids", {"version": 1, "batches": []}, "version"),
            ("version true", {"version": True, "batches": []}, "version"),
            ("version text", {"version": "2", "batches": []}, "version"),
            ("no batches", {"version": 2}, "batches"),
            ("batches not a list", {"version": 2, "batches": {}}, "batches"),
            ("batch not an object", {"version": 2, "batches": [5]}, "batches"),
            ("empty job id", record(job_id=""), "job_id"),
            ("job id not text", record(job_id=7), "job_id"),
            ("unknown outcome", record(outcome="sent"), "outcome"),
            ("time as text", record(completed_at="5"), "completed_at"),
            ("time not finite", record(completed_at=float("inf")), "completed_at"),
            ("no files", record(files=[]), "files"),
            ("files not a list", record(files={}), "files"),
            ("file not an object", record(files=[5]), "files"),
            ("empty name", record(files=[self._file(name="")]), "files"),
            # A lone surrogate: the record could not be written again with it.
            ("a name UTF-8 cannot write", record(files=[self._file(name="\ud800.json")]), "files"),
            ("short digest", record(files=[self._file(rows_sha256="0" * 63)]), "files"),
            ("no rows", record(files=[self._file(rows=0, row_ids="")]), "files"),
            ("no row ids", record(files=[without_ids]), "files"),
            ("row ids not text", record(files=[self._file(row_ids=["0" * 24])]), "files"),
            ("an id one digit short", record(files=[self._file(row_ids="0" * 23)]), "files"),
            ("one id for two rows", record(files=[self._file(rows=2)]), "files"),
            ("an id that is not hex", record(files=[self._file(row_ids="g" * 24)]), "files"),
            ("an id in upper case", record(files=[self._file(row_ids="A" * 24)]), "files"),
        ]
        for name, content, problem in cases:
            with self.subTest(name):
                self._fresh()
                self._envelope("a.json", [_row("a-0")])
                self._put_record(content)
                self.server.reply_done = True
                self.assertEqual(self._run(), _DONE)
                reason = f"load_job_completed_invalid: {problem}"
                corrupt = self._dead_letters(prefix="corrupt-")
                self.assertEqual(len(corrupt), 1, "the invalid record was not moved away")
                (entry,) = corrupt
                self.assertEqual((entry["reason"], entry["original_file"]),
                                 (f"corrupt_envelope: {reason}", _COMPLETED))
                self.assertEqual(self.stats["last_error"], reason)
                self._assert_loaded_once(["a-0"])
                self.assertEqual(self._record_jobs(), [(_JOB0, "loaded", ["a.json"])])
        # The same record without a fault is kept, and the new batch joins it.
        self._fresh()
        self._envelope("a.json", [_row("a-0")])
        self._put_record(record())
        self.server.reply_done = True
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._dead_letters(prefix=""), [])
        self.assertEqual(
            self._record_jobs(),
            [(_seal_job(9), "loaded", ["z.json"]), (_JOB0, "loaded", ["a.json"])],
        )

    def test_t43_a_file_with_rows_in_no_copy_is_listed_for_an_uncertain_batch_alone(self) -> None:
        def record(*without: str, **changes: Any) -> dict[str, Any]:
            """A record whose one file says which of its rows are in a copy."""
            batch = self._batch(outcome="uncertain", job_project=_PROJECT, location="EU")
            batch["files"] = [self._file(copied="")]
            batch.update(changes)
            for key in without:
                del batch[key]
            return {"version": 2, "batches": [batch]}

        def copied(value: Any) -> dict[str, Any]:
            return record(files=[self._file(copied=value)])

        cases = [
            ("a batch that was loaded", record(outcome="loaded")),
            ("a batch in dead-letter", record(outcome="dead_letter")),
            ("ids that are not text", copied(["0" * 24])),
            ("an id one digit short", copied("0" * 23)),
            ("an id that is not hex", copied("g" * 24)),
            ("an id of no row of the file", copied("1" * 24)),
            ("an id more often than the file has it", copied("0" * 48)),
            ("no job project", record("job_project")),
            ("a job project that is none", record(job_project="No Project")),
            ("no location", record("location")),
            ("a location that is none", record(location="E U")),
        ]
        for name, content in cases:
            with self.subTest(name):
                self._fresh()
                self._envelope("a.json", [_row("a-0")])
                self._put_record(content)
                self.server.reply_done = True
                self.assertEqual(self._run(), _DONE)
                reason = "load_job_completed_invalid: copied"
                self.assertEqual(
                    [
                        (entry["reason"], entry["original_file"])
                        for entry in self._dead_letters(prefix="corrupt-")
                    ],
                    [(f"corrupt_envelope: {reason}", _COMPLETED)],
                )
                self.assertEqual(self.stats["last_error"], reason)
                self.assertEqual(self._record_jobs(), [(_JOB0, "loaded", ["a.json"])])
        # Without a fault the record is kept as it is, and the new batch joins it.
        valid = (("no row in a copy", record()), ("its row in a copy", copied("0" * 24)))
        for name, content in valid:
            with self.subTest(name):
                self._fresh()
                self._envelope("a.json", [_row("a-0")])
                self._put_record(content)
                self.server.reply_done = True
                self.assertEqual(self._run(), _DONE)
                self.assertEqual(self._dead_letters(prefix=""), [])
                self.assertEqual(
                    self._record_jobs(),
                    [(_seal_job(9), "uncertain", ["z.json"]), (_JOB0, "loaded", ["a.json"])],
                )
                self.assertEqual(self._record()["batches"][0], content["batches"][0])

    def test_t44_a_record_with_a_job_id_that_is_not_ascii_is_quarantined(self) -> None:
        row = _row("a-0")
        listed = self._file(
            name="x.json", rows_sha256=_rows_sha256([row]), row_ids=_row_ids([row])
        )
        job_id = "bqaa_agy_\u00e9"  # no id this module makes: the name of a copy needs ASCII
        cases = {
            "a batch that was loaded": self._batch(job_id=job_id, files=[listed]),
            "an uncertain batch with the row in no copy": self._batch(
                job_id=job_id, outcome="uncertain", job_project=_PROJECT, location="EU",
                files=[dict(listed, copied="")],
            ),
        }
        for name, batch in cases.items():
            with self.subTest(name):
                self._fresh()
                self._envelope("a.json", [row])
                self._put_record({"version": 2, "batches": [batch]})
                self.server.reply_done = True
                try:
                    result = self._run()
                except UnicodeError as exc:
                    self.fail(f"process_pending raised {exc!r}")
                self.assertEqual(result, _DONE)
                reason = "load_job_completed_invalid: job_id"
                self.assertEqual(
                    [
                        (entry["reason"], entry["original_file"])
                        for entry in self._dead_letters(prefix="corrupt-")
                    ],
                    [(f"corrupt_envelope: {reason}", _COMPLETED)],
                )
                self.assertEqual(self.stats["last_error"], reason)
                # The record said nothing that can be kept: the row is sent.
                self._assert_loaded_once(["a-0"])
                self.assertEqual(self._record_jobs(), [(_JOB0, "loaded", ["a.json"])])

    def test_t33_a_record_of_a_newer_version_holds_every_file(self) -> None:
        newer = b'{"version": 3, "batches": "something new"}'
        for case in ("enabled", "disabled", "a batch in flight"):
            with self.subTest(case):
                self._fresh()
                self._envelope("a.json", [_row("a-0")])
                if case == "a batch in flight":
                    self.server.running_gets = 100
                    self._run(deadline_in=40)
                    self.assertEqual(self._manifest()["state"], "submitted")
                self._envelope("b.json", [_row("b-0")])
                path = self._put_record(newer)
                requests = len(self.server.requests)
                result = self._run(enabled=case != "disabled", force=True)
                # Without the record a file of an ended batch could be sent again.
                self.assertEqual(
                    result,
                    BatchPass(
                        (), frozenset({"a.json", "b.json"}),
                        self.clock.mono + batch_exporter.HELD_RETRY_WAIT_S, False, False,
                    ),
                )
                self.assertTrue(
                    self.stats["last_error"].startswith(
                        "load_job_completed_version: version 3 is newer than this plugin"
                    ),
                    self.stats["last_error"],
                )
                self.assertIsNone(self.stats["load_job"])
                self.assertEqual(path.read_bytes(), newer)
                self.assertEqual(len(self.server.requests), requests)
                self.assertEqual(self._dead_letters(prefix=""), [])
                self.assertEqual(self._pending_names(), ["a.json", "b.json"])

    def _assert_the_record_is_refused(self, path: Path) -> None:
        result = self._run(force=True)
        self.assertEqual(
            result,
            BatchPass(
                (), frozenset({"a.json"}), self.clock.mono + batch_exporter.HELD_RETRY_WAIT_S,
                False, False,
            ),
        )
        self.assertEqual(
            self.stats["last_error"], "load_job_completed_refused: not a regular file"
        )
        self.assertEqual(self.server.requests, [])
        self.assertEqual(self._pending_names(), ["a.json"])
        self.assertEqual(self._dead_letters(prefix=""), [])

    def test_t33_a_directory_in_the_place_of_the_record_holds_every_file(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        path = self.dest / _COMPLETED
        path.mkdir()
        self._assert_the_record_is_refused(path)
        path.rmdir()
        self.assertEqual(self._run(force=True), _DONE)
        self._assert_loaded_once(["a-0"])

    @unittest.skipUnless(os.name == "posix", "symlinks need POSIX")
    def test_t33_a_symlinked_record_is_refused(self) -> None:
        # The link points at a valid record that lists a.json: if it were read,
        # the file would be removed and its row never sent.
        entry = self._file(
            name="a.json", rows_sha256=_rows_sha256([_row("a-0")]), row_ids=_ID_A0
        )
        target = self.root / "elsewhere.json"
        content = json.dumps({"version": 2, "batches": [self._batch(files=[entry])]})
        target.write_bytes(content.encode("ascii"))
        self._envelope("a.json", [_row("a-0")])
        path = self.dest / _COMPLETED
        os.symlink(target, path)
        self._assert_the_record_is_refused(path)
        self.assertEqual(target.read_bytes(), content.encode("ascii"))
        os.unlink(path)
        self.assertEqual(self._run(force=True), _DONE)
        self._assert_loaded_once(["a-0"])
        self.assertEqual(target.read_bytes(), content.encode("ascii"))

    def test_t33_a_record_that_cannot_be_written_keeps_the_files(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self._envelope("b.json", [_row("b-0")])
        self.server.reply_done = True
        with self._failing_io("_save_completed", 1):
            result = _run_without_oserror(self)
        self.assertEqual((result.delegate, result.held), ((), frozenset({"a.json", "b.json"})))
        note = self.stats["last_error"] or ""
        self.assertTrue(note.startswith("load_job_completed_record_error: [Errno "), note)
        # No file is removed before the record lists it.
        self.assertEqual(self._pending_names(), ["a.json", "b.json"])
        self.assertIsNone(self._record())
        self.assertEqual((self.stats["rows_sent"], self.stats["files_drained"]), (0, 0))
        self.assertEqual((self._manifest()["state"], self.stats["load_job"]["state"]),
                         ("completing", "completing"))
        polls = len(self.server.of("job"))
        self.server.faults["job"].append(_UNAVAILABLE)  # a jobs.get would not get through
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(len(self.server.of("job")), polls)  # and none is sent
        self.assertEqual((self.stats["rows_sent"], self.stats["files_drained"]), (2, 2))
        self.assertEqual(self._record_jobs(), [(_JOB0, "loaded", ["a.json", "b.json"])])
        self._assert_loaded_once(["a-0", "b-0"])

    def test_t33_a_file_written_again_that_cannot_be_read_or_removed_holds_all(self) -> None:
        for fault in ("read", "unlink"):
            with self.subTest(fault):
                self._fresh()
                switch = self._unreadable("a.json")
                self._loaded()
                self._again("a.json", [_row("a-0")])
                self._envelope("b.json", [_row("b-0")])
                requests = len(self.server.requests)
                if fault == "read":
                    switch["on"] = True
                    result = _run_without_oserror(self, force=True)
                    switch["on"] = False
                else:
                    with self._failing_io("_unlink", 1):
                        result = _run_without_oserror(self, force=True)
                # It may hold rows that are loaded: nothing is sent, and the caller
                # gets no file to send another way.
                self.assertEqual(
                    (result.delegate, result.held), ((), frozenset({"a.json", "b.json"}))
                )
                note = self.stats["last_error"] or ""
                self.assertTrue(note.startswith("load_job_io_error: "), note)
                self.assertEqual(len(self.server.requests), requests)
                self.assertEqual(self._pending_names(), ["a.json", "b.json"])
                self.clock.advance(700)
                self.assertEqual(self._run(force=True), _DONE)
                self.assertEqual(self.stats["files_already_handled"], 1)
                self._assert_loaded_once(["a-0", "b-0"])

    def test_t33_a_file_with_rows_waiting_for_dead_letter_is_not_removed(self) -> None:
        self._loaded()
        waiting = [{"rows": [_row("bad-0")], "reason": "rejected"}]
        again = self._envelope("a.json", [_row("a-0")], age=5, pending_dead_letters=waiting)
        requests = len(self.server.requests)
        # Not a file a batch seals, and the caller has rows of it to write to
        # dead-letter: it stays, without the row that is loaded, and the
        # insertAll path gets it.
        self.assertEqual(
            self._run(force=True), BatchPass((again,), frozenset(), None, False, True)
        )
        self.assertEqual(self._handled(), (1, 0))
        self.assertEqual(self._pending_names(), ["a.json"])
        envelope = json.loads(again.read_bytes())
        self.assertEqual((envelope["rows"], envelope["pending_dead_letters"]), ([], waiting))
        self.assertEqual(len(self.server.requests), requests)

    def test_t33_a_file_written_again_after_a_dead_lettered_batch_is_removed(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.next_job_errors = [_ACCESS_DENIED]
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._record_jobs(), [(_JOB0, "dead_letter", ["a.json"])])
        (copy,) = self._dead_letter_files()
        before = copy.read_bytes()
        self._again("a.json", [_row("a-0")])
        self.assertEqual(self._run(force=True), _DONE)
        # The rows wait in dead-letter: no second copy, and no second job.
        self.assertEqual(self.stats["files_already_handled"], 1)
        self.assertEqual(self._dead_letter_files(), [copy])
        self.assertEqual(copy.read_bytes(), before)
        self.assertEqual(self._upload_ids(), [_JOB0])
        # A replay writes the rows under a new name, and that file is sent.
        self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_files"], 1)
        (replayed,) = self._pending()
        self.assertNotEqual(replayed.name, "a.json")
        self._age(replayed, 400)
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self.stats.get("files_already_handled", 0), 0)
        self._assert_loaded_once(["a-0"])

    def test_t33_a_file_rewritten_before_its_batch_failed_is_not_listed(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self._envelope("b.json", [_row("b-0")])
        self.server.next_job_errors = [_ACCESS_DENIED]
        self._crash_once_failed()
        self._envelope("b.json", [_row("b-new")])  # these rows were never sealed
        self.clock.advance(700)
        self._run()
        self.assertEqual(self._record_jobs(), [(_JOB0, "dead_letter", ["a.json"])])
        self._until_quiet()
        self.assertEqual(self._table_ids(), ["b-new"])
        # The sealed rows of b.json were neither loaded nor copied: written again,
        # they are sent.
        self._again("b.json", [_row("b-0")])
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self.stats.get("files_already_handled", 0), 0)
        self.assertEqual(self._table_ids(), ["b-new", "b-0"])

    def test_t33_a_crash_before_the_record_of_a_failed_batch_lists_it_later(self) -> None:
        tap = self._failed_before_its_record("ab")
        before = [path.read_bytes() for path in self._dead_letter_files()]
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        # The copies are found and listed, and not written again: the call that
        # lists them counts them. The sources are removed after that.
        self.assertEqual(
            dict(tap.calls),
            {"_save_completed": 1, "_move_aside": 2, "_unlink": 2, "_drop_manifest": 1},
        )
        self.assertEqual(self._record_jobs(), [(_JOB0, "dead_letter", ["a.json", "b.json"])])
        self.assertEqual([path.read_bytes() for path in self._dead_letter_files()], before)
        self.assertEqual(
            (self.stats["rows_dead_lettered"], self.stats["files_dead_lettered"]), (2, 2)
        )
        self.assertEqual(self._pending_names(), [])
        self._again("a.json", [_row("a-0")])
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self.stats["files_already_handled"], 1)
        self.assertEqual(self._upload_ids(), [_JOB0])
        self.assertEqual(len(self._dead_letter_files()), 2)

    def test_t33_a_copy_that_cannot_be_read_keeps_the_failed_batch(self) -> None:
        cases = {
            "the source is there": "load_job_dead_letter_error: ",
            "the source is gone": "load_job_read_error: ",
        }
        for name, prefix in cases.items():
            with self.subTest(name):
                self._fresh()
                self._failed_before_its_record()
                if name == "the source is gone":
                    os.unlink(self.dest / "a.json")
                (copy,) = self._dead_letter_files()
                before = copy.read_bytes()
                switch = self._unreadable(copy.name)
                switch["on"] = True
                self.clock.advance(700)
                result = _run_without_oserror(self)
                # Whether the copy holds the rows is not known now: the batch is not ended.
                self.assertEqual(result.held, frozenset({"a.json"}))
                self.assertEqual(self._manifest()["state"], "failed")
                note = self.stats["last_error"] or ""
                self.assertTrue(note.startswith(prefix), note)
                self.assertIsNone(self._record())
                switch["on"] = False
                self.clock.advance(700)
                self.assertEqual(self._run(), _DONE)
                self.assertEqual(self._record_jobs(), [(_JOB0, "dead_letter", ["a.json"])])
                self.assertEqual(self._dead_letter_files(), [copy])
                self.assertEqual(copy.read_bytes(), before)
                self.assertEqual(self._pending_names(), [])

    def test_t33_a_copy_with_other_rows_does_not_list_the_file(self) -> None:
        self._failed_before_its_record()
        os.unlink(self.dest / "a.json")  # the source is gone: only the copy could hold its rows
        (copy,) = self._dead_letter_files()
        envelope = json.loads(copy.read_bytes())
        envelope["rows"] = [_row("other-0")]
        copy.write_bytes(json.dumps(envelope).encode("utf-8"))
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        # The sealed rows are in no copy: the file is not listed as one that is handled.
        self.assertIsNone(self._manifest())
        self.assertIsNone(self._record())
        self._again("a.json", [_row("a-0")])
        self.server.reply_done = True
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self.stats.get("files_already_handled", 0), 0)
        self.assertEqual(self._table_ids(), ["a-0"])

    def test_t33_a_failed_batch_waits_until_its_record_is_written(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.next_job_errors = [_ACCESS_DENIED]
        with self._failing_io("_save_completed", 1):
            result = _run_without_oserror(self)
        self.assertEqual(result.held, frozenset({"a.json"}))
        note = self.stats["last_error"] or ""
        self.assertTrue(note.startswith("load_job_completed_record_error: [Errno "), note)
        self.assertEqual(self._manifest()["state"], "failed")
        # The copy is written; the source stays until the record lists the batch.
        self.assertEqual(self._pending_names(), ["a.json"])
        (copy,) = self._dead_letter_files()
        before = copy.read_bytes()
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._dead_letter_files(), [copy])
        self.assertEqual(copy.read_bytes(), before)
        self.assertEqual(self._record_jobs(), [(_JOB0, "dead_letter", ["a.json"])])
        self.assertEqual(self._pending_names(), [])
        self.assertEqual(
            (self.stats["rows_dead_lettered"], self.stats["files_dead_lettered"]), (1, 1)
        )

    def test_t33_two_batches_of_one_call_are_both_listed(self) -> None:
        other = dict(_DESTINATION, table="other_events")
        self._envelope("a.json", [_row("a-0")])
        self._envelope("b.json", [_row("b-0")], other)
        self.server.reply_done = True
        self.assertEqual(self._run(force=True), _DONE)
        # The second batch joins the record as the first one of this call left it.
        both = [(_JOB0, "loaded", ["a.json"]), (_SECOND_SEAL_JOB0, "loaded", ["b.json"])]
        self.assertEqual(self._record_jobs(), both)
        requests = len(self.server.requests)
        # So the file of either batch, written again, is known and not sent.
        self._again("a.json", [_row("a-0")])
        self._envelope("b.json", [_row("b-0")], other, age=5)
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self._handled(), (2, 2))
        self.assertEqual(len(self.server.requests), requests)
        self.assertEqual(self._pending_names(), [])
        self.assertEqual(self._record_jobs(), both)
        self._assert_loaded_once(["a-0", "b-0"])

    def test_t33_a_record_that_cannot_be_read_holds_every_file(self) -> None:
        real_lstat = os.lstat

        def lstat(target: Any, *args: Any, **kwargs: Any) -> Any:
            if os.path.basename(os.fspath(target)) == _COMPLETED:
                raise PermissionError(errno.EACCES, "Permission denied")
            return real_lstat(target, *args, **kwargs)

        unreadable = self._unreadable(_COMPLETED)
        full_disk = OSError(errno.ENOSPC, "No space left on device")
        cases = {
            "lstat fails": (
                lambda: mock.patch.object(os, "lstat", lstat),
                "load_job_completed_unreadable: ",
            ),
            "open fails": (
                lambda: mock.patch.dict(unreadable, {"on": True}),
                "load_job_completed_unreadable: ",
            ),
            "it is invalid and cannot be moved away": (
                lambda: mock.patch.object(spool, "quarantine_corrupt_file", side_effect=full_disk),
                "load_job_completed_quarantine_error: ",
            ),
        }
        for name, (fault, prefix) in cases.items():
            for enabled in (True, False):
                with self.subTest(name, enabled=enabled):
                    self._fresh()
                    self._loaded()
                    invalid = name.startswith("it is invalid")
                    if invalid:
                        self._put_record(b"{oops")
                    self._again("a.json", [_row("a-0")])
                    requests = len(self.server.requests)
                    with fault():
                        result = self._run(enabled=enabled, force=True)
                    # What the record lists is not known now: the row of a.json may
                    # be loaded, so the caller gets no file to send another way.
                    self.assertEqual(
                        result,
                        BatchPass(
                            (), frozenset({"a.json"}),
                            self.clock.mono + batch_exporter.HELD_RETRY_WAIT_S, False, False,
                        ),
                    )
                    note = self.stats["last_error"] or ""
                    self.assertTrue(note.startswith(prefix), note)
                    self.assertIsNone(self.stats["load_job"])
                    self.assertEqual(len(self.server.requests), requests)
                    self.assertEqual(self._pending_names(), ["a.json"])
                    self.assertEqual(self._dead_letters(prefix=""), [])
                    result = self._run(enabled=enabled, force=True)
                    if invalid:
                        # It is moved away now, and tells nothing any more.
                        self.assertEqual(len(self._dead_letters(prefix="corrupt-")), 1)
                        self.assertEqual(result.held, frozenset())
                        continue
                    # Read again, it says that the row is loaded.
                    self.assertEqual(result, _DONE)
                    self.assertEqual(self._handled(), (1, 1))
                    self.assertEqual(len(self.server.requests), requests)
                    self._assert_loaded_once(["a-0"])

    # -- T45 -------------------------------------------------------------------

    def _tables(self) -> list[str]:
        """The table of each upload, in the order the uploads came."""
        return [
            upload["job"]["configuration"]["load"]["destinationTable"]["tableId"]
            for upload in self._uploads()
        ]

    def test_t45_the_same_file_for_another_table_is_a_new_file(self) -> None:
        self._loaded()
        other = dict(_DESTINATION, table="other_events")
        # The same name and the same rows, for another table: no job loaded them there.
        self._envelope("a.json", [_row("a-0")], destination=other)
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._handled(), (0, 0))
        self.assertEqual(self._tables(), [_TABLE, "other_events"])
        self.assertEqual(self._upload_rows(), [["a-0"], ["a-0"]])
        self.assertEqual(
            self._record_jobs(),
            [(_JOB0, "loaded", ["a.json"]), (_seal_job(2), "loaded", ["a.json"])],
        )
        # Written again for either table, it is removed: the record lists both.
        for destination in (None, other):
            with self.subTest(destination=destination):
                self._envelope("a.json", [_row("a-0")], destination=destination, age=5)
                self.assertEqual(self._run(), _DONE)
                self.assertEqual(self._handled(), (1, 1))
                self.assertEqual(self._pending_names(), [])
        # For a third table it is a new file once more: it waits until it is due.
        third = dict(_DESTINATION, table="third_events")
        self._envelope("a.json", [_row("a-0")], destination=third, age=5)
        self._run()
        self.assertEqual(self._handled(), (0, 0))
        self.assertEqual(self._pending_names(), ["a.json"])
        self.assertEqual(len(self._uploads()), 2)

    def test_t45_rows_for_another_table_under_a_sealed_name_are_not_removed(self) -> None:
        other = dict(_DESTINATION, table="other_events")
        self._envelope("a.json", [_row("a-0")])
        real = batch_exporter._save_completed

        def save(dest_dir: Path, record: Any) -> None:
            real(dest_dir, record)
            # Written right after the batch is listed: the same rows, for another table.
            self._envelope("a.json", [_row("a-0")], destination=other, age=5)

        self.server.reply_done = True
        with mock.patch.object(batch_exporter, "_save_completed", save):
            self._run()
        self.assertIsNone(self._manifest())
        # The job loaded no row of that table: the file is a new one, and stays.
        self.assertEqual(self._pending_names(), ["a.json"])
        envelope = json.loads((self.dest / "a.json").read_bytes())
        self.assertEqual(envelope["destination"], other)
        self.assertEqual(
            (self.stats.get("files_drained", 0), self.stats.get("rows_sent", 0)), (0, 1)
        )
        # It is sent to its table when it is due.
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._tables(), [_TABLE, "other_events"])
        self.assertEqual(self._pending_names(), [])

    def test_t45_a_file_for_no_valid_table_under_an_ended_name_is_the_callers(self) -> None:
        self._loaded()
        nowhere = dict(_DESTINATION, table="")
        again = self._envelope("a.json", [_row("a-0")], destination=nowhere, age=5)
        before = again.read_bytes()
        # Its rows are the ones of no batch: the caller's own path decides on it.
        self.assertEqual(
            self._run(enabled=False), BatchPass((again,), frozenset(), None, False, False)
        )
        self.assertEqual(again.read_bytes(), before)
        self.assertEqual(self._handled(), (0, 0))

    @unittest.skipUnless(os.name == "posix", "the name is not one a Windows file can have")
    def test_t45_a_file_with_an_unsafe_name_is_not_removed_for_an_ended_batch(self) -> None:
        row = _row("a-0")
        name = "a\\b.json"
        listed = self._file(name=name, rows_sha256=_rows_sha256([row]), row_ids=_row_ids([row]))
        self._put_record({"version": 2, "batches": [self._batch(files=[listed])]})
        again = self._envelope(name, [row], age=5)
        before = again.read_bytes()
        # A file of such a name is the caller's, whatever the record lists for it.
        self.assertEqual(
            self._run(enabled=False, pending=[again]),
            BatchPass((again,), frozenset(), None, False, False),
        )
        self.assertEqual(again.read_bytes(), before)
        self.assertEqual(self._handled(), (0, 0))

    def test_t45_half_a_character_in_a_record_stops_no_write(self) -> None:
        # A lone surrogate, as JSON can escape it, in a key of a batch that is not
        # read here: the record is valid, and is written again with what it has.
        batch = self._batch(note="\ud800")
        self._put_record({"version": 2, "batches": [batch]})
        self._envelope("a.json", [_row("a-0")])
        self.server.reply_done = True
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._dead_letters(prefix=""), [])
        self.assertEqual(
            self._record_jobs(),
            [(_seal_job(9), "loaded", ["z.json"]), (_JOB0, "loaded", ["a.json"])],
        )
        self.assertEqual(self._record()["batches"][0], batch)


class UncertainTest(_ExporterTestBase):
    """T34: rows a job may have loaded are set aside where no replay finds them."""

    _CAUSE = "load_job_status_unknown: HTTP 403: Access Denied: Job"
    _REASON = (
        f"load_job_outcome_unknown: job {_JOB0} could not be followed for 2100 s "
        "and may have loaded these rows; check the job before a replay: " + _CAUSE
    )

    def _until_the_last_call(self) -> None:
        """The job has the rows, and jobs.get is refused until the retry age is over."""
        denied = ("status", 403, _error(403, "Access Denied: Job", "accessDenied"))
        self.server.faults["job"].extend([denied] * 20)
        self._run(max_retry_age_s=1500)
        for _ in range(2):
            self.clock.advance(700)
            self._run(max_retry_age_s=1500)
            self.assertEqual(self._manifest()["state"], "submitted")
        self.clock.advance(700)

    def _last_call(self) -> Any:
        return self._run(max_retry_age_s=1500)

    def _crash_in_the_last_call(self, before: str) -> Path:
        """One file; the last call writes the copy, and dies before the I/O call ``before``."""
        self._envelope("a.json", [_row("a-0")])
        self._until_the_last_call()
        with mock.patch.object(batch_exporter, before, side_effect=_Crash("power cut")):
            with self.assertRaises(_Crash):
                self._last_call()
        self.assertEqual(self._manifest()["state"], "uncertain")
        self.assertEqual(self._pending_names(), ["a.json"])
        (copy,) = self._uncertain_files()
        return copy

    def _crash_before_the_source_is_removed(self) -> Path:
        """The last call dies after the copy and the record, before claiming the source."""
        return self._crash_in_the_last_call("_move_aside")

    def _crash_before_the_record(self) -> Path:
        """The last call dies between the copy and the record of the batch."""
        copy = self._crash_in_the_last_call("_save_completed")
        self.assertIsNone(self._record())
        return copy

    def _counters(self) -> tuple[int, int, int, int]:
        names = ("rows_uncertain", "files_uncertain", "rows_dead_lettered", "files_dead_lettered")
        a, b, c, d = (self.stats.get(name, 0) for name in names)
        return a, b, c, d

    def _assert_the_copy_is_refused(self) -> None:
        result = _run_without_oserror(self, max_retry_age_s=1500)
        self.assertEqual(result.held, frozenset({"a.json"}))
        note = self.stats["last_error"] or ""
        self.assertTrue(note.startswith("load_job_uncertain_error: "), note)
        self.assertEqual(
            (self._manifest()["state"], self.stats["load_job"]["state"]),
            ("uncertain", "uncertain"),
        )
        self.assertEqual(self._pending_names(), ["a.json"])
        self.assertEqual(self._dead_letters(prefix=""), [])
        self.assertIsNone(self._record())

    def test_t34_rows_a_job_may_have_loaded_are_kept_out_of_replay(self) -> None:
        rows = _rows("a", 2)
        source = self._envelope("a.json", rows, attempts=0)
        written_at = json.loads(source.read_bytes())["enqueued_at"]
        self._until_the_last_call()
        self.assertEqual(self._last_call(), _DONE)
        self._assert_loaded_once(["a-0", "a-1"])  # the job did load them
        self.assertEqual(self._dead_letters(prefix=""), [])
        self.assertEqual(self._pending_names(), [])
        self.assertIsNone(self._manifest())
        digest = _rows_sha256(rows)
        identity = b"a.json\0" + digest.encode("ascii") + b"\0" + _JOB0.encode("ascii")
        (copy,) = self._uncertain_files()
        self.assertEqual(copy.name, f"lu-{hashlib.sha256(identity).hexdigest()[:32]}.json")
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(copy.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(copy.parent.stat().st_mode), 0o700)
        content = copy.read_bytes()
        self.assertEqual(json.loads(content), {
            "version": spool.SPOOL_VERSION,
            "destination": _DESTINATION,
            "enqueued_at": written_at,
            "quarantined_at": self.clock.wall,
            "created_at": self.clock.wall,
            "attempts": 0,
            "reason": self._REASON,
            "row_errors": {},
            "rows": rows,
            "job_id": _JOB0,
            "job_project": _PROJECT,
            "location": "EU",
            "source_file": "a.json",
            "rows_sha256": digest,
        })
        self.assertEqual(self.stats["last_error"], self._REASON)
        self.assertEqual(self._counters(), (2, 1, 0, 0))
        self.assertEqual(self._record_jobs(), [(_JOB0, "uncertain", ["a.json"])])
        self.assertEqual(self._files_containing(b"tok-secret"), [])
        # An ordinary replay does not see the file, and later calls leave it alone.
        self.assertEqual(spool.replay_dead_letters(self.dest), {
            "replayed_files": 0, "replayed_rows": 0, "skipped_files": 0, "failed_files": 0,
        })
        self.assertEqual(self._run(force=True), BatchPass((), frozenset(), None, False, False))
        self.assertEqual(self._pending_names(), [])
        self.assertEqual(copy.read_bytes(), content)
        self.assertEqual(self._upload_ids(), [_JOB0])
        # After a check of the job, a person moves the file into dead-letter: the
        # envelope is one that the replay of the spool reads.
        folder = spool.dead_letter_dir(self.dest)
        spool.ensure_secure_dir(folder, root_boundary=self.dest)
        os.replace(copy, folder / copy.name)
        replayed = spool.replay_dead_letters(self.dest)
        self.assertEqual((replayed["replayed_files"], replayed["replayed_rows"]), (1, 2))
        (again,) = self._pending()
        self.assertEqual(json.loads(again.read_bytes())["rows"], rows)

    def test_t34_a_crash_before_the_source_is_removed_leaves_one_copy(self) -> None:
        copy = self._crash_before_the_source_is_removed()
        before = copy.read_bytes()
        # The batch is listed before its first file is removed, and the call that
        # lists it counts what it set aside.
        self.assertEqual(self._record_jobs(), [(_JOB0, "uncertain", ["a.json"])])
        self.assertEqual(self._counters(), (1, 1, 0, 0))
        self.clock.advance(700)
        self.assertEqual(self._last_call(), _DONE)
        self.assertEqual(self._uncertain_files(), [copy])
        self.assertEqual(copy.read_bytes(), before)
        # The call that listed the batch counted the copy: this one counts nothing again.
        self.assertEqual(self._counters(), (0, 0, 0, 0))
        self.assertEqual(self._record_jobs(), [(_JOB0, "uncertain", ["a.json"])])
        self.assertEqual(self._pending_names(), [])
        self.assertIsNone(self._manifest())
        self.assertEqual(self._dead_letters(prefix=""), [])
        self._assert_loaded_once(["a-0"])

    def test_t34_a_copy_that_is_not_of_this_batch_is_written_over(self) -> None:
        def changed(**changes: Any) -> Any:
            def change(envelope: dict[str, Any]) -> bytes:
                envelope.update(changes)
                envelope["created_at"] = 5.0
                return json.dumps(envelope).encode("utf-8")
            return change

        def without_job(envelope: dict[str, Any]) -> bytes:
            del envelope["job_id"]
            envelope["created_at"] = 5.0
            return json.dumps(envelope).encode("utf-8")

        cases = {
            "torn": lambda envelope: b'{"rows": [',
            "other rows": changed(rows=[_row("x-0")]),
            "another job": changed(job_id=_JOB1),
            "no job id": without_job,
        }
        for name, damage in cases.items():
            with self.subTest(name):
                self._fresh()
                copy = self._crash_before_the_record()
                copy.write_bytes(damage(json.loads(copy.read_bytes())))
                self.clock.advance(700)
                self.assertEqual(self._last_call(), _DONE)
                (entry,) = self._uncertain()
                self.assertEqual(
                    (entry["rows"], entry["job_id"], entry["created_at"]),
                    ([_row("a-0")], _JOB0, self.clock.wall),
                )
                self.assertEqual(self._uncertain_files(), [copy])
                self.assertEqual(self._counters(), (1, 1, 0, 0))
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(self._dead_letters(prefix=""), [])

    @unittest.skipUnless(os.name == "posix", "symlinks need POSIX")
    def test_t34_a_symlink_in_the_place_of_the_copy_is_refused(self) -> None:
        copy = self._crash_before_the_record()
        target = self.root / "outside.json"
        target.write_bytes(b"outside")
        os.unlink(copy)
        os.symlink(target, copy)
        self.clock.advance(700)
        self._assert_the_copy_is_refused()
        self.assertEqual(target.read_bytes(), b"outside")
        self.assertTrue(copy.is_symlink())
        os.unlink(copy)
        self.clock.advance(700)
        self.assertEqual(self._last_call(), _DONE)
        self.assertEqual([entry["rows"] for entry in self._uncertain()], [[_row("a-0")]])
        self.assertEqual(target.read_bytes(), b"outside")
        self.assertEqual(self._pending_names(), [])

    @unittest.skipUnless(os.name == "posix", "symlinks need POSIX")
    def test_t34_a_symlinked_directory_is_refused(self) -> None:
        outside = self.root / "outside"
        outside.mkdir(mode=0o700)
        os.symlink(outside, self.dest / _UNCERTAIN_DIR)
        self._envelope("a.json", [_row("a-0")])
        self._until_the_last_call()
        self._assert_the_copy_is_refused()
        self.assertEqual(list(outside.iterdir()), [])
        os.unlink(self.dest / _UNCERTAIN_DIR)
        self.clock.advance(700)
        self.assertEqual(self._last_call(), _DONE)
        self.assertEqual([entry["rows"] for entry in self._uncertain()], [[_row("a-0")]])
        self.assertEqual(list(outside.iterdir()), [])
        self.assertEqual(self._pending_names(), [])

    def test_t34_a_copy_that_cannot_be_written_keeps_the_batch(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self._until_the_last_call()
        with self._failing_io("_write_uncertain", 1):
            self._assert_the_copy_is_refused()
        self.assertEqual(self._uncertain_files(), [])
        self.clock.advance(700)
        self.assertEqual(self._last_call(), _DONE)
        self.assertEqual(self._counters(), (1, 1, 0, 0))
        self.assertEqual(self._pending_names(), [])

    def test_t34_a_crash_at_any_write_of_the_last_call_keeps_one_copy_of_each_file(
        self,
    ) -> None:
        def prepare() -> _IoTap:
            self._fresh()
            tap = _IoTap(self)
            self._envelope("a.json", [_row("a-0")])
            self._envelope("b.json", [_row("b-0")])
            self._until_the_last_call()
            tap.calls.clear()
            return tap

        tap = prepare()
        self.assertEqual(self._last_call(), _DONE)
        clean = dict(tap.calls)
        self.assertEqual(clean, {
            "_save_manifest": 1,
            "_write_uncertain": 2,
            "_move_aside": 2,
            "_unlink": 2,
            "_save_completed": 1,
            "_drop_manifest": 1,
        })
        swept = 0
        for name, count in clean.items():
            for nth in range(1, count + 1):
                for when in ("before", "after"):
                    with self.subTest(io=name, nth=nth, when=when):
                        tap = prepare()
                        tap.arm(name, nth, when)
                        for _ in range(4):
                            try:
                                self._last_call()
                            except _Crash:
                                batch_exporter._MEMORY_BACKOFF.clear()
                            if self._manifest() is None:
                                break
                            self.clock.advance(700)
                        self.assertEqual(tap.fired, 1)
                        self.assertIsNone(self._manifest())
                        self.assertEqual(
                            sorted(row["event_id"] for entry in self._uncertain()
                                   for row in entry["rows"]),
                            ["a-0", "b-0"],
                        )
                        self.assertEqual(len(self._uncertain_files()), 2)
                        self.assertEqual(self._dead_letters(prefix=""), [])
                        self.assertEqual(self._pending_names(), [])
                        self._assert_loaded_once(["a-0", "b-0"])
                        self.assertEqual(
                            self._record_jobs(), [(_JOB0, "uncertain", ["a.json", "b.json"])]
                        )
                        swept += 1
        self.assertEqual(swept, 18)

    def test_t34_a_file_written_again_after_it_was_set_aside_is_removed(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self._until_the_last_call()
        self.assertEqual(self._last_call(), _DONE)
        (copy,) = self._uncertain_files()
        before = copy.read_bytes()
        self._envelope("a.json", [_row("a-0")], age=5)  # outbox recovery
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self.stats["files_already_handled"], 1)
        self.assertEqual(self._pending_names(), [])
        self.assertEqual(self._upload_ids(), [_JOB0])
        self.assertEqual(self._uncertain_files(), [copy])
        self.assertEqual(copy.read_bytes(), before)
        self._assert_loaded_once(["a-0"])

    def test_t34_a_batch_that_was_never_submitted_goes_to_dead_letter(self) -> None:
        # No request got through: no job can have loaded the rows, and a replay is safe.
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].extend([_RATE_429] * 4)
        self._run(max_retry_age_s=1500)
        for _ in range(2):
            self.clock.advance(700)
            self._run(max_retry_age_s=1500)
            self.assertEqual(self._manifest()["state"], "sealed")
        self.clock.advance(700)
        self.assertEqual(self._last_call(), _DONE)
        self.assertEqual(self._uncertain_files(), [])
        (entry,) = self._dead_letters()
        self.assertEqual(
            (entry["rows"], entry["reason"]),
            ([_row("a-0")],
             "max_retry_age_exceeded: HTTP 429: Exceeded rate limits: "
             "too many table update operations"),
        )
        self.assertEqual(self._counters(), (0, 0, 1, 1))
        self.assertEqual(self._record_jobs(), [(_JOB0, "dead_letter", ["a.json"])])
        self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
        self.assertEqual(self._table_ids(), [])

    def test_t40_a_copy_replayed_before_the_call_goes_on_is_not_made_again(self) -> None:
        cases = {
            "the call died before the unlink": self._crash_before_the_source_is_removed,
            "the call died before the record": self._crash_before_the_record,
        }
        for name, crash in cases.items():
            with self.subTest(name):
                self._fresh()
                copy = crash()
                # Someone checked the job, moved the copy to dead-letter and replayed it.
                folder = spool.dead_letter_dir(self.dest)
                spool.ensure_secure_dir(folder, root_boundary=self.dest)
                os.replace(copy, folder / copy.name)
                self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_files"], 1)
                (replay,) = [path for path in self._pending() if path.name != "a.json"]
                content = self._age(replay, 400).read_bytes()
                self.assertEqual(json.loads(content)["replayed_from"], copy.name)
                self.clock.advance(700)
                self.assertEqual(
                    self._last_call(), BatchPass((), frozenset(), self.clock.mono, True, True)
                )
                self.assertEqual(self._uncertain_files(), [])
                self.assertEqual(self._dead_letters(prefix=""), [])
                self.assertEqual(self._record_jobs(), [(_JOB0, "uncertain", ["a.json"])])
                self.assertIsNone(self._manifest())
                self.assertEqual(self._pending_names(), [replay.name])
                self.assertEqual(replay.read_bytes(), content)

    def _split_again(self) -> str:
        """Two rows are sealed and submitted; the hook then writes them into other files.

        What the recovery of an outbox with other limits does while the job is
        on its way: ``a.json`` holds one of its two rows now, and ``x.json`` the
        other one and a new row. Returns the digest of the sealed rows.
        """
        rows = _rows("a", 2)
        self._envelope("a.json", rows)
        self._until_the_last_call()
        self._envelope("a.json", [_row("a-0")])
        self._envelope("x.json", [_row("a-1"), _row("n-0")])
        return _rows_sha256(rows)

    def test_t38_rows_written_into_other_files_meanwhile_are_set_aside_by_row(self) -> None:
        digest = self._split_again()
        self.assertEqual(
            self._last_call(), BatchPass((), frozenset(), self.clock.mono, True, True)
        )
        self.assertIsNone(self._manifest())
        # One copy, under the name of the sealed file, with the two rows the job has.
        identity = b"a.json\0" + digest.encode("ascii") + b"\0" + _JOB0.encode("ascii")
        (copy,) = self._uncertain_files()
        self.assertEqual(copy.name, f"lu-{hashlib.sha256(identity).hexdigest()[:32]}.json")
        (entry,) = self._uncertain()
        self.assertEqual(
            (entry["rows"], entry["job_id"], entry["source_file"], entry["rows_sha256"]),
            (_rows("a", 2), _JOB0, "a.json", digest),
        )
        self.assertEqual(self._record()["batches"][0]["files"], [{
            "name": "a.json", "rows_sha256": digest, "rows": 2, "row_ids": _row_ids(_rows("a", 2)),
            "row_digests": _row_digests(_rows("a", 2)),
        }])
        self.assertEqual(self._counters(), (2, 1, 0, 0))
        self.assertEqual(self._dead_letters(prefix=""), [])
        # The pending files still hold the two rows. The next call takes them out,
        # and sends the new row alone.
        self.assertEqual(self._pending_names(), ["a.json", "x.json"])
        self.server.faults["job"].clear()
        self.server.reply_done = True
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self._handled(), (2, 1))
        self.assertEqual(self._upload_rows(), [["a-0", "a-1"], ["n-0"]])
        self._assert_loaded_once(["a-0", "a-1", "n-0"])
        self.assertEqual(self._uncertain_files(), [copy])

    def test_t38_a_crash_at_any_write_of_that_call_sets_each_row_aside_once(self) -> None:
        def prepare() -> _IoTap:
            self._fresh()
            tap = _IoTap(self)
            self._split_again()
            tap.calls.clear()
            return tap

        tap = prepare()
        self._last_call()
        clean = dict(tap.calls)
        self.assertEqual(clean, {
            "_save_manifest": 1, "_write_uncertain": 1, "_save_completed": 1, "_drop_manifest": 1,
        })
        swept = 0
        for name, count in clean.items():
            for nth in range(1, count + 1):
                for when in ("before", "after"):
                    with self.subTest(io=name, nth=nth, when=when):
                        tap = prepare()
                        tap.arm(name, nth, when)
                        for _ in range(4):
                            try:
                                self._last_call()
                            except _Crash:
                                batch_exporter._MEMORY_BACKOFF.clear()
                            if self._manifest() is None:
                                break
                            self.clock.advance(700)
                        self.assertEqual(tap.fired, 1)
                        self.assertIsNone(self._manifest())
                        self.server.faults["job"].clear()
                        self.server.reply_done = True
                        self._run_through_crash()
                        self.assertEqual(
                            [[row["event_id"] for row in e["rows"]] for e in self._uncertain()],
                            [["a-0", "a-1"]],
                        )
                        self.assertEqual(self._dead_letters(prefix=""), [])
                        self.assertEqual(self._upload_rows(), [["a-0", "a-1"], ["n-0"]])
                        self._assert_loaded_once(["a-0", "a-1", "n-0"])
                        swept += 1
        self.assertEqual(swept, 8)

    def test_t43_rows_that_are_in_no_pending_file_are_listed_and_set_aside_later(self) -> None:
        row = _row("a-0")
        source = self._envelope("a.json", [row])
        self._until_the_last_call()
        os.unlink(source)  # taken away since the upload: no row is left here to keep
        self.assertEqual(self._last_call(), _DONE)
        self.assertIsNone(self._manifest())
        self.assertEqual(self._uncertain_files(), [])
        self.assertEqual(self._counters(), (0, 0, 0, 0))
        self.assertEqual(self.stats["last_error"], self._REASON)
        # The job may have loaded the row all the same: the record lists it, in no copy.
        listed = {
            "job_id": _JOB0, "outcome": "uncertain", "completed_at": self.clock.wall,
            "job_project": _PROJECT, "location": "EU",
            "files": self._listed([row], copied=[]),
        }
        self.assertEqual(self._record_jobs(), [(_JOB0, "uncertain", ["a.json"])])
        self.assertEqual(self._record()["batches"], [listed])
        # The hook writes the file again, as it was sealed. It is not sent under a new
        # job: its row goes to the copy the file would have had.
        again = self._envelope("a.json", [row], attempts=3)
        written_at = json.loads(again.read_bytes())["enqueued_at"]
        self.server.faults["job"].clear()
        self.server.reply_done = True
        self.clock.advance(50)
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self._upload_ids(), [_JOB0])
        self.assertEqual(self._pending_names(), [])
        self.assertEqual(self._handled(), (0, 1))
        self.assertEqual(self._counters(), (1, 0, 0, 0))
        (copy,) = self._uncertain_files()
        self.assertEqual(copy.name, self._copy_name([row]))
        self.assertEqual(json.loads(copy.read_bytes()), {
            "version": spool.SPOOL_VERSION,
            "destination": _DESTINATION,
            "enqueued_at": written_at,
            "quarantined_at": self.clock.wall,
            "created_at": self.clock.wall,
            "attempts": 3,
            "reason": (
                f"load_job_outcome_unknown: job {_JOB0} may have loaded these rows; "
                "check the job before a replay"
            ),
            "row_errors": {},
            "rows": [row],
            "job_id": _JOB0,
            "job_project": _PROJECT,
            "location": "EU",
            "source_file": "a.json",
            "rows_sha256": _rows_sha256([row]),
        })
        # The record lists the row as copied now: the file has every row in its copy.
        self.assertEqual(self._record()["batches"], [dict(listed, files=self._listed([row]))])

    def test_t43_a_row_that_turns_up_after_its_uncertain_batch_joins_the_copy(self) -> None:
        rows = _rows("a", 2)
        source = self._envelope("a.json", rows)
        self._until_the_last_call()
        # The hook took its file away: one of the two rows is in another file now.
        os.unlink(source)
        self._envelope("x.json", [_row("a-1"), _row("n-0")])
        self._last_call()
        self.assertIsNone(self._manifest())
        # The copy has the row that was found. The record has both rows of the sealed
        # file, the job that may have loaded them, and which of them the copy holds.
        found = [_row("a-1")]
        (copy,) = self._uncertain_files()
        self.assertEqual([entry["rows"] for entry in self._uncertain()], [found])
        listed = {
            "job_id": _JOB0, "outcome": "uncertain", "completed_at": self.clock.wall,
            "job_project": _PROJECT, "location": "EU",
            "files": self._listed(rows, copied=found),
        }
        self.assertEqual(self._record()["batches"], [listed])
        self.assertEqual(self._counters(), (1, 1, 0, 0))
        first = json.loads(copy.read_bytes())
        self.assertEqual(first["attempts"], 0)
        # The hook writes the sealed file again. The row in the copy is taken out of
        # it. The job may have loaded the other row as well: it joins the copy, and
        # no new job gets it.
        self._envelope("a.json", rows, attempts=3)
        self.server.faults["job"].clear()
        self.server.reply_done = True
        self.clock.advance(50)
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self._upload_rows(), [["a-0", "a-1"], ["n-0"]])
        self.assertEqual(self._handled(), (2, 1))
        self.assertEqual(self._counters(), (1, 0, 0, 0))
        self.assertEqual(self._pending_names(), [])
        # The copy holds both rows now, in the order of the sealed file, and says so.
        self.assertEqual(self._uncertain_files(), [copy])
        (entry,) = self._uncertain()
        self.assertEqual(
            (entry["rows"], entry["rows_sha256"], entry["source_file"], entry["job_id"]),
            (rows, _rows_sha256(rows), "a.json", _JOB0),
        )
        self.assertEqual((entry["reason"], entry["created_at"]), (self._REASON, self.clock.wall))
        # It is the envelope the copy was before, with the row and the time of this call.
        self.assertEqual(
            dict(first, rows=rows, rows_sha256=_rows_sha256(rows), created_at=self.clock.wall,
                 quarantined_at=self.clock.wall),
            entry,
        )
        # The batch is listed before the batch of the new row, with every row of the
        # file in its copy now: the same row, written once more, makes no copy again.
        self.assertEqual(self._record()["batches"][0], dict(listed, files=self._listed(rows)))
        self.assertEqual(self._record_jobs()[1:], [(_seal_job(2), "loaded", ["x.json"])])
        # Written once more, the row is taken out again, and the copy is not written.
        kept = copy.read_bytes()
        self._envelope("y.json", [_row("a-0")])
        self.clock.advance(50)
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self._handled(), (1, 1))
        self.assertEqual(self._counters(), (0, 0, 0, 0))
        self.assertEqual(copy.read_bytes(), kept)
        self.assertEqual(len(self._uploads()), 2)

    def test_t38_a_pending_file_that_cannot_be_read_keeps_the_uncertain_batch(self) -> None:
        self._envelope("a.json", _rows("a", 2))
        self._until_the_last_call()
        self._envelope("a.json", [_row("a-0")])
        self._envelope("x.json", [_row("a-1")])
        switch = self._unreadable("x.json")
        switch["on"] = True
        result = _run_without_oserror(self, max_retry_age_s=1500)
        # x.json may hold rows of the batch: until it is read, nothing is set aside.
        self.assertEqual(result.held, frozenset({"a.json"}))
        note = self.stats["last_error"] or ""
        self.assertTrue(note.startswith("load_job_uncertain_error: "), note)
        self.assertEqual(self._manifest()["state"], "uncertain")
        self.assertEqual(self._uncertain_files(), [])
        self.assertIsNone(self._record())
        switch["on"] = False
        self.clock.advance(700)
        self._last_call()
        self.assertIsNone(self._manifest())
        self.assertEqual([entry["rows"] for entry in self._uncertain()], [_rows("a", 2)])
        self.assertEqual(self._record_jobs(), [(_JOB0, "uncertain", ["a.json"])])
        self.assertEqual(self._counters(), (2, 1, 0, 0))

    def test_t38_rows_a_file_sends_on_purpose_are_not_set_aside(self) -> None:
        row = _row("a-0")
        cases = {
            "a replay": ([row], {"replayed_from": "dl-0.json"}),
            "a dead-letter file put back by hand": ([row], {"quarantined_at": 5.0}),
            "a dry run": ([row], {"dry_run": True}),
            "rows that wait for dead-letter": ([row], {"pending_dead_letters": [{"row": 0}]}),
            "no valid destination": ([row], {"destination": {}}),
        }
        for name, (rows, extra) in cases.items():
            with self.subTest(name):
                self._fresh()
                source = self._envelope("a.json", [row])
                self._until_the_last_call()
                os.unlink(source)
                other = self._envelope("x.json", rows, **extra)
                before = other.read_bytes()
                self._last_call()
                # The row of the batch is in no file that would send it by itself: it
                # is listed, and no copy is made of it.
                self.assertIsNone(self._manifest())
                self.assertEqual(self._uncertain_files(), [])
                self.assertEqual(self._record_jobs(), [(_JOB0, "uncertain", ["a.json"])])
                self.assertEqual(
                    self._record()["batches"][0]["files"], self._listed([row], copied=[])
                )
                self.assertEqual(self._counters(), (0, 0, 0, 0))
                self.assertEqual(other.read_bytes(), before)

    def _some_rows_left(self) -> list[dict[str, Any]]:
        """Two rows are sealed and submitted; then one of them is left, in another file.

        The hook took ``a.json`` away while the job was on its way, and wrote
        ``a-1`` into ``x.json`` with a new row. Returns the rows of the sealed
        file that can still be found: ``a-1`` alone.
        """
        source = self._envelope("a.json", _rows("a", 2))
        self._until_the_last_call()
        os.unlink(source)
        self._envelope("x.json", [_row("a-1"), _row("n-0")])
        return [_row("a-1")]

    def _record_fails_once(self) -> None:
        """The last call writes its copies and cannot write the record: the disk is full."""
        with self._failing_io("_save_completed", 1):
            _run_without_oserror(self, max_retry_age_s=1500)
        note = self.stats["last_error"] or ""
        self.assertTrue(note.startswith("load_job_completed_record_error: "), note)
        self.assertEqual(self._manifest()["state"], "uncertain")
        self.assertIsNone(self._record())
        self.clock.advance(700)

    @staticmethod
    def _copy_name(rows: list[dict[str, Any]], name: str = "a.json", job: str = _JOB0) -> str:
        """The name of the copy of ``a.json``, sealed with ``rows`` and sent as ``_JOB0``."""
        digest = _rows_sha256(rows).encode("ascii")
        identity = name.encode("ascii") + b"\0" + digest + b"\0" + job.encode("ascii")
        return f"lu-{hashlib.sha256(identity).hexdigest()[:32]}.json"

    @staticmethod
    def _listed(
        rows: list[dict[str, Any]], copied: Any = None, name: str = "a.json"
    ) -> list[dict[str, Any]]:
        """What the record lists for a file that was sealed with ``rows``.

        ``copied``: the rows of it that are in its copy, when not all of them are.
        """
        entry = {
            "name": name, "rows_sha256": _rows_sha256(rows), "rows": len(rows),
            "row_ids": _row_ids(rows), "row_digests": _row_digests(rows),
        }
        if copied is not None:
            entry["copied"] = _row_ids(copied)
        return [entry]

    def _sealed_with_an_event_twice(self, rows: list[dict[str, Any]]) -> Path:
        """``a.json`` is sealed and submitted with ``rows`` as they are; returns the file.

        A file is sealed without the second row of an event. A manifest that
        an earlier version wrote can list both rows, and its batch is ended
        as it was sealed: the manifest and the file are written here as that
        version left them.
        """
        self._envelope("a.json", rows[:1])
        self._until_the_last_call()
        manifest = self._manifest()
        manifest["files"] = self._listed(rows)
        manifest["row_count"] = len(rows)
        spool.write_envelope_atomic(
            self.dest, manifest, filename=batch_exporter.MANIFEST_FILENAME
        )
        return self._envelope("a.json", rows)

    def test_t42_a_copy_of_some_rows_has_the_digest_of_the_rows_it_holds(self) -> None:
        found = self._some_rows_left()
        self._last_call()
        self.assertIsNone(self._manifest())
        # The copy has the name of the sealed file, and says which rows it holds.
        (copy,) = self._uncertain_files()
        self.assertEqual(copy.name, self._copy_name(_rows("a", 2)))
        (entry,) = self._uncertain()
        self.assertEqual(
            (entry["rows"], entry["source_file"], entry["rows_sha256"], entry["job_id"]),
            (found, "a.json", _rows_sha256(found), _JOB0),
        )
        # The record lists the sealed file, and the row of it that the copy holds.
        self.assertEqual(self._record_jobs(), [(_JOB0, "uncertain", ["a.json"])])
        self.assertEqual(
            self._record()["batches"][0]["files"], self._listed(_rows("a", 2), copied=found)
        )

    def test_t42_a_copy_of_some_rows_that_was_replayed_is_not_made_again(self) -> None:
        found = self._some_rows_left()
        self._record_fails_once()
        (copy,) = self._uncertain_files()
        self.assertEqual([entry["rows"] for entry in self._uncertain()], [found])
        # Someone checked the job, moved the copy to dead-letter and replayed it.
        folder = spool.dead_letter_dir(self.dest)
        spool.ensure_secure_dir(folder, root_boundary=self.dest)
        os.replace(copy, folder / copy.name)
        self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
        (replay,) = [path for path in self._pending() if path.name.startswith("replay-")]
        content = self._age(replay, 400).read_bytes()
        self.assertEqual(json.loads(content)["replayed_from"], copy.name)
        self._last_call()
        self.assertIsNone(self._manifest())
        # The row is on its way again: no second copy of it, and the replay is as it was.
        self.assertEqual(self._uncertain_files(), [])
        self.assertEqual(self._dead_letters(prefix=""), [])
        self.assertEqual(replay.read_bytes(), content)
        self.assertEqual(self._record_jobs(), [(_JOB0, "uncertain", ["a.json"])])
        self.assertEqual(
            self._record()["batches"][0]["files"], self._listed(_rows("a", 2), copied=found)
        )
        # The replay sends the row; the file the hook wrote it into does not.
        self.server.faults["job"].clear()
        self.server.reply_done = True
        self._until_quiet(force=True)
        self.assertEqual(self._upload_rows(), [["a-0", "a-1"], ["a-1", "n-0"]])
        self.assertEqual(self._uncertain_files(), [])
        self.assertEqual(self._pending_names(), [])

    def test_t42_a_copy_of_some_rows_is_listed_when_the_rows_are_gone_since(self) -> None:
        found = self._some_rows_left()
        self._record_fails_once()
        (copy,) = self._uncertain_files()
        kept = copy.read_bytes()
        # The hook took the other file away as well before the call goes on.
        os.unlink(self.dest / "x.json")
        self.assertEqual(self._last_call(), _DONE)
        self.assertIsNone(self._manifest())
        # The copy is found again, as it is, and the record says what it holds.
        self.assertEqual(self._record_jobs(), [(_JOB0, "uncertain", ["a.json"])])
        self.assertEqual(
            self._record()["batches"][0]["files"], self._listed(_rows("a", 2), copied=found)
        )
        self.assertEqual(self._uncertain_files(), [copy])
        self.assertEqual(copy.read_bytes(), kept)
        # The call that wrote the copy did not come as far as the record: this one
        # lists the batch, and counts the row.
        self.assertEqual(self._counters(), (1, 1, 0, 0))
        # So the row is not sent when the hook writes it once more.
        self._envelope("y.json", [_row("a-1"), _row("n-0")])
        self.server.faults["job"].clear()
        self.server.reply_done = True
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self._handled(), (1, 0))
        self.assertEqual(self._upload_rows(), [["a-0", "a-1"], ["n-0"]])

    def test_t42_a_copy_of_some_rows_is_written_over_when_more_of_them_are_found(self) -> None:
        found = self._some_rows_left()
        self._record_fails_once()
        self.assertEqual([entry["rows"] for entry in self._uncertain()], [found])
        # The hook writes the other row of the sealed file as well, into a third file.
        self._envelope("z.json", [_row("a-0")])
        self._last_call()
        self.assertIsNone(self._manifest())
        # The copy has both rows now, in the order of the sealed file.
        rows = _rows("a", 2)
        (copy,) = self._uncertain_files()
        self.assertEqual(copy.name, self._copy_name(rows))
        (entry,) = self._uncertain()
        self.assertEqual((entry["rows"], entry["rows_sha256"]), (rows, _rows_sha256(rows)))
        self.assertEqual(self._record()["batches"][0]["files"], self._listed(rows))
        self.assertEqual(self._counters(), (2, 1, 0, 0))
        # Both are taken out of the files the hook wrote them into.
        self.server.faults["job"].clear()
        self.server.reply_done = True
        self._until_quiet(force=True)
        self.assertEqual(self._upload_rows(), [["a-0", "a-1"], ["n-0"]])
        self.assertEqual(self._pending_names(), [])

    def test_t42_a_copy_of_some_rows_keeps_a_row_that_is_in_no_pending_file_now(self) -> None:
        found = self._some_rows_left()
        self._record_fails_once()
        (copy,) = self._uncertain_files()
        self.assertEqual([entry["rows"] for entry in self._uncertain()], [found])
        # The hook took x.json away, and wrote the other row of the sealed file.
        os.unlink(self.dest / "x.json")
        self._envelope("z.json", [_row("a-0")])
        self._last_call()
        self.assertIsNone(self._manifest())
        # The row the copy held is nowhere else: it stays in it, and the other joins it.
        rows = _rows("a", 2)
        self.assertEqual(self._uncertain_files(), [copy])
        (entry,) = self._uncertain()
        self.assertEqual((entry["rows"], entry["rows_sha256"]), (rows, _rows_sha256(rows)))
        self.assertEqual(self._record()["batches"][0]["files"], self._listed(rows))
        self.assertEqual(self._counters(), (2, 1, 0, 0))
        # No row of the batch is sent as a new row.
        self.server.faults["job"].clear()
        self.server.reply_done = True
        self._until_quiet(force=True)
        self.assertEqual(self._upload_rows(), [["a-0", "a-1"]])
        self.assertEqual(self._pending_names(), [])

    def _file_at_the_copy_name(
        self, rows: list[dict[str, Any]], held: Any, **changes: Any
    ) -> Path:
        """A file with the name of the copy of ``a.json`` (sealed with ``rows``), holding ``held``.

        It names the job of the batch, its project and its location, as the
        copy does: what it holds alone decides whether it is the copy.
        """
        folder = self.dest / _UNCERTAIN_DIR
        spool.ensure_secure_dir(folder, root_boundary=self.dest)
        fields = {"job_id": _JOB0, "job_project": _PROJECT, "location": "EU", **changes}
        spool.write_envelope_atomic(
            folder, self._envelope_dict(held, **fields), filename=self._copy_name(rows)
        )
        (copy,) = self._uncertain_files()
        return copy

    def test_t42_a_file_no_copy_can_be_is_not_taken_for_a_copy_of_some_rows(self) -> None:
        rows = _rows("a", 2)
        cases = {
            "no rows": [],
            "a row without an id": [_row("a-1"), _row("", content_parts=[{"text": "part"}])],
            "a row of no listed file": [_row("a-1"), _row("x-0")],
            "a row more often than the sealed file has it": [_row("a-1"), _row("a-1")],
        }
        for name, held in cases.items():
            with self.subTest(name):
                self._fresh()
                source = self._envelope("a.json", rows)
                self._until_the_last_call()
                os.unlink(source)
                # A file has the name of the copy and names its job, and holds what
                # no copy holds.
                copy = self._file_at_the_copy_name(rows, held)
                before = copy.read_bytes()
                self.assertEqual(self._last_call(), _DONE)
                # The rows of a.json are nowhere: they are listed, and none as in a copy.
                self.assertIsNone(self._manifest())
                self.assertEqual(self._record_jobs(), [(_JOB0, "uncertain", ["a.json"])])
                self.assertEqual(
                    self._record()["batches"][0]["files"], self._listed(rows, copied=[])
                )
                self.assertEqual(copy.read_bytes(), before)
                self.assertEqual(self._counters(), (0, 0, 0, 0))

    def test_t42_each_row_of_the_sealed_file_takes_one_row_of_the_pending_files(self) -> None:
        # Two rows of one event: they have the same id.
        first, second = (_row("d-0", span_id=digit * 16) for digit in "12")
        both = [first, second]
        cases = {
            # the sealed rows, the pending files afterwards, the rows of the copy
            "both rows, in one file": (both, {"x": both + [_row("n-0")]}, both),
            "one of the two rows": (both, {"x": [first, _row("n-0")]}, [first]),
            "one row in each of two files": (both, {"x": [second], "y": [first]}, [second, first]),
            "one sealed row, there twice": ([first], {"x": both}, [first]),
        }
        for name, (sealed, files, kept) in cases.items():
            with self.subTest(name):
                self._fresh()
                os.unlink(self._sealed_with_an_event_twice(sealed))
                for stem, rows in files.items():
                    self._envelope(f"{stem}.json", rows)
                self._last_call()
                self.assertIsNone(self._manifest())
                self.assertEqual([entry["rows"] for entry in self._uncertain()], [kept])
                self.assertEqual(self._record_jobs(), [(_JOB0, "uncertain", ["a.json"])])
                listed = self._listed(sealed, copied=kept if len(kept) < len(sealed) else None)
                self.assertEqual(self._record()["batches"][0]["files"], listed)
                self.assertEqual(self._counters(), (len(kept), 1, 0, 0))

    def test_t42_a_replay_of_some_rows_does_not_stand_for_the_copy_of_all_of_them(self) -> None:
        first, second = (_row("d-0", span_id=digit * 16) for digit in "12")
        cases = {
            # the sealed rows, the rows of the pending file that names their copy
            "one of two rows": (_rows("a", 2), [_row("a-1")]),
            "one of two rows of one event": ([first, second], [first]),
        }
        for name, (rows, replayed) in cases.items():
            with self.subTest(name):
                self._fresh()
                self._sealed_with_an_event_twice(rows)
                # A pending file names the copy as a replay of it would, with one row.
                self._envelope("replay-0.json", replayed, replayed_from=self._copy_name(rows))
                self._last_call()
                self.assertIsNone(self._manifest())
                # The copy is written all the same: the other row would be nowhere.
                self.assertEqual([entry["rows"] for entry in self._uncertain()], [rows])
                self.assertEqual(self._record_jobs(), [(_JOB0, "uncertain", ["a.json"])])
                self.assertEqual(self._pending_names(), ["replay-0.json"])

    def test_t42_a_replay_file_with_a_row_of_no_listed_file_does_not_stand_for_the_copy(
        self,
    ) -> None:
        cases = {
            "another row": [_row("x-0")],
            "the row and another one": [_row("a-0"), _row("x-0")],
            "the row, twice": [_row("a-0"), _row("a-0", span_id="2" * 16)],
        }
        for name, replayed in cases.items():
            with self.subTest(name):
                self._fresh()
                self._envelope("a.json", [_row("a-0")])
                self._until_the_last_call()
                copy_name = self._copy_name([_row("a-0")])
                self._envelope("replay-0.json", replayed, replayed_from=copy_name)
                self._last_call()
                self.assertIsNone(self._manifest())
                # Not a replay of the copy: the copy is written.
                self.assertEqual([path.name for path in self._uncertain_files()], [copy_name])
                self.assertEqual([entry["rows"] for entry in self._uncertain()], [[_row("a-0")]])
                self.assertEqual(self._pending_names(), ["replay-0.json"])

    def test_t42_an_uncertain_copy_put_back_under_its_old_name_is_sent(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self._until_the_last_call()
        self.assertEqual(self._last_call(), _DONE)
        (copy,) = self._uncertain_files()
        # Someone checked the job, and put the file back under the name it had.
        back = self.dest / "a.json"
        os.replace(copy, back)
        self.assertIn("quarantined_at", json.loads(self._age(back, 400).read_bytes()))
        self.server.faults["job"].clear()
        self.server.reply_done = True
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self._handled(), (0, 0))
        self.assertEqual((self.stats["rows_sent"], self.stats["files_drained"]), (1, 1))
        self.assertEqual(self._upload_rows(), [["a-0"], ["a-0"]])
        self.assertEqual(self._pending_names(), [])

    def test_t43_each_file_of_an_uncertain_batch_is_listed_whatever_is_left_of_it(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        b = self._envelope("b.json", _rows("b", 2))
        c = self._envelope("c.json", [_row("c-0")])
        self._until_the_last_call()
        # While the job was on its way the hook took two of the files away, and
        # wrote one row of the first of them into another file.
        os.unlink(b)
        os.unlink(c)
        self._envelope("x.json", [_row("b-1")])
        self._last_call()
        self.assertIsNone(self._manifest())
        # One file is copied whole, one has a row in a copy, and one has none.
        self.assertEqual(
            sorted([row["event_id"] for row in entry["rows"]] for entry in self._uncertain()),
            [["a-0"], ["b-1"]],
        )
        self.assertEqual(self._record()["batches"][0]["files"], [
            *self._listed([_row("a-0")]),
            *self._listed(_rows("b", 2), copied=[_row("b-1")], name="b.json"),
            *self._listed([_row("c-0")], copied=[], name="c.json"),
        ])
        self.assertEqual(self._counters(), (2, 2, 0, 0))
        self.assertEqual(self._pending_names(), ["x.json"])

    def _one_row_in_no_copy(self) -> Path:
        """An uncertain batch of ``a-0`` and ``a-1`` is over, and ``a-1`` alone is in a copy.

        The record lists both rows, and no pending file is left. Returns the copy.
        """
        self._some_rows_left()
        self._last_call()
        self.assertIsNone(self._manifest())
        self.server.faults["job"].clear()
        self.server.reply_done = True
        self.clock.advance(50)
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self._upload_rows(), [["a-0", "a-1"], ["n-0"]])
        self.assertEqual(self._pending_names(), [])
        self.assertEqual(
            self._record()["batches"][0]["files"],
            self._listed(_rows("a", 2), copied=[_row("a-1")]),
        )
        (copy,) = self._uncertain_files()
        self.assertEqual([entry["rows"] for entry in self._uncertain()], [[_row("a-1")]])
        self.clock.advance(50)
        return copy

    def test_t43_such_a_row_joins_the_copy_while_the_transport_is_off(self) -> None:
        copy = self._one_row_in_no_copy()
        requests = len(self.server.requests)
        y = self._envelope("y.json", [_row("a-0"), _row("m-0")])
        # insertAll would send the row as a new one: it leaves the file before that.
        self.assertEqual(
            self._run(enabled=False), BatchPass((y,), frozenset(), None, False, True)
        )
        self.assertEqual(self._rows_of("y.json"), ["m-0"])
        self.assertEqual(self._handled(), (0, 0))
        self.assertEqual(self._counters(), (1, 0, 0, 0))
        self.assertEqual(self._uncertain_files(), [copy])
        self.assertEqual([entry["rows"] for entry in self._uncertain()], [_rows("a", 2)])
        self.assertEqual(len(self.server.requests), requests)

    def test_t43_a_file_that_is_sent_on_purpose_sends_such_a_row(self) -> None:
        cases = {
            "a replay": lambda copy: {"replayed_from": copy.name},
            "a file put back by hand": lambda copy: {"quarantined_at": 5.0, "job_id": _JOB0},
        }
        for name, make_extra in cases.items():
            with self.subTest(name):
                self._fresh()
                copy = self._one_row_in_no_copy()
                kept = copy.read_bytes()
                self._envelope("y.json", _rows("a", 2), **make_extra(copy))
                # Someone checked the job and sends the rows: both go, and the copy stays.
                self.assertEqual(self._run(force=True), _DONE)
                self.assertEqual(self._upload_rows()[2:], [["a-0", "a-1"]])
                self.assertEqual(self._handled(), (0, 0))
                self.assertEqual(self._counters(), (0, 0, 0, 0))
                self.assertEqual(copy.read_bytes(), kept)

    @staticmethod
    def _kept_sha256(rows: list[dict[str, Any]]) -> str:
        """The digest a copy has for ``rows``, of which some are rows no load job carries.

        Such a row has no NDJSON line: its JSON text with sorted keys, after
        a NUL, stands for it. Spelled out here, as the lines above.
        """
        digest = hashlib.sha256()
        for row in rows:
            if row["content_parts"]:
                text = json.dumps(row, sort_keys=True, separators=(",", ":"))
                digest.update(b"\0" + text.encode("ascii") + b"\n")
            else:
                digest.update(batch_exporter.ndjson_line(row))
        return digest.hexdigest()

    def test_t45_such_a_row_that_no_load_job_carries_joins_the_copy_as_well(self) -> None:
        late = _row("a-0", content_parts=[{"text": "part"}])
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                self._fresh()
                copy = self._one_row_in_no_copy()
                requests = len(self.server.requests)
                self._envelope("y.json", [late])
                # insertAll would send the row, and the job may have loaded it: it goes
                # to the copy in the form it has now, and no file is left to send.
                self.assertEqual(self._run(enabled=enabled, force=True), _DONE)
                self.assertEqual(self._pending_names(), [])
                self.assertEqual((self._handled(), self._counters()), ((0, 1), (1, 0, 0, 0)))
                # In the order of the sealed file, with the digest of what is kept.
                self.assertEqual(self._uncertain_files(), [copy])
                (entry,) = self._uncertain()
                kept = [late, _row("a-1")]
                self.assertEqual(
                    (entry["rows"], entry["rows_sha256"], entry["job_id"]),
                    (kept, self._kept_sha256(kept), _JOB0),
                )
                self.assertEqual(
                    self._record()["batches"][0]["files"], self._listed(_rows("a", 2))
                )
                self.assertEqual(len(self.server.requests), requests)
                # The same row, written once more, is taken out, and the copy stays.
                content = copy.read_bytes()
                self._envelope("z.json", [late])
                self.assertEqual(self._run(enabled=enabled, force=True), _DONE)
                self.assertEqual((self._handled(), self._counters()), ((1, 1), (0, 0, 0, 0)))
                self.assertEqual(copy.read_bytes(), content)

    def test_t43_a_call_stopped_after_the_copy_was_written_writes_it_once(self) -> None:
        cases = {
            # the rows of the pending file, and the write the call is stopped before
            "other rows are left in the file": ([_row("a-0"), _row("m-0")], "_rewrite_pending"),
            "no row is left in the file": ([_row("a-0")], "_move_aside"),
        }
        for name, (rows, write) in cases.items():
            with self.subTest(name):
                self._fresh()
                copy = self._one_row_in_no_copy()
                y = self._envelope("y.json", rows)
                before = y.read_bytes()
                tap = _IoTap(self)
                tap.arm(write, 1, "before")
                with self.assertRaises(_Crash):
                    self._run(force=True)
                # The copy has the row and the record lists it as copied, and the
                # pending file has it still.
                self.assertEqual(
                    dict(tap.calls), {"_write_uncertain": 1, "_save_completed": 1, write: 1}
                )
                self.assertEqual(
                    self._record()["batches"][0]["files"], self._listed(_rows("a", 2))
                )
                self.assertEqual([entry["rows"] for entry in self._uncertain()], [_rows("a", 2)])
                self.assertEqual(y.read_bytes(), before)
                kept = copy.read_bytes()
                tap.count_only()
                self.clock.advance(50)
                self.assertEqual(self._run(force=True), _DONE)
                # The next call finds the row listed as copied: it is taken out, and
                # the copy is not written again. (A new row makes a batch of its own.)
                left = len(rows) - 1
                self.assertEqual(tap.calls["_write_uncertain"], 0)
                self.assertEqual(tap.calls["_save_completed"], 1 if left else 0)
                self.assertEqual(copy.read_bytes(), kept)
                self.assertEqual(self._handled(), (1, 0 if left else 1))
                self.assertEqual(self._counters(), (0, 0, 0, 0))
                self.assertEqual(self._upload_rows()[2:], [["m-0"]] if left else [])
                self.assertEqual(self._pending_names(), [])

    def test_t43_a_file_the_hook_wrote_again_meanwhile_is_read_again_by_the_next_call(
        self,
    ) -> None:
        copy = self._one_row_in_no_copy()
        self._envelope("y.json", [_row("a-0"), _row("m-0")])
        real = batch_exporter._rewrite_pending

        def rewrite(dest_dir: Path, filename: str, envelope: Any, seen: bytes) -> Any:
            # The hook writes the file again, with one row more, just before.
            self._envelope("y.json", [_row("a-0"), _row("m-0"), _row("m-1")])
            return real(dest_dir, filename, envelope, seen)

        with mock.patch.object(batch_exporter, "_rewrite_pending", rewrite):
            result = self._run(force=True)
        # The row is in the copy, and the file is as the hook left it: the call did
        # work, and is to be made again now.
        self.assertEqual([entry["rows"] for entry in self._uncertain()], [_rows("a", 2)])
        self.assertEqual(self._rows_of("y.json"), ["a-0", "m-0", "m-1"])
        self.assertEqual(
            (result.wake_at, result.waiting, result.did_work), (self.clock.mono, True, True)
        )
        self.assertEqual((self._handled(), self._counters()), ((0, 0), (1, 0, 0, 0)))
        self.assertEqual(len(self._uploads()), 2)
        # The next call finds the row in the copy, and sends the others.
        kept = copy.read_bytes()
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(copy.read_bytes(), kept)
        self.assertEqual((self._handled(), self._counters()), ((1, 0), (0, 0, 0, 0)))
        self.assertEqual(self._upload_rows()[2:], [["m-0", "m-1"]])
        self.assertEqual(self._pending_names(), [])

    def test_t43_a_copy_that_cannot_be_read_now_holds_every_file(self) -> None:
        copy = self._one_row_in_no_copy()
        y = self._envelope("y.json", [_row("a-0"), _row("m-0")])
        before = y.read_bytes()
        switch = self._unreadable(copy.name)
        switch["on"] = True
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                result = _run_without_oserror(self, enabled=enabled, force=True)
                # The copy may hold the row or not: until it is read, nothing is sent.
                self.assertEqual((result.delegate, result.held), ((), frozenset({"y.json"})))
                note = self.stats["last_error"] or ""
                self.assertTrue(note.startswith("load_job_io_error: "), note)
                self.assertEqual(y.read_bytes(), before)
                self.assertEqual(len(self._uploads()), 2)
                self.clock.advance(700)
        switch["on"] = False
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self._upload_rows()[2:], [["m-0"]])
        self.assertEqual([entry["rows"] for entry in self._uncertain()], [_rows("a", 2)])

    def test_t43_such_a_row_gets_a_new_copy_when_the_first_one_was_replayed(self) -> None:
        copy = self._one_row_in_no_copy()
        # Someone checked the job, moved the copy to dead-letter and replayed it.
        folder = spool.dead_letter_dir(self.dest)
        spool.ensure_secure_dir(folder, root_boundary=self.dest)
        os.replace(copy, folder / copy.name)
        self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
        (replay,) = self._pending()
        self._age(replay, 400)
        self._envelope("y.json", [_row("a-0")])
        self.assertEqual(self._run(force=True), _DONE)
        # The replay does not hold the row: it gets a copy, under the name of the first.
        self.assertEqual(self._uncertain_files(), [copy])
        (entry,) = self._uncertain()
        self.assertEqual(
            (entry["rows"], entry["rows_sha256"], entry["job_id"]),
            ([_row("a-0")], _rows_sha256([_row("a-0")]), _JOB0),
        )
        self.assertEqual(self._counters(), (1, 0, 0, 0))
        # The replay itself is sent, and nothing else.
        self.assertEqual(self._upload_rows()[2:], [["a-1"]])
        self.assertEqual(self._pending_names(), [])

    def test_t43_rows_that_turn_up_in_two_files_fill_one_copy_in_the_sealed_order(self) -> None:
        rows = _rows("a", 3)
        source = self._envelope("a.json", rows)
        self._until_the_last_call()
        os.unlink(source)
        self.assertEqual(self._last_call(), _DONE)
        self.assertEqual(self._record_jobs(), [(_JOB0, "uncertain", ["a.json"])])
        self.assertEqual(self._record()["batches"][0]["files"], self._listed(rows, copied=[]))
        # The last row comes back first, and twice in its file; then the first row.
        self._envelope("x.json", [_row("a-2"), _row("a-2", span_id="2" * 16)])
        self._envelope("y.json", [_row("a-0")])
        self.server.faults["job"].clear()
        self.server.reply_done = True
        self.clock.advance(50)
        self.assertEqual(self._run(force=True), _DONE)
        found = [_row("a-0"), _row("a-2")]
        other, entry = sorted(self._uncertain(), key=lambda copy: len(copy["rows"]))
        self.assertEqual((entry["rows"], entry["rows_sha256"]), (found, _rows_sha256(found)))
        # One sealed row takes one row: the second row of a-2 is no row of the batch.
        # Its content is nowhere else, so it waits in a file of its own.
        self.assertEqual(other["rows"], [_row("a-2", span_id="2" * 16)])
        self.assertEqual(self._counters(), (3, 0, 0, 0))
        self.assertEqual(self._handled(), (0, 2))
        self.assertEqual(self._upload_ids(), [_JOB0])
        self.assertEqual(self._pending_names(), [])

    def test_t43_rows_of_two_sealed_files_in_one_file_go_to_the_copy_of_each(self) -> None:
        a = self._envelope("a.json", [_row("a-0")])
        b = self._envelope("b.json", [_row("b-0")])
        self._until_the_last_call()
        os.unlink(a)
        os.unlink(b)
        self.assertEqual(self._last_call(), _DONE)
        self.assertEqual(self._uncertain_files(), [])
        # Both rows come back in one file, with a new row between them.
        self._envelope("y.json", [_row("b-0"), _row("n-0"), _row("a-0")])
        self.server.faults["job"].clear()
        self.server.reply_done = True
        self.clock.advance(50)
        self.assertEqual(self._run(force=True), _DONE)
        # Each one is in the copy of the file it was sealed in, and the new row is sent.
        self.assertEqual(
            {
                entry["source_file"]: (entry["rows"], entry["rows_sha256"])
                for entry in self._uncertain()
            },
            {
                "a.json": ([_row("a-0")], _rows_sha256([_row("a-0")])),
                "b.json": ([_row("b-0")], _rows_sha256([_row("b-0")])),
            },
        )
        self.assertEqual(len(self._uncertain_files()), 2)
        self.assertEqual(self._counters(), (2, 0, 0, 0))
        self.assertEqual(self._handled(), (0, 0))
        self.assertEqual(self._upload_rows(), [["a-0", "b-0"], ["n-0"]])
        self.assertEqual(self._pending_names(), [])

    def test_t43_a_file_whose_rows_are_not_all_in_a_copy_is_not_removed(self) -> None:
        found = self._some_rows_left()
        real = batch_exporter._save_completed

        def save(dest_dir: Path, record: Any) -> None:
            real(dest_dir, record)
            # The hook writes the sealed file again, right after the batch is listed.
            self._envelope("a.json", _rows("a", 2))

        with mock.patch.object(batch_exporter, "_save_completed", save):
            self._last_call()
        self.assertIsNone(self._manifest())
        # The copy holds one of its two rows: the file stays, and is not counted.
        self.assertEqual(self._pending_names(), ["a.json", "x.json"])
        self.assertEqual([entry["rows"] for entry in self._uncertain()], [found])
        self.assertEqual(self._counters(), (1, 1, 0, 0))
        # The next call puts the other row into the copy, and sends the new row alone.
        self.server.faults["job"].clear()
        self.server.reply_done = True
        self.clock.advance(50)
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual([entry["rows"] for entry in self._uncertain()], [_rows("a", 2)])
        self.assertEqual(self._upload_rows(), [["a-0", "a-1"], ["n-0"]])
        self.assertEqual(self._pending_names(), [])

    def _replay_that_ends_uncertain(self, row: dict[str, Any]) -> Path:
        """The one dead-letter file is replayed, and the batch of the replay ends uncertain.

        The replay file was taken away while its job was on its way, so the
        record lists its row in no copy. Returns the path the file had.
        """
        self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
        (replay,) = self._pending()
        self._age(replay, 400)
        self._until_the_last_call()
        os.unlink(replay)
        self.assertEqual(self._last_call(), _DONE)
        self.assertEqual(self._uncertain_files(), [])
        self.assertEqual(self._record_jobs()[1:], [(_seal_job(2), "uncertain", [replay.name])])
        self.assertEqual(
            self._record()["batches"][1]["files"],
            self._listed([row], copied=[], name=replay.name),
        )
        self.server.faults["job"].clear()
        self.server.reply_done = True
        self.clock.advance(50)
        return replay

    def _assert_the_row_follows(self, replay: Path, name: str, row: dict[str, Any]) -> None:
        """The hook writes ``row`` again, as the file ``name``: it joins the copy of ``replay``."""
        uploads = len(self._uploads())
        self._envelope(name, [row])
        self.assertEqual(self._run(force=True), _DONE)
        # The job of the replay may have loaded the row. It is not taken for a row
        # that waits in the copy of the older batch, and no new job gets it.
        self.assertEqual(
            [
                (entry["rows"], entry["job_id"], entry["source_file"])
                for entry in self._uncertain()
            ],
            [([row], _seal_job(2), replay.name)],
        )
        self.assertEqual((self._handled(), self._counters()), ((0, 1), (1, 0, 0, 0)))
        self.assertEqual(self._pending_names(), [])
        self.assertEqual(len(self._uploads()), uploads)

    def test_t44_a_row_of_a_failed_batch_follows_the_replay_that_ended_uncertain(self) -> None:
        row = _row("a-0")
        for name in ("x.json", "a.json"):  # another file, and the first file as it was sealed
            with self.subTest(late=name):
                self._fresh()
                self._envelope("a.json", [row])
                # The first job fails: the row goes to dead-letter, and is replayed.
                self.server.next_job_errors = [_ACCESS_DENIED]
                self.assertEqual(self._run(), _DONE)
                self.assertEqual(self._record_jobs(), [(_JOB0, "dead_letter", ["a.json"])])
                replay = self._replay_that_ends_uncertain(row)
                self._assert_the_row_follows(replay, name, row)

    def test_t44_a_row_of_an_uncertain_copy_follows_the_replay_that_ended_uncertain(self) -> None:
        row = _row("a-0")
        for name in ("x.json", "a.json"):
            with self.subTest(late=name):
                self._fresh()
                self._envelope("a.json", [row])
                self._until_the_last_call()
                self.assertEqual(self._last_call(), _DONE)
                self.assertEqual(self._record()["batches"][0]["files"], self._listed([row]))
                (copy,) = self._uncertain_files()
                # Someone checked the job, moved the copy to dead-letter and replayed it.
                folder = spool.dead_letter_dir(self.dest)
                spool.ensure_secure_dir(folder, root_boundary=self.dest)
                os.replace(copy, folder / copy.name)
                replay = self._replay_that_ends_uncertain(row)
                self._assert_the_row_follows(replay, name, row)

    def test_t44_a_file_whose_row_a_later_batch_set_aside_is_removed_at_once(self) -> None:
        row = _row("a-0")
        # An uncertain batch lists the row in no copy. A later batch failed with
        # the same file, put back by hand, and its dead-letter copy holds the row.
        older = {
            "job_id": _JOB0, "outcome": "uncertain", "completed_at": self.clock.wall - 90,
            "job_project": _PROJECT, "location": "EU",
            "files": self._listed([row], copied=[]),
        }
        newer = {
            "job_id": _seal_job(2), "outcome": "dead_letter",
            "completed_at": self.clock.wall - 50, "files": self._listed([row]),
        }
        spool.write_envelope_atomic(
            self.dest, {"version": 2, "batches": [older, newer]}, filename=_COMPLETED
        )
        # The hook writes the file again. It is not due yet, and it is removed all
        # the same: the last batch that lists the row has it in a copy.
        self._envelope("a.json", [row], age=5)
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._pending_names(), [])
        self.assertEqual((self._handled(), self._counters()), ((1, 1), (0, 0, 0, 0)))
        self.assertEqual(self._uncertain_files(), [])
        self.assertEqual(self.server.requests, [])

    def test_t44_a_file_with_one_row_in_no_copy_is_not_removed_whole(self) -> None:
        rows = _rows("a", 2)
        # A batch failed with a.json, and its rows were replayed. The batch of the
        # replay ended uncertain: the record lists the second row as in its copy,
        # and the first as in no copy. (No copy is there in this test: the record
        # alone says what is done with a.json.)
        older = {
            "job_id": _JOB0, "outcome": "dead_letter", "completed_at": self.clock.wall - 90,
            "files": self._listed(rows),
        }
        newer = {
            "job_id": _seal_job(2), "outcome": "uncertain",
            "completed_at": self.clock.wall - 50, "job_project": _PROJECT, "location": "EU",
            "files": self._listed(rows, copied=rows[1:], name="replay-0.json"),
        }
        spool.write_envelope_atomic(
            self.dest, {"version": 2, "batches": [older, newer]}, filename=_COMPLETED
        )
        # The hook writes a.json again, as it was sealed. The first row goes to the
        # copy of the replay; the second is listed as in a copy, and is taken out.
        self._envelope("a.json", rows)
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(
            [
                (entry["rows"], entry["job_id"], entry["source_file"])
                for entry in self._uncertain()
            ],
            [(rows[:1], _seal_job(2), "replay-0.json")],
        )
        self.assertEqual((self._handled(), self._counters()), ((1, 1), (1, 0, 0, 0)))
        self.assertEqual(self._pending_names(), [])
        self.assertEqual(self._uploads(), [])

    def test_t44_another_row_of_an_event_joins_the_copy_that_holds_one_row_of_it(self) -> None:
        # Two rows of one event, as an earlier version sealed them: they have one id.
        first, second = (_row("d-0", span_id=digit * 16) for digit in "12")
        os.unlink(self._sealed_with_an_event_twice([first, second]))
        self._envelope("x.json", [first])
        self._last_call()
        self.assertIsNone(self._manifest())
        # The copy has the one row that was found; the record lists the id twice,
        # and once as in the copy.
        self.assertEqual([entry["rows"] for entry in self._uncertain()], [[first]])
        self.assertEqual(
            self._record()["batches"][0]["files"],
            self._listed([first, second], copied=[first]),
        )
        (copy,) = self._uncertain_files()
        kept = copy.read_bytes()
        self.assertEqual(self._pending_names(), ["x.json"])
        self.server.faults["job"].clear()
        self.server.reply_done = True
        self.clock.advance(50)
        # The row in x.json is the one the copy holds: it is taken out, and the
        # copy does not get it a second time.
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual((self._handled(), self._counters()), ((1, 1), (0, 0, 0, 0)))
        self.assertEqual(copy.read_bytes(), kept)
        # The other row of the event turns up, with a new row. The job may have
        # loaded it as well: it joins the copy, and no new job gets it.
        self._envelope("z.json", [second, _row("n-0")])
        self.clock.advance(50)
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual([entry["rows"] for entry in self._uncertain()], [[first, second]])
        self.assertEqual((self._handled(), self._counters()), ((0, 0), (1, 0, 0, 0)))
        self.assertEqual(self._upload_rows()[1:], [["n-0"]])
        self.assertEqual(self._pending_names(), [])

    def test_t44_a_row_that_comes_twice_takes_one_place_in_the_copy(self) -> None:
        first, second = (_row("d-0", span_id=digit * 16) for digit in "12")
        cases = {
            "twice in one file": {"x": [first, first]},
            "in each of two files": {"x": [first], "y": [first]},
        }
        for name, files in cases.items():
            with self.subTest(name):
                self._fresh()
                os.unlink(self._sealed_with_an_event_twice([first, second]))
                self.assertEqual(self._last_call(), _DONE)
                self.assertEqual(
                    self._record()["batches"][0]["files"],
                    self._listed([first, second], copied=[]),
                )
                # The hook writes one of the two rows of the event, twice.
                for stem, rows in files.items():
                    self._envelope(f"{stem}.json", rows)
                self.server.faults["job"].clear()
                self.server.reply_done = True
                self.clock.advance(50)
                self.assertEqual(self._run(force=True), _DONE)
                # It is one row of the batch: the place of the other row stays free.
                self.assertEqual([entry["rows"] for entry in self._uncertain()], [[first]])
                self.assertEqual(
                    (self._handled(), self._counters()), ((1, len(files)), (1, 0, 0, 0))
                )
                self.assertEqual(self._pending_names(), [])
                # So the other row has its place when it turns up.
                self._envelope("z.json", [second])
                self.clock.advance(50)
                self.assertEqual(self._run(force=True), _DONE)
                self.assertEqual(
                    [entry["rows"] for entry in self._uncertain()], [[first, second]]
                )
                self.assertEqual((self._handled(), self._counters()), ((0, 1), (1, 0, 0, 0)))
                self.assertEqual(len(self._uploads()), 1)

    def test_t44_a_file_that_names_another_job_is_not_the_copy_of_the_batch(self) -> None:
        row = _row("a-0")
        source = self._envelope("a.json", [row])
        self._until_the_last_call()
        os.unlink(source)
        # A file has the name of the copy and the sealed rows, and names another job
        # of the same project and location.
        manifest = self._manifest()
        folder = self.dest / _UNCERTAIN_DIR
        spool.ensure_secure_dir(folder, root_boundary=self.dest)
        spool.write_envelope_atomic(
            folder,
            self._envelope_dict(
                [row], job_id=_seal_job(7), job_project=manifest["job_project"],
                location=manifest["location"], source_file="a.json",
            ),
            filename=self._copy_name([row]),
        )
        (copy,) = self._uncertain_files()
        before = copy.read_bytes()
        self.assertEqual(self._last_call(), _DONE)
        # It says to check that other job: the row of a.json is listed as in no copy.
        self.assertIsNone(self._manifest())
        self.assertEqual(self._record_jobs(), [(_JOB0, "uncertain", ["a.json"])])
        self.assertEqual(self._record()["batches"][0]["files"], self._listed([row], copied=[]))
        self.assertEqual(copy.read_bytes(), before)
        self.assertEqual(self._counters(), (0, 0, 0, 0))
        # When the row turns up, the copy of the batch is written over that file.
        self._envelope("x.json", [row])
        self.server.faults["job"].clear()
        self.server.reply_done = True
        self.clock.advance(50)
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(
            [(entry["rows"], entry["job_id"]) for entry in self._uncertain()], [([row], _JOB0)]
        )
        self.assertEqual(self._uncertain_files(), [copy])
        self.assertEqual((self._handled(), self._counters()), ((0, 1), (1, 0, 0, 0)))
        self.assertEqual(self._upload_ids(), [_JOB0])

    # -- T45 -------------------------------------------------------------------

    def _to_dead_letter(self, copy: Path) -> Path:
        """What someone does who checked the job: the copy waits in dead-letter for a replay."""
        folder = spool.dead_letter_dir(self.dest)
        spool.ensure_secure_dir(folder, root_boundary=self.dest)
        os.replace(copy, folder / copy.name)
        return folder / copy.name

    def _jobs_answer_again(self) -> None:
        self.server.faults["job"].clear()
        self.server.reply_done = True
        self.clock.advance(50)

    def _held_with_an_io_error(self, result: Any, names: set[str]) -> None:
        self.assertEqual((result.delegate, result.held), ((), frozenset(names)))
        note = self.stats["last_error"] or ""
        self.assertTrue(note.startswith("load_job_io_error: "), note)

    def test_t45_a_file_with_no_rows_at_the_copy_name_is_not_the_copy(self) -> None:
        rows = _rows("a", 2)
        source = self._envelope("a.json", rows)
        self._until_the_last_call()
        os.unlink(source)
        self._envelope("x.json", [_row("a-1")], attempts=3)
        # A file has the name of the copy and names its job, and holds no row.
        other = dict(_DESTINATION, table="other_events")
        copy = self._file_at_the_copy_name(rows, [], attempts=7, destination=other)
        self._last_call()
        self.assertIsNone(self._manifest())
        # It is written over. The copy is made from the file the row was found in,
        # and has nothing of the file that was there.
        self.assertEqual(self._uncertain_files(), [copy])
        (entry,) = self._uncertain()
        self.assertEqual(
            (entry["rows"], entry["attempts"], entry["destination"]),
            ([_row("a-1")], 3, dict(_DESTINATION)),
        )
        self.assertEqual(
            self._record()["batches"][0]["files"], self._listed(rows, copied=[_row("a-1")])
        )
        self.assertEqual(self._counters(), (1, 1, 0, 0))

    def test_t45_a_copy_can_hold_a_row_no_load_job_carries(self) -> None:
        rows = _rows("a", 2)
        source = self._envelope("a.json", rows)
        self._until_the_last_call()
        os.unlink(source)
        # An earlier call put both rows into the copy, one in the form it came back in.
        held = [_row("a-0", content_parts=[{"text": "part"}]), _row("a-1")]
        copy = self._file_at_the_copy_name(rows, held)
        before = copy.read_bytes()
        self.assertEqual(self._last_call(), _DONE)
        # It is the copy of the file: both rows are listed as in it, and it stays.
        self.assertEqual(self._record()["batches"][0]["files"], self._listed(rows))
        self.assertEqual(copy.read_bytes(), before)
        self.assertEqual(self._counters(), (2, 1, 0, 0))

    def test_t45_a_row_no_load_job_carries_is_set_aside_with_its_batch(self) -> None:
        source = self._envelope("a.json", [_row("a-0")])
        self._until_the_last_call()
        os.unlink(source)
        # The hook wrote the row again while the job was on its way, in a form that
        # no load job carries. The job may have loaded it as it was sealed.
        late = _row("a-0", content_parts=[{"text": "part"}])
        self._envelope("x.json", [late])
        self.assertEqual(self._last_call(), self._due_now())
        self.assertIsNone(self._manifest())
        (entry,) = self._uncertain()
        self.assertEqual(
            (entry["rows"], entry["rows_sha256"], entry["source_file"]),
            ([late], self._kept_sha256([late]), "a.json"),
        )
        self.assertEqual(self._record()["batches"][0]["files"], self._listed([_row("a-0")]))
        self.assertEqual(self._counters(), (1, 1, 0, 0))
        # It is in the copy: insertAll does not get the file, and no new job the row.
        self._jobs_answer_again()
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                self._envelope("x.json", [late])
                self.assertEqual(self._run(enabled=enabled, force=True), _DONE)
                self.assertEqual((self._handled(), self._counters()), ((1, 1), (0, 0, 0, 0)))
                self.assertEqual(self._pending_names(), [])
        self.assertEqual(len(self._uploads()), 1)

    def test_t45_a_file_sent_on_purpose_keeps_a_row_no_load_job_carries(self) -> None:
        copy = self._one_row_in_no_copy()
        kept = copy.read_bytes()
        late = _row("a-0", content_parts=[{"text": "part"}])
        y = self._envelope("y.json", [late], replayed_from=copy.name)
        before = y.read_bytes()
        # Someone checked the job and sends the row: insertAll takes the file as it is.
        self.assertEqual(
            self._run(force=True), BatchPass((y,), frozenset(), None, False, False)
        )
        self.assertEqual(y.read_bytes(), before)
        self.assertEqual(copy.read_bytes(), kept)
        self.assertEqual((self._handled(), self._counters()), ((0, 0), (0, 0, 0, 0)))

    def test_t45_rows_join_a_copy_in_the_form_they_come_back_in_one_after_the_other(self) -> None:
        rows = _rows("a", 3)
        source = self._envelope("a.json", rows)
        self._until_the_last_call()
        os.unlink(source)
        self._envelope("x.json", [_row("a-1")])
        self._last_call()
        self.assertEqual([entry["rows"] for entry in self._uncertain()], [[_row("a-1")]])
        self._jobs_answer_again()
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self._pending_names(), [])
        # The first row comes back in a form no load job carries, and then the last.
        late = _row("a-0", content_parts=[{"text": "part"}])
        wanted = [[late, _row("a-1")], [late, _row("a-1"), _row("a-2")]]
        listed = [self._listed(rows, copied=rows[:2]), self._listed(rows)]
        for row, kept, files in zip((late, _row("a-2")), wanted, listed):
            self._envelope("y.json", [row])
            self.assertEqual(self._run(enabled=False), _DONE)
            (entry,) = self._uncertain()
            self.assertEqual(
                (entry["rows"], entry["rows_sha256"]), (kept, self._kept_sha256(kept))
            )
            self.assertEqual(self._record()["batches"][0]["files"], files)
            self.assertEqual((self._handled(), self._counters()), ((0, 1), (1, 0, 0, 0)))
        self.assertEqual(len(self._uploads()), 1)

    def test_t45_a_replay_can_hold_a_row_no_load_job_carries(self) -> None:
        row = _row("a-0")
        late = _row("a-0", content_parts=[{"text": "part"}])
        # The record lists the row in no copy. A copy was made of it all the same,
        # in the form it had come back in, and someone replayed that copy.
        batch = {
            "job_id": _JOB0, "outcome": "uncertain", "completed_at": self.clock.wall - 90,
            "job_project": _PROJECT, "location": "EU", "files": self._listed([row], copied=[]),
        }
        spool.write_envelope_atomic(
            self.dest, {"version": 2, "batches": [batch]}, filename=_COMPLETED
        )
        replay = self._envelope("replay-0.json", [late], replayed_from=self._copy_name([row]))
        self._envelope("y.json", [late])
        # The row is on its way again: the one the hook wrote goes into no copy.
        self.assertEqual(
            self._run(enabled=False), BatchPass((replay,), frozenset(), None, False, True)
        )
        self.assertEqual(self._uncertain_files(), [])
        self.assertEqual(self._record()["batches"][0]["files"], self._listed([row]))
        self.assertEqual((self._handled(), self._counters()), ((0, 1), (1, 0, 0, 0)))
        self.assertEqual(self._pending_names(), ["replay-0.json"])

    def _crash_before_the_manifest_is_dropped(self) -> Path:
        """One file; the last call dies after it removed the source, the manifest still on disk."""
        self._envelope("a.json", [_row("a-0")])
        self._until_the_last_call()
        crash = _Crash("power cut")
        with mock.patch.object(batch_exporter, "_drop_manifest", side_effect=crash):
            with self.assertRaises(_Crash):
                self._last_call()
        self.assertEqual(self._manifest()["state"], "uncertain")
        self.assertEqual(self._pending_names(), [])
        self.assertEqual(self._counters(), (1, 1, 0, 0))
        (copy,) = self._uncertain_files()
        return copy

    def test_t45_a_copy_put_back_under_the_name_of_its_rows_is_not_removed(self) -> None:
        copy = self._crash_before_the_manifest_is_dropped()
        # Someone checked the job, and put the copy back by hand under the name its
        # rows had, before this destination was drained again.
        os.replace(copy, self.dest / "a.json")
        back = self._age(self.dest / "a.json", 400)
        before = back.read_bytes()
        self.assertIn("quarantined_at", json.loads(before))
        self.clock.advance(700)
        # The call goes on with the batch, which lists that name. The rows are in
        # this file and nowhere else: it stays, and the batch is over.
        self.assertEqual(self._last_call(), self._due_now())
        self.assertIsNone(self._manifest())
        self.assertEqual(back.read_bytes(), before)
        self.assertEqual(self._uncertain_files(), [])
        self.assertEqual(self._counters(), (0, 0, 0, 0))
        # It is sent, as someone meant it to be.
        self._jobs_answer_again()
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self._upload_rows(), [["a-0"], ["a-0"]])
        self.assertEqual(self._pending_names(), [])

    def test_t45_a_dry_run_file_under_a_sealed_name_is_not_removed(self) -> None:
        row = _row("a-0")
        real = batch_exporter._save_completed

        def save(dest_dir: Path, record: Any) -> None:
            real(dest_dir, record)
            # Written right after the batch is listed: the same rows, for a dry run.
            self._envelope("a.json", [row], dry_run=True)

        for outcome in ("loaded", "uncertain"):
            with self.subTest(outcome):
                self._fresh()
                self._envelope("a.json", [row])
                with mock.patch.object(batch_exporter, "_save_completed", save):
                    if outcome == "loaded":
                        self.server.reply_done = True
                        self._run()
                    else:
                        self._until_the_last_call()
                        self._last_call()
                self.assertIsNone(self._manifest())
                self.assertEqual(self._record_jobs(), [(_JOB0, outcome, ["a.json"])])
                # No batch seals such a file: it is the caller's, and stays.
                self.assertEqual(self._pending_names(), ["a.json"])
                self.assertIs(json.loads((self.dest / "a.json").read_bytes())["dry_run"], True)

    def test_t45_a_dry_run_file_under_a_sealed_name_is_not_set_aside(self) -> None:
        row = _row("a-0")
        self._envelope("a.json", [row])
        self._until_the_last_call()
        # Written while the job was on its way: the same rows, for a dry run.
        again = self._envelope("a.json", [row], dry_run=True)
        before = again.read_bytes()
        self._last_call()
        self.assertIsNone(self._manifest())
        # It is not the sealed file: no copy is made of it, and it stays.
        self.assertEqual(self._uncertain_files(), [])
        self.assertEqual(self._record()["batches"][0]["files"], self._listed([row], copied=[]))
        self.assertEqual(again.read_bytes(), before)
        self.assertEqual(self._counters(), (0, 0, 0, 0))

    def test_t45_rows_for_another_table_under_a_sealed_name_are_not_set_aside(self) -> None:
        row = _row("a-0")
        self._envelope("a.json", [row])
        self._until_the_last_call()
        # Written while the job was on its way: the same rows, for another table.
        other = dict(_DESTINATION, table="other_events")
        again = self._envelope("a.json", [row], destination=other)
        before = again.read_bytes()
        self._last_call()
        self.assertIsNone(self._manifest())
        # The job had no row of that table: the file is a new one, and stays.
        self.assertEqual(self._uncertain_files(), [])
        self.assertEqual(self._record()["batches"][0]["files"], self._listed([row], copied=[]))
        self.assertEqual(again.read_bytes(), before)
        self.assertEqual(self._counters(), (0, 0, 0, 0))

    def test_t45_rows_set_aside_are_counted_once_when_their_file_is_written_again(self) -> None:
        rows = _rows("a", 2)
        source = self._envelope("a.json", rows)
        self._until_the_last_call()
        os.unlink(source)
        self._envelope("x.json", rows)
        real = batch_exporter._save_completed

        def save(dest_dir: Path, record: Any) -> None:
            real(dest_dir, record)
            # The hook writes the sealed file again, right after the batch is listed.
            self._envelope("a.json", rows)

        with mock.patch.object(batch_exporter, "_save_completed", save):
            self._last_call()
        self.assertIsNone(self._manifest())
        # Its rows are in the copy that was made from x.json: it is removed, and the
        # rows are counted as set aside once.
        self.assertEqual(self._pending_names(), ["x.json"])
        self.assertEqual([entry["rows"] for entry in self._uncertain()], [rows])
        self.assertEqual(self._counters(), (2, 1, 0, 0))

    def test_t45_a_copy_that_waits_in_dead_letter_is_not_written_over(self) -> None:
        rows = _rows("a", 3)
        source = self._envelope("a.json", rows)
        self._until_the_last_call()
        os.unlink(source)
        self.assertEqual(self._last_call(), _DONE)
        self.assertEqual(self._record()["batches"][0]["files"], self._listed(rows, copied=[]))
        self._jobs_answer_again()
        stem = self._copy_name(rows)[: -len(".json")]
        names = [f"{stem}.json", f"{stem}-1.json", f"{stem}-2.json"]
        waiting = spool.dead_letter_dir(self.dest)
        for at, row in enumerate(rows):
            # A row turns up and goes to a copy. Someone checks the job, and moves
            # the copy to dead-letter, where it waits for a replay.
            self._envelope("y.json", [row])
            self.assertEqual(self._run(force=True), _DONE)
            (copy,) = self._uncertain_files()
            (entry,) = self._uncertain()
            self.assertEqual(
                (copy.name, entry["rows"], entry["source_file"], entry["job_id"]),
                (names[at], [row], "a.json", _JOB0),
            )
            self.assertEqual(self._counters(), (1, 0, 0, 0))
            # The record keeps the rows that were in a copy before.
            listed = self._listed(rows, copied=rows[: at + 1] if at < 2 else None)
            self.assertEqual(self._record()["batches"][0]["files"], listed)
            self._to_dead_letter(copy)
            # Each copy that waits there is as it was moved.
            self.assertEqual(
                {
                    name: json.loads((waiting / name).read_bytes())["rows"]
                    for name in os.listdir(waiting)
                },
                {name: [rows[n]] for n, name in enumerate(names[: at + 1])},
            )
        self.assertEqual(len(self._uploads()), 1)

    def test_t45_a_copy_that_was_removed_is_not_made_again(self) -> None:
        copy = self._one_row_in_no_copy()
        self._envelope("y.json", [_row("a-0")])
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual([entry["rows"] for entry in self._uncertain()], [_rows("a", 2)])
        self.assertEqual(self._record()["batches"][0]["files"], self._listed(_rows("a", 2)))
        # Someone checked the job: it loaded the rows, and the copy can go.
        os.unlink(copy)
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                # The hook writes the row once more. The record lists it as copied:
                # it is taken out, and no copy comes back.
                self._envelope("z.json", [_row("a-0")])
                self.assertEqual(self._run(enabled=enabled, force=True), _DONE)
                self.assertEqual((self._handled(), self._counters()), ((1, 1), (0, 0, 0, 0)))
                self.assertEqual(self._uncertain_files(), [])
                self.assertEqual(self._pending_names(), [])
        self.assertEqual(len(self._uploads()), 2)

    def test_t45_a_row_that_a_replay_holds_goes_into_no_new_copy(self) -> None:
        rows = _rows("a", 2)
        batch = {
            "job_id": _JOB0, "outcome": "uncertain", "completed_at": self.clock.wall - 90,
            "job_project": _PROJECT, "location": "EU", "files": self._listed(rows, copied=[]),
        }
        spool.write_envelope_atomic(
            self.dest, {"version": 2, "batches": [batch]}, filename=_COMPLETED
        )
        # A copy held the first row, and someone replayed it. Then the hook wrote
        # both rows again.
        replay = self._envelope("replay-0.json", rows[:1], replayed_from=self._copy_name(rows))
        self._envelope("y.json", rows, attempts=4)
        self.assertEqual(
            self._run(enabled=False), BatchPass((replay,), frozenset(), None, False, True)
        )
        # The first row is on its way in the replay: the new copy has the second alone.
        (copy,) = self._uncertain_files()
        (entry,) = self._uncertain()
        self.assertEqual(
            (copy.name, entry["rows"], entry["rows_sha256"], entry["attempts"]),
            (self._copy_name(rows), rows[1:], _rows_sha256(rows[1:]), 4),
        )
        # Both have a place now: the record lists them, and both count.
        self.assertEqual(self._record()["batches"][0]["files"], self._listed(rows))
        self.assertEqual((self._handled(), self._counters()), ((0, 1), (2, 0, 0, 0)))
        self.assertEqual(self._pending_names(), ["replay-0.json"])

    def _uncertain_listed(self, files: list[dict[str, Any]]) -> None:
        """The record lists one uncertain batch, sent as ``_JOB0``, with ``files``."""
        batch = {
            "job_id": _JOB0, "outcome": "uncertain", "completed_at": self.clock.wall - 90,
            "job_project": _PROJECT, "location": "EU", "files": files,
        }
        spool.write_envelope_atomic(
            self.dest, {"version": 2, "batches": [batch]}, filename=_COMPLETED
        )

    def test_t45_a_file_that_names_the_copy_with_other_rows_holds_no_row_of_it(self) -> None:
        row = _row("a-0")
        self._uncertain_listed(self._listed([row], copied=[]))
        # A pending file names the copy, and holds a row that no copy of a.json can
        # hold: it is no replay of that copy. Then the hook wrote the row again.
        other = self._envelope(
            "replay-0.json", [row, _row("z-9")], replayed_from=self._copy_name([row])
        )
        self._envelope("y.json", [row])
        self.assertEqual(
            self._run(enabled=False), BatchPass((other,), frozenset(), None, False, True)
        )
        # The row is on its way in no replay: it goes into the copy.
        self.assertEqual([entry["rows"] for entry in self._uncertain()], [[row]])
        self.assertEqual(self._record()["batches"][0]["files"], self._listed([row]))
        self.assertEqual((self._handled(), self._counters()), ((0, 1), (1, 0, 0, 0)))
        self.assertEqual(self._pending_names(), ["replay-0.json"])

    def test_t45_a_row_that_a_replay_holds_is_told_from_the_other_row_of_its_event(self) -> None:
        # Two rows of one event: they have the same id. A file that an earlier
        # version sealed can list both.
        first, second = (_row("d-0", span_id=digit * 16) for digit in "12")
        rows = [_row("a-0"), first, second]
        self._uncertain_listed(self._listed(rows, copied=rows[:1]))
        copy = self._file_at_the_copy_name(rows, rows[:1])
        # A copy held the first row of the event, and someone replayed it. Then the
        # hook wrote both rows of the event again.
        replay = self._envelope("replay-0.json", [first], replayed_from=copy.name)
        self._envelope("y.json", [first, second])
        self.assertEqual(
            self._run(enabled=False), BatchPass((replay,), frozenset(), None, False, True)
        )
        # The first one is on its way in the replay: the second joins the copy.
        self.assertEqual([entry["rows"] for entry in self._uncertain()], [[rows[0], second]])
        self.assertEqual(self._record()["batches"][0]["files"], self._listed(rows))
        self.assertEqual((self._handled(), self._counters()), ((0, 1), (2, 0, 0, 0)))
        self.assertEqual(self._pending_names(), ["replay-0.json"])

    def test_t45_a_row_the_copy_holds_already_leaves_the_record_as_it_is(self) -> None:
        # Two rows of one event, in a file that an earlier version sealed: the
        # copy has the first, and the record waits for the second.
        first, second = (_row("d-0", span_id=digit * 16) for digit in "12")
        rows = [first, second]
        self._uncertain_listed(self._listed(rows, copied=[first]))
        copy = self._file_at_the_copy_name(rows, [first])
        kept = (copy.read_bytes(), (self.dest / _COMPLETED).read_bytes())
        # The hook writes the first one again.
        self._envelope("y.json", [first])
        tap = _IoTap(self)
        self.assertEqual(self._run(enabled=False), _DONE)
        # It has its place in the copy: nothing is written, and the file is removed.
        self.assertEqual(dict(tap.calls), {"_move_aside": 1, "_unlink": 1})
        self.assertEqual((copy.read_bytes(), (self.dest / _COMPLETED).read_bytes()), kept)
        self.assertEqual((self._handled(), self._counters()), ((1, 1), (0, 0, 0, 0)))
        self.assertEqual(self._pending_names(), [])

    def test_t45_a_call_stopped_before_the_record_lists_a_row_that_followed(self) -> None:
        copy = self._one_row_in_no_copy()
        y = self._envelope("y.json", [_row("a-0")])
        before = y.read_bytes()
        tap = _IoTap(self)
        tap.arm("_save_completed", 1, "before")
        with self.assertRaises(_Crash):
            self._run(force=True)
        # The copy has the row; the record does not list it there, and the file has it.
        self.assertEqual(dict(tap.calls), {"_write_uncertain": 1, "_save_completed": 1})
        self.assertEqual([entry["rows"] for entry in self._uncertain()], [_rows("a", 2)])
        self.assertEqual(
            self._record()["batches"][0]["files"],
            self._listed(_rows("a", 2), copied=[_row("a-1")]),
        )
        self.assertEqual(y.read_bytes(), before)
        kept = copy.read_bytes()
        tap.count_only()
        self.clock.advance(50)
        # The next call finds the row in the copy: it lists it, counts it, and
        # writes no copy again.
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(dict(tap.calls), {"_save_completed": 1, "_move_aside": 1, "_unlink": 1})
        self.assertEqual(copy.read_bytes(), kept)
        self.assertEqual(self._record()["batches"][0]["files"], self._listed(_rows("a", 2)))
        self.assertEqual((self._handled(), self._counters()), ((0, 1), (1, 0, 0, 0)))
        self.assertEqual(self._pending_names(), [])

    def test_t45_rows_an_earlier_call_copied_count_also_when_the_file_has_fewer(self) -> None:
        rows = _rows("a", 2)
        source = self._envelope("a.json", rows)
        self._until_the_last_call()
        os.unlink(source)
        self.assertEqual(self._last_call(), _DONE)
        self.assertEqual(self._record()["batches"][0]["files"], self._listed(rows, copied=[]))
        # A call put both rows into the copy and was stopped before the record. The
        # hook wrote the file again since, with one of them.
        copy = self._file_at_the_copy_name(rows, rows)
        before = copy.read_bytes()
        self._envelope("y.json", rows[:1])
        self.assertEqual(self._run(enabled=False), _DONE)
        self.assertEqual(copy.read_bytes(), before)
        self.assertEqual(self._record()["batches"][0]["files"], self._listed(rows))
        # Two rows are listed as copied now; the file had one, and it went there.
        self.assertEqual((self._handled(), self._counters()), ((0, 1), (2, 0, 0, 0)))

    def test_t45_a_record_that_cannot_be_written_holds_the_file_of_a_row_that_followed(
        self,
    ) -> None:
        copy = self._one_row_in_no_copy()
        y = self._envelope("y.json", [_row("a-0"), _row("m-0")])
        before = y.read_bytes()
        with self._failing_io("_save_completed", 1):
            result = _run_without_oserror(self, force=True)
        # The copy has the row, and the record does not say so yet: nothing is sent.
        self._held_with_an_io_error(result, {"y.json"})
        self.assertEqual(y.read_bytes(), before)
        self.assertEqual([entry["rows"] for entry in self._uncertain()], [_rows("a", 2)])
        self.assertEqual(self._counters(), (0, 0, 0, 0))
        self.assertEqual(len(self._uploads()), 2)
        kept = copy.read_bytes()
        self.clock.advance(700)
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(copy.read_bytes(), kept)
        self.assertEqual(self._record()["batches"][0]["files"], self._listed(_rows("a", 2)))
        self.assertEqual((self._handled(), self._counters()), ((0, 0), (1, 0, 0, 0)))
        self.assertEqual(self._upload_rows()[2:], [["m-0"]])

    def test_t45_a_replay_file_that_cannot_be_read_now_is_not_taken_for_no_replay(self) -> None:
        row = _row("r-0")
        # An older uncertain batch lists a row in no copy. A copy was made of it
        # all the same, and someone replayed that copy.
        older = {
            "job_id": _seal_job(9), "outcome": "uncertain",
            "completed_at": self.clock.wall - 90, "job_project": _PROJECT, "location": "EU",
            "files": self._listed([row], copied=[], name="q.json"),
        }
        spool.write_envelope_atomic(
            self.dest, {"version": 2, "batches": [older]}, filename=_COMPLETED
        )
        self._envelope("a.json", [_row("a-0")])
        self._until_the_last_call()
        first = self._envelope("replay-0.json", [_row("o-0")], replayed_from="dl-0.json")
        second = self._envelope(
            "replay-1.json", [row],
            replayed_from=self._copy_name([row], name="q.json", job=_seal_job(9)),
        )
        y = self._envelope("y.json", [row])
        before = y.read_bytes()
        switch = self._unreadable("replay-0.json")
        switch["on"] = True
        # The batch of a.json cannot be set aside: a replay file may hold its rows.
        # The file that follows it is read once more for y.json, and not passed over.
        result = _run_without_oserror(self, enabled=False, max_retry_age_s=1500)
        self._held_with_an_io_error(
            result, {"a.json", "replay-0.json", "replay-1.json", "y.json"}
        )
        self.assertEqual(self._uncertain_files(), [])
        self.assertEqual(y.read_bytes(), before)
        self.assertEqual(self._manifest()["state"], "uncertain")
        self.assertEqual(self._record_jobs(), [(_seal_job(9), "uncertain", ["q.json"])])
        switch["on"] = False
        self.clock.advance(700)
        # Read again: the row of y.json is on its way in the replay, and gets no copy.
        self.assertEqual(
            self._run(enabled=False, max_retry_age_s=1500),
            BatchPass((first, second), frozenset(), None, False, True),
        )
        self.assertEqual(
            [(entry["rows"], entry["source_file"]) for entry in self._uncertain()],
            [([_row("a-0")], "a.json")],
        )
        self.assertEqual(
            self._record()["batches"][0]["files"], self._listed([row], name="q.json")
        )
        self.assertEqual((self._handled(), self._counters()), ((0, 1), (2, 1, 0, 0)))
        self.assertEqual(self._pending_names(), ["replay-0.json", "replay-1.json"])

    def test_t45_only_the_rows_of_the_batch_are_kept_from_the_pending_files(self) -> None:
        source = self._envelope("a.json", [_row("a-0")])
        self._until_the_last_call()
        os.unlink(source)
        self._envelope("x.json", [_row("n-0"), _row("a-0"), _row("n-1")], note="kept")
        self._envelope("y.json", _rows("m", 3))
        seen: list[Any] = []
        real = batch_exporter._Run._join

        def join(run: Any, m: Any, entry: Any, reason: Any, held: Any, more: Any) -> Any:
            seen.append(more)
            return real(run, m, entry, reason, held, more)

        with mock.patch.object(batch_exporter._Run, "_join", join):
            self._last_call()
        # The rows of other batches are read and let go: one row was looked for,
        # and it is kept with its envelope, which does not hold the other rows.
        (more,) = seen
        self.assertEqual(list(more), [_row_id("a-0")])
        ((row, line, envelope),) = more[_row_id("a-0")]
        self.assertEqual((row, line), (_row("a-0"), batch_exporter.ndjson_line(_row("a-0"))))
        self.assertNotIn("rows", envelope)
        self.assertEqual((envelope["note"], envelope["destination"]), ("kept", dict(_DESTINATION)))
        self.assertEqual([entry["rows"] for entry in self._uncertain()], [[_row("a-0")]])

    @unittest.skipUnless(os.name == "posix", "symbolic links and modes need POSIX")
    def test_t45_a_copy_in_a_directory_that_is_not_safe_is_not_read(self) -> None:
        for name in ("a symbolic link", "writable for everyone"):
            with self.subTest(name):
                self._fresh()
                copy = self._one_row_in_no_copy()
                folder = copy.parent
                # Someone else can put a file there: one that seems to hold both rows.
                planted = self._envelope_dict(
                    _rows("a", 2), job_id=_JOB0, job_project=_PROJECT, location="EU"
                )
                if name == "a symbolic link":
                    outside = self.root / f"outside-{self.dests}"
                    outside.mkdir(mode=0o700)
                    os.unlink(copy)
                    os.rmdir(folder)
                    os.symlink(outside, folder, target_is_directory=True)
                    spool.write_envelope_atomic(outside, planted, filename=copy.name)
                else:
                    spool.write_envelope_atomic(folder, planted, filename=copy.name)
                    os.chmod(folder, 0o777)
                kept = copy.read_bytes()
                y = self._envelope("y.json", [_row("a-0")])
                before = y.read_bytes()
                for enabled in (True, False):
                    result = _run_without_oserror(self, enabled=enabled, force=True)
                    # Nothing is decided from that file: the row stays in its own.
                    self._held_with_an_io_error(result, {"y.json"})
                    self.assertEqual(y.read_bytes(), before)
                    self.assertEqual(copy.read_bytes(), kept)
                    self.clock.advance(700)
                self.assertEqual(len(self._uploads()), 2)
                if name != "a symbolic link":
                    os.chmod(folder, 0o700)

    @unittest.skipUnless(os.name == "posix", "symbolic links need POSIX")
    def test_t45_another_kind_of_file_at_the_copy_name_holds_the_row(self) -> None:
        for name in ("a symbolic link", "a directory"):
            with self.subTest(name):
                self._fresh()
                copy = self._one_row_in_no_copy()
                if name == "a symbolic link":
                    target = self.root / f"target-{self.dests}.json"
                    os.replace(copy, target)
                    os.symlink(target, copy)
                else:
                    os.unlink(copy)
                    os.mkdir(copy, 0o700)
                y = self._envelope("y.json", [_row("a-0")])
                before = y.read_bytes()
                for enabled in (True, False):
                    result = _run_without_oserror(self, enabled=enabled, force=True)
                    # What is there is not read, and not written over: the row waits.
                    self._held_with_an_io_error(result, {"y.json"})
                    self.assertEqual(y.read_bytes(), before)
                    self.assertEqual(
                        (os.path.islink(copy), os.path.isdir(copy)),
                        (name == "a symbolic link", name == "a directory"),
                    )
                    self.clock.advance(700)

    def test_t45_a_copy_is_opened_inside_its_directory_where_the_system_can(self) -> None:
        for inside in sorted({batch_exporter._DIR_FD_READS, False}):
            with self.subTest(inside=inside):
                self._fresh()
                copy = self._one_row_in_no_copy()
                self._envelope("y.json", [_row("a-0")])
                real = spool._open_regular_nofollow_read
                opened: list[bool] = []

                def read(path: Path, **kwargs: Any) -> bytes:
                    if Path(path).name == copy.name:
                        opened.append(kwargs.get("dir_fd") is not None)
                    return real(path, **kwargs)

                with mock.patch.object(batch_exporter, "_DIR_FD_READS", inside):
                    with mock.patch.object(spool, "_open_regular_nofollow_read", read):
                        self.assertEqual(self._run(force=True), _DONE)
                self.assertEqual(set(opened), {inside})
                self.assertEqual(
                    [entry["rows"] for entry in self._uncertain()], [_rows("a", 2)]
                )

    def test_t45_a_copy_is_not_read_in_a_directory_that_took_the_place_of_its_own(self) -> None:
        if not batch_exporter._DIR_FD_READS:
            self.skipTest("needs files opened inside a directory")
        folder = self.dest / _UNCERTAIN_DIR
        spool.ensure_secure_dir(folder, root_boundary=self.dest)
        spool.write_envelope_atomic(folder, {"rows": []}, filename="lu-0.json")
        self.assertEqual(batch_exporter._read_copy(folder / "lu-0.json"), b'{"rows":[]}')
        # The directory that is opened is not the one that was checked.
        checked = os.lstat(self.root)
        with mock.patch.object(spool, "_validate_dir_no_symlink", return_value=checked):
            with self.assertRaisesRegex(spool.SpoolSecurityError, "changed while it was read"):
                batch_exporter._read_copy(folder / "lu-0.json")
        # A symbolic link took its place after the check: it is not followed.
        moved = self.dest / "moved"
        os.replace(folder, moved)
        os.symlink(moved, folder, target_is_directory=True)
        checked = os.lstat(moved)
        with mock.patch.object(spool, "_validate_dir_no_symlink", return_value=checked):
            with self.assertRaisesRegex(spool.SpoolSecurityError, "Refusing unsafe directory"):
                batch_exporter._read_copy(folder / "lu-0.json")
        self.assertEqual(batch_exporter._read_copy(moved / "lu-0.json"), b'{"rows":[]}')

    def _listed_in_no_copy(
        self, row: dict[str, Any], name: str = "a.json", job: str = _JOB0
    ) -> dict[str, Any]:
        """The record lists one uncertain batch: ``row`` of the file ``name`` is in no copy."""
        batch = {
            "job_id": job, "outcome": "uncertain", "completed_at": self.clock.wall - 90,
            "job_project": _PROJECT, "location": "EU",
            "files": self._listed([row], copied=[], name=name),
        }
        spool.write_envelope_atomic(
            self.dest, {"version": 2, "batches": [batch]}, filename=_COMPLETED
        )
        return batch

    def test_t45_a_file_with_rows_in_no_copy_is_not_opened_as_one_that_is_over(self) -> None:
        self._listed_in_no_copy(_row("a-0"))
        # The hook wrote the file again under its old name, and it cannot be read now.
        self._envelope("a.json", [_row("a-0")])
        self._envelope("b.json", [_row("b-0")])
        switch = self._unreadable("a.json")
        switch["on"] = True
        self.server.reply_done = True
        result = _run_without_oserror(self, force=True)
        # Only a file with each row in a copy is removed as it is. This one is read
        # where its rows are screened: it waits there, and b.json goes its way.
        self.assertEqual((result.delegate, result.held), ((), frozenset({"a.json"})))
        note = self.stats["last_error"] or ""
        self.assertTrue(note.startswith("load_job_read_error: "), note)
        self.assertEqual(self._upload_rows(), [["b-0"]])
        switch["on"] = False
        self.clock.advance(700)
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual([entry["rows"] for entry in self._uncertain()], [[_row("a-0")]])
        self.assertEqual((self._handled(), self._counters()), ((0, 1), (1, 0, 0, 0)))

    def test_t45_a_row_that_a_job_loaded_is_waited_for_no_more(self) -> None:
        row = _row("a-0")
        ended = {"completed_at": self.clock.wall - 90, "job_project": _PROJECT, "location": "EU"}
        failed = dict(ended, job_id=_JOB0, outcome="dead_letter", files=self._listed([row]))
        unsure = dict(
            ended, job_id=_seal_job(2), outcome="uncertain",
            files=self._listed([row], copied=[], name="q.json"),
        )
        loaded = dict(
            ended, job_id=_seal_job(3), outcome="loaded", files=self._listed([row], name="z.json")
        )
        for batches in ([failed, unsure, loaded], [failed, loaded, unsure]):
            with self.subTest([batch["outcome"] for batch in batches]):
                self._fresh()
                spool.write_envelope_atomic(
                    self.dest, {"version": 2, "batches": batches}, filename=_COMPLETED
                )
                # The hook wrote the first file again a moment ago: no batch is due.
                self._envelope("a.json", [row], age=5)
                # A job loaded the row, so no copy waits for it: the file is one of a
                # batch that is over, and is removed as it is.
                self.assertEqual(self._run(), _DONE)
                self.assertEqual((self._handled(), self._counters()), ((1, 1), (0, 0, 0, 0)))
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(self._uncertain_files(), [])
                self.assertEqual(self.server.requests, [])

    def test_t45_a_replay_written_when_a_batch_ended_is_seen_by_the_rest_of_the_call(self) -> None:
        row = _row("r-0")
        self._listed_in_no_copy(row, name="q.json", job=_seal_job(9))
        # A batch fails for good, and the call is stopped before it sets the rows aside.
        self._envelope("a.json", [_row("a-0")])
        self.server.next_job_errors = [_ACCESS_DENIED]
        real_save = batch_exporter._save_manifest

        def save_then_crash(dest_dir: Path, manifest: Any) -> None:
            real_save(dest_dir, manifest)
            if manifest["state"] == "failed":
                raise _Crash("after the batch failed")

        with mock.patch.object(batch_exporter, "_save_manifest", save_then_crash):
            with self.assertRaises(_Crash):
                self._run()
        self.assertEqual(self._manifest()["state"], "failed")
        self._envelope("y.json", [row])
        copy_name = self._copy_name([row], name="q.json", job=_seal_job(9))
        real_drop = batch_exporter._drop_manifest

        def drop(dest_dir: Path) -> None:
            real_drop(dest_dir)
            # A copy was made of the row, and someone replays it right now.
            self._envelope("replay-9.json", [row], replayed_from=copy_name)

        with mock.patch.object(batch_exporter, "_drop_manifest", drop):
            self.assertEqual(self._run(enabled=False), _DONE)
        # The replay files are read again after a batch: the row of y.json is on
        # its way in that one, and gets no copy.
        self.assertEqual(self._uncertain_files(), [])
        self.assertEqual(
            self._record()["batches"][0]["files"], self._listed([row], name="q.json")
        )
        self.assertEqual((self._handled(), self._counters()), ((0, 1), (1, 0, 1, 1)))
        self.assertEqual(self._pending_names(), ["replay-9.json"])

    def test_t45_a_replay_written_while_a_batch_was_sent_is_seen_when_it_ends(self) -> None:
        row = _row("r-0")
        self._listed_in_no_copy(row, name="q.json", job=_seal_job(9))
        self._envelope("a.json", [_row("a-0")])
        self._envelope("y.json", [row])
        self.server.next_job_errors = [_ACCESS_DENIED]
        identity = b"a.json\0" + _rows_sha256([_row("a-0")]).encode("ascii")
        copy_name = f"dl-{hashlib.sha256(identity).hexdigest()[:32]}.json"
        real_post = batch_exporter._http_post
        posts: list[str] = []

        def post(url: str, **kwargs: Any) -> Any:
            if not posts:
                # While the upload is on its way: the replay of a copy that an
                # earlier try had made of a.json.
                self._envelope("replay-0.json", [_row("a-0")], replayed_from=copy_name)
            posts.append(url)
            return real_post(url, **kwargs)

        with mock.patch.object(batch_exporter, "_http_post", post):
            self.assertEqual(self._run(force=True), _DONE)
        # The row of y.json went to its copy before the batch was sealed, and the
        # replay files were read for it then. They are read again once the batch
        # was sent: the rows of a.json are on their way, and get no copy.
        self.assertEqual([entry["rows"] for entry in self._uncertain()], [[row]])
        self.assertEqual(self._dead_letters(), [])
        self.assertEqual(
            self._record_jobs()[1:], [(_JOB0, "dead_letter", ["a.json"])]
        )
        self.assertEqual(self._pending_names(), ["replay-0.json"])

    def test_t45_a_row_with_half_a_character_joins_the_copy(self) -> None:
        copy = self._one_row_in_no_copy()
        # The row comes back with text that no load job carries, and that a file
        # can hold as an escape only.
        odd = _row("a-0", status="\ud800")
        self._write_raw("y.json", json.dumps(self._envelope_dict([odd])).encode("ascii"))
        self.assertEqual(self._run(enabled=False), _DONE)
        self.assertEqual(self._uncertain_files(), [copy])
        (entry,) = self._uncertain()
        text = json.dumps(odd, sort_keys=True, separators=(",", ":")).encode("ascii")
        kept = b"\0" + text + b"\n" + batch_exporter.ndjson_line(_row("a-1"))
        self.assertEqual(
            (entry["rows"], entry["rows_sha256"]),
            ([odd, _row("a-1")], hashlib.sha256(kept).hexdigest()),
        )
        self.assertEqual(self._record()["batches"][0]["files"], self._listed(_rows("a", 2)))
        self.assertEqual((self._handled(), self._counters()), ((0, 1), (1, 0, 0, 0)))


class DeniedUploadTest(_ExporterTestBase):
    """T35: only the first upload of a job id, refused with a plain 403, is handed over."""

    def test_t35_a_denied_repost_is_not_handed_over(self) -> None:
        # The first upload got no clear answer: a job of this id may exist, so the
        # files are not left to insertAll, which would send the rows a second time.
        a = self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].append(_UNAVAILABLE)
        self.server.faults["upload"].extend([_NO_JOBS] * 8)
        states = []
        for _ in range(8):
            result = self._run()
            self.assertNotIn(a, result.delegate)
            if self._manifest() is None:
                break
            states.append(self._manifest()["state"])
            self.clock.advance(700)
        self.assertGreaterEqual(len(states), 2)
        self.assertEqual(set(states), {"submitted"})
        # jobs.get missed the job for long: no job exists, and a replay is safe.
        (entry,) = self._dead_letters()
        self.assertEqual((entry["rows"], entry["reason"]), ([_row("a-0")], _NO_JOBS_REASON))
        self.assertEqual(self._uncertain_files(), [])
        self.assertEqual(self._pending_names(), [])
        self.assertEqual(self._table_ids(), [])

    def test_t35_a_denied_upload_of_a_job_that_was_seen_is_not_handed_over(self) -> None:
        a = self._envelope("a.json", [_row("a-0")])
        self._run(deadline_in=10)  # sealed, with too little time left to upload
        path = self.dest / batch_exporter.MANIFEST_FILENAME
        manifest = json.loads(path.read_bytes())
        self.assertEqual((manifest["state"], manifest["job_seen"]), ("sealed", False))
        manifest["job_seen"] = True  # a state that no call writes: the job exists
        path.write_bytes(json.dumps(manifest).encode("utf-8"))
        self.server.faults["upload"].append(_NO_JOBS)
        result = self._run()
        self.assertNotIn(a, result.delegate)
        self.assertNotEqual((self._manifest() or {}).get("state"), "delegated")

    def test_t35_a_denied_first_upload_of_a_later_job_id_is_handed_over(self) -> None:
        a = self._envelope("a.json", [_row("a-0")])
        self.server.next_job_errors = [("backendError", "The job met a passing fault")]
        self._run()
        manifest = self._manifest()
        self.assertEqual((manifest["state"], manifest["job_id"]), ("sealed", _JOB1))
        # The first job failed and loaded nothing; no job of the new id exists.
        self.server.faults["upload"].append(_NO_JOBS)
        self.clock.advance(700)
        self.assertEqual(self._run(), BatchPass((a,), frozenset(), None, False, True))
        manifest = self._manifest()
        self.assertEqual((manifest["state"], manifest["job_id"], manifest["failure_reason"]),
                         ("delegated", _JOB1, _NO_JOBS_REASON))
        self.assertEqual(self._upload_ids(), [_JOB0, _JOB1])
        self.assertEqual(self._dead_letters(prefix=""), [])
        self.assertEqual(self._table_ids(), [])

    def test_t35_each_later_batch_is_refused_once_and_handed_over(self) -> None:
        # The exporter keeps no note of the refusal: when the caller is given the
        # permission, the next batch loads.
        a = self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].append(_NO_JOBS)
        self.assertEqual(self._run(), BatchPass((a,), frozenset(), None, False, True))
        os.unlink(a)  # the insertAll path sent it
        b = self._envelope("b.json", [_row("b-0")])
        self.server.faults["upload"].append(_NO_JOBS)
        self.assertEqual(self._run(), BatchPass((b,), frozenset(), None, False, True))
        self.assertEqual(self._manifest()["job_id"], _SECOND_SEAL_JOB0)
        os.unlink(b)
        self._envelope("c.json", [_row("c-0")])
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._table_ids(), ["c-0"])
        self.assertEqual(self._dead_letters(prefix=""), [])


class JobReasonTest(_ExporterTestBase):
    """T36: a job that failed for a passing reason of the service gets a new job id."""

    _MESSAGE = "The job met a passing fault"

    def test_t36_a_passing_failure_of_the_job_is_tried_again_soon(self) -> None:
        for reason in ("jobBackendError", "jobInternalError", "badGateway"):
            with self.subTest(reason):
                self._fresh()
                self._envelope("a.json", [_row("a-0")])
                self.server.next_job_errors = [(reason, self._MESSAGE)]
                result = self._run()
                self.assertEqual(result.held, frozenset({"a.json"}))
                manifest = self._manifest()
                self.assertEqual(
                    (manifest["state"], manifest["job_id"], manifest["attempt"],
                     manifest["last_error"]),
                    ("sealed", _JOB1, 1, f"{reason}: {self._MESSAGE}"),
                )
                delay = manifest["next_attempt_at"] - manifest["last_failure_at"]
                self.assertTrue(0.5 <= delay <= 1.0, delay)  # the first step, not a quota wait
                self.assertEqual(self._dead_letters(prefix=""), [])
                self.assertEqual(self._uncertain_files(), [])
                self.assertEqual(self._pending_names(), ["a.json"])
                self.clock.advance(5)
                self.assertEqual(self._run(), _DONE)
                self.assertEqual(self._upload_ids(), [_JOB0, _JOB1])
                self._assert_loaded_once(["a-0"])

    def test_t36_a_job_over_the_rate_limit_waits_as_for_a_quota(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.next_job_errors = [("jobRateLimitExceeded", self._MESSAGE)] * 2
        waits = []
        for job_id in (_JOB1, _JOB2):
            result = self._run()
            self.assertEqual(result.held, frozenset({"a.json"}))
            manifest = self._manifest()
            self.assertEqual((manifest["state"], manifest["job_id"]), ("sealed", job_id))
            waits.append(manifest["next_attempt_at"] - manifest["last_failure_at"])
            self.assertEqual(self._dead_letters(prefix=""), [])
            self.clock.advance(1300)
        self.assertEqual(waits, [600.0, 1200.0])
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._upload_ids(), [_JOB0, _JOB1, _JOB2])
        self._assert_loaded_once(["a-0"])

    def test_t36_a_reason_that_is_not_listed_still_ends_the_batch(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.next_job_errors = [("jobSomethingElse", self._MESSAGE)]
        self.assertEqual(self._run(), _DONE)
        (entry,) = self._dead_letters()
        self.assertEqual(entry["reason"], f"jobSomethingElse: {self._MESSAGE}")
        self.assertEqual(self._upload_ids(), [_JOB0])
        self.assertEqual(self._table_ids(), [])


class TokenFailureTest(_ExporterTestBase):
    """T37: a token failure of a batch with a manifest is recorded there, and ages."""

    _ERROR = "load_job_token_error: no credentials"

    def _without_a_token(self) -> Any:
        def fail() -> str:
            raise bigquery_rest.TokenError("no credentials")

        return self._client(fetch=fail)

    def _submitted(self, **run: Any) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.running_gets = 100
        self._run(deadline_in=40, **run)
        self.assertEqual(self._manifest()["state"], "submitted")

    def test_t37_a_token_failure_of_a_submitted_batch_is_recorded_in_the_manifest(self) -> None:
        self._submitted()
        good, self.client = self.client, self._without_a_token()
        gets = len(self.server.of("job"))
        self.clock.advance(700)
        result = self._run()
        self.assertEqual(result.held, frozenset({"a.json"}))
        manifest = self._manifest()
        self.assertEqual(
            (manifest["state"], manifest["last_error"], manifest["retries"],
             manifest["last_failure_at"]),
            ("submitted", self._ERROR, 1, self.clock.wall),
        )
        self.assertGreater(manifest["next_attempt_at"], self.clock.wall)
        self.assertEqual(self.stats["last_error"], self._ERROR)
        self.assertNotIn(str(self.dest), batch_exporter._MEMORY_BACKOFF)
        self.assertEqual(len(self.server.of("job")), gets)
        self.client = good
        self.server.running_gets = 0
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        self._assert_loaded_once(["a-0"])

    def test_t37_a_submitted_batch_without_a_token_for_too_long_is_uncertain(self) -> None:
        self._submitted(max_retry_age_s=1500)
        self.client = self._without_a_token()
        for _ in range(3):
            self.clock.advance(700)
            self._run(max_retry_age_s=1500)
            self.assertEqual(self._manifest()["state"], "submitted")
        self.clock.advance(700)
        self.assertEqual(self._run(max_retry_age_s=1500), _DONE)
        # The job has the rows and could not be asked: no replay may send them.
        self.assertEqual(self._dead_letters(prefix=""), [])
        (entry,) = self._uncertain()
        self.assertEqual(
            (entry["rows"], entry["job_id"], entry["reason"]),
            ([_row("a-0")], _JOB0,
             f"load_job_outcome_unknown: job {_JOB0} could not be followed for 2100 s and "
             f"may have loaded these rows; check the job before a replay: {self._ERROR}"),
        )
        self.assertEqual(self._pending_names(), [])
        self.assertIsNone(self._manifest())
        self._assert_loaded_once(["a-0"])

    def test_t37_a_sealed_batch_without_a_token_for_too_long_goes_to_dead_letter(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self._run(deadline_in=10, max_retry_age_s=1500)  # sealed; no time left to upload
        self.assertEqual(self._manifest()["state"], "sealed")
        self.client = self._without_a_token()
        for _ in range(3):
            self.clock.advance(700)
            self._run(max_retry_age_s=1500)
            self.assertEqual(self._manifest()["state"], "sealed")
            self.assertEqual(self._dead_letters(prefix=""), [])
        self.clock.advance(700)
        self.assertEqual(self._run(max_retry_age_s=1500), _DONE)
        # No upload was ever sent: a replay sends the rows.
        (entry,) = self._dead_letters()
        self.assertEqual(
            (entry["rows"], entry["reason"]),
            ([_row("a-0")], f"max_retry_age_exceeded: {self._ERROR}"),
        )
        self.assertEqual(self._uncertain_files(), [])
        self.assertEqual(self.server.of("upload"), [])
        self.assertEqual(self._record_jobs(), [(_JOB0, "dead_letter", ["a.json"])])
        self.assertNotIn(str(self.dest), batch_exporter._MEMORY_BACKOFF)


class ScreeningTest(_ExporterTestBase):
    """T38: the rows of a batch that is over are taken out of every other pending file.

    Outbox recovery may write the rows of a batch again under other file
    names, and split them in another way. The record of ended batches knows
    each row by an id, so no file sends such a row a second time.
    """

    def _loaded(self, **files: Any) -> None:
        """Load one batch, given as file name (without ``.json``) = rows."""
        for name, rows in files.items():
            self._envelope(f"{name}.json", rows)
        self.server.reply_done = True
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._pending_names(), [])
        self.assertIsNone(self._manifest())

    def _dead_lettered(self, **files: Any) -> list[Path]:
        """Fail one batch for good; returns the dead-letter copies of its files."""
        for name, rows in files.items():
            self._envelope(f"{name}.json", rows)
        self.server.next_job_errors = [_ACCESS_DENIED]
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._pending_names(), [])
        copies = sorted((self.dest / spool.DEAD_LETTER_DIRNAME).iterdir())
        self.assertEqual(len(copies), len(files))
        return copies

    def _temp_files(self) -> list[str]:
        return [name for name in os.listdir(self.dest) if name.endswith(".tmp")]

    def test_t38_loaded_rows_are_taken_out_of_a_file_that_holds_other_rows_too(self) -> None:
        self._loaded(a=_rows("a", 2))
        kept = _rows("n", 2)
        x = self._envelope("x.json", [_row("a-1")] + kept, attempts=0, note="kept")
        before = json.loads(x.read_bytes())
        result = self._run(deadline_in=10)  # sealed, with too little time left to upload
        self.assertEqual(result.held, frozenset({"x.json"}))
        self.assertEqual(self._handled(), (1, 0))
        # The file is the same envelope without the loaded row, written whole.
        self.assertEqual(json.loads(x.read_bytes()), dict(before, rows=kept))
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(x.stat().st_mode), 0o600)
        self.assertEqual(self._temp_files(), [])
        # The batch is sealed from what is left.
        self.assertEqual(self._manifest()["files"], [{
            "name": "x.json",
            "rows_sha256": _rows_sha256(kept),
            "rows": 2,
            "row_ids": _row_ids(kept),
            "row_digests": _row_digests(kept),
        }])
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._handled(), (0, 0))
        self.assertEqual((self.stats["rows_sent"], self.stats["files_drained"]), (2, 1))
        self.assertEqual(self._upload_rows(), [["a-0", "a-1"], ["n-0", "n-1"]])
        self._assert_loaded_once(["a-0", "a-1", "n-0", "n-1"])

    def test_t38_a_file_of_loaded_rows_alone_is_removed_whatever_its_name(self) -> None:
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                self._fresh()
                self._loaded(a=_rows("a", 2))
                requests = len(self.server.requests)
                # Another name, and the rows in another order.
                self._envelope("x.json", [_row("a-1"), _row("a-0")])
                self.assertEqual(self._run(enabled=enabled, force=True), _DONE)
                self.assertEqual(self._handled(), (2, 1))
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(len(self.server.requests), requests)
                self._assert_loaded_once(["a-0", "a-1"])

    def test_t38_a_disabled_call_takes_them_out_before_insert_all_gets_the_file(self) -> None:
        self._loaded(a=_rows("a", 2))
        requests = len(self.server.requests)
        x = self._envelope("x.json", [_row("a-0"), _row("n-0")])
        y = self._envelope("y.json", [_row("m-0")])
        untouched = y.read_bytes()
        self.assertEqual(
            self._run(enabled=False), BatchPass((x, y), frozenset(), None, False, True)
        )
        self.assertEqual(self._handled(), (1, 0))
        self.assertEqual(self._rows_of("x.json"), ["n-0"])
        self.assertEqual(y.read_bytes(), untouched)
        self.assertEqual(self._temp_files(), [])
        # Nothing is left to take out: the next call writes no file.
        left = x.read_bytes()
        self.assertEqual(
            self._run(enabled=False), BatchPass((x, y), frozenset(), None, False, False)
        )
        self.assertEqual(self._handled(), (0, 0))
        self.assertEqual(x.read_bytes(), left)
        self.assertEqual(len(self.server.requests), requests)

    def test_t38_a_file_with_a_row_of_the_batch_in_flight_waits_for_its_end(self) -> None:
        self._envelope("a.json", _rows("a", 2))
        self.server.running_gets = 100
        self._run(deadline_in=40)
        self.assertEqual(self._manifest()["state"], "submitted")
        # The transport is switched off, and the hook recovers its outbox into
        # other files while the job runs.
        x = self._envelope("x.json", [_row("a-1"), _row("n-0")])
        y = self._envelope("y.json", [_row("m-0")])
        result = self._run(enabled=False, deadline_in=5)
        # insertAll would send a-1, and the job may load it: the file waits.
        self.assertEqual((result.delegate, result.held), ((y,), frozenset({"a.json", "x.json"})))
        self.assertEqual(self._rows_of("x.json"), ["a-1", "n-0"])
        self.assertEqual(self._handled(), (0, 0))
        self.server.running_gets = 0
        self.assertEqual(
            self._run(enabled=False), BatchPass((x, y), frozenset(), None, False, True)
        )
        self.assertEqual(self.stats["rows_sent"], 2)
        self.assertEqual(self._handled(), (1, 0))
        self.assertEqual(self._rows_of("x.json"), ["n-0"])
        self._assert_loaded_once(["a-0", "a-1"])

    def test_t38_a_file_left_to_insert_all_is_compared_with_the_batch_of_the_call(self) -> None:
        bad = _row("bad-0", content_parts=[{"text": "part"}])  # no load job carries it
        for case in ("the job ends in the call", "the job is still running"):
            with self.subTest(case):
                self._fresh()
                self._envelope("a.json", _rows("a", 2))
                x = self._envelope("x.json", [_row("a-1"), bad])
                if case == "the job ends in the call":
                    self.server.reply_done = True
                    result = self._run()
                else:
                    self.server.running_gets = 100
                    result = self._run(deadline_in=40)
                    # insertAll would send a-1 while the job may load it.
                    self.assertEqual(
                        (result.delegate, result.held), ((), frozenset({"a.json", "x.json"}))
                    )
                    self.assertEqual(self._rows_of("x.json"), ["a-1", "bad-0"])
                    self.server.running_gets = 0
                    # The batch ends; the file is read by the call after this one.
                    self.assertEqual(
                        self._run(), BatchPass((), frozenset(), self.clock.mono, True, True)
                    )
                    result = self._run()
                self.assertEqual(result, BatchPass((x,), frozenset(), None, False, True))
                self.assertEqual(self._rows_of("x.json"), ["bad-0"])
                self.assertEqual(self._handled(), (1, 0))
                self._assert_loaded_once(["a-0", "a-1"])

    def test_t38_the_files_of_a_handed_over_destination_are_screened_as_well(self) -> None:
        self._loaded(a=[_row("a-0")])
        b = self._envelope("b.json", [_row("b-0")])
        self.server.faults["upload"].append(_NO_JOBS)
        self.assertEqual(self._run(), BatchPass((b,), frozenset(), None, False, True))
        self.assertEqual(self._manifest()["state"], "delegated")
        x = self._envelope("x.json", [_row("a-0"), _row("n-0")])
        self.assertEqual(self._run(), BatchPass((b, x), frozenset(), None, False, True))
        self.assertEqual(self._handled(), (1, 0))
        self.assertEqual((self._rows_of("b.json"), self._rows_of("x.json")), (["b-0"], ["n-0"]))
        self.assertEqual(self._table_ids(), ["a-0"])

    def test_t38_one_job_does_not_carry_the_same_row_twice(self) -> None:
        # The hook was stopped while it wrote its files again: a-1 is in both.
        self._envelope("a.json", _rows("a", 2))
        self._envelope("b.json", [_row("a-1"), _row("b-0")])
        self.server.reply_done = True
        self.assertEqual(self._run(force=True), _DONE)
        # The second file waited for the end of the first batch.
        self.assertEqual(self._upload_rows(), [["a-0", "a-1"], ["b-0"]])
        self.assertEqual(self._handled(), (1, 0))
        self.assertEqual(self._pending_names(), [])
        self._assert_loaded_once(["a-0", "a-1", "b-0"])

    def test_t38_a_batch_that_ends_in_a_call_is_known_to_the_rest_of_that_call(self) -> None:
        # The record lists an older batch, so its rows are looked up before the
        # first batch of this call is sealed.
        self._loaded(p=[_row("p-0")])
        self._envelope("a.json", _rows("a", 2))
        self._envelope("b.json", [_row("a-1"), _row("b-0")])
        self.assertEqual(self._run(force=True), _DONE)
        # The rows that batch loaded are looked up anew before the next one is sealed.
        self.assertEqual(self._upload_rows(), [["p-0"], ["a-0", "a-1"], ["b-0"]])
        self.assertEqual(self._handled(), (1, 0))
        self.assertEqual(self._pending_names(), [])
        self._assert_loaded_once(["p-0", "a-0", "a-1", "b-0"])

    def test_t38_a_row_is_known_by_its_event_id_whatever_else_it_holds(self) -> None:
        bid = "20261230T050000Z-priv"
        self._envelope(f"{bid}-b000-{'0' * 16}.json", [_row("a-0")])
        self.server.reply_done = True
        self.assertEqual(self._run(force=True), _DONE)
        # Written again from the same outbox batch after the privacy mode changed:
        # the same event, other content.
        redacted = _row(
            "a-0",
            content=json.dumps({"text": "[redacted]"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
        )
        self._envelope(f"{bid}-b001-{'1' * 16}.json", [redacted, _row("n-0")])
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self._handled(), (1, 0))
        self.assertEqual(self._upload_rows(), [["a-0"], ["n-0"]])

    def test_t38_the_same_event_id_in_another_table_is_another_row(self) -> None:
        self._loaded(a=[_row("a-0")])
        other = dict(_DESTINATION, table="other_events")
        self._envelope("x.json", [_row("a-0")], destination=other)
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self._handled(), (0, 0))
        self.assertEqual(self._upload_rows(), [["a-0"], ["a-0"]])

    def test_t38_a_row_without_an_event_id_is_known_by_its_line(self) -> None:
        def rows(*spans: str) -> list[dict[str, Any]]:
            return [_row("", span_id=span * 16) for span in spans]

        self._loaded(a=rows("1", "2"))
        self._envelope("x.json", rows("2", "3"))
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self._handled(), (1, 0))
        with self.server.lock:
            spans = [row["span_id"][0] for row in self.server.table]
        self.assertEqual(spans, ["1", "2", "3"])

    def test_t38_rows_in_dead_letter_are_taken_out_and_a_replay_sends_them(self) -> None:
        (copy,) = self._dead_lettered(a=_rows("a", 2))
        kept = copy.read_bytes()
        self._envelope("x.json", [_row("a-1"), _row("a-0")])
        self.assertEqual(self._run(force=True), _DONE)
        # The rows wait in dead-letter: no second copy of them, and no second job.
        self.assertEqual(self._handled(), (2, 1))
        self.assertEqual(self._upload_ids(), [_JOB0])
        self.assertEqual(sorted((self.dest / spool.DEAD_LETTER_DIRNAME).iterdir()), [copy])
        self.assertEqual(copy.read_bytes(), kept)
        # A replay sends them: its file names the copy it was made from.
        self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 2)
        (replay,) = self._pending()
        self.assertEqual(json.loads(replay.read_bytes())["replayed_from"], copy.name)
        self._age(replay, 400)
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._handled(), (0, 0))
        self._assert_loaded_once(["a-0", "a-1"])
        # Loaded now: no file sends them again, and a replay file does not either.
        self._envelope("y.json", _rows("a", 2))
        self._envelope("replay-0.json", [_row("a-0")], replayed_from="dl-0.json")
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self._handled(), (3, 2))
        self._assert_loaded_once(["a-0", "a-1"])

    def test_t38_a_dead_letter_file_put_back_by_hand_is_sent(self) -> None:
        (copy,) = self._dead_lettered(a=[_row("a-0")])
        back = self.dest / "back.json"
        os.replace(copy, back)  # the envelope says when its rows were set aside
        self.assertIn("quarantined_at", json.loads(back.read_bytes()))
        self._age(back, 400)
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._handled(), (0, 0))
        self.assertEqual((self.stats["rows_sent"], self.stats["files_drained"]), (1, 1))
        self._assert_loaded_once(["a-0"])

    def test_t42_a_dead_letter_file_put_back_under_its_old_name_is_sent(self) -> None:
        (copy,) = self._dead_lettered(a=[_row("a-0")])
        # The name and the rows the record lists for the batch that failed.
        back = self.dest / "a.json"
        os.replace(copy, back)
        self.assertIn("quarantined_at", json.loads(self._age(back, 400).read_bytes()))
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self._handled(), (0, 0))
        self.assertEqual((self.stats["rows_sent"], self.stats["files_drained"]), (1, 1))
        self._assert_loaded_once(["a-0"])
        # Loaded now: the same file, put back once more, sends nothing.
        self._envelope("a.json", [_row("a-0")], quarantined_at=5.0)
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self._handled(), (1, 1))
        self.assertEqual(self._pending_names(), [])
        self._assert_loaded_once(["a-0"])

    def test_t42_a_disabled_call_leaves_such_a_file_to_insert_all(self) -> None:
        (copy,) = self._dead_lettered(a=[_row("a-0")])
        back = self.dest / "a.json"
        os.replace(copy, back)
        content = self._age(back, 400).read_bytes()
        requests = len(self.server.requests)
        # The caller's insertAll path sends the file, as it is.
        self.assertEqual(
            self._run(enabled=False), BatchPass((back,), frozenset(), None, False, False)
        )
        self.assertEqual(self._handled(), (0, 0))
        self.assertEqual(back.read_bytes(), content)
        self.assertEqual(len(self.server.requests), requests)

    def test_t42_a_replay_file_with_the_name_and_rows_of_an_ended_file_is_sent(self) -> None:
        self._dead_lettered(a=[_row("a-0")])
        self._envelope("a.json", [_row("a-0")], replayed_from="dl-0.json")
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self._handled(), (0, 0))
        self.assertEqual((self.stats["rows_sent"], self.stats["files_drained"]), (1, 1))
        self._assert_loaded_once(["a-0"])

    def test_t42_a_dry_run_file_named_as_an_ended_file_is_left_alone(self) -> None:
        cases = {"loaded": self._loaded, "dead-lettered": self._dead_lettered}
        for (name, end), enabled in ((c, e) for c in cases.items() for e in (True, False)):
            with self.subTest(name, enabled=enabled):
                self._fresh()
                end(a=[_row("a-0")])
                x = self._envelope("a.json", [_row("a-0")], dry_run=True)
                before = x.read_bytes()
                requests = len(self.server.requests)
                # The caller's dry-run guard decides on it: it comes back as it is.
                self.assertEqual(
                    self._run(enabled=enabled, force=True),
                    BatchPass((x,), frozenset(), None, False, False),
                )
                self.assertEqual(x.read_bytes(), before)
                self.assertEqual(self._handled(), (0, 0))
                self.assertEqual(len(self.server.requests), requests)

    def test_t38_the_record_holds_no_more_rows_than_the_cap(self) -> None:
        cap = mock.patch.object(batch_exporter, "COMPLETED_MAX_ROWS", 3)
        cap.start()
        self.addCleanup(cap.stop)

        def listed() -> list[list[str]]:
            return [names for _, _, names in self._record_jobs()]

        self._loaded(a=_rows("a", 2))
        self._loaded(b=[_row("b-0")])
        self.assertEqual(listed(), [["a.json"], ["b.json"]])
        self._loaded(c=[_row("c-0")])  # four rows: the oldest batch leaves
        self.assertEqual(listed(), [["b.json"], ["c.json"]])
        self._loaded(d=_rows("d", 5))  # a batch larger than the cap is listed whole, alone
        self.assertEqual(listed(), [["d.json"]])
        self._envelope("x.json", [_row("d-4"), _row("a-0")])
        self.assertEqual(self._run(force=True), _DONE)
        # The last row of the newest batch is still known; a row that left is not.
        self.assertEqual(self._handled(), (1, 0))
        self.assertEqual(self._upload_rows()[-1], ["a-0"])
        self.assertEqual(self._table_ids().count("d-4"), 1)

    def test_t38_a_file_that_cannot_be_written_again_holds_every_file(self) -> None:
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                self._fresh()
                self._loaded(a=[_row("a-0")])
                x = self._envelope("x.json", [_row("a-0"), _row("n-0")])
                y = self._envelope("y.json", [_row("m-0")])
                before = x.read_bytes()
                requests = len(self.server.requests)
                with self._failing_io("_rewrite_pending", 1):
                    result = _run_without_oserror(self, enabled=enabled, force=True)
                # x.json still holds a loaded row: the caller gets no file to send.
                self.assertEqual(
                    (result.delegate, result.held), ((), frozenset({"x.json", "y.json"}))
                )
                note = self.stats["last_error"] or ""
                self.assertTrue(note.startswith("load_job_io_error: "), note)
                self.assertEqual(x.read_bytes(), before)
                self.assertEqual(self._temp_files(), [])
                self.assertEqual(len(self.server.requests), requests)
                self.clock.advance(700)
                result = self._run(enabled=enabled, force=True)
                self.assertEqual(self._handled(), (1, 0))
                if enabled:
                    self.assertEqual(result, _DONE)
                    self.assertEqual(self._upload_rows()[-1], ["n-0", "m-0"])
                else:
                    self.assertEqual(result, BatchPass((x, y), frozenset(), None, False, True))
                    self.assertEqual(self._rows_of("x.json"), ["n-0"])
                self.assertEqual(self._table_ids().count("a-0"), 1)

    def test_t38_a_file_that_cannot_be_read_again_holds_every_file(self) -> None:
        cases = {
            "some rows are listed": [_row("a-0"), _row("n-0")],
            "every row is listed": [_row("a-0")],
        }
        real_read = spool._open_regular_nofollow_read
        real_move = batch_exporter._move_aside
        claim_to_fail: dict[str, str] = {"name": ""}

        def flaky_read(path: Path, *args: Any, **kwargs: Any) -> bytes:
            if claim_to_fail["name"] and Path(path).name == claim_to_fail["name"]:
                claim_to_fail["name"] = ""
                cause = OSError(errno.EMFILE, "Too many open files")
                raise spool.SpoolSecurityError(f"Cannot safely open {path}: {cause}") from cause
            return real_read(path, *args, **kwargs)

        def move_then_fail_read(dest_dir: Path, filename: str, *args: Any, **kwargs: Any) -> Any:
            claimed = real_move(dest_dir, filename, *args, **kwargs)
            if claimed is not None and filename == "x.json":
                claim_to_fail["name"] = claimed.name
            return claimed

        for (name, rows), enabled in ((c, e) for c in cases.items() for e in (True, False)):
            with self.subTest(name, enabled=enabled):
                self._fresh()
                self._loaded(a=[_row("a-0")])
                x = self._envelope("x.json", rows)
                self._envelope("y.json", [_row("m-0")])
                before = x.read_bytes()
                requests = len(self.server.requests)
                claim_to_fail["name"] = ""
                with (
                    mock.patch.object(spool, "_open_regular_nofollow_read", flaky_read),
                    mock.patch.object(batch_exporter, "_move_aside", move_then_fail_read),
                ):
                    result = _run_without_oserror(self, enabled=enabled, force=True)
                # Whether the file changed is not known: nothing is decided from it.
                self.assertEqual(
                    (result.delegate, result.held), ((), frozenset({"x.json", "y.json"}))
                )
                note = self.stats["last_error"] or ""
                self.assertTrue(note.startswith("load_job_io_error: "), note)
                self.assertEqual(x.read_bytes(), before)
                self.assertEqual(self._handled(), (0, 0))
                self.assertEqual(self._temp_files(), [])
                self.assertEqual(len(self.server.requests), requests)
                self.clock.advance(700)
                result = self._run(enabled=enabled, force=True)
                self.assertEqual(self._handled(), (1, 0 if len(rows) > 1 else 1))
                if enabled:
                    self.assertEqual(result, _DONE)
                self.assertEqual(self._table_ids().count("a-0"), 1)

    def test_t38_a_file_the_hook_writes_meanwhile_is_left_for_the_next_call(self) -> None:
        cases = {
            "some rows are listed": [_row("a-0"), _row("n-0")],
            "every row is listed": [_row("a-0")],
        }
        for (name, rows), enabled in ((c, e) for c in cases.items() for e in (True, False)):
            with self.subTest(name, enabled=enabled):
                self._fresh()
                self._loaded(a=[_row("a-0")])
                self._envelope("x.json", rows)
                later = rows + [_row("late-0")]
                real_move = batch_exporter._move_aside

                def move_after_write(
                    dest_dir: Path, filename: str, *args: Any, **kwargs: Any
                ) -> Any:
                    # The hook writes the file once more, right before it is claimed.
                    if filename == "x.json":
                        self._envelope("x.json", later)
                    return real_move(dest_dir, filename, *args, **kwargs)

                batch_exporter.request_flush(self.dest)
                with mock.patch.object(batch_exporter, "_move_aside", move_after_write):
                    result = self._run(enabled=enabled)
                # Nothing was written or removed, and the next call is due now.
                held = frozenset() if enabled else frozenset({"x.json"})
                self.assertEqual(result, BatchPass((), held, self.clock.mono, True, False))
                # The file still waits, so the request to send everything stays.
                self.assertTrue((self.dest / batch_exporter.FLUSH_MARKER_FILENAME).exists())
                self.assertEqual(
                    json.loads((self.dest / "x.json").read_bytes())["rows"], later
                )
                self.assertEqual(self._handled(), (0, 0))
                self.assertEqual(self._temp_files(), [])
                self.assertEqual(self._run(), _DONE)
                self.assertFalse((self.dest / batch_exporter.FLUSH_MARKER_FILENAME).exists())
                self.assertEqual(self._handled(), (1, 0))
                self.assertEqual(
                    self._upload_rows()[-1], [row["event_id"] for row in later[1:]]
                )
                self.assertEqual(self._table_ids().count("a-0"), 1)

    def test_t38_a_row_that_only_ascii_json_can_hold_is_written_again(self) -> None:
        # A lone surrogate: the file holds its escape, and UTF-8 cannot encode it.
        odd = _row("odd-0", error_message="\ud800")
        self._loaded(a=[_row("a-0")])
        envelope = self._envelope_dict([_row("a-0"), odd])
        x = self._write_raw("x.json", json.dumps(envelope).encode("ascii"))
        self.assertEqual(self._run(), BatchPass((x,), frozenset(), None, False, True))
        self.assertEqual(self._handled(), (1, 0))
        self.assertEqual(json.loads(x.read_bytes()), dict(envelope, rows=[odd]))
        self.assertEqual(self._temp_files(), [])

    def test_t38_a_file_that_is_not_an_envelope_of_rows_is_not_screened(self) -> None:
        listed = [_row("a-0")]
        cases: dict[str, Any] = {
            "not JSON": b"{oops",
            "no rows": self._envelope_dict([]),
            "rows that are not a list": self._envelope_dict({"0": _row("a-0")}),
            "a dry run": self._envelope_dict(listed, dry_run=True),
            "no destination": self._envelope_dict(listed, destination={}),
        }
        for name, content in cases.items():
            with self.subTest(name):
                self._fresh()
                self._loaded(a=[_row("a-0")])
                data = content if isinstance(content, bytes) else json.dumps(content).encode()
                x = self._write_raw("x.json", data)
                # The caller's own path decides on such a file: it comes back as it is.
                self.assertEqual(
                    self._run(enabled=False), BatchPass((x,), frozenset(), None, False, False)
                )
                self.assertEqual(x.read_bytes(), data)
                self.assertEqual(self._handled(), (0, 0))

    def test_t42_a_file_that_cannot_be_read_goes_to_insert_all_while_nothing_is_listed(
        self,
    ) -> None:
        # No batch has ended here and none is on its way: there is no row to look for.
        x = self._envelope("x.json", [_row("a-0")])
        switch = self._unreadable("x.json")
        switch["on"] = True
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                self.assertEqual(
                    self._run(enabled=enabled, force=True),
                    BatchPass((x,), frozenset(), None, False, False),
                )
                self.assertFalse(self.stats["last_error"])
                self.assertEqual(self.server.requests, [])

    def test_t42_a_file_that_cannot_be_read_waits_while_the_record_lists_rows(self) -> None:
        switch = self._unreadable("x.json")
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                self._fresh()
                self._loaded(a=[_row("a-0")])
                x = self._envelope("x.json", [_row("a-0"), _row("n-0")])
                y = self._envelope("y.json", [_row("m-0")])
                before = x.read_bytes()
                switch["on"] = True
                with mock.patch("random.uniform", side_effect=lambda low, high: high):
                    result = _run_without_oserror(self, enabled=enabled, force=True)
                switch["on"] = False
                # x.json may hold rows that are loaded: insertAll does not get it, and
                # the call is to be made again soon. The other file goes its way.
                sent = () if enabled else (y,)
                wake_at = self.clock.mono + 1.0
                self.assertEqual(
                    result, BatchPass(sent, frozenset({"x.json"}), wake_at, False, enabled)
                )
                note = self.stats["last_error"] or ""
                self.assertTrue(note.startswith("load_job_read_error: "), note)
                self.assertEqual(self.stats.get("files_retried"), 1)
                self.assertEqual(x.read_bytes(), before)
                self.assertEqual(self._handled(), (0, 0))
                # Once it can be read, the loaded row is taken out of it.
                self.clock.advance(700)
                result = self._run(enabled=enabled, force=True)
                self.assertEqual(self._handled(), (1, 0))
                if enabled:
                    self.assertEqual(result, _DONE)
                    self.assertEqual(self._upload_rows(), [["a-0"], ["m-0"], ["n-0"]])
                else:
                    self.assertEqual(result, BatchPass((x, y), frozenset(), None, False, True))
                    self.assertEqual(self._rows_of("x.json"), ["n-0"])
                self.assertEqual(self._table_ids().count("a-0"), 1)

    def test_t42_a_file_that_cannot_be_read_waits_while_a_batch_is_on_its_way(self) -> None:
        switch = self._unreadable("x.json")
        both = frozenset({"a.json", "x.json"})
        for case in ("sealed by an earlier call", "sealed by this call"):
            with self.subTest(case):
                self._fresh()
                self._envelope("a.json", _rows("a", 2))
                self.server.running_gets = 100
                earlier = case == "sealed by an earlier call"
                if earlier:
                    self._run(deadline_in=40)
                    self.assertEqual(self._manifest()["state"], "submitted")
                x = self._envelope("x.json", [_row("a-1"), _row("n-0")])
                switch["on"] = True
                if earlier:
                    result = _run_without_oserror(self, enabled=False, deadline_in=5)
                else:
                    result = _run_without_oserror(self, deadline_in=40)
                self.assertEqual(self._manifest()["state"], "submitted")
                self.assertIsNone(self._record())
                # The job may load a-1, and x.json may hold it: insertAll does not get it.
                self.assertEqual((result.delegate, result.held), ((), both))
                note = self.stats["last_error"] or ""
                self.assertTrue(note.startswith("load_job_read_error: "), note)
                # Such files have a back-off of their own, and no other one is set.
                gate = dict(batch_exporter._MEMORY_BACKOFF)
                self.assertEqual(list(gate), [str(self.dest) + "\0unread"])
                self.assertEqual([failures for failures, _ in gate.values()], [1])
                # A call that comes before that wait is over holds the file as well,
                # and does not make the wait longer. (It has no time to ask for the
                # job: a call that waits for the job past that time is no early one.)
                again = _run_without_oserror(self, enabled=False, deadline_in=1)
                self.assertEqual((again.delegate, again.held), ((), both))
                note = self.stats["last_error"] or ""
                self.assertTrue(note.startswith("load_job_read_error: "), note)
                self.assertEqual(dict(batch_exporter._MEMORY_BACKOFF), gate)
                switch["on"] = False
                self.assertEqual(self._rows_of("x.json"), ["a-1", "n-0"])
                # The job ends, and the file can be read: the row it loaded is taken out.
                self.server.running_gets = 0
                self.clock.advance(700)
                self.assertEqual(
                    self._run(enabled=False), BatchPass((x,), frozenset(), None, False, True)
                )
                self.assertEqual(self._rows_of("x.json"), ["n-0"])
                self._assert_loaded_once(["a-0", "a-1"])
                # No file was found unreadable: no wait is left for a later call.
                self.assertEqual(batch_exporter._MEMORY_BACKOFF, {})

    def test_t44_the_wait_for_such_a_file_grows_while_the_transport_is_off(self) -> None:
        self._loaded(a=[_row("a-0")])
        x = self._envelope("x.json", [_row("a-0"), _row("n-0")])
        y = self._envelope("y.json", [_row("m-0")])
        switch = self._unreadable("x.json")
        switch["on"] = True
        held = frozenset({"x.json"})
        cap = batch_exporter.MAX_BACKOFF_S
        step = 0.0
        with mock.patch("random.uniform", side_effect=lambda low, high: high):
            for failures in range(1, 12):
                step = min(cap, 2.0 ** (failures - 1))
                with self.subTest(failures=failures):
                    # y.json goes its way each time. x.json waits, and the call is to
                    # be made again after a wait twice as long as the one before.
                    wake_at = self.clock.mono + step
                    result = _run_without_oserror(self, enabled=False)
                    self.assertEqual(result, BatchPass((y,), held, wake_at, False, False))
                    self.assertEqual(self.stats.get("files_retried"), 1)
                    gate = dict(batch_exporter._MEMORY_BACKOFF)
                    self.assertEqual(list(gate.values()), [(failures, wake_at)])
                    # A call that comes before that wait is over does not make it longer.
                    self.clock.advance(step / 2)
                    early = _run_without_oserror(self, enabled=False)
                    self.assertEqual(early, BatchPass((y,), held, wake_at, False, False))
                    self.assertFalse(self.stats.get("files_retried"))
                    self.assertEqual(dict(batch_exporter._MEMORY_BACKOFF), gate)
                    note = self.stats["last_error"] or ""
                    self.assertTrue(note.startswith("load_job_read_error: "), note)
                    self.clock.advance(step / 2)
            self.assertEqual(step, cap)
            _run_without_oserror(self, enabled=False)
            self.assertEqual(len(batch_exporter._MEMORY_BACKOFF), 1)
            # The file can be read again, before that wait is over: the loaded row is
            # taken out of it, nothing waits, and no wait is left for a later call.
            self.clock.advance(1)
            switch["on"] = False
            self.assertEqual(
                self._run(enabled=False), BatchPass((x, y), frozenset(), None, False, True)
            )
            self.assertEqual(self._rows_of("x.json"), ["n-0"])
            self.assertEqual(batch_exporter._MEMORY_BACKOFF, {})
            # So a file that cannot be read after that waits for the first step again.
            switch["on"] = True
            again = _run_without_oserror(self, enabled=False)
            self.assertEqual(again, BatchPass((y,), held, self.clock.mono + 1.0, False, False))

    def test_t38_a_file_that_is_gone_is_not_given_back(self) -> None:
        self._loaded(a=[_row("a-0")])
        x = self._envelope("x.json", [_row("a-0")])
        # A file that went away since the caller listed it is not given back.
        ghost = self.dest / "ghost.json"
        self.assertEqual(
            self._run(enabled=False, pending=[ghost, x]),
            BatchPass((), frozenset(), None, False, True),
        )
        self.assertEqual(self._handled(), (1, 1))

    @unittest.skipUnless(os.name == "posix", "symlinks need POSIX")
    def test_t42_a_file_of_another_kind_is_left_to_insert_all(self) -> None:
        self._loaded(a=[_row("a-0")])
        target = self.root / "elsewhere.json"
        target.write_bytes(json.dumps(self._envelope_dict([_row("a-0")])).encode("ascii"))
        link = self.dest / "x.json"
        os.symlink(target, link)
        # Not a file the hook wrote, and it will not become one: the caller's own
        # path refuses it. It is not read through, and not held.
        self.assertEqual(
            self._run(enabled=False, pending=[link]),
            BatchPass((link,), frozenset(), None, False, False),
        )
        self.assertFalse(self.stats["last_error"])
        self.assertTrue(link.is_symlink())
        self.assertEqual(self._handled(), (0, 0))

    @unittest.skipUnless(os.name == "posix", "the name is not one a Windows file can have")
    def test_t38_a_file_with_an_unsafe_name_is_not_screened(self) -> None:
        self._loaded(a=[_row("a-0")])
        x = self._envelope("x\\y.json", [_row("a-0")])
        before = x.read_bytes()
        self.assertEqual(
            self._run(enabled=False, pending=[x]), BatchPass((x,), frozenset(), None, False, False)
        )
        self.assertEqual(x.read_bytes(), before)

    def test_t38_the_id_of_a_row(self) -> None:
        destination = (_PROJECT, _DATASET, _TABLE, True, None)
        prefix = f"{_PROJECT}\0{_DATASET}\0{_TABLE}\0".encode("ascii")

        def ids(rows: list[Any], where: Any = destination) -> list[str]:
            return batch_exporter._row_ids(where, rows, batch_exporter._lines(rows))

        def digest(mark: bytes) -> str:
            return hashlib.sha256(prefix + mark).hexdigest()[:24]

        # The id spelled out at the top of this file is the digest of the event id.
        self.assertEqual(digest(b"e\0a-0"), _ID_A0)
        self.assertEqual(ids([_row("a-0")]), [_ID_A0])
        self.assertEqual(ids([_row("a-0", status="ERROR"), _row("a-1")]), [_ID_A0, _row_id("a-1")])
        # A row a load job does not carry has the id of its event all the same.
        bad = _row("a-0", content_parts=[{"text": "part"}])
        self.assertEqual(batch_exporter._lines([_row("a-0"), bad]), [_LINE_A0, None])
        self.assertEqual(ids([bad]), [_ID_A0])
        # Every part of the destination table is in the id.
        others = {
            ids([_row("a-0")], (project, dataset, table, True, None))[0]
            for project, dataset, table in (
                ("other-proj", _DATASET, _TABLE),
                (_PROJECT, "other_dataset", _TABLE),
                (_PROJECT, _DATASET, "other_events"),
                # Not the same table, though the three names joined read the same.
                (_PROJECT + "\0" + _DATASET, _TABLE, ""),
            )
        }
        self.assertEqual(len(others | {_ID_A0}), 5)
        # Without an event id, a row is known by its NDJSON line.
        for missing in (None, "", 7, ["a-0"]):
            with self.subTest(event_id=missing):
                row = dict(_row("a-0"), event_id=missing)
                line = batch_exporter.ndjson_line(row)
                self.assertEqual(ids([row]), [digest(b"r\0" + line)])
        # With neither, it has no id, and is never taken for another row.
        self.assertEqual(ids([_row("", content_parts=[{"text": "part"}]), "text"]), ["", ""])
        self.assertEqual(batch_exporter._split_ids(_ID_A0 + "0" * 24), [_ID_A0, "0" * 24])
        self.assertEqual(batch_exporter._split_ids(""), [])

    def test_t42_an_event_id_of_blanks_alone_is_an_id_as_insert_all_sends_it(self) -> None:
        destination = (_PROJECT, _DATASET, _TABLE, True, None)
        prefix = f"{_PROJECT}\0{_DATASET}\0{_TABLE}\0".encode("ascii")
        seen = set()
        for blank in (" ", "  ", "\t", " \n"):
            with self.subTest(event_id=blank):
                row = _row(blank)
                # insertAll sends such an id as the insertId, as it is ...
                (sent,) = json.loads(bigquery_rest.build_insert_all_body([row]))["rows"]
                self.assertEqual(sent["insertId"], blank)
                # ... so here too the row is known by it, and not by its line.
                ids = batch_exporter._row_ids(destination, [row], batch_exporter._lines([row]))
                mark = b"e\0" + blank.encode("utf-8")
                self.assertEqual(ids, [hashlib.sha256(prefix + mark).hexdigest()[:24]])
                seen.update(ids)
        self.assertEqual(len(seen), 4)

    # -- T45 -------------------------------------------------------------------

    # What the caller keeps in a file while it has rows of it to write to dead-letter.
    _WAITING = [{"rows": [_row("bad-0")], "reason": "rejected"}]

    def test_t45_listed_rows_are_taken_out_of_a_file_with_rows_waiting_for_dead_letter(
        self,
    ) -> None:
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                self._fresh()
                self._loaded(a=_rows("a", 2))
                # n-0 is in the file twice, as an import can write it.
                rows = [_row("a-1"), _row("n-0"), _row("n-0", status="ERROR")]
                x = self._envelope("x.json", rows, attempts=2, pending_dead_letters=self._WAITING)
                before = json.loads(x.read_bytes())
                # The loaded row is taken out. No batch is sealed from such a file:
                # it keeps each other row, and insertAll gets it.
                self.assertEqual(
                    self._run(enabled=enabled, force=True),
                    BatchPass((x,), frozenset(), None, False, True),
                )
                self.assertEqual(json.loads(x.read_bytes()), dict(before, rows=rows[1:]))
                self.assertEqual(self._handled(), (1, 0))
                self.assertEqual(self._temp_files(), [])
                self.assertIsNone(self._manifest())
                self.assertEqual(self._upload_rows(), [["a-0", "a-1"]])

    def test_t45_such_a_file_stays_when_no_row_is_left_in_it(self) -> None:
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                self._fresh()
                self._loaded(a=_rows("a", 2))
                x = self._envelope(
                    "x.json", [_row("a-1"), _row("a-0")], pending_dead_letters=self._WAITING
                )
                before = json.loads(x.read_bytes())
                self.assertEqual(
                    self._run(enabled=enabled, force=True),
                    BatchPass((x,), frozenset(), None, False, True),
                )
                # Written again with no rows, and not removed: the caller writes the
                # rows that wait in it to dead-letter.
                self.assertEqual(self._pending_names(), ["x.json"])
                self.assertEqual(json.loads(x.read_bytes()), dict(before, rows=[]))
                self.assertEqual(self._handled(), (2, 0))
                self.assertEqual(self._temp_files(), [])
                # Nothing is left to take out: the next call writes no file.
                left = x.read_bytes()
                self.assertEqual(
                    self._run(enabled=enabled, force=True),
                    BatchPass((x,), frozenset(), None, False, False),
                )
                self.assertEqual(x.read_bytes(), left)
                self.assertEqual(self._handled(), (0, 0))
                self.assertEqual(len(self._uploads()), 1)

    def test_t45_a_row_of_an_uncertain_batch_leaves_such_a_file_for_the_copy(self) -> None:
        row = _row("a-0")
        listed = {
            "name": "a.json", "rows_sha256": _rows_sha256([row]), "rows": 1,
            "row_ids": _row_ids([row]), "copied": "",
        }
        batch = {
            "job_id": _JOB0, "outcome": "uncertain", "completed_at": self.clock.wall - 90,
            "job_project": _PROJECT, "location": "EU", "files": [listed],
        }
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                self._fresh()
                spool.write_envelope_atomic(
                    self.dest, {"version": 2, "batches": [batch]}, filename=_COMPLETED
                )
                x = self._envelope("x.json", [row], pending_dead_letters=self._WAITING)
                before = json.loads(x.read_bytes())
                self.assertEqual(
                    self._run(enabled=enabled, force=True),
                    BatchPass((x,), frozenset(), None, False, True),
                )
                # The job may have loaded the row: it is in the copy of its batch, and
                # insertAll does not get it. What waits for dead-letter is not copied.
                (copy,) = self._uncertain()
                self.assertEqual((copy["rows"], copy["job_id"]), ([row], _JOB0))
                self.assertNotIn("pending_dead_letters", copy)
                self.assertEqual(json.loads(x.read_bytes()), dict(before, rows=[]))
                self.assertEqual((self._handled(), self.stats.get("rows_uncertain")), ((0, 0), 1))
                self.assertEqual(self.server.requests, [])

    def test_t45_such_a_file_waits_while_a_row_of_it_is_in_the_batch_on_its_way(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        x = self._envelope("x.json", [_row("a-0")], pending_dead_letters=self._WAITING)
        before = x.read_bytes()
        result = self._run(deadline_in=10)  # sealed, with too little time left to upload
        self.assertEqual([entry["name"] for entry in self._manifest()["files"]], ["a.json"])
        # insertAll would send a-0, and the job may load it: the file waits.
        self.assertEqual((result.delegate, result.held), ((), frozenset({"a.json", "x.json"})))
        self.assertEqual(x.read_bytes(), before)
        self.server.reply_done = True
        self.assertEqual(self._run(force=True), BatchPass((x,), frozenset(), None, False, True))
        self.assertEqual(self._rows_of("x.json"), [])
        self.assertEqual(self._handled(), (1, 0))
        self._assert_loaded_once(["a-0"])

    @unittest.skipUnless(os.name == "posix", "symbolic links and modes need POSIX")
    def test_t45_a_destination_directory_that_is_not_safe_holds_every_file(self) -> None:
        cases = ("a symbolic link", "writable for everyone")
        for name, enabled in ((c, e) for c in cases for e in (True, False)):
            with self.subTest(name, enabled=enabled):
                self._fresh()
                self._loaded(a=[_row("a-0")])
                real = self.dest
                a = self._envelope("a.json", [_row("a-0")])
                x = self._envelope("x.json", [_row("a-0"), _row("n-0")])
                before = (a.read_bytes(), x.read_bytes(), sorted(os.listdir(real)))
                if name == "a symbolic link":
                    self.dest = self.root / f"link-{self.dests}"
                    os.symlink(real, self.dest, target_is_directory=True)
                else:
                    os.chmod(real, 0o777)
                pending = [self.dest / "a.json", self.dest / "x.json"]
                result = _run_without_oserror(self, enabled=enabled, force=True, pending=pending)
                # Nothing in it is read, written or removed, and the caller gets no
                # file of it to send another way.
                self.assertEqual(
                    (result.delegate, result.held), ((), frozenset({"a.json", "x.json"}))
                )
                note = self.stats["last_error"] or ""
                self.assertTrue(note.startswith("load_job_io_error: "), note)
                self.assertEqual((a.read_bytes(), x.read_bytes(), sorted(os.listdir(real))), before)
                self.assertEqual(len(self._uploads()), 1)
                # Once it is a directory of this user alone again, the call goes on.
                self.dest = real
                os.chmod(real, 0o700)
                self.clock.advance(700)
                self._run(enabled=enabled, force=True)
                self.assertEqual(self._handled(), (2, 1))
                if not enabled:
                    self.assertEqual(self._rows_of("x.json"), ["n-0"])
                self.assertEqual(self._table_ids().count("a-0"), 1)

    @unittest.skipUnless(os.name == "posix", "modes need POSIX")
    def test_t45_a_destination_directory_others_can_read_is_made_private(self) -> None:
        self._loaded(a=[_row("a-0")])
        x = self._envelope("x.json", [_row("a-0"), _row("n-0")])
        os.chmod(self.dest, 0o755)
        os.chmod(self.root, 0o755)
        # As when the hook writes a file there: no one else has a use for it.
        self.assertEqual(self._run(enabled=False), BatchPass((x,), frozenset(), None, False, True))
        self.assertEqual(stat.S_IMODE(os.stat(self.dest).st_mode), 0o700)
        self.assertEqual(self._rows_of("x.json"), ["n-0"])
        # The directory above is not the exporter's to change, neither at the start
        # of the call nor when x.json is written again.
        self.assertEqual(stat.S_IMODE(os.stat(self.root).st_mode), 0o755)

    def test_t45_a_destination_directory_that_is_not_there_is_not_made(self) -> None:
        self.dest = self.root / "nowhere"
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                self.assertEqual(
                    self._run(enabled=enabled, force=True, pending=[]),
                    BatchPass((), frozenset(), None, False, False),
                )
                self.assertFalse(os.path.lexists(self.dest))

    @unittest.skipUnless(os.name == "posix", "symbolic links and modes need POSIX")
    def test_t45_a_file_is_not_written_again_in_a_directory_that_is_not_safe(self) -> None:
        x = self._envelope("x.json", [_row("a-0"), _row("n-0")])
        seen = x.read_bytes()
        shorter = dict(json.loads(seen), rows=[_row("n-0")])
        link = self.root / "link"
        os.symlink(self.dest, link, target_is_directory=True)
        for name, folder in (("a symbolic link", link), ("writable for everyone", self.dest)):
            with self.subTest(name):
                if folder is self.dest:
                    os.chmod(self.dest, 0o777)
                with self.assertRaises(spool.SpoolSecurityError):
                    batch_exporter._rewrite_pending(folder, "x.json", shorter, seen)
                os.chmod(self.dest, 0o700)
                self.assertEqual(x.read_bytes(), seen)
                self.assertEqual(self._temp_files(), [])
        self.assertEqual(batch_exporter._rewrite_pending(self.dest, "x.json", shorter, seen), x)
        self.assertEqual(self._rows_of("x.json"), ["n-0"])

    def test_t45_a_file_whose_name_utf8_cannot_write_is_left_to_the_caller(self) -> None:
        self._loaded(a=[_row("a-0")])
        content = json.dumps(self._envelope_dict([_row("a-0"), _row("n-0")])).encode("ascii")
        try:
            # A name the system could not decode: half a character stands for a byte of it.
            odd = self._write_raw(os.fsdecode(b"\xff001.json"), content)
        except (OSError, UnicodeError):
            self.skipTest("this system has no file name that is not text")
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                # No manifest and no record can keep that name: the file is not
                # read here, and the caller gets it as it is.
                self.assertEqual(
                    self._run(enabled=enabled, force=True, pending=[odd]),
                    BatchPass((odd,), frozenset(), None, False, False),
                )
                self.assertFalse(self.stats["last_error"])
                self.assertEqual(odd.read_bytes(), content)
                self.assertIsNone(self._manifest())
                self.assertEqual(self._temp_files(), [])
        self.assertEqual(len(self._uploads()), 1)

    def test_t45_a_file_with_a_name_as_long_as_a_name_can_be_is_written_again(self) -> None:
        name = "x" * 250 + ".json"
        content = json.dumps(self._envelope_dict([_row("a-1"), _row("n-0")])).encode("ascii")
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                self._fresh()
                self._loaded(a=_rows("a", 2))
                try:
                    x = self._write_raw(name, content)
                except OSError:
                    self.skipTest("this system has no file name of 255 characters")
                # The temporary file is not named after it: the loaded row is taken out.
                result = _run_without_oserror(self, enabled=enabled, force=True)
                self.assertEqual(self._handled(), (1, 0))
                self.assertEqual(self._temp_files(), [])
                if enabled:
                    self.assertEqual(result, _DONE)
                    self.assertEqual(self._upload_rows(), [["a-0", "a-1"], ["n-0"]])
                else:
                    self.assertEqual(result, BatchPass((x,), frozenset(), None, False, True))
                    self.assertEqual(self._rows_of(name), ["n-0"])

    def test_t45_a_file_that_cannot_be_read_keeps_no_other_file_waiting(self) -> None:
        self._loaded(a=[_row("a-0")])
        self._envelope("x.json", [_row("a-0"), _row("n-0")])
        switch = self._unreadable("x.json")
        switch["on"] = True
        held = frozenset({"x.json"})
        with mock.patch("random.uniform", side_effect=lambda low, high: high):
            first = _run_without_oserror(self, force=True)
        wake_at = self.clock.mono + 1.0
        self.assertEqual(first, BatchPass((), held, wake_at, False, False))
        self.assertEqual(self.stats.get("files_retried"), 1)
        gate = dict(batch_exporter._MEMORY_BACKOFF)
        self.assertEqual(gate, {str(self.dest) + "\0unread": (1, wake_at)})
        # The hook writes two more files, and the call comes again before that wait
        # is over. It is told which file waits, why, and until when; the wait
        # does not grow. The other files go their way: one into a batch, and the
        # one no load job carries to insertAll.
        self._envelope("y.json", [_row("m-0")])
        z = self._envelope("z.json", [_row("p-0", content_parts=[{"text": "part"}])])
        self.clock.advance(0.5)
        early = _run_without_oserror(self, force=True)
        self.assertEqual(early, BatchPass((z,), held, wake_at, False, True))
        note = self.stats["last_error"] or ""
        self.assertTrue(note.startswith("load_job_read_error: "), note)
        self.assertFalse(self.stats.get("files_retried"))
        self.assertEqual(dict(batch_exporter._MEMORY_BACKOFF), gate)
        self.assertEqual(self._upload_rows(), [["a-0"], ["m-0"]])

    def test_t45_files_that_cannot_be_read_make_the_wait_longer_once_a_call(self) -> None:
        self._loaded(a=[_row("a-0")])
        names = ("x.json", "y.json", "z.json")
        for name in names:
            self._envelope(name, [_row("a-0"), _row(name[0] + "-0")])
            self._unreadable(name)["on"] = True
        key = str(self.dest) + "\0unread"
        held = frozenset(names)
        wake_at = 0.0
        with mock.patch("random.uniform", side_effect=lambda low, high: high):
            # The first call, and two that are told not to wait: one step each,
            # however many files there are, and each file counts as tried again.
            for failures, ignore_backoff in ((1, False), (2, True), (3, True)):
                with self.subTest(failures=failures):
                    wake_at = self.clock.mono + 2.0 ** (failures - 1)
                    result = _run_without_oserror(
                        self, enabled=False, ignore_backoff=ignore_backoff
                    )
                    self.assertEqual(result, BatchPass((), held, wake_at, False, False))
                    self.assertEqual(self.stats.get("files_retried"), 3)
                    gate = dict(batch_exporter._MEMORY_BACKOFF)
                    self.assertEqual(gate, {key: (failures, wake_at)})
            # A call that comes before that wait is over tries no file again.
            early = _run_without_oserror(self, enabled=False)
        self.assertEqual(early, BatchPass((), held, wake_at, False, False))
        self.assertFalse(self.stats.get("files_retried"))
        self.assertEqual(dict(batch_exporter._MEMORY_BACKOFF), {key: (3, wake_at)})

    def test_t45_a_file_that_cannot_be_read_keeps_no_other_back_off_alive(self) -> None:
        key = str(self.dest)
        self._loaded(a=[_row("a-0")])
        self._envelope("x.json", [_row("a-0"), _row("n-0")])
        self._unreadable("x.json")["on"] = True
        # An earlier failure of the load-job path left its back-off behind.
        batch_exporter._MEMORY_BACKOFF[key] = (4, self.clock.mono + 250)
        with mock.patch("random.uniform", side_effect=lambda low, high: high):
            result = _run_without_oserror(self, enabled=False)
        # With the transport off that back-off is over, as in a call that can read
        # every file. Only the wait for the file that cannot be read is left.
        wake_at = self.clock.mono + 1.0
        self.assertEqual(result, BatchPass((), frozenset({"x.json"}), wake_at, False, False))
        self.assertEqual(dict(batch_exporter._MEMORY_BACKOFF), {key + "\0unread": (1, wake_at)})


class RowTwiceTest(_ExporterTestBase):
    """T43: a row that a pending file holds twice goes into its batch once.

    An import can read two snapshots of one conversation that overlap, and
    put a step of both into one file. One load job would load the two rows,
    so the second is taken out before the file is sealed.
    """

    @staticmethod
    def _twice() -> tuple[dict[str, Any], dict[str, Any]]:
        """Two rows of one event, as two snapshots can hold it."""
        return _row("a-0"), _row("a-0", span_id="2" * 16)

    def _spans(self) -> list[str]:
        """The first digit of the span id of each row in the table."""
        with self.server.lock:
            return [row["span_id"][0] for row in self.server.table]

    def test_t43_a_row_that_a_file_holds_twice_is_sealed_and_loaded_once(self) -> None:
        first = _row("a-0")
        rows = [first, first, _row("a-1"), first]
        x = self._envelope("a.json", rows, attempts=0, note="kept")
        before = json.loads(x.read_bytes())
        result = self._run(deadline_in=10)  # sealed, with too little time left to upload
        self.assertEqual(result.held, frozenset({"a.json"}))
        self.assertEqual(self._handled(), (2, 0))
        # The file is the same envelope with the first row of each event, written whole.
        kept = [first, _row("a-1")]
        self.assertEqual(json.loads(x.read_bytes()), dict(before, rows=kept))
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(x.stat().st_mode), 0o600)
        self.assertEqual([name for name in os.listdir(self.dest) if name.endswith(".tmp")], [])
        # The batch is sealed from what is left, and a later call sends that payload.
        manifest = self._manifest()
        self.assertEqual(manifest["files"], [{
            "name": "a.json", "rows_sha256": _rows_sha256(kept), "rows": 2,
            "row_ids": _row_ids(kept), "row_digests": _row_digests(kept),
        }])
        self.assertEqual(manifest["row_count"], 2)
        self.server.reply_done = True
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._handled(), (0, 0))
        self.assertEqual((self.stats["rows_sent"], self.stats["files_drained"]), (2, 1))
        self.assertEqual(self._upload_rows(), [["a-0", "a-1"]])
        self.assertEqual(self._spans(), ["b", "b"])
        self._assert_loaded_once(["a-0", "a-1"])

    def test_t43_rows_without_an_event_id_are_one_row_when_their_lines_are_the_same(self) -> None:
        def rows(*spans: str) -> list[dict[str, Any]]:
            return [_row("", span_id=span * 16) for span in spans]

        self._envelope("a.json", rows("1", "2", "1"))
        self.server.reply_done = True
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self._handled(), (1, 0))
        self.assertEqual(self._spans(), ["1", "2"])

    def test_t43_a_file_that_is_sent_on_purpose_holds_a_row_once_as_well(self) -> None:
        second = _row("a-0", span_id="2" * 16)
        cases = {
            "a replay": {"replayed_from": "dl-0.json"},
            "a dead-letter file put back by hand": {"quarantined_at": 5.0},
        }
        for name, extra in cases.items():
            with self.subTest(name):
                self._fresh()
                self._envelope("a.json", [second, second], **extra)
                self.server.reply_done = True
                self.assertEqual(self._run(force=True), _DONE)
                self.assertEqual(self._handled(), (1, 0))
                self.assertEqual(self._spans(), ["2"])

    def test_t43_distinct_digest_versions_in_same_pending_file_split_and_both_load(self) -> None:
        first, second = self._twice()
        third = _row("a-0", span_id="3" * 16)

        with self.subTest("ordinary_file_two_versions_and_exact_dup"):
            self._fresh()
            x = self._envelope("a.json", [first, second, _row("a-1"), first], attempts=0, note="k")
            before = json.loads(x.read_bytes())
            res = self._run(deadline_in=10)
            self.assertEqual(res.held, frozenset({"a.json"}))
            # Only the identical duplicate of first was dropped; second was split out.
            self.assertEqual(self._handled(), (1, 0))
            kept = [first, _row("a-1")]
            self.assertEqual(json.loads(x.read_bytes()), dict(before, rows=kept))
            self.assertEqual(len(self._pending_names()), 2)
            self.server.reply_done = True
            self._until_quiet()
            self.assertEqual(self._upload_rows(), [["a-0", "a-1"], ["a-0"]])
            self.assertEqual(self._spans(), ["b", "b", "2"])
            self.assertEqual(self._pending_names(), [])

        with self.subTest("three_distinct_versions_all_load_in_order"):
            self._fresh()
            self._envelope("a.json", [first, second, third])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            self.assertEqual(self._handled(), (0, 0))
            self.assertEqual(self._upload_rows(), [["a-0"], ["a-0"], ["a-0"]])
            self.assertEqual(self._spans(), ["b", "2", "3"])
            self.assertEqual(self._pending_names(), [])

        with self.subTest("replay_with_two_distinct_versions_loads_both"):
            self._fresh()
            self._envelope(
                "replay-0.json",
                [second, first],
                replayed_from="dl-0.json",
            )
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            self.assertEqual(self._handled(), (0, 0))
            self.assertEqual(self._upload_rows(), [["a-0"], ["a-0"]])
            self.assertEqual(self._spans(), ["2", "b"])
            self.assertEqual(self._pending_names(), [])

        with self.subTest("crash_between_split_write_and_rewrite_is_idempotent"):
            self._fresh()
            self._envelope("a.json", [first, second])
            real_rewrite = batch_exporter._rewrite_pending
            crashed = {"count": 0}

            def crash_twice(*args: Any, **kwargs: Any) -> Any:
                if crashed["count"] < 2:
                    crashed["count"] += 1
                    before_replace = kwargs.get("before_replace")
                    if before_replace is not None:
                        before_replace()
                    raise _Crash("crash after split write")
                return real_rewrite(*args, **kwargs)

            with mock.patch.object(batch_exporter, "_rewrite_pending", side_effect=crash_twice):
                with self.assertRaises(_Crash):
                    self._run(force=True)
                after_first = self._pending_names()
                self.assertEqual(len(after_first), 2)
                with self.assertRaises(_Crash):
                    self._run(force=True)
                self.assertEqual(self._pending_names(), after_first)
            self.assertEqual(crashed["count"], 2)
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            self.assertEqual(self._upload_rows(), [["a-0"], ["a-0"]])
            self.assertEqual(self._spans(), ["b", "2"])
            self.assertEqual(self._pending_names(), [])

    def test_t43_a_file_that_insert_all_takes_is_left_as_it_is(self) -> None:
        first, second = self._twice()
        for case in ("nothing is listed", "the record lists a batch"):
            with self.subTest(case):
                self._fresh()
                if case == "the record lists a batch":
                    self._envelope("p.json", [_row("p-0")])
                    self.server.reply_done = True
                    self.assertEqual(self._run(), _DONE)
                x = self._envelope("a.json", [first, second])
                before = x.read_bytes()
                requests = len(self.server.requests)
                # insertAll sends each row with its event id as the insertId.
                self.assertEqual(
                    self._run(enabled=False), BatchPass((x,), frozenset(), None, False, False)
                )
                self.assertEqual(self._handled(), (0, 0))
                self.assertEqual(x.read_bytes(), before)
                self.assertEqual(len(self.server.requests), requests)

    def test_t43_a_row_with_no_id_is_never_taken_for_another(self) -> None:
        # No event id, and no line a load job could carry: nothing says that two
        # such rows are the same, so both stay.
        part = [{"text": "part"}]
        x = self._envelope("a.json", [_row("", content_parts=part), _row("", content_parts=part)])
        before = x.read_bytes()
        self.assertEqual(
            self._run(force=True), BatchPass((x,), frozenset(), None, False, False)
        )
        self.assertEqual(self._handled(), (0, 0))
        self.assertEqual(x.read_bytes(), before)

    def test_t45_a_row_no_load_job_carries_does_not_take_the_place_of_a_good_one(self) -> None:
        cases = {
            "content parts": {"content_parts": [{"text": "part"}]},
            "no timestamp": {"timestamp": ""},
            "content that is not JSON": {"content": "{oops"},
            "attributes that are not JSON": {"attributes": "{oops"},
            "a latency that is not JSON": {"latency_ms": "{oops"},
            "a number that is not finite": {"status": float("nan")},
        }
        for name, damage in cases.items():
            with self.subTest(name):
                self._fresh()
                envelope = self._envelope_dict([_row("a-0", **damage), _row("a-0")])
                data = json.dumps(envelope).encode("ascii")
                x = self._write_raw("a.json", data)
                # insertAll may refuse the first row of the event. No load job carries
                # the file, so no row is taken out of it: the good row stays, and
                # insertAll gets the file as the hook wrote it.
                self.assertEqual(
                    self._run(force=True), BatchPass((x,), frozenset(), None, False, False)
                )
                self.assertEqual(self._handled(), (0, 0))
                self.assertEqual(x.read_bytes(), data)
                self.assertEqual(self.server.requests, [])

    def test_t45_a_file_too_large_for_one_load_job_keeps_each_row(self) -> None:
        first = _row("a-0")
        size = sum(len(batch_exporter.ndjson_line(row)) for row in (first, first))
        cases = {
            # the most bytes one load job takes, and whether it carries the file
            "one byte too large": (size - 1, False),
            "as large as one job takes": (size, True),
        }
        for name, (limit, carried) in cases.items():
            with self.subTest(name):
                self._fresh()
                x = self._envelope("a.json", [first, first])
                before = x.read_bytes()
                self.server.reply_done = True
                with mock.patch.object(batch_exporter, "HARD_MAX_BYTES", limit):
                    result = self._run(force=True)
                if carried:
                    # One job carries both rows, and must not load the identical event twice.
                    self.assertEqual(result, _DONE)
                    self.assertEqual(self._handled(), (1, 0))
                    self.assertEqual(self._spans(), ["b"])
                else:
                    # insertAll gets the file, and may refuse a row: both rows stay.
                    self.assertEqual(result, BatchPass((x,), frozenset(), None, False, False))
                    self.assertEqual(self._handled(), (0, 0))
                    self.assertEqual(x.read_bytes(), before)
                    self.assertEqual(self.server.requests, [])

    def test_t45_a_listed_row_no_load_job_carries_leaves_before_the_rows_are_counted(
        self,
    ) -> None:
        first = _row("a-0")
        bid = "20261230T050000Z-twice"
        self._envelope(f"{bid}-b000-{'0' * 16}.json", [_row("p-0")])
        self.server.reply_done = True
        self.assertEqual(self._run(), _DONE)
        # The record lists p-0 from the same outbox batch as loaded: it is taken out in
        # any form. One load job carries what is left, so the identical second row is
        # taken out as well.
        self._envelope(
            f"{bid}-b001-{'1' * 16}.json",
            [_row("p-0", content_parts=[{"text": "part"}]), first, first],
        )
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self._handled(), (2, 0))
        self.assertEqual(self._upload_rows(), [["p-0"], ["a-0"]])
        self.assertEqual(self._spans(), ["b", "b"])


class OutboxRecoveryTest(_ExporterTestBase):
    """T38: an outbox recovered after its batch is over sends no row a second time.

    With the hook's own functions. ``_publish`` does what a hook does that
    dies right before it clears its outbox: the rows are staged there, written
    to the spool, and the outbox is left for the next hook. ``_recover`` is
    what that next hook does: ``state.drain_pending_outbox`` writes the rows to
    the spool again, split by the limits it has at that time.
    """

    def setUp(self) -> None:
        super().setUp()
        self.cfg = types.SimpleNamespace(
            gcp_project=_PROJECT,
            dataset=_DATASET,
            table=_TABLE,
            location="EU",
            auto_create_table=True,
            privacy_mode="full",
            dry_run=False,
            spool_dir=str(self.root / "spool"),
            batch_size=5,
            max_batch_bytes=3 * 1024 * 1024,
            load_job_interval_s=300,
            load_job_max_bytes=batch_exporter.DEFAULT_MAX_BYTES,
            load_job_project="",
        )
        self.state_dir = self.root / "state"
        self.dest = spool.destination_dir(self.cfg)
        self.rows = _rows("e", 12)
        self.ids = [row["event_id"] for row in self.rows]

    def _run(self, **kwargs: Any) -> Any:
        kwargs.setdefault("extract", drainer._extract_destination)
        return super()._run(**kwargs)

    def _publish(self, rows: list[dict[str, Any]], **stage: Any) -> list[int]:
        handle = state.stage_inflight_outbox(
            self.state_dir, "conv-1", rows, cfg=self.cfg, **stage
        )
        spool.enqueue_rows(self.cfg, rows, batch_id=handle.batch_id)
        state.promote_inflight_outbox_to_pending(handle)
        return self._sizes()

    def _recover(self) -> list[int]:
        summary = state.drain_pending_outbox(self.state_dir, self.cfg)
        self.assertEqual((summary["failed_files"], summary["quarantined_files"]), (0, 0))
        self.assertGreater(summary["recovered_rows"], 0)
        return self._sizes()

    def _sizes(self) -> list[int]:
        """The number of rows of each pending file, in name order; each is made old enough."""
        sizes = []
        for path in self._pending():
            self._age(path, 400)
            sizes.append(len(json.loads(path.read_bytes())["rows"]))
        return sizes

    def _job_cannot_be_followed(self) -> None:
        denied = ("status", 403, _error(403, "Access Denied: Job", "accessDenied"))
        self.server.faults["job"].extend([denied] * 20)

    def _copies(self) -> list[list[str]]:
        """The event ids in each file of ``load-uncertain/``, by the file it was sealed as."""
        entries = sorted(self._uncertain(), key=lambda entry: str(entry["source_file"]))
        return [[row["event_id"] for row in entry["rows"]] for entry in entries]

    def test_t38_an_outbox_split_another_way_after_the_load_sends_nothing(self) -> None:
        # A tenth of the sizes of a large hook payload: 34 rows of 50 KB, an outbox
        # in two chunks, and spool files of six rows at most.
        self.cfg.batch_size = 200
        self.cfg.max_batch_bytes = 314_572
        rows = _big_rows("e", 34, 50_000)
        self.assertEqual(self._publish(rows, max_bytes=1_677_721), [6, 6, 6, 6, 6, 4])
        self.server.reply_done = True
        self.assertEqual(self._run(), _DONE)
        self.assertEqual((self.stats["rows_sent"], self.stats["files_drained"]), (34, 6))
        # The outbox is recovered chunk by chunk: the last four rows come back as
        # three and one, in files the batch never had.
        self.assertEqual(sorted(self._recover()), [1, 3, 6, 6, 6, 6, 6])
        requests = len(self.server.requests)
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self._handled(), (34, 7))
        self.assertEqual(len(self.server.requests), requests)
        self.assertEqual(self._pending_names(), [])
        self._assert_loaded_once([row["event_id"] for row in rows])

    def test_t38_an_outbox_recovered_while_the_job_runs_sends_nothing(self) -> None:
        self.assertEqual(self._publish(self.rows), [5, 5, 2])
        self.server.running_gets = 100
        self._run(deadline_in=40)
        self.assertEqual(self._manifest()["state"], "submitted")
        # Recovered with another batch size: the first two files are written over
        # with other rows, and the third is removed.
        self.cfg.batch_size = 7
        self.assertEqual(self._recover(), [7, 5])
        self.server.running_gets = 0
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual((self.stats["rows_sent"], self.stats["files_drained"]), (12, 0))
        self.assertEqual(self._handled(), (12, 2))
        self.assertEqual(self._upload_ids(), [_JOB0])
        self.assertEqual(self._pending_names(), [])
        self._assert_loaded_once(self.ids)

    def test_t38_an_outbox_split_another_way_after_an_uncertain_batch_sends_nothing(
        self,
    ) -> None:
        self.assertEqual(self._publish(self.rows), [5, 5, 2])
        self._job_cannot_be_followed()
        for _ in range(3):
            self._run(max_retry_age_s=1500)
            self.assertEqual(self._manifest()["state"], "submitted")
            self.clock.advance(700)
        self.assertEqual(self._run(max_retry_age_s=1500), _DONE)
        self.assertEqual(self._copies(), [self.ids[:5], self.ids[5:10], self.ids[10:]])
        copies = [path.read_bytes() for path in self._uncertain_files()]
        self.cfg.batch_size = 7
        self.assertEqual(self._recover(), [7, 5])
        self.assertEqual(self._run(force=True), _DONE)
        # The job may have loaded the rows: they wait in their copies, and no file
        # sends them.
        self.assertEqual(self._handled(), (12, 2))
        self.assertEqual(self._upload_ids(), [_JOB0])
        self.assertEqual([path.read_bytes() for path in self._uncertain_files()], copies)
        self.assertEqual(self._dead_letters(prefix=""), [])
        self.assertEqual(self._pending_names(), [])
        self._assert_loaded_once(self.ids)

    def test_t38_an_outbox_recovered_while_the_job_cannot_be_followed_is_set_aside(
        self,
    ) -> None:
        self.assertEqual(self._publish(self.rows), [5, 5, 2])
        self._job_cannot_be_followed()
        self._run(max_retry_age_s=1500)
        self.assertEqual(self._manifest()["state"], "submitted")
        self.cfg.batch_size = 7
        self.assertEqual(self._recover(), [7, 5])
        for _ in range(2):
            self.clock.advance(700)
            self._run(max_retry_age_s=1500)
            self.assertEqual(self._manifest()["state"], "submitted")
        self.clock.advance(700)
        # No sealed file is there as it was: two hold other rows, and one is gone.
        # The rows they were sealed with are found in the pending files, and each
        # sealed file gets its copy.
        self.assertEqual(self._run(max_retry_age_s=1500), self._due_now())
        self.assertEqual(self._copies(), [self.ids[:5], self.ids[5:10], self.ids[10:]])
        self.assertEqual((self.stats["rows_uncertain"], self.stats["files_uncertain"]), (12, 3))
        self.assertEqual([len(names) for _, _, names in self._record_jobs()], [3])
        self.assertEqual(self._sizes(), [7, 5])
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(self._handled(), (12, 2))
        self.assertEqual(self._upload_ids(), [_JOB0])
        self.assertEqual(self._dead_letters(prefix=""), [])
        self.assertEqual(self._pending_names(), [])
        self._assert_loaded_once(self.ids)

    def test_t38_an_outbox_split_another_way_after_a_failed_batch_waits_for_the_replay(
        self,
    ) -> None:
        self.assertEqual(self._publish(self.rows), [5, 5, 2])
        self.server.next_job_errors = [_ACCESS_DENIED]
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(len(self._dead_letters()), 3)
        self.cfg.batch_size = 7
        self.assertEqual(self._recover(), [7, 5])
        self.assertEqual(self._run(force=True), _DONE)
        # The rows wait in dead-letter: no second copy of them, and no second job.
        self.assertEqual(self._handled(), (12, 2))
        self.assertEqual(self._upload_ids(), [_JOB0])
        self.assertEqual(len(self._dead_letters()), 3)
        self.assertEqual(self._table_ids(), [])
        # The operator's replay sends them, once.
        replayed = spool.replay_dead_letters(self.dest)
        self.assertEqual((replayed["replayed_files"], replayed["replayed_rows"]), (3, 12))
        self.assertEqual(sorted(self._sizes()), [2, 5, 5])
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._handled(), (0, 0))
        self.assertEqual(self._upload_ids(), [_JOB0, _SECOND_SEAL_JOB0])
        self._assert_loaded_once(self.ids)

    def test_t43_an_import_of_two_snapshots_that_overlap_loads_each_row_once(self) -> None:
        # What a directory import does with two snapshots of one conversation: the
        # rows of both are queued together, and the steps they share are there twice.
        self.cfg.batch_size = spool.DEFAULT_BATCH_SIZE
        spool.enqueue_rows(self.cfg, self.rows[:8] + self.rows[4:])
        self.assertEqual(self._sizes(), [16])
        self.server.reply_done = True
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._handled(), (4, 0))
        self.assertEqual(self._upload_rows(), [self.ids])
        self._assert_loaded_once(self.ids)


_PAGE_404 = ("status", 404, "<html><body><h1>404 Not Found</h1></body></html>")


class NotFoundPageTest(_ExporterTestBase):
    """T39: a 404 that is not a BigQuery error says nothing about a job or a table."""

    def test_t39_a_404_page_on_jobs_get_is_not_a_missing_job(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        # The upload makes the job and its reply is lost. From then on a proxy
        # answers every request with a page of its own.
        self.server.faults["upload"].extend([("drop",)] + [_PAGE_404] * 20)
        self.server.faults["job"].extend([_PAGE_404] * 20)
        self._run(max_retry_age_s=1500)
        for _ in range(2):
            self.clock.advance(700)
            result = self._run(max_retry_age_s=1500)
            self.assertEqual((result.delegate, result.held), ((), frozenset({"a.json"})))
            manifest = self._manifest()
            self.assertEqual(
                (manifest["state"], manifest["get_misses"], manifest["attempts_total"]),
                ("submitted", 0, 1),
            )
            note = self.stats["last_error"] or ""
            self.assertTrue(note.startswith("load_job_status_unknown: HTTP 404"), note)
        self.clock.advance(700)
        self.assertEqual(self._run(max_retry_age_s=1500), _DONE)
        # No upload was sent again, and the rows the job may have loaded (it did)
        # are where no replay finds them.
        self.assertEqual(self._upload_ids(), [_JOB0])
        self.assertEqual(self.server.of("tables"), [])
        self.assertEqual(self._dead_letters(prefix=""), [])
        (entry,) = self._uncertain()
        self.assertEqual((entry["rows"], entry["job_id"]), ([_row("a-0")], _JOB0))
        self.assertEqual(self._record_jobs(), [(_JOB0, "uncertain", ["a.json"])])
        self.assertEqual(self._pending_names(), [])
        self._assert_loaded_once(["a-0"])

    def test_t39_a_404_page_on_the_first_upload_leaves_the_files_to_insert_all(self) -> None:
        # An endpoint without an upload route: no job exists, and insertAll needs none.
        a = self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].append(_PAGE_404)
        self.assertEqual(self._run(), BatchPass((a,), frozenset(), None, False, True))
        manifest = self._manifest()
        self.assertEqual(manifest["state"], "delegated")
        self.assertTrue(manifest["failure_reason"].startswith("HTTP 404"))
        note = self.stats["last_error"] or ""
        self.assertTrue(note.startswith("load_job_handed_over: HTTP 404"), note)
        # No table is created on the word of such a reply, and no job is asked for.
        self.assertEqual(self.server.of("tables"), [])
        self.assertEqual(self.server.of("job"), [])
        self.assertEqual(self._dead_letters(prefix=""), [])
        self.assertIsNone(self._record())
        os.unlink(a)  # insertAll took the file
        self.assertEqual(self._run(), _DONE)
        self.assertIsNone(self._manifest())
        self.assertEqual(self._upload_ids(), [_JOB0])

    def test_t39_a_404_page_on_a_second_upload_keeps_the_batch(self) -> None:
        # The first upload got no clear answer: a job of this id may exist.
        self._envelope("a.json", [_row("a-0")])
        self.server.faults["upload"].extend([_UNAVAILABLE, _PAGE_404])
        self._run()
        self.assertEqual(self._manifest()["state"], "submitted")
        self.clock.advance(700)
        result = self._run()
        self.assertEqual((result.delegate, result.held), ((), frozenset({"a.json"})))
        manifest = self._manifest()
        self.assertEqual((manifest["state"], manifest["get_misses"]), ("submitted", 1))
        note = self.stats["last_error"] or ""
        self.assertTrue(note.startswith("load_job_upload_unknown: HTTP 404"), note)
        self.assertEqual(self.server.of("tables"), [])
        self.assertEqual(self._dead_letters(prefix=""), [])
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._upload_ids(), [_JOB0] * 3)
        self._assert_loaded_once(["a-0"])

    def test_t39_a_403_with_a_job_rate_limit_is_tried_again(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        limited = _error(403, "Job exceeded its limits", "jobRateLimitExceeded")
        self.server.faults["upload"].append(("status", 403, limited))
        result = self._run()
        # Not handed over to insertAll: the same job id is sent again later.
        self.assertEqual(
            result, BatchPass((), frozenset({"a.json"}), self.clock.mono + 600.0, False, True)
        )
        manifest = self._manifest()
        self.assertEqual((manifest["state"], manifest["job_id"]), ("sealed", _JOB0))
        self.assertEqual(manifest["last_error"], "HTTP 403: Job exceeded its limits")
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._upload_ids(), [_JOB0, _JOB0])
        self._assert_loaded_once(["a-0"])


class Issue297Step2Test(_ExporterTestBase):
    """T46: cleanup races, streaming retries, replay holds, wake_at, B-stem, handoff TOCTOU."""

    def _outbox_env(self) -> tuple[Any, Path, Path]:
        cfg = types.SimpleNamespace(
            gcp_project=_PROJECT,
            dataset=_DATASET,
            table=_TABLE,
            location="EU",
            auto_create_table=True,
            privacy_mode="full",
            dry_run=False,
            spool_dir=str(self.root / f"outbox-spool-{self.dests}"),
            batch_size=4,
            max_batch_bytes=3 * 1024 * 1024,
            load_job_interval_s=300,
            load_job_max_bytes=batch_exporter.DEFAULT_MAX_BYTES,
            load_job_project="",
        )
        state_dir = self.root / f"outbox-state-{self.dests}"
        dest = spool.destination_dir(cfg)
        return cfg, state_dir, dest

    def _stage_and_publish(
        self, cfg: Any, state_dir: Path, rows: list[dict[str, Any]], **stage: Any
    ) -> list[Path]:
        handle = state.stage_inflight_outbox(state_dir, "conv-race", rows, cfg=cfg, **stage)
        paths = spool.enqueue_rows(cfg, rows, batch_id=handle.batch_id)
        state.promote_inflight_outbox_to_pending(handle)
        for path in paths:
            self._age(path, 400)
        return sorted(paths, key=lambda p: p.name)

    def _recover_outbox(self, cfg: Any, state_dir: Path) -> list[Path]:
        summary = state.drain_pending_outbox(state_dir, cfg)
        self.assertEqual((summary["failed_files"], summary["quarantined_files"]), (0, 0))
        self.assertGreater(summary["recovered_rows"], 0)
        dest = spool.destination_dir(cfg)
        paths = spool.list_pending_files(dest)
        for path in paths:
            self._age(path, 400)
        return paths

    def _conserved_ids(self, dest: Path, state_dir: Path | None = None) -> set[str]:
        """Every event_id present across BigQuery table and all local queues."""
        ids: set[str] = set(self._table_ids())
        for path in spool.list_pending_files(dest):
            env = json.loads(path.read_bytes())
            for row in env.get("rows") or []:
                ids.add(row["event_id"])
        for folder in (spool.dead_letter_dir(dest), batch_exporter.uncertain_dir(dest)):
            if folder.is_dir():
                for path in folder.iterdir():
                    if path.name.endswith(".json"):
                        env = json.loads(path.read_bytes())
                        for row in env.get("rows") or []:
                            ids.add(row["event_id"])
        if dest.is_dir():
            for name in os.listdir(dest):
                if name.startswith(".load_claim-"):
                    env = json.loads((dest / name).read_bytes())
                    for row in env.get("rows") or []:
                        ids.add(row["event_id"])
        if state_dir is not None and state_dir.is_dir():
            for name in os.listdir(state_dir):
                if "outbox" in name and name.endswith(".json"):
                    env = json.loads((state_dir / name).read_bytes())
                    for row in env.get("rows") or []:
                        ids.add(row["event_id"])
        return ids

    # -- claim-by-rename cleanup races ---------------------------------------

    def test_t46_complete_cleanup_race_with_outbox_recovery_preserves_combined_rows(self) -> None:
        cfg, state_dir, dest = self._outbox_env()
        self.cfg = cfg
        self.dest = dest
        rows = _big_rows("e", 8, 12_000)
        all_ids = [r["event_id"] for r in rows]
        b0, b1 = self._stage_and_publish(cfg, state_dir, rows)
        # Force batch 1 to seal b0 alone (b0 is ~49 KiB; b0+b1 exceeds 65536).
        self.cfg.load_job_max_bytes = 65_536
        self.server.running_gets = 100
        self._run(deadline_in=40, extract=drainer._extract_destination)
        self.assertEqual([e["name"] for e in self._manifest()["files"]], [b0.name])
        # Switch to metadata_only + larger batch_size so outbox recovery combines
        # all 8 rows into b0 and removes b1 right between _complete's read and removal.
        self.cfg.privacy_mode = "metadata_only"
        self.cfg.batch_size = 10
        self.server.running_gets = 0
        real_read = spool._open_regular_nofollow_read
        raced = []

        def race_on_complete_read(path: Path, *args: Any, **kwargs: Any) -> bytes:
            data = real_read(path, *args, **kwargs)
            if not raced and Path(path).name == b0.name:
                raced.append(1)
                self._recover_outbox(self.cfg, state_dir)
            return data

        with mock.patch.object(spool, "_open_regular_nofollow_read", race_on_complete_read):
            self._run(extract=drainer._extract_destination)
        self.assertEqual(len(raced), 1)
        self.assertEqual(self._conserved_ids(dest, state_dir), set(all_ids))
        self._until_quiet(extract=drainer._extract_destination)
        self.assertEqual(self._pending_names(), [])
        self.assertEqual(
            [n for n in os.listdir(dest) if n.startswith(".load_claim-")], []
        )
        self._assert_loaded_once(all_ids)

    def test_t46_complete_cleanup_race_after_claim_preserves_new_file(self) -> None:
        self.assertTrue(hasattr(batch_exporter, "_move_aside"))
        cfg, state_dir, dest = self._outbox_env()
        self.cfg = cfg
        self.dest = dest
        rows = _big_rows("e", 8, 12_000)
        all_ids = [r["event_id"] for r in rows]
        b0, _b1 = self._stage_and_publish(cfg, state_dir, rows)
        self.cfg.load_job_max_bytes = 65_536
        self.server.running_gets = 100
        self._run(deadline_in=40, extract=drainer._extract_destination)
        self.cfg.privacy_mode = "metadata_only"
        self.cfg.batch_size = 10
        self.server.running_gets = 0
        real_move = batch_exporter._move_aside
        raced = []

        def race_after_move(dest_dir: Path, filename: str, *args: Any, **kwargs: Any) -> Any:
            claimed = real_move(dest_dir, filename, *args, **kwargs)
            if not raced and filename == b0.name and claimed is not None:
                raced.append(1)
                self._recover_outbox(self.cfg, state_dir)
            return claimed

        with mock.patch.object(batch_exporter, "_move_aside", race_after_move):
            self._run(extract=drainer._extract_destination)
        self.assertEqual(len(raced), 1)
        self.assertEqual(self._conserved_ids(dest, state_dir), set(all_ids))
        self._until_quiet(extract=drainer._extract_destination)
        self.assertEqual(self._pending_names(), [])
        self._assert_loaded_once(all_ids)

    def test_t46_set_aside_cleanup_race_preserves_republished_rows(self) -> None:
        for outcome in ("failed", "uncertain"):
            with self.subTest(outcome=outcome):
                self._fresh()
                self._envelope("a.json", [_row("a-0")])
                if outcome == "failed":
                    self.server.next_job_errors = [_ACCESS_DENIED]
                    self.server.running_gets = 100
                    self._run(deadline_in=40)
                    self.server.running_gets = 0
                else:
                    denied = ("status", 403, _error(403, "Access Denied: Job", "accessDenied"))
                    self.server.faults["job"].extend([denied] * 20)
                    for _ in range(3):
                        self._run(max_retry_age_s=1500)
                        self.clock.advance(700)
                real_read = spool._open_regular_nofollow_read
                reads = []

                def race_on_second_read(path: Path, *args: Any, **kwargs: Any) -> bytes:
                    data = real_read(path, *args, **kwargs)
                    if Path(path).name == "a.json":
                        reads.append(1)
                        # First read is step 1 (writing the copy); second read is step 3
                        # (before deleting the source). Republish with a new row right then.
                        if len(reads) == 2:
                            self._envelope("a.json", [_row("a-0"), _row("n-0")])
                    return data

                with mock.patch.object(spool, "_open_regular_nofollow_read", race_on_second_read):
                    self._run(max_retry_age_s=1500 if outcome == "uncertain" else 0)
                self.assertGreaterEqual(len(reads), 2)
                self.assertEqual(self._conserved_ids(self.dest), {"a-0", "n-0"})
                self.assertIn("a.json", self._pending_names())
                self.assertEqual(self._rows_of("a.json"), ["a-0", "n-0"])
                self.server.faults["job"].clear()
                self.server.reply_done = True
                self.clock.advance(50)
                self._until_quiet()
                self.assertEqual(self._upload_rows(), [["a-0"], ["n-0"]])
                self.assertEqual(
                    self._table_ids(), ["a-0", "n-0"] if outcome == "uncertain" else ["n-0"]
                )
                self.assertEqual(self._conserved_ids(self.dest), {"a-0", "n-0"})

    def test_t46_drop_ended_cleanup_race_preserves_republished_rows(self) -> None:
        self._envelope("a.json", [_row("a-0")])
        self.server.reply_done = True
        self.assertEqual(self._run(), _DONE)
        self._envelope("a.json", [_row("a-0")])
        real_read = spool._open_regular_nofollow_read
        raced = []

        def race_in_drop_ended(path: Path, *args: Any, **kwargs: Any) -> bytes:
            data = real_read(path, *args, **kwargs)
            if not raced and Path(path).name == "a.json":
                raced.append(1)
                self._envelope("a.json", [_row("a-0"), _row("n-0")])
            return data

        with mock.patch.object(spool, "_open_regular_nofollow_read", race_in_drop_ended):
            self._run(force=True)
        self.assertEqual(len(raced), 1)
        self.assertEqual(self._conserved_ids(self.dest), {"a-0", "n-0"})
        self._until_quiet(force=True)
        self._assert_loaded_once(["a-0", "n-0"])

    def test_t46_screen_remove_and_rewrite_race_preserves_republished_rows(self) -> None:
        # Subtest 1: _screen remove branch raced between read and removal.
        with self.subTest("screen remove"):
            self._fresh()
            self._envelope("a.json", [_row("a-0")])
            self.server.reply_done = True
            self.assertEqual(self._run(), _DONE)
            self._envelope("x.json", [_row("a-0")])
            real_read = spool._open_regular_nofollow_read
            raced = []

            def race_screen_remove(path: Path, *args: Any, **kwargs: Any) -> bytes:
                data = real_read(path, *args, **kwargs)
                if Path(path).name == "x.json":
                    raced.append(1)
                    # Trigger after the last read of x.json (pre-read in Step 2, or
                    # _unchanged read in d9462c6b) so a non-claimed unlink loses n-0.
                    if len(raced) == (1 if hasattr(batch_exporter, "_move_aside") else 2):
                        self._envelope("x.json", [_row("a-0"), _row("n-0")])
                return data

            with mock.patch.object(spool, "_open_regular_nofollow_read", race_screen_remove):
                result = self._run(enabled=False)
            self.assertGreaterEqual(len(raced), 1)
            self.assertTrue(result.waiting)
            self.assertIsNotNone(result.wake_at)
            self.assertEqual(self._rows_of("x.json"), ["a-0", "n-0"])
            self._until_quiet(force=True)
            self._assert_loaded_once(["a-0", "n-0"])

        # Subtest 2: _rewrite_pending raced between _unchanged/read and replace.
        with self.subTest("rewrite before move"):
            self._fresh()
            x = self._envelope("x.json", [_row("a-0"), _row("m-0")])
            seen = x.read_bytes()
            shorter = dict(json.loads(seen), rows=[_row("m-0")])
            # Replace x.json right before _rewrite_pending claims/replaces it.
            self._envelope("x.json", [_row("a-0"), _row("m-0"), _row("n-0")])
            self.assertIsNone(
                batch_exporter._rewrite_pending(self.dest, "x.json", shorter, seen)
            )
            self.assertEqual(self._rows_of("x.json"), ["a-0", "m-0", "n-0"])

        # Subtest 3: _rewrite_pending raced AFTER _move_aside (new file at target).
        with self.subTest("rewrite after claim"):
            self._fresh()
            self.assertTrue(hasattr(batch_exporter, "_move_aside"))
            x = self._envelope("x.json", [_row("a-0"), _row("m-0")])
            seen = x.read_bytes()
            shorter = dict(json.loads(seen), rows=[_row("m-0")])
            real_move = batch_exporter._move_aside

            def publish_after_move(
                dest_dir: Path, filename: str, *args: Any, **kwargs: Any
            ) -> Any:
                claimed = real_move(dest_dir, filename, *args, **kwargs)
                if filename == "x.json" and claimed is not None:
                    self._envelope("x.json", [_row("p-0")])
                return claimed

            with mock.patch.object(batch_exporter, "_move_aside", publish_after_move):
                ok = batch_exporter._rewrite_pending(self.dest, "x.json", shorter, seen)
            self.assertIsNone(ok)
            # x.json holds p-0 untouched, and the claimed file was given back under a fresh name.
            self.assertEqual(self._rows_of("x.json"), ["p-0"])
            self.assertEqual(self._conserved_ids(self.dest), {"a-0", "m-0", "p-0"})

    def test_t46_claim_name_stays_under_255_bytes_for_max_length_filename(self) -> None:
        self.assertTrue(hasattr(batch_exporter, "_move_aside"))
        name = "x" * 250 + ".json"
        raw_a = json.dumps(self._envelope_dict([_row("a-0")])).encode("ascii")
        try:
            self._write_raw(name, raw_a)
        except OSError:
            self.skipTest("this system does not allow 255-byte filenames")
        seen_claims: list[str] = []
        real_move = batch_exporter._move_aside

        def track_move(dest_dir: Path, filename: str, *args: Any, **kwargs: Any) -> Any:
            claimed = real_move(dest_dir, filename, *args, **kwargs)
            if claimed is not None:
                seen_claims.append(claimed.name)
            return claimed

        self.server.reply_done = True
        with mock.patch.object(batch_exporter, "_move_aside", track_move):
            self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(len(seen_claims), 1)
        self.assertTrue(seen_claims[0].startswith(".load_claim-"))
        self.assertLessEqual(len(seen_claims[0].encode("utf-8")), 210)
        self._assert_loaded_once(["a-0"])
        # Also test _rewrite_pending (screening) on a 255-byte filename.
        raw_both = json.dumps(self._envelope_dict([_row("a-0"), _row("n-0")])).encode("ascii")
        self._write_raw(name, raw_both)
        with mock.patch.object(batch_exporter, "_move_aside", track_move):
            self.assertEqual(self._run(force=True), _DONE)
        self.assertGreaterEqual(len(seen_claims), 3)
        for cname in seen_claims:
            self.assertLessEqual(len(cname.encode("utf-8")), 210)
        self._assert_loaded_once(["a-0", "n-0"])

    def test_t46_give_back_never_overwrites_and_handles_no_hardlink_fs(self) -> None:
        self.assertTrue(hasattr(batch_exporter, "_give_back"))
        # Subtest A: occupied target -> restored to a fresh name; existing target untouched.
        with self.subTest("occupied target"):
            self._fresh()
            self._envelope("a.json", [_row("new-0")])
            claim = self.dest / ".load_claim-0123456789abcdef-a.json"
            claim.write_bytes(json.dumps(self._envelope_dict([_row("old-0")])).encode("ascii"))
            restored = batch_exporter._give_back(claim, "a.json")
            self.assertFalse(os.path.lexists(claim))
            self.assertNotEqual(restored.name, "a.json")
            self.assertEqual(self._rows_of("a.json"), ["new-0"])
            self.assertEqual(self._rows_of(restored.name), ["old-0"])

        # Subtest B: same inode -> unlinks claim without duplicating file.
        if hasattr(os, "link"):
            with self.subTest("same inode"):
                self._fresh()
                target = self._envelope("a.json", [_row("a-0")])
                claim = self.dest / ".load_claim-0123456789abcdef-a.json"
                os.link(str(target), str(claim))
                restored = batch_exporter._give_back(claim, "a.json")
                self.assertEqual(restored, target)
                self.assertFalse(os.path.lexists(claim))
                self.assertEqual(self._pending_names(), ["a.json"])

        # Subtest C: hard links unsupported (EPERM / ENOTSUP) -> fresh name without clobbering.
        for code in (errno.EPERM, getattr(errno, "ENOTSUP", errno.EPERM)):
            with self.subTest(errno=code):
                self._fresh()
                self._envelope("a.json", [_row("keep-0")])
                claim = self.dest / ".load_claim-0123456789abcdef-a.json"
                claim.write_bytes(
                    json.dumps(self._envelope_dict([_row("claim-0")])).encode("ascii")
                )
                with mock.patch.object(os, "link", side_effect=OSError(code, "unsupported")):
                    restored = batch_exporter._give_back(claim, "a.json")
                self.assertFalse(os.path.lexists(claim))
                self.assertNotEqual(restored.name, "a.json")
                self.assertEqual(self._rows_of("a.json"), ["keep-0"])
                self.assertEqual(self._rows_of(restored.name), ["claim-0"])

        # Subtest D: _move_aside refuses symlinks, directories, and foreign-UID files.
        if os.name == "posix":
            with self.subTest("move_aside refuses symlink"):
                self._fresh()
                target = self.root / "outside.json"
                target.write_bytes(b"{}")
                os.symlink(target, self.dest / "a.json")
                with self.assertRaises(spool.SpoolSecurityError):
                    batch_exporter._move_aside(self.dest, "a.json")
                self.assertTrue(os.path.islink(self.dest / "a.json"))
                self.assertEqual(
                    [n for n in os.listdir(self.dest) if n.startswith(".load_claim-")], []
                )
            with self.subTest("move_aside refuses directory"):
                self._fresh()
                (self.dest / "a.json").mkdir()
                with self.assertRaises(spool.SpoolSecurityError):
                    batch_exporter._move_aside(self.dest, "a.json")
                self.assertTrue((self.dest / "a.json").is_dir())
            with self.subTest("move_aside refuses foreign uid"):
                self._fresh()
                a = self._envelope("a.json", [_row("a-0")])
                with mock.patch.object(spool, "_euid", return_value=os.geteuid() + 1):
                    with self.assertRaises(spool.SpoolSecurityError):
                        batch_exporter._move_aside(self.dest, "a.json")
                self.assertTrue(a.exists())
                self.assertEqual(
                    [n for n in os.listdir(self.dest) if n.startswith(".load_claim-")], []
                )

    def test_t46_leftover_load_claim_files_recovered_at_start_of_process_pending(self) -> None:
        # Subtest A: leftover claim recovered even when caller passes pending=[].
        for enabled in (True, False):
            with self.subTest("empty pending", enabled=enabled):
                self._fresh()
                claim = self.dest / ".load_claim-0123456789abcdef-a.json"
                claim.write_bytes(json.dumps(self._envelope_dict([_row("a-0")])).encode("ascii"))
                self._age(claim, 400)
                self.server.reply_done = True
                result = self._run(enabled=enabled, force=True, pending=[])
                self.assertFalse(os.path.lexists(claim))
                self.assertTrue(result.did_work)
                if enabled:
                    self._assert_loaded_once(["a-0"])
                    self.assertEqual(self._pending_names(), [])
                else:
                    self.assertEqual([p.name for p in result.delegate], ["a.json"])

        # Subtest B: leftover claim when target name is now occupied by new rows.
        with self.subTest("occupied target during recovery"):
            self._fresh()
            self._envelope("a.json", [_row("new-0")])
            claim = self.dest / ".load_claim-0123456789abcdef-a.json"
            claim.write_bytes(json.dumps(self._envelope_dict([_row("old-0")])).encode("ascii"))
            self._age(claim, 400)
            self.server.reply_done = True
            self._until_quiet(force=True)
            self.assertFalse(os.path.lexists(claim))
            self._assert_loaded_once(["new-0", "old-0"])

        # Subtest C: symlink at .load_claim-* is refused fail-closed.
        if os.name == "posix":
            with self.subTest("symlinked claim"):
                self._fresh()
                target = self.root / "outside.json"
                target.write_bytes(b"{}")
                link = self.dest / ".load_claim-0123456789abcdef-a.json"
                os.symlink(target, link)
                self._envelope("b.json", [_row("b-0")])
                result = _run_without_oserror(self, force=True)
                self.assertEqual(result.held, frozenset({"b.json"}))
                self.assertIsNotNone(result.wake_at)
                self.assertTrue((self.stats["last_error"] or "").startswith("load_job_io_error: "))
                self.assertTrue(os.path.islink(link))
                self.assertEqual(target.read_bytes(), b"{}")

    # -- attempts > 0 unknown streaming outcome ------------------------------

    def test_t46_attempts_positive_or_invalid_is_delegated_not_sealed(self) -> None:
        bad_attempts: list[Any] = [
            1, 2, 10, True, False, -1, 1.5, 0.0, "1", "0", "bad", [1], {"a": 1},
        ]
        for value in bad_attempts:
            with self.subTest(attempts=value):
                self._fresh()
                bad = self._envelope("a.json", [_row("a-0")], attempts=value)
                good = self._envelope("b.json", [_row("b-0")], attempts=0)
                before = bad.read_bytes()
                self.server.reply_done = True
                result = self._run(force=True)
                self.assertEqual(result.delegate, (bad,))
                self.assertEqual(result.held, frozenset())
                self.assertEqual(bad.read_bytes(), before)
                self.assertEqual(self._upload_rows(), [["b-0"]])
                self._assert_loaded_once(["b-0"])
                self.assertFalse(os.path.lexists(good))
        # Absent or None attempts still seals cleanly.
        for label, drop in (("absent", True), ("none", False)):
            with self.subTest(attempts=label):
                self._fresh()
                env = self._envelope_dict([_row("c-0")])
                if drop:
                    env.pop("attempts", None)
                else:
                    env["attempts"] = None
                self._write_raw("c.json", json.dumps(env).encode("ascii"))
                self.server.reply_done = True
                self.assertEqual(self._run(force=True), _DONE)
                self._assert_loaded_once(["c-0"])

    def test_t46_attempts_positive_still_screened_against_completed_uncertain_and_inflight(
        self,
    ) -> None:
        # Already-loaded rows are stripped from an attempts > 0 file, remaining rows delegated.
        with self.subTest("screened against loaded"):
            self._fresh()
            self._envelope("a.json", [_row("a-0")])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            x = self._envelope("x.json", [_row("a-0"), _row("n-0")], attempts=2)
            result = self._run(force=True)
            self.assertEqual(result.delegate, (x,))
            self.assertEqual(self._rows_of("x.json"), ["n-0"])
            self.assertEqual(result.rows_already_loaded, 1)
            self.assertEqual(self.stats.get("rows_already_loaded"), 1)
            self.assertEqual(self._upload_rows(), [["a-0"]])

        # File with only already-loaded rows and attempts > 0 is removed.
        with self.subTest("all loaded removed"):
            self._fresh()
            self._envelope("a.json", [_row("a-0")])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            self._envelope("x.json", [_row("a-0")], attempts=3)
            result = self._run(force=True)
            self.assertEqual(result.delegate, ())
            self.assertEqual(self._pending_names(), [])
            self.assertEqual(result.rows_already_loaded, 1)

        # In-flight row holds attempts > 0 file until batch completes.
        with self.subTest("held by in-flight"):
            self._fresh()
            self._envelope("a.json", [_row("a-0")])
            x = self._envelope("x.json", [_row("a-0"), _row("n-0")], attempts=2)
            result = self._run(deadline_in=10)
            self.assertEqual(result.delegate, ())
            self.assertEqual(result.held, frozenset({"a.json", "x.json"}))
            self.server.reply_done = True
            after = self._run(force=True)
            self.assertEqual(after.delegate, (x,))
            self.assertEqual(self._rows_of("x.json"), ["n-0"])

        # Duplicate rows inside an attempts > 0 file are NOT stripped (left to insertAll).
        with self.subTest("keeps in-file duplicate"):
            self._fresh()
            dup = [_row("n-0"), _row("n-0", span_id="2" * 16)]
            x = self._envelope("x.json", dup, attempts=2)
            before = x.read_bytes()
            result = self._run(force=True)
            self.assertEqual(result.delegate, (x,))
            self.assertEqual(x.read_bytes(), before)

    # -- pending replay vs later uncertain batch -----------------------------

    def test_t46_pending_replay_cannot_bypass_later_uncertain_batch(self) -> None:
        # Subtest A: original batch is in flight while an older replay file is already
        # pending; when the original batch later ends uncertain, the pending replay must
        # not send the event a second time.
        for enabled in (True, False):
            with self.subTest("copied uncertain", enabled=enabled):
                self._fresh()
                self._envelope("a.json", [_row("a-0")])
                denied = ("status", 403, _error(403, "Access Denied: Job", "accessDenied"))
                self.server.faults["job"].extend([denied] * 20)
                # Original batch a.json is submitted and cannot be followed.
                self._run(max_retry_age_s=1500)
                self.assertEqual(self._manifest()["state"], "submitted")
                # An unrelated replay from an earlier dead-letter file is already pending.
                self._envelope("replay-0.json", [_row("a-0")], replayed_from="dl-earlier.json")
                for _ in range(3):
                    self.clock.advance(700)
                    self._run(max_retry_age_s=1500, pending=[self.dest / "a.json"])
                (unc_copy,) = self._uncertain_files()
                self.server.faults["job"].clear()
                self.server.reply_done = True
                uploads_before = len(self._uploads())
                # Screening replay-0.json must NOT send a-0: it came from dl-earlier.json,
                # not unc_copy!
                result = self._run(enabled=enabled, force=True)
                self.assertEqual(result.delegate, ())
                self.assertEqual(len(self._uploads()), uploads_before)
                self.assertEqual(self._pending_names(), [])
                # Moving unc_copy to dead-letter and replaying DOES authorize and send a-0.
                dl_dir = spool.dead_letter_dir(self.dest)
                spool.ensure_secure_dir(dl_dir, root_boundary=self.dest)
                os.replace(unc_copy, dl_dir / unc_copy.name)
                self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
                (auth_replay,) = self._pending()
                self._age(auth_replay, 400)
                self.assertEqual(self._run(force=True), _DONE)
                self.assertEqual(len(self._uploads()), uploads_before + 1)

        # Subtest B: later uncertain batch had no copy yet (copied: "") -> replay's row
        # joins the uncertain copy via _follow instead of being sent!
        with self.subTest("late uncertain without copy"):
            self._fresh()
            row = _row("a-0")
            listed = {
                "name": "b.json",
                "rows_sha256": _rows_sha256([row]),
                "rows": 1,
                "row_ids": _row_ids([row]),
                "copied": "",
            }
            batch = {
                "job_id": _JOB0,
                "outcome": "uncertain",
                "completed_at": self.clock.wall - 10,
                "job_project": _PROJECT,
                "location": "EU",
                "files": [listed],
            }
            spool.write_envelope_atomic(
                self.dest, {"version": 2, "batches": [batch]}, filename=_COMPLETED
            )
            self._envelope("replay-0.json", [row, _row("m-0")], replayed_from="dl-old.json")
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            # Only m-0 was sent; a-0 joined load-uncertain/!
            self.assertEqual(self._upload_rows(), [["m-0"]])
            (entry,) = self._uncertain()
            self.assertEqual((entry["rows"], entry["job_id"]), ([row], _JOB0))

        # Subtest C: sibling -1 uncertain copy replay IS authorized.
        with self.subTest("sibling -1 uncertain replay authorized"):
            self._fresh()
            row = _row("a-0")
            listed = {
                "name": "b.json",
                "rows_sha256": _rows_sha256([row]),
                "rows": 1,
                "row_ids": _row_ids([row]),
            }
            batch = {
                "job_id": _JOB0,
                "outcome": "uncertain",
                "completed_at": self.clock.wall - 10,
                "job_project": _PROJECT,
                "location": "EU",
                "files": [listed],
            }
            spool.write_envelope_atomic(
                self.dest, {"version": 2, "batches": [batch]}, filename=_COMPLETED
            )
            base_name = batch_exporter._uncertain_name(listed, _JOB0)
            sib_name = base_name[: -len(".json")] + "-1.json"
            self._envelope("replay-sib.json", [row], replayed_from=sib_name)
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            self.assertEqual(self._upload_rows(), [["a-0"]])

        # Subtest D: hand-restored quarantined_at file without matching job_id does NOT bypass.
        with self.subTest("quarantined without matching job_id blocked"):
            self._fresh()
            row = _row("a-0")
            listed = {
                "name": "b.json",
                "rows_sha256": _rows_sha256([row]),
                "rows": 1,
                "row_ids": _row_ids([row]),
                "row_digests": _row_digests([row]),
            }
            batch = {
                "job_id": _JOB0,
                "outcome": "uncertain",
                "completed_at": self.clock.wall - 10,
                "job_project": _PROJECT,
                "location": "EU",
                "files": [listed],
            }
            spool.write_envelope_atomic(
                self.dest, {"version": 2, "batches": [batch]}, filename=_COMPLETED
            )
            self._envelope("hand.json", [row], quarantined_at=5.0)
            self._envelope("other-job.json", [row], quarantined_at=5.0, job_id=_JOB1)
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            self.assertEqual(self._uploads(), [])
            self.assertEqual(self._pending_names(), [])

    # -- non-None wake_at invariant ------------------------------------------

    def test_t46_wake_at_is_never_none_when_files_are_held_or_waiting(self) -> None:
        # Symlinked manifest with pending file -> non-None bounded wake_at.
        if os.name == "posix":
            with self.subTest("symlinked manifest"):
                self._fresh()
                target = self.root / "sym.json"
                target.write_bytes(b"{}")
                os.symlink(target, self.dest / batch_exporter.MANIFEST_FILENAME)
                self._envelope("a.json", [_row("a-0")])
                result = self._run()
                self.assertEqual(result.held, frozenset({"a.json"}))
                self.assertIsNotNone(result.wake_at)
                self.assertGreater(result.wake_at, self.clock.mono)
                self.assertLessEqual(result.wake_at, self.clock.mono + batch_exporter.MAX_BACKOFF_S)
                # Empty pending with symlinked manifest -> held is empty, wake_at is None.
                os.unlink(self.dest / "a.json")
                empty_res = self._run(pending=[])
                self.assertEqual(empty_res.held, frozenset())
                self.assertIsNone(empty_res.wake_at)

        # Newer manifest version and newer completed record -> non-None bounded wake_at.
        for filename, label in (
            (batch_exporter.MANIFEST_FILENAME, "newer manifest"),
            (_COMPLETED, "newer completed"),
        ):
            with self.subTest(label):
                self._fresh()
                (self.dest / filename).write_bytes(b'{"version": 99}')
                self._envelope("a.json", [_row("a-0")])
                result = self._run(force=True)
                self.assertEqual(result.held, frozenset({"a.json"}))
                self.assertIsNotNone(result.wake_at)
                self.assertGreater(result.wake_at, self.clock.mono)
                self.assertLessEqual(result.wake_at, self.clock.mono + batch_exporter.MAX_BACKOFF_S)

    # -- B-stem changed-content re-import & skipped-loaded count -------------

    def test_t46_outbox_batch_prefix_matches_spool_enqueue_rows(self) -> None:
        self.assertTrue(hasattr(batch_exporter, "_outbox_batch_prefix"))
        cfg, _state_dir, _dest = self._outbox_env()
        cfg.batch_size = 2
        bid = "20261230T050000Z-abc123"
        outbox_paths = spool.enqueue_rows(cfg, _rows("e", 5), batch_id=bid)
        self.assertEqual(len(outbox_paths), 3)
        prefixes = [batch_exporter._outbox_batch_prefix(p.name) for p in outbox_paths]
        self.assertEqual(prefixes, [bid, bid, bid])
        # Long / punctuated batch_id matches spool.py's cleaned 48-char prefix.
        long_bid = "batch!@#_" + "a" * 60
        expected_clean = "".join(ch for ch in long_bid if ch.isalnum() or ch in ("-", "_"))[:48]
        (long_path,) = spool.enqueue_rows(cfg, [_row("z-0")], batch_id=long_bid)
        self.assertEqual(batch_exporter._outbox_batch_prefix(long_path.name), expected_clean)
        # Non-outbox envelopes and replays return None.
        (plain_path,) = spool.enqueue_rows(cfg, [_row("p-0")])
        self.assertIsNone(batch_exporter._outbox_batch_prefix(plain_path.name))
        self.assertIsNone(batch_exporter._outbox_batch_prefix("a.json"))
        self.assertIsNone(batch_exporter._outbox_batch_prefix("replay-" + "0" * 32 + ".json"))
        self.assertIsNone(batch_exporter._outbox_batch_prefix("bid-b000-short.json"))

    def test_t46_changed_content_reimport_loads_while_same_digest_and_outbox_stem_skip(
        self,
    ) -> None:
        # Different-origin changed content (CLI re-import with richer data) loads!
        with self.subTest("changed content different origin loads"):
            self._fresh()
            self._envelope("a.json", [_row("a-0", content=json.dumps({"text": "v1"}))])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            richer = _row(
                "a-0", content=json.dumps({"text": "v2"}), error_message="enriched"
            )
            self._envelope("1735536000000000000-123-abcd1234.json", [richer])
            res = self._run(force=True)
            self.assertEqual(res.rows_already_loaded, 0)
            self.assertEqual(self.stats.get("rows_already_loaded", 0), 0)
            self.assertEqual(self._upload_rows(), [["a-0"], ["a-0"]])
            with self.server.lock:
                self.assertEqual(
                    [r["content"]["text"] for r in self.server.table], ["v1", "v2"]
                )

        # Identical content from different origin skips and counts rows_already_loaded!
        with self.subTest("same content different origin skips"):
            self._fresh()
            row = _row("a-0")
            self._envelope("a.json", [row])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            self._envelope("1735536000000000001-123-ef567890.json", [row])
            res = self._run(force=True)
            self.assertEqual(res.rows_already_loaded, 1)
            self.assertEqual(self.stats.get("rows_already_loaded"), 1)
            self.assertEqual(self._upload_rows(), [["a-0"]])

        # Same outbox batch prefix with changed content (metadata_only recovery) skips!
        with self.subTest("same outbox prefix metadata_only skips"):
            self._fresh()
            cfg, state_dir, dest = self._outbox_env()
            cfg.batch_size = 2
            self.cfg = cfg
            self.dest = dest
            rows = _rows("e", 4, content=json.dumps({"text": "secret prompt"}))
            self._stage_and_publish(cfg, state_dir, rows)
            self.server.reply_done = True
            self.assertEqual(self._run(force=True, extract=drainer._extract_destination), _DONE)
            self.assertEqual(len(self._uploads()), 1)
            # Recover under metadata_only combining b001 into b000 with redacted content.
            cfg.privacy_mode = "metadata_only"
            cfg.batch_size = 10
            recovered = self._recover_outbox(cfg, state_dir)
            self.assertEqual(len(recovered), 1)
            rec_rows = json.loads(recovered[0].read_bytes())["rows"]
            self.assertNotEqual(rec_rows[0].get("content"), rows[0].get("content"))
            res = self._run(force=True, extract=drainer._extract_destination)
            self.assertEqual(res.rows_already_loaded, 4)
            self.assertEqual(self.stats.get("rows_already_loaded"), 4)
            self.assertEqual(self._pending_names(), [])
            self.assertEqual(len(self._uploads()), 1)
            self._assert_loaded_once([r["event_id"] for r in rows])

        # Legacy v2 record entry without row_digests keeps id-only fallback.
        with self.subTest("legacy v2 without row_digests"):
            self._fresh()
            row = _row("a-0")
            legacy = {
                "version": 2,
                "batches": [{
                    "job_id": _JOB0,
                    "outcome": "loaded",
                    "completed_at": self.clock.wall - 30,
                    "files": [{
                        "name": "a.json",
                        "rows_sha256": _rows_sha256([row]),
                        "rows": 1,
                        "row_ids": _row_ids([row]),
                    }],
                }],
            }
            spool.write_envelope_atomic(self.dest, legacy, filename=_COMPLETED)
            self._envelope("x.json", [_row("a-0", status="ERROR")])
            res = self._run(force=True)
            self.assertEqual(res.rows_already_loaded, 1)
            self.assertEqual(self.stats.get("rows_already_loaded"), 1)
            self.assertEqual(self._pending_names(), [])
            self.assertEqual(self._uploads(), [])

        # Invalid row_digests in completed record is rejected and quarantined.
        for bad_digests in ("short", "g" * 16, "A" * 16, ["0" * 16], 123):
            with self.subTest(bad_digests=bad_digests):
                self._fresh()
                row = _row("a-0")
                bad_rec = {
                    "version": 2,
                    "batches": [{
                        "job_id": _JOB0,
                        "outcome": "loaded",
                        "completed_at": self.clock.wall - 30,
                        "files": [{
                            "name": "a.json",
                            "rows_sha256": _rows_sha256([row]),
                            "rows": 1,
                            "row_ids": _row_ids([row]),
                            "row_digests": bad_digests,
                        }],
                    }],
                }
                spool.write_envelope_atomic(self.dest, bad_rec, filename=_COMPLETED)
                self._envelope("x.json", [row])
                self.server.reply_done = True
                self.assertEqual(self._run(force=True), _DONE)
                self.assertEqual(len(self._dead_letters(prefix="corrupt-")), 1)
                self.assertTrue(
                    (self.stats["last_error"] or "").startswith("load_job_completed_invalid: ")
                )
                self.assertEqual(self._upload_rows(), [["a-0"]])

    # -- N2 residual: unread backoff reset -----------------------------------

    def test_t46_unread_backoff_not_cleared_when_call_reads_no_pending_files(self) -> None:
        for scenario in ("not due", "gated by local backoff", "in-flight manifest", "dry_run cut"):
            with self.subTest(scenario=scenario):
                self._fresh()
                key = str(self.dest)
                unread_key = key + "\0unread"
                self._envelope("a.json", [_row("a-0")])
                self.server.reply_done = True
                self.assertEqual(self._run(force=True), _DONE)
                if scenario == "in-flight manifest":
                    self._envelope("b.json", [_row("b-0")], age=400)
                    self.server.reply_done = False
                    self.server.running_gets = 1000
                    self._run(enabled=True, deadline_in=40)
                    self.assertEqual(self._manifest()["state"], "submitted")
                x = self._envelope("x.json", [_row("a-0"), _row("n-0")], age=400)
                real_read = spool._open_regular_nofollow_read
                unreadable = {"on": True}

                def flaky(path: Path, *args: Any, **kwargs: Any) -> bytes:
                    if unreadable["on"] and Path(path).name == "x.json":
                        cause = OSError(errno.EMFILE, "Too many open files")
                        raise spool.SpoolSecurityError(
                            f"Cannot safely open {path}: {cause}"
                        ) from cause
                    return real_read(path, *args, **kwargs)

                with (
                    mock.patch.object(spool, "_open_regular_nofollow_read", flaky),
                    mock.patch("random.uniform", side_effect=lambda low, high: high),
                ):
                    # Reach step 3 on x.json.
                    for step in (1, 2, 3):
                        _run_without_oserror(self, enabled=False, deadline_in=5)
                        self.clock.advance(2.0 ** (step - 1))
                    if scenario == "in-flight manifest":
                        self.assertEqual(self._manifest()["state"], "submitted")
                    self.assertEqual(batch_exporter._MEMORY_BACKOFF[unread_key][0], 3)
                    before = batch_exporter._MEMORY_BACKOFF[unread_key]
                    if scenario == "not due":
                        self._age(x, 10)  # fresh: not due yet
                        res = _run_without_oserror(self, enabled=True, force=False)
                        self.assertTrue(res.waiting)
                    elif scenario == "gated by local backoff":
                        batch_exporter._MEMORY_BACKOFF[key] = (1, self.clock.mono + 60.0)
                        _run_without_oserror(self, enabled=True, force=True)
                    elif scenario == "in-flight manifest":
                        # Polls the in-flight batch and does not read x.json.
                        _run_without_oserror(self, enabled=True, deadline_in=40)
                    else:
                        self._envelope("0.json", [_row("d-0")], dry_run=True)
                        _run_without_oserror(self, enabled=True, force=True)
                    # Unread backoff MUST NOT have been cleared!
                    self.assertEqual(batch_exporter._MEMORY_BACKOFF.get(unread_key), before)
                    # Next actual reading call advances to step 4 (not step 1!).
                    batch_exporter._MEMORY_BACKOFF.pop(key, None)
                    if scenario == "dry_run cut":
                        os.unlink(self.dest / "0.json")
                    self.clock.advance(10)
                    _run_without_oserror(self, enabled=False)
                    self.assertEqual(batch_exporter._MEMORY_BACKOFF[unread_key][0], 4)
                    # Once x.json becomes readable and is read, the backoff clears.
                    unreadable["on"] = False
                    if scenario == "in-flight manifest":
                        self.server.running_gets = 0
                    self._run(enabled=False)
                    self.assertNotIn(unread_key, batch_exporter._MEMORY_BACKOFF)

    # -- streaming-handoff TOCTOU closure ------------------------------------

    def test_t46_streaming_handoff_rescreens_when_outbox_recovery_rewrites_delegated_file(
        self,
    ) -> None:
        self.assertTrue(hasattr(batch_exporter, "screen_envelope_for_streaming"))
        # Subtest A: unchanged file takes fast path using delegated_digests.
        with self.subTest("unchanged fast path"):
            self._fresh()
            self._envelope("a.json", [_row("a-0")])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            x = self._envelope("x.json", [_row("a-0"), _row("n-0")], attempts=2)
            batch = self._run(force=True)
            self.assertEqual(batch.delegate, (x,))
            expected = hashlib.sha256(x.read_bytes()).hexdigest()
            self.assertEqual(batch.delegated_digests.get("x.json"), expected)
            snap = batch_exporter.screen_envelope_for_streaming(
                x,
                self.dest,
                self.cfg,
                extract_destination=_extract,
                stats=self.stats,
                expected_digest=batch.delegated_digests.get("x.json"),
                now=self.clock.now,
                monotonic=self.clock.monotonic,
            )
            self.assertEqual(snap.action, "send")
            self.assertEqual([r["event_id"] for r in snap.envelope["rows"]], ["n-0"])
            self.assertFalse(snap.did_work)
            self.assertEqual(snap.rows_already_loaded, 0)

        # Subtest B: real outbox recovery rewrites delegated file between process_pending
        # and streaming consumer open -> already-loaded rows are stripped, new rows kept!
        with self.subTest("outbox recovery race after delegate"):
            self._fresh()
            cfg, state_dir, dest = self._outbox_env()
            cfg.batch_size = 3
            self.cfg = cfg
            self.dest = dest
            rows = _rows("e", 6)
            b0, b1 = self._stage_and_publish(cfg, state_dir, rows)
            # Load b0 (e-0..e-2).
            self.server.reply_done = True
            self.assertEqual(
                self._run(force=True, pending=[b0], extract=drainer._extract_destination), _DONE
            )
            # Now b0 is recreated with an unloaded row [e-3] and delegated (enabled=False).
            self._envelope(b0.name, [_row("e-3")], attempts=1)
            batch = self._run(enabled=False, extract=drainer._extract_destination)
            self.assertIn(b0, batch.delegate)
            digest_before = batch.delegated_digests.get(b0.name)
            self.assertIsNotNone(digest_before)
            # RACE: before consumer opens b0, real outbox recovery combines all 6 rows
            # (e-0..e-5) into b0 under metadata_only!
            cfg.privacy_mode = "metadata_only"
            cfg.batch_size = 10
            self._recover_outbox(cfg, state_dir)
            self.assertNotEqual(hashlib.sha256(b0.read_bytes()).hexdigest(), digest_before)
            stats = drainer._new_drain_stats(dest)
            snap = batch_exporter.screen_envelope_for_streaming(
                b0,
                dest,
                cfg,
                extract_destination=drainer._extract_destination,
                stats=stats,
                expected_digest=digest_before,
                now=self.clock.now,
                monotonic=self.clock.monotonic,
            )
            self.assertEqual(snap.action, "send")
            self.assertEqual([r["event_id"] for r in snap.envelope["rows"]], ["e-3", "e-4", "e-5"])
            self.assertEqual(snap.rows_already_loaded, 3)
            self.assertEqual(stats.get("rows_already_loaded"), 3)
            self.assertTrue(snap.did_work)
            self.assertEqual(b0.read_bytes(), snap.raw)

        # Subtest C: rewritten file holds ONLY already-loaded rows -> removed and skipped.
        with self.subTest("rewritten to all loaded skips"):
            self._fresh()
            self._envelope("a.json", [_row("a-0")])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            x = self._envelope("x.json", [_row("n-0")])
            batch = self._run(enabled=False)
            self._envelope("x.json", [_row("a-0")])  # replaced with loaded row
            stats = drainer._new_drain_stats(self.dest)
            snap = batch_exporter.screen_envelope_for_streaming(
                x,
                self.dest,
                self.cfg,
                extract_destination=_extract,
                stats=stats,
                expected_digest=batch.delegated_digests.get("x.json"),
                now=self.clock.now,
                monotonic=self.clock.monotonic,
            )
            self.assertEqual(snap.action, "skip")
            self.assertEqual(snap.rows_already_loaded, 1)
            self.assertTrue(snap.did_work)
            self.assertEqual(self._pending_names(), [])

        # Subtest D: rewritten file introduces a row in an active in-flight load batch -> hold!
        with self.subTest("rewritten to in-flight row holds"):
            self._fresh()
            self._envelope("a.json", [_row("a-0")])
            x = self._envelope("x.json", [_row("n-0")])
            self.server.running_gets = 100
            batch = self._run(enabled=True, deadline_in=40, pending=[self.dest / "a.json"])
            self.assertEqual(self._manifest()["state"], "submitted")
            batch2 = self._run(enabled=False, deadline_in=5)
            self.assertEqual(batch2.delegate, (x,))
            self._envelope("x.json", [_row("a-0")])
            stats = drainer._new_drain_stats(self.dest)
            snap = batch_exporter.screen_envelope_for_streaming(
                x,
                self.dest,
                self.cfg,
                extract_destination=_extract,
                stats=stats,
                expected_digest=batch2.delegated_digests.get("x.json"),
                now=self.clock.now,
                monotonic=self.clock.monotonic,
            )
            self.assertEqual(snap.action, "hold")
            self.assertIsNotNone(snap.wake_at)
            self.assertEqual(self._rows_of("x.json"), ["a-0"])

        # Subtest E: rewritten file with pending_dead_letters and all rows loaded stays for DL.
        with self.subTest("rewritten pending_dead_letters stays"):
            self._fresh()
            self._envelope("a.json", [_row("a-0")])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            waiting = [{"rows": [_row("bad-0")], "reason": "rejected"}]
            x = self._envelope("x.json", [_row("n-0")], pending_dead_letters=waiting)
            batch = self._run(enabled=False)
            self._envelope("x.json", [_row("a-0")], pending_dead_letters=waiting)
            stats = drainer._new_drain_stats(self.dest)
            snap = batch_exporter.screen_envelope_for_streaming(
                x,
                self.dest,
                self.cfg,
                extract_destination=_extract,
                stats=stats,
                expected_digest=batch.delegated_digests.get("x.json"),
                now=self.clock.now,
                monotonic=self.clock.monotonic,
            )
            self.assertEqual(snap.action, "send")
            self.assertEqual(snap.envelope["rows"], [])
            self.assertEqual(snap.envelope["pending_dead_letters"], waiting)
            self.assertEqual(snap.rows_already_loaded, 1)

        # Subtest F: caller passes pre-opened raw bytes directly (no second open).
        with self.subTest("pre-opened raw avoids second read"):
            self._fresh()
            self._envelope("a.json", [_row("a-0")])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            x = self._envelope("x.json", [_row("n-0")])
            batch = self._run(enabled=False)
            raw = x.read_bytes()
            with mock.patch.object(
                spool, "_open_regular_nofollow_read", side_effect=AssertionError("reopened!")
            ):
                snap = batch_exporter.screen_envelope_for_streaming(
                    x,
                    self.dest,
                    self.cfg,
                    extract_destination=_extract,
                    stats=drainer._new_drain_stats(self.dest),
                    raw=raw,
                    expected_digest=batch.delegated_digests.get("x.json"),
                    now=self.clock.now,
                    monotonic=self.clock.monotonic,
                )
            self.assertEqual(snap.action, "send")
            self.assertEqual(snap.raw, raw)

        # Subtest G: rewritten file introduces a row from a late uncertain batch -> joins copy!
        with self.subTest("rewritten late uncertain joins copy"):
            self._fresh()
            row = _row("a-0")
            listed = {
                "name": "a.json",
                "rows_sha256": _rows_sha256([row]),
                "rows": 1,
                "row_ids": _row_ids([row]),
                "row_digests": _row_digests([row]),
                "copied": "",
            }
            batch_rec = {
                "job_id": _JOB0,
                "outcome": "uncertain",
                "completed_at": self.clock.wall - 10,
                "job_project": _PROJECT,
                "location": "EU",
                "files": [listed],
            }
            spool.write_envelope_atomic(
                self.dest, {"version": 2, "batches": [batch_rec]}, filename=_COMPLETED
            )
            x = self._envelope("x.json", [_row("n-0")])
            batch = self._run(enabled=False)
            self._envelope("x.json", [row, _row("n-0")])
            stats = drainer._new_drain_stats(self.dest)
            snap = batch_exporter.screen_envelope_for_streaming(
                x,
                self.dest,
                self.cfg,
                extract_destination=_extract,
                stats=stats,
                expected_digest=batch.delegated_digests.get("x.json"),
                now=self.clock.now,
                monotonic=self.clock.monotonic,
            )
            self.assertEqual(snap.action, "send")
            self.assertEqual([r["event_id"] for r in snap.envelope["rows"]], ["n-0"])
            self.assertTrue(snap.did_work)
            (entry,) = self._uncertain()
            self.assertEqual((entry["rows"], entry["job_id"]), ([row], _JOB0))

        # Subtest H: unreadable completed record or unsafe dest_dir fails closed with hold.
        with self.subTest("unreadable completed record holds"):
            self._fresh()
            (self.dest / _COMPLETED).write_bytes(b'{"version": 99}')
            x = self._envelope("x.json", [_row("n-0")])
            snap = batch_exporter.screen_envelope_for_streaming(
                x,
                self.dest,
                self.cfg,
                extract_destination=_extract,
                stats=drainer._new_drain_stats(self.dest),
                expected_digest="0" * 64,
                now=self.clock.now,
                monotonic=self.clock.monotonic,
            )
            self.assertEqual(snap.action, "hold")
            self.assertIsNotNone(snap.wake_at)
            self.assertGreater(snap.wake_at, self.clock.mono)

        if os.name == "posix":
            with self.subTest("symlink dest_dir holds"):
                self._fresh()
                real_dir = self.root / "real_dest"
                real_dir.mkdir(mode=0o700)
                sym_dir = self.root / "sym_dest"
                os.symlink(real_dir, sym_dir)
                x = real_dir / "x.json"
                x.write_bytes(json.dumps(self._envelope_dict([_row("n-0")])).encode("ascii"))
                snap = batch_exporter.screen_envelope_for_streaming(
                    sym_dir / "x.json",
                    sym_dir,
                    self.cfg,
                    extract_destination=_extract,
                    stats=drainer._new_drain_stats(sym_dir),
                    now=self.clock.now,
                    monotonic=self.clock.monotonic,
                )
                self.assertEqual(snap.action, "hold")
                self.assertIsNotNone(snap.wake_at)

    # -- Additional edge-case regressions (multi-pass recovery, EPERM, Unicode) --

    def test_t46_r2_afloat_skips_already_loaded_v1_preserving_changed_v2_on_uncertain_batch(
        self,
    ) -> None:
        v1 = _row("ev-loss", content=json.dumps({"text": "v1"}))
        v2 = _row("ev-loss", content=json.dumps({"text": "v2-UPDATE"}))
        other = _row("ev-other", content=json.dumps({"text": "ok"}))
        # Batch 1 loads (ev-loss, v1).
        self._envelope("f1.json", [v1])
        self.server.reply_done = True
        self.assertEqual(self._run(force=True), _DONE)
        # Batch 2 seals changed-content (ev-loss, v2-UPDATE), never reaches BigQuery,
        # and expires to uncertain while f2.json is absent and mixed_v1.json holds [v1, other].
        f2 = self._envelope("f2.json", [v2])
        self.server.reply_done = False
        self.server.faults["upload"].append(_UNAVAILABLE)
        self.server.faults["job"].extend([_UNAVAILABLE] * 20)
        self._run(max_retry_age_s=1500)
        self.assertEqual(self._manifest()["state"], "submitted")
        for _ in range(2):
            self.clock.advance(700)
            self._run(max_retry_age_s=1500)
            self.assertEqual(self._manifest()["state"], "submitted")
        os.unlink(f2)
        self._envelope("mixed_v1.json", [v1, other])
        self.clock.advance(700)
        self._run(max_retry_age_s=1500)
        self.assertIsNone(self._manifest())
        # _afloat must NOT park already-loaded v1 into load-uncertain/; v2 stays late (copied="").
        self.assertEqual(self._uncertain_files(), [])
        self.assertEqual(self._record()["batches"][-1]["files"][0].get("copied"), "")
        # Now f2.json (v2-UPDATE) returns while jobs answer again.
        self.server.faults["upload"].clear()
        self.server.faults["job"].clear()
        self.server.reply_done = True
        self._envelope("f2.json", [v2])
        self._until_quiet(force=True)
        # mixed_v1.json stripped v1 and loaded ev-other; f2.json joined load-uncertain/!
        (unc_copy,) = self._uncertain_files()
        (unc_env,) = self._uncertain()
        self.assertEqual(unc_env["rows"], [v2])
        # Operator checks job, moves uncertain copy to dead-letter/, replays, and drains.
        dl_dir = spool.dead_letter_dir(self.dest)
        spool.ensure_secure_dir(dl_dir, root_boundary=self.dest)
        os.replace(unc_copy, dl_dir / unc_copy.name)
        self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
        for pending in self._pending():
            self._age(pending, 400)
        self._until_quiet(force=True)
        self.assertEqual(self._pending_names(), [])
        self.assertEqual(self._uncertain_files(), [])
        self.assertEqual(self._dead_letters(prefix=""), [])
        with self.server.lock:
            texts = [(r["event_id"], r["content"]["text"]) for r in self.server.table]
        self.assertEqual(texts, [("ev-loss", "v1"), ("ev-other", "ok"), ("ev-loss", "v2-UPDATE")])

    def test_t46_r2_set_aside_and_complete_crash_mid_claim_deduplicates_renamed_recovery(
        self,
    ) -> None:
        cases = (
            "occupied short name",
            "over 180-byte name",
            "eperm hardlink fallback",
            "unlink eacces retry on eperm",
        )
        for case in cases:
            with self.subTest(case=case):
                self._fresh()
                if case == "occupied short name":
                    fname = "a.json"
                    extra: dict[str, Any] = {"quarantined_at": 99.0}
                elif case == "over 180-byte name":
                    fname = "a" * 195 + ".json"
                    extra = {"replayed_from": "dl-earlier.json"}
                else:
                    fname = "replay-0.json"
                    extra = {"replayed_from": "dl-earlier.json"}
                raw_env = json.dumps(
                    self._envelope_dict([_row("ev-dup")], **extra)
                ).encode("ascii")
                self._write_raw(fname, raw_env)
                self.server.next_job_errors = [_ACCESS_DENIED]
                if case == "unlink eacces retry on eperm":
                    denied = PermissionError(errno.EACCES, "Permission denied")
                    eperm = PermissionError(errno.EPERM, "Operation not permitted")
                    with (
                        mock.patch.object(batch_exporter, "_unlink", side_effect=denied),
                        mock.patch.object(os, "link", side_effect=eperm),
                    ):
                        _run_without_oserror(self, force=True)
                    self.assertEqual(self._manifest()["state"], "failed")
                    self.assertEqual(
                        [n for n in os.listdir(self.dest) if n.startswith(".load_claim-")], []
                    )
                    if os.name == "posix":
                        # On Windows the claim is renamed back under its old name.
                        self.assertTrue(
                            any(n.startswith("cleanup-") for n in self._pending_names())
                        )
                    self.clock.advance(700)
                    with mock.patch.object(os, "link", side_effect=eperm):
                        self._until_quiet(force=True)
                else:
                    with mock.patch.object(
                        batch_exporter, "_unlink", side_effect=_Crash("power cut")
                    ):
                        with self.assertRaises(_Crash):
                            self._run(force=True)
                    self.assertEqual(self._manifest()["state"], "failed")
                    if case == "occupied short name":
                        self._envelope("a.json", [_row("ev-other")])
                    self.clock.advance(700)
                    if case == "eperm hardlink fallback":
                        eperm = PermissionError(errno.EPERM, "Operation not permitted")
                        with mock.patch.object(os, "link", side_effect=eperm):
                            self._until_quiet(force=True)
                    else:
                        self._until_quiet(force=True)
                # Source copy is gone; dead-letter holds ev-dup; ev-dup was NOT loaded yet!
                self.assertEqual(self._pending_names(), [])
                self.assertIsNone(self._manifest())
                self.assertEqual(
                    self._table_ids(), ["ev-other"] if case == "occupied short name" else []
                )
                self.assertEqual(len(self._dead_letters()), 1)
                # Replaying dead-letter sends ev-dup exactly once.
                self.server.reply_done = True
                self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
                for pending in self._pending():
                    self._age(pending, 400)
                self._until_quiet(force=True)
                expected = ["ev-other", "ev-dup"] if case == "occupied short name" else ["ev-dup"]
                self.assertEqual(self._table_ids(), expected)

        # Also verify _complete mid-claim crash on >180-byte filename cleans what came back.
        with self.subTest("complete mid-claim crash on over 180-byte name"):
            self._fresh()
            fname = "c" * 195 + ".json"
            self._write_raw(fname, json.dumps(self._envelope_dict([_row("c-0")])).encode("ascii"))
            self.server.reply_done = True
            with mock.patch.object(batch_exporter, "_unlink", side_effect=_Crash("power cut")):
                with self.assertRaises(_Crash):
                    self._run(force=True)
            self.assertEqual(self._manifest()["state"], "submitted")
            res = self._run(force=True)
            self.assertEqual(res, _DONE)
            self.assertEqual(self.stats["files_drained"], 1)
            self.assertEqual(res.rows_already_loaded, 0)
            self.assertEqual(self._pending_names(), [])
            self._assert_loaded_once(["c-0"])

    def test_t46_r2_rewrite_pending_eperm_records_work_and_never_holds_deleted_file(self) -> None:
        eperm = PermissionError(errno.EPERM, "Operation not permitted")
        # Subtest A: enabled=False on EPERM mount delegates live published path and records counts.
        with self.subTest("disabled delegate on eperm"):
            self._fresh()
            self._envelope("a.json", [_row("a-0")])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            self._envelope("b.json", [_row("a-0"), _row("n-0")])
            with mock.patch.object(os, "link", side_effect=eperm):
                res = self._run(enabled=False)
            self.assertTrue(res.did_work)
            self.assertEqual(res.rows_already_loaded, 1)
            self.assertEqual(self.stats.get("rows_already_loaded"), 1)
            self.assertEqual(self.stats.get("rows_already_handled"), 1)
            self.assertEqual(res.held, frozenset())
            if os.name == "posix":
                # On Windows the rewrite is renamed into place: the name stays.
                self.assertFalse((self.dest / "b.json").exists())
            self.assertEqual(len(res.delegate), 1)
            live_path = res.delegate[0]
            self.assertTrue(live_path.exists())
            self.assertEqual(self._rows_of(live_path.name), ["n-0"])
            self.assertEqual(
                res.delegated_digests.get(live_path.name),
                hashlib.sha256(live_path.read_bytes()).hexdigest(),
            )

        # Subtest B: enabled=True, force=False on EPERM mount seals & loads due file cleanly.
        with self.subTest("enabled seal due on eperm"):
            self._fresh()
            self._envelope("a.json", [_row("a-0")])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            self._envelope("b.json", [_row("a-0"), _row("n-0")], age=400)
            batch_exporter.request_flush(self.dest)
            with mock.patch.object(os, "link", side_effect=eperm):
                res = self._run(enabled=True, force=False)
            self.assertEqual(res, _DONE)
            self.assertEqual(res.rows_already_loaded, 1)
            self.assertFalse((self.dest / batch_exporter.FLUSH_MARKER_FILENAME).exists())
            self.assertEqual(self._pending_names(), [])
            self._assert_loaded_once(["a-0", "n-0"])

        # Subtest B2: enabled=True delegating non-loadable row on EPERM clears flush marker.
        with self.subTest("enabled delegate non-loadable clears flush marker on eperm"):
            self._fresh()
            self._envelope("a.json", [_row("a-0")])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            bad = _row("bad-0", content_parts=[{"text": "part"}])
            self._envelope("b.json", [_row("a-0"), bad], age=400)
            batch_exporter.request_flush(self.dest)
            with mock.patch.object(os, "link", side_effect=eperm):
                res = self._run(enabled=True, force=False)
            self.assertEqual(len(res.delegate), 1)
            self.assertFalse((self.dest / batch_exporter.FLUSH_MARKER_FILENAME).exists())
            self.assertEqual(res.rows_already_loaded, 1)

        # Subtest C: screen_envelope_for_streaming on EPERM mount returns send + live path.
        with self.subTest("screen_envelope_for_streaming on eperm"):
            self._fresh()
            self._envelope("a.json", [_row("a-0")])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            x = self._envelope("x.json", [_row("n-0")])
            batch = self._run(enabled=False)
            self._envelope("x.json", [_row("a-0"), _row("n-0")])
            stats = drainer._new_drain_stats(self.dest)
            with mock.patch.object(os, "link", side_effect=eperm):
                snap = batch_exporter.screen_envelope_for_streaming(
                    x,
                    self.dest,
                    self.cfg,
                    extract_destination=_extract,
                    stats=stats,
                    expected_digest=batch.delegated_digests.get("x.json"),
                    now=self.clock.now,
                    monotonic=self.clock.monotonic,
                )
            self.assertEqual(snap.action, "send")
            self.assertTrue(snap.did_work)
            self.assertEqual(snap.rows_already_loaded, 1)
            self.assertEqual(stats.get("rows_already_loaded"), 1)
            self.assertEqual([r["event_id"] for r in snap.envelope["rows"]], ["n-0"])
            self.assertIsNotNone(snap.path)
            self.assertTrue(snap.path.exists())
            if os.name == "posix":
                # On Windows the rewrite is renamed into place: the name stays.
                self.assertNotEqual(snap.path.name, "x.json")
                self.assertFalse(x.exists())

        # Subtest D: in-flight row on EPERM mount holds live relocated path, not deleted name.
        with self.subTest("inflight hold uses live relocated name"):
            self._fresh()
            self._envelope("a.json", [_row("a-0")])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            self._envelope("m.json", [_row("m-0")])
            self.server.reply_done = False
            self.server.running_gets = 100
            self._run(enabled=True, deadline_in=40)
            self.assertEqual(self._manifest()["state"], "submitted")
            self._envelope("b.json", [_row("a-0"), _row("m-0")])
            with mock.patch.object(os, "link", side_effect=eperm):
                res = self._run(enabled=False, deadline_in=5)
            if os.name == "posix":
                # On Windows the rewrite is renamed into place: the name stays.
                self.assertNotIn("b.json", res.held)
            live_names = [n for n in self._pending_names() if n != "m.json"]
            self.assertEqual(len(live_names), 1)
            self.assertIn(live_names[0], res.held)
            self.assertEqual(res.rows_already_loaded, 1)

    def test_t46_r2_unicode_batch_id_parity_with_spool_enqueue_rows(self) -> None:
        cfg, state_dir, dest = self._outbox_env()
        cfg.batch_size = 2
        self.cfg = cfg
        self.dest = dest
        # Test accented Latin, CJK, and long 50-char CJK batch IDs via real spool.enqueue_rows.
        for bid in ("turn-caf\u00e9-01", "\u4f1a\u8bdd-\u65e5\u672c\u8a9e-01", "\u6f22" * 50):
            with self.subTest(batch_id=bid):
                expected = "".join(ch for ch in bid if ch.isalnum() or ch in ("-", "_"))[:48]
                (path,) = spool.enqueue_rows(cfg, [_row("u-0")], batch_id=bid)
                self.assertEqual(batch_exporter._outbox_batch_prefix(path.name), expected)
                cname = batch_exporter._claim_name(path.name)
                rname = batch_exporter._fresh_recovered_name(path.name)
                self.assertLessEqual(len(cname.encode("utf-8")), 210)
                self.assertLessEqual(len(rname.encode("utf-8")), 210)
                self.assertEqual(batch_exporter._outbox_batch_prefix(rname), expected)
                os.unlink(path)
        self.assertIsNone(
            batch_exporter._outbox_batch_prefix("a" * 49 + "-b000-" + "0" * 16 + ".json")
        )
        self.assertIsNone(batch_exporter._outbox_batch_prefix("bad!id-b000-" + "0" * 16 + ".json"))
        # End-to-end metadata_only outbox recovery with Unicode batch_id sends 1 load job, not 2.
        rows = _rows("u", 4, content=json.dumps({"text": "secret prompt"}))
        bid = "turn-caf\u00e9-01"
        paths = spool.enqueue_rows(cfg, rows, batch_id=bid)
        for path in paths:
            self._age(path, 400)
        self.server.reply_done = True
        self.assertEqual(self._run(force=True, extract=drainer._extract_destination), _DONE)
        self.assertEqual(len(self._uploads()), 1)
        cfg.privacy_mode = "metadata_only"
        cfg.batch_size = 10
        meta_attrs = json.dumps({"model": "test-model", "privacy_mode": "metadata_only"})
        redacted = [
            _row(r["event_id"], content=json.dumps({"text": "[redacted]"}), attributes=meta_attrs)
            for r in rows
        ]
        for path in spool.enqueue_rows(cfg, redacted, batch_id=bid):
            self._age(path, 400)
        res = self._run(force=True, extract=drainer._extract_destination)
        self.assertEqual(res.rows_already_loaded, 4)
        self.assertEqual(self._pending_names(), [])
        self.assertEqual(len(self._uploads()), 1)
        self._assert_loaded_once([r["event_id"] for r in rows])

    # -- Additional multi-batch, cleanup-tag, and 4-byte Unicode regressions --

    def test_t46_r3_multi_batch_seal_after_eperm_relocation_avoids_key_error(self) -> None:
        eperm = PermissionError(errno.EPERM, "Operation not permitted")
        # Subtest A: multi-batch _seal(after_batch=True) after EPERM relocation in Batch 1
        # (including a second relocation in Batch 2's _seal) never raises KeyError.
        with self.subTest("multi-batch after_batch relocation"):
            self._fresh()
            r0 = _row("seed-0")
            self._envelope("0_seed.json", [r0])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            self.cfg.load_job_max_bytes = 65_536
            a_rows = _big_rows("a", 3, 15_000)
            b_rows = _big_rows("b", 2, 18_000)
            bad_rows = [
                _row(f"bad-{i}", content="x" * 18_000, content_parts=[{"text": "p"}])
                for i in range(2)
            ]
            # 1_a.json fills Batch 1 and loads a-0; 2_overlap.json shares a-0 and seed-0 so
            # Batch 1 strips seed-0 -> recovered-1 (held in rest via taken), then Batch 2
            # _seal(after_batch=True) strips a-0 -> recovered-2 and evaluates batch_seen!
            self._envelope("1_a.json", a_rows, age=10)
            self._envelope("2_overlap.json", [r0, a_rows[0], _row("overlap-new")], age=10)
            self._envelope("3_b.json", b_rows, age=10)
            self._envelope("4_bad.json", bad_rows, age=10)
            with mock.patch.object(os, "link", side_effect=eperm):
                res = self._run(force=False)
            self.assertTrue(res.did_work)
            self.assertEqual(len(res.delegate), 1)
            self.assertEqual(res.delegate[0].name, "4_bad.json")
            # Drain the remaining loadable files cleanly under EPERM too.
            with mock.patch.object(os, "link", side_effect=eperm):
                self._until_quiet(force=True)
            expected = ["seed-0"] + [r["event_id"] for r in a_rows] + ["overlap-new"]
            expected += [r["event_id"] for r in b_rows]
            self._assert_loaded_once(expected)

        # Subtest B: multi-destination after_batch=True where relocated file is already in seen
        # without a second relocation.
        with self.subTest("multi-destination after_batch already in seen"):
            self._fresh()
            alt = dict(_DESTINATION, table="other_events")
            r0 = _row("alt-0")
            self._envelope("0_alt.json", [r0], destination=alt)
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            self.cfg.load_job_max_bytes = 65_536
            a_rows = _big_rows("a", 3, 15_000)
            b_rows = _big_rows("b", 2, 18_000)
            bad_rows = [
                _row(f"bad-{i}", content="x" * 18_000, content_parts=[{"text": "p"}])
                for i in range(2)
            ]
            self._envelope("1_dest1_a.json", a_rows, age=10)
            self._envelope("2_dest2.json", [r0, _row("alt-new")], destination=alt, age=400)
            self._envelope("3_dest1_b.json", b_rows, age=10)
            self._envelope("4_bad.json", bad_rows, age=10)
            with mock.patch.object(os, "link", side_effect=eperm):
                res = self._run(force=False)
            self.assertTrue(res.did_work)
            self.assertEqual(len(res.delegate), 1)
            self.assertEqual(res.delegate[0].name, "4_bad.json")
            with mock.patch.object(os, "link", side_effect=eperm):
                self._until_quiet(force=True)
            expected = ["alt-0", "alt-new"]
            expected += [r["event_id"] for r in a_rows] + [r["event_id"] for r in b_rows]
            self._assert_loaded_once(expected)

        # Subtest C: single-batch _seal(after_batch=False) still preserves original mtime via
        # relocated_from when an aged file is relocated during _collect.
        with self.subTest("same-seal relocation preserves original age"):
            self._fresh()
            self._envelope("0_seed.json", [_row("s-0")])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            self._envelope("aged.json", [_row("s-0"), _row("aged-new")], age=400)
            with mock.patch.object(os, "link", side_effect=eperm):
                res = self._run(force=False)
            self.assertEqual(res, _DONE)
            self.assertEqual(self._pending_names(), [])
            self._assert_loaded_once(["s-0", "aged-new"])

    def test_t46_r3_sealed_rejects_pending_dead_letters_in_complete_and_set_aside(self) -> None:
        waiting = [{"rows": [_row("pdl-0")], "reason": "schema_mismatch"}]
        # Subtest A: _complete must not unlink a same-name pending_dead_letters file.
        with self.subTest("complete preserves same-name pending_dead_letters"):
            self._fresh()
            self._envelope("a.json", [_row("r-1")])
            self.server.running_gets = 100
            self._run(deadline_in=40)
            self.assertEqual(self._manifest()["state"], "submitted")
            # Replace a.json while Batch 1 is in flight with same row + pending_dead_letters.
            self._envelope("a.json", [_row("r-1")], pending_dead_letters=waiting)
            self.server.running_gets = 0
            self.server.reply_done = True
            res = self._run(force=True)
            self.assertIsNone(self._manifest())
            self.assertEqual(self.stats["files_drained"], 0)
            self.assertEqual(len(res.delegate), 1)
            self.assertEqual(res.delegate[0].name, "a.json")
            env = json.loads((self.dest / "a.json").read_bytes())
            self.assertEqual(env["rows"], [])
            self.assertEqual(env["pending_dead_letters"], waiting)
            self._assert_loaded_once(["r-1"])

        # Subtest B: _set_aside must not unlink a same-name pending_dead_letters file.
        with self.subTest("set_aside preserves same-name pending_dead_letters"):
            self._fresh()
            self._envelope("a.json", [_row("r-1")])
            self.server.next_job_errors = [_ACCESS_DENIED]
            # Crash right before step 3 (_move_aside) so dead-letter copy & record exist.
            with mock.patch.object(
                batch_exporter, "_move_aside", side_effect=_Crash("before step 3")
            ):
                with self.assertRaises(_Crash):
                    self._run(force=True)
            self.assertEqual(self._manifest()["state"], "failed")
            self.assertEqual(len(self._dead_letters()), 1)
            self._envelope("a.json", [_row("r-1")], pending_dead_letters=waiting)
            self.clock.advance(700)
            res = self._run(force=True)
            self.assertIsNone(self._manifest())
            self.assertEqual(len(res.delegate), 1)
            self.assertEqual(res.delegate[0].name, "a.json")
            env = json.loads((self.dest / "a.json").read_bytes())
            self.assertEqual(env["rows"], [])
            self.assertEqual(env["pending_dead_letters"], waiting)

        # Subtest C: cross-file pending_dead_letters relocated under EPERM survives _complete.
        with self.subTest("cross-file relocated pending_dead_letters survives complete"):
            self._fresh()
            eperm = PermissionError(errno.EPERM, "Operation not permitted")
            self._envelope("0_seed.json", [_row("r-0")])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            self._envelope("f1.json", [_row("r-1")])
            self._envelope("f2.json", [_row("r-0"), _row("r-1")], pending_dead_letters=waiting)
            self.server.reply_done = False
            self.server.running_gets = 100
            with mock.patch.object(os, "link", side_effect=eperm):
                res1 = self._run(deadline_in=40)
            self.assertEqual(self._manifest()["state"], "submitted")
            self.assertEqual(len(res1.held), 2)
            self.server.running_gets = 0
            self.server.reply_done = True
            with mock.patch.object(os, "link", side_effect=eperm):
                res2 = self._run(force=True)
            self.assertIsNone(self._manifest())
            self.assertEqual(self.stats["files_drained"], 1)
            self.assertEqual(len(res2.delegate), 1)
            env = json.loads(res2.delegate[0].read_bytes())
            self.assertEqual(env["rows"], [])
            self.assertEqual(env["pending_dead_letters"], waiting)
            self._assert_loaded_once(["r-0", "r-1"])

    def test_t46_r3_cleanup_tag_isolates_independent_replays_and_survives_subset_pending(
        self,
    ) -> None:
        eperm = PermissionError(errno.EPERM, "Operation not permitted")
        # Subtest A: independent replay-r-*.json survives unrelated _set_aside on ext4 and EPERM.
        for mode in ("ext4", "eperm"):
            with self.subTest(independent_replay=mode):
                self._fresh()
                self._envelope("0_seed.json", [_row("r-0")])
                self.server.reply_done = True
                self.assertEqual(self._run(force=True), _DONE)
                dl_path = spool.quarantine_rows(
                    self.dest, self._envelope_dict([]), [_row("r-0"), _row("r-1")], "prior_err"
                )
                self.assertIsNotNone(dl_path)
                self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 2)
                (orig_replay,) = [p for p in self._pending() if p.name.startswith("replay-")]
                if mode == "eperm":
                    with mock.patch.object(os, "link", side_effect=eperm):
                        res = self._run(enabled=False)
                    self.assertEqual(len(res.delegate), 1)
                    replay_path = res.delegate[0]
                    if os.name == "posix":
                        # On Windows the rewrite is renamed into place: the name stays.
                        self.assertTrue(replay_path.name.startswith("replay-r-"))
                else:
                    # Standard ext4 (zero os.link mocks): screen strips r-0, then a claim
                    # collision gives back under replay-r-<16hex>.json.
                    res = self._run(enabled=False)
                    self.assertEqual(res.delegate, (orig_replay,))
                    claim = batch_exporter._move_aside(self.dest, orig_replay.name)
                    self.assertIsNotNone(claim)
                    # Occupy orig_replay.name temporarily so _give_back picks replay-r-*.json.
                    self._envelope(orig_replay.name, [_row("occupant")])
                    replay_path = batch_exporter._give_back(claim, orig_replay.name)
                    os.unlink(self.dest / orig_replay.name)
                    self.assertTrue(replay_path.name.startswith("replay-r-"))
                self.assertEqual(self._rows_of(replay_path.name), ["r-1"])
                self._age(replay_path, 10)
                # Ordinary 0_a.json ([r-1], aged) seals first and fails in _set_aside.
                self._envelope("0_a.json", [_row("r-1")], age=400)
                self.server.reply_done = False
                self.server.next_job_errors = [_ACCESS_DENIED]
                self._run(force=False)
                self.assertIsNone(self._manifest())
                self.assertNotIn("0_a.json", self._pending_names())
                self.assertEqual(len(self._dead_letters()), 1)
                # The independent replay-r-*.json MUST NOT have been unlinked!
                self.assertTrue(replay_path.exists())
                self.assertEqual(self._rows_of(replay_path.name), ["r-1"])
                # Once BigQuery recovers, the independent replay loads r-1!
                self.server.reply_done = True
                self._until_quiet(force=True)
                self._assert_loaded_once(["r-0", "r-1"])

        # Subtest B: 2-pass mid-cleanup crash + Pass 3 subset pending_files still cleans up.
        for phase in ("set_aside", "complete"):
            with self.subTest(subset_pending_phase=phase):
                self._fresh()
                extra = {"replayed_from": "dl-earlier.json"} if phase == "set_aside" else {}
                self._envelope("a.json", [_row("r-1")], **extra)
                if phase == "set_aside":
                    self.server.next_job_errors = [_ACCESS_DENIED]
                else:
                    self.server.reply_done = True
                # Pass 1: crash on _unlink after _move_aside claimed a.json.
                with mock.patch.object(
                    batch_exporter, "_unlink", side_effect=_Crash("power cut")
                ):
                    with self.assertRaises(_Crash):
                        self._run(force=True)
                # Occupy a.json so _recover_claims restores under cleanup-<tag>-<tok>.json.
                self._envelope("a.json", [_row("r-new")])
                other = self._envelope("other.json", [_row("r-other")])
                # Pass 2: _recover_claims runs, then a transient EACCES stalls cleanup.
                denied = PermissionError(errno.EACCES, "Permission denied")
                patch_target = (
                    (batch_exporter, "_read_copy")
                    if phase == "set_aside"
                    else (batch_exporter, "_unlink")
                )
                with mock.patch.object(patch_target[0], patch_target[1], side_effect=denied):
                    _run_without_oserror(self, force=True)
                self.assertEqual(
                    [n for n in os.listdir(self.dest) if n.startswith(".load_claim-")], []
                )
                extra_files = [
                    n for n in self._pending_names() if n not in ("a.json", "other.json")
                ]
                self.assertEqual(len(extra_files), 1)
                self.clock.advance(700)
                # Pass 3: caller passes ONLY [other] (subset pending_files omitting cleanup-*).
                self._run(force=True, pending=[other])
                self.assertIsNone(self._manifest())
                self.assertNotIn(extra_files[0], os.listdir(self.dest))
                self.assertTrue(extra_files[0].startswith("cleanup-"))
                self.assertIn("a.json", os.listdir(self.dest))
                self.assertEqual(self._rows_of("a.json"), ["r-new"])
                # Drain remaining files cleanly with zero duplicate r-1.
                self.server.reply_done = True
                self._until_quiet(force=True)
                if phase == "complete":
                    self._assert_loaded_once(["r-1", "r-new", "r-other"])
                else:
                    self._assert_loaded_once(["r-new", "r-other"])
                    self.assertEqual(len(self._dead_letters()), 1)

        # Subtest C: wrong cleanup tag is ignored, and mismatch give_back is never tagged cleanup-.
        with self.subTest("tag isolation and untagged mismatch give_back"):
            self._fresh()
            self._envelope("a.json", [_row("r-1")])
            wrong = self._envelope(
                "cleanup-0000000000000000-1111111111111111.json", [_row("r-1")]
            )
            self.server.running_gets = 100
            self._run(deadline_in=40, pending=[self.dest / "a.json"])
            self.server.running_gets = 0
            self.server.reply_done = True
            self._run(force=True, pending=[self.dest / "a.json"])
            self.assertIsNone(self._manifest())
            self.assertFalse((self.dest / "a.json").exists())
            # Unrelated cleanup-<wrong_tag>-*.json was NOT unlinked by Batch 1's _complete!
            self.assertTrue(wrong.exists())

            # Nor by _set_aside, when the batch of a.json fails.
            self._fresh()
            self._envelope("a.json", [_row("r-1")])
            wrong = self._envelope(
                "cleanup-0000000000000000-1111111111111111.json", [_row("r-1")]
            )
            self.server.next_job_errors = [_ACCESS_DENIED]
            self._run(force=True, pending=[self.dest / "a.json"])
            self.assertIsNone(self._manifest())
            self.assertFalse((self.dest / "a.json").exists())
            self.assertEqual(len(self._dead_letters()), 1)
            self.assertTrue(wrong.exists())

            # Mismatch during _complete on EPERM restores without cleanup- prefix.
            self._fresh()
            self._envelope("a.json", [_row("r-1")])
            self.server.running_gets = 100
            self._run(deadline_in=40)
            self.server.running_gets = 0
            self.server.reply_done = True
            real_move = batch_exporter._move_aside
            raced = []

            def replace_before_move(
                dest_dir: Path, filename: str, *args: Any, **kwargs: Any
            ) -> Any:
                if not raced and filename == "a.json":
                    raced.append(1)
                    self._envelope("a.json", [_row("r-2")])
                return real_move(dest_dir, filename, *args, **kwargs)

            with (
                mock.patch.object(batch_exporter, "_move_aside", replace_before_move),
                mock.patch.object(os, "link", side_effect=eperm),
            ):
                self._run(enabled=False, pending=[])
            self.assertEqual(len(raced), 1)
            self.assertIsNone(self._manifest())
            left = self._pending_names()
            self.assertEqual(len(left), 1)
            self.assertFalse(left[0].startswith("cleanup-"))
            self.assertEqual(self._rows_of(left[0]), ["r-2"])

            # The same in _set_aside, for a file that changed and for the copy put back.
            def swap_before_move(swap: str, swapped: list[str]) -> Any:
                def move(dest_dir: Path, filename: str, *args: Any, **kwargs: Any) -> Any:
                    if not swapped and filename == "a.json":
                        swapped.append(swap)
                        if swap == "changed":
                            self._envelope("a.json", [_row("r-2")])
                        else:
                            # Someone takes the copy back by hand, under the old name.
                            for copy in sorted((self.dest / spool.DEAD_LETTER_DIRNAME).iterdir()):
                                os.unlink(copy)
                            self._envelope("a.json", [_row("r-1")], quarantined_at=99.0)
                    return real_move(dest_dir, filename, *args, **kwargs)

                return move

            for swap in ("changed", "copy put back"):
                self._fresh()
                self._envelope("a.json", [_row("r-1")])
                self.server.next_job_errors = [_ACCESS_DENIED]
                self.server.running_gets = 100
                self._run(deadline_in=40)
                self.assertEqual(self._manifest()["state"], "submitted")
                self.server.running_gets = 0
                swapped: list[str] = []
                with (
                    mock.patch.object(
                        batch_exporter, "_move_aside", swap_before_move(swap, swapped)
                    ),
                    mock.patch.object(os, "link", side_effect=eperm),
                ):
                    self._run(enabled=False, pending=[])
                self.assertEqual(swapped, [swap])
                self.assertIsNone(self._manifest())
                left = self._pending_names()
                self.assertEqual(len(left), 1)
                self.assertFalse(left[0].startswith("cleanup-"), left)
                self.assertEqual(self._rows_of(left[0]), ["r-2" if swap == "changed" else "r-1"])
                self.assertEqual(len(self._dead_letters()), 1 if swap == "changed" else 0)

            # A cleanup claim keeps the name of its file: left behind by a call that was
            # stopped, the file goes back under that name when it is free.
            self._fresh()
            kept = self._envelope("x-b000-0123456789abcdef.json", [_row("r-9")])
            before = kept.read_bytes()
            claim = batch_exporter._move_aside(self.dest, kept.name, cleanup_tag="0" * 16)
            self.assertIsNotNone(claim)
            self.assertFalse(kept.exists())
            self._run(enabled=False, pending=[])
            self.assertEqual(self._pending_names(), [kept.name])
            self.assertEqual(kept.read_bytes(), before)

    @unittest.skipUnless(os.name == "posix", "Windows renames a claim back under its old name")
    def test_t46_r3_cleanup_claim_given_back_after_a_fault_keeps_its_tag(self) -> None:
        # A fault right after a file was claimed for removal, where hard links are not
        # supported: the file comes back with the tag of its batch and name, and the next
        # call removes it. Without the tag a file that is sent again on purpose would
        # stay, and its rows would be sent once more with the copy.
        eperm = PermissionError(errno.EPERM, "Operation not permitted")
        denied = PermissionError(errno.EACCES, "Permission denied")
        real_move = batch_exporter._move_aside
        real_read = spool._open_regular_nofollow_read
        real_copy = batch_exporter._read_copy
        claimed = {"name": ""}

        def note_claim(dest_dir: Path, filename: str, *args: Any, **kwargs: Any) -> Any:
            claim = real_move(dest_dir, filename, *args, **kwargs)
            if claim is not None and kwargs.get("cleanup_tag") is not None:
                claimed["name"] = claim.name
            return claim

        def claim_read_fails(path: Path, *args: Any, **kwargs: Any) -> bytes:
            if claimed["name"] and Path(path).name == claimed["name"]:
                claimed["name"] = ""
                cause = OSError(errno.EMFILE, "Too many open files")
                raise spool.SpoolSecurityError(f"Cannot safely open {path}: {cause}") from cause
            return real_read(path, *args, **kwargs)

        def copy_read_fails(path: Path) -> bytes:
            if claimed["name"]:
                claimed["name"] = ""
                raise denied
            return real_copy(path)

        def unlink_fails(path: Path) -> None:
            raise denied

        faults = (
            ("set_aside", "claim read", spool, "_open_regular_nofollow_read", claim_read_fails),
            ("set_aside", "copy read", batch_exporter, "_read_copy", copy_read_fails),
            ("complete", "claim read", spool, "_open_regular_nofollow_read", claim_read_fails),
            ("complete", "unlink", batch_exporter, "_unlink", unlink_fails),
        )
        for phase, fault, owner, attr, stand_in in faults:
            with self.subTest(phase=phase, fault=fault):
                self._fresh()
                claimed["name"] = ""
                self._envelope("replay-0.json", [_row("ev-dup")], replayed_from="dl-earlier.json")
                if phase == "set_aside":
                    self.server.next_job_errors = [_ACCESS_DENIED]
                else:
                    self.server.reply_done = True
                with (
                    mock.patch.object(batch_exporter, "_move_aside", note_claim),
                    mock.patch.object(owner, attr, stand_in),
                    mock.patch.object(os, "link", side_effect=eperm),
                ):
                    _run_without_oserror(self, force=True)
                self.assertIsNotNone(self._manifest())
                self.assertEqual(
                    [n for n in os.listdir(self.dest) if n.startswith(".load_claim-")], []
                )
                back = self._pending_names()
                self.assertEqual(len(back), 1, back)
                self.assertTrue(back[0].startswith("cleanup-"), back)
                self.assertEqual(self._rows_of(back[0]), ["ev-dup"])
                self.clock.advance(700)
                with mock.patch.object(os, "link", side_effect=eperm):
                    self._until_quiet(force=True)
                self.assertIsNone(self._manifest())
                self.assertEqual(self._pending_names(), [])
                if phase == "set_aside":
                    # The rows wait in the copy, and a replay of it sends them once.
                    self.assertEqual(self._table_ids(), [])
                    self.assertEqual(len(self._dead_letters()), 1)
                    self.server.reply_done = True
                    self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
                    for pending in self._pending():
                        self._age(pending, 400)
                    self._until_quiet(force=True)
                self._assert_loaded_once(["ev-dup"])

    def test_t46_r3_cleanup_lists_the_directory_once_for_a_batch(self) -> None:
        # The cleanup claims that came back are looked up in one directory listing for
        # a batch, however many files it has: not in one listing for each file.
        real_listdir = os.listdir

        def listings(files: int, failed: bool) -> int:
            self._fresh()
            for at in range(files):
                self._envelope(f"f{at}.json", [_row(f"r-{at}")])
            if failed:
                self.server.next_job_errors = [_ACCESS_DENIED]
            else:
                self.server.reply_done = True
            seen: list[str] = []

            def listdir(path: Any = ".") -> list[str]:
                if str(path) == str(self.dest):
                    seen.append(str(path))
                return real_listdir(path)

            with mock.patch.object(os, "listdir", listdir):
                self._run(force=True)
            self.assertIsNone(self._manifest())
            self.assertEqual(self._pending_names(), [])
            if failed:
                self.assertEqual(sum(len(dl["rows"]) for dl in self._dead_letters()), files)
            else:
                self._assert_loaded_once([f"r-{at}" for at in range(files)])
            return len(seen)

        for failed in (False, True):
            with self.subTest(failed=failed):
                few, many = listings(1, failed), listings(6, failed)
                self.assertGreater(few, 0)
                self.assertEqual(many, few)

    def test_t46_r3_four_byte_unicode_and_replay_prefix_outbox_batch_ids_preserved(self) -> None:
        eperm = PermissionError(errno.EPERM, "Operation not permitted")
        # Subtest A: 4-byte SMP Unicode batch_ids up to 48 chars (192 UTF-8 bytes) keep prefix.
        cfg, _state_dir, dest = self._outbox_env()
        self.cfg = cfg
        self.dest = dest
        for bid in ("\U00020000" * 40, "\U00020000" * 48):
            with self.subTest(smp_batch_id_len=len(bid)):
                (path,) = spool.enqueue_rows(cfg, [_row("u-0")], batch_id=bid)
                self.assertEqual(batch_exporter._outbox_batch_prefix(path.name), bid)
                cname = batch_exporter._claim_name(path.name)
                rname = batch_exporter._fresh_recovered_name(path.name)
                self.assertLessEqual(len(cname.encode("utf-8")), 255)
                self.assertLessEqual(len(rname.encode("utf-8")), 255)
                self.assertEqual(batch_exporter._outbox_batch_prefix(rname), bid)
                self.assertEqual(batch_exporter._outbox_batch_prefix(cname.split("-", 2)[2]), bid)
                os.unlink(path)

        # Subtest B: "replay-*" outbox batch_ids keep outbox prefix while real replays stay replay-.
        for bid in ("replay-batch1", "replay-" + "\U00020000" * 41):
            with self.subTest(replay_like_batch_id=len(bid)):
                (path,) = spool.enqueue_rows(cfg, [_row("u-0")], batch_id=bid)
                self.assertEqual(batch_exporter._outbox_batch_prefix(path.name), bid)
                cname = batch_exporter._claim_name(path.name)
                rname = batch_exporter._fresh_recovered_name(path.name)
                self.assertLessEqual(len(cname.encode("utf-8")), 255)
                self.assertLessEqual(len(rname.encode("utf-8")), 255)
                self.assertEqual(batch_exporter._outbox_batch_prefix(rname), bid)
                self.assertEqual(batch_exporter._outbox_batch_prefix(cname.split("-", 2)[2]), bid)
                os.unlink(path)
        real_replay = "replay-0123456789abcdef0123456789abcdef.json"
        self.assertIsNone(batch_exporter._outbox_batch_prefix(real_replay))
        self.assertTrue(batch_exporter._fresh_recovered_name(real_replay).startswith("replay-r-"))

        # Subtest C: end-to-end metadata_only recovery after EPERM relocation loads once, not twice!
        for bid in ("\U00020000" * 40, "replay-batch1"):
            with self.subTest(e2e_recovery=bid[:12]):
                self._fresh()
                cfg, _state_dir, dest = self._outbox_env()
                cfg.batch_size = 10
                self.cfg = cfg
                self.dest = dest
                self.server.reply_done = True
                (seed_p,) = spool.enqueue_rows(cfg, [_row("u-seed")], batch_id="seed")
                self._age(seed_p, 400)
                self.assertEqual(
                    self._run(force=True, extract=drainer._extract_destination), _DONE
                )
                rows = [
                    _row("u-0", content=json.dumps({"text": "secret-0"})),
                    _row("u-1", content=json.dumps({"text": "secret-1"})),
                ]
                (batch_p,) = spool.enqueue_rows(cfg, [_row("u-seed")] + rows, batch_id=bid)
                self._age(batch_p, 400)
                with mock.patch.object(os, "link", side_effect=eperm):
                    self.assertEqual(
                        self._run(force=True, extract=drainer._extract_destination), _DONE
                    )
                uploads_before = len(self._uploads())
                cfg.privacy_mode = "metadata_only"
                meta_attrs = json.dumps({"model": "test-model", "privacy_mode": "metadata_only"})
                redacted = [
                    _row(
                        r["event_id"],
                        content=json.dumps({"text": "[redacted]"}),
                        attributes=meta_attrs,
                    )
                    for r in rows
                ]
                for path in spool.enqueue_rows(cfg, redacted, batch_id=bid):
                    self._age(path, 400)
                res = self._run(force=True, extract=drainer._extract_destination)
                self.assertEqual(res.rows_already_loaded, 2)
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(len(self._uploads()), uploads_before)
                self._assert_loaded_once(["u-seed", "u-0", "u-1"])

    # -- A row that is sent again after its uncertain copy is gone ----------------

    def _uncertain_listing(self, rows: list[dict[str, Any]]) -> str:
        """List ``rows`` in the record as one file of an uncertain batch, each in a copy once.

        No copy is written. Returns the name the copy has.
        """
        listed = {
            "name": "a.json",
            "rows_sha256": _rows_sha256(rows),
            "rows": len(rows),
            "row_ids": _row_ids(rows),
        }
        batch = {
            "job_id": _JOB0,
            "outcome": "uncertain",
            "completed_at": self.clock.wall - 10,
            "job_project": _PROJECT,
            "location": "EU",
            "files": [listed],
        }
        spool.write_envelope_atomic(
            self.dest, {"version": 2, "batches": [batch]}, filename=_COMPLETED
        )
        return batch_exporter._uncertain_name(listed, _JOB0)

    def _put_copy(self, folder: Path, name: str, rows: list[dict[str, Any]]) -> Path:
        """Write a copy of that batch into ``folder``, with the keys such a copy has."""
        spool.ensure_secure_dir(folder, root_boundary=self.dest)
        envelope = dict(self._envelope_dict(rows), job_id=_JOB0, quarantined_at=1.0)
        return spool.write_envelope_atomic(folder, envelope, filename=name)

    def _refused_replay(self, rows: list[dict[str, Any]]) -> Path:
        """Rows that insertAll refused, replayed: the replay names a new dead-letter file."""
        before = set(self._pending_names())
        spool.quarantine_rows(self.dest, self._envelope_dict([]), rows, "rejected")
        self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], len(rows))
        (replay,) = [path for path in self._pending() if path.name not in before]
        return self._age(replay, 400)

    def _copies(self, folder: Path | None = None) -> dict[str, list[str]]:
        """The event ids in each file of ``load-uncertain/``, or of ``folder``."""
        folder = batch_exporter.uncertain_dir(self.dest) if folder is None else folder
        if not folder.is_dir():
            return {}
        return {
            path.name: [row["event_id"] for row in json.loads(path.read_bytes())["rows"]]
            for path in sorted(folder.iterdir())
            if path.name.startswith("lu-")
        }

    def test_t46_r4_a_row_sent_again_after_its_uncertain_copy_is_gone_goes_back_to_a_copy(
        self,
    ) -> None:
        # The copy of an uncertain batch was checked, moved to dead-letter and replayed.
        # insertAll refused the rows, and they went to a dead-letter file of another name.
        # The file that sends them once more is the only place they are in.
        rows = [_row("a-0"), _row("a-1")]
        cases = [(how, on) for how in ("replay", "put back by hand") for on in (True, False)]
        cases += [("streaming", False), ("with a new row", True)]
        for how, enabled in cases:
            with self.subTest(how=how, enabled=enabled):
                self._fresh()
                self.server.reply_done = True
                copy_name = self._uncertain_listing(rows)
                new = [_row("m-0")] if how == "with a new row" else []
                if how == "put back by hand":
                    refused = spool.quarantine_rows(
                        self.dest, self._envelope_dict([]), rows, "rejected"
                    )
                    path = self.dest / refused.name
                    os.replace(refused, path)
                    self._age(path, 400)
                else:
                    path = self._refused_replay(rows + new)
                if how == "streaming":
                    snap = batch_exporter.screen_envelope_for_streaming(
                        path,
                        self.dest,
                        self.cfg,
                        extract_destination=_extract,
                        stats=self.stats,
                        now=self.clock.now,
                        monotonic=self.clock.monotonic,
                    )
                    self.assertEqual(snap.action, "skip")
                else:
                    self._run(enabled=enabled, force=True)
                # Not sent, and not lost: the rows are in a copy again, and count as such.
                self.assertEqual(self._copies(), {copy_name: ["a-0", "a-1"]})
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(self._table_ids(), ["m-0"] if new else [])
                self.assertEqual(self.stats.get("rows_uncertain"), 2)
                self.assertEqual(self.stats.get("rows_already_handled", 0), 0)
                # Checked and moved once more, the copy is replayed, and the rows are sent.
                (copy,) = self._uncertain_files()
                self.assertEqual(json.loads(copy.read_bytes())["job_id"], _JOB0)
                os.replace(copy, spool.dead_letter_dir(self.dest) / copy.name)
                self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 2)
                for pending in self._pending():
                    self._age(pending, 400)
                self.assertEqual(self._run(force=True), _DONE)
                self._assert_loaded_once(["a-0", "a-1"] + [row["event_id"] for row in new])
                self.assertEqual(self._copies(), {})

    def test_t46_r4_such_a_row_is_taken_out_while_a_copy_still_holds_it(self) -> None:
        rows = [_row("a-0"), _row("a-1")]
        places = (
            "the copy",
            "a second copy",
            "the copy, moved to dead-letter",
            "a second copy, moved to dead-letter",
            "a pending replay of the copy",
            "a pending replay of a second copy",
            "the copy, put back by hand",
        )
        for place in places:
            with self.subTest(place=place):
                self._fresh()
                self.server.reply_done = True
                copy_name = self._uncertain_listing(rows)
                name = copy_name
                if "second" in place:
                    name = copy_name[: -len(".json")] + "-1.json"
                refused = self._refused_replay(rows)
                uncertain = batch_exporter.uncertain_dir(self.dest)
                dead_letter = spool.dead_letter_dir(self.dest)
                if "moved" in place:
                    self._put_copy(dead_letter, name, rows)
                elif "pending replay" in place:
                    self._put_copy(dead_letter, name, rows)
                    self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 2)
                elif "by hand" in place:
                    self._put_copy(self.dest, "0-restored.json", rows)
                else:
                    self._put_copy(uncertain, name, rows)
                for pending in self._pending():
                    self._age(pending, 400)
                # Screening alone: nothing is sealed, and the caller would send what is left.
                result = self._run(enabled=False)
                self.assertFalse(refused.exists())
                self.assertEqual(self.stats.get("rows_uncertain", 0), 0)
                self.assertEqual(self._handled(), (2, 1))
                # No copy was written: the rows are where they were, once.
                waiting = self._copies(uncertain)
                waiting.update(self._copies(dead_letter))
                if "pending" in place or "by hand" in place:
                    (left,) = result.delegate
                    self.assertEqual((waiting, self._rows_of(left.name)), ({}, ["a-0", "a-1"]))
                    # The file that may send them does, once.
                    self.assertEqual(self._run(force=True), _DONE)
                    self._assert_loaded_once(["a-0", "a-1"])
                    self.assertEqual(self._copies(), {})
                else:
                    self.assertEqual((waiting, result.delegate), ({name: ["a-0", "a-1"]}, ()))
                    self.assertEqual(self._uploads(), [])

    def test_t46_r4_a_copy_that_holds_another_row_of_the_file_is_no_place_for_this_one(
        self,
    ) -> None:
        rows = [_row("a-0"), _row("a-1")]
        for place in ("the copy", "the copy, moved to dead-letter"):
            with self.subTest(place=place):
                self._fresh()
                copy_name = self._uncertain_listing(rows)
                second = copy_name[: -len(".json")] + "-1.json"
                self._refused_replay(rows)
                uncertain = batch_exporter.uncertain_dir(self.dest)
                dead_letter = spool.dead_letter_dir(self.dest)
                # What is left of the copies holds a-1 only: a-0 was replayed and refused.
                self._put_copy(dead_letter if "moved" in place else uncertain, copy_name, rows[1:])
                self._run(enabled=False)
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(self.stats.get("rows_uncertain"), 1)
                self.assertEqual(self._handled(), (1, 1))
                if "moved" in place:
                    # The copy that waits for its replay is not written over.
                    self.assertEqual(self._copies(dead_letter), {copy_name: ["a-1"]})
                    self.assertEqual(self._copies(), {second: ["a-0"]})
                else:
                    self.assertEqual(self._copies(), {copy_name: ["a-0", "a-1"]})

    def test_t46_r4_two_files_with_such_a_row_fill_one_place_and_the_hook_gets_none(
        self,
    ) -> None:
        rows = [_row("a-0"), _row("a-1")]
        # Two files that are sent again on purpose hold a-0: it gets one place in the copy.
        with self.subTest("two files"):
            self._fresh()
            copy_name = self._uncertain_listing(rows)
            self._refused_replay(rows)
            again = spool.quarantine_rows(self.dest, self._envelope_dict([]), rows[:1], "no")
            os.replace(again, self.dest / again.name)
            self._run(enabled=False)
            self.assertEqual(self._copies(), {copy_name: ["a-0", "a-1"]})
            self.assertEqual(self._pending_names(), [])
            self.assertEqual(self.stats.get("rows_uncertain"), 2)
        # A file the hook wrote again is not sent on purpose: its rows were in a copy once,
        # that copy was dealt with, and they make no copy again.
        with self.subTest("the hook wrote the rows again"):
            self._fresh()
            self._uncertain_listing(rows)
            self._envelope("a.json", rows)
            self.assertEqual(self._run(enabled=False), _DONE)
            self.assertEqual((self._copies(), self._pending_names()), ({}, []))
            self.assertEqual(self._handled(), (2, 1))
            self.assertEqual(self.stats.get("rows_uncertain", 0), 0)

    def test_t46_r4_partial_copied_uncertain_row_re_copied_and_places_guards(self) -> None:
        rows = [_row("a-0"), _row("a-1")]

        def write_partial_copied() -> str:
            listed = {
                "name": "a.json",
                "rows_sha256": _rows_sha256(rows),
                "rows": 2,
                "row_ids": _row_ids(rows),
                "copied": _row_ids(rows[:1]),
            }
            batch = {
                "job_id": _JOB0,
                "outcome": "uncertain",
                "completed_at": self.clock.wall - 10,
                "job_project": _PROJECT,
                "location": "EU",
                "files": [listed],
            }
            spool.write_envelope_atomic(
                self.dest, {"version": 2, "batches": [batch]}, filename=_COMPLETED
            )
            return batch_exporter._uncertain_name(listed, _JOB0)

        with self.subTest("partial copied entry re-copies a-0 alone"):
            self._fresh()
            copy_name = write_partial_copied()
            self._refused_replay(rows[:1])
            self._run(enabled=False)
            self.assertEqual(self._copies(), {copy_name: ["a-0"]})
            self.assertEqual(self._pending_names(), [])
            self.assertEqual(self.stats.get("rows_uncertain"), 1)
            self.assertEqual(self._handled(), (0, 1))

        with self.subTest("partial copied entry re-copies a-0 and copies late a-1 together"):
            self._fresh()
            copy_name = write_partial_copied()
            self._refused_replay(rows)
            self._run(enabled=False)
            self.assertEqual(self._copies(), {copy_name: ["a-0", "a-1"]})
            self.assertEqual(self._pending_names(), [])
            self.assertEqual(self.stats.get("rows_uncertain"), 2)
            self.assertEqual(self._handled(), (0, 1))
            self.assertNotIn("copied", self._record()["batches"][0]["files"][0])

        with self.subTest("dry_run replay and wrong-job copy are not live places"):
            self._fresh()
            copy_name = self._uncertain_listing(rows)
            uncertain = batch_exporter.uncertain_dir(self.dest)
            spool.ensure_secure_dir(uncertain, root_boundary=self.dest)
            wrong_job = dict(
                self._envelope_dict(rows), job_id="bqaa_agy_" + "1" * 32 + "_a0", quarantined_at=1.0
            )
            spool.write_envelope_atomic(uncertain, wrong_job, filename=copy_name)
            dry_replay = dict(
                self._envelope_dict(rows), replayed_from=copy_name, dry_run=True
            )
            spool.write_envelope_atomic(self.dest, dry_replay, filename="0-dry.json")
            refused = self._refused_replay(rows)
            self._run(enabled=False)
            self.assertFalse(refused.exists())
            self.assertTrue((self.dest / "0-dry.json").exists())
            self.assertEqual(self._copies(), {copy_name: ["a-0", "a-1"]})
            self.assertEqual(
                json.loads((uncertain / copy_name).read_bytes())["job_id"], _JOB0
            )
            self.assertEqual(self.stats.get("rows_uncertain"), 2)

        if os.name == "posix":
            for folder_kind in ("load-uncertain", "dead-letter"):
                with self.subTest(symlink_dir=folder_kind):
                    self._fresh()
                    self._uncertain_listing(rows)
                    refused = self._refused_replay(rows)
                    decoy = self.root / f"decoy-{folder_kind}"
                    decoy.mkdir()
                    target = (
                        batch_exporter.uncertain_dir(self.dest)
                        if folder_kind == "load-uncertain"
                        else spool.dead_letter_dir(self.dest)
                    )
                    if target.is_dir():
                        target.rmdir()
                    os.symlink(decoy, target)
                    res = self._run(enabled=False)
                    self.assertTrue(refused.exists())
                    self.assertEqual(res.delegate, ())
                    self.assertEqual(res.held, frozenset({refused.name}))
                    self.assertIsNotNone(res.wake_at)
                    self.assertTrue(
                        str(self.stats.get("last_error", "")).startswith("load_job_io_error")
                    )

    def test_t46_r4_cleanup_name_with_b_digits_tag_has_no_outbox_prefix(self) -> None:
        # A 16-hex cleanup tag starting with 'b' followed by 15 decimal digits matches
        # _OUTBOX_BATCH_SUFFIX_RE if _CLEANUP_FILE_RE is not rejected first.
        self.assertIsNone(
            batch_exporter._outbox_batch_prefix(
                "cleanup-b711479540242453-0123456789abcdef.json"
            )
        )
        self.assertEqual(
            batch_exporter._outbox_batch_prefix("cleanup-b0-0123456789abcdef.json"),
            "cleanup",
        )

    def test_t46_r4_cleanup_leftover_with_new_outbox_rows_keeps_outbox_prefix(self) -> None:
        modes = ("name taken", "no links") if os.name == "posix" else ("name taken",)
        for phase in ("complete", "set_aside"):
            for mode in modes:
                with self.subTest(phase=phase, mode=mode):
                    self._fresh()
                    self.cfg = types.SimpleNamespace(
                        gcp_project=_PROJECT,
                        dataset=_DATASET,
                        table=_TABLE,
                        location="EU",
                        auto_create_table=True,
                        privacy_mode="full",
                        dry_run=False,
                        spool_dir=str(self.root / f"sp-p5-{self.dests}"),
                        batch_size=10,
                        max_batch_bytes=3 << 20,
                        load_job_interval_s=300,
                        load_job_max_bytes=batch_exporter.DEFAULT_MAX_BYTES,
                        load_job_project="",
                    )
                    self.dest = spool.destination_dir(self.cfg)
                    if phase == "complete":
                        self.server.reply_done = True
                    else:
                        self.server.next_job_errors = [_ACCESS_DENIED]
                    bid = "1798620000000-0a1b2c3d"

                    def publish(event_ids: list[str], text: str) -> list[Path]:
                        attrs = json.dumps(
                            {"model": "test-model", "privacy_mode": self.cfg.privacy_mode}
                        )
                        envelopes = spool.enqueue_rows(
                            self.cfg,
                            [
                                _row(eid, content=json.dumps({"text": text}), attributes=attrs)
                                for eid in event_ids
                            ],
                            batch_id=bid,
                        )
                        for path in envelopes:
                            self._age(path, 400)
                        return envelopes

                    (first_path,) = publish(["r-0", "r-1"], "secret")
                    real_move = batch_exporter._move_aside
                    tripped: list[bool] = []

                    def race(dest: Path, filename: str, *args: Any, **kwargs: Any) -> Path | None:
                        if not tripped and filename == first_path.name:
                            tripped.append(True)
                            self.cfg.privacy_mode = "metadata_only"
                            publish(["r-0", "r-1", "r-2"], "[redacted]")
                            real_move(dest, filename, *args, **kwargs)
                            raise _Crash("power cut right after claim")
                        return real_move(dest, filename, *args, **kwargs)

                    with mock.patch.object(batch_exporter, "_move_aside", race):
                        with self.assertRaises(_Crash):
                            self._run(force=True, extract=drainer._extract_destination)
                    batch_exporter._MEMORY_BACKOFF.clear()
                    self.server.reply_done = True
                    if mode == "name taken":
                        publish(["r-0", "r-1", "r-2"], "[redacted]")
                    link_ctx = (
                        mock.patch.object(
                            os, "link", side_effect=PermissionError(errno.EPERM, "no links")
                        )
                        if mode == "no links"
                        else mock.patch.object(os, "fsync", os.fsync)
                    )
                    with link_ctx:
                        if phase == "set_aside":
                            res = self._run(enabled=False, extract=drainer._extract_destination)
                            restored_names = [p.name for p in res.delegate]
                            self.assertTrue(restored_names)
                            self.assertTrue(
                                all(
                                    batch_exporter._outbox_batch_prefix(n) == bid
                                    for n in restored_names
                                ),
                                restored_names,
                            )
                        for _ in range(4):
                            self._run(force=True, extract=drainer._extract_destination)
                            self.clock.advance(700)
                    if phase == "complete":
                        self._assert_loaded_once(["r-0", "r-1", "r-2"])
                    else:
                        self.assertEqual(len(self._dead_letters()), 1)
                        self.assertEqual(
                            [row["event_id"] for row in self._dead_letters()[0]["rows"]],
                            ["r-0", "r-1"],
                        )
                        self._assert_loaded_once(["r-2"])
                    self.assertEqual(self._pending_names(), [])

    def test_t46_r4_cleanup_files_listdir_oserror_holds_and_retries(self) -> None:
        for phase in ("complete", "set_aside"):
            for err in (errno.EIO, errno.EACCES, errno.EMFILE):
                with self.subTest(phase=phase, err=errno.errorcode[err]):
                    self._fresh()
                    self._envelope("replay-0.json", [_row("r-1")], replayed_from="dl-x.json")
                    if phase == "complete":
                        self.server.reply_done = True
                    else:
                        self.server.next_job_errors = [_ACCESS_DENIED]
                    with mock.patch.object(batch_exporter, "_unlink", side_effect=_Crash("cut")):
                        with self.assertRaises(_Crash):
                            self._run(force=True)
                    batch_exporter._MEMORY_BACKOFF.clear()
                    self._envelope("replay-0.json", [_row("r-new")])
                    real_listdir = os.listdir
                    dest_str = str(self.dest)
                    injected: list[bool] = []

                    def failing_listdir(path: Any = ".") -> list[str]:
                        if (
                            not injected
                            and str(path) == dest_str
                            and sys._getframe(1).f_code.co_name == "_cleanup_files"
                        ):
                            injected.append(True)
                            raise OSError(err, os.strerror(err))
                        return real_listdir(path)

                    with mock.patch.object(os, "listdir", failing_listdir):
                        res = self._run(force=True)
                    self.assertTrue(injected)
                    self.assertIsNotNone(self._manifest())
                    self.assertIsNotNone(res.wake_at)
                    self.assertTrue(res.held)
                    self.assertEqual(res.delegate, ())
                    self.assertIn("r-1", self._conserved_ids(self.dest))
                    self.assertIn("r-new", self._conserved_ids(self.dest))

                    self.clock.advance(700)
                    self.server.reply_done = True
                    self._until_quiet(force=True)
                    want = ["r-1", "r-new"] if phase == "complete" else ["r-new"]
                    self._assert_loaded_once(want)
                    self.assertEqual(len(self._dead_letters()), 0 if phase == "complete" else 1)
                    self.assertEqual(self._pending_names(), [])

    def test_t46_r4_cleanup_claim_cap_settles_long_names(self) -> None:
        tag = batch_exporter._cleanup_tag(_JOB0, "a.json")
        # 160-byte filename keeps its name (<= 208 bytes total); 161+ omits it (48 bytes).
        keep_name = "k" * 155 + ".json"
        drop_name = "d" * 156 + ".json"
        self.assertEqual(len(keep_name.encode("utf-8")), 160)
        self.assertEqual(len(drop_name.encode("utf-8")), 161)
        kept_claim = batch_exporter._claim_name(keep_name, cleanup_tag=tag)
        dropped_claim = batch_exporter._claim_name(drop_name, cleanup_tag=tag)
        self.assertTrue(kept_claim.endswith("-" + keep_name))
        self.assertLessEqual(len(kept_claim.encode("utf-8")), 208)
        self.assertTrue(dropped_claim.endswith("-"))
        self.assertEqual(batch_exporter._parse_claim_name(dropped_claim), ("", tag))

        for phase in ("complete", "set_aside"):
            for length in (160, 161, 208, 250, 255):
                long_name = "n" * (length - 5) + ".json"
                with self.subTest(phase=phase, length=length):
                    self._fresh()
                    self._envelope("a.json", [_row("a-0")])
                    long_path = self.dest / long_name
                    long_path.write_bytes(
                        (self.dest / "a.json").read_bytes().replace(b"a-0", b"n-0")
                    )
                    self._age(long_path, 400)
                    if phase == "complete":
                        self.server.reply_done = True
                    else:
                        self.server.next_job_errors = [_ACCESS_DENIED]
                    self._until_quiet(force=True)
                    self.assertEqual(self._pending_names(), [])
                    self.assertIsNone(self._manifest())
                    if phase == "complete":
                        self._assert_loaded_once(["a-0", "n-0"])
                    else:
                        self.assertEqual(
                            sum(len(d["rows"]) for d in self._dead_letters()), 2
                        )

    def test_t46_r5_dry_run_replay_prefix_never_suppresses_copy_creation(self) -> None:
        rows = [_row("a-0"), _row("a-1")]

        with self.subTest("uncertain _screen/_follow ignores real replay-*.json dry_run"):
            self._fresh()
            copy_name = self._uncertain_listing(rows)
            dl_dir = spool.dead_letter_dir(self.dest)
            spool.ensure_secure_dir(dl_dir, root_boundary=self.dest)
            dry_dl = dict(
                self._envelope_dict(rows),
                dry_run=True,
                quarantined_at=self.clock.wall - 5,
                job_id=_JOB0,
                reason="dry_run_test",
            )
            spool.write_envelope_atomic(dl_dir, dry_dl, filename=copy_name)
            self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_files"], 1)
            (dry_replay,) = [p for p in self._pending() if p.name.startswith("replay-")]
            self.assertTrue(json.loads(dry_replay.read_bytes()).get("dry_run"))
            refused = self._refused_replay(rows)
            res = self._run(enabled=False)
            self.assertFalse(refused.exists())
            self.assertTrue(dry_replay.exists())
            self.assertEqual(res.delegate, (dry_replay,))
            self.assertEqual(self._copies(), {copy_name: ["a-0", "a-1"]})
            self.assertEqual(self.stats.get("rows_uncertain"), 2)

        with self.subTest("failed _set_aside/_park ignores real replay-*.json dry_run"):
            self._fresh()
            self._envelope("a.json", rows)
            dl_name = batch_exporter._dead_letter_name(
                {"name": "a.json", "rows_sha256": _rows_sha256(rows)}
            )
            self.server.next_job_errors = [_ACCESS_DENIED]
            # Seal and submit a.json, then arrive at _set_aside with a real dry_run replay.
            with mock.patch.object(
                batch_exporter, "_write_dead_letter", side_effect=_Crash("before dl write")
            ):
                with self.assertRaises(_Crash):
                    self._run(force=True)
            batch_exporter._MEMORY_BACKOFF.clear()
            self.assertEqual(self._manifest()["state"], "failed")
            dl_dir = spool.dead_letter_dir(self.dest)
            spool.ensure_secure_dir(dl_dir, root_boundary=self.dest)
            spool.write_envelope_atomic(
                dl_dir,
                dict(self._envelope_dict(rows), dry_run=True, quarantined_at=1.0, reason="dry"),
                filename=dl_name,
            )
            self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_files"], 1)
            (dry_replay,) = [p for p in self._pending() if p.name.startswith("replay-")]
            res = self._run(force=True)
            self.assertEqual(res.delegate, (dry_replay,))
            self.assertEqual(res.held, frozenset())
            self.assertTrue(dry_replay.exists())
            self.assertEqual(self._pending_names(), [dry_replay.name])
            real_dl = [d for d in self._dead_letters() if not d.get("dry_run")]
            self.assertEqual(len(real_dl), 1)
            self.assertEqual([r["event_id"] for r in real_dl[0]["rows"]], ["a-0", "a-1"])

        with self.subTest("failed _park preserves pre-existing dry_run dead-letter via sibling"):
            self._fresh()
            self._envelope("a.json", rows)
            dl_name = batch_exporter._dead_letter_name(
                {"name": "a.json", "rows_sha256": _rows_sha256(rows)}
            )
            dl_dir = spool.dead_letter_dir(self.dest)
            spool.ensure_secure_dir(dl_dir, root_boundary=self.dest)
            spool.write_envelope_atomic(
                dl_dir,
                dict(self._envelope_dict(rows), dry_run=True, quarantined_at=1.0, reason="dry"),
                filename=dl_name,
            )
            self.server.next_job_errors = [_ACCESS_DENIED]
            self.assertEqual(self._run(force=True), _DONE)
            self.assertEqual(self._pending_names(), [])
            dl_files = {
                p.name: json.loads(p.read_bytes()) for p in sorted(dl_dir.glob("dl-*.json"))
            }
            self.assertTrue(dl_files[dl_name].get("dry_run"))
            sib_name = dl_name[: -len(".json")] + "-1.json"
            self.assertIn(sib_name, dl_files)
            self.assertFalse(dl_files[sib_name].get("dry_run"))
            self.assertEqual([r["event_id"] for r in dl_files[sib_name]["rows"]], ["a-0", "a-1"])

        with self.subTest("uncertain _set_aside/_park ignores dry_run replay and existing copy"):
            self._fresh()
            self._envelope("a.json", rows)
            lu_name = batch_exporter._uncertain_name(
                {"name": "a.json", "rows_sha256": _rows_sha256(rows)}, _JOB0
            )
            # Seal and submit a.json while job polls fail; then stage both a dry_run
            # replay-*.json and a dry_run load-uncertain copy before _set_aside runs.
            self.server.faults["job"] = [(500, "{}")] * 4
            self._run(force=True, max_retry_age_s=10)
            self.assertEqual(self._manifest()["state"], "submitted")
            dl_dir = spool.dead_letter_dir(self.dest)
            spool.ensure_secure_dir(dl_dir, root_boundary=self.dest)
            spool.write_envelope_atomic(
                dl_dir,
                dict(
                    self._envelope_dict(rows),
                    dry_run=True,
                    quarantined_at=1.0,
                    job_id=_JOB0,
                    reason="dry",
                ),
                filename=lu_name,
            )
            self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_files"], 1)
            (dry_replay,) = [p for p in self._pending() if p.name.startswith("replay-")]
            uncertain = batch_exporter.uncertain_dir(self.dest)
            spool.ensure_secure_dir(uncertain, root_boundary=self.dest)
            spool.write_envelope_atomic(
                uncertain,
                dict(
                    self._envelope_dict(rows),
                    dry_run=True,
                    quarantined_at=1.0,
                    job_id=_JOB0,
                    reason="dry",
                ),
                filename=lu_name,
            )
            self.clock.advance(20)
            res = self._run(force=True, max_retry_age_s=10)
            self.assertEqual(res.delegate, (dry_replay,))
            self.assertTrue(dry_replay.exists())
            (copy,) = self._uncertain()
            self.assertFalse(copy.get("dry_run"))
            self.assertEqual([r["event_id"] for r in copy["rows"]], ["a-0", "a-1"])
            self.assertEqual(copy["job_id"], _JOB0)

    def test_t46_r5_cross_table_replay_and_dead_letter_collision_preserve_both_tables(
        self,
    ) -> None:
        rows = [_row("t-0"), _row("t-1")]
        dest_b = {"project": _PROJECT, "dataset": _DATASET, "table": "other_table"}

        with self.subTest("uncertain _screen/_follow ignores cross-table replay-*.json"):
            self._fresh()
            copy_name = self._uncertain_listing(rows)
            other_replay = dict(
                self._envelope_dict(rows), destination=dest_b, replayed_from=copy_name
            )
            spool.write_envelope_atomic(
                self.dest, other_replay, filename="replay-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.json"
            )
            refused = self._refused_replay(rows)
            self._run(enabled=False, extract=drainer._extract_destination)
            self.assertFalse(refused.exists())
            self.assertTrue(
                (self.dest / "replay-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.json").exists()
            )
            self.assertEqual(self._copies(), {copy_name: ["t-0", "t-1"]})

        with self.subTest("failed batch cross-table dead-letter collision preserves both tables"):
            self._fresh()
            self._envelope("a.json", rows)
            dl_name = batch_exporter._dead_letter_name(
                {"name": "a.json", "rows_sha256": _rows_sha256(rows)}
            )
            dl_dir = spool.dead_letter_dir(self.dest)
            spool.ensure_secure_dir(dl_dir, root_boundary=self.dest)
            table_b_dl = dict(
                self._envelope_dict(rows),
                destination=dest_b,
                quarantined_at=self.clock.wall - 10,
                reason="table_b_failed",
            )
            spool.write_envelope_atomic(dl_dir, table_b_dl, filename=dl_name)
            self.server.next_job_errors = [_ACCESS_DENIED]
            # Crash once right after _park before _record, then retry to verify sibling reuse.
            with mock.patch.object(
                batch_exporter, "_save_completed", side_effect=_Crash("before record")
            ):
                with self.assertRaises(_Crash):
                    self._run(force=True, extract=drainer._extract_destination)
            batch_exporter._MEMORY_BACKOFF.clear()
            # Put a stale different-row file for table_A at -1 (sorts before base due to '-' < '.')
            # and keep table_A's exact copy at -2 so _copy_path must prefer the exact _copy_part match.
            sib1_name = dl_name[: -len(".json")] + "-1.json"
            sib2_name = dl_name[: -len(".json")] + "-2.json"
            self.assertTrue((dl_dir / sib1_name).exists())
            os.replace(dl_dir / sib1_name, dl_dir / sib2_name)
            spool.write_envelope_atomic(
                dl_dir,
                dict(
                    self._envelope_dict([_row("stale-0")]),
                    destination=_DESTINATION,
                    quarantined_at=1.0,
                    reason="stale",
                ),
                filename=sib1_name,
            )
            self.assertEqual(self._run(force=True, extract=drainer._extract_destination), _DONE)
            self.assertEqual(
                [r["event_id"] for r in json.loads((dl_dir / dl_name).read_bytes())["rows"]],
                ["t-0", "t-1"],
            )
            self.assertEqual(
                json.loads((dl_dir / dl_name).read_bytes())["destination"], dest_b
            )
            self.assertEqual(
                [r["event_id"] for r in json.loads((dl_dir / sib1_name).read_bytes())["rows"]],
                ["stale-0"],
            )
            self.assertEqual(
                [r["event_id"] for r in json.loads((dl_dir / sib2_name).read_bytes())["rows"]],
                ["t-0", "t-1"],
            )
            self.assertEqual(
                json.loads((dl_dir / sib2_name).read_bytes())["destination"], _DESTINATION
            )
            self.assertEqual(self._pending_names(), [])

        with self.subTest("failed batch keeps table_B dead-letter intact alongside table_A"):
            self._fresh()
            self._envelope("a.json", rows)
            dl_name = batch_exporter._dead_letter_name(
                {"name": "a.json", "rows_sha256": _rows_sha256(rows)}
            )
            dl_dir = spool.dead_letter_dir(self.dest)
            spool.ensure_secure_dir(dl_dir, root_boundary=self.dest)
            spool.write_envelope_atomic(
                dl_dir,
                dict(
                    self._envelope_dict(rows),
                    destination=dest_b,
                    quarantined_at=1.0,
                    reason="table_b_failed",
                ),
                filename=dl_name,
            )
            self.server.next_job_errors = [_ACCESS_DENIED]
            self.assertEqual(self._run(force=True, extract=drainer._extract_destination), _DONE)
            dl_by_table = {
                d["destination"]["table"]: [r["event_id"] for r in d["rows"]]
                for d in self._dead_letters()
            }
            self.assertEqual(dl_by_table, {_TABLE: ["t-0", "t-1"], "other_table": ["t-0", "t-1"]})

        with self.subTest("failed batch ignores cross-table replay-*.json in _replayed"):
            self._fresh()
            self._envelope("a.json", rows)
            dl_name = batch_exporter._dead_letter_name(
                {"name": "a.json", "rows_sha256": _rows_sha256(rows)}
            )
            spool.write_envelope_atomic(
                self.dest,
                dict(
                    self._envelope_dict(rows),
                    destination=dest_b,
                    replayed_from=dl_name,
                    attempts=1,
                ),
                filename="replay-cccccccccccccccccccccccccccccccc.json",
            )
            self.server.next_job_errors = [_ACCESS_DENIED]
            res = self._run(force=True, extract=drainer._extract_destination)
            self.assertEqual(len(self._dead_letters()), 1)
            self.assertEqual(self._dead_letters()[0]["destination"], _DESTINATION)
            self.assertEqual(
                [p.name for p in res.delegate], ["replay-cccccccccccccccccccccccccccccccc.json"]
            )
            self.assertEqual(
                self._pending_names(), ["replay-cccccccccccccccccccccccccccccccc.json"]
            )

    def test_t46_r5_vanished_replay_and_stale_replays_cache_invalidated(self) -> None:
        rows_a = [_row("a-0"), _row("a-1")]
        rows_x = [_row("x-0")]

        def seed_batches() -> tuple[str, str]:
            entry_a = {
                "name": "a.json",
                "rows_sha256": _rows_sha256(rows_a),
                "rows": 2,
                "row_ids": _row_ids(rows_a),
                "copied": _row_ids(rows_a[:1]),
            }
            entry_x = {
                "name": "x.json",
                "rows_sha256": _rows_sha256(rows_x),
                "rows": 1,
                "row_ids": _row_ids(rows_x),
                "copied": "",
            }
            batch = {
                "job_id": _JOB0,
                "outcome": "uncertain",
                "completed_at": self.clock.wall - 10,
                "job_project": _PROJECT,
                "location": "EU",
                "files": [entry_a, entry_x],
            }
            spool.write_envelope_atomic(
                self.dest, {"version": 2, "batches": [batch]}, filename=_COMPLETED
            )
            return (
                batch_exporter._uncertain_name(entry_a, _JOB0),
                batch_exporter._uncertain_name(entry_x, _JOB0),
            )

        with self.subTest("vanished replay between files is never trusted from cache"):
            self._fresh()
            copy_a, copy_x = seed_batches()
            self._envelope("0-first.json", rows_x)
            mid_path = self.dest / "replay-mid.json"
            spool.write_envelope_atomic(
                self.dest,
                dict(self._envelope_dict(rows_a[:1]), replayed_from=copy_a),
                filename=mid_path.name,
            )
            spool.write_envelope_atomic(
                self.dest,
                dict(self._envelope_dict(rows_a[:1]), replayed_from="dl-other.json"),
                filename="z-refused.json",
            )
            real_read = spool._open_regular_nofollow_read
            mid_reads = 0
            unlinked = False

            def vanish_mid(path: Any, *args: Any, **kwargs: Any) -> bytes:
                nonlocal mid_reads, unlinked
                if Path(path).name == "replay-mid.json":
                    mid_reads += 1
                    # Let the first read populate self.replays; vanish before the second read
                    # (when _may_send visits replay-mid.json).
                    if mid_reads == 2 and not unlinked:
                        unlinked = True
                        try:
                            os.unlink(mid_path)
                        except FileNotFoundError:
                            pass
                return real_read(path, *args, **kwargs)

            with mock.patch.object(spool, "_open_regular_nofollow_read", vanish_mid):
                self._run(enabled=False)
            self.assertTrue(unlinked)
            self.assertEqual(self._copies(), {copy_a: ["a-0"], copy_x: ["x-0"]})
            self.assertEqual(self._pending_names(), [])

        with self.subTest("rewritten replay between files invalidates self.replays in _screen"):
            self._fresh()
            copy_a, copy_x = seed_batches()
            self._envelope("0-first.json", rows_x)
            mid_path = self.dest / "replay-mid.json"
            spool.write_envelope_atomic(
                self.dest,
                dict(self._envelope_dict(rows_a), replayed_from=copy_a),
                filename=mid_path.name,
            )
            spool.write_envelope_atomic(
                self.dest,
                dict(self._envelope_dict(rows_a[:1]), replayed_from="dl-other.json"),
                filename="z-refused.json",
            )
            real_read = spool._open_regular_nofollow_read
            mid_reads = 0
            rewritten = False

            def rewrite_mid(path: Any, *args: Any, **kwargs: Any) -> bytes:
                nonlocal mid_reads, rewritten
                if Path(path).name == "replay-mid.json":
                    mid_reads += 1
                    if mid_reads == 2 and not rewritten:
                        rewritten = True
                        spool.write_envelope_atomic(
                            self.dest,
                            dict(self._envelope_dict(rows_a[1:]), replayed_from=copy_a),
                            filename=mid_path.name,
                        )
                return real_read(path, *args, **kwargs)

            with mock.patch.object(spool, "_open_regular_nofollow_read", rewrite_mid):
                self._run(enabled=False)
            self.assertTrue(rewritten)
            self.assertEqual(self._copies(), {copy_a: ["a-0"], copy_x: ["x-0"]})
            self.assertEqual(self._pending_names(), ["replay-mid.json"])

        with self.subTest("self.gone filter drops vanished replay even if cache stays populated"):
            self._fresh()
            copy_a, _ = seed_batches()
            mid_path = self.dest / "replay-mid.json"
            spool.write_envelope_atomic(
                self.dest,
                dict(self._envelope_dict(rows_a[:1]), replayed_from=copy_a),
                filename=mid_path.name,
            )
            run = batch_exporter._Run(
                [mid_path],
                self.dest,
                self.cfg,
                self.client,
                enabled=False,
                extract_destination=drainer._extract_destination,
                deadline=self.clock.monotonic() + 60,
                max_retry_age_s=600,
                stats=self.stats,
                force=False,
                ignore_backoff=False,
                now=self.clock.now,
                monotonic=self.clock.monotonic,
                sleep=lambda _s: None,
                new_seal_id=lambda: "0" * 32,
            )
            run._index(self._record()["batches"])
            entry_a = run.ended[0]["files"][0]
            m = {
                "state": "uncertain",
                "job_id": _JOB0,
                "job_project": _PROJECT,
                "location": "EU",
                "destination": _DESTINATION,
            }
            self.assertIn(_row_ids(rows_a[:1]), run._away(m, entry_a))
            run.gone.add("replay-mid.json")
            self.assertEqual(run._away(m, entry_a), {})
            self.assertFalse(run._replayed(m, entry_a, {"row_ids": _row_ids(rows_a[:1])}))

    def test_t46_r5_uncertain_sibling_copy_replay_avoids_duplicate_copy(self) -> None:
        rows = [_row("a-0"), _row("a-1")]

        with self.subTest("replayed -1 uncertain sibling suppresses duplicate copy in _away"):
            self._fresh()
            entry = {
                "name": "a.json",
                "rows_sha256": _rows_sha256(rows),
                "rows": 2,
                "row_ids": _row_ids(rows),
                "copied": _row_ids(rows[:1]),
            }
            batch = {
                "job_id": _JOB0,
                "outcome": "uncertain",
                "completed_at": self.clock.wall - 10,
                "job_project": _PROJECT,
                "location": "EU",
                "files": [entry],
            }
            spool.write_envelope_atomic(
                self.dest, {"version": 2, "batches": [batch]}, filename=_COMPLETED
            )
            base_name = batch_exporter._uncertain_name(entry, _JOB0)
            sib_name = base_name[: -len(".json")] + "-1.json"
            spool.write_envelope_atomic(
                self.dest,
                dict(self._envelope_dict(rows[:1]), replayed_from=base_name),
                filename="replay-0.json",
            )
            spool.write_envelope_atomic(
                self.dest,
                dict(self._envelope_dict(rows[1:]), replayed_from=sib_name),
                filename="replay-1.json",
            )
            self._envelope("b.json", rows[1:])
            res = self._run(enabled=False)
            self.assertEqual(self._uncertain_files(), [])
            self.assertEqual(self._pending_names(), ["replay-0.json", "replay-1.json"])
            self.assertEqual(
                {p.name for p in res.delegate}, {"replay-0.json", "replay-1.json"}
            )
            self.assertNotIn("copied", self._record()["batches"][0]["files"][0])

        with self.subTest("existing -1 uncertain copy is reused after base copy is replayed"):
            self._fresh()
            entry = {
                "name": "a.json",
                "rows_sha256": _rows_sha256(rows),
                "rows": 2,
                "row_ids": _row_ids(rows),
                "copied": _row_ids(rows[:1]),
            }
            batch = {
                "job_id": _JOB0,
                "outcome": "uncertain",
                "completed_at": self.clock.wall - 10,
                "job_project": _PROJECT,
                "location": "EU",
                "files": [entry],
            }
            spool.write_envelope_atomic(
                self.dest, {"version": 2, "batches": [batch]}, filename=_COMPLETED
            )
            base_name = batch_exporter._uncertain_name(entry, _JOB0)
            sib_name = base_name[: -len(".json")] + "-1.json"
            uncertain = batch_exporter.uncertain_dir(self.dest)
            spool.ensure_secure_dir(uncertain, root_boundary=self.dest)
            spool.write_envelope_atomic(
                uncertain,
                dict(
                    self._envelope_dict(rows[1:]),
                    job_id=_JOB0,
                    job_project=_PROJECT,
                    location="EU",
                    source_file="a.json",
                    rows_sha256=_rows_sha256(rows[1:]),
                    quarantined_at=1.0,
                    created_at=1.0,
                    reason="uncertain",
                ),
                filename=sib_name,
            )
            spool.write_envelope_atomic(
                self.dest,
                dict(self._envelope_dict(rows[:1]), replayed_from=base_name),
                filename="replay-0.json",
            )
            self._envelope("b.json", rows[1:])
            self._run(enabled=False)
            self.assertEqual(self._copies(), {sib_name: ["a-1"]})
            self.assertEqual(self._pending_names(), ["replay-0.json"])
            self.assertNotIn("copied", self._record()["batches"][0]["files"][0])

        with self.subTest("_put_back recognizes -1 uncertain sibling replay"):
            self._fresh()
            entry = {
                "name": "a.json",
                "rows_sha256": _rows_sha256(rows),
                "rows": 2,
                "row_ids": _row_ids(rows),
            }
            base_name = batch_exporter._uncertain_name(entry, _JOB0)
            sib_name = base_name[: -len(".json")] + "-1.json"
            # Even with another valid replay pending, a file whose own replayed_from
            # names the -1 sibling is preserved by _put_back.
            spool.write_envelope_atomic(
                self.dest,
                dict(self._envelope_dict(rows), replayed_from=base_name),
                filename="replay-other.json",
            )
            run = batch_exporter._Run(
                [],
                self.dest,
                self.cfg,
                self.client,
                enabled=False,
                extract_destination=drainer._extract_destination,
                deadline=self.clock.monotonic() + 60,
                max_retry_age_s=600,
                stats=self.stats,
                force=False,
                ignore_backoff=False,
                now=self.clock.now,
                monotonic=self.clock.monotonic,
                sleep=lambda _s: None,
                new_seal_id=lambda: "0" * 32,
            )
            m = {
                "state": "uncertain",
                "job_id": _JOB0,
                "job_project": _PROJECT,
                "location": "EU",
                "destination": _DESTINATION,
            }
            env = dict(self._envelope_dict(rows), replayed_from=sib_name)
            self.assertTrue(run._put_back(m, entry, env))

    # -- cleanup races, outbox prefixes and replay provenance ------------------

    def test_r2_double_overwrite_cleanup_race_preserves_live_pending_file(self) -> None:
        # Item #2: when cand == name is overwritten with B before _move_aside
        # and overwritten again with C at name before _give_back(claim, name),
        # restoring B under a fresh name must NOT mark name (live C) as gone.
        for phase in ("complete", "set_aside_replaced", "set_aside_put_back"):
            with self.subTest(phase=phase):
                self._fresh()
                row_a = _row("a-0")
                row_b = _row("b-0")
                row_c = _row("c-0")
                self._envelope("a.json", [row_a])
                self.server.running_gets = 100
                if phase != "complete":
                    # Permanent job failure on poll after submission -> _set_aside().
                    self.server.next_job_errors = [_ACCESS_DENIED]
                self._run(deadline_in=40)
                self.assertEqual(self._manifest()["state"], "submitted")
                self.server.running_gets = 0
                real_move = batch_exporter._move_aside
                real_give_back = batch_exporter._give_back
                injected = {"moved": False, "given": False}

                def race_move(dest: Path, filename: str, **kwargs: Any) -> Path | None:
                    if not injected["moved"] and filename == "a.json":
                        injected["moved"] = True
                        if phase == "set_aside_put_back":
                            # Remove the dead-letter copy and overwrite a.json with a
                            # replay carrying row_a so _put_back() returns True on the
                            # claimed bytes (simulating replay_dead_letters racing cleanup).
                            dl_name = batch_exporter._dead_letter_name(
                                self._manifest()["files"][0]
                            )
                            dl_path = spool.dead_letter_dir(self.dest) / dl_name
                            if dl_path.exists():
                                dl_path.unlink()
                            self._envelope("a.json", [row_a], replayed_from=dl_name)
                        else:
                            self._envelope("a.json", [row_b])
                    return real_move(dest, filename, **kwargs)

                def race_give_back(claim: Path, target_name: str, **kwargs: Any) -> Path:
                    if injected["moved"] and not injected["given"] and target_name == "a.json":
                        injected["given"] = True
                        # Concurrent write C occupies a.json before _give_back!
                        self._envelope("a.json", [row_c])
                    return real_give_back(claim, target_name, **kwargs)

                with mock.patch.object(
                    batch_exporter, "_move_aside", side_effect=race_move
                ), mock.patch.object(
                    batch_exporter, "_give_back", side_effect=race_give_back
                ):
                    result = self._run(enabled=False, force=True)

                self.assertTrue(injected["moved"] and injected["given"], injected)
                delegate_names = {p.name for p in result.delegate}
                # Live C at a.json MUST be visible in delegate (never hidden in self.gone),
                # and restored B must also be visible!
                self.assertIn("a.json", delegate_names, result)
                self.assertEqual(self._rows_of("a.json"), ["c-0"])
                self.assertGreaterEqual(len(delegate_names), 2, result)
                all_rows = sorted(
                    r["event_id"]
                    for p in result.delegate
                    for r in json.loads(p.read_bytes())["rows"]
                )
                expected_b = "a-0" if phase == "set_aside_put_back" else "b-0"
                self.assertEqual(all_rows, sorted([expected_b, "c-0"]))

    def test_r2_loaded_prefixes_preserved_across_dead_letter_and_uncertain_replay(self) -> None:
        # Item #3: outbox batch prefixes seen in earlier dead_letter or uncertain
        # batches must be promoted into loaded_prefixes when a replay of those rows
        # subsequently loads, in BOTH full->metadata_only and metadata_only->full
        # directions.
        batch_id = "1700000000000-deadbeef01234567"
        full_row = _row(
            "ev-0",
            content=json.dumps({"prompt": "secret user prompt"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        meta_row = _row(
            "ev-0",
            content=None,
            attributes=json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
        )

        for label, first_row, recovery_row, via_uncertain in (
            ("full_dl_then_meta", full_row, meta_row, False),
            ("meta_dl_then_full", meta_row, full_row, False),
            ("full_uncertain_then_meta", full_row, meta_row, True),
        ):
            with self.subTest(case=label):
                self._fresh()
                self._envelope(f"{batch_id}-b000-0123456789abcdef.json", [first_row])
                if via_uncertain:
                    denied = ("status", 403, _error(403, "Access Denied: Job", "accessDenied"))
                    self.server.faults["job"].extend([denied] * 20)
                    self._run(max_retry_age_s=1500)
                    for _ in range(3):
                        self.clock.advance(700)
                        self._run(max_retry_age_s=1500)
                    (unc_copy,) = self._uncertain_files()
                    dl_dir = spool.dead_letter_dir(self.dest)
                    spool.ensure_secure_dir(dl_dir, root_boundary=self.dest)
                    os.replace(unc_copy, dl_dir / unc_copy.name)
                    self.server.faults["job"].clear()
                else:
                    self.server.next_job_errors = [_ACCESS_DENIED]
                    self.server.reply_done = True
                    self._run(force=True)
                    self.assertEqual(len(self._dead_letters()), 1)

                # Replay from dead-letter/ produces replay-<32hex>.json (no outbox prefix)
                # and loads cleanly.
                self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
                (replay_path,) = self._pending()
                self._age(replay_path, 400)
                self.server.reply_done = True
                uploads_before = len(self._uploads())
                self.assertEqual(self._run(force=True), _DONE)
                self.assertEqual(len(self._uploads()), uploads_before + 1)

                # Outbox recovery for the same batch_id arrives in the opposite mode.
                self._envelope(f"{batch_id}-r0123456789abcdef.json", [recovery_row])
                res = self._run(force=True)
                self.assertEqual(res.delegate, ())
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(len(self._uploads()), uploads_before + 1)
                self.assertEqual(res.rows_already_loaded, 1)
                self.assertEqual(self.stats.get("rows_already_loaded"), 1)

        # Legacy v2 dead-letter entry (without row_digests) followed by a v3 replay load
        # must also promote the prior outbox prefix into loaded_prefixes.
        with self.subTest("legacy_v2_dead_letter_prefix_promoted_on_v3_replay_load"):
            self._fresh()
            spool.write_envelope_atomic(
                self.dest,
                {
                    "version": batch_exporter.COMPLETED_VERSION,
                    "batches": [
                        {
                            "job_id": _JOB0,
                            "job_project": _PROJECT,
                            "location": "EU",
                            "outcome": "dead_letter",
                            "completed_at": self.clock.wall - 20,
                            "files": [
                                {
                                    "name": f"{batch_id}-b000-0123456789abcdef.json",
                                    "rows_sha256": _rows_sha256([full_row]),
                                    "rows": 1,
                                    "row_ids": _row_ids([full_row]),
                                }
                            ],
                        },
                        {
                            "job_id": "bqaa-load-0001",
                            "job_project": _PROJECT,
                            "location": "EU",
                            "outcome": "loaded",
                            "completed_at": self.clock.wall - 10,
                            "files": [
                                {
                                    "name": "replay-0123456789abcdef0123456789abcdef.json",
                                    "rows_sha256": _rows_sha256([full_row]),
                                    "rows": 1,
                                    "row_ids": _row_ids([full_row]),
                                    "row_digests": _row_digests([full_row]),
                                }
                            ],
                        },
                    ],
                },
                filename=batch_exporter.COMPLETED_FILENAME,
            )
            self._envelope(f"{batch_id}-r0123456789abcdef.json", [meta_row])
            res = self._run(enabled=False, force=True)
            self.assertEqual(res.delegate, ())
            self.assertEqual(res.rows_already_loaded, 1)
            self.assertEqual(self._pending_names(), [])

        # Negative check: an unrelated different-content re-import loading ev-0
        # must NOT falsely promote an un-replayed dead-letter batch's prefix.
        with self.subTest("unrelated_reimport_does_not_promote_unreplayed_prefix"):
            self._fresh()
            self._envelope(f"{batch_id}-b000-0123456789abcdef.json", [full_row])
            self.server.next_job_errors = [_ACCESS_DENIED]
            self.server.reply_done = True
            self._run(force=True)
            other_row = _row("ev-0", content=json.dumps({"prompt": "brand new edited payload"}))
            self._envelope("import-1.json", [other_row], replayed_from="dl-unrelated.json")
            self.server.reply_done = True
            uploads_before = len(self._uploads())
            self.assertEqual(self._run(force=True), _DONE)
            self.assertEqual(len(self._uploads()), uploads_before + 1)
            # Recovery of batch_id in metadata_only mode is NOT considered loaded by
            # the unrelated import-1.json (whose digest differed from batch_id's row).
            self._envelope(f"{batch_id}-r0123456789abcdef.json", [meta_row])
            res = self._run(enabled=False, force=True)
            self.assertEqual(res.rows_already_loaded, 0)

    def test_r2_multihop_uncertain_replay_through_insert_all_quarantine_not_sent_back(self) -> None:
        # Item #4: an operator replays an uncertain copy (lu-*.json -> replay-1.json),
        # streaming insertAll quarantines replay-1.json to dead-letter/dl-*.json, and
        # the operator replays dl-*.json -> replay-2.json (and even a 3rd hop).
        # batch_exporter must authorize replay-2/3 and NEVER bounce rows back to
        # load-uncertain/.
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                self._fresh()
                row = _row("a-0")
                self._envelope("a.json", [row])
                denied = ("status", 403, _error(403, "Access Denied: Job", "accessDenied"))
                self.server.faults["job"].extend([denied] * 20)
                self._run(max_retry_age_s=1500)
                for _ in range(3):
                    self.clock.advance(700)
                    self._run(max_retry_age_s=1500)
                (unc_copy,) = self._uncertain_files()
                self.server.faults["job"].clear()
                self.server.reply_done = True

                # Hop 1: operator moves uncertain copy to dead-letter/ and replays.
                dl_dir = spool.dead_letter_dir(self.dest)
                spool.ensure_secure_dir(dl_dir, root_boundary=self.dest)
                os.replace(unc_copy, dl_dir / unc_copy.name)
                self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
                (replay1,) = self._pending()
                env1 = spool.read_envelope(replay1)

                # Hop 2: streaming insertAll quarantines replay-1.json -> dl-1.json.
                dl1 = spool.quarantine_rows(self.dest, env1, env1["rows"], "schema_mismatch")
                replay1.unlink()
                self.assertEqual(self._pending_names(), [])
                self.assertTrue(dl1.exists())

                # Hop 3: operator replays dl-1.json -> replay-2.json, then fails again -> dl-2 -> replay-3.
                self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
                (replay2,) = self._pending()
                env2 = spool.read_envelope(replay2)
                spool.quarantine_rows(self.dest, env2, env2["rows"], "second_streaming_reject")
                replay2.unlink()
                self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
                (replay3,) = self._pending()
                self._age(replay3, 400)

                uploads_before = len(self._uploads())
                res = self._run(enabled=enabled, force=True)
                self.assertEqual(self._uncertain_files(), [])
                if enabled:
                    self.assertEqual(res, _DONE)
                    self.assertEqual(len(self._uploads()), uploads_before + 1)
                    self.assertEqual(self._pending_names(), [])
                else:
                    self.assertEqual(res.delegate, (replay3,))
                    self.assertEqual(self._rows_of(replay3.name), ["a-0"])

        # Hand-restored uncertain copy (quarantined_at + job_id) quarantined by streaming
        # and replayed must also retain authorization, while unrelated dl-*.json must NOT
        # authorize a later uncertain job.
        with self.subTest("hand_restored_and_later_uncertain_isolation"):
            self._fresh()
            row = _row("a-0")
            self._envelope("a.json", [row])
            denied = ("status", 403, _error(403, "Access Denied: Job", "accessDenied"))
            self.server.faults["job"].extend([denied] * 20)
            self._run(max_retry_age_s=1500)
            for _ in range(3):
                self.clock.advance(700)
                self._run(max_retry_age_s=1500)
            (unc_copy,) = self._uncertain_files()
            unc_env = spool.read_envelope(unc_copy)
            unc_copy.unlink()
            spool.quarantine_rows(self.dest, unc_env, unc_env["rows"], "streaming_reject")
            self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
            (replay_hand,) = self._pending()
            self._age(replay_hand, 400)
            self.server.faults["job"].clear()
            self.server.reply_done = True
            res = self._run(enabled=False, force=True)
            self.assertEqual(res.delegate, (replay_hand,))
            self.assertEqual(self._uncertain_files(), [])

            # Re-submitting replay_hand into a NEW uncertain job must NOT be authorized by
            # the older job's provenance!
            self.server.reply_done = False
            self.server.faults["job"].extend([denied] * 20)
            self._run(max_retry_age_s=1500)
            for _ in range(3):
                self.clock.advance(700)
                self._run(max_retry_age_s=1500)
            (unc_copy_2,) = self._uncertain_files()
            self.assertNotEqual(unc_copy_2.name, unc_copy.name)
            # Re-creating a copy with ONLY the old job's provenance cannot bypass unc_copy_2!
            self._envelope(
                "stale-old-replay.json",
                [row],
                replayed_from="dl-old.json",
                replayed_origins=[unc_copy.name],
                replayed_job_ids=[unc_env["job_id"]],
            )
            self.server.faults["job"].clear()
            res2 = self._run(enabled=False, force=True)
            self.assertEqual(res2.delegate, ())
            self.assertEqual(self._pending_names(), [])

        # Older replay1 envelope with only replayed_from=lu-*.json (no replayed_job_ids)
        # quarantined by streaming and replayed again must stay authorized solely via
        # replayed_origins.
        with self.subTest("replayed_origins_alone_authorizes_multihop_replay"):
            self._fresh()
            row = _row("a-0")
            self._envelope("a.json", [row])
            denied = ("status", 403, _error(403, "Access Denied: Job", "accessDenied"))
            self.server.faults["job"].extend([denied] * 20)
            self._run(max_retry_age_s=1500)
            for _ in range(3):
                self.clock.advance(700)
                self._run(max_retry_age_s=1500)
            (unc_copy,) = self._uncertain_files()
            unc_copy.unlink()
            self.server.faults["job"].clear()
            self.server.reply_done = True

            # Simulate a replay created with only replayed_from=lu-*.json (no job_id).
            legacy_replay_env = dict(self._envelope_dict([row]), replayed_from=unc_copy.name)
            spool.quarantine_rows(self.dest, legacy_replay_env, [row], "streaming_reject")
            self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
            (replay2,) = self._pending()
            self._age(replay2, 400)
            res = self._run(enabled=False, force=True)
            self.assertEqual(self._uncertain_files(), [])
            self.assertEqual(res.delegate, (replay2,))
            self.assertEqual(self._rows_of(replay2.name), ["a-0"])

    def test_r2_copy_path_waiting_dir_check_and_screen_claim_and_pending_dl_places(self) -> None:
        # Item #6A: _copy_path refuses a symlink dead-letter/ directory before probing it.
        if os.name == "posix":
            with self.subTest("copy_path_refuses_symlink_dead_letter"):
                self._fresh()
                outside = self.root / "outside-dl"
                outside.mkdir(mode=0o700)
                dl_link = spool.dead_letter_dir(self.dest)
                try:
                    os.symlink(outside, dl_link)
                except OSError as exc:
                    self.skipTest(f"symlinks unavailable: {exc}")
                row = _row("a-0")
                entry = {
                    "name": "a.json",
                    "rows_sha256": _rows_sha256([row]),
                    "rows": 1,
                    "row_ids": _row_ids([row]),
                }
                m = {
                    "state": "uncertain",
                    "job_id": _JOB0,
                    "job_project": _PROJECT,
                    "location": "EU",
                    "destination": _DESTINATION,
                }
                run = batch_exporter._Run(
                    [],
                    self.dest,
                    self.cfg,
                    self.client,
                    enabled=False,
                    extract_destination=drainer._extract_destination,
                    deadline=self.clock.monotonic() + 60,
                    max_retry_age_s=600,
                    stats=self.stats,
                    force=False,
                    ignore_backoff=False,
                    now=self.clock.now,
                    monotonic=self.clock.monotonic,
                    sleep=lambda _s: None,
                    new_seal_id=lambda: "0" * 32,
                )
                with self.assertRaises(spool.SpoolSecurityError):
                    run._copy_path(m, entry)

        # Item #6B: screen_envelope_for_streaming recovers leftover .load_claim-*
        # authorized replays before _screen/_places so it does NOT resurrect a
        # duplicate load-uncertain copy.
        with self.subTest("screen_for_streaming_recovers_claimed_authorized_replay"):
            self._fresh()
            row = _row("a-0")
            entry = {
                "name": "a.json",
                "rows_sha256": _rows_sha256([row]),
                "rows": 1,
                "row_ids": _row_ids([row]),
                "row_digests": _row_digests([row]),
            }
            copy_name = batch_exporter._uncertain_name(entry, _JOB0)
            spool.write_envelope_atomic(
                self.dest,
                {
                    "version": batch_exporter.COMPLETED_VERSION,
                    "batches": [
                        {
                            "job_id": _JOB0,
                            "job_project": _PROJECT,
                            "location": "EU",
                            "outcome": "uncertain",
                            "completed_at": self.clock.wall - 10,
                            "files": [entry],
                        }
                    ],
                },
                filename=batch_exporter.COMPLETED_FILENAME,
            )
            # Authorized replay is stranded in a leftover .load_claim-* file!
            auth_claim = self.dest / f"{batch_exporter.CLAIM_PREFIX}deadbeef00000001-replay-auth.json"
            spool.write_envelope_atomic(
                self.dest,
                dict(self._envelope_dict([row]), replayed_from=copy_name),
                filename=auth_claim.name,
            )
            # Another unrelated replay of row is screened via screen_envelope_for_streaming.
            other = self._envelope("replay-other.json", [row], replayed_from="dl-earlier.json")
            snap = batch_exporter.screen_envelope_for_streaming(
                other,
                self.dest,
                self.cfg,
                extract_destination=drainer._extract_destination,
                stats=self.stats,
                now=self.clock.now,
                monotonic=self.clock.monotonic,
            )
            self.assertEqual(snap.action, "skip")
            self.assertEqual(self._uncertain_files(), [])
            self.assertIn("replay-auth.json", self._pending_names())

        # Item #6C: _places inspects pending_dead_letters on authorized replays so
        # a replay carrying rows: [] + pending_dead_letters prevents resurrecting a
        # duplicate load-uncertain copy.
        with self.subTest("places_inspects_pending_dead_letters"):
            self._fresh()
            row = _row("a-0")
            entry = {
                "name": "a.json",
                "rows_sha256": _rows_sha256([row]),
                "rows": 1,
                "row_ids": _row_ids([row]),
                "row_digests": _row_digests([row]),
            }
            copy_name = batch_exporter._uncertain_name(entry, _JOB0)
            spool.write_envelope_atomic(
                self.dest,
                {
                    "version": batch_exporter.COMPLETED_VERSION,
                    "batches": [
                        {
                            "job_id": _JOB0,
                            "job_project": _PROJECT,
                            "location": "EU",
                            "outcome": "uncertain",
                            "completed_at": self.clock.wall - 10,
                            "files": [entry],
                        }
                    ],
                },
                filename=batch_exporter.COMPLETED_FILENAME,
            )
            spool.write_envelope_atomic(
                self.dest,
                dict(
                    self._envelope_dict([]),
                    replayed_from=copy_name,
                    pending_dead_letters=[{"reason": "dead_letter_write_error", "rows": [row]}],
                ),
                filename="replay-pdl.json",
            )
            other = self._envelope("replay-other.json", [row], replayed_from="dl-earlier.json")
            res = self._run(enabled=False, force=True)
            self.assertEqual(self._uncertain_files(), [])
            self.assertFalse(other.exists())
            self.assertEqual([p.name for p in res.delegate], ["replay-pdl.json"])

    # -- files that come back while their name is taken again ------------------

    def test_r3_cleanup_leftover_restore_preserves_recreated_name_and_flush_marker(self) -> None:
        # F1-PR305-R2: when cand = cleanup-<tag>-<tok>.json (cand != name) restores
        # via _give_back(claim, name) and spills to recovered-* because live C
        # recreated a.json after iteration 1 added a.json to self.gone, a.json must
        # NOT stay trapped in self.gone and .load_flush must NOT be deleted early.
        for phase, enabled in (
            ("complete", False),
            ("set_aside_replaced", False),
            ("set_aside_put_back", False),
            ("complete", True),
        ):
            with self.subTest(phase=phase, enabled=enabled):
                self._fresh()
                row_a = _row("a-0")
                row_b = (
                    _row("b-0", content=json.dumps({"p": "x" * 40_000}))
                    if enabled
                    else _row("b-0")
                )
                row_c = (
                    _row("c-0", content=json.dumps({"p": "y" * 40_000}))
                    if enabled
                    else _row("c-0")
                )
                self._envelope("a.json", [row_a])
                self.server.running_gets = 100
                if phase != "complete":
                    self.server.next_job_errors = [_ACCESS_DENIED]
                self._run(deadline_in=40)
                manifest = self._manifest()
                self.assertEqual(manifest["state"], "submitted")
                tag = batch_exporter._cleanup_tag(manifest["job_id"], "a.json")
                leftover_name = f"cleanup-{tag}-0123456789abcdef.json"
                if phase == "set_aside_put_back":
                    dl_name = batch_exporter._dead_letter_name(manifest["files"][0])
                    self._envelope(leftover_name, [row_a], replayed_from=dl_name)
                else:
                    self._envelope(leftover_name, [row_b])
                batch_exporter.request_flush(self.dest)
                flush_marker = self.dest / batch_exporter.FLUSH_MARKER_FILENAME
                self.assertTrue(flush_marker.exists())
                self.server.running_gets = 0
                if enabled:
                    self.server.reply_done = True

                real_give_back = batch_exporter._give_back
                real_move = batch_exporter._move_aside
                injected = {"given": False}

                def race_move(dest: Path, filename: str, **kwargs: Any) -> Path | None:
                    if phase == "set_aside_put_back" and filename == leftover_name:
                        dl_name = batch_exporter._dead_letter_name(manifest["files"][0])
                        dl_path = spool.dead_letter_dir(self.dest) / dl_name
                        if dl_path.exists():
                            dl_path.unlink()
                    return real_move(dest, filename, **kwargs)

                def race_give_back(claim: Path, target_name: str, **kwargs: Any) -> Path:
                    if not injected["given"] and target_name == "a.json":
                        injected["given"] = True
                        # Concurrent write C recreates a.json after iteration 1 unlinked A!
                        self._envelope("a.json", [row_c])
                    return real_give_back(claim, target_name, **kwargs)

                real_post = batch_exporter._http_post

                def slow_post(url: str, **kwargs: Any) -> Any:
                    try:
                        return real_post(url, **kwargs)
                    finally:
                        if enabled:
                            self.clock.advance(49.0)

                orig_max_bytes = self.cfg.load_job_max_bytes
                try:
                    if enabled:
                        self.cfg.load_job_max_bytes = batch_exporter.MIN_MAX_BYTES
                    with mock.patch.object(
                        batch_exporter, "_move_aside", side_effect=race_move
                    ), mock.patch.object(
                        batch_exporter, "_give_back", side_effect=race_give_back
                    ), mock.patch.object(
                        batch_exporter, "_http_post", side_effect=slow_post
                    ):
                        result = self._run(
                            enabled=enabled, deadline_in=50 if enabled else 600
                        )

                    self.assertTrue(injected["given"], injected)
                    if not enabled:
                        delegate_names = {p.name for p in result.delegate}
                        self.assertIn("a.json", delegate_names, result)
                        self.assertEqual(self._rows_of("a.json"), ["c-0"])
                        self.assertGreaterEqual(len(delegate_names), 2, result)
                        all_rows = sorted(
                            r["event_id"]
                            for p in result.delegate
                            for r in json.loads(p.read_bytes())["rows"]
                        )
                        expected_b = "a-0" if phase == "set_aside_put_back" else "b-0"
                        self.assertEqual(all_rows, sorted([expected_b, "c-0"]))
                    else:
                        # Batch 2 (capped by load_job_max_bytes=1) could load only one of
                        # {a.json, recovered-*}, so the other live file MUST still be
                        # pending and .load_flush MUST NOT have been unlinked early!
                        self.assertEqual(len(self._pending_names()), 1)
                        self.assertTrue(
                            flush_marker.exists(), "flush marker deleted with live pending"
                        )
                        self.assertTrue(result.waiting, result)
                        # Next pass drains the remaining live file and clears .load_flush.
                        self.assertEqual(self._run(enabled=True), _DONE)
                        self.assertFalse(flush_marker.exists())
                        self._assert_loaded_once(["a-0", "b-0", "c-0"])
                finally:
                    self.cfg.load_job_max_bytes = orig_max_bytes

    def test_r3_screen_rewrite_pending_link_unsupported_preserves_recreated_file(self) -> None:
        # F2-PR305-R2: when _screen -> _rewrite_pending spills to recovered-* under
        # _LINK_UNSUPPORTED_ERRNOS, a concurrently recreated live path must NOT be
        # added to self.gone (nor clear .load_flush), whereas when path was NOT
        # recreated on disk, path.name IS marked gone and .load_flush IS cleared.
        if os.name != "posix":
            self.skipTest("hard-link fallback test requires POSIX")
        for recreate_live in (True, False):
            with self.subTest(recreate_live=recreate_live):
                self._fresh()
                row_loaded = _row("a-0")
                row_keep = _row("b-0")
                row_live = _row("c-0")
                # First load a-0 so _screen has to rewrite a.json ([a-0, b-0] -> [b-0]).
                self._envelope("seed.json", [row_loaded])
                self.server.reply_done = True
                self.assertEqual(self._run(force=True), _DONE)

                self._envelope("a.json", [row_loaded, row_keep])
                batch_exporter.request_flush(self.dest)
                flush_marker = self.dest / batch_exporter.FLUSH_MARKER_FILENAME
                self.assertTrue(flush_marker.exists())

                real_move = batch_exporter._move_aside
                injected = {"recreated": False}

                def race_move(dest: Path, filename: str, **kwargs: Any) -> Path | None:
                    claim = real_move(dest, filename, **kwargs)
                    if recreate_live and not injected["recreated"] and filename == "a.json":
                        injected["recreated"] = True
                        # Concurrent hook recreates a.json with live C before _give_back!
                        self._envelope("a.json", [row_live])
                    return claim

                with mock.patch.object(
                    os, "link", side_effect=PermissionError(errno.EPERM, "no hard links")
                ), mock.patch.object(batch_exporter, "_move_aside", side_effect=race_move):
                    res = self._run(enabled=False, force=True)

                self.assertEqual(len(res.delegate), 1, res)
                self.assertEqual(self._rows_of(res.delegate[0].name), ["b-0"])
                if recreate_live:
                    self.assertTrue(injected["recreated"])
                    self.assertTrue(
                        flush_marker.exists(),
                        "flush marker deleted while concurrently recreated a.json is live",
                    )
                    self.assertTrue(res.waiting, res)
                    # Removing delegated recovered-* and running again must delegate live C!
                    res.delegate[0].unlink()
                    res2 = self._run(enabled=False, force=True)
                    self.assertEqual([p.name for p in res2.delegate], ["a.json"])
                    self.assertEqual(self._rows_of("a.json"), ["c-0"])
                    self.assertFalse(flush_marker.exists())
                else:
                    # No recreated a.json on disk: path.name was marked gone and flush cleared.
                    self.assertFalse((self.dest / "a.json").exists())
                    self.assertFalse(flush_marker.exists())


class ChangedContentTest(_ExporterTestBase):
    """One event in more than one version, and a rewrite that is stopped or overtaken.

    A row is dropped only when this very content was loaded, or waits somewhere else.
    """

    @staticmethod
    def _version(text: str, event_id: str = "step-7") -> dict[str, Any]:
        """One version of an event: the id stays, the content changes."""
        return _row(event_id, content=json.dumps({"text": text}))

    @staticmethod
    def _text(row: dict[str, Any]) -> str:
        content = row["content"]
        return (json.loads(content) if isinstance(content, str) else content)["text"]

    def _in_table(self) -> list[str]:
        with self.server.lock:
            return sorted(self._text(row) for row in self.server.table)

    def _texts(self, *paths: Path) -> list[str]:
        """The text of each row in these envelopes."""
        return sorted(
            self._text(row) for path in paths for row in json.loads(path.read_bytes())["rows"]
        )

    def _refused(self, *rows: dict[str, Any], envelope: Any = None) -> Path:
        """insertAll refuses rows of ``envelope``: the dead-letter file they go to."""
        envelope = self._envelope_dict([]) if envelope is None else envelope
        return spool.quarantine_rows(self.dest, envelope, list(rows), "rejected")

    def _replayed(self) -> list[Path]:
        """Replay each dead-letter file: the new pending files, old enough to be due."""
        before = set(self._pending_names())
        spool.replay_dead_letters(self.dest)
        return [self._age(path, 400) for path in self._pending() if path.name not in before]

    def _released(self) -> list[Path]:
        """Someone checked the job, and replays each copy in ``load-uncertain/``."""
        folder = spool.dead_letter_dir(self.dest)
        spool.ensure_secure_dir(folder, root_boundary=self.dest)
        for copy in self._uncertain_files():
            os.replace(copy, folder / copy.name)
        return self._replayed()

    def _end_uncertain(self, path: Path) -> None:
        """Send one file in a job that loads nothing and that nobody can follow."""
        denied = ("status", 403, _error(403, "Access Denied: Job", "accessDenied"))
        self.server.faults["upload"].append(_UNAVAILABLE)
        self.server.faults["job"].extend([denied] * 40)
        for _ in range(4):
            self._run(max_retry_age_s=1500, pending=[path], force=True)
            self.clock.advance(700)
        self.assertIsNone(self._manifest())
        self.assertFalse(path.exists())
        self.server.faults.clear()
        self.server.reply_done = True

    @staticmethod
    def _entry(
        *rows: dict[str, Any], name: str = "a.json", legacy: bool = False, **more: Any
    ) -> dict[str, Any]:
        """What the record lists for a file; ``legacy``: without the digest of each row."""
        listed = list(rows)
        entry = {
            "name": name, "rows_sha256": _rows_sha256(listed), "rows": len(listed),
            "row_ids": _row_ids(listed), **more,
        }
        if not legacy:
            entry["row_digests"] = _row_digests(listed)
        return entry

    def _write_record(self, *batches: tuple[str, dict[str, Any]]) -> None:
        """The record of ended batches, oldest first: the outcome and the file of each."""
        listed = [
            {
                "job_id": _seal_job(n), "outcome": outcome, "job_project": _PROJECT,
                "location": "EU", "completed_at": self.clock.wall - 100 + n, "files": [entry],
            }
            for n, (outcome, entry) in enumerate(batches, 1)
        ]
        spool.write_envelope_atomic(
            self.dest, {"version": 2, "batches": listed}, filename=_COMPLETED
        )

    def _put_copy(self, entry: dict[str, Any], *rows: dict[str, Any], n: int = 1) -> Path:
        """The copy in ``load-uncertain/`` of a file that the nth batch lists."""
        folder = batch_exporter.uncertain_dir(self.dest)
        spool.ensure_secure_dir(folder, root_boundary=self.dest)
        name = batch_exporter._uncertain_name(entry, _seal_job(n))
        envelope = dict(self._envelope_dict(list(rows)), job_id=_seal_job(n), quarantined_at=1.0)
        return spool.write_envelope_atomic(folder, envelope, filename=name)

    def _screen(self, path: Path, how: str) -> None:
        """Screen a pending file, by a call or right before it is streamed."""
        if how == "streaming":
            self.stats = drainer._new_drain_stats(self.dest)
            batch_exporter.screen_envelope_for_streaming(
                path, self.dest, self.cfg, extract_destination=_extract, stats=self.stats,
                now=self.clock.now, monotonic=self.clock.monotonic,
            )
        else:
            self._run(enabled=how == "load jobs on", force=True)

    # -- a version that is not the one the uncertain job was sent ----------------

    def test_a_corrected_replay_stays_recoverable_while_the_first_is_uncertain(self) -> None:
        # Two snapshots of one numbered transcript step were refused by insertAll, and
        # both were replayed. The job of the first could not be followed.
        for how in ("load jobs on", "load jobs off", "streaming"):
            with self.subTest(how):
                self._fresh()
                self._refused(self._version("first"))
                (first,) = self._replayed()
                self._refused(self._version("corrected"))
                (second,) = self._replayed()
                self._end_uncertain(first)
                self.assertEqual(self._texts(*self._uncertain_files()), ["first"])
                self.assertEqual(self._texts(second), ["corrected"])
                self._screen(second, how)
                # It was in no job: it waits beside the first, and is not taken for it.
                self.assertEqual(self._texts(*self._uncertain_files()), ["corrected", "first"])
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(self.stats.get("rows_uncertain"), 1)
                self.assertEqual(self.stats.get("rows_already_handled", 0), 0)
                # The same version once more is there already.
                self._envelope("again.json", [self._version("corrected")], replayed_from="dl-1.json")
                self._screen(self.dest / "again.json", how)
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(self._texts(*self._uncertain_files()), ["corrected", "first"])
                # The job had loaded nothing. Both versions are replayed, and sent once.
                self.assertEqual(len(self._released()), 2)
                self._until_quiet(force=True)
                self.assertEqual(self._in_table(), ["corrected", "first"])
                self.assertEqual((self._uncertain_files(), self._pending_names()), ([], []))

    def test_a_corrected_replay_is_sent_once_the_first_was_dealt_with(self) -> None:
        for removed in (True, False):
            with self.subTest(removed=removed):
                self._fresh()
                self._refused(self._version("first"))
                (first,) = self._replayed()
                self._end_uncertain(first)
                if removed:  # the job had loaded the row, and the copy can go
                    for copy in self._uncertain_files():
                        os.unlink(copy)
                else:
                    self.assertEqual(len(self._released()), 1)
                    self._until_quiet(force=True)
                self._refused(self._version("corrected"))
                self._replayed()
                self._until_quiet(force=True)
                self.assertEqual(
                    self._in_table(), ["corrected"] if removed else ["corrected", "first"]
                )
                self.assertEqual(self._uncertain_files(), [])

    def test_a_replay_of_an_older_record_entry_keeps_its_content_too(self) -> None:
        # The record of an earlier version has no digest of a row: the copy tells.
        entry = self._entry(self._version("first"), legacy=True)
        self._write_record(("uncertain", entry))
        self._put_copy(entry, self._version("first"))
        self._envelope("replay-1.json", [self._version("corrected")], replayed_from="dl-1.json")
        self._envelope("replay-2.json", [self._version("first")], replayed_from="dl-2.json")
        self._run(enabled=False)
        self.assertEqual(self._texts(*self._uncertain_files()), ["corrected", "first"])
        self.assertEqual(self._pending_names(), [])

    def test_two_versions_of_a_row_in_no_copy_are_both_kept(self) -> None:
        # The sealed file was gone when its batch ended uncertain: its row is in no copy.
        cases = {
            "the sealed one last": ["corrected", "first"],
            "the sealed one first": ["first", "corrected"],
            "neither is the sealed one": ["corrected", "again"],
        }
        for name, texts in cases.items():
            for together, enabled in ((True, True), (True, False), (False, True), (False, False)):
                with self.subTest(name, together=together, enabled=enabled):
                    self._fresh()
                    entry = self._entry(self._version("first"), copied="")
                    self._write_record(("uncertain", entry))
                    rows = [self._version(text) for text in texts]
                    for n, part in enumerate([rows] if together else [[row] for row in rows]):
                        self._envelope(f"x-{n}.json", part)
                        if not together:
                            self._run(enabled=enabled, force=True)
                    self._run(enabled=enabled, force=True)
                    self.assertEqual(self._texts(*self._uncertain_files()), sorted(texts))
                    self.assertEqual(self._pending_names(), [])
                    self.assertEqual(len(self._released()), 2)
                    self._until_quiet(force=True)
                    self.assertEqual(self._in_table(), sorted(texts))

    def test_a_file_with_the_sealed_row_and_another_version_loses_neither(self) -> None:
        # One load job would take the first row of an event in a file. Neither of these
        # goes into one: the order in the file must not decide what is kept.
        for texts in (["first", "corrected"], ["corrected", "first"]):
            for how in ("load jobs on", "load jobs off", "streaming"):
                with self.subTest(texts=texts, how=how):
                    self._fresh()
                    entry = self._entry(self._version("first"), copied="")
                    self._write_record(("uncertain", entry))
                    path = self._envelope("x.json", [self._version(text) for text in texts])
                    self._screen(path, how)
                    self.assertEqual(self._pending_names(), [])
                    self.assertEqual(self.stats.get("rows_uncertain"), 2)
                    self.assertEqual(self.stats.get("rows_already_handled", 0), 0)
                    # The sealed row has the place in the copy, whichever came first.
                    copies = {path.name: self._texts(path) for path in self._uncertain_files()}
                    self.assertEqual(
                        copies.pop(batch_exporter._uncertain_name(entry, _seal_job(1))), ["first"]
                    )
                    self.assertEqual(list(copies.values()), [["corrected"]])
                    # Someone releases both, and each is sent once.
                    self.assertEqual(len(self._released()), 2)
                    self._until_quiet(force=True)
                    self.assertEqual(self._in_table(), ["corrected", "first"])

    def test_a_row_of_another_file_leaves_the_place_to_the_outbox_batch(self) -> None:
        # A row with content_parts has no digest to compare. The hook writes the rows of
        # this batch again in files of the same batch, and other.json is none of them.
        name = "20261230T050000Z-abc123-b00{}-{}.json"
        first = self._version("first")
        other = {key: value for key, value in first.items() if key != "content"}
        other["content_parts"] = [{"text": "other"}]
        denied = ("status", 403, _error(403, "Access Denied: Job", "accessDenied"))
        for when in ("after the batch ended", "while its job is on the way"):
            for enabled in (True, False):
                with self.subTest(when, enabled=enabled):
                    self._fresh()
                    sealed = name.format(0, "0" * 16)
                    if when == "after the batch ended":
                        entry = self._entry(first, name=sealed, copied="")
                        self._write_record(("uncertain", entry))
                        self._envelope("other.json", [other])
                    else:
                        source = self._envelope(sealed, [first])
                        self.server.faults["upload"].append(_UNAVAILABLE)
                        self.server.faults["job"].extend([denied] * 40)
                        self._run(max_retry_age_s=1500, force=True)
                        self.assertIsNotNone(self._manifest())
                        os.unlink(source)
                        self._envelope("other.json", [other])
                        for _ in range(4):
                            self.clock.advance(700)
                            self._run(max_retry_age_s=1500, force=True)
                        self.server.faults.clear()
                    self._run(enabled=enabled, force=True)
                    self.assertIsNone(self._manifest())
                    self.assertEqual(self._pending_names(), [])
                    self.assertEqual([copy["rows"] for copy in self._uncertain()], [[other]])
                    # The outbox is recovered: the row of the batch still has its place.
                    self._envelope(name.format(1, "1" * 16), [first])
                    self._run(enabled=enabled, force=True)
                    self.assertEqual(self._pending_names(), [])
                    ((job_id, _, _),) = self._record_jobs()
                    (entry,) = self._record()["batches"][0]["files"]
                    self.assertNotIn("copied", entry)
                    copies = {path.name: path for path in self._uncertain_files()}
                    kept = copies.pop(batch_exporter._uncertain_name(entry, job_id))
                    self.assertEqual(self._texts(kept), ["first"])
                    (parked,) = copies.values()
                    self.assertEqual(json.loads(parked.read_bytes())["rows"], [other])

    def test_a_call_stopped_after_that_version_was_set_aside_keeps_it_once(self) -> None:
        entry = self._entry(self._version("first"))
        for name in ("_write_uncertain", "_move_aside", "_unlink"):
            for when in ("before", "after"):
                with self.subTest(name, when=when):
                    self._fresh()
                    self._write_record(("uncertain", entry))
                    self._put_copy(entry, self._version("first"))
                    self._envelope("x.json", [self._version("corrected")], replayed_from="dl-1")
                    tap = _IoTap(self)
                    tap.arm(name, 1, when)
                    with self.assertRaises(_Crash):
                        self._run(enabled=False)
                    tap.count_only()
                    self._run(enabled=False)
                    self.assertEqual(
                        self._texts(*self._uncertain_files()), ["corrected", "first"]
                    )
                    self.assertEqual(self._pending_names(), [])

    # -- a changed row that is no replay -------------------------------------------

    def test_an_import_with_new_content_is_sent_after_its_batch_failed(self) -> None:
        for pruned in (False, True):
            with self.subTest(pruned=pruned):
                self._fresh()
                self._envelope("a.json", [self._version("provisional")])
                self.server.next_job_errors = [_ACCESS_DENIED]
                self.server.reply_done = True
                self.assertEqual(self._run(force=True), _DONE)
                (copy,) = (self.dest / spool.DEAD_LETTER_DIRNAME).iterdir()
                if pruned:
                    os.unlink(copy)
                self._envelope("1735536000000000000-9-ab12cd34.json", [self._version("backfill")])
                # The row that failed, written again, still waits for its replay.
                self._envelope("b.json", [self._version("provisional")])
                self.assertEqual(self._run(force=True), _DONE)
                self.assertEqual(self._in_table(), ["backfill"])
                self.assertEqual(self._handled(), (1, 1))

    def test_an_import_with_new_content_is_kept_after_its_batch_ended_uncertain(self) -> None:
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                self._fresh()
                self._end_uncertain(self._envelope("a.json", [self._version("provisional")]))
                self._envelope("1735536000000000000-9-ab12cd34.json", [self._version("backfill")])
                self._envelope("b.json", [self._version("provisional")])
                self.assertEqual(self._run(enabled=enabled, force=True), _DONE)
                self.assertEqual(
                    self._texts(*self._uncertain_files()), ["backfill", "provisional"]
                )
                self.assertEqual((self._pending_names(), self._in_table()), ([], []))

    def test_a_row_of_the_same_outbox_batch_waits_with_it_in_any_form(self) -> None:
        name = "20261230T050000Z-abc123-b00{}-{}.json"
        full = _row(
            "step-7",
            content=json.dumps({"text": "full"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        redacted = _row(
            "step-7",
            content=None,
            attributes=json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
        )
        for outcome in ("dead_letter", "uncertain"):
            with self.subTest(outcome):
                self._fresh()
                entry = self._entry(full, name=name.format(0, "0" * 16))
                self._write_record((outcome, entry))
                copies = []
                if outcome == "uncertain":
                    copies = [self._put_copy(entry, full)]
                self._envelope(name.format(1, "1" * 16), [redacted])
                self.assertEqual(self._run(enabled=False), _DONE)
                self.assertEqual(self._handled(), (1, 1))
                self.assertEqual(self._uncertain_files(), copies)

    # -- what the record still protects when batches disagree ----------------------

    def test_a_later_batch_ends_the_wait_of_its_own_content_only(self) -> None:
        one, two = self._version("one"), self._version("two")
        cases = {
            "loaded after uncertain": [("uncertain", two, False), ("loaded", one, False)],
            "uncertain, listed by ids alone, before loaded": [
                ("uncertain", two, True), ("loaded", one, False),
            ],
            "uncertain, listed by ids alone, after loaded": [
                ("loaded", one, False), ("uncertain", two, True),
            ],
            "loaded content that failed once more": [
                ("loaded", one, False), ("uncertain", two, False), ("dead_letter", one, False),
            ],
            "other content that failed": [("uncertain", two, False), ("dead_letter", one, False)],
        }
        for name, batches in cases.items():
            for copied in (True, False):
                with self.subTest(name, copied=copied):
                    self._fresh()
                    listed = []
                    for n, (outcome, row, legacy) in enumerate(batches, 1):
                        more = {} if copied or outcome != "uncertain" else {"copied": ""}
                        entry = self._entry(row, name=f"f{n}.json", legacy=legacy, **more)
                        listed.append((outcome, entry))
                        if copied and outcome == "uncertain":
                            self._put_copy(entry, two, n=n)
                    self._write_record(*listed)
                    self._envelope("two-retry.json", [two])
                    # The job of "two" may have loaded it: it is not sent again.
                    self.assertEqual(self._run(enabled=False), _DONE)
                    self.assertEqual(self._pending_names(), [])
                    self.assertEqual(self.stats.get("rows_already_loaded", 0), 0)
                    self.assertEqual(self._texts(*self._uncertain_files()), ["two"])

    def test_a_failed_row_waits_for_its_replay_after_another_version_was_loaded(self) -> None:
        one, two = self._version("one"), self._version("two")
        self._write_record(
            ("dead_letter", self._entry(two, name="f1.json")),
            ("loaded", self._entry(one, name="f2.json")),
        )
        self._envelope("two-retry.json", [two])
        self.assertEqual(self._run(enabled=False), _DONE)
        self.assertEqual((self._handled(), self._pending_names()), ((1, 1), []))
        replay = self._envelope("replay-1.json", [two], replayed_from="dl-1.json")
        self.assertEqual(self._run(enabled=False).delegate, (replay,))

    # -- a released row that insertAll refused --------------------------------------

    def test_a_released_row_in_dead_letter_is_not_set_aside_a_second_time(self) -> None:
        for how in ("load jobs on", "load jobs off", "streaming"):
            with self.subTest(how):
                self._fresh()
                row = self._version("first")
                self._end_uncertain(self._envelope("a.json", [row]))
                (released,) = self._released()
                # insertAll refuses the released row: it waits in a file of a new name.
                self._refused(row, envelope=spool.read_envelope(released))
                os.unlink(released)
                other = self._envelope("replay-other.json", [row], replayed_from="dl-old.json")
                self._screen(other, how)
                self.assertFalse(other.exists())
                self.assertEqual(self._uncertain_files(), [])
                self.assertEqual(len(self._replayed()), 1)
                self._until_quiet(force=True)
                self.assertEqual(self._in_table(), ["first"])

    def test_a_refused_row_of_other_content_or_another_job_is_no_place_for_it(self) -> None:
        row = self._version("first")
        origins = {
            "other content": (self._version("other"), [_JOB0]),
            "another job": (row, [_JOB1]),
        }
        for name, (refused, jobs) in origins.items():
            with self.subTest(name):
                self._fresh()
                self._write_record(("uncertain", self._entry(row)))
                self._refused(
                    refused, envelope=dict(self._envelope_dict([]), replayed_job_ids=jobs)
                )
                self._envelope("replay-other.json", [row], replayed_from="dl-old.json")
                self._run(enabled=False)
                self.assertEqual(self._texts(*self._uncertain_files()), ["first"])
                self.assertEqual(self._pending_names(), [])

    # -- a rewrite that is stopped or overtaken ----------------------------------------

    def _to_rewrite(self) -> Path:
        """A file with a loaded row, which the next call takes out, and one to send."""
        self._write_record(("loaded", self._entry(_row("a-0"), name="seed.json")))
        return self._envelope("a.json", [_row("a-0"), _row("n-0")])

    def _delegated_ids(self) -> list[str]:
        """The rows two calls leave to insertAll, as the caller reads them after each."""
        for _ in range(3):
            result = self._run(enabled=False)
            self.clock.advance(700)
        self.assertEqual({path.name for path in result.delegate}, set(self._pending_names()))
        return sorted(name for path in result.delegate for name in self._rows_of(path.name))

    def test_a_stopped_rewrite_leaves_one_file_with_the_remaining_rows(self) -> None:
        real = {name: getattr(os, name) for name in ("link", "unlink", "replace", "rename")}
        unsupported = OSError(errno.EPERM, "no hard links")
        for links in (True, False) if os.name == "posix" else (True,):
            for error in (None, errno.EACCES):
                for at in range(1, 9):
                    with self.subTest(links=links, error=error, at=at):
                        self._fresh()
                        self._to_rewrite()
                        steps: list[str] = []

                        def step(name: str) -> Any:
                            def call(*args: Any, **kwargs: Any) -> Any:
                                if name == "link" and not links:
                                    raise unsupported
                                steps.append(name)
                                if len(steps) == at:
                                    raise _Crash(name) if error is None else OSError(error, name)
                                return real[name](*args, **kwargs)

                            return call

                        # The process dies, or the system refuses, at the nth change of
                        # a name in the directory.
                        with contextlib.ExitStack() as stack:
                            for name in real:
                                stack.enter_context(mock.patch.object(os, name, step(name)))
                            try:
                                self._run(enabled=False)
                            except _Crash:
                                pass
                        self.assertEqual(self._delegated_ids(), ["n-0"])

    def test_a_rewrite_the_outbox_overtakes_leaves_each_row_once(self) -> None:
        both, more = [_row("a-0"), _row("n-0")], [_row("a-0"), _row("n-0"), _row("n-1")]
        real_move, real_link = batch_exporter._move_aside, os.link
        for when in ("after the claim", "before the link"):
            for rows in (both, more, [_row("n-1")]):
                with self.subTest(when, rows=[row["event_id"] for row in rows]):
                    self._fresh()
                    self._to_rewrite()
                    raced: list[int] = []

                    def recover() -> None:
                        if not raced:
                            raced.append(1)
                            self._envelope("a.json", rows)

                    def move(*args: Any, **kwargs: Any) -> Any:
                        claim = real_move(*args, **kwargs)
                        if when == "after the claim":
                            recover()
                        return claim

                    def link(*args: Any, **kwargs: Any) -> None:
                        if when == "before the link":
                            recover()
                        real_link(*args, **kwargs)

                    with mock.patch.object(batch_exporter, "_move_aside", move), \
                            mock.patch.object(os, "link", link):
                        self._run(enabled=False)
                    self.assertEqual(raced, [1])
                    self.assertEqual(
                        self._delegated_ids(),
                        sorted({"n-0"} | {row["event_id"] for row in rows} - {"a-0"}),
                    )

    def test_a_leftover_claim_gives_back_only_what_its_name_does_not_hold(self) -> None:
        first, second = self._version("first"), self._version("second")
        waiting = [{"reason": "write_error", "rows": [_row("p-0")]}]
        cases: dict[str, tuple[Any, Any, dict[str, Any], dict[str, Any], int]] = {
            "all rows": ([first], [first, second], {}, {}, 1),
            "one more": ([first, _row("n-0")], [first], {}, {}, 2),
            "other content": ([second], [first], {}, {}, 2),
            "a replay": ([first], [first], {"replayed_from": "dl-1.json"}, {}, 2),
            "rows for dead-letter": ([first], [first], {"pending_dead_letters": waiting}, {}, 2),
            "a dry run": ([first], [first], {"dry_run": True}, {"dry_run": True}, 2),
        }
        for name, (claimed, live, claimed_extra, live_extra, files) in cases.items():
            with self.subTest(name):
                self._fresh()
                path = self._envelope("a.json", live, **live_extra)
                before = path.read_bytes()
                claim = self.dest / f"{batch_exporter.CLAIM_PREFIX}{'0' * 16}-a.json"
                envelope = self._envelope_dict(claimed, attempts=3, **claimed_extra)
                claim.write_bytes(json.dumps(envelope).encode("ascii"))
                restored = batch_exporter._give_back(claim, "a.json")
                self.assertFalse(os.path.lexists(claim))
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual(len(self._pending_names()), files)
                if files == 1:
                    self.assertEqual(restored, path)
                    continue
                back = json.loads(restored.read_bytes())
                left = [row for row in claimed if row not in live]
                same_kind = name in ("one more", "other content", "rows for dead-letter")
                self.assertEqual(back, dict(envelope, rows=left if same_kind else claimed))

    # -- a name with an endless number ----------------------------------------------

    def test_a_copy_name_with_too_many_digits_is_no_copy_and_stops_no_call(self) -> None:
        entry = self._entry(self._version("first"))
        base = batch_exporter._uncertain_name(entry, _JOB0)
        stem = base[: -len(".json")]
        for suffix, named in (
            ("1", True), ("12", True), ("01", True), ("0", False), ("00", False), ("", False),
            ("\u0661", False), ("-1", False), ("1" * 4301, False), ("0" * 5000, False),
        ):
            with self.subTest(suffix=suffix[:4], digits=len(suffix)):
                self.assertIs(
                    batch_exporter._is_numbered_copy_name(f"{stem}-{suffix}.json", base), named
                )
        endless = f"{stem}-{'1' * 4301}.json"
        for origin in ({"replayed_from": endless}, {
            "replayed_from": "dl-1.json", "replayed_origins": [endless]
        }):
            for enabled in (True, False):
                with self.subTest(origin=sorted(origin), enabled=enabled):
                    self._fresh()
                    self._write_record(("uncertain", entry))
                    self._put_copy(entry, self._version("first"))
                    self._envelope("replay-1.json", [self._version("first")], **origin)
                    self.assertEqual(self._run(enabled=enabled, force=True), _DONE)
                    self.assertEqual(self._pending_names(), [])
                    self.assertEqual(self._texts(*self._uncertain_files()), ["first"])

    def test_legacy_outbox_uncertain_entry_survives_unrelated_loaded_batch(self) -> None:
        outbox_prefix = "20261230T050000Z-leg123"
        sealed_name = f"{outbox_prefix}-b000-{'0' * 16}.json"
        recovery_name = f"{outbox_prefix}-b001-{'1' * 16}.json"
        v1 = self._version("legacy-v1")
        v2 = self._version("unrelated-v2")
        for copied in (True, False):
            with self.subTest(copied=copied):
                self._fresh()
                more = {} if copied else {"copied": ""}
                legacy_entry = self._entry(v1, name=sealed_name, legacy=True, **more)
                loaded_entry = self._entry(v2, name="other-origin.json", legacy=False)
                self._write_record(("uncertain", legacy_entry), ("loaded", loaded_entry))
                if copied:
                    self._put_copy(legacy_entry, v1, n=1)
                self._envelope(recovery_name, [v1])
                self.assertEqual(self._run(enabled=False), _DONE)
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(self.stats.get("rows_already_loaded", 0), 0)
                self.assertEqual(self._texts(*self._uncertain_files()), ["legacy-v1"])

    def test_legacy_outbox_dead_letter_not_contaminated_by_unrelated_v3_load(self) -> None:
        outbox_prefix = "20261230T060000Z-dl123"
        dl_name = f"{outbox_prefix}-b000-{'0' * 16}.json"
        chunk2_name = f"{outbox_prefix}-b001-{'1' * 16}.json"
        chunk3_name = f"{outbox_prefix}-b002-{'2' * 16}.json"
        v1 = self._version("unrelated-v1")
        v2 = self._version("failed-v2")
        v2_repub = self._version("failed-v2-meta")
        for pending_name, loaded_name, pending_rows in (
            (chunk2_name, "other-origin.json", [v2]),
            (dl_name, "other-origin.json", [v2_repub]),
            (chunk3_name, chunk2_name, [v2]),
        ):
            with self.subTest(pending_name=pending_name, loaded_name=loaded_name):
                self._fresh()
                legacy_dl = self._entry(v2, name=dl_name, legacy=True)
                loaded_other = self._entry(v1, name=loaded_name, legacy=False)
                self._write_record(("dead_letter", legacy_dl), ("loaded", loaded_other))
                pending = self._envelope(pending_name, pending_rows)
                res = self._run(enabled=False)
                self.assertTrue((self.dest / batch_exporter.COMPLETED_FILENAME).exists())
                self.assertEqual(res.delegate, (pending,))
                self.assertEqual(res.rows_already_loaded, 0)
                self.assertEqual(self.stats.get("rows_already_loaded", 0), 0)
                self.assertTrue(pending.exists())

    def test_multichunk_outbox_loaded_chunk_does_not_wipe_uncertain_chunk_with_distinct_digest(
        self,
    ) -> None:
        outbox_prefix = "20261230T061000Z-mc123"
        b0_name = f"{outbox_prefix}-b000-{'0' * 16}.json"
        b1_name = f"{outbox_prefix}-b001-{'1' * 16}.json"
        v1 = self._version("chunk-v1")
        v2 = self._version("chunk-v2")

        with self.subTest(case="reimport_v2_blocked_while_uncertain_copy_held"):
            self._fresh()
            unc_b0 = self._entry(v2, name=b0_name, legacy=False)
            loaded_b1 = self._entry(v1, name=b1_name, legacy=False)
            self._write_record(("uncertain", unc_b0), ("loaded", loaded_b1))
            self._put_copy(unc_b0, v2, n=1)
            self._envelope("reimport-v2.json", [v2])
            res = self._run(enabled=False)
            self.assertEqual(res.delegate, ())
            self.assertEqual(res.rows_already_loaded, 0)
            self.assertEqual(self._pending_names(), [])
            self.assertEqual(self._texts(*self._uncertain_files()), ["chunk-v2"])

        with self.subTest(case="late_republished_b000_saved_not_deleted"):
            self._fresh()
            unc_b0 = self._entry(v2, name=b0_name, legacy=False, copied="")
            loaded_b1 = self._entry(v1, name=b1_name, legacy=False)
            self._write_record(("uncertain", unc_b0), ("loaded", loaded_b1))
            self._envelope(b0_name, [v2])
            res = self._run(enabled=False)
            self.assertEqual(res.delegate, ())
            self.assertEqual(res.rows_already_loaded, 0)
            self.assertEqual(self._pending_names(), [])
            self.assertEqual(self._texts(*self._uncertain_files()), ["chunk-v2"])

    def test_older_uncertain_copy_still_holds_new_version_after_newer_uncertain_resolved(
        self,
    ) -> None:
        v1, v2, v3, v4 = (
            self._version("v1"),
            self._version("v2"),
            self._version("v3"),
            self._version("v4"),
        )
        for older_mode in ("held_copy", "late_uncopied"):
            with self.subTest(older_mode=older_mode):
                self._fresh()
                older_entry = self._entry(
                    v1,
                    name="older.json",
                    **({"copied": ""} if older_mode == "late_uncopied" else {}),
                )
                newer_entry = self._entry(v2, name="newer.json")
                self._write_record(("uncertain", older_entry), ("uncertain", newer_entry))
                older_copy = (
                    self._put_copy(older_entry, v1, n=1) if older_mode == "held_copy" else None
                )
                # Newer uncertain batch has already been resolved (no copy on disk),
                # while older uncertain batch still holds an unchecked copy / late row.
                self._envelope("new-v3.json", [v3])
                self.assertEqual(self._run(enabled=False), _DONE)
                self.assertEqual(self._pending_names(), [])
                expected = ["v1", "v3"] if older_mode == "held_copy" else ["v3"]
                self.assertEqual(self._texts(*self._uncertain_files()), expected)
                # Repeating v3 while parked does not create a duplicate or release it.
                self._envelope("new-v3-again.json", [v3])
                self.assertEqual(self._run(enabled=False), _DONE)
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(self._texts(*self._uncertain_files()), expected)
                if older_copy is not None:
                    # Once every unchecked copy for the older job is cleared, a new version sends.
                    for p in self._uncertain_files():
                        os.unlink(p)
                    v4_path = self._envelope("new-v4.json", [v4])
                    self.assertEqual(self._run(enabled=False).delegate, (v4_path,))

    def test_replay_dead_letter_does_not_bypass_active_uncertain_hold(self) -> None:
        v1 = self._version("v1")
        v2 = self._version("v2")
        for case, unc_row, dl_row, expected in (
            ("same_content_already_held", v1, v1, ["v1"]),
            ("distinct_content_parked_not_delegated", v2, v1, ["v1", "v2"]),
        ):
            with self.subTest(case=case):
                self._fresh()
                unc_entry = self._entry(unc_row, name="unc.json")
                dl_entry = self._entry(dl_row, name="dl-src.json")
                self._write_record(("uncertain", unc_entry), ("dead_letter", dl_entry))
                self._put_copy(unc_entry, unc_row, n=1)
                spool.quarantine_rows(self.dest, self._envelope_dict([dl_row]), [dl_row], "rejected")
                self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
                res = self._run(enabled=False)
                self.assertEqual(res.delegate, ())
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(sorted(self._texts(*self._uncertain_files())), expected)

    def test_authorizing_one_uncertain_job_does_not_bypass_another_unchecked_uncertain_job(
        self,
    ) -> None:
        v1 = self._version("v1")
        v2 = self._version("v2")
        for case, u0_row, u1_row, expected in (
            ("distinct_versions", v1, v2, ["v1", "v2"]),
            ("same_version", v1, v1, ["v1"]),
        ):
            with self.subTest(case=case):
                self._fresh()
                u0 = self._entry(u0_row, name="u0.json")
                u1 = self._entry(u1_row, name="u1.json")
                self._write_record(("uncertain", u0), ("uncertain", u1))
                self._put_copy(u0, u0_row, n=1)
                lu1 = self._put_copy(u1, u1_row, n=2)
                dl_dir = spool.dead_letter_dir(self.dest)
                spool.ensure_secure_dir(dl_dir, root_boundary=self.dest)
                os.replace(lu1, dl_dir / lu1.name)
                self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
                res = self._run(enabled=False)
                self.assertEqual(res.delegate, ())
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(sorted(self._texts(*self._uncertain_files())), expected)

        with self.subTest(case="both_checked_replayed_together_no_deadlock"):
            self._fresh()
            u0 = self._entry(v1, name="u0.json")
            u1 = self._entry(v2, name="u1.json")
            self._write_record(("uncertain", u0), ("uncertain", u1))
            lu0 = self._put_copy(u0, v1, n=1)
            lu1 = self._put_copy(u1, v2, n=2)
            dl_dir = spool.dead_letter_dir(self.dest)
            spool.ensure_secure_dir(dl_dir, root_boundary=self.dest)
            os.replace(lu0, dl_dir / lu0.name)
            os.replace(lu1, dl_dir / lu1.name)
            self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 2)
            res = self._run(enabled=False)
            self.assertEqual(len(res.delegate), 2)
            self.assertEqual(self._uncertain_files(), [])

    def test_dead_letter_envelope_preserves_replay_provenance(self) -> None:
        self._fresh()
        row = self._version("v1")
        src_env = dict(
            self._envelope_dict([row]),
            replayed_from="lu-copy.json",
            replayed_origins=["lu-older.json"],
            replayed_job_ids=[_JOB0],
        )
        dl_env = batch_exporter._dead_letter_envelope(src_env, [row], "permanent", self.clock.wall)
        self.assertEqual(dl_env.get("replayed_origins"), ["lu-older.json", "lu-copy.json"])
        self.assertEqual(dl_env.get("replayed_job_ids"), [_JOB0])

        # End-to-end: replaying an uncertain copy that fails into dead-letter keeps provenance,
        # so replaying the resulting dead-letter still authorizes the original uncertain job.
        self._fresh()
        u0 = self._entry(row, name="u0.json")
        self._write_record(("uncertain", u0))
        lu0 = self._put_copy(u0, row, n=1)
        dl_dir = spool.dead_letter_dir(self.dest)
        spool.ensure_secure_dir(dl_dir, root_boundary=self.dest)
        os.replace(lu0, dl_dir / lu0.name)
        self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
        self.server.next_job_errors = [_ACCESS_DENIED, _ACCESS_DENIED]
        self.server.reply_done = True
        self.assertEqual(self._run(force=True), _DONE)
        (dl_body,) = self._dead_letters()
        self.assertIn(lu0.name, dl_body.get("replayed_origins", []))
        self.assertIn(_seal_job(1), dl_body.get("replayed_job_ids", []))
        self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
        res = self._run(enabled=False)
        self.assertEqual(len(res.delegate), 1)
        self.assertEqual(self._uncertain_files(), [])

    def test_legacy_outbox_uncertain_slot_not_stolen_by_unrelated_file(self) -> None:
        outbox_prefix = "20261230T050000Z-legslot"
        sealed_name = f"{outbox_prefix}-b000-{'0' * 16}.json"
        recovery_name = f"{outbox_prefix}-b001-{'1' * 16}.json"
        first = self._version("sealed-first")
        other_loadable = self._version("unrelated-other")
        other_parts = _row(
            "step-7",
            content=json.dumps({"text": "unrelated-parts"}),
            content_parts=[{"text": "part"}],
        )
        for label, unrelated_row, expected_other_text in (
            ("loadable", other_loadable, "unrelated-other"),
            ("content_parts", other_parts, "unrelated-parts"),
        ):
            with self.subTest(kind=label):
                self._fresh()
                legacy_entry = self._entry(first, name=sealed_name, legacy=True, copied="")
                self._write_record(("uncertain", legacy_entry))
                self._envelope("other.json", [unrelated_row])
                self.assertEqual(self._run(enabled=False), _DONE)
                self.assertEqual(self._pending_names(), [])
                # Unrelated file must park separately, leaving legacy outbox copied="" intact.
                self.assertEqual(self._record()["batches"][0]["files"][0].get("copied"), "")
                self.assertEqual(len(self._uncertain_files()), 1)
                # Real outbox recovery arrives and fills the batch's copy without loss.
                self._envelope(recovery_name, [first])
                self.assertEqual(self._run(enabled=False), _DONE)
                self.assertEqual(self._pending_names(), [])
                self.assertNotIn("copied", self._record()["batches"][0]["files"][0])
                self.assertEqual(
                    self._texts(*self._uncertain_files()),
                    sorted(["sealed-first", expected_other_text]),
                )

    def test_outbox_content_parts_row_does_not_steal_non_outbox_uncertain_slot(self) -> None:
        outbox_prefix = "20261230T050000Z-otherbox"
        outbox_name = f"{outbox_prefix}-b000-{'0' * 16}.json"
        first = self._version("sealed-plain")
        other_parts = _row(
            "step-7",
            content=json.dumps({"text": "outbox-parts"}),
            content_parts=[{"text": "part"}],
        )
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                self._fresh()
                entry = self._entry(first, name="plain.json", copied="")
                self._write_record(("uncertain", entry))
                self._envelope(outbox_name, [other_parts])
                self.assertEqual(self._run(enabled=enabled, force=True), _DONE)
                self.assertEqual(self._pending_names(), [])
                # Outbox content_parts row parks separately and leaves plain.json's slot open.
                self.assertEqual(self._record()["batches"][0]["files"][0].get("copied"), "")
                self._envelope("plain-retry.json", [first])
                self.assertEqual(self._run(enabled=enabled, force=True), _DONE)
                self.assertNotIn("copied", self._record()["batches"][0]["files"][0])
                self.assertEqual(
                    self._texts(*self._uncertain_files()), ["outbox-parts", "sealed-plain"]
                )

    def test_shed_published_uses_multiset_counts_for_duplicate_rows(self) -> None:
        dup = self._version("dup")
        # Claim holds two identical rows, published holds only one -> keep one copy.
        with self.subTest(case="keep_extra_copy"):
            self._fresh()
            live = self._envelope("a.json", [dup])
            claim = self.dest / f"{batch_exporter.CLAIM_PREFIX}{'0' * 16}-a.json"
            claim.write_bytes(json.dumps(self._envelope_dict([dup, dup])).encode("ascii"))
            self.assertFalse(batch_exporter._shed_published(claim, live))
            self.assertTrue(claim.exists())
            remaining = json.loads(claim.read_bytes())["rows"]
            self.assertEqual(remaining, [dup])
        # Claim holds two identical rows, published holds two -> shed all and unlink claim.
        with self.subTest(case="shed_all_when_counts_match"):
            self._fresh()
            live = self._envelope("a.json", [dup, dup])
            claim = self.dest / f"{batch_exporter.CLAIM_PREFIX}{'1' * 16}-a.json"
            claim.write_bytes(json.dumps(self._envelope_dict([dup, dup])).encode("ascii"))
            self.assertTrue(batch_exporter._shed_published(claim, live))
            self.assertFalse(claim.exists())

    def test_give_back_sheds_across_split_outbox_siblings(self) -> None:
        bid = "20261230T062500Z-split"
        b0 = f"{bid}-b000-{'0' * 16}.json"
        b1 = f"{bid}-b001-{'1' * 16}.json"
        rows = _rows("s", 4)
        self._fresh()
        p0 = self._envelope(b0, rows[:2])
        p1 = self._envelope(b1, rows[2:])
        claim = self.dest / f"{batch_exporter.CLAIM_PREFIX}{'0' * 16}-{b0}"
        claim.write_bytes(json.dumps(self._envelope_dict(rows)).encode("ascii"))
        restored = batch_exporter._give_back(claim, b0)
        self.assertFalse(os.path.lexists(claim))
        self.assertIn(restored, (p0, p1))
        self.assertEqual(self._pending_names(), sorted([b0, b1]))

    def test_split_outbox_recovery_with_different_batch_id_after_privacy_downgrade_skips_duplicate(
        self,
    ) -> None:
        bid0 = "20261230T063000Z-chunk0"
        bid1 = "20261230T063001Z-chunk1"
        full_row = _row(
            "ev-split",
            content=json.dumps({"text": "secret prompt"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        meta_row = _row(
            "ev-split",
            content=None,
            attributes=json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
        )
        with self.subTest(direction="full_then_metadata_only"):
            self._fresh()
            self._envelope(f"{bid0}-b000-{'0' * 16}.json", [full_row])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            # Recovery of a split outbox chunk arrives under a different batch_id in metadata_only.
            self._envelope(f"{bid1}-b000-{'1' * 16}.json", [meta_row])
            res = self._run(force=True)
            self.assertEqual(res.rows_already_loaded, 1)
            self.assertEqual(self._pending_names(), [])
            self.assertEqual(len(self._uploads()), 1)

        with self.subTest(direction="metadata_only_then_full_outbox"):
            self._fresh()
            self._envelope(f"{bid0}-b000-{'0' * 16}.json", [meta_row])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            self._envelope(f"{bid1}-b000-{'1' * 16}.json", [full_row])
            res = self._run(force=True)
            self.assertEqual(res.rows_already_loaded, 1)
            self.assertEqual(self._pending_names(), [])
            self.assertEqual(len(self._uploads()), 1)

    def test_replay_after_privacy_mode_change_does_not_load_duplicate_row(self) -> None:
        full_row = _row(
            "ev-priv",
            content=json.dumps({"text": "full secret text"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        full_no_attr = _row("ev-priv", content=json.dumps({"text": "legacy full text"}))
        full_parts = _row(
            "ev-priv",
            content=json.dumps({"text": "parts text"}),
            content_parts=[{"text": "part"}],
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        meta_row = _row(
            "ev-priv",
            content=None,
            attributes=json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
        )

        # Core scenario: insertAll rejects full row -> outbox republishes as metadata_only
        # -> load job loads metadata_only -> dead-letter replay of full row skips cleanly.
        for label, dl_row in (
            ("full_with_attr", full_row),
            ("full_without_attr", full_no_attr),
            ("full_content_parts", full_parts),
        ):
            with self.subTest(case=label):
                self._fresh()
                with (
                    mock.patch.object(spool.time, "time", return_value=self.clock.wall),
                    mock.patch.object(
                        spool.time, "time_ns", return_value=int(self.clock.wall * 1_000_000_000)
                    ),
                ):
                    spool.quarantine_rows(
                        self.dest, self._envelope_dict([dl_row]), [dl_row], "insertAll_rejected"
                    )
                self.clock.advance(10)
                self._envelope(f"20261230T070000Z-priv-b000-{'0' * 16}.json", [meta_row])
                self.server.reply_done = True
                self.assertEqual(self._run(force=True), _DONE)
                self.assertEqual(len(self._uploads()), 1)
                self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
                res = self._run(force=True)
                self.assertEqual(res.delegate, ())
                self.assertEqual(res.rows_already_loaded, 1)
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(len(self._uploads()), 1)
                self._assert_loaded_once(["ev-priv"])

        # Reverse direction: full row loaded -> dead-letter metadata_only replay skips cleanly.
        with self.subTest(case="full_loaded_then_meta_replay_skips"):
            self._fresh()
            with (
                mock.patch.object(spool.time, "time", return_value=self.clock.wall),
                mock.patch.object(
                    spool.time, "time_ns", return_value=int(self.clock.wall * 1_000_000_000)
                ),
            ):
                spool.quarantine_rows(
                    self.dest, self._envelope_dict([meta_row]), [meta_row], "insertAll_rejected"
                )
            self.clock.advance(10)
            self._envelope("full.json", [full_row])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
            res = self._run(force=True)
            self.assertEqual(res.delegate, ())
            self.assertEqual(res.rows_already_loaded, 1)
            self.assertEqual(self._pending_names(), [])
            self.assertEqual(len(self._uploads()), 1)

        # Negative check: deliberate manual CLI re-import (non-outbox, non-replay) with full
        # content after a metadata_only load still loads the richer version.
        with self.subTest(case="manual_cli_import_still_loads_richer_full_row"):
            self._fresh()
            self._envelope(f"20261230T070000Z-priv-b000-{'0' * 16}.json", [meta_row])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            self._envelope("1735536000000000000-9-ab12cd34.json", [full_row])
            res = self._run(force=True)
            self.assertEqual(res.rows_already_loaded, 0)
            self.assertEqual(len(self._uploads()), 2)

        # Validation check: invalid metadata_only_ids in completed record is rejected.
        with self.subTest(case="invalid_metadata_only_ids_rejected"):
            bad = {
                "version": batch_exporter.COMPLETED_VERSION,
                "batches": [{
                    "job_id": _JOB0,
                    "outcome": "loaded",
                    "completed_at": self.clock.wall - 10,
                    "files": [{
                        "name": "a.json",
                        "rows_sha256": _rows_sha256([meta_row]),
                        "rows": 1,
                        "row_ids": _row_ids([meta_row]),
                        "row_digests": _row_digests([meta_row]),
                        "metadata_only_ids": "0" * 24,  # not in row_ids
                    }],
                }],
            }
            self.assertNotEqual(batch_exporter._completed_problem(bad), "")

    def test_rewrite_pending_returns_none_when_published_file_differs_from_staged(self) -> None:
        self._fresh()
        orig_rows = [_row("a-0"), _row("n-0")]
        path = self._envelope("a.json", orig_rows)
        seen = path.read_bytes()
        rewritten_env = self._envelope_dict([_row("n-0")])
        superset_rows = [_row("n-0"), _row("n-1")]
        real_link = os.link
        raced = {"done": False}

        def link_after_outbox_republishes(src: str, dst: str) -> None:
            if not raced["done"] and os.path.basename(dst) == "a.json":
                raced["done"] = True
                self._envelope("a.json", superset_rows)
            real_link(src, dst)

        with mock.patch.object(os, "link", side_effect=link_after_outbox_republishes):
            published = batch_exporter._rewrite_pending(self.dest, "a.json", rewritten_env, seen)
        self.assertTrue(raced["done"])
        self.assertIsNone(published)
        self.assertEqual(self._pending_names(), ["a.json"])
        self.assertEqual(self._rows_of("a.json"), ["n-0", "n-1"])

    def test_rewrite_pending_returns_none_on_post_publish_vanish_or_security_error(self) -> None:
        real_read = spool._open_regular_nofollow_read
        for label, exc_to_raise, expect_raise in (
            ("vanished", FileNotFoundError(errno.ENOENT, "gone"), False),
            ("security_error", spool.SpoolSecurityError("replaced by symlink"), False),
            ("unreadable_eacces", PermissionError(errno.EACCES, "denied"), True),
        ):
            with self.subTest(case=label):
                self._fresh()
                path = self._envelope("a.json", [_row("a-0"), _row("n-0")])
                seen = path.read_bytes()
                rewritten_env = self._envelope_dict([_row("n-0")])
                calls = {"n": 0}

                def flaky_read(target: Path) -> bytes:
                    calls["n"] += 1
                    if calls["n"] == 2:
                        raise exc_to_raise
                    return real_read(target)

                with mock.patch.object(spool, "_open_regular_nofollow_read", side_effect=flaky_read):
                    if expect_raise:
                        with self.assertRaises(PermissionError):
                            batch_exporter._rewrite_pending(self.dest, "a.json", rewritten_env, seen)
                    else:
                        published = batch_exporter._rewrite_pending(
                            self.dest, "a.json", rewritten_env, seen
                        )
                        self.assertIsNone(published)
                self.assertEqual(calls["n"], 2)

    def test_move_aside_retries_short_claim_name_on_path_too_long_fnf(self) -> None:
        self._fresh()
        real_replace = os.replace
        long_name = f"20261230T050000Z-{'x' * 80}.json"

        with self.subTest(mode="untagged"):
            src = self._envelope(long_name, [_row("a-0")])
            attempted: list[str] = []

            def fake_replace(a: str, b: str) -> None:
                attempted.append(os.path.basename(b))
                if len(attempted) == 1:
                    raise FileNotFoundError(errno.ENOENT, "path too long")
                real_replace(a, b)

            with mock.patch.object(os, "replace", side_effect=fake_replace):
                claim = batch_exporter._move_aside(self.dest, long_name)
            self.assertIsNotNone(claim)
            assert claim is not None
            self.assertEqual(len(attempted), 2)
            self.assertLess(len(attempted[1]), len(attempted[0]))
            self.assertTrue(claim.exists())
            self.assertFalse(src.exists())

        tag = "0123456789abcdef"
        for cleanup_fail_count in (1, 2):
            with self.subTest(mode="cleanup_tag", cleanup_fail_count=cleanup_fail_count):
                self._fresh()
                self._envelope(long_name, [_row("a-0")])
                attempted = []

                def fake_replace_cleanup(a: str, b: str) -> None:
                    attempted.append(os.path.basename(b))
                    if len(attempted) <= cleanup_fail_count:
                        raise FileNotFoundError(errno.ENOENT, "path too long")
                    real_replace(a, b)

                with mock.patch.object(os, "replace", side_effect=fake_replace_cleanup):
                    claim = batch_exporter._move_aside(self.dest, long_name, cleanup_tag=tag)
                self.assertIsNotNone(claim)
                assert claim is not None
                self.assertEqual(len(attempted), cleanup_fail_count + 1)
                _target, parsed_tag = batch_exporter._parse_claim_name(claim.name)
                self.assertEqual(parsed_tag, tag)

        with self.subTest(mode="cleanup_tag_never_drops_tag"):
            self._fresh()
            src = self._envelope(long_name, [_row("a-0")])
            with mock.patch.object(
                os, "replace", side_effect=FileNotFoundError(errno.ENOENT, "path too long")
            ):
                with self.assertRaises(FileNotFoundError):
                    batch_exporter._move_aside(self.dest, long_name, cleanup_tag=tag)
            self.assertTrue(src.exists())

    def test_cleanup_claim_preserves_tag_under_short_path_limit_and_recovers_without_redelegate(
        self,
    ) -> None:
        self._fresh()
        replay_name = f"replay-{'a' * 32}.json"
        max_name_len = len(replay_name)  # 44 chars, simulating tight MAX_PATH headroom
        self._envelope(replay_name, [_row("a-0")], replayed_from="dl-earlier.json")
        self.server.running_gets = 100
        self.server.next_job_errors = [_ACCESS_DENIED]
        self._run(deadline_in=40)
        manifest = self._manifest()
        self.assertEqual(manifest["state"], "submitted")
        tag = batch_exporter._cleanup_tag(manifest["job_id"], replay_name)
        self.server.running_gets = 0

        real_replace = os.replace
        real_rename = os.rename
        real_unlink = batch_exporter._unlink
        crashed = {"done": False}
        fnf_seen = {"count": 0}

        def capped_replace(src: str, dst: str) -> None:
            if os.path.basename(dst).startswith(batch_exporter.CLAIM_PREFIX) and len(
                os.path.basename(dst)
            ) > max_name_len:
                raise FileNotFoundError(errno.ENOENT, "path too long")
            real_replace(src, dst)

        def capped_rename(src: str, dst: str) -> None:
            if os.path.basename(dst).startswith(batch_exporter._CLEANUP_PREFIX) and len(
                os.path.basename(dst)
            ) > max_name_len:
                fnf_seen["count"] += 1
                raise FileNotFoundError(errno.ENOENT, "path too long")
            real_rename(src, dst)

        def crash_on_cleanup_unlink(path: Path) -> None:
            if not crashed["done"] and path.name.startswith(batch_exporter.CLAIM_PREFIX):
                crashed["done"] = True
                raise _Crash("simulated crash before unlink")
            real_unlink(path)

        with mock.patch.object(os, "replace", side_effect=capped_replace), mock.patch.object(
            batch_exporter, "_unlink", side_effect=crash_on_cleanup_unlink
        ):
            with self.assertRaises(_Crash):
                self._run(force=True)
        self.assertTrue(crashed["done"])
        claims = [n for n in os.listdir(self.dest) if n.startswith(batch_exporter.CLAIM_PREFIX)]
        self.assertEqual(len(claims), 1)
        self.assertLessEqual(len(claims[0]), max_name_len)
        _parsed_target, parsed_tag = batch_exporter._parse_claim_name(claims[0])
        self.assertEqual(parsed_tag, tag)

        # Next pass under the same cap restores compact cleanup-<tag>-<4hex>.json, finishes
        # cleanup cleanly, drops the manifest, and never re-delegates the dead-lettered row.
        with mock.patch.object(os, "replace", side_effect=capped_replace), mock.patch.object(
            os, "rename", side_effect=capped_rename
        ):
            res = self._run(enabled=False, force=True)
        self.assertGreaterEqual(fnf_seen["count"], 1)
        self.assertEqual(res, _DONE)
        self.assertIsNone(self._manifest())
        self.assertEqual(
            [n for n in os.listdir(self.dest) if n.startswith(batch_exporter.CLAIM_PREFIX)], []
        )
        self.assertEqual(self._pending_names(), [])
        self.assertEqual(len(self._dead_letters()), 1)

    def test_untagged_outbox_claim_under_tight_max_path_preserves_prefix_and_sheds_republished(
        self,
    ) -> None:
        bid = "20261230T062000Z-abc123"
        outbox_name = f"{bid}-b000-{'0' * 16}.json"
        self.assertEqual(len(outbox_name), 50)
        max_name_len = 50
        row = self._version("outbox-v1")

        real_replace = os.replace
        real_rename = os.rename
        real_link = os.link

        def capped_replace(src: str, dst: str) -> None:
            if len(os.path.basename(dst)) > max_name_len:
                raise FileNotFoundError(errno.ENOENT, "path too long")
            real_replace(src, dst)

        def capped_rename(src: str, dst: str) -> None:
            if len(os.path.basename(dst)) > max_name_len:
                raise FileNotFoundError(errno.ENOENT, "path too long")
            real_rename(src, dst)

        def capped_link(src: str, dst: str) -> None:
            if len(os.path.basename(dst)) > max_name_len:
                raise FileNotFoundError(errno.ENOENT, "path too long")
            real_link(src, dst)

        with self.subTest(case="republished_after_crash_sheds_duplicate"):
            self._fresh()
            self._envelope(outbox_name, [row])
            with mock.patch.object(os, "replace", side_effect=capped_replace):
                claim = batch_exporter._move_aside(self.dest, outbox_name)
            self.assertIsNotNone(claim)
            assert claim is not None
            self.assertLessEqual(len(claim.name), max_name_len)
            parsed_target, parsed_tag = batch_exporter._parse_claim_name(claim.name)
            self.assertIsNone(parsed_tag)
            self.assertEqual(batch_exporter._outbox_batch_prefix(parsed_target), bid)

            # Outbox republishes the exact file while the claim sits on disk after a crash.
            republished = self._envelope(outbox_name, [row])
            with mock.patch.object(os, "replace", side_effect=capped_replace), mock.patch.object(
                os, "rename", side_effect=capped_rename
            ), mock.patch.object(os, "link", side_effect=capped_link):
                res = self._run(enabled=False)
            self.assertEqual(res.delegate, (republished,))
            self.assertEqual(self._pending_names(), [outbox_name])
            self.assertEqual(
                [n for n in os.listdir(self.dest) if n.startswith(batch_exporter.CLAIM_PREFIX)], []
            )

        with self.subTest(case="crash_without_republish_restores_prefix"):
            self._fresh()
            self._envelope(outbox_name, [row])
            with mock.patch.object(os, "replace", side_effect=capped_replace):
                claim = batch_exporter._move_aside(self.dest, outbox_name)
            self.assertIsNotNone(claim)
            with mock.patch.object(os, "replace", side_effect=capped_replace), mock.patch.object(
                os, "rename", side_effect=capped_rename
            ), mock.patch.object(os, "link", side_effect=capped_link):
                res = self._run(enabled=False)
            self.assertEqual(len(res.delegate), 1)
            self.assertEqual(batch_exporter._outbox_batch_prefix(res.delegate[0].name), bid)
            self.assertLessEqual(len(res.delegate[0].name), max_name_len)

    def test_untagged_short_headroom_claim_recovers_without_brick(self) -> None:
        self._fresh()
        max_name_len = 24
        row = self._version("short-headroom")
        self._envelope("batch-0001.json", [row])

        real_replace = os.replace
        real_rename = os.rename
        real_link = os.link

        def capped_replace(src: str, dst: str) -> None:
            if len(os.path.basename(dst)) > max_name_len:
                raise FileNotFoundError(errno.ENOENT, "path too long")
            real_replace(src, dst)

        def capped_rename(src: str, dst: str) -> None:
            if len(os.path.basename(dst)) > max_name_len:
                raise FileNotFoundError(errno.ENOENT, "path too long")
            real_rename(src, dst)

        def capped_link(src: str, dst: str) -> None:
            if len(os.path.basename(dst)) > max_name_len:
                raise FileNotFoundError(errno.ENOENT, "path too long")
            real_link(src, dst)

        with mock.patch.object(os, "replace", side_effect=capped_replace):
            claim = batch_exporter._move_aside(self.dest, "batch-0001.json")
        self.assertIsNotNone(claim)
        assert claim is not None
        self.assertLessEqual(len(claim.name), max_name_len)
        self.assertEqual(batch_exporter._parse_claim_name(claim.name), ("", None))

        with mock.patch.object(os, "replace", side_effect=capped_replace), mock.patch.object(
            os, "rename", side_effect=capped_rename
        ), mock.patch.object(os, "link", side_effect=capped_link):
            res = self._run(enabled=False)
        self.assertEqual(len(res.delegate), 1)
        self.assertLessEqual(len(res.delegate[0].name), max_name_len)
        self.assertEqual(self.stats.get("load_job_io_error", 0), 0)
        self.assertEqual(
            [n for n in os.listdir(self.dest) if n.startswith(batch_exporter.CLAIM_PREFIX)], []
        )

        # Also verify _give_back falls back through compact=1 to compact=2 (r-<4hex>.json)
        # when even a prefix-preserving compact name exceeds MAX_PATH.
        for target_name in (
            "too-long-preferred-target-name.json",
            f"20261230T071000Z-longprefix-b000-{'0' * 16}.json",
        ):
            with self.subTest(target_name=target_name):
                self._fresh()
                long_claim = self.dest / f"{batch_exporter.CLAIM_PREFIX}{'0' * 8}"
                long_claim.write_bytes(json.dumps(self._envelope_dict([row])).encode("ascii"))
                with mock.patch.object(
                    os, "rename", side_effect=capped_rename
                ), mock.patch.object(os, "link", side_effect=capped_link):
                    restored = batch_exporter._give_back(long_claim, target_name)
                self.assertLessEqual(len(restored.name), max_name_len)
                self.assertTrue(restored.exists())

    def test_screen_for_streaming_preserves_did_work_on_left_alone_holds(self) -> None:
        for state_file in (batch_exporter.MANIFEST_FILENAME, batch_exporter.COMPLETED_FILENAME):
            with self.subTest(state_file=state_file):
                self._fresh()
                target = self._envelope("live.json", [_row("a-0")])
                leftover = self.dest / f"{batch_exporter.CLAIM_PREFIX}{'a' * 16}-leftover.json"
                leftover.write_bytes(json.dumps(self._envelope_dict([_row("b-0")])).encode("ascii"))
                # Newer-version state file makes _read_manifest / _read_state return _LEFT_ALONE.
                (self.dest / state_file).write_bytes(b'{"version": 999}')
                snap = batch_exporter.screen_envelope_for_streaming(
                    target,
                    self.dest,
                    self.cfg,
                    extract_destination=_extract,
                    stats=self.stats,
                    now=self.clock.now,
                    monotonic=self.clock.monotonic,
                )
                self.assertEqual(snap.action, "hold")
                self.assertIsNotNone(snap.wake_at)
                self.assertTrue(snap.did_work)
                self.assertTrue((self.dest / "leftover.json").exists())

    def test_cross_privacy_replay_keeps_unresolved_aside_and_post_load_reimports(self) -> None:
        full_row = _row(
            "ev-cross",
            content=json.dumps({"text": "full secret payload"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        meta_row = _row(
            "ev-cross",
            content=None,
            attributes=json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
        )

        # Trigger A: uncertain full batch + parked metadata_only copy replayed together.
        # If the metadata_only replay loads first, the full replay must still upload and
        # resolve the unresolved uncertain batch instead of being silently unlinked.
        with self.subTest(case="uncertain_full_and_parked_meta_replayed_together"):
            self._fresh()
            self._end_uncertain(self._envelope("a.json", [full_row]))
            self._envelope("b.json", [meta_row])
            self.assertEqual(self._run(enabled=False), _DONE)
            self.assertEqual(len(self._uncertain_files()), 2)
            released = self._released()
            self.assertEqual(len(released), 2)
            # Ensure the metadata_only replay sorts alphabetically before the full replay.
            meta_replay = next(
                p for p in released if json.loads(p.read_bytes())["rows"][0]["content"] is None
            )
            full_replay = next(p for p in released if p != meta_replay)
            first_path = self.dest / f"replay-{'0' * 32}.json"
            second_path = self.dest / f"replay-{'f' * 32}.json"
            os.replace(meta_replay, first_path)
            os.replace(full_replay, second_path)
            self._age(first_path, 400)
            self._age(second_path, 400)
            self.server.reply_done = True
            uploads_before = len(self._uploads())
            res = self._run(force=True)
            self.assertEqual(res, _DONE)
            self.assertEqual(res.rows_already_loaded, 0)
            self.assertEqual(self._pending_names(), [])
            self.assertEqual(len(self._uploads()), uploads_before + 2)
            with self.server.lock:
                contents = [row.get("content") for row in self.server.table]
            self.assertIn({"text": "full secret payload"}, contents)

        # Trigger B1: post-load deliberate CLI re-import that fails to dead-letter
        # must upload when replayed via spool.replay_dead_letters.
        with self.subTest(case="post_load_cli_reimport_dead_letter_replay_uploads"):
            self._fresh()
            self._envelope(f"20261230T080000Z-priv-b000-{'0' * 16}.json", [meta_row])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            self.assertEqual(len(self._uploads()), 1)
            # Deliberate CLI re-import fails permanently into dead-letter/.
            self._envelope("1735536000000000000-9-ab12cd34.json", [full_row])
            self.server.next_job_errors = [_ACCESS_DENIED]
            self.assertEqual(self._run(force=True), _DONE)
            self.assertEqual(len(self._dead_letters()), 1)
            self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
            res = self._run(force=True)
            self.assertEqual(res, _DONE)
            self.assertEqual(res.rows_already_loaded, 0)
            self.assertEqual(self._pending_names(), [])
            self.assertEqual(len(self._uploads()), 3)
            with self.server.lock:
                contents = [row.get("content") for row in self.server.table]
            self.assertIn({"text": "full secret payload"}, contents)

        # Trigger B2: post-load deliberate CLI re-import that ends uncertain must
        # upload when moved to dead-letter/ and replayed.
        with self.subTest(case="post_load_cli_reimport_uncertain_replay_uploads"):
            self._fresh()
            self._envelope(f"20261230T080001Z-priv-b000-{'0' * 16}.json", [meta_row])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            self.assertEqual(len(self._uploads()), 1)
            self._end_uncertain(self._envelope("1735536000000000001-9-ab12cd34.json", [full_row]))
            self.assertEqual(len(self._released()), 1)
            uploads_before = len(self._uploads())
            res = self._run(force=True)
            self.assertEqual(res, _DONE)
            self.assertEqual(res.rows_already_loaded, 0)
            self.assertEqual(self._pending_names(), [])
            self.assertEqual(len(self._uploads()), uploads_before + 1)
            with self.server.lock:
                contents = [row.get("content") for row in self.server.table]
            self.assertIn({"text": "full secret payload"}, contents)

        # Trigger B3: hand-restored dead-letter whose quarantined_at postdates the
        # cross-mode load must upload (both directions), whereas pre-load quarantined_at
        # still deduplicates cleanly.
        for label, first_row, second_row in (
            ("meta_loaded_then_full_hand_restored", meta_row, full_row),
            ("full_loaded_then_meta_hand_restored", full_row, meta_row),
        ):
            with self.subTest(case=f"{label}_post_load_uploads"):
                self._fresh()
                self._envelope("seed.json", [first_row])
                self.server.reply_done = True
                self.assertEqual(self._run(force=True), _DONE)
                self.clock.advance(120)
                self._envelope("restored.json", [second_row], quarantined_at=self.clock.wall)
                res = self._run(force=True)
                self.assertEqual(res, _DONE)
                self.assertEqual(res.rows_already_loaded, 0)
                self.assertEqual(len(self._uploads()), 2)

            with self.subTest(case=f"{label}_pre_load_skips"):
                self._fresh()
                pre_quarantined_at = self.clock.wall - 50
                self._envelope("seed.json", [first_row])
                self.server.reply_done = True
                self.assertEqual(self._run(force=True), _DONE)
                self._envelope("restored.json", [second_row], quarantined_at=pre_quarantined_at)
                res = self._run(force=True)
                self.assertEqual(res, _DONE)
                self.assertEqual(res.rows_already_loaded, 1)
                self.assertEqual(len(self._uploads()), 1)

        # Sub-case: distinct-digest metadata_only replay after a metadata_only load is NOT
        # cross-privacy and must upload (not match loaded_non_metadata_only_at).
        with self.subTest(case="same_mode_distinct_meta_replay_uploads"):
            self._fresh()
            meta_v2 = _row(
                "ev-cross",
                content=None,
                attributes=json.dumps({"model": "other-model", "privacy_mode": "metadata_only"}),
            )
            self._envelope("seed.json", [meta_row])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            self._envelope("replay-meta2.json", [meta_v2], replayed_from="dl-other.json")
            res = self._run(force=True)
            self.assertEqual(res, _DONE)
            self.assertEqual(res.rows_already_loaded, 0)
            self.assertEqual(len(self._uploads()), 2)

        # Sub-case: replay whose digest matches an unresolved dead_letter aside entry under
        # a different replayed_from filename is still protected by digest matching.
        with self.subTest(case="unresolved_aside_digest_match_without_copy_name"):
            self._fresh()
            self._envelope("seed-meta.json", [meta_row])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            self._envelope("cli-reimport.json", [full_row])
            self.server.next_job_errors = [_ACCESS_DENIED]
            self.assertEqual(self._run(force=True), _DONE)
            self._envelope("replay-manual.json", [full_row], replayed_from="dl-unrelated.json")
            res = self._run(force=True)
            self.assertEqual(res, _DONE)
            self.assertEqual(res.rows_already_loaded, 0)
            self.assertEqual(len(self._uploads()), 3)

    def test_multichunk_outbox_distinct_digests_and_split_outbox_prefix_preserved(self) -> None:
        # Trigger A: multi-chunk outbox publish with distinct digests for the same event_id
        # in the same privacy mode must load both chunks instead of dropping chunk 2 by prefix.
        for mode_label, attrs in (
            ("full", json.dumps({"model": "test-model", "privacy_mode": "full"})),
            ("metadata_only", json.dumps({"model": "test-model", "privacy_mode": "metadata_only"})),
        ):
            with self.subTest(case=f"multichunk_distinct_digests_{mode_label}"):
                self._fresh()
                bid = "20261230T081000Z-mc"
                v1 = _row("ev-mc", content=json.dumps({"text": "chunk-1"}), attributes=attrs)
                v2 = _row("ev-mc", content=json.dumps({"text": "chunk-2"}), attributes=attrs)
                self._envelope(f"{bid}-b000-{'0' * 16}.json", [v1])
                self._envelope(f"{bid}-b001-{'1' * 16}.json", [v2])
                self.server.reply_done = True
                res = self._run(force=True)
                self.assertEqual(res, _DONE)
                self.assertEqual(res.rows_already_loaded, 0)
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(len(self._uploads()), 2)
                self.assertEqual(self._in_table(), ["chunk-1", "chunk-2"])

        # Trigger B: splitting an outbox file with [v1, v2] preserves the outbox batch prefix
        # on the split file so an adrift uncertain Batch 2 blocks the prefix and protects v2
        # (including metadata_only or content_parts republications) from being skipped.
        for repub_label in (
            "same_v2",
            "metadata_only",
            "metadata_only_other_bid",
            "content_parts",
        ):
            with self.subTest(case=f"split_outbox_adrift_uncertain_{repub_label}"):
                self._fresh()
                bid = "20261230T081500Z-splitout"
                src_name = f"{bid}-b000-{'0' * 16}.json"
                v1 = _row(
                    "ev-split2",
                    content=json.dumps({"text": "v1-full"}),
                    attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
                )
                v2 = _row(
                    "ev-split2",
                    content=json.dumps({"text": "v2-full"}),
                    attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
                )
                self._envelope(src_name, [v1, v2])
                denied = ("status", 403, _error(403, "Access Denied: Job", "accessDenied"))
                # Batch 1 (v1) uploads and completes; Batch 2 (split v2) hits upload fault
                # so we can remove the split file and make Batch 2 end uncertain with copied="".
                self.server.reply_done = True
                self.server.faults["upload"].extend([None, _UNAVAILABLE])
                self.server.faults["job"].extend([denied] * 40)
                self._run(max_retry_age_s=1500, force=True)
                manifest = self._manifest()
                self.assertIsNotNone(manifest)
                assert manifest is not None
                split_name = manifest["files"][0]["name"]
                self.assertEqual(batch_exporter._outbox_batch_prefix(split_name), bid)
                os.unlink(self.dest / split_name)
                for _ in range(4):
                    self.clock.advance(700)
                    self._run(max_retry_age_s=1500, force=True)
                self.server.faults.clear()
                self.assertIsNone(self._manifest())
                batches = self._record()["batches"]
                self.assertEqual([b["outcome"] for b in batches], ["loaded", "uncertain"])
                self.assertEqual(batches[1]["files"][0].get("copied"), "")

                repub_name = src_name
                if repub_label == "same_v2":
                    repub_second = v2
                elif repub_label in ("metadata_only", "metadata_only_other_bid"):
                    repub_second = _row(
                        "ev-split2",
                        content=None,
                        attributes=json.dumps(
                            {"model": "test-model", "privacy_mode": "metadata_only"}
                        ),
                    )
                    if repub_label == "metadata_only_other_bid":
                        repub_name = f"20261230T081501Z-otherbid-b000-{'1' * 16}.json"
                else:
                    repub_second = _row(
                        "ev-split2",
                        content=json.dumps({"text": "v2-parts"}),
                        content_parts=[{"text": "p"}],
                    )
                self._envelope(repub_name, [v1, repub_second])
                res = self._run(enabled=False)
                self.assertEqual(res.delegate, ())
                self.assertEqual(res.rows_already_loaded, 1)
                self.assertEqual(self._pending_names(), [])
                if repub_label != "metadata_only_other_bid":
                    self.assertNotIn("copied", self._record()["batches"][1]["files"][0])
                self.assertEqual([copy["rows"] for copy in self._uncertain()], [[repub_second]])

        # Tight MAX_PATH fallback for outbox split files: preserves prefix while it fits,
        # falls back cleanly to compact s-<hex>.json when even <bid>-s<4hex>.json is too long.
        with self.subTest(case="split_outbox_max_path_fallback_and_replay_non_collision"):
            self.assertIsNone(
                batch_exporter._outbox_batch_prefix(f"replay-s-{'0' * 16}.json")
            )
            bid = "20261230T082000Z-longbid"
            src_name = f"{bid}-b000-{'0' * 16}.json"
            v1, v2 = self._version("v1"), self._version("v2")
            real_write = spool._write_bytes_atomic

            for cap, expect_prefix in ((len(bid) + 12, bid), (18, None)):
                with self.subTest(cap=cap):
                    self._fresh()
                    src = self._envelope(src_name, [v1, v2])
                    self.server.running_gets = 100

                    def capped_write(dest_dir: Path, name: str, payload: bytes) -> Path:
                        if len(name) > cap:
                            raise FileNotFoundError(errno.ENOENT, "path too long")
                        return real_write(dest_dir, name, payload)

                    with mock.patch.object(spool, "_write_bytes_atomic", side_effect=capped_write):
                        self._run(force=True, deadline_in=40)
                    split_names = [n for n in self._pending_names() if n != src.name]
                    self.assertEqual(len(split_names), 1)
                    self.assertLessEqual(len(split_names[0]), cap)
                    self.assertEqual(
                        batch_exporter._outbox_batch_prefix(split_names[0]), expect_prefix
                    )

    def test_split_replay_prefix_destination_order_and_concurrent_rewrite_atomicity(self) -> None:
        v1, v2, v3 = self._version("v1"), self._version("v2"), self._version("v3")

        # 3a: replay split preserves replay- prefix across deterministic (16/8/4 hex) and
        # random fallbacks so _Run._replays() always discovers the split file.
        for collide_lens in ((16,), (16, 8), (16, 8, 4)):
            with self.subTest(case="replay_split_keeps_prefix", collide_lens=collide_lens):
                self._fresh()
                replay_name = f"replay-{'a' * 32}.json"
                split_payload = batch_exporter._envelope_bytes(
                    dict(self._envelope_dict([v2]), replayed_from="dl-orig.json")
                )
                digest = hashlib.sha256(split_payload).hexdigest()
                for hex_len in collide_lens:
                    (self.dest / f"replay-s-{digest[:hex_len]}.json").write_bytes(b"{}")
                src = self._envelope(replay_name, [v1, v2], replayed_from="dl-orig.json")
                self.server.running_gets = 100
                self._run(force=True, deadline_in=40)
                created = [
                    n
                    for n in self._pending_names()
                    if n != src.name and (self.dest / n).read_bytes() != b"{}"
                ]
                self.assertEqual(len(created), 1)
                self.assertTrue(created[0].startswith(batch_exporter._REPLAY_PREFIX))
                self.assertIsNone(batch_exporter._outbox_batch_prefix(created[0]))
                runner = batch_exporter._Run(
                    [],
                    self.dest,
                    self.cfg,
                    self.client,
                    enabled=True,
                    extract_destination=_extract,
                    deadline=self.clock.monotonic() + 60.0,
                    max_retry_age_s=60.0,
                    stats={},
                    force=True,
                    ignore_backoff=True,
                    now=self.clock.now,
                    monotonic=self.clock.monotonic,
                    sleep=self.clock.sleep,
                    new_seal_id=batch_exporter._new_seal_id,
                )
                replays = runner._replays()
                self.assertIn(created[0], [name for name, _ in replays.get("dl-orig.json", ())])

        # 3b: _collect does not split a file for another destination before its destination
        # is admitted, preserving [v1, v2] upload order for zzzz-batch.json.
        with self.subTest(case="collect_does_not_split_other_destination_before_admission"):
            self._fresh()
            other_dest = dict(_DESTINATION, table="other_events")
            self._envelope("aaaa-dest1.json", [_row("d1-0")])
            self._envelope("zzzz-batch.json", [v1, v2], destination=other_dest)
            self.server.running_gets = 100
            self._run(force=True, deadline_in=40)
            # While dest1 is sealed and running, zzzz-batch.json must remain unsplit.
            self.assertEqual(sorted(self._pending_names()), ["aaaa-dest1.json", "zzzz-batch.json"])
            self.assertEqual(
                len(json.loads((self.dest / "zzzz-batch.json").read_bytes())["rows"]), 2
            )
            # Finish dest1, then drain dest2 and verify [v1, v2] upload order.
            self.server.running_gets = 0
            self.server.reply_done = True
            self._until_quiet(force=True)
            other_uploads = [
                [self._text(r) for r in upload["rows"]]
                for upload in self._uploads()
                if upload["job"]["configuration"]["load"]["destinationTable"]["tableId"]
                == "other_events"
            ]
            self.assertEqual(other_uploads, [["v1"], ["v2"]])

        # 3c: if the source file is concurrently replaced before _rewrite_pending claims it,
        # no orphaned split file is left on disk.
        with self.subTest(case="no_orphan_split_when_source_concurrently_replaced"):
            self._fresh()
            src = self._envelope("a.json", [v1, v2])
            real_move_aside = batch_exporter._move_aside
            raced = {"done": False}

            def race_before_claim(
                dest_dir: Path, filename: str, *, cleanup_tag: str | None = None
            ) -> Path | None:
                if not raced["done"] and filename == "a.json" and cleanup_tag is None:
                    raced["done"] = True
                    self._envelope("a.json", [v3])
                return real_move_aside(dest_dir, filename, cleanup_tag=cleanup_tag)

            self.server.reply_done = True
            with mock.patch.object(batch_exporter, "_move_aside", side_effect=race_before_claim):
                self._run(force=True)
            self.assertTrue(raced["done"])
            # No s-*.json orphan may remain; running again loads only v3, never stale v2.
            self.assertEqual([n for n in self._pending_names() if n.startswith("s-")], [])
            self._until_quiet(force=True)
            self.assertEqual(self._in_table(), ["v3"])
            self.assertFalse(src.exists())

        # 3c-ii: if os.replace(staged, claim) raises OSError after before_replace created a
        # new split file, the newly created split file is cleaned up and original rows stay.
        with self.subTest(case="no_orphan_split_when_os_replace_raises_oserror"):
            self._fresh()
            src = self._envelope("a.json", [v1, v2])
            real_replace = os.replace
            failed = {"done": False}

            def fail_staged_replace(a: str, b: str) -> None:
                if (
                    not failed["done"]
                    and os.path.basename(b).startswith(batch_exporter.CLAIM_PREFIX)
                    and os.path.basename(a) != "a.json"
                ):
                    failed["done"] = True
                    raise OSError(errno.ENOSPC, "no space left on device")
                real_replace(a, b)

            with mock.patch.object(os, "replace", side_effect=fail_staged_replace):
                self._run(force=True)
            self.assertTrue(failed["done"])
            self.assertEqual([n for n in self._pending_names() if n.startswith("s-")], [])
            self.assertEqual(len(json.loads(src.read_bytes())["rows"]), 2)

    def test_row_privacy_mode_recognizes_truncated_preview_and_filtered_error(self) -> None:
        # Direct helper checks mirroring trace_inspector._stored_metadata_only.
        truncated_meta = _row(
            "ev-trunc",
            content=None,
            attributes=json.dumps(
                {
                    "truncated": True,
                    "original_chars": 12000,
                    "preview": '{"privacy_mode":"metadata_only","model":"test-model"}',
                }
            ),
        )
        self.assertEqual(batch_exporter._row_privacy_mode(truncated_meta), "metadata_only")

        # Real sanitize.fit_row_bytes() output on an oversized metadata_only row.
        oversized = _row(
            "ev-fit",
            content=None,
            attributes=json.dumps(
                {"privacy_mode": "metadata_only", "big": "x" * 20000},
                separators=(",", ":"),
            ),
        )
        fitted = sanitize.fit_row_bytes(oversized, max_row_bytes=2048)
        self.assertEqual(batch_exporter._row_privacy_mode(fitted), "metadata_only")

        # Filtered error_message when attributes collapsed to "{}".
        filtered_err = _row(
            "ev-err",
            content=None,
            attributes="{}",
            error_message="exit_code=1 [REDACTED: 64 bytes]",
        )
        self.assertEqual(batch_exporter._row_privacy_mode(filtered_err), "metadata_only")

        # Negative controls: explicit full privacy_mode wins even over filtered error_message;
        # non-truncated preview or plain attributes do not match metadata_only.
        explicit_full = _row(
            "ev-full",
            attributes=json.dumps({"privacy_mode": "full"}),
            error_message="[REDACTED: 12 bytes]",
        )
        self.assertEqual(batch_exporter._row_privacy_mode(explicit_full), "full")
        untruncated_preview = _row(
            "ev-not-trunc",
            attributes=json.dumps(
                {"truncated": False, "preview": '{"privacy_mode":"metadata_only"}'}
            ),
        )
        self.assertIsNone(batch_exporter._row_privacy_mode(untruncated_preview))
        self.assertIsNone(batch_exporter._row_privacy_mode(_row("ev-plain")))

        # End-to-end: loading a truncated metadata_only row records metadata_only_ids and
        # deduplicates a subsequent replay of a pre-switch full dead-letter row.
        self._fresh()
        full_row = _row(
            "ev-trunc",
            content=json.dumps({"text": "secret full text"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        with (
            mock.patch.object(spool.time, "time", return_value=self.clock.wall),
            mock.patch.object(
                spool.time, "time_ns", return_value=int(self.clock.wall * 1_000_000_000)
            ),
        ):
            spool.quarantine_rows(
                self.dest, self._envelope_dict([full_row]), [full_row], "insertAll_rejected"
            )
        self.clock.advance(10)
        self._envelope(f"20261230T083000Z-trunc-b000-{'0' * 16}.json", [truncated_meta])
        self.server.reply_done = True
        self.assertEqual(self._run(force=True), _DONE)
        self.assertEqual(
            self._record()["batches"][0]["files"][0].get("metadata_only_ids"),
            _row_ids([truncated_meta]),
        )
        self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
        res = self._run(force=True)
        self.assertEqual(res.delegate, ())
        self.assertEqual(res.rows_already_loaded, 1)
        self.assertEqual(len(self._uploads()), 1)

    def test_outbox_aside_preserves_same_privacy_siblings_on_dead_letter_and_uncertain(
        self,
    ) -> None:
        # F1: same-privacy distinct-digest siblings under one outbox batch prefix
        # (both single-file splits and multi-chunk b000/b001 files) must NOT be dropped
        # when Batch 1 ends in dead-letter or uncertain; cross-privacy recovery still matches.
        for mode_label, attrs in (
            ("full", json.dumps({"model": "test-model", "privacy_mode": "full"})),
            ("metadata_only", json.dumps({"model": "test-model", "privacy_mode": "metadata_only"})),
        ):
            v1 = _row("ev-loss", content=json.dumps({"text": "v1-first"}), attributes=attrs)
            v2 = _row("ev-loss", content=json.dumps({"text": "v2-second"}), attributes=attrs)
            for layout in ("single_file_split", "multi_chunk"):
                with self.subTest(case=f"{mode_label}_{layout}_batch1_dead_letter"):
                    self._fresh()
                    bid = f"20261231T010000Z-{mode_label[:4]}dl"
                    if layout == "single_file_split":
                        self._envelope(f"{bid}-b000-{'0' * 16}.json", [v1, v2])
                    else:
                        self._envelope(f"{bid}-b000-{'0' * 16}.json", [v1])
                        self._envelope(f"{bid}-b001-{'1' * 16}.json", [v2])
                    self.server.reply_done = True
                    self.server.next_job_errors = [_ACCESS_DENIED]
                    res = self._run(force=True)
                    self.assertEqual(res, _DONE)
                    self.assertEqual(self._pending_names(), [])
                    self.assertEqual(len(self._uploads()), 2)
                    self.assertEqual(self._in_table(), ["v2-second"])
                    self.assertEqual(
                        [[self._text(r) for r in dl["rows"]] for dl in self._dead_letters()],
                        [["v1-first"]],
                    )

                with self.subTest(case=f"{mode_label}_{layout}_batch1_uncertain"):
                    self._fresh()
                    bid = f"20261231T010500Z-{mode_label[:4]}unc"
                    if layout == "single_file_split":
                        first = self._envelope(f"{bid}-b000-{'0' * 16}.json", [v1, v2])
                    else:
                        first = self._envelope(f"{bid}-b000-{'0' * 16}.json", [v1])
                        self._envelope(f"{bid}-b001-{'1' * 16}.json", [v2])
                    self._end_uncertain(first)
                    res = self._run(force=True)
                    self.assertEqual(res, _DONE)
                    self.assertEqual(self._pending_names(), [])
                    self.assertEqual(
                        sorted(self._texts(*self._uncertain_files())),
                        ["v1-first", "v2-second"],
                    )

        # _afloat must not mistake a same-privacy distinct-digest sibling (<bid>-b001)
        # for an adrift missing outbox file (<bid>-b000).
        with self.subTest(case="afloat_does_not_claim_same_privacy_distinct_digest_sibling"):
            self._fresh()
            bid = "20261231T011000Z-afloat"
            full_attrs = json.dumps({"model": "test-model", "privacy_mode": "full"})
            v1 = _row("ev-afloat", content=json.dumps({"text": "v1-adrift"}), attributes=full_attrs)
            v2 = _row("ev-afloat", content=json.dumps({"text": "v2-sibling"}), attributes=full_attrs)
            b0 = self._envelope(f"{bid}-b000-{'0' * 16}.json", [v1])
            b1 = self._envelope(f"{bid}-b001-{'1' * 16}.json", [v2])
            denied = ("status", 403, _error(403, "Access Denied: Job", "accessDenied"))
            self.server.faults["upload"].append(_UNAVAILABLE)
            self.server.faults["job"].extend([denied] * 40)
            self._run(max_retry_age_s=1500, force=True)
            self.assertIsNotNone(self._manifest())
            # b0 vanishes while in flight; b1 stays in pending.
            os.unlink(b0)
            for _ in range(4):
                self.clock.advance(700)
                self._run(max_retry_age_s=1500, force=True)
            self.server.faults.clear()
            self.assertIsNone(self._manifest())
            # b0 had no matching copy afloat so its entry must stay copied="" (not claimed by v2),
            # while v2 is preserved (parked in load-uncertain/, never deleted).
            batch0 = self._record()["batches"][0]
            self.assertEqual(batch0["outcome"], "uncertain")
            self.assertEqual(batch0["files"][0].get("copied"), "")
            res = self._run(enabled=False)
            self.assertEqual(res.delegate, ())
            self.assertEqual(self._pending_names(), [])
            self.assertEqual(self._texts(*self._uncertain_files()), ["v2-sibling"])
            self.assertEqual(self._record()["batches"][0]["files"][0].get("copied"), "")
            self.assertFalse(b1.exists())

        # _afloat MUST claim a cross-privacy sibling (<bid>-b001 in metadata_only) for an
        # adrift missing full outbox file (<bid>-b000) during the uncertain transition itself
        # (before any subsequent _screen pass runs), and MUST NOT claim a same-privacy
        # metadata_only distinct-digest sibling when <bid>-b000 was metadata_only.
        for label, b0_row, b1_row, expect_claimed in (
            (
                "afloat_claims_cross_privacy_same_bid_sibling",
                _row(
                    "ev-afloatx",
                    content=json.dumps({"text": "v1-adrift"}),
                    attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
                ),
                _row(
                    "ev-afloatx",
                    content=None,
                    attributes=json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
                ),
                True,
            ),
            (
                "afloat_does_not_claim_same_privacy_meta_sibling",
                _row(
                    "ev-afloatm",
                    content=None,
                    attributes=json.dumps({"model": "m1", "privacy_mode": "metadata_only"}),
                ),
                _row(
                    "ev-afloatm",
                    content=None,
                    attributes=json.dumps({"model": "m2", "privacy_mode": "metadata_only"}),
                ),
                False,
            ),
        ):
            with self.subTest(case=label):
                self._fresh()
                bid = f"20261231T011200Z-{label[-6:]}"
                b0 = self._envelope(f"{bid}-b000-{'0' * 16}.json", [b0_row])
                self._envelope(f"{bid}-b001-{'1' * 16}.json", [b1_row])
                denied = ("status", 403, _error(403, "Access Denied: Job", "accessDenied"))
                self.server.faults["upload"].append(_UNAVAILABLE)
                self.server.faults["job"].extend([denied] * 40)
                self._run(max_retry_age_s=1500, force=True)
                self.assertIsNotNone(self._manifest())
                os.unlink(b0)
                for _ in range(4):
                    if self._manifest() is None:
                        break
                    self.clock.advance(700)
                    self._run(max_retry_age_s=1500, force=True)
                self.server.faults.clear()
                self.assertIsNone(self._manifest())
                batch0 = self._record()["batches"][0]
                self.assertEqual(batch0["outcome"], "uncertain")
                if expect_claimed:
                    self.assertNotIn("copied", batch0["files"][0])
                    self.assertEqual([copy["rows"] for copy in self._uncertain()], [[b1_row]])
                else:
                    self.assertEqual(batch0["files"][0].get("copied"), "")
                    copies = self._uncertain()
                    self.assertEqual([copy["rows"] for copy in copies], [[b1_row]])
                    self.assertIn("may have loaded another version", copies[0]["reason"])

        # Cross-privacy outbox recovery on the same <bid> still matches across a privacy switch.
        for label, first_attrs, second_content, second_attrs in (
            (
                "full_dl_then_meta_same_bid_skips",
                json.dumps({"model": "test-model", "privacy_mode": "full"}),
                None,
                json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
            ),
            (
                "meta_dl_then_full_same_bid_skips",
                json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
                json.dumps({"text": "full-recovered"}),
                json.dumps({"model": "test-model", "privacy_mode": "full"}),
            ),
        ):
            with self.subTest(case=label):
                self._fresh()
                bid = f"20261231T011500Z-{label[:4]}"
                r1 = _row(
                    "ev-xpriv",
                    content=None if "meta_dl" in label else json.dumps({"text": "full-dl"}),
                    attributes=first_attrs,
                )
                r2 = _row("ev-xpriv", content=second_content, attributes=second_attrs)
                self._envelope(f"{bid}-b000-{'0' * 16}.json", [r1])
                self.server.reply_done = True
                self.server.next_job_errors = [_ACCESS_DENIED]
                self.assertEqual(self._run(force=True), _DONE)
                self.assertEqual(len(self._dead_letters()), 1)
                self._envelope(f"{bid}-b000-{'1' * 16}.json", [r2])
                res = self._run(force=True)
                self.assertEqual(res, _DONE)
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(len(self._uploads()), 1)

    def test_cross_privacy_replay_quarantine_timestamp_parked_siblings_and_pre_switch_dl(
        self,
    ) -> None:
        full_v1 = _row(
            "ev-r3",
            content=json.dumps({"text": "FULL_V1"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        full_v2 = _row(
            "ev-r3",
            content=json.dumps({"text": "FULL_V2"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        full_parts = _row(
            "ev-r3",
            content=json.dumps({"text": "FULL_PARTS"}),
            content_parts=[{"text": "part-1"}],
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        meta_v1 = _row(
            "ev-r3",
            content=None,
            attributes=json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
        )
        meta_v2 = _row(
            "ev-r3",
            content=None,
            attributes=json.dumps({"model": "other-model", "privacy_mode": "metadata_only"}),
        )

        def quarantine_at(wall_s: float, row: dict[str, Any]) -> Path:
            with (
                mock.patch.object(spool.time, "time", return_value=wall_s),
                mock.patch.object(spool.time, "time_ns", return_value=int(wall_s * 1_000_000_000)),
            ):
                return spool.quarantine_rows(
                    self.dest, self._envelope_dict([row]), [row], "insertAll_rejected"
                )

        # Trigger 2a: post-load spool.quarantine_rows replay (quarantined_at stripped by
        # spool.replay_dead_letters) must upload/delegate in both privacy directions.
        for label, first_row, post_row, expect_delegate in (
            ("meta_loaded_then_full_quarantined_replayed", meta_v1, full_v1, False),
            ("meta_loaded_then_full_parts_quarantined_replayed", meta_v1, full_parts, True),
            ("full_loaded_then_meta_quarantined_replayed", full_v1, meta_v1, False),
        ):
            with self.subTest(case=label):
                self._fresh()
                self._envelope("seed.json", [first_row])
                self.server.reply_done = True
                self.assertEqual(self._run(force=True), _DONE)
                self.clock.advance(120)
                quarantine_at(self.clock.wall, post_row)
                self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
                res = self._run(force=True)
                self.assertEqual(res.rows_already_loaded, 0)
                if expect_delegate:
                    self.assertEqual(len(res.delegate), 1)
                    self.assertEqual(len(self._uploads()), 1)
                else:
                    self.assertEqual(res.delegate, ())
                    self.assertEqual(self._pending_names(), [])
                    self.assertEqual(len(self._uploads()), 2)

        # Trigger 2b: post-load parked load-uncertain sibling replay must still upload after
        # the primary uncertain digest loads and is_over evicts the uncertain entry (both modes).
        for label, seed_row, unc_primary, unc_parked in (
            ("meta_loaded_then_full_v1_uncertain_and_full_v2_parked", meta_v1, full_v1, full_v2),
            ("full_loaded_then_meta_v1_uncertain_and_meta_v2_parked", full_v1, meta_v1, meta_v2),
        ):
            with self.subTest(case=label):
                self._fresh()
                self._envelope("seed.json", [seed_row])
                self.server.reply_done = True
                self.assertEqual(self._run(force=True), _DONE)
                self.clock.advance(60)
                self._end_uncertain(self._envelope("u1.json", [unc_primary]))
                self._envelope("u2.json", [unc_parked])
                self.assertEqual(self._run(enabled=False), _DONE)
                self.assertEqual(len(self._uncertain_files()), 2)
                released = self._released()
                self.assertEqual(len(released), 2)
                primary_replay = next(
                    p for p in released if json.loads(p.read_bytes())["rows"] == [unc_primary]
                )
                parked_replay = next(p for p in released if p != primary_replay)
                first_p = self.dest / f"replay-{'0' * 32}.json"
                second_p = self.dest / f"replay-{'f' * 32}.json"
                os.replace(primary_replay, first_p)
                os.replace(parked_replay, second_p)
                self._age(first_p, 400)
                self._age(second_p, 400)
                self.server.reply_done = True
                uploads_before = len(self._uploads())
                res = self._run(force=True)
                self.assertEqual(res, _DONE)
                self.assertEqual(res.rows_already_loaded, 0)
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(len(self._uploads()), uploads_before + 2)

        # Negative control for 2b: a pre-switch resolved uncertain job's parked sibling must
        # still be skipped after a subsequent cross-privacy load.
        with self.subTest(case="pre_switch_resolved_uncertain_parked_sibling_skips"):
            self._fresh()
            self._end_uncertain(self._envelope("u1.json", [full_v1]))
            self._envelope("u2.json", [full_v2])
            self.assertEqual(self._run(enabled=False), _DONE)
            unc_files = self._uncertain_files()
            self.assertEqual(len(unc_files), 2)
            primary_unc = next(
                p for p in unc_files if json.loads(p.read_bytes())["rows"] == [full_v1]
            )
            parked_unc = next(p for p in unc_files if p != primary_unc)
            dl_dir = spool.dead_letter_dir(self.dest)
            spool.ensure_secure_dir(dl_dir, root_boundary=self.dest)
            # Release primary only -> loads full_v1 and resolves the uncertain batch.
            os.replace(primary_unc, dl_dir / primary_unc.name)
            self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            # Switch to metadata_only and load meta_v1.
            self.clock.advance(100)
            self._envelope("meta.json", [meta_v1])
            self.assertEqual(self._run(force=True), _DONE)
            uploads_before = len(self._uploads())
            # Now release the pre-switch parked full_v2 copy: must be suppressed.
            os.replace(parked_unc, dl_dir / parked_unc.name)
            self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
            res = self._run(force=True)
            self.assertEqual(res.rows_already_loaded, 1)
            self.assertEqual(self._pending_names(), [])
            self.assertEqual(len(self._uploads()), uploads_before)

        # Trigger 2c: pre-switch load-job dead_letter replay MUST be suppressed after privacy
        # switch (both via spool.replay_dead_letters and same-tick hand-restore).
        for label, first_row, second_row, hand_restore_same_tick in (
            ("pre_switch_full_load_dl_then_meta_replayed", full_v1, meta_v1, False),
            ("pre_switch_full_load_dl_then_meta_hand_restored_same_tick", full_v1, meta_v1, True),
            ("pre_switch_meta_load_dl_then_full_replayed", meta_v1, full_v1, False),
        ):
            with self.subTest(case=label):
                self._fresh()
                self._envelope("pre.json", [first_row])
                self.server.reply_done = True
                self.server.next_job_errors = [_ACCESS_DENIED]
                self.assertEqual(self._run(force=True), _DONE)
                dls = sorted(spool.dead_letter_dir(self.dest).glob("dl-*.json"))
                self.assertEqual(len(dls), 1)
                if not hand_restore_same_tick:
                    self.clock.advance(100)
                self._envelope("post.json", [second_row])
                self.assertEqual(self._run(force=True), _DONE)
                uploads_before = len(self._uploads())
                if hand_restore_same_tick:
                    os.replace(dls[0], self.dest / dls[0].name)
                else:
                    self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
                res = self._run(force=True)
                self.assertEqual(res.rows_already_loaded, 1)
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(len(self._uploads()), uploads_before)
                if first_row is full_v1:
                    with self.server.lock:
                        self.assertNotIn(
                            {"text": "FULL_V1"}, [r.get("content") for r in self.server.table]
                        )

        # Trigger 2d: max (not min) completed_at across multiple loads of the same mode,
        # plus equal-tick post-load quarantine (quarantined_at == completed_at).
        for label, m1, cross_row, m2, mode in (
            ("meta_full_quarantine_meta_replay_skips", meta_v1, full_v1, meta_v2, "spool_dl"),
            ("meta_full_hand_restore_meta_skips", meta_v1, full_v1, meta_v2, "hand_restore"),
            ("meta_full_load_dl_meta_replay_skips", meta_v1, full_v1, meta_v2, "load_dl"),
            ("full_meta_quarantine_full_replay_skips", full_v1, meta_v1, full_v2, "spool_dl"),
            ("full_meta_hand_restore_full_skips", full_v1, meta_v1, full_v2, "hand_restore"),
            ("full_meta_load_dl_full_replay_skips", full_v1, meta_v1, full_v2, "load_dl"),
        ):
            with self.subTest(case=label):
                self._fresh()
                self._envelope("first.json", [m1])
                self.server.reply_done = True
                self.assertEqual(self._run(force=True), _DONE)
                self.clock.advance(100)
                t_mid = self.clock.wall
                if mode == "spool_dl":
                    quarantine_at(t_mid, cross_row)
                elif mode == "load_dl":
                    self._envelope("mid.json", [cross_row])
                    self.server.next_job_errors = [_ACCESS_DENIED]
                    self.assertEqual(self._run(force=True), _DONE)
                self.clock.advance(100)
                self._envelope("second.json", [m2])
                self.assertEqual(self._run(force=True), _DONE)
                uploads_before = len(self._uploads())
                if mode == "hand_restore":
                    self._envelope("restored.json", [cross_row], quarantined_at=t_mid)
                else:
                    self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
                res = self._run(force=True)
                self.assertEqual(res.rows_already_loaded, 1)
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(len(self._uploads()), uploads_before)

        for label, first_row, second_row, via_spool_dl in (
            ("equal_tick_meta_then_full_hand_restored", meta_v1, full_v1, False),
            ("equal_tick_meta_then_full_spool_dl", meta_v1, full_v1, True),
            ("equal_tick_full_then_meta_hand_restored", full_v1, meta_v1, False),
            ("equal_tick_full_then_meta_spool_dl", full_v1, meta_v1, True),
        ):
            with self.subTest(case=label):
                self._fresh()
                self._envelope("seed.json", [first_row])
                self.server.reply_done = True
                self.assertEqual(self._run(force=True), _DONE)
                # Same wall-clock tick as completed_at: must upload.
                if via_spool_dl:
                    quarantine_at(self.clock.wall, second_row)
                    self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
                else:
                    self._envelope("restored.json", [second_row], quarantined_at=self.clock.wall)
                res = self._run(force=True)
                self.assertEqual(res.rows_already_loaded, 0)
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(len(self._uploads()), 2)

    def test_same_destination_deferral_preserves_fifo_order_without_premature_split(
        self,
    ) -> None:
        v0, v1, v2 = self._version("v0"), self._version("v1"), self._version("v2")

        # Trigger 1: row_id in taken defers same-destination file without splitting on disk.
        for label, second_name, extra in (
            ("plain_file_taken_deferral", "zzzz-second.json", {}),
            (
                "replay_file_taken_deferral",
                f"replay-{'z' * 32}.json",
                {"replayed_from": "dl-orig.json"},
            ),
        ):
            with self.subTest(case=label):
                self._fresh()
                self._envelope("001-first.json", [v0])
                self._envelope(second_name, [v1, v2], **extra)
                self.server.running_gets = 100
                self._run(force=True, deadline_in=40)
                self.assertEqual(sorted(self._pending_names()), sorted(["001-first.json", second_name]))
                self.assertEqual(
                    len(json.loads((self.dest / second_name).read_bytes())["rows"]), 2
                )
                self.server.running_gets = 0
                self.server.reply_done = True
                self._until_quiet(force=True)
                uploaded = [[self._text(r) for r in u["rows"]] for u in self._uploads()]
                self.assertEqual(uploaded, [["v0"], ["v1"], ["v2"]])

        # Trigger 2: max_bytes deferral (MIN_MAX_BYTES = 65536) defers same-destination file
        # without splitting on disk, preserving full=True sealing (even when batch 1 alone is
        # below max_bytes and not aged, and stopping before later files) and [v1, v2] FIFO order.
        with self.subTest(case="max_bytes_deferral_no_premature_split_and_fifo"):
            self._fresh()
            big_row = _row("other-big", content=json.dumps({"text": "X" * 40000}))
            big_v1 = _row("step-7", content=json.dumps({"text": "v1-" + ("Y" * 30000)}))
            small_v2 = self._version("v2")
            tail_row = _row("other-tail", content=json.dumps({"text": "tail"}))
            for name, rows in (
                ("001-big.json", [big_row]),
                ("zzzz-second.json", [big_v1, small_v2]),
                ("zzzz-third.json", [tail_row]),
            ):
                p = self._envelope(name, rows)
                os.utime(p, (self.clock.wall, self.clock.wall))
            self.cfg.load_job_max_bytes = batch_exporter.MIN_MAX_BYTES
            self.server.running_gets = 100
            # force=False verifies _collect returns full=True on _BATCH_FULL and does not
            # skip past zzzz-second.json to admit zzzz-third.json into Batch 1.
            self._run(force=False, deadline_in=40)
            manifest = self._manifest()
            self.assertIsNotNone(manifest)
            assert manifest is not None
            self.assertEqual([f["name"] for f in manifest["files"]], ["001-big.json"])
            self.assertEqual(
                sorted(self._pending_names()),
                ["001-big.json", "zzzz-second.json", "zzzz-third.json"],
            )
            self.assertEqual(
                len(json.loads((self.dest / "zzzz-second.json").read_bytes())["rows"]), 2
            )
            self.server.running_gets = 0
            self.server.reply_done = True
            self._until_quiet(force=True)
            step7_uploads = [
                self._text(r)[:2]
                for u in self._uploads()
                for r in u["rows"]
                if r.get("event_id") == "step-7"
            ]
            self.assertEqual(step7_uploads, ["v1", "v2"])

    def test_metadata_only_to_full_outbox_symmetry_and_non_outbox_backfill(self) -> None:
        meta_v1 = _row(
            "ev-sym",
            content=None,
            attributes=json.dumps({"model": "m1", "privacy_mode": "metadata_only"}),
        )
        meta_v2 = _row(
            "ev-sym",
            content=None,
            attributes=json.dumps({"model": "m2", "privacy_mode": "metadata_only"}),
        )
        full_v0 = _row(
            "ev-sym",
            content=json.dumps({"text": "full-v0"}),
            attributes=json.dumps({"model": "m0", "privacy_mode": "full"}),
        )
        full_v2 = _row(
            "ev-sym",
            content=json.dumps({"text": "full-v2"}),
            attributes=json.dumps({"model": "m2", "privacy_mode": "full"}),
        )

        # Mirror of split_outbox_adrift_uncertain_metadata_only_other_bid:
        # bid-b000 loads v1_meta, bid-s... ends uncertain with copied="",
        # then otherbid-b000 arrives with [v1_meta, v2_full] -> v2_full must park
        # in load-uncertain/, not be silently dropped as already loaded.
        with self.subTest(case="split_outbox_adrift_uncertain_meta_to_full_other_bid"):
            self._fresh()
            bid = "20261231T020000Z-metasym"
            src_name = f"{bid}-b000-{'0' * 16}.json"
            self._envelope(src_name, [meta_v1, meta_v2])
            denied = ("status", 403, _error(403, "Access Denied: Job", "accessDenied"))
            self.server.reply_done = True
            self.server.faults["upload"].extend([None, _UNAVAILABLE])
            self.server.faults["job"].extend([denied] * 40)
            self._run(max_retry_age_s=1500, force=True)
            manifest = self._manifest()
            self.assertIsNotNone(manifest)
            assert manifest is not None
            split_name = manifest["files"][0]["name"]
            self.assertEqual(batch_exporter._outbox_batch_prefix(split_name), bid)
            os.unlink(self.dest / split_name)
            for _ in range(4):
                self.clock.advance(700)
                self._run(max_retry_age_s=1500, force=True)
            self.server.faults.clear()
            self.assertIsNone(self._manifest())
            batches = self._record()["batches"]
            self.assertEqual([b["outcome"] for b in batches], ["loaded", "uncertain"])
            self.assertEqual(batches[1]["files"][0].get("copied"), "")

            repub_name = f"20261231T020500Z-otherbid-b000-{'1' * 16}.json"
            self._envelope(repub_name, [meta_v1, full_v2])
            res = self._run(enabled=False)
            self.assertEqual(res.delegate, ())
            self.assertEqual(res.rows_already_loaded, 1)
            self.assertEqual(self._pending_names(), [])
            self.assertEqual([copy["rows"] for copy in self._uncertain()], [[full_v2]])

        # Non-outbox CLI metadata_only backfill followed by fresh full outbox must NOT drop.
        for enabled in (False, True):
            with self.subTest(case="non_outbox_meta_then_fresh_full_outbox", enabled=enabled):
                self._fresh()
                self._envelope("1735536000000000000-1-abcd1234.json", [meta_v1])
                self.server.reply_done = True
                self.assertEqual(self._run(force=True), _DONE)
                self.assertEqual(len(self._uploads()), 1)
                fresh_outbox = self._envelope(
                    f"20261231T021000Z-otherbid-b000-{'1' * 16}.json", [full_v2]
                )
                res = self._run(enabled=enabled, force=True)
                self.assertEqual(res.rows_already_loaded, 0)
                if enabled:
                    self.assertEqual(res.delegate, ())
                    self.assertEqual(self._pending_names(), [])
                    self.assertEqual(len(self._uploads()), 2)
                else:
                    self.assertEqual(res.delegate, (fresh_outbox,))
                    self.assertEqual(len(self._uploads()), 1)

        # An earlier non-blocked full outbox + later non-outbox CLI metadata_only load must NOT
        # spoof a loaded metadata_only outbox when a fresh full outbox arrives.
        with self.subTest(case="full_outbox_plus_cli_meta_does_not_spoof_meta_outbox"):
            self._fresh()
            self._envelope(f"20261231T021500Z-fullbid-b000-{'0' * 16}.json", [full_v0])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            self.clock.advance(60)
            self._envelope("1735536000000000001-1-abcd1234.json", [meta_v1])
            self.assertEqual(self._run(force=True), _DONE)
            self.clock.advance(60)
            self._envelope(f"20261231T021700Z-nextbid-b000-{'2' * 16}.json", [full_v2])
            res = self._run(force=True)
            self.assertEqual(res.rows_already_loaded, 0)
            self.assertEqual(self._pending_names(), [])
            self.assertEqual(len(self._uploads()), 3)

    def test_co_released_uncertain_parked_siblings_and_co_pending_cross_privacy_replays(
        self,
    ) -> None:
        full_orig = _row(
            "ev-r4",
            content=json.dumps({"text": "FULL_ORIG"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        full_upgraded = _row(
            "ev-r4",
            content=json.dumps({"text": "FULL_UPGRADED"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        full_secret = _row(
            "ev-r4",
            content=json.dumps({"text": "SECRET_PRE_DOWNGRADE"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        meta_v1 = _row(
            "ev-r4",
            content=None,
            attributes=json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
        )

        def quarantine_at(wall_s: float, row: dict[str, Any], **extra: Any) -> Path:
            env = dict(self._envelope_dict([row]), **extra)
            with (
                mock.patch.object(spool.time, "time", return_value=wall_s),
                mock.patch.object(spool.time, "time_ns", return_value=int(wall_s * 1_000_000_000)),
            ):
                return spool.quarantine_rows(self.dest, env, [row], "insertAll_rejected")

        def force_replay_order(released: list[Path], first_row: dict[str, Any]) -> None:
            first_src = next(
                p for p in released if json.loads(p.read_bytes())["rows"] == [first_row]
            )
            others = [p for p in released if p != first_src]
            ordered = [first_src] + others
            for idx, src in enumerate(ordered):
                dst = self.dest / f"replay-{idx:032x}.json"
                os.replace(src, dst)
                self._age(dst, 400)

        # Trigger 1a & 1b: uncertain primary + post-switch parked load-uncertain sibling
        # released together must preserve BOTH rows in both directions and both sort orders.
        for label, primary_row, parked_row in (
            ("meta_uncertain_then_full_parked", meta_v1, full_upgraded),
            ("full_uncertain_then_meta_parked", full_orig, meta_v1),
        ):
            for order_label, first_row in (
                ("primary_first", primary_row),
                ("parked_first", parked_row),
            ):
                with self.subTest(case=f"{label}_{order_label}"):
                    self._fresh()
                    self._end_uncertain(self._envelope("u1.json", [primary_row]))
                    self.clock.advance(120)
                    self._envelope("u2.json", [parked_row])
                    self.assertEqual(self._run(enabled=False), _DONE)
                    unc_files = self._uncertain_files()
                    self.assertEqual(len(unc_files), 2)
                    parked_file = next(
                        p for p in unc_files if json.loads(p.read_bytes())["rows"] == [parked_row]
                    )
                    self.assertRegex(
                        parked_file.name, r"^lu-[0-9]{20}-[0-9a-f]{32}\.json\Z"
                    )
                    self.clock.advance(120)
                    released = self._released()
                    self.assertEqual(len(released), 2)
                    force_replay_order(released, first_row)
                    uploads_before = len(self._uploads())
                    self.server.reply_done = True
                    res = self._run(force=True)
                    self.assertEqual(res, _DONE)
                    self.assertEqual(res.rows_already_loaded, 0)
                    self.assertEqual(self._pending_names(), [])
                    self.assertEqual(self._dead_letters(), [])
                    self.assertEqual(self._uncertain(), [])
                    self.assertEqual(len(self._uploads()), uploads_before + 2)
                    with self.server.lock:
                        got = [
                            (
                                r.get("content"),
                                (
                                    json.loads(r["attributes"])
                                    if isinstance(r.get("attributes"), str)
                                    else r.get("attributes", {})
                                ).get("privacy_mode"),
                            )
                            for r in self.server.table
                        ]
                    self.assertEqual(len(got), 2)
                    self.assertIn((None, "metadata_only"), got)
                    expected_text = (
                        "FULL_UPGRADED" if primary_row is meta_v1 else "FULL_ORIG"
                    )
                    self.assertIn(({"text": expected_text}, "full"), got)

        # Trigger 1c: partial release of parked metadata_only while primary full uncertain
        # stays parked, followed by post-load full parked behind the same job, then release both.
        with self.subTest(case="partial_release_parked_meta_then_later_full_parked"):
            self._fresh()
            self._end_uncertain(self._envelope("u0.json", [full_orig]))
            self.clock.advance(50)
            self._envelope("m1.json", [meta_v1])
            self.assertEqual(self._run(enabled=False), _DONE)
            unc_files = self._uncertain_files()
            self.assertEqual(len(unc_files), 2)
            parked_meta = next(
                p for p in unc_files if json.loads(p.read_bytes())["rows"] == [meta_v1]
            )
            dl_dir = spool.dead_letter_dir(self.dest)
            spool.ensure_secure_dir(dl_dir, root_boundary=self.dest)
            self.clock.advance(50)
            os.replace(parked_meta, dl_dir / parked_meta.name)
            self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            # Now switch back to full and park FULL_UPGRADED behind the still-unresolved job_0.
            self.clock.advance(100)
            self._envelope("f2.json", [full_upgraded])
            self.assertEqual(self._run(enabled=False), _DONE)
            self.assertEqual(len(self._uncertain_files()), 2)
            self.clock.advance(100)
            released = self._released()
            self.assertEqual(len(released), 2)
            force_replay_order(released, full_orig)
            res = self._run(force=True)
            self.assertEqual(res, _DONE)
            self.assertEqual(res.rows_already_loaded, 0)
            self.assertEqual(self._pending_names(), [])
            with self.server.lock:
                contents = [r.get("content") for r in self.server.table]
            self.assertIn(None, contents)
            self.assertIn({"text": "FULL_ORIG"}, contents)
            self.assertIn({"text": "FULL_UPGRADED"}, contents)

        # Trigger 2a: co-pending cross-privacy upgrade dead-letter replays (meta@t0 -> full@t1)
        # must upload BOTH rows under both SHA sort orders and both dead-letter origins.
        for dl_kind, gap_s in (
            ("load_job_dl", 120),
            ("load_job_dl_same_tick", 0),
            ("spool_quarantine_dl", 120),
        ):
            for order_label, first_row in (
                ("meta_first", meta_v1),
                ("full_first", full_upgraded),
            ):
                with self.subTest(case=f"co_pending_upgrade_{dl_kind}_{order_label}"):
                    self._fresh()
                    if dl_kind.startswith("load_job_dl"):
                        self._envelope("a.json", [meta_v1])
                        self.server.reply_done = True
                        self.server.next_job_errors = [_ACCESS_DENIED]
                        self.assertEqual(self._run(force=True), _DONE)
                        self.clock.advance(gap_s)
                        self._envelope("b.json", [full_upgraded])
                        self.server.next_job_errors = [_ACCESS_DENIED]
                        self.assertEqual(self._run(force=True), _DONE)
                    else:
                        quarantine_at(self.clock.wall, meta_v1)
                        self.clock.advance(gap_s)
                        quarantine_at(self.clock.wall, full_upgraded)
                    self.clock.advance(120)
                    self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 2)
                    replays = sorted(self.dest.glob("replay-*.json"))
                    self.assertEqual(len(replays), 2)
                    force_replay_order(replays, first_row)
                    uploads_before = len(self._uploads())
                    self.server.reply_done = True
                    res = self._run(force=True)
                    self.assertEqual(res, _DONE)
                    self.assertEqual(res.rows_already_loaded, 0)
                    self.assertEqual(self._pending_names(), [])
                    self.assertEqual(len(self._uploads()), uploads_before + 2)
                    with self.server.lock:
                        got = [
                            (
                                r.get("content"),
                                (
                                    json.loads(r["attributes"])
                                    if isinstance(r.get("attributes"), str)
                                    else r.get("attributes", {})
                                ).get("privacy_mode"),
                            )
                            for r in self.server.table
                        ]
                    self.assertEqual(
                        got, [(None, "metadata_only"), ({"text": "FULL_UPGRADED"}, "full")]
                    )

        # Trigger 2b: co-pending cross-privacy downgrade dead-letter replays (full@t0 -> meta@t1)
        # must NEVER upload SECRET_PRE_DOWNGRADE under either SHA sort order or dead-letter origin.
        for dl_kind, gap_s in (
            ("load_job_dl", 120),
            ("load_job_dl_same_tick", 0),
            ("spool_quarantine_dl", 120),
        ):
            for order_label, first_row in (
                ("full_first", full_secret),
                ("meta_first", meta_v1),
            ):
                with self.subTest(case=f"co_pending_downgrade_{dl_kind}_{order_label}"):
                    self._fresh()
                    if dl_kind.startswith("load_job_dl"):
                        self._envelope("a.json", [full_secret])
                        self.server.reply_done = True
                        self.server.next_job_errors = [_ACCESS_DENIED]
                        self.assertEqual(self._run(force=True), _DONE)
                        self.clock.advance(gap_s)
                        self._envelope("b.json", [meta_v1])
                        self.server.next_job_errors = [_ACCESS_DENIED]
                        self.assertEqual(self._run(force=True), _DONE)
                    else:
                        quarantine_at(self.clock.wall, full_secret)
                        self.clock.advance(gap_s)
                        quarantine_at(self.clock.wall, meta_v1)
                    self.clock.advance(120)
                    self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 2)
                    replays = sorted(self.dest.glob("replay-*.json"))
                    self.assertEqual(len(replays), 2)
                    force_replay_order(replays, first_row)
                    uploads_before = len(self._uploads())
                    self.server.reply_done = True
                    res = self._run(force=True)
                    self.assertEqual(res, _DONE)
                    self.assertEqual(res.rows_already_loaded, 1)
                    self.assertEqual(self._pending_names(), [])
                    self.assertEqual(len(self._uploads()), uploads_before + 1)
                    with self.server.lock:
                        got = [
                            (
                                r.get("content"),
                                (
                                    json.loads(r["attributes"])
                                    if isinstance(r.get("attributes"), str)
                                    else r.get("attributes", {})
                                ).get("privacy_mode"),
                            )
                            for r in self.server.table
                        ]
                    self.assertEqual(got, [(None, "metadata_only")])

        # Trigger 2c: co-pending triple oscillation (full@t0 -> meta@t1 -> full_upgraded@t2):
        # meta@t1 suppresses full@t0, then full_upgraded@t2 uploads.
        with self.subTest(case="co_pending_triple_oscillation_suppresses_pre_downgrade_full"):
            self._fresh()
            quarantine_at(self.clock.wall, full_secret)
            self.clock.advance(100)
            quarantine_at(self.clock.wall, meta_v1)
            self.clock.advance(100)
            quarantine_at(self.clock.wall, full_upgraded)
            self.clock.advance(100)
            self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 3)
            replays = sorted(self.dest.glob("replay-*.json"))
            self.assertEqual(len(replays), 3)
            force_replay_order(replays, full_secret)
            self.server.reply_done = True
            res = self._run(force=True)
            self.assertEqual(res, _DONE)
            self.assertEqual(res.rows_already_loaded, 1)
            self.assertEqual(self._pending_names(), [])
            with self.server.lock:
                got = [
                    (
                        r.get("content"),
                        (
                            json.loads(r["attributes"])
                            if isinstance(r.get("attributes"), str)
                            else r.get("attributes", {})
                        ).get("privacy_mode"),
                    )
                    for r in self.server.table
                ]
            self.assertEqual(
                got, [(None, "metadata_only"), ({"text": "FULL_UPGRADED"}, "full")]
            )

        # Trigger 2d: pre-switch load-job dl-<32hex>.json re-quarantined post-switch by
        # insertAll into dl-<post_ns>-...json must resolve to its earliest origin (t0) and skip.
        with self.subTest(case="pre_switch_load_dl_requarantined_post_switch_skips"):
            self._fresh()
            self._envelope("pre.json", [full_secret])
            self.server.reply_done = True
            self.server.next_job_errors = [_ACCESS_DENIED]
            self.assertEqual(self._run(force=True), _DONE)
            dls = sorted(spool.dead_letter_dir(self.dest).glob("dl-*.json"))
            self.assertEqual(len(dls), 1)
            load_dl_name = dls[0].name
            os.unlink(dls[0])
            self.clock.advance(120)
            self._envelope("post_meta.json", [meta_v1])
            self.assertEqual(self._run(force=True), _DONE)
            self.clock.advance(60)
            quarantine_at(self.clock.wall, full_secret, replayed_from=load_dl_name)
            self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
            uploads_before = len(self._uploads())
            res = self._run(force=True)
            self.assertEqual(res, _DONE)
            self.assertEqual(res.rows_already_loaded, 1)
            self.assertEqual(self._pending_names(), [])
            self.assertEqual(len(self._uploads()), uploads_before)

        # Trigger 2e: under force=False, an older-mtime pre-downgrade full replay must NOT
        # leapfrog a newer-mtime co-pending metadata_only replay waiting for batch interval.
        with self.subTest(case="co_pending_downgrade_force_false_no_mtime_leapfrog"):
            self._fresh()
            quarantine_at(self.clock.wall, full_secret)
            self.clock.advance(120)
            quarantine_at(self.clock.wall, meta_v1)
            self.clock.advance(120)
            self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 2)
            replays = sorted(self.dest.glob("replay-*.json"))
            self.assertEqual(len(replays), 2)
            full_p = next(
                p for p in replays if json.loads(p.read_bytes())["rows"] == [full_secret]
            )
            meta_p = next(p for p in replays if p != full_p)
            # Make full_p aged/due while meta_p is fresh/not-yet-due.
            self._age(full_p, 400)
            os.utime(meta_p, (self.clock.wall, self.clock.wall))
            self.server.reply_done = True
            res = self._run(force=False)
            self.assertTrue(res.waiting)
            self.assertEqual(len(self._uploads()), 0)
            # Once the batch interval elapses, meta_v1 loads first and suppresses full_secret.
            self.clock.advance(self.cfg.load_job_interval_s + 5)
            self._until_quiet(force=False)
            self.assertEqual(len(self._uploads()), 1)
            with self.server.lock:
                got = [
                    (
                        r.get("content"),
                        (
                            json.loads(r["attributes"])
                            if isinstance(r.get("attributes"), str)
                            else r.get("attributes", {})
                        ).get("privacy_mode"),
                    )
                    for r in self.server.table
                ]
            self.assertEqual(got, [(None, "metadata_only")])

        # Schema validation for optional origin_at in .load_completed.json and manifests.
        with self.subTest(case="origin_at_validation_accepts_finite_rejects_corrupt"):
            base_entry = {
                "name": "replay-a.json",
                "rows_sha256": "0" * 64,
                "rows": 1,
                "row_ids": "0" * batch_exporter.ROW_ID_HEX,
            }
            self.assertTrue(batch_exporter._rows_listed(base_entry))
            self.assertTrue(batch_exporter._rows_listed(dict(base_entry, origin_at=1700000000.5)))
            for bad_val in (True, False, "1700000000", float("nan"), float("inf"), None, []):
                self.assertFalse(batch_exporter._rows_listed(dict(base_entry, origin_at=bad_val)))

    def test_privacy_mode_oscillation_allows_live_same_mode_outbox_updates(self) -> None:
        meta_v1 = _row(
            "ev-osc",
            content=None,
            attributes=json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
        )
        meta_v2 = _row(
            "ev-osc",
            content=None,
            attributes=json.dumps({"model": "other-model", "privacy_mode": "metadata_only"}),
        )
        full_v1 = _row(
            "ev-osc",
            content=json.dumps({"text": "FULL_V1"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        full_v2 = _row(
            "ev-osc",
            content=json.dumps({"text": "FULL_V2"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )

        # Direction 1: metadata_only outbox -> full load -> live full outbox update must upload.
        for gap_s in (60, 0):
            with self.subTest(case="upgrade_oscillation_meta_to_full_to_full_outbox", gap_s=gap_s):
                self._fresh()
                self._envelope(f"20261231T030000Z-bid0-b000-{'0' * 16}.json", [meta_v1])
                self.server.reply_done = True
                self.assertEqual(self._run(force=True), _DONE)
                self.clock.advance(gap_s)
                self._envelope("1735536000000000000-1-abcd1234.json", [full_v1])
                self.assertEqual(self._run(force=True), _DONE)
                self.clock.advance(gap_s)
                self._envelope(f"20261231T030200Z-bid2-b000-{'2' * 16}.json", [full_v2])
                res = self._run(force=True)
                self.assertEqual(res, _DONE)
                self.assertEqual(res.rows_already_loaded, 0)
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(len(self._uploads()), 3)
                with self.server.lock:
                    contents = [r.get("content") for r in self.server.table]
                self.assertEqual(contents, [None, {"text": "FULL_V1"}, {"text": "FULL_V2"}])

        # Direction 2: full outbox -> metadata_only load -> live metadata_only outbox must upload.
        for gap_s in (60, 0):
            with self.subTest(case="downgrade_oscillation_full_to_meta_to_meta_outbox", gap_s=gap_s):
                self._fresh()
                self._envelope(f"20261231T031000Z-bid0-b000-{'0' * 16}.json", [full_v1])
                self.server.reply_done = True
                self.assertEqual(self._run(force=True), _DONE)
                self.clock.advance(gap_s)
                self._envelope("1735536000000000001-1-abcd1234.json", [meta_v1])
                self.assertEqual(self._run(force=True), _DONE)
                self.clock.advance(gap_s)
                self._envelope(f"20261231T031200Z-bid2-b000-{'2' * 16}.json", [meta_v2])
                res = self._run(force=True)
                self.assertEqual(res, _DONE)
                self.assertEqual(res.rows_already_loaded, 0)
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(len(self._uploads()), 3)
                with self.server.lock:
                    got = [
                        (
                            r.get("content"),
                            (
                                json.loads(r["attributes"])
                                if isinstance(r.get("attributes"), str)
                                else r.get("attributes", {})
                            ).get("model"),
                        )
                        for r in self.server.table
                    ]
                self.assertEqual(
                    got,
                    [({"text": "FULL_V1"}, "test-model"), (None, "test-model"), (None, "other-model")],
                )

        # Same-tick tie-breaking: the later batch_seq at identical wall clock time wins
        # as the latest loaded mode and suppresses stale opposite-mode outbox rewrites.
        with self.subTest(case="same_tick_full_then_meta_suppresses_stale_full_outbox"):
            self._fresh()
            self._envelope("1735536000000000010-0-abcd1234.json", [full_v1])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            # Same clock tick (no advance): metadata_only outbox loads as batch_seq=1.
            self._envelope(f"20261231T032000Z-bid1-b000-{'1' * 16}.json", [meta_v1])
            self.assertEqual(self._run(force=True), _DONE)
            self.assertEqual(len(self._uploads()), 2)
            self._envelope(f"20261231T032000Z-bid2-b000-{'2' * 16}.json", [full_v2])
            res = self._run(force=True)
            self.assertEqual(res, _DONE)
            self.assertEqual(res.rows_already_loaded, 1)
            self.assertEqual(self._pending_names(), [])
            self.assertEqual(len(self._uploads()), 2)

        with self.subTest(case="same_tick_meta_then_full_suppresses_stale_meta_outbox"):
            self._fresh()
            self._envelope("1735536000000000011-0-abcd1234.json", [meta_v1])
            self.server.reply_done = True
            self.assertEqual(self._run(force=True), _DONE)
            # Same clock tick (no advance): full outbox loads as batch_seq=1.
            self._envelope(f"20261231T032100Z-bid1-b000-{'1' * 16}.json", [full_v1])
            self.assertEqual(self._run(force=True), _DONE)
            self.assertEqual(len(self._uploads()), 2)
            self._envelope(f"20261231T032100Z-bid2-b000-{'2' * 16}.json", [meta_v2])
            res = self._run(force=True)
            self.assertEqual(res, _DONE)
            self.assertEqual(res.rows_already_loaded, 1)
            self.assertEqual(self._pending_names(), [])
            self.assertEqual(len(self._uploads()), 2)

    def test_delayed_oscillation_replay_suppressed_after_mode_re_enablement(self) -> None:
        full_secret = _row(
            "ev-osc-dl",
            content=json.dumps({"text": "SECRET_PRE_DOWNGRADE"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        full_live = _row(
            "ev-osc-dl",
            content=json.dumps({"text": "FULL_LIVE"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        full_post = _row(
            "ev-osc-dl",
            content=json.dumps({"text": "FULL_POST_DOWNGRADE"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        full_mm = _row(
            "ev-osc-dl",
            content=json.dumps({"text": "SECRET_MM"}),
            content_parts=[{"mime_type": "text/plain", "text": "SECRET_MM"}],
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        meta_v1 = _row(
            "ev-osc-dl",
            content=None,
            attributes=json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
        )
        meta_stale = _row(
            "ev-osc-dl",
            content=None,
            attributes=json.dumps({"model": "stale-model", "privacy_mode": "metadata_only"}),
        )
        meta_live = _row(
            "ev-osc-dl",
            content=None,
            attributes=json.dumps({"model": "live-model", "privacy_mode": "metadata_only"}),
        )

        def quarantine_at(wall_s: float, row: dict[str, Any]) -> Path:
            env = self._envelope_dict([row])
            with (
                mock.patch.object(spool.time, "time", return_value=wall_s),
                mock.patch.object(spool.time, "time_ns", return_value=int(wall_s * 1_000_000_000)),
            ):
                return spool.quarantine_rows(self.dest, env, [row], "insertAll_rejected")

        # Trigger 1: sequential full@t0 (dl) -> meta@t1 (loaded) -> full@t2 (loaded) -> replay dl@t0
        # under both spool.quarantine_rows and load-job dead_letter origins.
        for dl_kind in ("spool_quarantine", "load_job_dl"):
            with self.subTest(case=f"sequential_oscillation_{dl_kind}"):
                self._fresh()
                self.server.reply_done = True
                if dl_kind == "load_job_dl":
                    self._envelope("a.json", [full_secret])
                    self.server.next_job_errors = [_ACCESS_DENIED]
                    self.assertEqual(self._run(force=True), _DONE)
                else:
                    quarantine_at(self.clock.wall, full_secret)
                self.clock.advance(100)
                self._envelope("b.json", [meta_v1])
                self.assertEqual(self._run(force=True), _DONE)
                self.clock.advance(100)
                self._envelope("c.json", [full_live])
                self.assertEqual(self._run(force=True), _DONE)
                self.clock.advance(100)
                self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
                uploads_before = len(self._uploads())
                res = self._run(force=True)
                self.assertEqual(res, _DONE)
                self.assertEqual(res.rows_already_loaded, 1)
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(len(self._uploads()), uploads_before)
                with self.server.lock:
                    contents = [r.get("content") for r in self.server.table]
                self.assertEqual(contents, [None, {"text": "FULL_LIVE"}])

                # A post-downgrade full replay (t3 > t1) must still be preserved.
                quarantine_at(self.clock.wall, full_post)
                self.clock.advance(10)
                self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
                res_post = self._run(force=True)
                self.assertEqual(res_post, _DONE)
                self.assertEqual(res_post.rows_already_loaded, 0)
                with self.server.lock:
                    contents = [r.get("content") for r in self.server.table]
                self.assertEqual(
                    contents, [None, {"text": "FULL_LIVE"}, {"text": "FULL_POST_DOWNGRADE"}]
                )

        # Trigger 2: single-pass _BATCH_FULL split with meta@t1 already loaded and co-pending
        # live full@t2 + filler (triggers _BATCH_FULL before replay is screened) + stale replay@t0.
        with self.subTest(case="single_pass_batch_full_split_suppresses_stale_replay"):
            self._fresh()
            self.server.reply_done = True
            quarantine_at(self.clock.wall, full_secret)
            self.clock.advance(100)
            self._envelope("m.json", [meta_v1])
            self.assertEqual(self._run(force=True), _DONE)
            self.clock.advance(100)
            # File 1 (live full_big) fills Batch 1; File 2 (filler) hits _BATCH_FULL so
            # _collect returns before screening File 3 (replay full_secret@t0). Batch 1
            # loads full_big (updating non_meta_at > meta_at) before Batch 2 inspects replay.
            full_big_text = "FULL_LIVE_" + ("x" * batch_exporter.MIN_MAX_BYTES)
            full_big = _row(
                "ev-osc-dl",
                content=json.dumps({"text": full_big_text}),
                attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
            )
            filler_row = _row(
                "ev-osc-filler",
                content=json.dumps({"text": "FILLER"}),
                attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
            )
            live_path = self._envelope("1735536000000000000-0-live.json", [full_big])
            filler_path = self._envelope("1735536000000000001-1-filler.json", [filler_row])
            self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
            replays = sorted(self.dest.glob("replay-*.json"))
            self.assertEqual(len(replays), 1)
            self.assertLess(live_path.name, filler_path.name)
            self.assertLess(filler_path.name, replays[0].name)
            self.cfg.load_job_max_bytes = batch_exporter.MIN_MAX_BYTES
            res = self._run(force=True)
            self.assertEqual(res, _DONE)
            self.assertEqual(res.rows_already_loaded, 1)
            self.assertEqual(self._pending_names(), [])
            with self.server.lock:
                contents = [r.get("content") for r in self.server.table]
            self.assertEqual(contents, [None, {"text": full_big_text}, {"text": "FILLER"}])

        # Trigger 3: multimodal content_parts stale replay unlinked instead of delegated.
        with self.subTest(case="multimodal_stale_replay_unlinked_not_delegated"):
            self._fresh()
            self.server.reply_done = True
            quarantine_at(self.clock.wall, full_mm)
            self.clock.advance(100)
            self._envelope("m.json", [meta_v1])
            self.assertEqual(self._run(force=True), _DONE)
            self.clock.advance(100)
            self._envelope("f.json", [full_live])
            self.assertEqual(self._run(force=True), _DONE)
            self.clock.advance(100)
            self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
            res = self._run(force=True)
            self.assertEqual(res, _DONE)
            self.assertEqual(res.delegate, ())
            self.assertEqual(res.rows_already_loaded, 1)
            self.assertEqual(self._pending_names(), [])

        # Trigger 4: symmetric reverse oscillation meta_stale@t0 -> full@t1 -> meta_live@t2 -> replay@t0.
        with self.subTest(case="reverse_oscillation_stale_meta_suppressed"):
            self._fresh()
            self.server.reply_done = True
            quarantine_at(self.clock.wall, meta_stale)
            self.clock.advance(100)
            self._envelope("f.json", [full_live])
            self.assertEqual(self._run(force=True), _DONE)
            self.clock.advance(100)
            self._envelope("m.json", [meta_live])
            self.assertEqual(self._run(force=True), _DONE)
            self.clock.advance(100)
            self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
            uploads_before = len(self._uploads())
            res = self._run(force=True)
            self.assertEqual(res, _DONE)
            self.assertEqual(res.rows_already_loaded, 1)
            self.assertEqual(self._pending_names(), [])
            self.assertEqual(len(self._uploads()), uploads_before)
            with self.server.lock:
                models = [
                    (
                        json.loads(r["attributes"])
                        if isinstance(r.get("attributes"), str)
                        else r.get("attributes", {})
                    ).get("model")
                    for r in self.server.table
                ]
            self.assertEqual(models, ["test-model", "live-model"])

        # Trigger 5: post-switch quarantined outbox-named replays must NOT be suppressed by
        # stale outbox_allowed once the opposite privacy mode is the latest loaded mode.
        with self.subTest(case="outbox_named_post_switch_quarantined_replay_preserved_meta_to_full"):
            self._fresh()
            self.server.reply_done = True
            self._envelope(f"20261231T040000Z-bid0-b000-{'0' * 16}.json", [meta_v1])
            self.assertEqual(self._run(force=True), _DONE)
            self.clock.advance(100)
            self._envelope("1735536000000000000-1-full.json", [full_live])
            self.assertEqual(self._run(force=True), _DONE)
            self.clock.advance(100)
            p = self._envelope(f"20261231T040200Z-bid2-b000-{'2' * 16}.json", [full_post])
            env = json.loads(p.read_bytes())
            env["quarantined_at"] = float(self.clock.wall)
            p.write_bytes(json.dumps(env).encode("utf-8"))
            res = self._run(force=True)
            self.assertEqual(res, _DONE)
            self.assertEqual(res.rows_already_loaded, 0)
            with self.server.lock:
                contents = [r.get("content") for r in self.server.table]
            self.assertEqual(contents, [None, {"text": "FULL_LIVE"}, {"text": "FULL_POST_DOWNGRADE"}])

        with self.subTest(case="outbox_named_post_switch_quarantined_replay_preserved_full_to_meta"):
            self._fresh()
            self.server.reply_done = True
            self._envelope(f"20261231T041000Z-bid0-b000-{'0' * 16}.json", [full_live])
            self.assertEqual(self._run(force=True), _DONE)
            self.clock.advance(100)
            self._envelope("1735536000000000001-1-meta.json", [meta_v1])
            self.assertEqual(self._run(force=True), _DONE)
            self.clock.advance(100)
            p = self._envelope(f"20261231T041200Z-bid2-b000-{'2' * 16}.json", [meta_live])
            env = json.loads(p.read_bytes())
            env["quarantined_at"] = float(self.clock.wall)
            p.write_bytes(json.dumps(env).encode("utf-8"))
            res = self._run(force=True)
            self.assertEqual(res, _DONE)
            self.assertEqual(res.rows_already_loaded, 0)
            with self.server.lock:
                models = [
                    (
                        json.loads(r["attributes"])
                        if isinstance(r.get("attributes"), str)
                        else r.get("attributes", {})
                    ).get("model")
                    for r in self.server.table
                ]
            self.assertEqual(models, ["test-model", "test-model", "live-model"])

        # Outbox-named post-load quarantined replays must ALSO be preserved without an
        # intervening mode switch (while pre-load quarantined replays remain suppressed).
        with self.subTest(case="outbox_named_post_load_quarantined_replay_preserved_meta_to_full_no_switch"):
            self._fresh()
            self.server.reply_done = True
            self._envelope(f"20261231T042000Z-bid0-b000-{'0' * 16}.json", [meta_v1])
            self.assertEqual(self._run(force=True), _DONE)
            meta_loaded_at = float(self.clock.wall)
            self.clock.advance(100)
            p_post = self._envelope(f"20261231T042200Z-bid2-b000-{'2' * 16}.json", [full_post])
            env_post = json.loads(p_post.read_bytes())
            env_post["quarantined_at"] = float(self.clock.wall)
            p_post.write_bytes(json.dumps(env_post).encode("utf-8"))
            res = self._run(force=True)
            self.assertEqual(res, _DONE)
            self.assertEqual(res.rows_already_loaded, 0)
            with self.server.lock:
                contents = [r.get("content") for r in self.server.table]
            self.assertEqual(contents, [None, {"text": "FULL_POST_DOWNGRADE"}])

            # Pre-load quarantined outbox-named full replay must still be suppressed.
            p_pre = self._envelope(f"20261231T042300Z-bid3-b000-{'3' * 16}.json", [full_secret])
            env_pre = json.loads(p_pre.read_bytes())
            env_pre["quarantined_at"] = meta_loaded_at - 50.0
            p_pre.write_bytes(json.dumps(env_pre).encode("utf-8"))
            res_pre = self._run(force=True)
            self.assertEqual(res_pre, _DONE)
            self.assertEqual(res_pre.rows_already_loaded, 1)
            with self.server.lock:
                contents = [r.get("content") for r in self.server.table]
            self.assertEqual(contents, [None, {"text": "FULL_POST_DOWNGRADE"}])

        with self.subTest(case="outbox_named_post_load_quarantined_replay_preserved_full_to_meta_no_switch"):
            self._fresh()
            self.server.reply_done = True
            self._envelope(f"20261231T043000Z-bid0-b000-{'0' * 16}.json", [full_live])
            self.assertEqual(self._run(force=True), _DONE)
            self.clock.advance(100)
            p_post = self._envelope(f"20261231T043200Z-bid2-b000-{'2' * 16}.json", [meta_live])
            env_post = json.loads(p_post.read_bytes())
            env_post["quarantined_at"] = float(self.clock.wall)
            p_post.write_bytes(json.dumps(env_post).encode("utf-8"))
            res = self._run(force=True)
            self.assertEqual(res, _DONE)
            self.assertEqual(res.rows_already_loaded, 0)
            with self.server.lock:
                models = [
                    (
                        json.loads(r["attributes"])
                        if isinstance(r.get("attributes"), str)
                        else r.get("attributes", {})
                    ).get("model")
                    for r in self.server.table
                ]
            self.assertEqual(models, ["test-model", "live-model"])

    def test_multi_step_cross_row_downgrade_chain_topological_order(self) -> None:
        row_a_full = _row(
            "ev-chain-A",
            content=json.dumps({"text": "A_SECRET"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        row_a_meta = _row(
            "ev-chain-A",
            content=None,
            attributes=json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
        )
        row_b_full = _row(
            "ev-chain-B",
            content=json.dumps({"text": "B_SECRET"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        row_b_meta = _row(
            "ev-chain-B",
            content=None,
            attributes=json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
        )

        def quarantine_at(wall_s: float, rows: list[dict[str, Any]]) -> Path:
            env = self._envelope_dict(rows)
            with (
                mock.patch.object(spool.time, "time", return_value=wall_s),
                mock.patch.object(spool.time, "time_ns", return_value=int(wall_s * 1_000_000_000)),
            ):
                return spool.quarantine_rows(self.dest, env, rows, "insertAll_rejected")

        # 3-step chain: E1=[A_full@t0], E2=[A_meta@t1, B_full@t1], E3=[B_meta@t2].
        # Safe order is E3 -> E2 -> E1; neither A_SECRET nor B_SECRET may ever upload.
        with self.subTest(case="three_step_chain_never_uploads_secrets"):
            self._fresh()
            self.server.reply_done = True
            quarantine_at(self.clock.wall, [row_a_full])
            self.clock.advance(100)
            quarantine_at(self.clock.wall, [row_a_meta, row_b_full])
            self.clock.advance(100)
            quarantine_at(self.clock.wall, [row_b_meta])
            self.clock.advance(100)
            self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 4)
            replays = sorted(self.dest.glob("replay-*.json"))
            self.assertEqual(len(replays), 3)
            # Force worst-case lexicographical order: E1 < E2 < E3.
            e1 = next(p for p in replays if json.loads(p.read_bytes())["rows"] == [row_a_full])
            e2 = next(
                p for p in replays if json.loads(p.read_bytes())["rows"] == [row_a_meta, row_b_full]
            )
            e3 = next(p for p in replays if json.loads(p.read_bytes())["rows"] == [row_b_meta])
            for idx, src in enumerate((e1, e2, e3)):
                dst = self.dest / f"replay-{idx:032x}.json"
                os.replace(src, dst)
                self._age(dst, 400)
            self._until_quiet(force=True)
            self.assertEqual(self._pending_names(), [])
            self.assertEqual(self._dead_letters(), [])
            with self.server.lock:
                got = [(r.get("event_id"), r.get("content")) for r in self.server.table]
            self.assertEqual(got, [("ev-chain-B", None), ("ev-chain-A", None)])

        # Mutual same-tick cross-row pair: must terminate cleanly and preserve all rows.
        with self.subTest(case="mutual_same_tick_cross_row_deterministic"):
            self._fresh()
            self.server.reply_done = True
            t0 = self.clock.wall
            quarantine_at(t0, [row_a_meta, row_b_full])
            quarantine_at(t0, [row_a_full, row_b_meta])
            self.clock.advance(100)
            self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 4)
            self._until_quiet(force=True)
            self.assertEqual(self._pending_names(), [])
            with self.server.lock:
                got = [(r.get("event_id"), r.get("content")) for r in self.server.table]
            self.assertEqual(len(got), 4)
            self.assertIn(("ev-chain-A", None), got)
            self.assertIn(("ev-chain-A", {"text": "A_SECRET"}), got)
            self.assertIn(("ev-chain-B", None), got)
            self.assertIn(("ev-chain-B", {"text": "B_SECRET"}), got)

        # Scaling: N=500 dense same-row replays x E=2000 ended dead_letter batches must
        # run in linearithmic time with zero O(V^2) or O(R*E) blowup.
        with self.subTest(case="scale_500_replays_2000_ended_dense_same_row"):
            self._fresh()
            ended_batches = []
            for idx in range(2000):
                ended_batches.append(
                    {
                        "job_id": f"bqaa_agy_{idx:032x}_a0",
                        "outcome": "dead_letter",
                        "completed_at": float(1700000000 + idx),
                        "files": [
                            {
                                "name": f"f-{idx}.json",
                                "rows_sha256": f"{idx:064x}",
                                "rows": 1,
                                "row_ids": f"{idx:032x}",
                            }
                        ],
                    }
                )
            batch_exporter._save_completed(
                self.dest,
                {"version": batch_exporter.COMPLETED_VERSION, "batches": ended_batches},
            )
            todo: list[Path] = []
            meta_times: dict[str, int] = {}
            full_times: dict[str, int] = {}
            for idx in range(500):
                is_meta = idx % 2 == 1
                ts = 1700005000 + idx
                row = row_a_meta if is_meta else row_a_full
                dl_name = f"dl-{ts * 1_000_000_000:020d}-1-{idx:08x}.json"
                env = dict(self._envelope_dict([row]), replayed_from=dl_name)
                p = self.dest / f"replay-{idx:032x}.json"
                p.write_bytes(json.dumps(env).encode("utf-8"))
                todo.append(p)
                if is_meta:
                    meta_times[p.name] = ts
                else:
                    full_times[p.name] = ts
            run = batch_exporter._Run(
                todo,
                self.dest,
                self.cfg,
                self.client,
                enabled=True,
                extract_destination=_extract,
                deadline=self.clock.monotonic() + 60.0,
                max_retry_age_s=3600.0,
                stats={},
                force=True,
                ignore_backoff=False,
                now=self.clock.now,
                monotonic=self.clock.monotonic,
                sleep=self.clock.sleep,
                new_seal_id=batch_exporter._new_seal_id,
            )
            run._index(ended_batches)
            t_start = time.monotonic()
            ordered = run._order_replays(todo)
            elapsed = time.monotonic() - t_start
            self.assertEqual(len(ordered), 500)
            self.assertLess(elapsed, 2.0)
            pos_by_name = {p.name: idx for idx, p in enumerate(ordered)}
            # Every meta replay with ts_m > ts_f must precede every full replay at ts_f.
            latest_meta_pos = max(pos_by_name[name] for name in meta_times)
            earliest_full_pos = min(pos_by_name[name] for name in full_times)
            self.assertLess(latest_meta_pos, earliest_full_pos)

    def test_replay_provenance_parked_pre_downgrade_legacy_lu_and_same_tick_dl(self) -> None:
        full_secret = _row(
            "ev-prov",
            content=json.dumps({"text": "SECRET_PRE_DOWNGRADE"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        full_v2 = _row(
            "ev-prov",
            content=json.dumps({"text": "FULL_V2"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        meta_v1 = _row(
            "ev-prov",
            content=None,
            attributes=json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
        )

        def quarantine_at(wall_s: float, row: dict[str, Any]) -> Path:
            env = self._envelope_dict([row])
            with (
                mock.patch.object(spool.time, "time", return_value=wall_s),
                mock.patch.object(spool.time, "time_ns", return_value=int(wall_s * 1_000_000_000)),
            ):
                return spool.quarantine_rows(self.dest, env, [row], "insertAll_rejected")

        def force_replay_order(released: list[Path], first_row: dict[str, Any]) -> None:
            first_src = next(
                p for p in released if json.loads(p.read_bytes())["rows"] == [first_row]
            )
            others = [p for p in released if p != first_src]
            for idx, src in enumerate([first_src] + others):
                dst = self.dest / f"replay-{idx:032x}.json"
                os.replace(src, dst)
                self._age(dst, 400)

        # Trigger A: pre-downgrade full@t0 parked behind uncertain meta@(t0+120s), then both
        # released together from load-uncertain/ -> full_secret must NOT leak.
        for order_label, first_row in (("full_first", full_secret), ("meta_first", meta_v1)):
            with self.subTest(case=f"parked_pre_downgrade_full_behind_uncertain_meta_{order_label}"):
                self._fresh()
                quarantine_at(self.clock.wall, full_secret)
                self.clock.advance(120)
                self._end_uncertain(self._envelope("u_meta.json", [meta_v1]))
                self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
                self.assertEqual(self._run(enabled=False), _DONE)
                unc_files = self._uncertain_files()
                self.assertEqual(len(unc_files), 2)
                self.clock.advance(120)
                released = self._released()
                self.assertEqual(len(released), 2)
                force_replay_order(released, first_row)
                uploads_before = len(self._uploads())
                self.server.reply_done = True
                self._until_quiet(force=True)
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(self._uncertain(), [])
                self.assertEqual(len(self._uploads()), uploads_before + 1)
                with self.server.lock:
                    got = [
                        (
                            r.get("content"),
                            (
                                json.loads(r["attributes"])
                                if isinstance(r.get("attributes"), str)
                                else r.get("attributes", {})
                            ).get("privacy_mode"),
                        )
                        for r in self.server.table
                    ]
                self.assertEqual(got, [(None, "metadata_only")])

        # Trigger B: legacy un-timestamped lu-<32hex>.json parked sibling + uncertain primary
        # released together must preserve BOTH rows in both directions and both sort orders.
        for label, primary_row, parked_row in (
            ("meta_uncertain_legacy_full_parked", meta_v1, full_v2),
            ("full_uncertain_legacy_meta_parked", full_v2, meta_v1),
        ):
            for order_label, first_row in (
                ("primary_first", primary_row),
                ("parked_first", parked_row),
            ):
                with self.subTest(case=f"{label}_{order_label}"):
                    self._fresh()
                    self._end_uncertain(self._envelope("u1.json", [primary_row]))
                    self.clock.advance(120)
                    self._envelope("u2.json", [parked_row])
                    self.assertEqual(self._run(enabled=False), _DONE)
                    unc_files = self._uncertain_files()
                    self.assertEqual(len(unc_files), 2)
                    parked_file = next(
                        p for p in unc_files if json.loads(p.read_bytes())["rows"] == [parked_row]
                    )
                    # Convert timestamped lu-<20ns>-<32hex>.json into legacy un-timestamped lu-<32hex>.json.
                    legacy_name = "lu-" + parked_file.name.rsplit("-", 1)[1]
                    os.replace(parked_file, parked_file.with_name(legacy_name))
                    self.clock.advance(120)
                    released = self._released()
                    self.assertEqual(len(released), 2)
                    force_replay_order(released, first_row)
                    uploads_before = len(self._uploads())
                    self.server.reply_done = True
                    self._until_quiet(force=True)
                    self.assertEqual(self._pending_names(), [])
                    self.assertEqual(self._uncertain(), [])
                    self.assertEqual(len(self._uploads()), uploads_before + 2)
                    with self.server.lock:
                        got = [
                            (
                                r.get("content"),
                                (
                                    json.loads(r["attributes"])
                                    if isinstance(r.get("attributes"), str)
                                    else r.get("attributes", {})
                                ).get("privacy_mode"),
                            )
                            for r in self.server.table
                        ]
                    self.assertEqual(len(got), 2)
                    self.assertIn((None, "metadata_only"), got)
                    self.assertIn(({"text": "FULL_V2"}, "full"), got)

        # Trigger C: same-tick spool.quarantine_rows meta@t0 + load-job dead_letter full@t0
        # replayed together must preserve BOTH rows regardless of filename order.
        for order_label, first_row in (("meta_first", meta_v1), ("full_first", full_v2)):
            with self.subTest(case=f"same_tick_spool_meta_and_load_dl_full_{order_label}"):
                self._fresh()
                t0 = self.clock.wall
                quarantine_at(t0, meta_v1)
                self._envelope("f_dl.json", [full_v2])
                self.server.reply_done = True
                self.server.next_job_errors = [_ACCESS_DENIED]
                self.assertEqual(self._run(force=True), _DONE)
                self.clock.advance(120)
                self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 2)
                replays = sorted(self.dest.glob("replay-*.json"))
                self.assertEqual(len(replays), 2)
                force_replay_order(replays, first_row)
                uploads_before = len(self._uploads())
                self._until_quiet(force=True)
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(len(self._uploads()), uploads_before + 2)
                with self.server.lock:
                    got = [
                        (
                            r.get("content"),
                            (
                                json.loads(r["attributes"])
                                if isinstance(r.get("attributes"), str)
                                else r.get("attributes", {})
                            ).get("privacy_mode"),
                        )
                        for r in self.server.table
                    ]
                self.assertEqual(got, [(None, "metadata_only"), ({"text": "FULL_V2"}, "full")])

        # Trigger D: pre-downgrade load-job dead_letter@t0 (batch_seq=0) vs newer
        # spool.quarantine_rows meta@t1 (origin_seq=-1) must suppress full@t0, while
        # backward-clock dead_letter@(t0+100, batch_seq=0) vs meta@(t0, batch_seq=1) preserves full.
        with self.subTest(case="load_dl_older_than_spool_quarantine_meta_suppressed"):
            self._fresh()
            self._envelope("f_old.json", [full_secret])
            self.server.reply_done = True
            self.server.next_job_errors = [_ACCESS_DENIED]
            self.assertEqual(self._run(force=True), _DONE)
            self.clock.advance(100)
            quarantine_at(self.clock.wall, meta_v1)
            self.clock.advance(100)
            self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 2)
            uploads_before = len(self._uploads())
            self._until_quiet(force=True)
            self.assertEqual(self._pending_names(), [])
            self.assertEqual(len(self._uploads()), uploads_before + 1)
            with self.server.lock:
                got = [r.get("content") for r in self.server.table]
            self.assertEqual(got, [None])

        with self.subTest(case="backward_clock_newer_timestamp_load_dl_preserved"):
            self._fresh()
            self.clock.advance(100)
            self._envelope("f_clock.json", [full_v2])
            self.server.reply_done = True
            self.server.next_job_errors = [_ACCESS_DENIED]
            self.assertEqual(self._run(force=True), _DONE)
            # Clock steps backward by 100s before meta_v1 loads as batch_seq=1.
            self.clock.wall -= 100.0
            self._envelope("m_clock.json", [meta_v1])
            self.assertEqual(self._run(force=True), _DONE)
            self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
            res = self._run(force=True)
            self.assertEqual(res, _DONE)
            self.assertEqual(res.rows_already_loaded, 0)
            with self.server.lock:
                got = [r.get("content") for r in self.server.table]
            self.assertEqual(got, [None, {"text": "FULL_V2"}])

        # Trigger E: a non-metadata_only replay naming a metadata_only uncertain copy must NOT
        # bypass downgrade ordering ahead of a newer co-pending metadata_only replay.
        with self.subTest(case="full_replay_naming_uncertain_meta_copy_yields_to_newer_meta"):
            self._fresh()
            self._end_uncertain(self._envelope("u_meta_only.json", [meta_v1]))
            ended = json.loads(
                (self.dest / batch_exporter.COMPLETED_FILENAME).read_bytes()
            )["batches"]
            unc_batch = ended[-1]
            primary_copy_name = batch_exporter._uncertain_name(
                unc_batch["files"][0], unc_batch["job_id"]
            )
            t0 = float(unc_batch["completed_at"])
            t1 = t0 + 100.0
            meta_newer = _row(
                "ev-prov",
                content=None,
                attributes=json.dumps({"model": "newer-model", "privacy_mode": "metadata_only"}),
            )
            full_env = dict(self._envelope_dict([full_secret]), replayed_from=primary_copy_name)
            meta_env = dict(
                self._envelope_dict([meta_newer]),
                replayed_from=f"dl-{int(t1 * 1_000_000_000):020d}-1-00000001.json",
            )
            p_full = self.dest / f"replay-{0:032x}.json"
            p_meta = self.dest / f"replay-{1:032x}.json"
            p_full.write_bytes(json.dumps(full_env).encode("utf-8"))
            p_meta.write_bytes(json.dumps(meta_env).encode("utf-8"))
            run = batch_exporter._Run(
                [p_full, p_meta],
                self.dest,
                self.cfg,
                self.client,
                enabled=True,
                extract_destination=_extract,
                deadline=self.clock.monotonic() + 60.0,
                max_retry_age_s=3600.0,
                stats={},
                force=True,
                ignore_backoff=False,
                now=self.clock.now,
                monotonic=self.clock.monotonic,
                sleep=self.clock.sleep,
                new_seal_id=batch_exporter._new_seal_id,
            )
            run._index(ended)
            ordered = run._order_replays([p_full, p_meta])
            self.assertEqual([p.name for p in ordered], [p_meta.name, p_full.name])
            # End-to-end execution must never upload the full secret ahead of meta_newer.
            self.server.reply_done = True
            self._until_quiet(force=True)
            self.assertEqual(self._pending_names(), [])
            with self.server.lock:
                leaked = [r for r in self.server.table if r.get("content") is not None]
            self.assertEqual(leaked, [])

        with self.subTest(case="full_replay_naming_active_uncertain_meta_copy_suppressed_after_meta_load"):
            self._fresh()
            self.server.reply_done = True
            self._end_uncertain(self._envelope("u_meta_active.json", [meta_v1]))
            ended = json.loads(
                (self.dest / batch_exporter.COMPLETED_FILENAME).read_bytes()
            )["batches"]
            unc_batch = ended[-1]
            primary_copy_name = batch_exporter._uncertain_name(
                unc_batch["files"][0], unc_batch["job_id"]
            )
            # Load a distinct metadata_only row so u_meta_active remains active in aside.
            self.clock.advance(50)
            meta_v2 = _row(
                "ev-prov",
                content=None,
                attributes=json.dumps({"model": "v2-model", "privacy_mode": "metadata_only"}),
            )
            # Remove primary copy so meta_v2 loads cleanly, leaving meta_v2 loaded while
            # restoring primary copy to simulate active unresolved uncertain metadata_only batch.
            unc_path = batch_exporter.uncertain_dir(self.dest) / primary_copy_name
            saved_unc = unc_path.read_bytes()
            unc_path.unlink()
            self._envelope("m_v2.json", [meta_v2])
            self.assertEqual(self._run(force=True), _DONE)
            unc_path.write_bytes(saved_unc)
            p_full = self.dest / f"replay-{0:032x}.json"
            p_full.write_bytes(
                json.dumps(
                    dict(self._envelope_dict([full_secret]), replayed_from=primary_copy_name)
                ).encode("utf-8")
            )
            res = self._run(force=True)
            self.assertEqual(res, _DONE)
            self.assertEqual(res.rows_already_loaded, 1)
            with self.server.lock:
                got = [r.get("content") for r in self.server.table]
            self.assertEqual(got, [None])

        with self.subTest(case="full_replay_naming_resolved_uncertain_meta_copy_suppressed_after_meta_load"):
            for replay_kind in (
                "replayed_job_ids_same_tick",
                "replayed_from_only_same_tick",
                "replayed_job_ids_post_load_uncertain",
                "quarantined_job_id_post_load_uncertain",
                "quarantined_job_id_null_ts_post_load_uncertain",
            ):
                with self.subTest(replay_kind=replay_kind):
                    self._fresh()
                    self.server.reply_done = True
                    if replay_kind in ("replayed_job_ids_same_tick", "replayed_from_only_same_tick"):
                        self._end_uncertain(self._envelope("u_meta_res.json", [meta_v1]))
                        ended = json.loads(
                            (self.dest / batch_exporter.COMPLETED_FILENAME).read_bytes()
                        )["batches"]
                        unc_batch = ended[-1]
                        unc_job_id = unc_batch["job_id"]
                        primary_copy_name = batch_exporter._uncertain_name(
                            unc_batch["files"][0], unc_job_id
                        )
                        released = self._released()
                        self.assertEqual(len(released), 1)
                        self.assertEqual(self._run(force=True), _DONE)
                        if replay_kind == "replayed_job_ids_same_tick":
                            env_full = dict(
                                self._envelope_dict([full_secret]),
                                replayed_from=primary_copy_name,
                                replayed_job_ids=[unc_job_id],
                            )
                        else:
                            env_full = dict(
                                self._envelope_dict([full_secret]),
                                replayed_from=primary_copy_name,
                            )
                    else:
                        # Load meta_v1 at t0, then end an uncertain metadata_only batch (meta_v2)
                        # at t1 > t0 so ended_uncertain_pos holds pos[0] = t1 > cross_mode_at = t0.
                        meta_v2 = _row(
                            "ev-prov",
                            content=None,
                            attributes=json.dumps(
                                {"model": "v2-model", "privacy_mode": "metadata_only"}
                            ),
                        )
                        self._envelope("m_v1_first.json", [meta_v1])
                        self.assertEqual(self._run(force=True), _DONE)
                        meta_loaded_at = float(self.clock.wall)
                        self.clock.advance(50)
                        self.server.reply_done = False
                        u_file = self._envelope("u_meta_after.json", [meta_v2])
                        self._end_uncertain(u_file)
                        self.server.reply_done = True
                        ended = json.loads(
                            (self.dest / batch_exporter.COMPLETED_FILENAME).read_bytes()
                        )["batches"]
                        unc_batch = ended[-1]
                        self.assertEqual(unc_batch["outcome"], "uncertain")
                        unc_job_id = unc_batch["job_id"]
                        primary_copy_name = batch_exporter._uncertain_name(
                            unc_batch["files"][0], unc_job_id
                        )
                        (batch_exporter.uncertain_dir(self.dest) / primary_copy_name).unlink()
                        if replay_kind == "replayed_job_ids_post_load_uncertain":
                            env_full = dict(
                                self._envelope_dict([full_secret]),
                                replayed_from="dl-other.json",
                                replayed_job_ids=[unc_job_id],
                            )
                        elif replay_kind == "quarantined_job_id_post_load_uncertain":
                            env_full = dict(
                                self._envelope_dict([full_secret]),
                                quarantined_at=meta_loaded_at - 10.0,
                                job_id=unc_job_id,
                            )
                        else:
                            env_full = dict(
                                self._envelope_dict([full_secret]),
                                quarantined_at=None,
                                job_id=unc_job_id,
                            )
                    p_full = self.dest / f"replay-{0:032x}.json"
                    p_full.write_bytes(json.dumps(env_full).encode("utf-8"))
                    res = self._run(force=True)
                    self.assertEqual(res, _DONE)
                    self.assertEqual(res.rows_already_loaded, 1)
                    with self.server.lock:
                        got = [r.get("content") for r in self.server.table]
                    self.assertEqual(got, [None])

        with self.subTest(case="meta_replay_naming_uncertain_full_copy_still_allowed"):
            self._fresh()
            self.server.reply_done = True
            self._end_uncertain(self._envelope("u_full_only.json", [full_secret]))
            ended = json.loads(
                (self.dest / batch_exporter.COMPLETED_FILENAME).read_bytes()
            )["batches"]
            unc_batch = ended[-1]
            primary_copy_name = batch_exporter._uncertain_name(
                unc_batch["files"][0], unc_batch["job_id"]
            )
            unc_path = batch_exporter.uncertain_dir(self.dest) / primary_copy_name
            saved_unc = unc_path.read_bytes()
            unc_path.unlink()
            self._envelope("f_v2_load.json", [full_v2])
            self.assertEqual(self._run(force=True), _DONE)
            unc_path.write_bytes(saved_unc)
            p_meta = self.dest / f"replay-{0:032x}.json"
            p_meta.write_bytes(
                json.dumps(
                    dict(self._envelope_dict([meta_v1]), replayed_from=primary_copy_name)
                ).encode("utf-8")
            )
            res = self._run(force=True)
            self.assertEqual(res, _DONE)
            self.assertEqual(res.rows_already_loaded, 0)
            with self.server.lock:
                got = [r.get("content") for r in self.server.table]
            self.assertEqual(got, [{"text": "FULL_V2"}, None])

        # A hand-restored pre-downgrade lu-<20ns>-*.json file parked behind a post-switch
        # full uncertain batch (pos[2] == False) with null JSON quarantined_at and no
        # replayed_origins must still derive its timestamp from path.name and be suppressed.
        with self.subTest(
            case="hand_restored_pre_downgrade_lu_null_quarantined_at_behind_full_uncertain"
        ):
            self._fresh()
            t_900 = float(self.clock.wall)
            t_1000 = t_900 + 100.0
            t_1050 = t_900 + 150.0
            self.clock.wall = t_1000
            self.server.reply_done = True
            self._envelope("m_v1_null_q.json", [meta_v1])
            self.assertEqual(self._run(force=True), _DONE)
            self.clock.wall = t_1050
            self.server.reply_done = False
            self._end_uncertain(self._envelope("u_full_null_q.json", [full_v2]))
            self.server.reply_done = True
            ended = json.loads(
                (self.dest / batch_exporter.COMPLETED_FILENAME).read_bytes()
            )["batches"]
            unc_batch = ended[-1]
            self.assertEqual(unc_batch["outcome"], "uncertain")
            primary_copy = batch_exporter._uncertain_name(
                unc_batch["files"][0], unc_batch["job_id"]
            )
            (batch_exporter.uncertain_dir(self.dest) / primary_copy).unlink()
            lu_name = f"lu-{int(t_900 * 1_000_000_000):020d}-{'a' * 32}.json"
            restored = self.dest / lu_name
            restored.write_bytes(
                json.dumps(
                    dict(
                        self._envelope_dict([full_secret]),
                        quarantined_at=None,
                        job_id=unc_batch["job_id"],
                    )
                ).encode("utf-8")
            )
            res = self._run(force=True)
            self.assertEqual(res, _DONE)
            self.assertEqual(res.rows_already_loaded, 1)
            with self.server.lock:
                got = [r.get("content") for r in self.server.table]
            self.assertEqual(got, [None])

    def test_multimodal_stale_full_replay_not_delegated_ahead_of_co_pending_meta(self) -> None:
        full_mm = _row(
            "ev-mm-deg",
            content=json.dumps({"text": "SECRET_MM"}),
            content_parts=[{"text": "SECRET_PART"}],
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        meta_row = _row(
            "ev-mm-deg",
            content=None,
            attributes=json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
        )

        def stage_pair(*, old_full_mtime: bool) -> tuple[Path, Path]:
            self._fresh()
            self.server.reply_done = True
            t0 = float(self.clock.wall)
            self.clock.advance(100)
            t1 = float(self.clock.wall)
            self.clock.advance(50)
            p_full = self.dest / f"replay-{0:032x}.json"
            p_meta = self.dest / f"replay-{1:032x}.json"
            p_full.write_bytes(
                json.dumps(
                    dict(
                        self._envelope_dict([full_mm]),
                        replayed_from=f"dl-{int(t0 * 1_000_000_000):020d}-1-00000000.json",
                        quarantined_at=t0,
                    )
                ).encode("utf-8")
            )
            p_meta.write_bytes(
                json.dumps(
                    dict(
                        self._envelope_dict([meta_row]),
                        replayed_from=f"dl-{int(t1 * 1_000_000_000):020d}-1-00000001.json",
                        quarantined_at=t1,
                    )
                ).encode("utf-8")
            )
            if old_full_mtime:
                old_t = self.clock.wall - float(self.cfg.load_job_interval_s) - 60.0
                os.utime(p_full, (old_t, old_t))
                os.utime(p_meta, (self.clock.wall, self.clock.wall))
            return p_full, p_meta

        with self.subTest(case="force_false_defers_co_pending_meta_without_delegating_full_mm"):
            p_full, p_meta = stage_pair(old_full_mtime=True)
            res = self._run(force=False)
            self.assertEqual(res.delegate, (), res)
            self.assertTrue(res.waiting, res)
            self.assertEqual(set(self._pending_names()), {p_full.name, p_meta.name})
            # Once due / forced, meta_row loads first and full_mm is suppressed without delegation.
            self._until_quiet(force=True)
            self.assertEqual(self._pending_names(), [])
            with self.server.lock:
                got = [r.get("content") for r in self.server.table]
            self.assertEqual(got, [None])

        with self.subTest(case="force_false_defers_across_auto_create_mismatch_without_delegating_full_mm"):
            p_full, p_meta = stage_pair(old_full_mtime=True)
            # p_full and p_other share auto_create_table=False while p_meta uses True:
            # iteration 1 defers p_meta (populating blocked_ids); iteration 2 seals p_other
            # and must still refuse to delegate p_full.
            env_full = json.loads(p_full.read_bytes())
            env_full["destination"]["auto_create_table"] = False
            p_full.write_bytes(json.dumps(env_full).encode("utf-8"))
            old_t = self.clock.wall - float(self.cfg.load_job_interval_s) - 60.0
            os.utime(p_full, (old_t, old_t))
            dest_no_create = dict(_DESTINATION, auto_create_table=False)
            p_other = self._envelope(
                "z-other-auto-false.json", [_row("ev-other-mm")], destination=dest_no_create
            )
            os.utime(p_other, (old_t, old_t))
            res = self._run(force=False)
            self.assertEqual(res.delegate, (), res)
            self.assertEqual(set(self._pending_names()), {p_full.name, p_meta.name})
            self._until_quiet(force=True)
            self.assertEqual(self._pending_names(), [])
            with self.server.lock:
                got = [r.get("content") for r in self.server.table if r.get("event_id") == "ev-mm-deg"]
            self.assertEqual(got, [None])

        with self.subTest(case="transient_write_seal_error_does_not_delegate_co_pending_full_mm"):
            p_full, p_meta = stage_pair(old_full_mtime=False)
            self.server.faults["dataset"].append(
                ("status", 500, _error(500, "backendError", "temporary"))
            )
            res = self._run(force=True)
            self.assertEqual(res.delegate, (), res)
            self.assertEqual(set(self._pending_names()), {p_full.name, p_meta.name})
            # After transient datasets.get error clears, meta_row loads and full_mm is suppressed.
            batch_exporter._MEMORY_BACKOFF.clear()
            self._until_quiet(force=True)
            self.assertEqual(self._pending_names(), [])
            with self.server.lock:
                got = [r.get("content") for r in self.server.table]
            self.assertEqual(got, [None])

        # Transitive taken deferral across Batch 1 -> Batch 2: p1_top seals ev_A,
        # p2_mid defers to Batch 2 with [ev_A, ev_B(meta)], and p3_mm holds
        # [ev_B(full, content_parts)]. p3_mm must NOT attach as a pending delegate
        # of Batch 1 when ev_B is only in taken (not batch_ids).
        for mode in ("force_false_after_batch", "force_true_running"):
            with self.subTest(case=f"transitive_taken_batch2_meta_blocks_batch1_mm_{mode}"):
                self._fresh()
                self.server.reply_done = mode == "force_false_after_batch"
                if mode == "force_true_running":
                    self.server.running_gets = 100
                t0 = float(self.clock.wall)
                self.clock.advance(100)
                t1 = float(self.clock.wall)
                self.clock.advance(100)
                t2 = float(self.clock.wall)
                self.clock.advance(50)
                ev_a_meta = _row(
                    "ev-chain-a",
                    content=None,
                    attributes=json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
                )
                ev_a_full = _row(
                    "ev-chain-a",
                    content=json.dumps({"text": "SECRET_A"}),
                    attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
                )
                ev_b_meta = _row(
                    "ev-chain-b",
                    content=None,
                    attributes=json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
                )
                ev_b_full_mm = _row(
                    "ev-chain-b",
                    content=json.dumps({"text": "SECRET_B_MM"}),
                    content_parts=[{"text": "SECRET_B_PART"}],
                    attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
                )
                p1_top = self.dest / f"replay-{0:032x}.json"
                p2_mid = self.dest / f"replay-{1:032x}.json"
                p3_mm = self.dest / f"replay-{2:032x}.json"
                p1_top.write_bytes(
                    json.dumps(
                        dict(
                            self._envelope_dict([ev_a_meta]),
                            replayed_from=f"dl-{int(t2 * 1_000_000_000):020d}-1-00000002.json",
                            quarantined_at=t2,
                        )
                    ).encode("utf-8")
                )
                p2_mid.write_bytes(
                    json.dumps(
                        dict(
                            self._envelope_dict([ev_a_full, ev_b_meta]),
                            replayed_from=f"dl-{int(t1 * 1_000_000_000):020d}-1-00000001.json",
                            quarantined_at=t1,
                        )
                    ).encode("utf-8")
                )
                p3_mm.write_bytes(
                    json.dumps(
                        dict(
                            self._envelope_dict([ev_b_full_mm]),
                            replayed_from=f"dl-{int(t0 * 1_000_000_000):020d}-1-00000000.json",
                            quarantined_at=t0,
                        )
                    ).encode("utf-8")
                )
                old_t = self.clock.wall - float(self.cfg.load_job_interval_s) - 60.0
                for p in (p1_top, p2_mid, p3_mm):
                    os.utime(p, (old_t, old_t))
                res = (
                    self._run(force=True, deadline_in=2.0)
                    if mode == "force_true_running"
                    else self._run(force=False)
                )
                self.assertEqual(res.delegate, (), res)
                self.assertIn(p2_mid.name, self._pending_names())
                self.assertIn(p3_mm.name, self._pending_names())
                self.server.running_gets = 0
                self.server.reply_done = True
                self._until_quiet(force=True)
                self.assertEqual(self._pending_names(), [])
                with self.server.lock:
                    got = sorted(
                        (r.get("event_id"), r.get("content")) for r in self.server.table
                    )
                self.assertEqual(got, [("ev-chain-a", None), ("ev-chain-b", None)])

        # If _step_sealed drops a freshly sealed manifest because a file changed on disk
        # between _write_seal and _rebuild, staged delegates must NOT be released.
        with self.subTest(case="dropped_sealed_manifest_does_not_delegate_pending_mm_full"):
            p_full, p_meta = stage_pair(old_full_mtime=False)
            real_write_seal = batch_exporter._Run._write_seal
            tampered: list[bool] = []

            def tamper_after_seal(run_self: Any, batch: Any) -> Any:
                sealed = real_write_seal(run_self, batch)
                if not tampered and isinstance(sealed, dict):
                    tampered.append(True)
                    env = json.loads(p_meta.read_bytes())
                    env["rows"][0]["attributes"] = json.dumps(
                        {"model": "mutated-model", "privacy_mode": "metadata_only"}
                    )
                    p_meta.write_bytes(json.dumps(env).encode("utf-8"))
                return sealed

            with mock.patch.object(batch_exporter._Run, "_write_seal", tamper_after_seal):
                res = self._run(force=True)
            self.assertTrue(tampered)
            self.assertEqual(res.delegate, (), res)
            self.assertEqual(set(self._pending_names()), {p_full.name, p_meta.name})
            self._until_quiet(force=True)
            self.assertEqual(self._pending_names(), [])
            with self.server.lock:
                got = [r.get("content") for r in self.server.table]
            self.assertEqual(got, [None])

        # Real numeric spool filename (<20ns>-<seq>-<hex>.json) sorts before replay-*.json:
        # when Batch 1 starts on a file with auto_create_table=False, deferring newer p_meta
        # (auto_create_table=True) must still record ev-mm-deg in taken so neither loadable
        # nor multimodal pre-downgrade p_full leaks in Batch 1.
        for kind in ("loadable", "multimodal"):
            with self.subTest(case=f"numeric_spool_auto_create_mismatch_blocks_{kind}_full"):
                self._fresh()
                self.server.reply_done = True
                t0 = float(self.clock.wall)
                self.clock.advance(100)
                t1 = float(self.clock.wall)
                self.clock.advance(50)
                dest_no_create = dict(_DESTINATION, auto_create_table=False)
                full_row = (
                    full_mm
                    if kind == "multimodal"
                    else _row(
                        "ev-mm-deg",
                        content=json.dumps({"text": "SECRET_LOADABLE"}),
                        attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
                    )
                )
                p_other = self._envelope(
                    "1735536000000000000-1-other.json",
                    [_row("ev-other-num")],
                    destination=dest_no_create,
                )
                p_full = self.dest / f"replay-{0:032x}.json"
                p_meta = self.dest / f"replay-{1:032x}.json"
                p_full.write_bytes(
                    json.dumps(
                        dict(
                            self._envelope_dict([full_row], destination=dest_no_create),
                            replayed_from=f"dl-{int(t0 * 1_000_000_000):020d}-1-00000000.json",
                            quarantined_at=t0,
                        )
                    ).encode("utf-8")
                )
                p_meta.write_bytes(
                    json.dumps(
                        dict(
                            self._envelope_dict([meta_row]),
                            replayed_from=f"dl-{int(t1 * 1_000_000_000):020d}-1-00000001.json",
                            quarantined_at=t1,
                        )
                    ).encode("utf-8")
                )
                old_t = self.clock.wall - float(self.cfg.load_job_interval_s) - 60.0
                for p in (p_other, p_full, p_meta):
                    os.utime(p, (old_t, old_t))
                res = self._run(force=False)
                self.assertEqual(res.delegate, (), res)
                self.assertEqual(set(self._pending_names()), {p_full.name, p_meta.name})
                with self.server.lock:
                    leaked = [
                        r for r in self.server.table if r.get("event_id") == "ev-mm-deg"
                    ]
                self.assertEqual(leaked, [])
                self._until_quiet(force=True)
                self.assertEqual(self._pending_names(), [])
                with self.server.lock:
                    got = [
                        r.get("content")
                        for r in self.server.table
                        if r.get("event_id") == "ev-mm-deg"
                    ]
                self.assertEqual(got, [None])

        # Delegating a mixed multi-row non-loadable envelope [ev_B(meta), ev_C(mm)] must
        # block an older co-pending loadable [ev_B(full)] from sealing in the same pass.
        with self.subTest(case="delegated_mixed_non_loadable_blocks_same_pass_loadable_full"):
            self._fresh()
            self.server.reply_done = True
            t0 = float(self.clock.wall)
            self.clock.advance(100)
            t1 = float(self.clock.wall)
            self.clock.advance(50)
            ev_b_meta = _row(
                "ev-mix-b",
                content=None,
                attributes=json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
            )
            ev_c_mm = _row(
                "ev-mix-c",
                content=json.dumps({"text": "MM_C"}),
                content_parts=[{"text": "PART_C"}],
                attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
            )
            ev_b_full = _row(
                "ev-mix-b",
                content=json.dumps({"text": "SECRET_MIX_B"}),
                attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
            )
            p_mixed = self.dest / f"replay-{0:032x}.json"
            p_full = self.dest / f"replay-{1:032x}.json"
            p_mixed.write_bytes(
                json.dumps(
                    dict(
                        self._envelope_dict([ev_b_meta, ev_c_mm]),
                        replayed_from=f"dl-{int(t1 * 1_000_000_000):020d}-1-00000001.json",
                        quarantined_at=t1,
                    )
                ).encode("utf-8")
            )
            p_full.write_bytes(
                json.dumps(
                    dict(
                        self._envelope_dict([ev_b_full]),
                        replayed_from=f"dl-{int(t0 * 1_000_000_000):020d}-1-00000000.json",
                        quarantined_at=t0,
                    )
                ).encode("utf-8")
            )
            res = self._run(force=True)
            self.assertEqual(res.delegate, (p_mixed,), res)
            self.assertIn(p_full.name, self._pending_names())
            with self.server.lock:
                self.assertEqual(self.server.table, [])

        # If _post or _step_submitted triggers _ensure_table (after_job=False or True)
        # and p_meta is rewritten on disk during tables.insert so the second _step_sealed
        # iteration drops the manifest, staged delegates must NOT leak to insertAll.
        for after_job in (False, True):
            with self.subTest(
                case=f"ensure_table_drop_does_not_delegate_staged_mm_full_after_job_{after_job}"
            ):
                p_full, p_meta = stage_pair(old_full_mtime=False)
                if after_job:
                    self.server.next_job_errors = [("notFound", "Not found: Table agent_events")]
                else:
                    self.server.faults["upload"].append(
                        ("status", 404, _error(404, "Not found: Table agent_events", "notFound"))
                    )
                real_create = batch_exporter._Run._create_table
                tampered: list[bool] = []

                def tamper_during_create(run_self: Any, m: Any, deferred: str) -> Any:
                    out = real_create(run_self, m, deferred)
                    if not tampered:
                        tampered.append(True)
                        env = json.loads(p_meta.read_bytes())
                        env["rows"][0]["attributes"] = json.dumps(
                            {"model": "mutated-during-create", "privacy_mode": "metadata_only"}
                        )
                        p_meta.write_bytes(json.dumps(env).encode("utf-8"))
                    return out

                with mock.patch.object(batch_exporter._Run, "_create_table", tamper_during_create):
                    res = self._run(force=True)
                self.assertTrue(tampered)
                self.assertEqual(res.delegate, (), res)
                self.assertIsNone(self._manifest())
                self.assertEqual(set(self._pending_names()), {p_full.name, p_meta.name})
                self._until_quiet(force=True)
                self.assertEqual(self._pending_names(), [])
                with self.server.lock:
                    got = [r.get("content") for r in self.server.table]
                self.assertEqual(got, [None])

        # Streaming-only envelopes (attempts >= 1 or pending_dead_letters) must participate
        # in downgrade replay ordering and taken/blocked_ids/_PendingDelegate gating in both
        # directions: newer streaming-only meta blocking older loadable full, and aged
        # streaming-only full waiting behind fresh loadable meta under force=False.
        for stream_kind in ("attempts", "pending_dead_letters"):
            with self.subTest(
                case=f"streaming_only_meta_blocks_older_loadable_full_{stream_kind}"
            ):
                self._fresh()
                self.server.reply_done = True
                t0 = float(self.clock.wall)
                self.clock.advance(100)
                t1 = float(self.clock.wall)
                self.clock.advance(50)
                full_loadable = _row(
                    "ev-mm-deg",
                    content=json.dumps({"text": "SECRET_STREAM_META_BLOCK"}),
                    attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
                )
                p_full = self.dest / f"replay-{0:032x}.json"
                p_meta = self.dest / f"dl-{int(t1 * 1_000_000_000):020d}-1-00000001.json"
                p_full.write_bytes(
                    json.dumps(
                        dict(
                            self._envelope_dict([full_loadable]),
                            replayed_from=f"dl-{int(t0 * 1_000_000_000):020d}-1-00000000.json",
                            quarantined_at=t0,
                        )
                    ).encode("utf-8")
                )
                meta_env = dict(self._envelope_dict([meta_row]), quarantined_at=t1)
                if stream_kind == "attempts":
                    meta_env["attempts"] = 3
                else:
                    meta_env["pending_dead_letters"] = [
                        {"reason": "row_error", "rows": [_row("ev-pdl-other")]}
                    ]
                p_meta.write_bytes(json.dumps(meta_env).encode("utf-8"))
                res = self._run(force=True)
                self.assertEqual(res.delegate, (p_meta,), res)
                self.assertIn(p_full.name, self._pending_names())
                with self.server.lock:
                    self.assertEqual(self.server.table, [])

            with self.subTest(
                case=f"aged_streaming_only_full_waits_for_fresh_loadable_meta_{stream_kind}"
            ):
                self._fresh()
                self.server.reply_done = True
                t0 = float(self.clock.wall)
                self.clock.advance(100)
                t1 = float(self.clock.wall)
                self.clock.advance(50)
                full_loadable = _row(
                    "ev-mm-deg",
                    content=json.dumps({"text": "SECRET_AGED_STREAM_FULL"}),
                    attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
                )
                p_full = self.dest / f"dl-{int(t0 * 1_000_000_000):020d}-1-00000000.json"
                p_meta = self.dest / f"replay-{1:032x}.json"
                full_env = dict(self._envelope_dict([full_loadable]), quarantined_at=t0)
                if stream_kind == "attempts":
                    full_env["attempts"] = 3
                else:
                    full_env["pending_dead_letters"] = [
                        {"reason": "row_error", "rows": [_row("ev-pdl-other")]}
                    ]
                p_full.write_bytes(json.dumps(full_env).encode("utf-8"))
                p_meta.write_bytes(
                    json.dumps(
                        dict(
                            self._envelope_dict([meta_row]),
                            replayed_from=f"dl-{int(t1 * 1_000_000_000):020d}-1-00000001.json",
                            quarantined_at=t1,
                        )
                    ).encode("utf-8")
                )
                old_t = self.clock.wall - float(self.cfg.load_job_interval_s) - 60.0
                os.utime(p_full, (old_t, old_t))
                os.utime(p_meta, (self.clock.wall, self.clock.wall))
                res = self._run(force=False)
                self.assertEqual(res.delegate, (), res)
                self.assertTrue(res.waiting, res)
                self.assertEqual(set(self._pending_names()), {p_full.name, p_meta.name})
                # Once forced, meta_row loads first and full_loadable is stripped from p_full.
                res2 = self._run(force=True)
                with self.server.lock:
                    got = [r.get("content") for r in self.server.table]
                self.assertEqual(got, [None])
                if stream_kind == "attempts":
                    self.assertEqual(res2.delegate, (), res2)
                    self.assertEqual(self._pending_names(), [])
                else:
                    self.assertEqual(res2.delegate, (p_full,), res2)
                    self.assertEqual(json.loads(p_full.read_bytes())["rows"], [])

    def test_released_uncertain_meta_blocks_co_pending_full_and_hand_restored_parked_sibling(
        self,
    ) -> None:
        full_secret = _row(
            "ev-unc-rel",
            content=json.dumps({"text": "SECRET_UNC_REL"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        full_v2 = _row(
            "ev-unc-rel",
            content=json.dumps({"text": "FULL_POST_SWITCH"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        meta_v1 = _row(
            "ev-unc-rel",
            content=None,
            attributes=json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
        )

        def quarantine_at(wall_s: float, row: dict[str, Any]) -> Path:
            env = self._envelope_dict([row])
            with (
                mock.patch.object(spool.time, "time", return_value=wall_s),
                mock.patch.object(spool.time, "time_ns", return_value=int(wall_s * 1_000_000_000)),
            ):
                return spool.quarantine_rows(self.dest, env, [row], "insertAll_rejected")

        # Co-pending full replay naming a released metadata_only uncertain copy in pending/
        # must be parked behind u_meta rather than uploaded ahead of m_rel.
        with self.subTest(case="full_replay_blocked_by_released_meta_in_pending"):
            self._fresh()
            self._end_uncertain(self._envelope("u_meta.json", [meta_v1]))
            ended = json.loads(
                (self.dest / batch_exporter.COMPLETED_FILENAME).read_bytes()
            )["batches"]
            unc_batch = ended[-1]
            copy_name = batch_exporter._uncertain_name(unc_batch["files"][0], unc_batch["job_id"])
            (m_rel,) = self._released()
            m_rel_dst = self.dest / f"replay-{9:032x}.json"
            os.replace(m_rel, m_rel_dst)
            p_full = self.dest / f"replay-{0:032x}.json"
            p_full.write_bytes(
                json.dumps(
                    dict(self._envelope_dict([full_secret]), replayed_from=copy_name)
                ).encode("utf-8")
            )
            self.server.reply_done = True
            self._until_quiet(force=True)
            self.assertEqual(self._pending_names(), [])
            with self.server.lock:
                got = [r.get("content") for r in self.server.table]
            self.assertEqual(got, [None])
            # Releasing the parked full copy after meta_v1 loaded suppresses it cleanly.
            parked = self._released()
            self.assertEqual(len(parked), 1)
            res = self._run(force=True)
            self.assertEqual(res, _DONE)
            self.assertEqual(res.rows_already_loaded, 1)
            with self.server.lock:
                got = [r.get("content") for r in self.server.table]
            self.assertEqual(got, [None])

        # Streaming-only released m_rel (attempts=1) in pending/ must still block co-pending
        # full replay parked behind u_meta from sealing via load job.
        with self.subTest(case="full_replay_blocked_by_released_meta_with_streaming_attempts"):
            self._fresh()
            quarantine_at(self.clock.wall, full_secret)
            self.clock.advance(60)
            self._end_uncertain(self._envelope("u_meta_att.json", [meta_v1]))
            self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
            self.assertEqual(self._run(enabled=False), _DONE)
            self.clock.advance(60)
            released = self._released()
            self.assertEqual(len(released), 2)
            m_rel = next(p for p in released if json.loads(p.read_bytes())["rows"] == [meta_v1])
            p_full = next(p for p in released if p != m_rel)
            env_m = json.loads(m_rel.read_bytes())
            env_m["attempts"] = 1
            m_rel.write_bytes(json.dumps(env_m).encode("utf-8"))
            m_dst = self.dest / f"replay-{9:032x}.json"
            f_dst = self.dest / f"replay-{0:032x}.json"
            os.replace(m_rel, m_dst)
            os.replace(p_full, f_dst)
            self.server.reply_done = True
            res = self._run(force=True)
            self.assertEqual(res.delegate, (m_dst,), res)
            self.assertEqual(self._pending_names(), [m_dst.name])
            with self.server.lock:
                self.assertEqual(self.server.table, [])
            self.assertEqual(len(self._uncertain_files()), 1)

        # Auto-create destination mismatch between [p_other(True), m_rel(False), p_full(True)]
        # must defer p_full rather than upload full_secret ahead of m_rel.
        with self.subTest(case="released_meta_auto_create_mismatch_blocks_co_pending_full"):
            self._fresh()
            quarantine_at(self.clock.wall, full_secret)
            self.clock.advance(60)
            dest_no_create = dict(_DESTINATION, auto_create_table=False)
            self._end_uncertain(
                self._envelope("u_meta_ac.json", [meta_v1], destination=dest_no_create)
            )
            self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
            self.assertEqual(self._run(enabled=False), _DONE)
            self.clock.advance(60)
            released = self._released()
            self.assertEqual(len(released), 2)
            m_rel = next(p for p in released if json.loads(p.read_bytes())["rows"] == [meta_v1])
            p_full = next(p for p in released if p != m_rel)
            os.replace(m_rel, self.dest / f"replay-{1:032x}.json")
            os.replace(p_full, self.dest / f"replay-{2:032x}.json")
            self._envelope("1735536000000000000-1-other.json", [_row("ev-other-ac")])
            self.server.reply_done = True
            self._until_quiet(force=True)
            self.assertEqual(self._pending_names(), [])
            self.assertEqual(self._uncertain(), [])
            with self.server.lock:
                got = [
                    r.get("content")
                    for r in self.server.table
                    if r.get("event_id") == "ev-unc-rel"
                ]
            self.assertEqual(got, [None])

        # Multi-uncertain-batch sibling: p_full authorizes active u_full, while active
        # u_meta's released copy m_rel is co-pending in pending/. _unauthorized_uncertain_blocker
        # must scan pending/ for u_meta and block p_full ahead of m_rel.
        with self.subTest(case="full_replay_blocked_by_released_meta_when_authorizing_u_full"):
            self._fresh()
            self._end_uncertain(self._envelope("u_full_multi.json", [full_secret]))
            ended_1 = json.loads(
                (self.dest / batch_exporter.COMPLETED_FILENAME).read_bytes()
            )["batches"]
            u_full_batch = ended_1[-1]
            u_full_copy = batch_exporter._uncertain_name(
                u_full_batch["files"][0], u_full_batch["job_id"]
            )
            (batch_exporter.uncertain_dir(self.dest) / u_full_copy).unlink()
            self.clock.advance(60)
            self._end_uncertain(self._envelope("u_meta_multi.json", [meta_v1]))
            (m_rel,) = self._released()
            os.replace(m_rel, self.dest / f"replay-{9:032x}.json")
            p_full = self.dest / f"replay-{0:032x}.json"
            p_full.write_bytes(
                json.dumps(
                    dict(
                        self._envelope_dict([full_secret]),
                        replayed_from=u_full_copy,
                        replayed_job_ids=[u_full_batch["job_id"]],
                    )
                ).encode("utf-8")
            )
            self.server.reply_done = True
            self._until_quiet(force=True)
            self.assertEqual(self._pending_names(), [])
            with self.server.lock:
                self.assertEqual(self.server.table, [])
            # Once the operator releases the parked copies (authorizing both uncertain
            # batches), metadata_only loads and full_secret is suppressed.
            self.clock.advance(60)
            self.assertEqual(len(self._released()), 2)
            self._until_quiet(force=True)
            self.assertEqual(self._pending_names(), [])
            with self.server.lock:
                got = [r.get("content") for r in self.server.table]
            self.assertEqual(got, [None])

        # Hand-restored pre-downgrade lu-<20ns>-* parked behind a post-switch full uncertain
        # batch must persist parked_at in its JSON quarantined_at field and stay suppressed
        # after an intervening metadata_only load (both with and without replayed_origins).
        for strip_origins in (False, True):
            with self.subTest(
                case=f"hand_restored_parked_pre_downgrade_lu_suppressed_strip_{strip_origins}"
            ):
                self._fresh()
                t_900 = float(self.clock.wall)
                quarantine_at(t_900, full_secret)
                t_1000 = t_900 + 100.0
                t_1050 = t_900 + 150.0
                self.clock.wall = t_1050
                self._end_uncertain(self._envelope("u_full_1050.json", [full_v2]))
                self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
                self.assertEqual(self._run(enabled=False), _DONE)
                unc_files = self._uncertain_files()
                self.assertEqual(len(unc_files), 2)
                parked_file = next(
                    p for p in unc_files if json.loads(p.read_bytes())["rows"] == [full_secret]
                )
                primary_file = next(p for p in unc_files if p != parked_file)
                parked_env = json.loads(parked_file.read_bytes())
                self.assertEqual(parked_env.get("quarantined_at"), t_900)
                if strip_origins:
                    parked_env.pop("replayed_origins", None)
                primary_file.unlink()
                parked_file.unlink()
                # Load metadata_only at t_1000 (between t_900 and t_1050).
                self.clock.wall = t_1000
                self.server.reply_done = True
                self._envelope("m_v1_1000.json", [meta_v1])
                self.assertEqual(self._run(force=True), _DONE)
                # Operator puts the parked lu-* file directly back into dest_dir/ by hand.
                restored = self.dest / parked_file.name
                restored.write_bytes(json.dumps(parked_env).encode("utf-8"))
                res = self._run(force=True)
                self.assertEqual(res, _DONE)
                self.assertEqual(res.rows_already_loaded, 1)
                with self.server.lock:
                    got = [r.get("content") for r in self.server.table]
                self.assertEqual(got, [None])

        # Two or more distinct non-metadata_only versions parked behind a metadata_only
        # uncertain batch must NOT mutually re-park each other forever once u_meta's
        # primary metadata_only copy has been removed and the parked files are replayed.
        for with_u_full in (False, True):
            with self.subTest(
                case=f"two_distinct_full_versions_behind_removed_u_meta_export_u_full_{with_u_full}"
            ):
                self._fresh()
                full_a = _row(
                    "ev-unc-rel",
                    content=json.dumps({"text": "FULL_VERSION_A"}),
                    attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
                )
                full_b = _row(
                    "ev-unc-rel",
                    content=json.dumps({"text": "FULL_VERSION_B"}),
                    attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
                )
                u_full_job_id: str | None = None
                if with_u_full:
                    self._end_uncertain(self._envelope("u_full_prior.json", [full_v2]))
                    ended_0 = json.loads(
                        (self.dest / batch_exporter.COMPLETED_FILENAME).read_bytes()
                    )["batches"]
                    u_full_b = ended_0[-1]
                    u_full_job_id = u_full_b["job_id"]
                    u_full_copy = batch_exporter._uncertain_name(
                        u_full_b["files"][0], u_full_job_id
                    )
                    (batch_exporter.uncertain_dir(self.dest) / u_full_copy).unlink()
                    self.clock.advance(60)
                self._end_uncertain(self._envelope("u_meta_two.json", [meta_v1]))
                ended = json.loads(
                    (self.dest / batch_exporter.COMPLETED_FILENAME).read_bytes()
                )["batches"]
                u_meta_b = ended[-1]
                u_meta_copy = batch_exporter._uncertain_name(
                    u_meta_b["files"][0], u_meta_b["job_id"]
                )
                self.clock.advance(60)
                quarantine_at(self.clock.wall, full_a)
                self.clock.advance(10)
                quarantine_at(self.clock.wall, full_b)
                self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 2)
                self.assertEqual(self._run(enabled=False), _DONE)
                unc_files = self._uncertain_files()
                self.assertEqual(len(unc_files), 3)
                # Operator checks u_meta, removes its primary metadata_only copy, and
                # replays both parked full siblings.
                (batch_exporter.uncertain_dir(self.dest) / u_meta_copy).unlink()
                dl_dir = spool.dead_letter_dir(self.dest)
                spool.ensure_secure_dir(dl_dir, root_boundary=self.dest)
                for p in self._uncertain_files():
                    if u_full_job_id is not None:
                        env_p = json.loads(p.read_bytes())
                        env_p["replayed_job_ids"] = [u_full_job_id]
                        p.write_bytes(json.dumps(env_p).encode("utf-8"))
                    os.replace(p, dl_dir / p.name)
                self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 2)
                self.server.reply_done = True
                self._until_quiet(force=True)
                self.assertEqual(self._pending_names(), [])
                self.assertEqual(self._uncertain(), [])
                with self.server.lock:
                    got = sorted(
                        r["content"]["text"]
                        for r in self.server.table
                        if isinstance(r.get("content"), dict)
                    )
                self.assertEqual(got, ["FULL_VERSION_A", "FULL_VERSION_B"])

    def test_hand_restored_hex_copy_filename_matches_ended_origins_and_aside(self) -> None:
        full_ev1 = _row(
            "ev-hex-1",
            content=json.dumps({"text": "SECRET_EV1_SAME_TICK"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        meta_ev1 = _row(
            "ev-hex-1",
            content=None,
            attributes=json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
        )
        full_ev2 = _row(
            "ev-hex-2",
            content=json.dumps({"text": "SECRET_EV2_SAME_TICK"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        meta_ev2 = _row(
            "ev-hex-2",
            content=None,
            attributes=json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
        )
        full_post = _row(
            "ev-hex-1",
            content=json.dumps({"text": "FULL_POST_OSCILLATION"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )

        # 1. 100% unmodified hand-restored dl-<32hex>.json in a same-tick 2-step downgrade
        #    chain resolves its (completed_at, batch_seq) from ended_copy_origins.
        with self.subTest(case="unmodified_hand_restored_dl_hex_same_tick_chain"):
            self._fresh()
            self.server.reply_done = True
            self.clock.wall = 1000.0
            for idx, batch_rows in enumerate(
                ([full_ev1], [full_ev2, meta_ev1], [meta_ev2])
            ):
                self._envelope(f"b{idx}.json", batch_rows)
                self.server.next_job_errors = [_ACCESS_DENIED]
                self.assertEqual(self._run(force=True), _DONE)
            dl_dir = spool.dead_letter_dir(self.dest)
            dl_files = sorted(p for p in dl_dir.iterdir() if p.name.startswith("dl-"))
            self.assertEqual(len(dl_files), 3)
            # Identify Batch 1 ([full_ev2, meta_ev1]) and restore it completely unmodified
            # by hand into dest_dir/, while replaying Batch 0 and Batch 2 via spool.
            batch1_dl = next(
                p for p in dl_files if len(json.loads(p.read_bytes())["rows"]) == 2
            )
            os.replace(batch1_dl, self.dest / batch1_dl.name)
            self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 2)
            # Rename the Batch 0 and Batch 2 replays so Batch 0 sorts lexicographically first.
            for p in list(self.dest.iterdir()):
                if not p.name.startswith("replay-"):
                    continue
                rows_p = json.loads(p.read_bytes())["rows"]
                if rows_p == [full_ev1]:
                    os.replace(p, self.dest / f"replay-{0:032x}.json")
                elif rows_p == [meta_ev2]:
                    os.replace(p, self.dest / f"replay-{2:032x}.json")
            self._until_quiet(force=True)
            self.assertEqual(self._pending_names(), [])
            with self.server.lock:
                got_by_id = {r["event_id"]: r.get("content") for r in self.server.table}
                leaked = [r for r in self.server.table if r.get("content") is not None]
            self.assertEqual(leaked, [])
            self.assertEqual(got_by_id, {"ev-hex-1": None, "ev-hex-2": None})

        # 2. Hand-restored dl-<32hex>.json (metadata_only at t_1000) with quarantined_at=None
        #    co-pending with older replay-full (t_900) must still precede full and suppress it.
        with self.subTest(case="hand_restored_dl_hex_null_quarantined_at_blocks_older_full"):
            self._fresh()
            self.server.reply_done = True
            self.clock.wall = 900.0
            self._envelope("old_full.json", [full_ev1])
            self.server.next_job_errors = [_ACCESS_DENIED]
            self.assertEqual(self._run(force=True), _DONE)
            self.clock.wall = 1000.0
            self._envelope("new_meta.json", [meta_ev1])
            self.server.next_job_errors = [_ACCESS_DENIED]
            self.assertEqual(self._run(force=True), _DONE)
            dl_dir = spool.dead_letter_dir(self.dest)
            dl_files = sorted(p for p in dl_dir.iterdir() if p.name.startswith("dl-"))
            self.assertEqual(len(dl_files), 2)
            meta_dl = next(
                p for p in dl_files if json.loads(p.read_bytes())["rows"] == [meta_ev1]
            )
            meta_env = json.loads(meta_dl.read_bytes())
            meta_env["quarantined_at"] = None
            meta_dl.unlink()
            self.assertEqual(spool.replay_dead_letters(self.dest)["replayed_rows"], 1)
            for p in list(self.dest.iterdir()):
                if p.name.startswith("replay-"):
                    os.replace(p, self.dest / f"replay-{0:032x}.json")
            (self.dest / meta_dl.name).write_bytes(json.dumps(meta_env).encode("utf-8"))
            self._until_quiet(force=True)
            self.assertEqual(self._pending_names(), [])
            with self.server.lock:
                got = [r.get("content") for r in self.server.table]
            self.assertEqual(got, [None])

        # 3. Hand-restored lu-<32hex>.json (metadata_only at t_1000) with quarantined_at=None
        #    co-pending with older streaming-only dl-<t_900_ns>-...json exports meta without
        #    spuriously parking full in load-uncertain/ or stalling meta.
        with self.subTest(case="hand_restored_lu_hex_null_quarantined_at_with_streaming_full"):
            self._fresh()
            self.clock.wall = 1000.0
            self._end_uncertain(self._envelope("u_meta_hex.json", [meta_ev1]))
            unc_file = self._uncertain_files()[0]
            unc_env = json.loads(unc_file.read_bytes())
            unc_env["quarantined_at"] = None
            unc_file.unlink()
            (self.dest / unc_file.name).write_bytes(json.dumps(unc_env).encode("utf-8"))
            t_900_ns = int(900.0 * 1_000_000_000)
            full_dl_name = f"dl-{t_900_ns:020d}-1-00000000.json"
            full_env = dict(
                self._envelope_dict([full_ev1]),
                attempts=3,
                quarantined_at=900.0,
            )
            (self.dest / full_dl_name).write_bytes(json.dumps(full_env).encode("utf-8"))
            self.server.reply_done = True
            res = self._run(force=True)
            self.assertEqual(res.delegate, ())
            self.assertEqual(self._uncertain(), [])
            with self.server.lock:
                got = [r.get("content") for r in self.server.table]
            self.assertEqual(got, [None])

        # 4. Hand-restored dl-<32hex>.json with quarantined_at=None (and non-identical row
        #    digest) on the SAME wall-clock tick (t=1000, seq=0 vs meta seq=1) after
        #    metadata_only -> full oscillation requires matched_pre_switch_dl via
        #    _is_loaded -> _matches_cross_privacy_aside(filename=path.name).
        with self.subTest(case="hand_restored_dl_hex_null_ts_suppressed_after_oscillation"):
            self._fresh()
            self.server.reply_done = True
            self.clock.wall = 1000.0
            self._envelope("pre_osc_full.json", [full_ev1])
            self.server.next_job_errors = [_ACCESS_DENIED]
            self.assertEqual(self._run(force=True), _DONE)
            dl_dir = spool.dead_letter_dir(self.dest)
            pre_dl = next(p for p in dl_dir.iterdir() if p.name.startswith("dl-"))
            pre_env = json.loads(pre_dl.read_bytes())
            pre_env["quarantined_at"] = None
            pre_env["rows"] = [
                _row(
                    "ev-hex-1",
                    content=json.dumps({"text": "SECRET_PRE_OSC_VARIANT"}),
                    attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
                )
            ]
            pre_dl.unlink()
            self.clock.wall = 1000.0
            self._envelope("osc_meta.json", [meta_ev1])
            self.assertEqual(self._run(force=True), _DONE)
            self.clock.wall = 1100.0
            self._envelope("osc_full_post.json", [full_post])
            self.assertEqual(self._run(force=True), _DONE)
            (self.dest / pre_dl.name).write_bytes(json.dumps(pre_env).encode("utf-8"))
            res = self._run(force=True)
            self.assertEqual(res, _DONE)
            self.assertEqual(res.rows_already_loaded, 1)
            with self.server.lock:
                got = [r.get("content") for r in self.server.table]
            self.assertEqual(got, [None, {"text": "FULL_POST_OSCILLATION"}])

    def test_insert_all_fallback_and_delegation_paths_enforce_downgrade_ordering(self) -> None:
        full_old = _row(
            "ev-deg-order",
            content=json.dumps({"text": "SECRET_OLD_FULL_DELEGATE"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        meta_new = _row(
            "ev-deg-order",
            content=None,
            attributes=json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
        )

        def stage_full_first_pair(*, full_streaming: bool = False) -> tuple[Path, Path]:
            t0_ns = int(900.0 * 1_000_000_000)
            t1_ns = int(1000.0 * 1_000_000_000)
            full_env = dict(
                self._envelope_dict([full_old]),
                replayed_from=f"dl-{t0_ns:020d}-1-00000001.json",
                quarantined_at=900.0,
            )
            if full_streaming:
                full_env["attempts"] = 3
            meta_env = dict(
                self._envelope_dict([meta_new]),
                replayed_from=f"dl-{t1_ns:020d}-1-00000002.json",
                quarantined_at=1000.0,
            )
            p_full = self.dest / f"replay-{0:032x}.json"
            p_meta = self.dest / f"replay-{1:032x}.json"
            p_full.write_bytes(json.dumps(full_env).encode("utf-8"))
            p_meta.write_bytes(json.dumps(meta_env).encode("utf-8"))
            return p_full, p_meta

        # 1. enabled=False delegates newer metadata_only before older full.
        with self.subTest(case="enabled_false"):
            self._fresh()
            p_full, p_meta = stage_full_first_pair()
            res = self._run(enabled=False)
            self.assertEqual([p.name for p in res.delegate], [p_meta.name, p_full.name])

        # 2. handed_over on 403 jobs.insert delegates newer metadata_only before older full.
        with self.subTest(case="handed_over_403_jobs_insert"):
            self._fresh()
            p_full, p_meta = stage_full_first_pair()
            self.server.faults["upload"].append(_NO_JOBS)
            res = self._run(force=True)
            self.assertEqual([p.name for p in res.delegate], [p_meta.name, p_full.name])

        # 3. handed_over on invalid job delegates newer metadata_only before older full.
        with self.subTest(case="handed_over_invalid_job"):
            self._fresh()
            p_full, p_meta = stage_full_first_pair()
            self.server.reply_done = True
            self.server.next_job_errors = [("invalid", "bad row")]
            res = self._run(force=True)
            self.assertEqual([p.name for p in res.delegate], [p_meta.name, p_full.name])

        # 4. _unlocated on 403/404 datasets.get defers older full and delegates only meta first.
        for label, ds_fault in (
            ("unlocated_403_datasets_get", ("status", 403, _error(403, "denied", "accessDenied"))),
            ("unlocated_404_datasets_get", ("status", 404, _error(404, _DATASET_404, "notFound"))),
        ):
            with self.subTest(case=label):
                self._fresh()
                p_full, p_meta = stage_full_first_pair()
                self.server.faults["dataset"].append(ds_fault)
                res = self._run(force=True)
                self.assertEqual([p.name for p in res.delegate], [p_meta.name])
                self.assertIn(p_full.name, self._pending_names())

        # 5. _unlocated with batch=meta and pending_delegates=[streaming full] delegates meta first.
        with self.subTest(case="unlocated_with_streaming_pending_delegate"):
            self._fresh()
            p_full, p_meta = stage_full_first_pair(full_streaming=True)
            self.server.faults["dataset"].append(
                ("status", 403, _error(403, "denied", "accessDenied"))
            )
            res = self._run(force=True)
            self.assertEqual([p.name for p in res.delegate], [p_meta.name, p_full.name])

        # 6. downgrade_only=True preserves original slot order when no downgrade edges exist.
        with self.subTest(case="downgrade_only_preserves_unrelated_order"):
            self._fresh()
            r_a = _row("ev-unrel-a", content=json.dumps({"text": "A"}))
            r_b = _row("ev-unrel-b", content=json.dumps({"text": "B"}))
            p_a = self.dest / f"replay-{0:032x}.json"
            p_b = self.dest / f"replay-{1:032x}.json"
            p_a.write_bytes(
                json.dumps(
                    dict(self._envelope_dict([r_a]), quarantined_at=2000.0)
                ).encode("utf-8")
            )
            p_b.write_bytes(
                json.dumps(
                    dict(self._envelope_dict([r_b]), quarantined_at=1000.0)
                ).encode("utf-8")
            )
            res = self._run(enabled=False)
            self.assertEqual([p.name for p in res.delegate], [p_a.name, p_b.name])

    def test_write_split_pending_preserves_filename_provenance_across_oscillation(self) -> None:
        full_a = _row(
            "ev-split-prov",
            content=json.dumps({"text": "SECRET_SPLIT_A"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        full_b = _row(
            "ev-split-prov",
            content=json.dumps({"text": "SECRET_SPLIT_B"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        meta_v1 = _row(
            "ev-split-prov",
            content=None,
            attributes=json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
        )
        full_post = _row(
            "ev-split-prov",
            content=json.dumps({"text": "FULL_POST_SPLIT"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )

        for kind in ("timestamped_dl_ns", "hex_dl_ended_copy"):
            with self.subTest(kind=kind):
                self._fresh()
                self.server.reply_done = True
                if kind == "timestamped_dl_ns":
                    t_900_ns = int(900.0 * 1_000_000_000)
                    src_name = f"dl-{t_900_ns:020d}-1-00000000.json"
                    src_env = dict(
                        self._envelope_dict([full_a, full_b]),
                        quarantined_at=None,
                    )
                    src_path = self.dest / src_name
                    src_path.write_bytes(json.dumps(src_env).encode("utf-8"))
                else:
                    self.clock.wall = 900.0
                    self._envelope("seed_split.json", [full_a])
                    self.server.next_job_errors = [_ACCESS_DENIED]
                    self.assertEqual(self._run(force=True), _DONE)
                    dl_dir = spool.dead_letter_dir(self.dest)
                    src_dl = next(p for p in dl_dir.iterdir() if p.name.startswith("dl-"))
                    src_name = src_dl.name
                    src_env = json.loads(src_dl.read_bytes())
                    src_env["quarantined_at"] = None
                    src_env["rows"] = [full_a, full_b]
                    src_dl.unlink()
                    src_path = self.dest / src_name
                    src_path.write_bytes(json.dumps(src_env).encode("utf-8"))

                # Trigger _screen(..., sealing=True) split while denying upload with 429 so
                # the batch drops and does not load; then drop the original source file.
                self.server.faults["upload"].append(
                    ("status", 429, _error(429, "rate limit", "rateLimitExceeded"))
                )
                self._run(force=True)
                split_files = [
                    p
                    for p in self.dest.iterdir()
                    if p.name.startswith("replay-s-") and p.name.endswith(".json")
                ]
                self.assertEqual(len(split_files), 1, self._pending_names())
                split_path = split_files[0]
                split_env = json.loads(split_path.read_bytes())
                self.assertIn(src_name, split_env.get("replayed_origins") or [])

                # Remove original file and manifest, then load metadata_only (t_1000) and
                # post-reenable full_post (t_1100) so latest_is_meta == False.
                if src_path.exists():
                    src_path.unlink()
                manifest_path = self.dest / batch_exporter.MANIFEST_FILENAME
                if manifest_path.exists():
                    manifest_path.unlink()
                saved_split = split_path.read_bytes()
                split_path.unlink()
                self.clock.wall = 1000.0
                self._envelope("m_osc.json", [meta_v1])
                self.assertEqual(self._run(force=True), _DONE)
                self.clock.wall = 1100.0
                self._envelope("f_osc.json", [full_post])
                self.assertEqual(self._run(force=True), _DONE)

                # Put the split overflow file back and process: pre-downgrade SECRET_SPLIT_B
                # must be suppressed via preserved filename provenance in replayed_origins.
                split_path.write_bytes(saved_split)
                res = self._run(force=True)
                self.assertEqual(res, _DONE)
                self.assertEqual(res.rows_already_loaded, 1)
                with self.server.lock:
                    got = [r.get("content") for r in self.server.table]
                self.assertEqual(got, [None, {"text": "FULL_POST_SPLIT"}])

    def test_pending_delegate_and_multibatch_delegated_row_ids_block_older_full_replays(
        self,
    ) -> None:
        ev_a = _row("ev-f1-a", content=json.dumps({"text": "ANCHOR_A"}))
        ev_other = _row("ev-f1-other", content=json.dumps({"text": "ANCHOR_OTHER"}))
        t0_ns = int(900.0 * 1_000_000_000)
        t1_ns = int(1000.0 * 1_000_000_000)

        def make_pair(
            secret: str, *, mode: str, overlap_anchor: bool
        ) -> tuple[Path, Path]:
            full_old = _row(
                "ev-f1-b",
                content=json.dumps({"text": secret}),
                attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
            )
            if mode == "multimodal":
                meta_new = _row(
                    "ev-f1-b",
                    content=None,
                    content_parts=[{"text": "part"}],
                    attributes=json.dumps(
                        {"model": "test-model", "privacy_mode": "metadata_only"}
                    ),
                )
            else:
                meta_new = _row(
                    "ev-f1-b",
                    content=None,
                    attributes=json.dumps(
                        {"model": "test-model", "privacy_mode": "metadata_only"}
                    ),
                )
            meta_rows = [ev_a, meta_new] if overlap_anchor else [meta_new]
            meta_env = dict(
                self._envelope_dict(meta_rows),
                replayed_from=f"dl-{t1_ns:020d}-1-00000002.json",
                quarantined_at=1000.0,
            )
            if mode == "streaming":
                meta_env["attempts"] = 3
            full_env = dict(
                self._envelope_dict([full_old]),
                replayed_from=f"dl-{t0_ns:020d}-1-00000001.json",
                quarantined_at=900.0,
            )
            p_full = self.dest / f"replay-{0:032x}.json"
            p_meta = self.dest / f"replay-{1:032x}.json"
            p_full.write_bytes(json.dumps(full_env).encode("utf-8"))
            p_meta.write_bytes(json.dumps(meta_env).encode("utf-8"))
            return p_full, p_meta

        # 1. Single-batch _PendingDelegate (both streaming and multimodal) must add
        # non_empty_ids to taken so older loadable full replays cannot join the batch.
        for mode in ("streaming", "multimodal"):
            with self.subTest(case=f"single_batch_pending_delegate_{mode}"):
                self._fresh()
                self._envelope("00_ev_a.json", [ev_a])
                p_full, _p_meta = make_pair(
                    f"SECRET_F1_SINGLE_{mode}", mode=mode, overlap_anchor=True
                )
                self.server.faults["upload"].append(
                    ("status", 429, _error(429, "rate limit", "rateLimitExceeded"))
                )
                self._run(force=True)
                manifest = json.loads(
                    (self.dest / batch_exporter.MANIFEST_FILENAME).read_bytes()
                )
                self.assertEqual([e["name"] for e in manifest["files"]], ["00_ev_a.json"])
                self.assertIn(p_full.name, self._pending_names())
                with self.server.lock:
                    self.assertNotIn(
                        f"SECRET_F1_SINGLE_{mode}", json.dumps(self.server.table)
                    )

        # 2. Multi-batch _drain loop (after_batch=True) must seed deferred_ids from
        # self.delegated_row_ids so Batch 2 does not seal older full replays behind
        # non-overlapping delegated replays (both streaming and multimodal).
        for mode in ("streaming", "multimodal"):
            with self.subTest(case=f"multibatch_direct_delegated_{mode}"):
                self._fresh()
                self.server.reply_done = True
                self._envelope("00_other.json", [ev_other])
                p_full, p_meta = make_pair(
                    f"SECRET_F1_MULTI_{mode}", mode=mode, overlap_anchor=False
                )
                res = self._run(force=True)
                self.assertEqual([p.name for p in res.delegate], [p_meta.name])
                self.assertIn(p_full.name, self._pending_names())
                with self.server.lock:
                    self.assertEqual([r["event_id"] for r in self.server.table], ["ev-f1-other"])
                    self.assertNotIn(
                        f"SECRET_F1_MULTI_{mode}", json.dumps(self.server.table)
                    )

        # 3. Multi-batch _drain loop after staged _PendingDelegate flush (Batch 1 completes
        # immediately and flushes staged_delegates before Batch 2 seals).
        for mode in ("streaming", "multimodal"):
            with self.subTest(case=f"multibatch_staged_delegate_{mode}"):
                self._fresh()
                self.server.reply_done = True
                self._envelope("00_ev_a.json", [ev_a])
                p_full, p_meta = make_pair(
                    f"SECRET_F1_STAGED_{mode}", mode=mode, overlap_anchor=True
                )
                res = self._run(force=True)
                self.assertEqual([p.name for p in res.delegate], [p_meta.name])
                self.assertIn(p_full.name, self._pending_names())
                with self.server.lock:
                    self.assertEqual([r["event_id"] for r in self.server.table], ["ev-f1-a"])
                    self.assertNotIn(
                        f"SECRET_F1_STAGED_{mode}", json.dumps(self.server.table)
                    )

    def test_for_insert_all_propagates_held_kept_ids_into_in_flight(self) -> None:
        ev_a = _row("ev-f2-a", content=json.dumps({"text": "ANCHOR_F2"}))
        meta_b = _row(
            "ev-f2-b",
            content=None,
            attributes=json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
        )
        full_b = _row(
            "ev-f2-b",
            content=json.dumps({"text": "SECRET_F2"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        ev_c = _row("ev-f2-c", content=json.dumps({"text": "CHAIN_C"}))
        ev_ok = _row("ev-f2-ok", content=json.dumps({"text": "UNRELATED_OK"}))

        def hold_ev_a_in_manifest() -> None:
            self._envelope("00_ev_a.json", [ev_a])
            self.server.faults["upload"].append(
                ("status", 429, _error(429, "rate limit", "rateLimitExceeded"))
            )
            self._run(force=True)
            manifest = json.loads(
                (self.dest / batch_exporter.MANIFEST_FILENAME).read_bytes()
            )
            self.assertEqual(manifest["state"], "sealed")
            self.assertEqual([e["name"] for e in manifest["files"]], ["00_ev_a.json"])

        with self.subTest(case="transitive_in_flight_wait_enabled_false"):
            self._fresh()
            hold_ev_a_in_manifest()
            t0_ns = int(900.0 * 1_000_000_000)
            t1_ns = int(1000.0 * 1_000_000_000)
            p_full = self.dest / f"replay-{0:032x}.json"
            p_meta = self.dest / f"replay-{1:032x}.json"
            p_full.write_bytes(
                json.dumps(
                    dict(
                        self._envelope_dict([full_b]),
                        replayed_from=f"dl-{t0_ns:020d}-1-00000001.json",
                        quarantined_at=900.0,
                    )
                ).encode("utf-8")
            )
            p_meta.write_bytes(
                json.dumps(
                    dict(
                        self._envelope_dict([ev_a, meta_b]),
                        replayed_from=f"dl-{t1_ns:020d}-1-00000002.json",
                        quarantined_at=1000.0,
                    )
                ).encode("utf-8")
            )
            res = self._run(enabled=False)
            self.assertEqual(res.delegate, ())
            self.assertIn(p_meta.name, res.held)
            self.assertIn(p_full.name, res.held)

        with self.subTest(case="three_hop_transitive_in_flight_chain"):
            self._fresh()
            hold_ev_a_in_manifest()
            p1 = self._envelope("01_hop1.json", [ev_a, meta_b])
            p2 = self._envelope("02_hop2.json", [meta_b, ev_c])
            p3 = self._envelope("03_hop3.json", [ev_c])
            res = self._run(enabled=False)
            self.assertEqual(res.delegate, ())
            self.assertTrue({p1.name, p2.name, p3.name}.issubset(res.held))

        with self.subTest(case="unreadable_file_keeps_unrelated_file_moving"):
            self._fresh()
            hold_ev_a_in_manifest()
            bad = self._envelope("01_unreadable.json", [meta_b])
            ok = self._envelope("02_unrelated.json", [ev_ok])
            real_read = spool._open_regular_nofollow_read

            def fail_bad(path: Path) -> bytes:
                if path.name == bad.name:
                    raise OSError(errno.EIO, "transient read error")
                return real_read(path)

            with mock.patch.object(spool, "_open_regular_nofollow_read", side_effect=fail_bad):
                res = self._run(enabled=False)
            self.assertIn(bad.name, res.held)
            self.assertEqual([p.name for p in res.delegate], [ok.name])

    def test_screen_rewrite_pending_preserves_filename_provenance_on_recovered_spill(
        self,
    ) -> None:
        loaded_sib = _row("ev-f3-loaded", content=json.dumps({"text": "ALREADY_LOADED"}))
        meta_row = _row(
            "ev-f3-target",
            content=None,
            attributes=json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
        )
        full_old = _row(
            "ev-f3-target",
            content=json.dumps({"text": "SECRET_F3"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )
        full_post = _row(
            "ev-f3-target",
            content=json.dumps({"text": "FULL_POST_F3"}),
            attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
        )

        # 1. POSIX target-name collision (FileExistsError in _give_back) spilling a
        # hand-restored dl-<32hex>.json copy to recovered-<16hex>.json must preserve
        # filename provenance in replayed_origins and keep delegated_digests in sync.
        with self.subTest(case="posix_collision_hex_dl_copending_downgrade"):
            self._fresh()
            self.server.reply_done = True
            self.clock.wall = 1000.0
            self._envelope("seed_f3_dl.json", [meta_row])
            self.server.next_job_errors = [_ACCESS_DENIED]
            self.assertEqual(self._run(force=True), _DONE)
            dl_dir = spool.dead_letter_dir(self.dest)
            src_dl = next(p for p in dl_dir.iterdir() if p.name.startswith("dl-"))
            src_name = src_dl.name
            src_env = json.loads(src_dl.read_bytes())
            src_dl.unlink()

            # Load loaded_sib so _screen partially strips it and calls _rewrite_pending.
            self._envelope("seed_loaded_sib.json", [loaded_sib])
            self.assertEqual(self._run(force=True), _DONE)

            src_env["quarantined_at"] = None
            src_env["rows"] = [loaded_sib, meta_row]
            (self.dest / src_name).write_bytes(json.dumps(src_env).encode("utf-8"))

            real_link = os.link

            def collide_once(src: Any, dst: Any) -> None:
                if Path(dst).name == src_name:
                    raise FileExistsError(errno.EEXIST, "target occupied")
                real_link(src, dst)

            with mock.patch.object(os, "link", side_effect=collide_once):
                res_del = self._run(enabled=False)

            recovered = [
                p
                for p in self.dest.iterdir()
                if p.name.startswith("recovered-") and p.name.endswith(".json")
            ]
            self.assertEqual(len(recovered), 1, self._pending_names())
            rec_path = recovered[0]
            rec_bytes = rec_path.read_bytes()
            rec_env = json.loads(rec_bytes)
            self.assertIn(src_name, rec_env.get("replayed_origins") or [])
            self.assertEqual(
                res_del.delegated_digests.get(rec_path.name),
                hashlib.sha256(rec_bytes).hexdigest(),
            )

            # Now stage an older loadable full replay (t_900) alongside the spilled
            # recovered-<16hex>.json (origin t_1000 via replayed_origins): meta_row
            # must seal first and suppress SECRET_F3.
            t_900_ns = int(900.0 * 1_000_000_000)
            p_full = self.dest / f"replay-{0:032x}.json"
            p_full.write_bytes(
                json.dumps(
                    dict(
                        self._envelope_dict([full_old]),
                        replayed_from=f"dl-{t_900_ns:020d}-1-00000001.json",
                        quarantined_at=900.0,
                    )
                ).encode("utf-8")
            )
            res = self._run(force=True)
            self.assertEqual(res, _DONE)
            with self.server.lock:
                target_rows = [
                    r.get("content")
                    for r in self.server.table
                    if r["event_id"] == "ev-f3-target"
                ]
            self.assertEqual(target_rows, [None])

        # 2. _LINK_UNSUPPORTED_ERRNOS (EPERM) spilling a hand-restored dl-<20ns>-*.json
        # copy to recovered-<16hex>.json must preserve provenance across oscillation and
        # match both delegated_digests and screen_envelope_for_streaming.
        with self.subTest(case="link_unsupported_dl_ns_oscillation"):
            self._fresh()
            self.server.reply_done = True
            self._envelope("seed_loaded_sib2.json", [loaded_sib])
            self.assertEqual(self._run(force=True), _DONE)

            t_900_ns = int(900.0 * 1_000_000_000)
            src_name = f"dl-{t_900_ns:020d}-1-00000000.json"
            src_env = dict(
                self._envelope_dict([loaded_sib, full_old]),
                quarantined_at=None,
            )
            (self.dest / src_name).write_bytes(json.dumps(src_env).encode("utf-8"))

            with mock.patch.object(
                os, "link", side_effect=OSError(errno.EPERM, "hard links unsupported")
            ):
                res_del = self._run(enabled=False)

            recovered = [
                p
                for p in self.dest.iterdir()
                if p.name.startswith("recovered-") and p.name.endswith(".json")
            ]
            if os.name == "posix":
                self.assertEqual(len(recovered), 1, self._pending_names())
                rec_path = recovered[0]
            else:
                # On Windows _give_back falls back to no-clobber os.rename into place.
                self.assertEqual(recovered, [], self._pending_names())
                self.assertEqual([p.name for p in res_del.delegate], [src_name])
                rec_path = res_del.delegate[0]
            rec_bytes = rec_path.read_bytes()
            rec_env = json.loads(rec_bytes)
            self.assertIn(src_name, rec_env.get("replayed_origins") or [])
            self.assertEqual(
                res_del.delegated_digests.get(rec_path.name),
                hashlib.sha256(rec_bytes).hexdigest(),
            )

            # Also verify screen_envelope_for_streaming returns matching bytes/origins
            # when rescreening a hand-restored dl-<20ns>-*.json copy directly.
            src_name2 = f"dl-{t_900_ns:020d}-1-00000009.json"
            src_path2 = self.dest / src_name2
            src_path2.write_bytes(json.dumps(src_env).encode("utf-8"))
            snap = batch_exporter.screen_envelope_for_streaming(
                src_path2,
                self.dest,
                self.cfg,
                extract_destination=_extract,
                stats={},
                now=self.clock.now,
                monotonic=self.clock.monotonic,
            )
            self.assertEqual(snap.action, "send")
            self.assertIsNotNone(snap.path)
            self.assertEqual(snap.raw, snap.path.read_bytes())
            self.assertIn(src_name2, (snap.envelope or {}).get("replayed_origins") or [])
            snap.path.unlink()

            # Park recovered bytes while running metadata_only (t_1000) -> full (t_1100)
            # oscillation, then restore recovered-<16hex>.json: pre-downgrade SECRET_F3
            # must be suppressed via preserved filename provenance.
            rec_path.unlink()
            self.clock.wall = 1000.0
            self._envelope("m_osc_f3.json", [meta_row])
            self.assertEqual(self._run(force=True), _DONE)
            self.clock.wall = 1100.0
            self._envelope("f_osc_f3.json", [full_post])
            self.assertEqual(self._run(force=True), _DONE)

            restore_path = (
                rec_path
                if os.name == "posix"
                else self.dest / "recovered-0123456789abcdef.json"
            )
            restore_path.write_bytes(rec_bytes)
            res = self._run(force=True)
            self.assertEqual(res, _DONE)
            self.assertEqual(res.rows_already_loaded, 1)
            with self.server.lock:
                target_rows = [
                    r.get("content")
                    for r in self.server.table
                    if r["event_id"] == "ev-f3-target"
                ]
            self.assertEqual(target_rows, [None, {"text": "FULL_POST_F3"}])

    def test_multitable_deferred_loadable_replay_blocks_older_streaming_only_replay(
        self,
    ) -> None:
        table_1 = dict(_DESTINATION)
        table_2 = dict(_DESTINATION, table="other_events")
        ev_t1 = _row("ev-mt-t1", content=json.dumps({"text": "TABLE_1_ROW"}))
        t0_ns = int(900.0 * 1_000_000_000)
        t1_ns = int(1000.0 * 1_000_000_000)

        def stage_multitable(
            secret: str,
            *,
            fresh_loadable: bool,
            use_pending_dead_letters: bool,
        ) -> tuple[Path, Path]:
            meta_b = _row(
                "ev-mt-t2",
                content=None,
                attributes=json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
            )
            full_b = _row(
                "ev-mt-t2",
                content=json.dumps({"text": secret}),
                attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
            )
            loadable_age = 0.0 if fresh_loadable else 400.0
            self._envelope("00_table1.json", [ev_t1], destination=table_1, age=loadable_age)
            p_meta = self._envelope(
                f"replay-{1:032x}.json",
                [meta_b],
                destination=table_2,
                age=loadable_age,
                replayed_from=f"dl-{t1_ns:020d}-1-00000002.json",
                quarantined_at=1000.0,
            )
            extra: dict[str, Any] = {
                "replayed_from": f"dl-{t0_ns:020d}-1-00000001.json",
                "quarantined_at": 900.0,
            }
            if use_pending_dead_letters:
                extra["pending_dead_letters"] = [
                    {
                        "rows": [_row("ev-mt-dead", content=json.dumps({"text": "DEAD"}))],
                        "reason": "invalid",
                    }
                ]
            else:
                extra["attempts"] = 3
            p_full_stream = self._envelope(
                f"replay-{0:032x}.json",
                [full_b],
                destination=table_2,
                age=400.0,
                **extra,
            )
            return p_meta, p_full_stream

        with self.subTest(case="force_false_aged_full"):
            self._fresh()
            p_meta, p_full_stream = stage_multitable(
                "SECRET_MT_FORCE_FALSE",
                fresh_loadable=True,
                use_pending_dead_letters=False,
            )
            res = self._run(force=False)
            self.assertEqual(res.delegate, ())
            self.assertIn(p_meta.name, self._pending_names())
            self.assertIn(p_full_stream.name, self._pending_names())
            with self.server.lock:
                self.assertNotIn("SECRET_MT_FORCE_FALSE", json.dumps(self.server.table))

        with self.subTest(case="force_true_running_job"):
            self._fresh()
            self.server.reply_done = False
            self.server.running_gets = 100
            p_meta, p_full_stream = stage_multitable(
                "SECRET_MT_RUNNING",
                fresh_loadable=False,
                use_pending_dead_letters=False,
            )
            res = self._run(force=True, deadline_in=40)
            self.assertEqual(self._manifest()["state"], "submitted")
            self.assertEqual(res.delegate, ())
            self.assertIn(p_meta.name, self._pending_names())
            self.assertIn(p_full_stream.name, self._pending_names())
            with self.server.lock:
                self.assertNotIn("SECRET_MT_RUNNING", json.dumps(self.server.table))

        with self.subTest(case="force_true_reply_done_sync"):
            self._fresh()
            self.server.reply_done = True
            p_meta, p_full_stream = stage_multitable(
                "SECRET_MT_SYNC",
                fresh_loadable=False,
                use_pending_dead_letters=False,
            )
            res = self._run(force=True)
            self.assertEqual(res.delegate, ())
            self.assertNotIn(p_meta.name, self._pending_names())
            self.assertNotIn(p_full_stream.name, self._pending_names())
            with self.server.lock:
                t2_rows = [
                    r.get("content")
                    for r in self.server.table
                    if r["event_id"] == "ev-mt-t2"
                ]
                self.assertEqual(t2_rows, [None])
                self.assertNotIn("SECRET_MT_SYNC", json.dumps(self.server.table))

        with self.subTest(case="pending_dead_letters_sync"):
            self._fresh()
            self.server.reply_done = True
            p_meta, p_full_stream = stage_multitable(
                "SECRET_MT_PDL_SYNC",
                fresh_loadable=False,
                use_pending_dead_letters=True,
            )
            res = self._run(force=True)
            self.assertNotIn(p_meta.name, self._pending_names())
            self.assertEqual([p.name for p in res.delegate], [p_full_stream.name])
            delegated_env = json.loads(p_full_stream.read_bytes())
            self.assertEqual(delegated_env["rows"], [])
            with self.server.lock:
                t2_rows = [
                    r.get("content")
                    for r in self.server.table
                    if r["event_id"] == "ev-mt-t2"
                ]
                self.assertEqual(t2_rows, [None])
                self.assertNotIn("SECRET_MT_PDL_SYNC", json.dumps(self.server.table))

    def test_non_loadable_screen_rewrite_preserves_actual_path_on_deferral(
        self,
    ) -> None:
        ev_sib = _row("ev-dp-sib", content=json.dumps({"text": "ALREADY_LOADED_SIB"}))
        ev_a = _row("ev-dp-a", content=json.dumps({"text": "BATCH1_ANCHOR"}))
        ev_x = _row("ev-dp-x", content=json.dumps({"text": "BRIDGE_ROW"}))
        ev_occ = _row("ev-dp-occ", content=json.dumps({"text": "CONCURRENT_OCCUPIER"}))
        meta_mm = _row(
            "ev-dp-target",
            content=None,
            content_parts=[{"text": "part"}],
            attributes=json.dumps({"model": "test-model", "privacy_mode": "metadata_only"}),
        )
        t0_ns = int(900.0 * 1_000_000_000)
        t1_ns = int(1000.0 * 1_000_000_000)

        def seed_loaded_sib() -> None:
            self._fresh()
            self.server.reply_done = True
            self._envelope("seed_dp_sib.json", [ev_sib])
            self.assertEqual(self._run(force=True), _DONE)

        def make_spill_link_hook(
            target_name: str, *, mode: str
        ) -> Any:
            real_link = os.link
            collided = False

            def hooked_link(src: Any, dst: Any) -> None:
                nonlocal collided
                if mode == "eperm":
                    raise OSError(errno.EPERM, "hard links unsupported")
                if not collided and Path(dst).name == target_name:
                    collided = True
                    # Simulate a concurrent writer occupying target_name on standard POSIX.
                    self._envelope(target_name, [ev_occ], age=0.0)
                real_link(src, dst)

            return hooked_link

        # 1-4: taken - batch_ids deferral path in _inspect after _screen rewrites a
        # partially-loaded non-loadable replay to a fresh actual_path across both
        # force=False (Load Job leak) and force=True + datasets.get 403 (insertAll leak)
        # under both standard-POSIX target-name collision and EPERM hard-link fallback.
        for spill_mode in ("posix_collision", "eperm"):
            for trigger_mode in ("force_false_load_job", "force_true_datasets_403"):
                case_name = f"taken_defer_{spill_mode}_{trigger_mode}"
                with self.subTest(case=case_name):
                    seed_loaded_sib()
                    secret = f"SECRET_DP_{spill_mode}_{trigger_mode}"
                    full_b = _row(
                        "ev-dp-target",
                        content=json.dumps({"text": secret}),
                        attributes=json.dumps({"model": "test-model", "privacy_mode": "full"}),
                    )
                    self._envelope("00_b1.json", [ev_a], age=0.0)
                    self._envelope("01_bridge.json", [ev_a, ev_x], age=0.0)
                    p_meta_mm = self._envelope(
                        f"replay-{1:032x}.json",
                        [ev_sib, ev_x, meta_mm],
                        age=0.0,
                        replayed_from=f"dl-{t1_ns:020d}-1-00000002.json",
                        quarantined_at=1000.0,
                    )
                    p_full = self._envelope(
                        f"replay-{0:032x}.json",
                        [full_b],
                        age=400.0,
                        replayed_from=f"dl-{t0_ns:020d}-1-00000001.json",
                        quarantined_at=900.0,
                    )
                    if trigger_mode == "force_true_datasets_403":
                        self.server.faults["dataset"].append(
                            (
                                "status",
                                403,
                                _error(403, "Access Denied: Dataset", "accessDenied"),
                            )
                        )
                    link_hook = make_spill_link_hook(p_meta_mm.name, mode=spill_mode)
                    with mock.patch.object(os, "link", side_effect=link_hook):
                        res = self._run(force=(trigger_mode == "force_true_datasets_403"))

                    spilled = [
                        p
                        for p in self.dest.iterdir()
                        if p.name.startswith("replay-r-") and p.name.endswith(".json")
                    ]
                    if spill_mode == "posix_collision" or os.name == "posix":
                        self.assertEqual(len(spilled), 1, self._pending_names())
                    else:
                        # On Windows _give_back falls back to no-clobber os.rename into place
                        # when the target name is unoccupied.
                        self.assertEqual(spilled, [], self._pending_names())
                        self.assertIn(p_meta_mm.name, self._pending_names())
                    self.assertNotIn(p_full.name, [p.name for p in res.delegate])
                    self.assertIn(p_full.name, self._pending_names())
                    with self.server.lock:
                        self.assertNotIn(secret, json.dumps(self.server.table))

        # 5: blocked_ids deferral path in _inspect after _screen rewrites a
        # partially-loaded non-loadable replay to actual_path must retain actual_path
        # in rest rather than re-inspecting the stale occupied original filename under
        # its old aged mtime in Iteration 2.
        with self.subTest(case="blocked_ids_posix_collision_preserves_actual_path"):
            seed_loaded_sib()
            self._envelope("00_stream_x.json", [ev_x], age=400.0, attempts=3)
            self._envelope("01_b1.json", [ev_a], age=0.0)
            p_meta_mm = self._envelope(
                f"replay-{1:032x}.json",
                [ev_sib, ev_x, meta_mm],
                age=400.0,
                replayed_from=f"dl-{t1_ns:020d}-1-00000002.json",
                quarantined_at=1000.0,
            )
            link_hook = make_spill_link_hook(p_meta_mm.name, mode="posix_collision")
            with mock.patch.object(os, "link", side_effect=link_hook):
                res = self._run(force=False)

            spilled = [
                p
                for p in self.dest.iterdir()
                if p.name.startswith("replay-r-") and p.name.endswith(".json")
            ]
            self.assertEqual(len(spilled), 1, self._pending_names())
            self.assertEqual([p.name for p in res.delegate], ["00_stream_x.json"])
            with self.server.lock:
                self.assertEqual([r["event_id"] for r in self.server.table], ["ev-dp-sib"])


if __name__ == "__main__":
    unittest.main()
