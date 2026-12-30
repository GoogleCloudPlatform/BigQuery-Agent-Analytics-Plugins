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

import collections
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
    "_write_uncertain", "_save_completed", "_rewrite_pending",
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
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

            def do_GET(self) -> None:  # noqa: N802
                fake._serve(self)

            def do_POST(self) -> None:  # noqa: N802
                fake._serve(self)

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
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


class _ExporterTestBase(unittest.TestCase):
    """A destination directory, a fake BigQuery, a fake clock and a client."""

    def setUp(self) -> None:
        batch_exporter._MEMORY_BACKOFF.clear()
        self.addCleanup(batch_exporter._MEMORY_BACKOFF.clear)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.server = _FakeJobs()
        self.addCleanup(self.server.close)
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
                "_stage_bytes_temp",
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
        self.assertEqual([f.name for f in dataclasses.fields(BatchPass)],
                         ["delegate", "held", "wake_at", "waiting", "did_work"])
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


class WireTest(_ExporterTestBase):
    """T1: the requests on the wire, byte for byte."""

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
            "_http_post": 3, "_save_manifest": 9, "_drop_manifest": 3, "_unlink": 5,
            "_save_completed": 3,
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
        self.assertEqual(self._run(), BatchPass((), frozenset({"a.json"}), None, False, False))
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
                self.assertEqual(self._run(enabled=enabled),
                                 BatchPass((), held, None, False, False))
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
        """Run one call that dies after the copy and the record, before the unlink."""
        with mock.patch.object(batch_exporter, "_unlink", side_effect=_Crash("power cut")):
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
        # The batch is listed before its first file is removed.
        self.assertEqual(self._record_jobs(), [(_JOB0, "dead_letter", ["a.json"])])
        self.clock.advance(700)
        self.assertEqual(self._run(), _DONE)
        self.assertEqual(self._dead_letter_files(), files)
        self.assertEqual(files[0].read_bytes(), before)  # found again, not written again
        self.assertEqual(
            (self.stats["rows_dead_lettered"], self.stats["files_dead_lettered"]), (1, 1)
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
            "_http_post": 1, "_save_manifest": 4, "_write_dead_letter": 2, "_unlink": 2,
            "_save_completed": 1, "_drop_manifest": 1,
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
        self.assertEqual(swept, 22)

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
        self._envelope("a.json", _rows("a", 2), attempts=3)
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
            "attempts": 3,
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
                writes = {"_unlink": 1, "_drop_manifest": 1}
                if crash == self._crash_before_the_record:
                    writes["_save_completed"] = 1
                self.assertEqual(dict(tap.calls), writes)
                self.assertEqual(self._dead_letter_files(), [])
                self.assertEqual(self._pending_names(), [replay.name])
                self.assertEqual(replay.read_bytes(), content)
                self.assertEqual(
                    (self.stats["rows_dead_lettered"], self.stats["files_dead_lettered"]), (1, 1)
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
            "_unlink": 2, "_drop_manifest": 1,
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
        self.assertEqual(swept, 22)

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
        self.assertEqual(dict(tap.calls), {"_unlink": 1, "_drop_manifest": 1})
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
        # The hook writes the sealed row of b.json again, under the same name.
        self._envelope("b.json", [_row("b-0")])
        self.clock.advance(700)
        self.assertEqual(self._run(), self._due_now())
        # The record lists a.json alone: b.json is in no copy, and it stays.
        self.assertEqual(self._pending_names(), ["b.json"])
        self.assertIsNone(self._manifest())
        self.assertEqual(
            (self.stats["rows_dead_lettered"], self.stats["files_dead_lettered"]), (1, 1)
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
            dict(tap.calls), {"_save_completed": 1, "_unlink": 1, "_save_manifest": 1}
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
        self.assertEqual(dict(tap.calls), {"_unlink": 1, "_drop_manifest": 1})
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
                    },
                    {
                        "name": "b.json",
                        "rows_sha256": _rows_sha256([_row("b-0")]),
                        "rows": 1,
                        "row_ids": _row_id("b-0"),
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
        real = batch_exporter._unlink

        def unlink(path: Path) -> None:
            seen.append((Path(path).name, self._record_jobs()))
            real(path)

        self._envelope("a.json", [_row("a-0")])
        self._envelope("b.json", [_row("b-0")])
        with mock.patch.object(batch_exporter, "_unlink", unlink):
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
        self.assertEqual(dict(tap.calls), {"_unlink": 1, "_drop_manifest": 1})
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
                    result, BatchPass((), frozenset({"a.json", "b.json"}), None, False, False)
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
        self.assertEqual(result, BatchPass((), frozenset({"a.json"}), None, False, False))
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
        again = self._envelope(
            "a.json", [_row("a-0")], age=5, pending_dead_letters=[{"row": 0}]
        )
        requests = len(self.server.requests)
        # Not a file a batch seals: the insertAll path owns it.
        self.assertEqual(
            self._run(force=True), BatchPass((again,), frozenset(), None, False, False)
        )
        self.assertEqual(self.stats.get("files_already_handled", 0), 0)
        self.assertEqual(self._pending_names(), ["a.json"])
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
        # The copies are found and listed, and not written again. The sources are
        # removed after that, and counted by the call that removes them.
        self.assertEqual(
            dict(tap.calls), {"_save_completed": 1, "_unlink": 2, "_drop_manifest": 1}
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
                        result, BatchPass((), frozenset({"a.json"}), None, False, False)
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
        """The last call dies after the copy and the record, before the unlink of the source."""
        return self._crash_in_the_last_call("_unlink")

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
        source = self._envelope("a.json", rows, attempts=3)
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
            "attempts": 3,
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
        # The batch is listed before its first file is removed.
        self.assertEqual(self._record_jobs(), [(_JOB0, "uncertain", ["a.json"])])
        self.clock.advance(700)
        self.assertEqual(self._last_call(), _DONE)
        self.assertEqual(self._uncertain_files(), [copy])
        self.assertEqual(copy.read_bytes(), before)
        # The call that wrote the copy died before it could report: this one counts it.
        self.assertEqual(self._counters(), (1, 1, 0, 0))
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
        self.assertEqual(swept, 14)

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
        # The record is not written for the row: it lists the batch as it did.
        self.assertEqual(self._record()["batches"], [listed])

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
        # The batch is listed as it was, before the batch of the new row.
        self.assertEqual(self._record()["batches"][0], listed)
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
            "a row no load job carries": ([_row("a-0", content_parts=[{"text": "part"}])], {}),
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
    def _copy_name(rows: list[dict[str, Any]]) -> str:
        """The name of the copy of ``a.json``, sealed with ``rows`` and sent as ``_JOB0``."""
        digest = _rows_sha256(rows).encode("ascii")
        identity = b"a.json\0" + digest + b"\0" + _JOB0.encode("ascii")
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
            "row_ids": _row_ids(rows),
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
        self._envelope("a.json", rows)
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
        # The call that wrote the copy was stopped before it counted the row.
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

    def test_t42_a_file_no_copy_can_be_is_not_taken_for_a_copy_of_some_rows(self) -> None:
        rows = _rows("a", 2)
        cases = {
            "no rows": [],
            "a row no load job carries": [
                _row("a-1"), _row("a-0", content_parts=[{"text": "part"}]),
            ],
            "a row of no listed file": [_row("a-1"), _row("x-0")],
            "a row more often than the sealed file has it": [_row("a-1"), _row("a-1")],
        }
        for name, held in cases.items():
            with self.subTest(name):
                self._fresh()
                source = self._envelope("a.json", rows)
                self._until_the_last_call()
                os.unlink(source)
                # A file has the name of the copy, and holds what no copy holds.
                folder = self.dest / _UNCERTAIN_DIR
                spool.ensure_secure_dir(folder, root_boundary=self.dest)
                spool.write_envelope_atomic(
                    folder, self._envelope_dict(held), filename=self._copy_name(rows)
                )
                (copy,) = self._uncertain_files()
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
            "a replay": {"replayed_from": "dl-0.json"},
            "a file put back by hand": {"quarantined_at": 5.0},
        }
        for name, extra in cases.items():
            with self.subTest(name):
                self._fresh()
                copy = self._one_row_in_no_copy()
                kept = copy.read_bytes()
                self._envelope("y.json", _rows("a", 2), **extra)
                # Someone checked the job and sends the rows: both go, and the copy stays.
                self.assertEqual(self._run(force=True), _DONE)
                self.assertEqual(self._upload_rows()[2:], [["a-0", "a-1"]])
                self.assertEqual(self._handled(), (0, 0))
                self.assertEqual(self._counters(), (0, 0, 0, 0))
                self.assertEqual(copy.read_bytes(), kept)

    def test_t43_such_a_row_that_no_load_job_carries_stays_in_its_file(self) -> None:
        copy = self._one_row_in_no_copy()
        kept = copy.read_bytes()
        y = self._envelope("y.json", [_row("a-0", content_parts=[{"text": "part"}])])
        before = y.read_bytes()
        # A copy holds rows a load job carries, and this is none: insertAll gets the file.
        self.assertEqual(
            self._run(force=True), BatchPass((y,), frozenset(), None, False, False)
        )
        self.assertEqual(y.read_bytes(), before)
        self.assertEqual(copy.read_bytes(), kept)
        self.assertEqual((self._handled(), self._counters()), ((0, 0), (0, 0, 0, 0)))

    def test_t43_a_call_stopped_after_the_copy_was_written_writes_it_once(self) -> None:
        cases = {
            # the rows of the pending file, and the write the call is stopped before
            "other rows are left in the file": ([_row("a-0"), _row("m-0")], "_rewrite_pending"),
            "no row is left in the file": ([_row("a-0")], "_unlink"),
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
                # The copy has the row, and the pending file has it still.
                self.assertEqual(dict(tap.calls), {"_write_uncertain": 1, write: 1})
                self.assertEqual([entry["rows"] for entry in self._uncertain()], [_rows("a", 2)])
                self.assertEqual(y.read_bytes(), before)
                kept = copy.read_bytes()
                tap.count_only()
                self.clock.advance(50)
                self.assertEqual(self._run(force=True), _DONE)
                # The next call finds the row in the copy: it is taken out, not copied again.
                self.assertEqual(tap.calls["_write_uncertain"], 0)
                self.assertEqual(copy.read_bytes(), kept)
                left = len(rows) - 1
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

        def rewrite(dest_dir: Path, filename: str, envelope: Any, seen: bytes) -> bool:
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
        (entry,) = self._uncertain()
        self.assertEqual((entry["rows"], entry["rows_sha256"]), (found, _rows_sha256(found)))
        # One sealed row takes one row: the second row of a-2 is no row of the batch.
        self.assertEqual(self._counters(), (2, 0, 0, 0))
        self.assertEqual(self._handled(), (1, 2))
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
        x = self._envelope("x.json", [_row("a-1")] + kept, attempts=2, note="kept")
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
        self._loaded(a=[_row("a-0")])
        # Written again after the privacy mode changed: the same event, other content.
        redacted = _row("a-0", content=json.dumps({"text": "[redacted]"}))
        self._envelope("x.json", [redacted, _row("n-0")])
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
        switch = self._unreadable("x.json")
        real = batch_exporter._unchanged

        def unchanged(path: Path, seen: bytes) -> bool:
            # No file descriptor is left when the file is read the second time.
            switch["on"] = True
            try:
                return bool(real(path, seen))
            finally:
                switch["on"] = False

        for (name, rows), enabled in ((c, e) for c in cases.items() for e in (True, False)):
            with self.subTest(name, enabled=enabled):
                self._fresh()
                self._loaded(a=[_row("a-0")])
                x = self._envelope("x.json", rows)
                self._envelope("y.json", [_row("m-0")])
                before = x.read_bytes()
                requests = len(self.server.requests)
                with mock.patch.object(batch_exporter, "_unchanged", unchanged):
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
                real = batch_exporter._unchanged

                def unchanged(path: Path, seen: bytes) -> bool:
                    # The hook writes the file once more, right before it is read again.
                    self._envelope("x.json", later)
                    return bool(real(path, seen))

                batch_exporter.request_flush(self.dest)
                with mock.patch.object(batch_exporter, "_unchanged", unchanged):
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
            "rows waiting for dead-letter": self._envelope_dict(
                listed, pending_dead_letters=[{"row": 0}]
            ),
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
                gate = dict(batch_exporter._MEMORY_BACKOFF)
                self.assertEqual([failures for failures, _ in gate.values()], [1])
                # A call that comes before that wait is over holds the file as well,
                # and does not make the wait longer.
                again = _run_without_oserror(self, enabled=False, deadline_in=5)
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
        first, second = self._twice()
        rows = [first, second, _row("a-1"), first]
        x = self._envelope("a.json", rows, attempts=2, note="kept")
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
            "row_ids": _row_ids(kept),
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
        first, second = self._twice()
        cases = {
            "a replay": {"replayed_from": "dl-0.json"},
            "a dead-letter file put back by hand": {"quarantined_at": 5.0},
        }
        for name, extra in cases.items():
            with self.subTest(name):
                self._fresh()
                self._envelope("a.json", [second, first], **extra)
                self.server.reply_done = True
                self.assertEqual(self._run(force=True), _DONE)
                self.assertEqual(self._handled(), (1, 0))
                self.assertEqual(self._spans(), ["2"])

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

    def test_t43_a_row_no_load_job_carries_is_known_by_its_event_id_all_the_same(self) -> None:
        part = [{"text": "part"}]
        x = self._envelope("a.json", [_row("a-0", content_parts=part), _row("a-0")])
        # The file was read for a batch: the second row of the event is taken out,
        # and insertAll gets what is left.
        self.assertEqual(
            self._run(force=True), BatchPass((x,), frozenset(), None, False, True)
        )
        self.assertEqual(self._handled(), (1, 0))
        self.assertEqual(
            json.loads(x.read_bytes())["rows"], [_row("a-0", content_parts=part)]
        )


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


if __name__ == "__main__":
    unittest.main()
