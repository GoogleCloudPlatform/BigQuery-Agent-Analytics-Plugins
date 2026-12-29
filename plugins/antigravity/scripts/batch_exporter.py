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

"""Opt-in load-job transport: send spooled rows to BigQuery as batch load jobs.

The default transport streams rows with ``tabledata.insertAll``. In load-job
mode the drainer hands its pending envelopes to :func:`process_pending`, which
groups them into one batch per destination table, sends the batch as a single
multipart ``jobs.insert`` upload of newline-delimited JSON, and follows the job
with ``jobs.get`` until it is done.

A batch is recorded in a manifest (``.load_batch.json``) in the destination
directory before anything is sent, and the manifest says ``submitted`` before
each upload leaves. That gives two guarantees:

* a job id is used for one payload only, and a new id is minted only after the
  old one was seen to fail, so a crash, a lost reply or a ``jobs.get`` 404
  never loads a sealed batch twice. A refused upload goes back to ``sealed``
  only when no earlier upload of its id can have made the job: one sent again
  after a ``jobs.get`` 404 stays ``submitted``. The one exception: when
  ``jobs.get`` keeps answering 404 for a job that no 409 reply has shown to
  exist, and a listed file has changed or gone, the manifest is dropped after
  ``GET_MISS_LIMIT`` misses over ``GET_MISS_GRACE_S`` seconds, and the rows of
  the other files may load twice;
* an envelope is removed only when its rows, read again at that moment, give
  the newline-delimited JSON the batch was sealed from, and only after the job
  ended without an error or the envelope's rows are in dead-letter. The other
  fields of the envelope are not compared: the hook writes an envelope again
  under the same name, with a new ``enqueued_at``, when it could not clear its
  outbox, and that file still holds the sealed rows. A listed file that cannot
  be read for a reason that may pass (no file descriptor left, no permission)
  keeps the batch as it is until a later call reads it.

A failure that may pass is tried again for as long as ``max_retry_age_s``
allows. The retry age of a batch is the time it has spent failing: a gap
between two failures counts for at most an hour, so a closed laptop does not
use it up, and the time the rows waited to be sent does not count at all. A
batch past that age goes to dead-letter; when its job may still have loaded
the rows, the reason says so. A job that ends with the reason ``invalid`` (a
row the table does not take) is not sent again, and its batch is not
dead-lettered: the manifest turns ``delegated``, and the caller's
``insertAll`` path takes the files and rejects only the bad rows.

The location of a job is the location of its dataset, read with
``datasets.get``. It is never guessed: the files of a dataset that cannot be
located go through ``insertAll``.

The caller holds the drainer lock, which must exclude other drainers
(``fcntl``). This module never imports ``drainer``, ``schema``, ``sanitize``
or ``config`` itself; ``bigquery_rest.redact_diagnostic`` loads ``sanitize``
the first time it redacts a message.
"""

from __future__ import annotations

import dataclasses
import errno
import hashlib
import importlib
import json
import math
import os
import random
import re
import secrets
import stat
import time
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import quote, urlencode

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None


def _import_sibling(module_name: str) -> Any:
    pkg = __package__
    if pkg:
        try:
            return importlib.import_module(f"{pkg}.{module_name}")
        except ImportError:
            pass
    return importlib.import_module(module_name)


_bq_rest = _import_sibling("bigquery_rest")
_spool = _import_sibling("spool")

MANIFEST_FILENAME = ".load_batch.json"  # dot-prefixed: never listed as a pending envelope
FLUSH_MARKER_FILENAME = ".load_flush"
MANIFEST_VERSION = 1
DEFAULT_INTERVAL_S, MIN_INTERVAL_S, MAX_INTERVAL_S = 3600, 300, 21_600
DEFAULT_MAX_BYTES = 4 * 1024 * 1024
MIN_MAX_BYTES = 64 * 1024
# Under the official client's 5 MiB limit for a multipart upload.
HARD_MAX_BYTES = 5 * 1024 * 1024 - 64 * 1024
JSON_COLUMNS = ("content", "attributes", "latency_ms")
QUOTA_REASONS = frozenset({"quotaExceeded", "rateLimitExceeded", "userRateLimitExceeded"})

MAX_BACKOFF_S = 300.0
QUOTA_BACKOFF_S = 600.0
MAX_QUOTA_BACKOFF_S = 3600.0
NEXT_BATCH_MIN_LEFT_S = 30.0
# An upload is sent only with this much time left before the deadline (the default
# timeout of one request, bigquery_rest.DEFAULT_HTTP_TIMEOUT_S); its timeout is cut to
# the time left.
MIN_UPLOAD_BUDGET_S = 15.0
# Any other request, a poll sleep or a table create starts only with this much
# time left; the timeout of a GET or of a table create is cut to the time left.
MIN_REQUEST_BUDGET_S = 2.0
GET_MISS_LIMIT = 3
GET_MISS_GRACE_S = 600.0
# A table this module created can stay invisible to load jobs for a while: for
# this long a "not found" is tried again, first after TABLE_CREATE_RETRY_S.
TABLE_CREATE_GRACE_S = 600.0
TABLE_CREATE_RETRY_S = 30.0
_POLL_STEPS_S = (1.0, 2.0, 3.0, 5.0)  # the last step repeats
_SEAL_MINT_TRIES = 8

_STATES = ("sealed", "submitted", "failed", "delegated")
_JOB_STATES = frozenset({"PENDING", "RUNNING", "DONE"})
_LOCATION_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,63}\Z", re.ASCII)
_SEAL_RE = re.compile(r"^[0-9a-f]{32}\Z", re.ASCII)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z", re.ASCII)
_COUNT_RE = re.compile(r"^[0-9]{1,19}\Z", re.ASCII)
_LABEL_BAD_CHAR_RE = re.compile(r"[^a-z0-9_-]", re.ASCII)

# Load-job mode needs a drainer lock that excludes other drainers. Without
# fcntl that lock excludes nobody, and two drainers could seal the same files.
_EXCLUSIVE_LOCK = fcntl is not None

# Back-off for failures that leave no manifest to record it in (no token, no
# location, a local read, write or unlink error), per destination directory:
# (failures in a row, time.monotonic() value of the next try).
_MEMORY_BACKOFF: dict[str, tuple[int, float]] = {}

_LEFT_ALONE = object()
_UNREADABLE = object()  # a listed file could not be read, for a reason that may pass
_DELEGATED = object()  # a batch was not sealed: its files were left to insertAll

# Errors of opening a listed file that show another kind of file took its name:
# a symlink (ELOOP; EMLINK on FreeBSD), or a socket or a device node (ENXIO).
_REPLACED_ERRNOS = frozenset(
    code
    for code in (getattr(errno, name, None) for name in ("ELOOP", "EMLINK", "ENXIO"))
    if code is not None
)


@dataclasses.dataclass(frozen=True)
class BatchPass:
    """What one :func:`process_pending` call leaves to its caller."""

    delegate: tuple[Path, ...]  # envelopes the caller sends through its insertAll path
    held: frozenset[str]  # file names owned by an unfinished batch: the caller must not touch them
    wake_at: float | None  # time.monotonic() value at which to call again; None: nothing waits
    waiting: bool  # rows remain and only time is needed: batch not due yet, or its job still runs
    did_work: bool


@dataclasses.dataclass(frozen=True)
class JobOutcome:
    """A classified ``jobs.insert`` or ``jobs.get`` reply.

    ``classify_insert`` kinds: accepted, conflict, auth, quota, not_found,
    rejected, unknown. ``classify_job`` kinds: missing, running, done, failed,
    unknown.
    """

    kind: str
    message: str = ""
    dataset_missing: bool = False
    reason: str = ""
    output_rows: int | None = None  # done: None when absent, -1 when not a count


@dataclasses.dataclass(frozen=True)
class _Item:
    path: Path
    destination: tuple[str, str, str, bool, int | None]
    digest: str  # of ``part``
    rows: int
    part: bytes


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_count(value: Any) -> bool:
    return _is_int(value) and 0 <= value < 2**31


def _is_finite(value: Any) -> bool:
    if _is_int(value):
        return abs(value) <= 2**53
    return isinstance(value, float) and math.isfinite(value)


def _redact(text: Any) -> str:
    """The one place where error text is made safe to store or print."""
    return str(_bq_rest.redact_diagnostic(str(text), 1000))


def _new_seal_id() -> str:
    return secrets.token_hex(16)


def _job_id(seal_id: str, attempt: int) -> str:
    return f"bqaa_agy_{seal_id}_a{attempt}"


def _boundary(seal_id: str) -> str:
    return f"bqaa_{seal_id}"


def _label_version() -> str:
    version = str(_bq_rest.CLIENT_ATTRIBUTION).rpartition("/")[2].lower()
    return _LABEL_BAD_CHAR_RE.sub("-", version)[:63]


def _backoff_s(attempts: int, cap: float = MAX_BACKOFF_S) -> float:
    """Jittered exponential back-off up to ``cap`` (300 s as ``drainer.compute_backoff_s``)."""
    exp = min(max(0, attempts - 1), 12)
    base = min(cap, 1.0 * (2**exp))
    return random.uniform(0.5 * base, base)


def _quota_backoff_s(attempts: int) -> float:
    """600 s, doubling up to 3,600 s: load jobs use a daily per-table quota."""
    return min(MAX_QUOTA_BACKOFF_S, QUOTA_BACKOFF_S * (2 ** min(max(0, attempts - 1), 8)))


def _cfg_int(cfg: Any, name: str, default: int, low: int, high: int) -> int:
    value = getattr(cfg, name, None)
    if not _is_int(value):
        return default
    return min(high, max(low, value))


def _safe_name(name: Any) -> bool:
    """A plain pending-envelope file name: no directory part, no dot prefix."""
    return (
        isinstance(name, str)
        and 0 < len(name) <= 255
        and _spool._is_pending_filename(name)
        and not any(ch in name for ch in "/\\\x00")
        and Path(name).name == name
    )


def _vanished(exc: BaseException) -> bool:
    return isinstance(exc, FileNotFoundError) or isinstance(exc.__cause__, FileNotFoundError)


def _read_failure(exc: OSError) -> str:
    """Why a listed file could not be read: "gone", "changed" or "unreadable".

    "changed": another kind of file holds the name and spool refuses it (a
    symlink, a FIFO, a directory, a file of another user), so it is not the
    sealed file. "unreadable": any other error (no file descriptor left,
    EACCES, EIO), which may pass; nothing is decided from it.
    """
    if _vanished(exc):
        return "gone"
    cause = exc.__cause__
    if isinstance(exc, _spool.SpoolSecurityError) and cause is None:
        return "changed"
    code = cause.errno if isinstance(cause, OSError) else exc.errno
    return "changed" if code in _REPLACED_ERRNOS else "unreadable"


def _parse_object(raw: bytes) -> dict[str, Any] | None:
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _checked_destination(value: Any) -> tuple[str, str, str, bool, int | None] | None:
    """``value`` if it is a valid (project, dataset, table, auto_create, retention)."""
    if not isinstance(value, (tuple, list)) or len(value) != 5:
        return None
    project, dataset, table, auto_create, partition_exp = value
    try:
        _bq_rest.validate_gcp_project(project, label="project")
        _bq_rest.validate_dataset_id(dataset)
        _bq_rest.validate_table_id(table)
    except ValueError:
        return None
    if not isinstance(auto_create, bool):
        return None
    if partition_exp is not None and not (
        _is_int(partition_exp)
        and 1 <= partition_exp <= _bq_rest.MAX_PARTITION_EXPIRATION_DAYS
    ):
        return None
    return project, dataset, table, auto_create, partition_exp


def _dead_letter_envelope(
    envelope: Mapping[str, Any], rows: Sequence[Any], reason: str, now: float
) -> dict[str, Any]:
    """The dead-letter file of one sealed envelope, in the form of ``spool.quarantine_rows``."""
    destination = envelope.get("destination")
    attempts = envelope.get("attempts")
    enqueued_at = envelope.get("enqueued_at")
    out: dict[str, Any] = {
        "version": _spool.SPOOL_VERSION,
        "destination": dict(destination) if isinstance(destination, dict) else {},
        "enqueued_at": float(enqueued_at if _is_finite(enqueued_at) and enqueued_at else now),
        "quarantined_at": float(now),
        "attempts": attempts if _is_count(attempts) else 0,
        "reason": _redact(reason) or "rejected",
        "row_errors": {},
        "rows": [dict(row) for row in rows],
    }
    if envelope.get("dry_run"):
        out["dry_run"] = True
    return out


def _dead_letter_name(entry: Mapping[str, Any]) -> str:
    """The dead-letter file name of a sealed file: the same on every try."""
    identity = entry["name"].encode("utf-8", "surrogatepass") + b"\0"
    identity += entry["rows_sha256"].encode("ascii")
    return f"dl-{hashlib.sha256(identity).hexdigest()[:32]}.json"


def _sealed_part(raw: bytes, entry: Mapping[str, Any]) -> tuple[dict[str, Any], bytes] | None:
    """The envelope in ``raw`` and its NDJSON lines, if they are the sealed ones.

    The digest of a listed file covers the lines a load job carries and no
    other field of the envelope: a file written again with a new
    ``enqueued_at`` is still the sealed file, and one whose rows changed is not.
    """
    envelope = _parse_object(raw)
    rows = envelope.get("rows") if envelope is not None else None
    if envelope is None or not isinstance(rows, list) or len(rows) != entry["rows"]:
        return None
    try:
        part = b"".join(ndjson_line(row) for row in rows)
    except ValueError:
        return None
    if hashlib.sha256(part).hexdigest() != entry["rows_sha256"]:
        return None
    return envelope, part


def ndjson_line(row: Any) -> bytes:
    """Return one newline-delimited JSON line for a spooled row.

    The spool holds the JSON columns as JSON text (the ``insertAll`` form); a
    load job takes the JSON value itself, so their text is decoded. Keys whose
    value is ``None`` are dropped. Raises ``ValueError`` for a row that one
    load job should not carry, since one bad row fails the whole job: not an
    object, no ``timestamp`` string, a non-empty ``content_parts``, a JSON
    column that is not text, does not parse or holds a bare string, or a row
    that cannot be encoded.
    """
    if not isinstance(row, dict):
        raise ValueError("row is not an object")
    timestamp = row.get("timestamp")
    if not isinstance(timestamp, str) or not timestamp:
        raise ValueError("row has no timestamp")
    parts = row.get("content_parts")
    if parts is not None and parts != []:
        raise ValueError("row has content_parts")
    out: dict[str, Any] = {}
    for key, value in row.items():
        if not isinstance(key, str):
            raise ValueError("row key is not a string")
        if value is None:
            continue
        if key in JSON_COLUMNS:
            if not isinstance(value, str):
                raise ValueError(f"{key} is not JSON text")
            try:
                value = json.loads(value)
            except (ValueError, RecursionError) as exc:
                raise ValueError(f"{key} is not valid JSON") from exc
            if value is None:
                continue
            if isinstance(value, str):
                raise ValueError(f"{key} holds a bare JSON string")
        out[key] = value
    try:
        text = json.dumps(out, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        return text.encode("utf-8") + b"\n"
    except (ValueError, TypeError, RecursionError) as exc:
        raise ValueError("row cannot be encoded") from exc


def job_resource(
    *,
    job_id: str,
    job_project: str,
    location: str,
    project: str,
    dataset: str,
    table: str,
) -> dict[str, Any]:
    """The ``jobs.insert`` resource of one load job (the table's own schema is used)."""
    return {
        "jobReference": {"projectId": job_project, "jobId": job_id, "location": location},
        "configuration": {
            "labels": {"bqaa_plugin": "antigravity", "bqaa_plugin_version": _label_version()},
            "load": {
                "destinationTable": {
                    "projectId": project,
                    "datasetId": dataset,
                    "tableId": table,
                },
                "sourceFormat": "NEWLINE_DELIMITED_JSON",
                "writeDisposition": "WRITE_APPEND",
                "createDisposition": "CREATE_NEVER",
                "ignoreUnknownValues": True,
                "maxBadRecords": 0,
                "autodetect": False,
            },
        },
    }


def multipart_body(job: Mapping[str, Any], payload: bytes, boundary: str) -> bytes:
    """The ``multipart/related`` body: the job resource, then the rows."""
    delimiter = f"--{boundary}\r\n".encode("ascii")
    return b"".join((
        delimiter,
        b"content-type: application/json; charset=UTF-8\r\n\r\n",
        json.dumps(job, sort_keys=True, separators=(",", ":")).encode("utf-8"),
        b"\r\n",
        delimiter,
        b"content-type: application/octet-stream\r\n\r\n",
        payload,
        b"\r\n",
        f"--{boundary}--".encode("ascii"),
    ))


def _api_root(api_base: Any) -> str:
    """``api_base`` without a trailing slash, or raise ``TransportError``.

    HTTPS, or HTTP on loopback only; no userinfo, query or fragment; and it
    must end with ``/bigquery/v2``, so the upload URL keeps its origin.
    """
    if not isinstance(api_base, str):
        raise _bq_rest.TransportError("BigQuery API base URL is not a string")
    _bq_rest._validate_view_api_base(api_base)
    root = api_base.rstrip("/")
    if not root.endswith("/bigquery/v2"):
        raise _bq_rest.TransportError("BigQuery API base URL must end with /bigquery/v2")
    return root


def upload_url(api_base: str, job_project: str) -> str:
    """The multipart ``jobs.insert`` URL on the origin of ``api_base``."""
    root = _api_root(api_base)
    return (
        f"{root[: -len('/bigquery/v2')]}/upload/bigquery/v2/projects/"
        f"{quote(job_project, safe='')}/jobs?uploadType=multipart"
    )


def job_url(api_base: str, job_project: str, job_id: str, location: str) -> str:
    """The ``jobs.get`` URL; the location is needed outside the US and EU."""
    root = _api_root(api_base)
    return (
        f"{root}/projects/{quote(job_project, safe='')}/jobs/{quote(job_id, safe='')}"
        f"?{urlencode({'location': location})}"
    )


def _upload_headers(token: str, boundary: str) -> dict[str, str]:
    """The headers ``_authed_request`` sets, with the multipart content type.

    ``_authed_request`` always sends ``application/json`` with a body, so the
    upload builds its own; a test holds the two sets equal.
    """
    safe_token = _bq_rest._validate_bearer_token(token, exc_cls=_bq_rest.TransportError)
    return {
        "Authorization": f"Bearer {safe_token}",
        "Accept": "application/json",
        "User-Agent": _bq_rest.CLIENT_ATTRIBUTION,
        "X-Goog-Api-Client": _bq_rest.CLIENT_ATTRIBUTION,
        "Content-Type": f'multipart/related; boundary="{boundary}"',
    }


def _error_parts(text: str) -> tuple[str, list[dict[str, Any]]]:
    body = _bq_rest._parse_json_object(text)
    error = body.get("error") if body is not None else None
    if not isinstance(error, dict):
        return "", []
    message = error.get("message")
    entries = error.get("errors")
    return (
        message if isinstance(message, str) else "",
        [e for e in entries if isinstance(e, dict)] if isinstance(entries, list) else [],
    )


def _accepted_job(text: str, job_id: str) -> bool:
    body = _bq_rest._parse_json_object(text)
    if body is None or "error" in body:
        return False
    reference = body.get("jobReference")
    status = body.get("status")
    return (
        isinstance(reference, dict)
        and reference.get("jobId") == job_id
        and isinstance(status, dict)
        and isinstance(status.get("state"), str)
        and status["state"] in _JOB_STATES
    )


def _retryable_403(text: str) -> bool:
    """Whether a 403 is to be tried again, by the rule of insertAll.

    It is when an entry or the message names a rate limit, a quota or a
    transient failure.
    """
    error_message, entries = _error_parts(text)
    return any(_bq_rest._is_retryable_error_entry(e) for e in entries) or bool(
        _bq_rest._has_retryable_marker(error_message or text)
    )


def classify_insert(resp: Any, job_id: str) -> JobOutcome:
    """Classify a ``jobs.insert`` reply by what it proves about the job.

    As ``bigquery_rest.classify_insert_response`` does for ``insertAll``:
    after the statuses with a kind of their own (401, 403, 404, 409, 429),
    only a 400 refuses the request for good. Any other status, also a 4xx
    that a proxy can answer (407, 421, 425, 499), proves nothing about the job.
    """
    status = resp.status
    if 200 <= status < 300:
        if _accepted_job(resp.text, job_id):
            return JobOutcome("accepted")
        return JobOutcome("unknown", f"HTTP {status} with an invalid jobs.insert reply")
    message = _bq_rest.format_api_error(status, resp.text)
    if status == 409:
        return JobOutcome("conflict", message)
    if status == 401:
        return JobOutcome("auth", message)
    if status == 429:
        return JobOutcome("quota", message)
    if status == 403:
        return JobOutcome("quota" if _retryable_403(resp.text) else "rejected", message)
    if status == 404:
        error_message, entries = _error_parts(resp.text)
        missing = _bq_rest.is_dataset_missing(error_message or resp.text, entries)
        return JobOutcome("not_found", message, dataset_missing=missing)
    if status == 400:
        return JobOutcome("rejected", message)
    return JobOutcome("unknown", message)


def classify_job(status: int, text: str, job_id: str) -> JobOutcome:
    """Classify a ``jobs.get`` reply (or the job resource a ``jobs.insert`` returns)."""
    if status == 404:
        return JobOutcome("missing", _bq_rest.format_api_error(status, text))
    if not 200 <= status < 300:
        return JobOutcome("unknown", _bq_rest.format_api_error(status, text))
    unknown = JobOutcome("unknown", f"HTTP {status} with an invalid job resource")
    body = _bq_rest._parse_json_object(text)
    if body is None or "error" in body:
        return unknown
    reference = body.get("jobReference")
    job_status = body.get("status")
    if not isinstance(reference, dict) or reference.get("jobId") != job_id:
        return unknown
    if not isinstance(job_status, dict):
        return unknown
    state = job_status.get("state")
    if not isinstance(state, str) or state not in _JOB_STATES:
        return unknown
    if state != "DONE":
        return JobOutcome("running")
    if "errorResult" in job_status:
        error = job_status["errorResult"]
        if not isinstance(error, dict):
            return unknown
        reason = error.get("reason") if isinstance(error.get("reason"), str) else ""
        detail = error.get("message") if isinstance(error.get("message"), str) else ""
        entries = job_status.get("errors")
        entries = [e for e in entries if isinstance(e, dict)] if isinstance(entries, list) else []
        return JobOutcome(
            "failed",
            _redact(f"{reason or 'error'}: {detail}"),
            dataset_missing=_bq_rest.is_dataset_missing(detail, entries),
            reason=reason,
        )
    statistics = body.get("statistics")
    load = statistics.get("load") if isinstance(statistics, dict) else None
    count = load.get("outputRows") if isinstance(load, dict) else None
    if count is None:
        output_rows = None
    elif isinstance(count, str) and _COUNT_RE.match(count):
        output_rows = int(count)
    elif _is_int(count) and count >= 0:
        output_rows = count
    else:
        output_rows = -1
    return JobOutcome("done", output_rows=output_rows)


def _manifest_problem(m: Any) -> str:
    """Why ``m`` is not a valid manifest, or "" when it is."""
    if not isinstance(m, dict):
        return "not a JSON object"
    if not (_is_int(m.get("version")) and m["version"] == MANIFEST_VERSION):
        return "version"
    if not (isinstance(m.get("state"), str) and m["state"] in _STATES):
        return "state"
    seal_id = m.get("seal_id")
    if not (isinstance(seal_id, str) and _SEAL_RE.match(seal_id)):
        return "seal_id"
    attempt = m.get("attempt")
    if not _is_count(attempt):
        return "attempt"
    if m.get("job_id") != _job_id(seal_id, attempt):
        return "job_id"
    if not (isinstance(m.get("location"), str) and _LOCATION_RE.match(m["location"])):
        return "location"
    destination = m.get("destination")
    if not isinstance(destination, dict) or _checked_destination((
        destination.get("project"),
        destination.get("dataset"),
        destination.get("table"),
        m.get("auto_create_table"),
        m.get("partition_expiration_days"),
    )) is None:
        return "destination"
    try:
        _bq_rest.validate_gcp_project(m.get("job_project"), label="job_project")
    except ValueError:
        return "job_project"
    if not isinstance(m.get("job_seen"), bool):
        return "job_seen"
    files = m.get("files")
    if not isinstance(files, list) or not files:
        return "files"
    names: set[str] = set()
    rows = 0
    for entry in files:
        if not isinstance(entry, dict):
            return "files"
        name = entry.get("name")
        if not _safe_name(name) or name in names:
            return "files"
        digest = entry.get("rows_sha256")
        if not (isinstance(digest, str) and _SHA256_RE.match(digest)):
            return "files"
        if not (_is_count(entry.get("rows")) and entry["rows"] >= 1):
            return "files"
        names.add(name)
        rows += entry["rows"]
    if not (isinstance(m.get("payload_sha256"), str) and _SHA256_RE.match(m["payload_sha256"])):
        return "payload_sha256"
    if not (_is_int(m.get("payload_bytes")) and 0 < m["payload_bytes"] <= HARD_MAX_BYTES):
        return "payload_bytes"
    if not _is_int(m.get("row_count")) or m["row_count"] != rows:
        return "row_count"
    for key in ("attempts_total", "retries", "get_misses"):
        if not _is_count(m.get(key)):
            return key
    for key in (
        "table_ensured_at",
        "retry_age_s",
        "last_failure_at",
        "next_attempt_at",
        "first_miss_at",
    ):
        if not _is_finite(m.get(key)):
            return key
    for key in ("failure_reason", "last_error"):
        if not isinstance(m.get(key), str):
            return key
    return ""


# The five functions below do all writes and uploads; tests replace them.


def _http_post(
    url: str, *, headers: Mapping[str, str], body: bytes, timeout_s: float, client: Any
) -> Any:
    # One budget for the whole upload, also for each socket operation: the
    # default per-operation cap (10 s) can be too short to send 5 MiB.
    return _bq_rest.http_request(
        "POST",
        url,
        headers=headers,
        body=body,
        timeout_s=timeout_s,
        per_op_timeout_s=timeout_s,
        ssl_context=getattr(client, "ssl_context", None),
    )


def _save_manifest(dest_dir: Path, manifest: Mapping[str, Any]) -> None:
    _spool.write_envelope_atomic(dest_dir, manifest, filename=MANIFEST_FILENAME)


def _drop_manifest(dest_dir: Path) -> None:
    try:
        os.unlink(dest_dir / MANIFEST_FILENAME)
    except FileNotFoundError:
        pass
    _spool._fsync_dir(dest_dir)


def _unlink(path: Path) -> None:
    os.unlink(path)


def _write_dead_letter(dl_dir: Path, filename: str, envelope: Mapping[str, Any]) -> None:
    _spool.write_envelope_atomic(dl_dir, envelope, filename=filename)


def request_flush(dest_dir: Path) -> None:
    """Ask the next drain to send what is pending now, due or not."""
    _spool.write_envelope_atomic(
        Path(dest_dir), {"version": MANIFEST_VERSION}, filename=FLUSH_MARKER_FILENAME
    )


def process_pending(
    pending: Sequence[Path],
    dest_dir: Path,
    cfg: Any,
    client: Any,
    *,
    enabled: bool,
    extract_destination: Callable[[dict[str, Any], Any], Any],
    deadline: float,
    max_retry_age_s: float,
    stats: dict[str, Any],
    force: bool = False,
    ignore_backoff: bool = False,
    now: Callable[[], float] = time.time,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    new_seal_id: Callable[[], str] = _new_seal_id,
) -> BatchPass:
    """Finish the destination's unfinished batch, then seal and send due ones.

    The caller holds the drainer lock of ``dest_dir``. ``pending`` are its
    pending envelopes; ``deadline`` is a ``time.monotonic()`` value, and no
    request, poll sleep or table create starts with less than
    ``MIN_REQUEST_BUDGET_S`` left before it. ``extract_destination(envelope,
    cfg)`` returns ``(project, dataset, table, auto_create,
    partition_expiration_days)``. ``max_retry_age_s`` is how long one batch
    may keep failing before it goes to dead-letter; 0 sets no limit.
    ``stats`` takes the counters of the envelope path (``rows_sent``,
    ``files_drained``, ``rows_dead_lettered``, ``files_dead_lettered``,
    ``files_retried``, ``last_error``) and ``load_job``, the batch in flight
    (``job_id``, ``state``, ``attempt``, ``rows``, ``bytes``,
    ``retry_age_s``) or None.

    An unfinished manifest is handled first in every call, whether
    ``enabled`` or not. With ``enabled`` false, every other pending file
    comes back in ``delegate``; with it true, ``delegate`` holds only the
    envelopes a load job should not carry: the ones it cannot encode, the
    ones whose dataset cannot be located, and, while a manifest is
    ``delegated``, every pending file. Files in ``held`` belong to the
    unfinished batch, and the caller must leave them alone.

    A failing local write or unlink does not raise ``OSError``: the call
    then holds every pending file, and a later call goes on from the
    manifest on disk.
    """
    return _Run(
        pending,
        dest_dir,
        cfg,
        client,
        enabled=enabled,
        extract_destination=extract_destination,
        deadline=deadline,
        max_retry_age_s=max_retry_age_s,
        stats=stats,
        force=force,
        ignore_backoff=ignore_backoff,
        now=now,
        monotonic=monotonic,
        sleep=sleep,
        new_seal_id=new_seal_id,
    ).run()


class _Run:
    """One :func:`process_pending` call.

    Step methods return "again" (take the next step now), "wait" (stop; the
    manifest is on disk) or "done" (the batch is over: no manifest).
    """

    def __init__(
        self,
        pending: Sequence[Path],
        dest_dir: Path,
        cfg: Any,
        client: Any,
        *,
        enabled: bool,
        extract_destination: Callable[[dict[str, Any], Any], Any],
        deadline: float,
        max_retry_age_s: float,
        stats: dict[str, Any],
        force: bool,
        ignore_backoff: bool,
        now: Callable[[], float],
        monotonic: Callable[[], float],
        sleep: Callable[[float], None],
        new_seal_id: Callable[[], str],
    ) -> None:
        self.dest = Path(dest_dir)
        self.key = str(self.dest)
        self.pending = sorted((Path(p) for p in pending), key=lambda p: p.name)
        self.cfg = cfg
        self.client = client
        self.enabled = bool(enabled)
        self.extract_destination = extract_destination
        self.deadline = float(deadline)
        try:
            self.max_age = float(max_retry_age_s or 0)
        except (TypeError, ValueError):
            self.max_age = 0.0
        self.stats = stats
        self.force = bool(force)
        self.ignore_backoff = bool(ignore_backoff)
        self.now = now
        self.monotonic = monotonic
        self.sleep = sleep
        self.new_seal_id = new_seal_id
        self.interval = _cfg_int(
            cfg, "load_job_interval_s", DEFAULT_INTERVAL_S, MIN_INTERVAL_S, MAX_INTERVAL_S
        )
        self.max_bytes = _cfg_int(
            cfg, "load_job_max_bytes", DEFAULT_MAX_BYTES, MIN_MAX_BYTES, HARD_MAX_BYTES
        )
        self.delegated: dict[str, Path] = {}
        self.gone: set[str] = set()
        self.unlocated: set[tuple[str, str]] = set()  # (project, dataset) left to insertAll
        self.marker: tuple[int, int, int] | None = None  # the flush marker this call began with
        self.wake_at: float | None = None
        self.waiting = False
        self.did_work = False
        self.stop_sealing = False
        self.polls = 0
        self.reposted = False

    # -- the call ----------------------------------------------------------

    def run(self) -> BatchPass:
        try:
            return self._drain()
        except OSError as exc:
            # A local write or unlink failed (disk full, read-only spool). The
            # manifest on disk is as the last finished step left it, and a later
            # call goes on from there. Every file is held, so that the caller
            # sends none of them another way.
            self._set_gate(f"load_job_io_error: {exc}", len(self.pending))
            self.stats["load_job"] = None
            held = frozenset(path.name for path in self.pending)
            return BatchPass((), held, self.wake_at, False, self.did_work)

    def _drain(self) -> BatchPass:
        if self.enabled and not _EXCLUSIVE_LOCK:
            self.enabled = False
            self._note(
                "load_job transport needs a drainer lock that excludes other drainers "
                "(fcntl); pending rows go through insertAll"
            )
        manifest = self._read_manifest()
        if manifest is _LEFT_ALONE:
            self.stats["load_job"] = None
            held = frozenset(path.name for path in self.pending)
            return BatchPass((), held, None, False, self.did_work)
        self.marker = self._marker_id()
        handed_over = manifest is not None and manifest["state"] == "delegated"
        if manifest is None and not self.enabled:
            self._ungate()  # nothing here is this module's to try again
        elif not handed_over and self._gated():
            return self._finish(manifest)
        after_batch = False
        while True:
            if manifest is None:
                if not self.enabled or self.stop_sealing:
                    break
                manifest = self._seal(after_batch)
                if manifest is None:
                    break
            was_handed_over = manifest["state"] == "delegated"
            if self._advance(manifest) == "wait":
                break
            manifest = None
            after_batch = after_batch or not was_handed_over
            self._ungate()
        return self._finish(manifest)

    def _finish(self, manifest: dict[str, Any] | None) -> BatchPass:
        handed_over = manifest is not None and manifest["state"] == "delegated"
        if manifest is None or handed_over:
            held: frozenset[str] = frozenset()
        else:
            held = frozenset(e["name"] for e in manifest["files"])
        if handed_over or not self.enabled:
            # Handed over: every pending file goes through insertAll, the listed
            # ones and the ones that would otherwise wait behind them.
            delegate = tuple(
                path
                for path in self.pending
                if path.name not in held and path.name not in self.gone
            )
            left = False
        else:
            delegate = tuple(self.delegated[name] for name in sorted(self.delegated))
            left = any(
                path.name not in self.gone and path.name not in self.delegated
                for path in self.pending
            )
        if manifest is None and not left:
            self._clear_marker()
        self.stats["load_job"] = None if manifest is None else {
            "job_id": manifest["job_id"],
            "state": manifest["state"],
            "attempt": manifest["attempt"],
            "rows": manifest["row_count"],
            "bytes": manifest["payload_bytes"],
            "retry_age_s": manifest["retry_age_s"],
        }
        return BatchPass(delegate, held, self.wake_at, self.waiting, self.did_work)

    # -- small helpers -------------------------------------------------------

    def _note(self, message: str) -> None:
        self.stats["last_error"] = _redact(message)

    def _count(self, key: str, n: int) -> None:
        if n:
            self.stats[key] = int(self.stats.get(key) or 0) + n

    def _wait(self, at: float, *, waiting: bool) -> None:
        if self.wake_at is None or at < self.wake_at:
            self.wake_at = at
        if waiting:
            self.waiting = True

    def _gated(self) -> bool:
        entry = _MEMORY_BACKOFF.get(self.key)
        if self.ignore_backoff or entry is None or self.monotonic() >= entry[1]:
            return False
        self._wait(entry[1], waiting=False)
        return True

    def _set_gate(self, message: str, files: int) -> None:
        failures = _MEMORY_BACKOFF.get(self.key, (0, 0.0))[0] + 1
        retry_at = self.monotonic() + _backoff_s(failures)
        _MEMORY_BACKOFF[self.key] = (failures, retry_at)
        self._count("files_retried", files)
        self._note(message)
        self._wait(retry_at, waiting=False)

    def _ungate(self) -> None:
        """The destination moves again: the back-off of an earlier local failure is over."""
        _MEMORY_BACKOFF.pop(self.key, None)

    def _token(self, files: int) -> str | None:
        try:
            token = self.client.token_provider.get_token()
            return _bq_rest._validate_bearer_token(token, exc_cls=_bq_rest.TokenError)
        except _bq_rest.TokenError as exc:
            self._set_gate(f"load_job_token_error: {exc}", files)
            return None

    def _origin_ok(self, files: int) -> bool:
        try:
            _api_root(getattr(self.client, "api_base", None))
        except _bq_rest.TransportError as exc:
            self._set_gate(f"load_job_refused: {exc}", files)
            return False
        return True

    def _time_left(self) -> float:
        return self.deadline - self.monotonic()

    def _upload_timeout(self, m: Mapping[str, Any]) -> float:
        """By the payload's size, cut to the time left before the deadline."""
        http_timeout = float(getattr(self.client, "http_timeout_s", 0.0) or 0.0)
        by_size = min(300.0, max(http_timeout, 30.0 + m["payload_bytes"] / 65536.0))
        return min(by_size, self._time_left())

    def _short_of_time(self) -> bool:
        """Whether too little time is left to upload; if so, wait for the next call."""
        if self._time_left() >= MIN_UPLOAD_BUDGET_S:
            return False
        self._wait(self.deadline, waiting=True)
        return True

    def _out_of_time(self) -> bool:
        """Whether too little time is left for one more request; the next call goes on."""
        if self._time_left() >= MIN_REQUEST_BUDGET_S:
            return False
        self._wait(self.deadline, waiting=True)
        return True

    def _within_deadline(self, call: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        """Run one request of the client with its timeout cut to the time left."""
        full = getattr(self.client, "http_timeout_s", None)
        if not (_is_finite(full) and full > 0):
            return call(*args, **kwargs)
        self.client.http_timeout_s = min(float(full), max(0.05, self._time_left()))
        try:
            return call(*args, **kwargs)
        finally:
            self.client.http_timeout_s = full

    def _get(self, url: str, token: str) -> tuple[Any, str]:
        """One GET, sent once more after a 401 with a new token, inside the deadline.

        As the client's ``_authed_request_with_refresh``, except that the second
        request does not start with too little time left: the 401 is then the
        reply. Raises ``TokenError`` or ``TransportError``.
        """
        resp = self._within_deadline(self.client._authed_request, "GET", url, token=token)
        if resp.status != 401:
            return resp, token
        self.client.token_provider.invalidate()
        if self._time_left() < MIN_REQUEST_BUDGET_S:
            return resp, token
        token = self.client.token_provider.get_token(force_refresh=True)
        if self._time_left() < MIN_REQUEST_BUDGET_S:
            return resp, token
        return self._within_deadline(self.client._authed_request, "GET", url, token=token), token

    def _read_listed(self, m: Mapping[str, Any], name: str) -> Any:
        """The bytes of a file the manifest lists.

        None when it is gone (it joins ``gone``) or another file took its name;
        ``_UNREADABLE`` when reading failed in a way that may pass: the batch then
        waits, and the destination backs off as after other local errors.
        """
        try:
            return _spool._open_regular_nofollow_read(self.dest / name)
        except OSError as exc:
            failure = _read_failure(exc)
            if failure == "unreadable":
                self._set_gate(f"load_job_read_error: {exc}", len(m["files"]))
                return _UNREADABLE
            if failure == "gone":
                self.gone.add(name)
            return None

    def _marker_id(self) -> tuple[int, int, int] | None:
        """What tells one flush marker from the next, or None when there is no request."""
        try:
            st = os.lstat(self.dest / FLUSH_MARKER_FILENAME)
        except OSError:
            return None
        if not stat.S_ISREG(st.st_mode):  # a symlink in its place is not a request
            return None
        return st.st_dev, st.st_ino, st.st_mtime_ns

    def _clear_marker(self) -> None:
        """Remove the flush marker this call began with; one written since then stays."""
        if self.marker is None or self._marker_id() != self.marker:
            return
        try:
            _unlink(self.dest / FLUSH_MARKER_FILENAME)
        except FileNotFoundError:
            pass
        except OSError as exc:
            self._note(f"load_job_flush_marker_error: {exc}")

    # -- manifest on disk ------------------------------------------------------

    def _left_alone(self, message: str) -> object:
        self._note(message)
        return _LEFT_ALONE

    def _read_manifest(self) -> Any:
        path = self.dest / MANIFEST_FILENAME
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return None
        except OSError as exc:
            return self._left_alone(f"load_job_manifest_unreadable: {exc}")
        if not stat.S_ISREG(st.st_mode):
            return self._left_alone("load_job_manifest_refused: not a regular file")
        try:
            raw = _spool._open_regular_nofollow_read(path)
        except OSError as exc:
            if _vanished(exc):
                return None
            return self._left_alone(f"load_job_manifest_unreadable: {exc}")
        manifest = _parse_object(raw)
        version = manifest.get("version") if manifest is not None else None
        if _is_int(version) and version > MANIFEST_VERSION:
            return self._left_alone(
                f"load_job_manifest_version: version {version} is newer than this plugin; "
                "nothing is sent for this destination"
            )
        problem = _manifest_problem(manifest)
        if not problem:
            return manifest
        reason = f"load_job_manifest_invalid: {problem}"
        try:
            _spool.quarantine_corrupt_file(self.dest, path, reason)
        except OSError as exc:
            return self._left_alone(f"load_job_manifest_quarantine_error: {exc}")
        self.did_work = True
        self._note(reason)
        return None

    # -- sealing a batch ---------------------------------------------------

    def _candidates(self) -> list[Path]:
        return [
            path
            for path in self.pending
            if path.name not in self.gone and path.name not in self.delegated
        ]

    def _seal(self, after_batch: bool) -> dict[str, Any] | None:
        todo = self._candidates()
        if not todo:
            return None
        if after_batch and self._time_left() < NEXT_BATCH_MIN_LEFT_S:
            self._wait(self.deadline, waiting=True)  # the next call takes them
            return None
        seen: dict[str, tuple[int, float]] = {}  # name: (size, mtime)
        for path in todo:
            try:
                st = os.lstat(path)
            except FileNotFoundError:
                self.gone.add(path.name)
            except OSError:
                seen[path.name] = (0, -math.inf)  # age unknown: reading it decides
            else:
                seen[path.name] = (st.st_size, st.st_mtime)
        todo = [path for path in todo if path.name in seen]
        if not todo:
            return None
        asked = self.force or self.marker is not None
        if not asked and not self._due(list(seen.values()), after_batch):
            return None
        if not self._preflight(len(todo)):
            return None
        while todo:
            batch, full, todo = self._collect(todo)
            if not batch:
                break
            if not (asked or full):
                # The pending files as a whole are due, but some of them are left
                # to insertAll: what counts is the files that make this batch.
                if not self._due([seen[item.path.name] for item in batch], after_batch):
                    continue
            sealed = self._write_seal(batch)
            if sealed is not _DELEGATED:
                return sealed
        return None

    def _due(self, files: Sequence[tuple[int, float]], after_batch: bool) -> bool:
        """Whether files of these sizes and ages make a batch due; if not, when to look again."""
        if sum(size for size, _ in files) >= self.max_bytes:
            return True
        oldest = min((mtime for _, mtime in files), default=math.inf)
        wait = oldest + self.interval - self.now()
        if wait > 0:
            self._wait(self.monotonic() + min(float(self.interval), wait), waiting=True)
            return False
        if after_batch:
            # Due by age after a batch: one such batch per call, the next one now.
            self._wait(self.monotonic(), waiting=True)
            return False
        return True

    def _preflight(self, files: int) -> bool:
        """Refuse an unsafe origin or job project before anything is read or sent."""
        try:
            _api_root(getattr(self.client, "api_base", None))
            job_project = getattr(self.cfg, "load_job_project", None)
            if job_project not in (None, ""):
                _bq_rest.validate_gcp_project(job_project, label="load_job_project")
        except (_bq_rest.TransportError, ValueError) as exc:
            self._set_gate(f"load_job_refused: {exc}", files)
            return False
        return True

    def _collect(self, todo: list[Path]) -> tuple[list[_Item], bool, list[Path]]:
        """The next batch in name order: the files of one destination that fit.

        Returns the batch, whether a file of its destination no longer fitted,
        and the paths left for a later batch (other destinations, and what did
        not fit).
        """
        batch: list[_Item] = []
        rest: list[Path] = []
        size = 0
        for index, path in enumerate(todo):
            item = self._inspect(path)
            if self.stop_sealing:
                return [], False, []
            if item is None:
                continue
            if batch and item.destination != batch[0].destination:
                rest.append(path)
                continue
            if batch and size + len(item.part) > self.max_bytes:
                return batch, True, rest + todo[index:]
            batch.append(item)
            size += len(item.part)
        return batch, False, rest

    def _delegate(self, path: Path) -> None:
        self.delegated[path.name] = path

    def _inspect(self, path: Path) -> _Item | None:
        """Read one candidate; delegate it if a load job should not carry it."""
        if not _safe_name(path.name):
            self._delegate(path)
            return None
        try:
            raw = _spool._open_regular_nofollow_read(path)
        except OSError as exc:
            if _vanished(exc):
                self.gone.add(path.name)
            else:
                self._delegate(path)
            return None
        envelope = _parse_object(raw)
        if envelope is None:
            self._delegate(path)
            return None
        if envelope.get("dry_run"):
            # The caller's dry-run guard ends the drain: seal nothing now.
            self._delegate(path)
            self.stop_sealing = True
            return None
        rows = envelope.get("rows")
        if envelope.get("pending_dead_letters") or not isinstance(rows, list) or not rows:
            self._delegate(path)
            return None
        try:
            destination = _checked_destination(self.extract_destination(envelope, self.cfg))
        except Exception:  # a broken envelope must not stop the drain
            destination = None
        if destination is None:
            self._delegate(path)
            return None
        try:
            part = b"".join(ndjson_line(row) for row in rows)
        except ValueError:
            self._delegate(path)
            return None
        if len(part) > HARD_MAX_BYTES:
            self._delegate(path)
            return None
        return _Item(path, destination, hashlib.sha256(part).hexdigest(), len(rows), part)

    def _write_seal(self, batch: list[_Item]) -> Any:
        """Write the manifest of ``batch`` and return it.

        ``_DELEGATED`` when the dataset cannot be located and the files were
        left to insertAll; None when nothing can be sealed now.
        """
        project, dataset, table, auto_create, partition_exp = batch[0].destination
        if (project, dataset) in self.unlocated:
            return self._unlocated(batch, "")
        configured = getattr(self.cfg, "load_job_project", None)
        job_project = configured if configured not in (None, "") else project
        token = self._token(len(batch))
        if token is None or self._out_of_time():
            return None
        location = self._location(batch, token)
        if location is None or location is _DELEGATED:
            return location
        payload = b"".join(item.part for item in batch)
        destination = {"project": project, "dataset": dataset, "table": table}
        seal_id = self._mint_seal(payload, job_project, location, destination, len(batch))
        if seal_id is None:
            return None
        manifest: dict[str, Any] = {
            "version": MANIFEST_VERSION,
            "state": "sealed",
            "seal_id": seal_id,
            "job_id": _job_id(seal_id, 0),
            "attempt": 0,
            "job_project": job_project,
            "location": location,
            "destination": destination,
            "auto_create_table": auto_create,
            "partition_expiration_days": partition_exp,
            "table_ensured_at": 0.0,
            "files": [
                {"name": item.path.name, "rows_sha256": item.digest, "rows": item.rows}
                for item in batch
            ],
            "payload_sha256": hashlib.sha256(payload).hexdigest(),
            "payload_bytes": len(payload),
            "row_count": sum(item.rows for item in batch),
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
        }
        _save_manifest(self.dest, manifest)
        self._ungate()
        self.did_work = True
        return manifest

    def _location(self, batch: list[_Item], token: str) -> Any:
        """The dataset's location, from ``datasets.get`` and from nowhere else.

        A job in another location than its dataset fails for good, so the
        location is never guessed. Returns the location; ``_DELEGATED`` when
        BigQuery answered and the location still cannot be known (no such
        dataset, no permission to read it, a reply that names none): the files
        go through insertAll, which needs no location; None when the request
        is to be tried again later.
        """
        project, dataset = batch[0].destination[0], batch[0].destination[1]
        files = len(batch)
        url = _bq_rest.dataset_url(
            project, dataset, api_base=_api_root(self.client.api_base), dataset_view="METADATA"
        )
        try:
            resp, _ = self._get(url, token)
        except _bq_rest.TokenError as exc:
            self._set_gate(f"load_job_token_error: {exc}", files)
            return None
        except _bq_rest.TransportError as exc:
            self._set_gate(f"load_job_location_unknown: {exc}", files)
            return None
        if 200 <= resp.status < 300:
            body = _bq_rest._parse_json_object(resp.text)
            if body is not None and "error" not in body:
                location = body.get("location")
                if isinstance(location, str) and _LOCATION_RE.match(location):
                    return location
                return self._unlocated(
                    batch,
                    "load_job_location_unknown: datasets.get names no valid location; "
                    "these rows go through insertAll",
                )
            message = f"HTTP {resp.status} with an invalid datasets.get reply"
        elif resp.status == 404:
            # The insertAll path reports a missing dataset as it always has.
            return self._unlocated(batch, "")
        else:
            message = _bq_rest.format_api_error(resp.status, resp.text)
            if resp.status == 403 and not _retryable_403(resp.text):
                return self._unlocated(
                    batch,
                    f"load_job_location_denied: {message}; these rows go through insertAll",
                )
        self._set_gate(f"load_job_location_unknown: {message}", files)
        return None

    def _unlocated(self, batch: list[_Item], note: str) -> object:
        """Leave the files of a dataset that cannot be located to insertAll."""
        self.unlocated.add((batch[0].destination[0], batch[0].destination[1]))
        if note:
            self._note(note)
        for item in batch:
            self._delegate(item.path)
        return _DELEGATED

    def _mint_seal(
        self,
        payload: bytes,
        job_project: str,
        location: str,
        destination: Mapping[str, str],
        files: int,
    ) -> str | None:
        for _ in range(_SEAL_MINT_TRIES):
            seal_id = self.new_seal_id()
            if not isinstance(seal_id, str) or not _SEAL_RE.match(seal_id):
                continue
            job = job_resource(
                job_id=_job_id(seal_id, 0),
                job_project=job_project,
                location=location,
                project=destination["project"],
                dataset=destination["dataset"],
                table=destination["table"],
            )
            boundary = _boundary(seal_id).encode("ascii")
            if boundary in payload or boundary in json.dumps(job).encode("utf-8"):
                continue
            return seal_id
        self._set_gate("load_job_seal_error: no usable seal id", files)
        return None

    # -- the state machine of a sealed batch ----------------------------------

    def _advance(self, m: dict[str, Any]) -> str:
        self.polls = 0
        self.reposted = False
        while True:
            if m["state"] == "failed":
                result = self._dead_letter(m)
            elif m["state"] == "sealed":
                result = self._step_sealed(m)
            elif m["state"] == "delegated":
                result = self._step_delegated(m)
            else:
                result = self._step_submitted(m)
            if result != "again":
                return result

    def _backing_off(self, m: Mapping[str, Any]) -> bool:
        if self.ignore_backoff:
            return False
        delay = m["next_attempt_at"] - self.now()
        if delay <= 0:
            return False
        self._wait(self.monotonic() + delay, waiting=False)
        return True

    def _rebuild(self, m: Mapping[str, Any]) -> Any:
        """The payload again, if every listed file still holds its sealed rows.

        None when one does not; ``_UNREADABLE`` when one could not be read.
        """
        parts = []
        for entry in m["files"]:
            raw = self._read_listed(m, entry["name"])
            if raw is None or raw is _UNREADABLE:
                return raw
            sealed = _sealed_part(raw, entry)
            if sealed is None:
                return None
            parts.append(sealed[1])
        payload = b"".join(parts)
        if len(payload) != m["payload_bytes"]:
            return None
        if hashlib.sha256(payload).hexdigest() != m["payload_sha256"]:
            return None
        return payload

    def _step_sealed(self, m: dict[str, Any]) -> str:
        payload = self._rebuild(m)
        if payload is _UNREADABLE:
            return "wait"
        if payload is None:
            return self._drop(m)  # sealed: no job exists under this id
        if self._backing_off(m):
            return "wait"
        files = len(m["files"])
        if not self._origin_ok(files):
            return "wait"
        token = self._token(files)
        if token is None or self._short_of_time():
            return "wait"
        m["state"] = "submitted"  # write-ahead: on disk before the request leaves
        m["attempts_total"] += 1
        m["next_attempt_at"] = 0.0  # also when an ignore_backoff call sends it early
        _save_manifest(self.dest, m)
        self._ungate()
        self.did_work = True
        return self._post(m, payload, token)

    def _post(
        self, m: dict[str, Any], payload: bytes, token: str, *, repost: bool = False
    ) -> str:
        """Upload the batch under its job id.

        ``repost``: an earlier upload of this id may have made the job, so a
        refusal leaves the batch ``submitted``.
        """
        destination = m["destination"]
        job = job_resource(
            job_id=m["job_id"],
            job_project=m["job_project"],
            location=m["location"],
            project=destination["project"],
            dataset=destination["dataset"],
            table=destination["table"],
        )
        boundary = _boundary(m["seal_id"])
        url = upload_url(self.client.api_base, m["job_project"])
        body = multipart_body(job, payload, boundary)
        self.polls = 0
        for auth_try in range(2):
            if auth_try and self._time_left() < MIN_UPLOAD_BUDGET_S:
                return self._refused(
                    m,
                    "load_job_upload_deferred: too little time left after a token refresh",
                    quota=False,
                    repost=repost,
                )
            try:
                resp = _http_post(
                    url,
                    headers=_upload_headers(token, boundary),
                    body=body,
                    timeout_s=self._upload_timeout(m),
                    client=self.client,
                )
            except _bq_rest.TransportError as exc:
                return self._backoff(m, f"load_job_upload_unknown: {exc}")
            outcome = classify_insert(resp, m["job_id"])
            if outcome.kind != "auth" or auth_try:
                break
            try:
                self.client.token_provider.invalidate()
                token = self.client.token_provider.get_token(force_refresh=True)
            except _bq_rest.TokenError as exc:
                return self._refused(
                    m, f"load_job_token_error: {exc}", quota=False, repost=repost
                )
        if outcome.kind == "accepted":
            return self._on_job(m, classify_job(resp.status, resp.text, m["job_id"]))
        if outcome.kind == "conflict":
            # The job exists: follow it, and send no upload of this id again.
            if not m["job_seen"]:
                m["job_seen"] = True
                _save_manifest(self.dest, m)
            return "again"
        if outcome.kind in ("auth", "quota"):
            quota = outcome.kind == "quota"
            return self._refused(m, outcome.message, quota=quota, repost=repost)
        if outcome.kind == "not_found" and self._may_create_table(m, outcome):
            if not m["table_ensured_at"]:
                return self._ensure_table(m, after_job=False, repost=repost)
            if self._table_is_new(m):
                # Created a moment ago, and jobs.insert does not see it yet.
                return self._refused(m, outcome.message, quota=False, repost=repost)
        if outcome.kind in ("rejected", "not_found"):
            return self._give_up(m, outcome.message, repost)
        return self._backoff(m, f"load_job_upload_unknown: {outcome.message}")

    def _step_submitted(self, m: dict[str, Any]) -> str:
        if self._backing_off(m):
            return "wait"
        files = len(m["files"])
        if not self._origin_ok(files):
            return "wait"
        token = self._token(files)
        if token is None or self._out_of_time():
            return "wait"
        url = job_url(self.client.api_base, m["job_project"], m["job_id"], m["location"])
        try:
            resp, token = self._get(url, token)
        except (_bq_rest.TokenError, _bq_rest.TransportError) as exc:
            return self._backoff(m, f"load_job_status_unknown: {exc}")
        outcome = classify_job(resp.status, resp.text, m["job_id"])
        if outcome.kind == "missing":
            return self._on_missing(m, token)
        return self._on_job(m, outcome)

    def _on_job(self, m: dict[str, Any], outcome: JobOutcome) -> str:
        if outcome.kind in ("running", "done"):
            self._progress(m)
        if outcome.kind == "running":
            self._ungate()
            return self._poll()
        if outcome.kind == "done":
            rows = outcome.output_rows
            if rows is not None and rows != m["row_count"]:
                reported = str(rows) if rows >= 0 else "a value that is not a count"
                return self._fail(
                    m,
                    f"load_job_row_count_mismatch: {m['row_count']} rows sealed, "
                    f"the job reports {reported}",
                )
            return self._complete(m)
        if outcome.kind == "failed":
            return self._on_failed_job(m, outcome)
        return self._backoff(m, f"load_job_status_unknown: {outcome.message}")

    def _on_failed_job(self, m: dict[str, Any], outcome: JobOutcome) -> str:
        """DONE with errorResult: the job loaded nothing, so a new job id is safe."""
        if outcome.reason in _bq_rest.RETRYABLE_REASONS:
            # Tried again under a new id for as long as the retry age allows.
            self._next_attempt(m)
            quota = outcome.reason in QUOTA_REASONS
            return self._backoff(
                m, outcome.message, quota=quota, per_job=True, nothing_loaded=True
            )
        if outcome.reason == "notFound" and self._may_create_table(m, outcome):
            if not m["table_ensured_at"]:
                return self._ensure_table(m, after_job=True)
            if self._table_is_new(m):
                # Created a moment ago, and load jobs do not see it yet: a new
                # job a little later, each time after about twice as long.
                since = self.now() - m["table_ensured_at"]
                self._next_attempt(m)
                return self._backoff(
                    m,
                    outcome.message,
                    wait=max(TABLE_CREATE_RETRY_S, since),
                    nothing_loaded=True,
                )
        if outcome.reason == "invalid":
            return self._hand_over(m, outcome.message)
        return self._fail(m, outcome.message)

    def _hand_over(self, m: dict[str, Any], message: str) -> str:
        """The job refused a row: leave the files of the batch to insertAll.

        A load job takes all rows or none, so one bad row would send every
        file of the batch to dead-letter; insertAll rejects only the bad rows.
        The manifest stays as ``delegated`` until the files are gone, so that
        no call seals the same rows into a load job again.
        """
        m["state"] = "delegated"
        m["failure_reason"] = _redact(message) or "load_job_invalid"
        _save_manifest(self.dest, m)
        self.did_work = True
        return "again"

    def _step_delegated(self, m: Mapping[str, Any]) -> str:
        """Handed over: wait until the caller's insertAll path has taken the files."""
        for entry in m["files"]:
            try:
                os.lstat(self.dest / entry["name"])
            except FileNotFoundError:
                continue
            except OSError:
                pass  # cannot tell: it counts as still there
            self._note(
                f"load_job_handed_over: {m['failure_reason']}; the pending rows of this "
                "destination go through insertAll"
            )
            return "wait"
        _drop_manifest(self.dest)
        self.did_work = True
        return "done"

    def _progress(self, m: dict[str, Any]) -> None:
        """The job was seen: no back-off is left, and no upload of its id is sent again."""
        if m["job_seen"] and not m["next_attempt_at"] and not m["retries"]:
            return
        m["job_seen"] = True
        m["next_attempt_at"] = 0.0
        m["retries"] = 0
        _save_manifest(self.dest, m)

    def _poll(self) -> str:
        step = _POLL_STEPS_S[min(self.polls, len(_POLL_STEPS_S) - 1)]
        self.polls += 1
        wake = self.monotonic() + step
        if wake + MIN_REQUEST_BUDGET_S > self.deadline:
            # No time for one more jobs.get after the sleep: the next call polls.
            self._wait(wake, waiting=True)
            return "wait"
        self.sleep(step)
        return "again"

    def _on_missing(self, m: dict[str, Any], token: str) -> str:
        """``jobs.get`` 404: the upload never arrived, or the job is not visible now."""
        if m["job_seen"]:
            # The job exists (a 409 or jobs.get itself showed it): send nothing
            # again, and wait until jobs.get sees it.
            return self._backoff(m, "load_job_status_unknown: jobs.get answered 404")
        payload = self._rebuild(m)
        if payload is _UNREADABLE:
            return "wait"
        if payload is not None and not self.reposted and self._short_of_time():
            return "wait"
        now = self.now()
        if m["get_misses"] == 0:
            m["first_miss_at"] = now
        m["get_misses"] += 1
        if payload is not None:
            if self.reposted:
                return self._backoff(m, "load_job_status_unknown: jobs.get answered 404")
            self.reposted = True  # same id, same bytes: a second upload is a 409
            m["attempts_total"] += 1
            m["next_attempt_at"] = 0.0
            _save_manifest(self.dest, m)
            self.did_work = True
            return self._post(m, payload, token, repost=True)
        if self._missed_for_long(m, now):
            return self._drop(
                m,
                "load_job_manifest_dropped: the job was never found and a listed file "
                "changed; the rows of the other files may load twice",
            )
        return self._backoff(
            m, "load_job_status_unknown: jobs.get answered 404 and a listed file changed"
        )

    @staticmethod
    def _missed_for_long(m: Mapping[str, Any], now: float) -> bool:
        """``jobs.get`` missed the job ``GET_MISS_LIMIT`` times over ``GET_MISS_GRACE_S``."""
        return m["get_misses"] >= GET_MISS_LIMIT and now - m["first_miss_at"] >= GET_MISS_GRACE_S

    @staticmethod
    def _may_create_table(m: Mapping[str, Any], outcome: JobOutcome) -> bool:
        """Whether a "not found" may be about a table this module creates."""
        return bool(m["auto_create_table"] and not outcome.dataset_missing)

    def _table_is_new(self, m: Mapping[str, Any]) -> bool:
        """Whether this batch created its table less than ``TABLE_CREATE_GRACE_S`` ago."""
        since = self.now() - m["table_ensured_at"]
        return bool(m["table_ensured_at"]) and 0 <= since < TABLE_CREATE_GRACE_S

    def _ensure_table(self, m: dict[str, Any], *, after_job: bool, repost: bool = False) -> str:
        destination = m["destination"]
        # A refused first upload made no job; after a repost, the first may have.
        back_to_sealed = not after_job and not repost
        if self._time_left() < MIN_REQUEST_BUDGET_S:
            kind = "retry"
            message = "load_job_table_create_deferred: too little time left before the deadline"
        else:
            try:
                outcome = self._within_deadline(
                    self.client.ensure_table,
                    destination["project"],
                    destination["dataset"],
                    destination["table"],
                    partition_expiration_days=m["partition_expiration_days"],
                )
            except ValueError as exc:
                return self._give_up(m, f"load_job_table_create_failed: {exc}", repost)
            kind = getattr(outcome, "kind", "")
            message = str(getattr(outcome, "message", "") or "")
        if kind == "ok":
            m["table_ensured_at"] = float(self.now())
            if after_job:
                self._next_attempt(m)
            elif back_to_sealed:
                m["state"] = "sealed"
            m["next_attempt_at"] = 0.0
            _save_manifest(self.dest, m)
            self.did_work = True
            return "again"
        if kind == "retry":
            if back_to_sealed:
                m["state"] = "sealed"
            return self._backoff(
                m, message or "load_job_table_create_retry", nothing_loaded=after_job
            )
        return self._give_up(m, message or "load_job_table_create_failed", repost)

    def _next_attempt(self, m: dict[str, Any]) -> None:
        m["attempt"] += 1
        m["job_id"] = _job_id(m["seal_id"], m["attempt"])
        m["state"] = "sealed"
        m["get_misses"] = 0
        m["first_miss_at"] = 0.0
        m["job_seen"] = False
        self.reposted = False

    def _refused(self, m: dict[str, Any], message: str, *, quota: bool, repost: bool) -> str:
        if not repost:
            m["state"] = "sealed"  # a refused first upload made no job: same id next time
        return self._backoff(m, message, quota=quota)

    def _give_up(self, m: dict[str, Any], message: str, repost: bool) -> str:
        """Fail the batch for good, unless an earlier upload of its id may have made the job.

        After a repost the batch fails only once ``jobs.get`` has missed the job
        for long: until then the first upload may still load the rows.
        """
        if repost and not self._missed_for_long(m, self.now()):
            return self._backoff(m, message)
        return self._fail(m, message)

    def _backoff(
        self,
        m: dict[str, Any],
        message: str,
        *,
        quota: bool = False,
        per_job: bool = False,
        wait: float | None = None,
        nothing_loaded: bool = False,
    ) -> str:
        """Record a failure and when to try again, or end a batch that failed for too long.

        ``per_job``: a job failed, so the delay grows with the job attempts,
        which a later job seen running does not reset. ``wait``: a fixed delay.
        ``nothing_loaded``: the failure shows that no job loaded the rows.
        """
        now = float(self.now())
        if m["last_failure_at"]:
            # The retry age is time spent failing. A gap between two failures
            # counts for at most an hour, so the days a laptop was closed do
            # not use it up; nor does the time the rows waited to be sent.
            gap = max(0.0, now - m["last_failure_at"])
            m["retry_age_s"] += min(gap, MAX_QUOTA_BACKOFF_S)
        m["last_failure_at"] = now
        m["last_error"] = _redact(message)
        if 0 < self.max_age < m["retry_age_s"]:
            return self._expire(m, nothing_loaded)
        if wait is not None:
            delay = float(wait)
        elif per_job:
            delay = (
                _quota_backoff_s(m["attempt"])
                if quota
                else _backoff_s(m["attempt"], MAX_QUOTA_BACKOFF_S)
            )
        else:
            m["retries"] += 1
            delay = _quota_backoff_s(m["retries"]) if quota else _backoff_s(m["retries"])
        m["next_attempt_at"] = now + delay
        _save_manifest(self.dest, m)
        self._count("files_retried", len(m["files"]))
        self.stats["last_error"] = m["last_error"]
        self._wait(self.monotonic() + delay, waiting=False)
        return "wait"

    def _expire(self, m: dict[str, Any], nothing_loaded: bool) -> str:
        """The batch failed for longer than ``max_retry_age_s``: its rows go to dead-letter."""
        if nothing_loaded or m["state"] == "sealed":
            return self._fail(m, f"max_retry_age_exceeded: {m['last_error']}")
        # Submitted and never followed to its end: the job may have loaded the rows.
        return self._fail(
            m,
            f"load_job_outcome_unknown: job {m['job_id']} could not be followed for "
            f"{int(m['retry_age_s'])} s and may have loaded these rows; check the table "
            f"before a replay: {m['last_error']}",
        )

    def _fail(self, m: dict[str, Any], reason: str) -> str:
        m["state"] = "failed"
        m["failure_reason"] = _redact(reason) or "load_job_failed"
        _save_manifest(self.dest, m)
        self.did_work = True
        return "again"

    def _drop(self, m: Mapping[str, Any], message: str = "") -> str:
        _drop_manifest(self.dest)
        self.did_work = True
        self.stop_sealing = True  # its files are sealed again on the next call
        if message:
            self._note(message)
        return "done"

    def _park(
        self,
        dl_dir: Path,
        filename: str,
        envelope: Mapping[str, Any],
        rows: Sequence[Any],
        reason: str,
    ) -> None:
        """Put the rows of one sealed file in dead-letter, once.

        The file name is derived from the sealed file, so a call that starts
        again after the copy was written and before the source was removed
        finds that copy and writes no second one. A file of that name with
        other rows is written over. Raises ``OSError`` when the name is held
        by something that is not a regular file of this user: nothing is
        written through it, and the source stays.
        """
        _spool.ensure_secure_dir(dl_dir, root_boundary=self.dest)
        try:
            existing = _parse_object(_spool._open_regular_nofollow_read(dl_dir / filename))
        except OSError as exc:
            if not _vanished(exc):
                raise
            existing = None
        if existing is not None and existing.get("rows") == rows:
            return
        _write_dead_letter(
            dl_dir, filename, _dead_letter_envelope(envelope, rows, reason, self.now())
        )

    def _dead_letter(self, m: dict[str, Any]) -> str:
        reason = m["failure_reason"] or "load_job_failed"
        files = len(m["files"])
        dl_dir = _spool.dead_letter_dir(self.dest)
        for entry in m["files"]:
            name = entry["name"]
            raw = self._read_listed(m, name)
            if raw is _UNREADABLE:
                return "wait"  # still failed: the file is read again on a later call
            sealed = _sealed_part(raw, entry) if raw is not None else None
            if sealed is None:
                continue  # gone, or rewritten since sealing: its new rows were never sent
            envelope = sealed[0]
            rows = envelope["rows"]
            try:
                self._park(dl_dir, _dead_letter_name(entry), envelope, rows, reason)
            except OSError as exc:
                self._set_gate(f"load_job_dead_letter_error: {exc}", files)
                return "wait"
            try:
                _unlink(self.dest / name)
            except FileNotFoundError:
                pass
            except OSError as exc:
                # The copy is written; the next call finds it and removes the source.
                self._set_gate(f"load_job_unlink_error: {exc}", files)
                return "wait"
            self.gone.add(name)
            self.did_work = True
            self._count("rows_dead_lettered", len(rows))
            self._count("files_dead_lettered", 1)
        _drop_manifest(self.dest)
        self.did_work = True
        self._note(reason)
        return "done"

    def _complete(self, m: Mapping[str, Any]) -> str:
        unlinked = 0
        stuck = False
        for entry in m["files"]:
            name = entry["name"]
            raw = self._read_listed(m, name)
            if raw is _UNREADABLE:
                stuck = True
                break
            if raw is None or _sealed_part(raw, entry) is None:
                continue  # gone, or rewritten since sealing: its new rows stay pending
            try:
                _unlink(self.dest / name)
            except FileNotFoundError:
                self.gone.add(name)
                continue
            except OSError as exc:
                self._set_gate(f"load_job_unlink_error: {exc}", len(m["files"]))
                stuck = True
                break
            self.gone.add(name)
            unlinked += 1
        _spool._fsync_dir(self.dest)
        self._count("files_drained", unlinked)
        if stuck:
            # The job is done; the manifest stays until every file is read and removed.
            self.did_work = self.did_work or unlinked > 0
            return "wait"
        _drop_manifest(self.dest)
        self._count("rows_sent", m["row_count"])
        self.did_work = True
        return "done"
