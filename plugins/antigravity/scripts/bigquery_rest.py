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

"""Zero-dependency BigQuery REST v2 transport client.

Uses Python standard library ``http.client`` with monotonic total wall-clock
deadlines across every HTTP phase (connect, request write, status line,
headers, and body reads), strict 2xx response validation, retry-first HTTP 403
classification, automatic table creation on table-missing 404, and an in-memory
access token cache.
"""

from __future__ import annotations

import dataclasses
import http.client
import importlib
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import quote, urlencode, urlsplit

DEFAULT_API_BASE = "https://bigquery.googleapis.com/bigquery/v2"
OAUTH_TOKEN_URL = "https://oauth2.googleapis.com/token"
TOKEN_CACHE_TTL_S = 45 * 60
DEFAULT_HTTP_TIMEOUT_S = 15.0
DEFAULT_PER_OP_TIMEOUT_S = 10.0
MAX_RESPONSE_BYTES = 1 * 1024 * 1024  # 1 MiB safety cap
MAX_PARTITION_EXPIRATION_DAYS = 36_500
_MS_PER_DAY = 86_400_000
_UNSET: Any = object()

# Reasons BigQuery returns when the caller should retry later rather than
# quarantining rows into dead-letter storage.
RETRYABLE_REASONS: frozenset[str] = frozenset({
    "rateLimitExceeded",
    "quotaExceeded",
    "userRateLimitExceeded",
    "backendError",
    "internalError",
    "timeout",
    "stopped",
})

# Lowercased markers checked across error messages before classifying HTTP 403
# as a permanent permission error.
_RETRYABLE_MESSAGE_MARKERS: tuple[str, ...] = (
    "ratelimitexceeded",
    "quotaexceeded",
    "userratelimitexceeded",
    "rate limit",
    "quota exceeded",
    "exceeded rate limits",
    "backenderror",
    "internalerror",
    "timeout",
)

_DATASET_MISSING_RE = re.compile(r"not\s+found\s*:\s*dataset\b", re.IGNORECASE)

# Fallback 17-column agent_events v2 REST TableSchema used if scripts/schema.py
# is not yet available.
_FALLBACK_AGENT_EVENTS_TABLE_SCHEMA: dict[str, Any] = {
    "fields": [
        {
            "name": "timestamp",
            "type": "TIMESTAMP",
            "mode": "REQUIRED",
            "description": "The UTC time at which the event was logged.",
        },
        {
            "name": "event_id",
            "type": "STRING",
            "description": "Unique ID assigned before enqueue; also the insertAll insertId.",
        },
        {
            "name": "event_type",
            "type": "STRING",
            "description": "The type of event (e.g. 'LLM_RESPONSE', 'TOOL_COMPLETED').",
        },
        {
            "name": "agent",
            "type": "STRING",
            "description": "The agent or project identifier associated with the event.",
        },
        {
            "name": "session_id",
            "type": "STRING",
            "description": "The coding-agent session id.",
        },
        {
            "name": "invocation_id",
            "type": "STRING",
            "description": "The turn (invocation) id within the session.",
        },
        {
            "name": "user_id",
            "type": "STRING",
            "description": "The user associated with the session.",
        },
        {
            "name": "trace_id",
            "type": "STRING",
            "description": "32-char hex trace id, one per main-loop turn.",
        },
        {
            "name": "span_id",
            "type": "STRING",
            "description": "16-char hex span id for this operation.",
        },
        {
            "name": "parent_span_id",
            "type": "STRING",
            "description": "16-char hex span id of the immediate caller.",
        },
        {
            "name": "content",
            "type": "JSON",
            "description": "The event-specific payload.",
        },
        {
            "name": "content_parts",
            "type": "RECORD",
            "mode": "REPEATED",
            "description": "Detailed content parts for multi-modal data.",
            "fields": [
                {"name": "mime_type", "type": "STRING"},
                {"name": "uri", "type": "STRING"},
                {
                    "name": "object_ref",
                    "type": "RECORD",
                    "fields": [
                        {"name": "uri", "type": "STRING"},
                        {"name": "version", "type": "STRING"},
                        {"name": "authorizer", "type": "STRING"},
                        {"name": "details", "type": "JSON"},
                    ],
                },
                {"name": "text", "type": "STRING"},
                {"name": "part_index", "type": "INTEGER"},
                {"name": "part_attributes", "type": "STRING"},
                {"name": "storage_mode", "type": "STRING"},
            ],
        },
        {
            "name": "attributes",
            "type": "JSON",
            "description": "Metadata: model, token usage, writer, project tags.",
        },
        {
            "name": "latency_ms",
            "type": "JSON",
            "description": "Latency measurements (total_ms, time_to_first_token_ms).",
        },
        {
            "name": "status",
            "type": "STRING",
            "description": "'OK' or 'ERROR'.",
        },
        {
            "name": "error_message",
            "type": "STRING",
            "description": "Sanitized error or termination diagnostic.",
        },
        {
            "name": "is_truncated",
            "type": "BOOLEAN",
            "description": "True when content or metadata was truncated.",
        },
    ]
}

# Linear-time fallback diagnostic redaction patterns (used when sanitize.py is
# unavailable or for compact error messages).
_DIAG_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}"),
    re.compile(r"\bya29\.[0-9A-Za-z._-]{10,}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\b(?:sk-ant-|sk-)[A-Za-z0-9_-]{12,}"),
    re.compile(r"\b(?:ghp|gho|ghs|ghu|github_pat|glpat)_[A-Za-z0-9_-]{12,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}"),
    re.compile(r"(https?://)([^/\s:@]{1,128}):([^/\s@]{1,256})@"),
    re.compile(
        r"(?i)\b(access_token|refresh_token|id_token|client_secret|api_key|apikey|password|passwd|token)\s*[:=]\s*['\"]?[^\s'\",;}]{4,}"
    ),
)


def _import_sibling(module_name: str) -> Any | None:
    """Import a sibling module whether loaded as a package or standalone script."""
    pkg = __package__
    if pkg:
        try:
            return importlib.import_module(f"{pkg}.{module_name}")
        except ImportError:
            pass
    try:
        return importlib.import_module(module_name)
    except ImportError:
        return None


def _get_table_schema() -> dict[str, Any]:
    """Load canonical table schema from sibling schema.py with local fallback."""
    schema_mod = _import_sibling("schema")
    if schema_mod is not None and hasattr(schema_mod, "AGENT_EVENTS_TABLE_SCHEMA"):
        return schema_mod.AGENT_EVENTS_TABLE_SCHEMA
    return _FALLBACK_AGENT_EVENTS_TABLE_SCHEMA


def redact_diagnostic(text: str, max_chars: int = 1000) -> str:
    """Redact credentials from diagnostic text BEFORE truncating to max_chars."""
    if not text:
        return ""
    cleaned = str(text)
    sanitize_mod = _import_sibling("sanitize")
    if sanitize_mod is not None:
        diag_fn = getattr(sanitize_mod, "redact_diagnostic", None)
        used_diag = False
        if callable(diag_fn):
            try:
                diag_limit = max(max_chars * 2, 4096) if max_chars > 0 else 0
                res = diag_fn(cleaned, max_chars=diag_limit)
                if isinstance(res, str):
                    cleaned = res
                    used_diag = True
            except Exception:
                pass
        if not used_diag:
            text_fn = getattr(sanitize_mod, "redact_text", None)
            if callable(text_fn):
                try:
                    res = text_fn(cleaned)
                    if isinstance(res, tuple):
                        cleaned = str(res[0])
                    elif isinstance(res, str):
                        cleaned = res
                except Exception:
                    pass
    for idx, pat in enumerate(_DIAG_SECRET_PATTERNS):
        if idx == 0:
            cleaned = pat.sub(r"\1 [REDACTED]", cleaned)
        elif idx == 6:
            cleaned = pat.sub(r"\1[REDACTED]:[REDACTED]@", cleaned)
        elif idx == 7:
            cleaned = pat.sub(r"\1=[REDACTED]", cleaned)
        else:
            cleaned = pat.sub("[REDACTED]", cleaned)
    cleaned = " ".join(cleaned.split())
    if max_chars > 0 and len(cleaned) > max_chars:
        cut = max(0, max_chars - 3)
        open_bracket = cleaned.rfind("[REDACTED", 0, cut)
        if open_bracket != -1:
            close_bracket = cleaned.find("]", open_bracket)
            if close_bracket == -1 or close_bracket >= cut:
                cut = open_bracket
        return cleaned[:cut] + "..."
    return cleaned


class TransportError(Exception):
    """Base network/HTTP transport error."""


class DeadlineExceededError(TransportError):
    """Raised when an HTTP request exceeds its total monotonic wall-clock deadline."""


class TransientTimeoutError(TransportError):
    """Raised on a single per-operation socket timeout before the overall deadline."""


class TokenError(Exception):
    """Raised when no access token can be obtained."""


@dataclasses.dataclass(frozen=True)
class HttpResponse:
    """Raw HTTP response returned by ``http_request``."""

    status: int
    text: str
    headers: dict[str, str] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass
class InsertOutcome:
    """Structured classification of a BigQuery ``tabledata.insertAll`` response."""

    kind: str  # "ok" | "partial" | "retry" | "auth" | "not_found" | "rejected"
    message: str = ""
    permission: bool = False
    dataset_missing: bool = False
    rejected_rows: dict[int, str] = dataclasses.field(default_factory=dict)
    retry_rows: set[int] = dataclasses.field(default_factory=set)
    status_code: int = 0
    # True only when this call created the table (``tables.insert`` returned
    # 2xx). An HTTP 409 "already exists" response is ``kind="ok"`` but False.
    table_created: bool = False


def _remaining_or_raise(deadline: float, triggered: bool) -> float:
    remaining = deadline - time.monotonic()
    if triggered or remaining <= 0.0:
        raise DeadlineExceededError("HTTP request exceeded total wall-clock deadline")
    return remaining


class _DeadlineConnMixin:
    """Mixin adding thread-safe socket registration and hard deadline abort."""

    _deadline: float
    _per_op_timeout_s: float
    _lock: threading.Lock
    _deadline_triggered: bool

    def _init_deadline(self, deadline: float, per_op_timeout_s: float) -> None:
        self._deadline = deadline
        self._per_op_timeout_s = max(0.05, float(per_op_timeout_s))
        self._lock = threading.Lock()
        self._deadline_triggered = False

    @property
    def deadline_triggered(self) -> bool:
        with self._lock:
            return self._deadline_triggered

    def _arm_socket_timeout(self) -> None:
        remaining = _remaining_or_raise(self._deadline, self.deadline_triggered)
        sock = getattr(self, "sock", None)
        if sock is not None:
            sock.settimeout(min(self._per_op_timeout_s, remaining))

    def abort_for_deadline(self) -> None:
        with self._lock:
            self._deadline_triggered = True
            sock = getattr(self, "sock", None)
        # Wake any blocked recv/readline via shutdown without calling
        # self.close() from the watchdog thread (which races HTTPResponse.fp).
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except (OSError, AttributeError, ValueError):
                try:
                    sock.close()
                except (OSError, AttributeError, ValueError):
                    pass


class _DeadlineHTTPConnection(_DeadlineConnMixin, http.client.HTTPConnection):
    """HTTPConnection enforcing a monotonic total wall-clock deadline."""

    def __init__(
        self,
        host: str,
        port: int | None,
        *,
        deadline: float,
        per_op_timeout_s: float,
    ) -> None:
        self._init_deadline(deadline, per_op_timeout_s)
        remaining = _remaining_or_raise(deadline, False)
        super().__init__(host, port=port, timeout=min(self._per_op_timeout_s, remaining))

    def connect(self) -> None:
        remaining = _remaining_or_raise(self._deadline, self.deadline_triggered)
        self.timeout = min(self._per_op_timeout_s, remaining)
        super().connect()
        with self._lock:
            if self._deadline_triggered:
                sock = self.sock
                self.sock = None
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
                raise DeadlineExceededError("HTTP request exceeded total wall-clock deadline")
        self._arm_socket_timeout()


class _DeadlineHTTPSConnection(_DeadlineConnMixin, http.client.HTTPSConnection):
    """HTTPSConnection enforcing a monotonic total wall-clock deadline."""

    def __init__(
        self,
        host: str,
        port: int | None,
        *,
        deadline: float,
        per_op_timeout_s: float,
        context: ssl.SSLContext | None = None,
    ) -> None:
        self._init_deadline(deadline, per_op_timeout_s)
        remaining = _remaining_or_raise(deadline, False)
        super().__init__(
            host,
            port=port,
            timeout=min(self._per_op_timeout_s, remaining),
            context=context or ssl.create_default_context(),
        )

    def connect(self) -> None:
        remaining = _remaining_or_raise(self._deadline, self.deadline_triggered)
        self.timeout = min(self._per_op_timeout_s, remaining)
        super().connect()
        with self._lock:
            if self._deadline_triggered:
                sock = self.sock
                self.sock = None
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
                raise DeadlineExceededError("HTTP request exceeded total wall-clock deadline")
        self._arm_socket_timeout()


def http_request(
    method: str,
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    body: bytes | None = None,
    timeout_s: float = DEFAULT_HTTP_TIMEOUT_S,
    per_op_timeout_s: float | None = None,
    ssl_context: ssl.SSLContext | None = None,
    max_response_bytes: int = MAX_RESPONSE_BYTES,
) -> HttpResponse:
    """Execute an HTTP/HTTPS request under a strict monotonic wall-clock deadline.

    A watchdog timer closes the active socket if ``time.monotonic()`` reaches
    ``deadline``, guaranteeing that slow-drip status lines, headers, chunk-size
    lines, or response bodies cannot extend execution past ``timeout_s``.
    """
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise TransportError(f"Unsupported URL scheme: {scheme!r}")
    if not parsed.hostname:
        raise TransportError("URL is missing hostname")

    total_timeout = max(0.05, float(timeout_s))
    op_cap = (
        max(0.05, float(per_op_timeout_s))
        if per_op_timeout_s is not None
        else min(DEFAULT_PER_OP_TIMEOUT_S, total_timeout)
    )
    deadline = time.monotonic() + total_timeout

    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    conn: _DeadlineHTTPConnection | _DeadlineHTTPSConnection
    if scheme == "https":
        conn = _DeadlineHTTPSConnection(
            parsed.hostname,
            parsed.port,
            deadline=deadline,
            per_op_timeout_s=op_cap,
            context=ssl_context,
        )
    else:
        conn = _DeadlineHTTPConnection(
            parsed.hostname,
            parsed.port,
            deadline=deadline,
            per_op_timeout_s=op_cap,
        )

    watchdog = threading.Timer(total_timeout, conn.abort_for_deadline)
    watchdog.daemon = True
    watchdog.start()

    try:
        req_headers = dict(headers or {})
        req_headers.setdefault("Connection", "close")
        conn.connect()
        conn._arm_socket_timeout()
        conn.request(method.upper(), path, body=body, headers=req_headers)
        conn._arm_socket_timeout()
        resp = conn.getresponse()

        chunks: list[bytes] = []
        total_read = 0
        while True:
            remaining = _remaining_or_raise(deadline, conn.deadline_triggered)
            sock = getattr(conn, "sock", None)
            if sock is not None:
                try:
                    sock.settimeout(min(op_cap, remaining))
                except OSError:
                    if conn.deadline_triggered or time.monotonic() >= deadline:
                        raise DeadlineExceededError(
                            "HTTP request exceeded total wall-clock deadline"
                        )
            to_read = min(65536, max_response_bytes - total_read + 1)
            chunk = resp.read(to_read)
            if not chunk:
                break
            total_read += len(chunk)
            if total_read > max_response_bytes:
                raise TransportError(
                    f"HTTP response exceeded safety cap of {max_response_bytes} bytes"
                )
            chunks.append(chunk)

        if conn.deadline_triggered or time.monotonic() > deadline:
            raise DeadlineExceededError("HTTP request exceeded total wall-clock deadline")

        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        text = b"".join(chunks).decode("utf-8", errors="replace")
        return HttpResponse(status=int(resp.status), text=text, headers=resp_headers)
    except DeadlineExceededError:
        raise
    except (socket.timeout, TimeoutError) as exc:
        if conn.deadline_triggered or time.monotonic() >= deadline:
            raise DeadlineExceededError(
                "HTTP request exceeded total wall-clock deadline"
            ) from exc
        raise TransientTimeoutError(f"HTTP socket operation timed out: {exc}") from exc
    except (OSError, http.client.HTTPException, ValueError, AttributeError, RuntimeError) as exc:
        if conn.deadline_triggered or time.monotonic() >= deadline:
            raise DeadlineExceededError(
                "HTTP request exceeded total wall-clock deadline"
            ) from exc
        raise TransportError(f"HTTP transport error: {exc}") from exc
    finally:
        watchdog.cancel()
        try:
            conn.close()
        except (OSError, AttributeError):
            pass


def insert_all_url(
    gcp_project: str,
    dataset: str,
    table: str,
    *,
    api_base: str = DEFAULT_API_BASE,
) -> str:
    base = api_base.rstrip("/")
    return (
        f"{base}/projects/{quote(gcp_project, safe='')}"
        f"/datasets/{quote(dataset, safe='')}"
        f"/tables/{quote(table, safe='')}/insertAll"
    )


def tables_url(
    gcp_project: str,
    dataset: str,
    *,
    api_base: str = DEFAULT_API_BASE,
) -> str:
    base = api_base.rstrip("/")
    return (
        f"{base}/projects/{quote(gcp_project, safe='')}"
        f"/datasets/{quote(dataset, safe='')}/tables"
    )


def dataset_url(
    gcp_project: str,
    dataset: str,
    *,
    api_base: str = DEFAULT_API_BASE,
    dataset_view: str | None = None,
) -> str:
    base = api_base.rstrip("/")
    url = (
        f"{base}/projects/{quote(gcp_project, safe='')}"
        f"/datasets/{quote(dataset, safe='')}"
    )
    if dataset_view:
        url = f"{url}?{urlencode({'datasetView': dataset_view})}"
    return url


def table_url(
    gcp_project: str,
    dataset: str,
    table: str,
    *,
    api_base: str = DEFAULT_API_BASE,
) -> str:
    base = api_base.rstrip("/")
    return (
        f"{base}/projects/{quote(gcp_project, safe='')}"
        f"/datasets/{quote(dataset, safe='')}"
        f"/tables/{quote(table, safe='')}"
    )


def build_insert_all_body(rows: Sequence[Mapping[str, Any]]) -> bytes:
    """Build a BigQuery REST v2 ``tabledata.insertAll`` JSON payload."""
    entries: list[dict[str, Any]] = []
    for row in rows:
        item: dict[str, Any] = {"json": dict(row)}
        event_id = row.get("event_id")
        if isinstance(event_id, str) and event_id:
            item["insertId"] = event_id
        entries.append(item)
    payload = {
        "kind": "bigquery#tableDataInsertAllRequest",
        "skipInvalidRows": True,
        "ignoreUnknownValues": True,
        "rows": entries,
    }
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _validate_partition_expiration_days(
    partition_expiration_days: int | None,
) -> int | None:
    if partition_expiration_days is None:
        return None
    if isinstance(partition_expiration_days, bool) or not isinstance(
        partition_expiration_days, int
    ):
        raise ValueError(
            "partition_expiration_days must be an integer in "
            f"1..{MAX_PARTITION_EXPIRATION_DAYS}"
        )
    if (
        partition_expiration_days < 1
        or partition_expiration_days > MAX_PARTITION_EXPIRATION_DAYS
    ):
        raise ValueError(
            "partition_expiration_days must be an integer in "
            f"1..{MAX_PARTITION_EXPIRATION_DAYS}"
        )
    return partition_expiration_days


def build_create_table_body(
    gcp_project: str,
    dataset: str,
    table: str,
    *,
    table_schema: Mapping[str, Any] | None = None,
    partition_expiration_days: int | None = None,
) -> bytes:
    """Build a BigQuery REST v2 ``tables.insert`` payload for ``agent_events`` v2."""
    exp_days = _validate_partition_expiration_days(partition_expiration_days)
    time_partitioning: dict[str, Any] = {"type": "DAY", "field": "timestamp"}
    if exp_days is not None:
        time_partitioning["expirationMs"] = str(exp_days * _MS_PER_DAY)
    payload = {
        "tableReference": {
            "projectId": gcp_project,
            "datasetId": dataset,
            "tableId": table,
        },
        "schema": dict(table_schema) if table_schema is not None else _get_table_schema(),
        "timePartitioning": time_partitioning,
        "clustering": {"fields": ["event_type", "agent", "user_id"]},
        "description": (
            "BigQuery Agent Analytics events written by the "
            "bigquery-agent-analytics-antigravity plugin."
        ),
    }
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _parse_json_object(text: str) -> dict[str, Any] | None:
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def format_api_error(status: int, text: str) -> str:
    """Format a redacted diagnostic message from a BigQuery HTTP response."""
    body = _parse_json_object(text)
    error_obj = body.get("error") if isinstance(body, dict) else None
    raw_msg = ""
    if isinstance(error_obj, dict) and isinstance(error_obj.get("message"), str):
        raw_msg = error_obj["message"]
    else:
        raw_msg = text
    # Redact before cutting so credentials straddling the truncation boundary
    # cannot leak a prefix.
    redacted_body = redact_diagnostic(raw_msg, max_chars=900)
    return redact_diagnostic(f"HTTP {status}: {redacted_body}", max_chars=1000)


def _has_retryable_marker(text: str) -> bool:
    low = text.lower()
    return any(marker in low for marker in _RETRYABLE_MESSAGE_MARKERS)


def is_dataset_missing(message: str, errors_list: Sequence[Mapping[str, Any]] = ()) -> bool:
    """Return True when a 404 refers to a missing dataset rather than a missing table."""
    if _DATASET_MISSING_RE.search(message or ""):
        return True
    for entry in errors_list:
        entry_msg = entry.get("message")
        if isinstance(entry_msg, str) and _DATASET_MISSING_RE.search(entry_msg):
            return True
    return False


def _is_retryable_error_entry(entry: Mapping[str, Any]) -> bool:
    reason = str(entry.get("reason") or "")
    if reason in RETRYABLE_REASONS:
        return True
    msg = str(entry.get("message") or "")
    return bool(msg and _has_retryable_marker(msg))


def classify_insert_response(response: HttpResponse, row_count: int) -> InsertOutcome:
    """Classify a BigQuery ``tabledata.insertAll`` HTTP response.

    Guarantees:
    - Unparseable, non-object, proxy-HTML, error-bearing, or out-of-range 2xx
      bodies are treated as retryable (never silently dropping rows).
    - HTTP 403 inspects EVERY entry in ``error.errors[]`` plus rate-limit and
      quota message markers BEFORE classifying as permanent permission denied.
    """
    status = response.status
    if 200 <= status < 300:
        unknown = InsertOutcome(
            kind="retry",
            message=(
                f"HTTP {status} with an invalid insertAll response body; "
                "keeping rows in spool for retry"
            ),
            status_code=status,
        )
        body = _parse_json_object(response.text)
        if body is None or "error" in body:
            return unknown
        insert_errors = body.get("insertErrors")
        if insert_errors is None:
            return InsertOutcome(kind="ok", status_code=status)
        if not isinstance(insert_errors, list):
            return unknown

        rejected_rows: dict[int, str] = {}
        retry_rows: set[int] = set()
        for entry in insert_errors:
            if not isinstance(entry, dict):
                return unknown
            idx = entry.get("index")
            # bool is a subclass of int in Python; reject booleans explicitly.
            if isinstance(idx, bool) or not isinstance(idx, int) or idx < 0 or idx >= row_count:
                return unknown
            errs = entry.get("errors")
            if not isinstance(errs, list) or any(not isinstance(e, dict) for e in errs):
                return unknown
            if errs and all(_is_retryable_error_entry(e) for e in errs):
                if idx not in rejected_rows:
                    retry_rows.add(idx)
            else:
                retry_rows.discard(idx)
                parts = [
                    f"{e.get('reason') or 'error'}: {e.get('message') or ''}".strip()
                    for e in errs
                ]
                reason_str = redact_diagnostic("; ".join(parts), max_chars=1000) or "rejected"
                rejected_rows[idx] = reason_str

        if not rejected_rows and not retry_rows:
            return InsertOutcome(kind="ok", status_code=status)
        return InsertOutcome(
            kind="partial",
            rejected_rows=rejected_rows,
            retry_rows=retry_rows,
            status_code=status,
        )

    body = _parse_json_object(response.text)
    error_obj = body.get("error") if isinstance(body, dict) else None
    raw_errors = error_obj.get("errors") if isinstance(error_obj, dict) else None
    errors_list: list[dict[str, Any]] = (
        [e for e in raw_errors if isinstance(e, dict)] if isinstance(raw_errors, list) else []
    )
    error_message = (
        error_obj.get("message")
        if isinstance(error_obj, dict) and isinstance(error_obj.get("message"), str)
        else ""
    )
    error_status = (
        str(error_obj.get("status") or "") if isinstance(error_obj, dict) else ""
    )
    message = format_api_error(status, response.text)

    if status == 401:
        return InsertOutcome(kind="auth", message=message, status_code=status)

    if status == 404:
        return InsertOutcome(
            kind="not_found",
            message=message,
            dataset_missing=is_dataset_missing(error_message or response.text, errors_list),
            status_code=status,
        )

    if status == 403:
        # Check EVERY entry in error.errors[] and message text for rate-limit /
        # quota / transient markers BEFORE treating 403 as permission denied.
        if any(_is_retryable_error_entry(e) for e in errors_list):
            return InsertOutcome(kind="retry", message=message, status_code=status)
        if _has_retryable_marker(error_message or response.text):
            return InsertOutcome(kind="retry", message=message, status_code=status)
        is_perm = error_status.upper() == "PERMISSION_DENIED" or any(
            str(e.get("reason") or "") == "accessDenied" for e in errors_list
        )
        return InsertOutcome(
            kind="rejected",
            message=message,
            permission=is_perm,
            status_code=status,
        )

    if status in (408, 429) or status >= 500:
        return InsertOutcome(kind="retry", message=message, status_code=status)

    if status == 400:
        return InsertOutcome(kind="rejected", message=message, status_code=status)

    return InsertOutcome(kind="retry", message=message, status_code=status)


def _find_adc_path(env: Mapping[str, str]) -> Path | None:
    explicit = env.get("GOOGLE_APPLICATION_CREDENTIALS", "").strip()
    if explicit:
        p = Path(explicit).expanduser()
        return p if p.is_file() else None
    appdata = env.get("APPDATA", "").strip()
    candidates: list[Path] = []
    if appdata:
        candidates.append(Path(appdata) / "gcloud" / "application_default_credentials.json")
    home = env.get("HOME") or str(Path.home())
    candidates.append(Path(home) / ".config" / "gcloud" / "application_default_credentials.json")
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def _decode_process_output(raw: bytes | str | None) -> str:
    """Decodes helper process output safely across UTF-8/16/32 BOMs and invalid UTF-8."""
    if raw is None:
        return ""
    if isinstance(raw, str):
        return raw
    data = bytes(raw)
    if not data:
        return ""
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return data.decode("utf-32", errors="replace")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8-sig", errors="replace")


class TokenProvider:
    """In-memory bearer token resolver with a 45-minute cache TTL.

    Tokens live strictly in process memory and are never written to disk.
    """

    def __init__(
        self,
        *,
        access_token_command: Sequence[str] = (),
        access_token_command_malformed: bool = False,
        env: Mapping[str, str] | None = None,
        token_ttl_s: float = TOKEN_CACHE_TTL_S,
        http_timeout_s: float = DEFAULT_HTTP_TIMEOUT_S,
        oauth_token_url: str = OAUTH_TOKEN_URL,
        token_fetcher: Callable[[], str] | None = None,
    ) -> None:
        if isinstance(access_token_command, (str, bytes, bytearray)) or not isinstance(
            access_token_command, Sequence
        ):
            raise TypeError(
                "access_token_command must be a sequence of string arguments, not "
                + type(access_token_command).__name__
            )
        cmd_list = list(access_token_command)
        if cmd_list and (
            not all(isinstance(a, str) for a in cmd_list) or not cmd_list[0].strip()
        ):
            raise ValueError(
                "access_token_command must contain string arguments with a non-empty executable"
            )
        self._access_token_command = cmd_list
        self._access_token_command_malformed = bool(access_token_command_malformed)
        self._env = env
        self._token_ttl_s = max(1.0, float(token_ttl_s))
        self._http_timeout_s = max(1.0, float(http_timeout_s))
        self._oauth_token_url = oauth_token_url
        self._token_fetcher = token_fetcher
        self._cached_token: str | None = None
        self._expires_at: float = 0.0
        self._lock = threading.Lock()

    def invalidate(self) -> None:
        with self._lock:
            self._cached_token = None
            self._expires_at = 0.0

    def get_token(self, *, force_refresh: bool = False) -> str:
        now = time.monotonic()
        with self._lock:
            if not force_refresh and self._cached_token and now < self._expires_at:
                return self._cached_token
        token = self._fetch_fresh_token()
        with self._lock:
            self._cached_token = token
            self._expires_at = time.monotonic() + self._token_ttl_s
        return token

    def _current_env(self) -> Mapping[str, str]:
        return self._env if self._env is not None else os.environ

    def _fetch_fresh_token(self) -> str:
        if self._token_fetcher is not None:
            tok = self._token_fetcher().strip()
            if not tok:
                raise TokenError("Configured token fetcher returned an empty token")
            return tok

        env = self._current_env()
        env_token = env.get("BQAA_ACCESS_TOKEN", "").strip()
        if env_token:
            return env_token

        if self._access_token_command_malformed:
            raise TokenError(
                "Configured access_token_command is malformed (invalid shell quoting or type); "
                "refusing to fall back to built-in credentials."
            )

        if self._access_token_command:
            return self._run_token_command(self._access_token_command, env)

        adc_error: str | None = None
        adc_path = _find_adc_path(env)
        if adc_path is not None:
            try:
                tok = self._refresh_authorized_user_adc(adc_path)
                if tok:
                    return tok
            except Exception as exc:
                adc_error = redact_diagnostic(str(exc), max_chars=300)

        gcloud = shutil.which("gcloud", path=env.get("PATH"))
        if gcloud:
            for args in (
                [gcloud, "auth", "application-default", "print-access-token"],
                [gcloud, "auth", "print-access-token"],
            ):
                try:
                    return self._run_token_command(args, env)
                except TokenError as exc:
                    adc_error = redact_diagnostic(str(exc), max_chars=300)

        detail = f" ({adc_error})" if adc_error else ""
        raise TokenError(
            "Unable to obtain a Google Cloud access token. "
            "Run 'gcloud auth application-default login', set BQAA_ACCESS_TOKEN, "
            f"or configure access_token_command.{detail}"
        )

    def _run_token_command(self, cmd: Sequence[str], env: Mapping[str, str]) -> str:
        try:
            proc = subprocess.run(
                list(cmd),
                shell=False,
                capture_output=True,
                timeout=min(15.0, self._http_timeout_s),
                env=dict(env),
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise TokenError(
                f"Access token command failed: {redact_diagnostic(str(exc), 300)}"
            ) from exc
        if proc.returncode != 0:
            raw_err = proc.stderr if proc.stderr else proc.stdout
            err = redact_diagnostic(_decode_process_output(raw_err), 300)
            raise TokenError(
                f"Access token command exited with status {proc.returncode}: {err}"
            )
        tok = _decode_process_output(proc.stdout).strip()
        if not tok:
            raise TokenError("Access token command produced empty stdout")
        return tok

    def _refresh_authorized_user_adc(self, adc_path: Path) -> str | None:
        raw = json.loads(adc_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or raw.get("type") != "authorized_user":
            return None
        raw_client_id = raw.get("client_id")
        raw_client_secret = raw.get("client_secret")
        raw_refresh_token = raw.get("refresh_token")
        if not (
            isinstance(raw_client_id, str)
            and isinstance(raw_client_secret, str)
            and isinstance(raw_refresh_token, str)
        ):
            return None
        client_id = raw_client_id.strip()
        client_secret = raw_client_secret.strip()
        refresh_token = raw_refresh_token.strip()
        if not (client_id and client_secret and refresh_token):
            return None
        form = urlencode({
            "client_id": client_id,
            "client_secret": client_secret,
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
        }).encode("utf-8")
        resp = http_request(
            "POST",
            self._oauth_token_url,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=form,
            timeout_s=self._http_timeout_s,
        )
        if resp.status < 200 or resp.status >= 300:
            raise TokenError(format_api_error(resp.status, resp.text))
        parsed = _parse_json_object(resp.text)
        tok = str((parsed or {}).get("access_token") or "").strip()
        if not tok:
            raise TokenError("OAuth token refresh returned no access_token")
        return tok


def _normalize_api_base(raw: str) -> str:
    cleaned = raw.strip().rstrip("/")
    if not cleaned:
        return DEFAULT_API_BASE
    if cleaned.endswith("/bigquery/v2"):
        return cleaned
    return f"{cleaned}/bigquery/v2"


def resolve_api_base(
    cfg: Any = None,
    *,
    api_base: str | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    """Resolve the BigQuery REST v2 base URL."""
    if api_base and api_base.strip():
        return _normalize_api_base(api_base)
    active_env = env if env is not None else os.environ
    for env_key in ("BQAA_BIGQUERY_API_BASE", "BQAA_HTTP_ENDPOINT"):
        env_ep = active_env.get(env_key, "").strip()
        if env_ep:
            return _normalize_api_base(env_ep)
    cfg_ep = getattr(cfg, "http_endpoint", None) if cfg is not None else None
    if isinstance(cfg_ep, str) and cfg_ep.strip():
        return _normalize_api_base(cfg_ep)
    return DEFAULT_API_BASE


class BigQueryRestClient:
    """BigQuery REST v2 client for ``tabledata.insertAll`` and ``tables.insert``."""

    def __init__(
        self,
        *,
        token_provider: TokenProvider | None = None,
        api_base: str | None = None,
        http_timeout_s: float = DEFAULT_HTTP_TIMEOUT_S,
        per_op_timeout_s: float | None = None,
        ssl_context: ssl.SSLContext | None = None,
        env: Mapping[str, str] | None = None,
        partition_expiration_days: int | None = None,
    ) -> None:
        self.api_base = resolve_api_base(api_base=api_base, env=env)
        self.http_timeout_s = max(0.05, float(http_timeout_s))
        self.per_op_timeout_s = per_op_timeout_s
        self.ssl_context = ssl_context
        self.partition_expiration_days = _validate_partition_expiration_days(
            partition_expiration_days
        )
        self.token_provider = token_provider or TokenProvider(
            env=env, http_timeout_s=self.http_timeout_s
        )

    @classmethod
    def from_config(
        cls,
        cfg: Any,
        *,
        api_base: str | None = None,
        env: Mapping[str, str] | None = None,
        token_provider: TokenProvider | None = None,
    ) -> BigQueryRestClient:
        timeout = float(getattr(cfg, "http_timeout_s", DEFAULT_HTTP_TIMEOUT_S))
        raw_cmd = getattr(cfg, "access_token_command", ())
        cmd_malformed = bool(getattr(cfg, "access_token_command_malformed", False))
        cmd: list[str] = []
        if raw_cmd is not None:
            if isinstance(raw_cmd, (list, tuple)):
                if raw_cmd:
                    if not all(isinstance(item, str) for item in raw_cmd) or not raw_cmd[0].strip():
                        cmd_malformed = True
                    else:
                        cmd = list(raw_cmd)
            elif not (isinstance(raw_cmd, str) and not raw_cmd.strip()):
                cmd_malformed = True
        provider = token_provider or TokenProvider(
            access_token_command=cmd,
            access_token_command_malformed=cmd_malformed,
            env=env,
            http_timeout_s=timeout,
        )
        return cls(
            token_provider=provider,
            api_base=resolve_api_base(cfg, api_base=api_base, env=env),
            http_timeout_s=timeout,
            env=env,
            partition_expiration_days=getattr(cfg, "partition_expiration_days", None),
        )

    def _authed_request(
        self,
        method: str,
        url: str,
        *,
        body: bytes | None = None,
        token: str,
    ) -> HttpResponse:
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
        }
        if body is not None:
            headers["Content-Type"] = "application/json; charset=utf-8"
        return http_request(
            method,
            url,
            headers=headers,
            body=body,
            timeout_s=self.http_timeout_s,
            per_op_timeout_s=self.per_op_timeout_s,
            ssl_context=self.ssl_context,
        )

    def _create_table(
        self,
        gcp_project: str,
        dataset: str,
        table: str,
        *,
        token: str,
        table_schema: Mapping[str, Any] | None = None,
        partition_expiration_days: Any = _UNSET,
    ) -> tuple[InsertOutcome, str]:
        """Attempt ``tables.insert``; returns ``(outcome, active_token)``."""
        eff_exp = (
            self.partition_expiration_days
            if partition_expiration_days is _UNSET
            else _validate_partition_expiration_days(partition_expiration_days)
        )
        url = tables_url(gcp_project, dataset, api_base=self.api_base)
        body = build_create_table_body(
            gcp_project,
            dataset,
            table,
            table_schema=table_schema,
            partition_expiration_days=eff_exp,
        )
        active_token = token
        for auth_attempt in range(2):
            try:
                resp = self._authed_request("POST", url, body=body, token=active_token)
            except TransportError as exc:
                return (
                    InsertOutcome(
                        kind="retry",
                        message=redact_diagnostic(str(exc), 1000),
                    ),
                    active_token,
                )
            if 200 <= resp.status < 300:
                return (
                    InsertOutcome(
                        kind="ok", status_code=resp.status, table_created=True
                    ),
                    active_token,
                )
            if resp.status == 409:
                return InsertOutcome(kind="ok", status_code=resp.status), active_token
            if resp.status == 401 and auth_attempt == 0:
                self.token_provider.invalidate()
                try:
                    active_token = self.token_provider.get_token(force_refresh=True)
                except TokenError as exc:
                    return (
                        InsertOutcome(
                            kind="retry",
                            message=redact_diagnostic(str(exc), 1000),
                            status_code=401,
                        ),
                        active_token,
                    )
                continue
            outcome = classify_insert_response(resp, row_count=0)
            if outcome.kind == "auth":
                outcome = InsertOutcome(
                    kind="retry", message=outcome.message, status_code=401
                )
            elif outcome.kind == "not_found":
                outcome = InsertOutcome(
                    kind="rejected",
                    message=outcome.message,
                    dataset_missing=outcome.dataset_missing,
                    status_code=404,
                )
            return outcome, active_token
        return (
            InsertOutcome(
                kind="retry", message="HTTP 401 during tables.insert", status_code=401
            ),
            active_token,
        )

    def ensure_table(
        self,
        gcp_project: str,
        dataset: str,
        table: str,
        *,
        table_schema: Mapping[str, Any] | None = None,
        partition_expiration_days: Any = _UNSET,
    ) -> InsertOutcome:
        """Create ``agent_events`` table if absent (treats HTTP 409 as ok)."""
        eff_exp = (
            self.partition_expiration_days
            if partition_expiration_days is _UNSET
            else _validate_partition_expiration_days(partition_expiration_days)
        )
        try:
            token = self.token_provider.get_token()
        except TokenError as exc:
            return InsertOutcome(kind="retry", message=redact_diagnostic(str(exc), 1000))
        outcome, _ = self._create_table(
            gcp_project,
            dataset,
            table,
            token=token,
            table_schema=table_schema,
            partition_expiration_days=eff_exp,
        )
        return outcome

    def insert_rows(
        self,
        gcp_project: str,
        dataset: str,
        table: str,
        rows: Sequence[Mapping[str, Any]],
        *,
        auto_create_table: bool = True,
        table_schema: Mapping[str, Any] | None = None,
        partition_expiration_days: Any = _UNSET,
    ) -> InsertOutcome:
        """Stream rows via ``tabledata.insertAll`` with 401 refresh and 404 auto-create.

        An explicit ``partition_expiration_days`` is validated up front (even for
        an empty batch) so a bad value fails fast instead of only when a table
        happens to be auto-created. The returned outcome has
        ``table_created=True`` when this call created the table.
        """
        if partition_expiration_days is not _UNSET:
            partition_expiration_days = _validate_partition_expiration_days(
                partition_expiration_days
            )
        if not rows:
            return InsertOutcome(kind="ok", status_code=200)
        try:
            token = self.token_provider.get_token()
        except TokenError as exc:
            return InsertOutcome(kind="retry", message=redact_diagnostic(str(exc), 1000))

        url = insert_all_url(gcp_project, dataset, table, api_base=self.api_base)
        body = build_insert_all_body(rows)

        refreshed_auth = False
        created_table = False
        table_created = False

        def _finish(result: InsertOutcome) -> InsertOutcome:
            if table_created and not result.table_created:
                return dataclasses.replace(result, table_created=True)
            return result

        while True:
            try:
                resp = self._authed_request("POST", url, body=body, token=token)
            except TransportError as exc:
                return _finish(
                    InsertOutcome(kind="retry", message=redact_diagnostic(str(exc), 1000))
                )

            outcome = classify_insert_response(resp, row_count=len(rows))

            if outcome.kind == "auth":
                if refreshed_auth:
                    return _finish(
                        InsertOutcome(
                            kind="retry", message=outcome.message, status_code=401
                        )
                    )
                refreshed_auth = True
                self.token_provider.invalidate()
                try:
                    token = self.token_provider.get_token(force_refresh=True)
                except TokenError as exc:
                    return _finish(
                        InsertOutcome(
                            kind="retry",
                            message=redact_diagnostic(str(exc), 1000),
                            status_code=401,
                        )
                    )
                continue

            if outcome.kind == "not_found":
                if outcome.dataset_missing or not auto_create_table:
                    return _finish(
                        InsertOutcome(
                            kind="rejected",
                            message=outcome.message,
                            dataset_missing=outcome.dataset_missing,
                            status_code=404,
                        )
                    )
                if created_table:
                    # Newly created tables can lag briefly in BigQuery streaming
                    # metadata; keep rows in spool for backoff retry.
                    return _finish(
                        InsertOutcome(
                            kind="retry",
                            message=outcome.message,
                            status_code=404,
                        )
                    )
                created_table = True
                create_outcome, token = self._create_table(
                    gcp_project,
                    dataset,
                    table,
                    token=token,
                    table_schema=table_schema,
                    partition_expiration_days=partition_expiration_days,
                )
                if create_outcome.kind == "ok":
                    table_created = bool(create_outcome.table_created)
                    continue
                return create_outcome

            return _finish(outcome)

    def check_access(
        self, gcp_project: str, dataset: str, table: str
    ) -> dict[str, Any]:
        """Read-only reachability check for ``bqaa_agy.py doctor --live``."""
        result: dict[str, Any] = {
            "token_ok": False,
            "dataset_exists": False,
            "table_exists": False,
            "error": None,
        }
        try:
            token = self.token_provider.get_token()
            result["token_ok"] = True
        except TokenError as exc:
            result["error"] = redact_diagnostic(str(exc), 500)
            return result

        try:
            ds_resp = self._authed_request(
                "GET",
                dataset_url(
                    gcp_project,
                    dataset,
                    api_base=self.api_base,
                    dataset_view="METADATA",
                ),
                token=token,
            )
            if 200 <= ds_resp.status < 300:
                result["dataset_exists"] = True
            else:
                result["error"] = format_api_error(ds_resp.status, ds_resp.text)
                return result

            tbl_resp = self._authed_request(
                "GET",
                table_url(gcp_project, dataset, table, api_base=self.api_base),
                token=token,
            )
            if 200 <= tbl_resp.status < 300:
                result["table_exists"] = True
            elif tbl_resp.status == 404:
                result["table_exists"] = False
            else:
                result["error"] = format_api_error(tbl_resp.status, tbl_resp.text)
        except TransportError as exc:
            result["error"] = redact_diagnostic(str(exc), 500)
        return result
