#!/usr/bin/env python3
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

"""BigQuery Standard SQL dry-run validator for ``plugins/antigravity/sql/``.

Validates every SQL asset shipped by the Antigravity BigQuery Agent Analytics
plugin (table DDL, canonical deduplication and rollup views, model pricing
table/view, sample queries, and value/ROI queries) in strict dependency order.

Modes:
  - ``--offline``: Zero Google Cloud calls. Discovers all canonical and extra
    ``*.sql`` files (failing closed if any canonical file is missing), splits
    statements with a GoogleSQL quote/comment-aware lexer, renders validated
    BigQuery identifiers, verifies zero unresolved placeholders remain, and
    checks all ``@param`` bindings.
  - ``--queries-only``: Reader-compatible live dry-run mode for existing
    datasets. Offline-validates all 9 SQL files, runs ``bq query --dry_run``
    ONLY on analytical ``SELECT``/``WITH`` queries (cross-checking BigQuery's
    returned ``statementType`` when present; requiring only
    ``roles/bigquery.jobUser`` + ``roles/bigquery.dataViewer`` on both
    ``raw_dataset`` and ``dataset``), and explicitly reports skipped
    DDL/view/pricing checks that require ``--bootstrap-ephemeral`` (or dataset
    editor IAM).
  - Default (live dry-run all): Runs ``bq query --use_legacy_sql=false --dry_run``
    across all statements (including DDL, views, and pricing) without executing
    mutations. Because BigQuery enforces IAM during DDL/view dry-runs, this mode
    requires ``bigquery.tables.create``, ``bigquery.tables.update``, and
    ``bigquery.tables.updateData`` (e.g. ``roles/bigquery.dataEditor``) on a
    sandbox dataset.
  - ``--bootstrap-ephemeral``: Creates temporary BigQuery dataset(s) labeled
    ``managed_by:bqaa_sql_dry_run`` and a per-run ``bqaa_run_id:<id>`` with a
    1-hour default expiration for tables/views (datasets themselves do not
    auto-expire), verifies every bootstrap statement targets only the generated
    temporary dataset(s), dry-runs and deploys DDL/views/pricing inside the
    temporary dataset(s), dry-runs all analytical queries against the real
    BigQuery schemas, reconciles uncertain or failed ``bq mk`` creates via
    ``bq show --dataset`` before deleting only self-owned datasets, and removes
    the temporary dataset(s) with signal-safe, bounded cleanup in ``finally``.

Zero external Python dependencies (standard library only; Python 3.9+).
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import dataclasses
import datetime
import json
import math
import os
import re
import secrets
import shutil
import signal
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

# Identifier validation matching plugins/antigravity/scripts/bigquery_rest.py.
_GCP_PROJECT_ID_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+:)?"
    r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\Z",
    re.ASCII,
)
_BQ_DATASET_ID_RE = re.compile(r"^[A-Za-z0-9_]{1,1024}\Z", re.ASCII)
_BQ_TABLE_ID_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_-]{0,1023}\Z", re.ASCII)
_BQ_LOCATION_RE = re.compile(
    r"^[A-Za-z][A-Za-z0-9-]{0,62}[A-Za-z0-9]\Z", re.ASCII
)
_TRACE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}\Z", re.ASCII)
_ISO_TS_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})[Tt](\d{2}:\d{2}:\d{2})(?:\.(\d{1,6}))?([Zz]|[+-]\d{2}:\d{2})\Z",
    re.ASCII,
)

_SQL_PLACEHOLDER_RE = re.compile(r"\{(PROJECT|RAW_DATASET|DATASET|TABLE)\}")
_UNRESOLVED_PLACEHOLDER_RE = re.compile(r"\{[A-Za-z_][A-Za-z0-9_]*\}")
# Exclude BigQuery `@@` system variables (e.g. @@project_id, @@dataset_id).
_QUERY_PARAM_RE = re.compile(r"(?<![A-Za-z0-9_@])@([A-Za-z_][A-Za-z0-9_]*)")
_BQ_ERROR_HINT_RE = re.compile(
    r"(?:bigquery error|error in |syntax error|access denied|not found|"
    r"invalid|permission denied|exceeded|failed)",
    re.IGNORECASE,
)
_DATASET_NOT_FOUND_RE = re.compile(r"not\s+found\s*:\s*dataset\b", re.IGNORECASE)

# Strictly supported DDL/view/pricing headers allowed to execute non-dry-run in
# --bootstrap-ephemeral mode (checked after stripping comments outside quotes).
_BOOTSTRAP_HEADER_RE = re.compile(
    r"^\s*(?:"
    r"CREATE\s+(?:OR\s+REPLACE\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"
    r"|ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?"
    r"|CREATE\s+(?:OR\s+REPLACE\s+)?VIEW\s+(?:IF\s+NOT\s+EXISTS\s+)?"
    r"|MERGE\s+(?:INTO\s+)?"
    r")",
    re.IGNORECASE | re.ASCII,
)
_FORBIDDEN_BOOTSTRAP_SQL_RE = re.compile(
    r"\bEXECUTE\s+IMMEDIATE\b",
    re.IGNORECASE | re.ASCII,
)
# Strictly read-only analytical query headers allowlisted in --queries-only mode
# (checked after stripping comments and quoted string literals).
_READONLY_QUERY_HEADER_RE = re.compile(
    r"^\s*(?:\(\s*)*(?:SELECT|WITH)\b",
    re.IGNORECASE | re.ASCII,
)

_MAX_SQL_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB per SQL template safety cap
_DEFAULT_TIMEOUT_S = 120.0
_DEFAULT_MAX_DURATION_S = 600.0  # 10 min budget leaving generous teardown headroom in 20 min CI jobs
_MAX_TEARDOWN_TIMEOUT_S = 60.0  # Bounded per-command cleanup timeout
_EPHEMERAL_TABLE_EXPIRATION_S = 3600
_DEFAULT_BOOTSTRAP_MAX_BYTES_BILLED = 10_485_760  # 10 MiB minimum BigQuery billing cap
_EPHEMERAL_MANAGED_BY = "bqaa_sql_dry_run"
_DEFAULT_TRACE_ID = "00000000000000000000000000000000"

# Canonical dependency ordering: (relative posix path under sql/, phase, uses_raw_as_dataset)
# When uses_raw_as_dataset is True, `{DATASET}` maps to `raw_dataset` (matching
# single-dataset setups and Recipe C Authorized Views where `agent_events` and
# `v_antigravity_events_dedup` live in the raw dataset).
CANONICAL_SQL_ORDER: tuple[tuple[str, str, bool], ...] = (
    ("agent_events_ddl.sql", "ddl", True),
    ("views/v_antigravity_events_dedup.sql", "view", True),
    ("views/v_antigravity_daily_usage_by_project.sql", "view", False),
    ("views/v_antigravity_daily_usage_by_model.sql", "view", False),
    ("views/v_antigravity_daily_usage_by_user.sql", "view", False),
    ("views/v_antigravity_tool_health.sql", "view", False),
    ("model_pricing.sql", "pricing", False),
    ("sample_queries.sql", "query", True),
    ("value_queries.sql", "query", False),
)

_BOOTSTRAP_PHASES: frozenset[str] = frozenset({"ddl", "view", "pricing"})
_CANONICAL_QUERY_FILES: frozenset[str] = frozenset(
    rel for rel, phase, _ in CANONICAL_SQL_ORDER if phase == "query"
)


class _ValidationInterrupted(BaseException):
    """Internal signal interruption raised outside teardown so cleanup still runs."""

    def __init__(self, signum: int) -> None:
        super().__init__(f"Interrupted by signal {signum}")
        self.signum = signum


@dataclasses.dataclass(frozen=True)
class SqlAsset:
    """A single SQL template file under ``plugins/antigravity/sql/``."""

    rel_path: str
    abs_path: Path
    phase: str
    uses_raw_as_dataset: bool


@dataclasses.dataclass(frozen=True)
class RenderedStatement:
    """One rendered SQL statement ready for offline or live dry-run checks."""

    rel_path: str
    statement_index: int
    phase: str
    sql: str
    parameters: tuple[str, ...]
    bootstrap_execute: bool
    target_dataset: str


@dataclasses.dataclass
class StatementResult:
    """Validation outcome for one SQL statement."""

    rel_path: str
    statement_index: int
    phase: str
    parameters: list[str]
    ok: bool
    bytes_processed: int | None = None
    statement_type: str | None = None
    dry_run_ok: bool = False
    bootstrapped: bool = False
    skipped: bool = False
    skip_reason: str | None = None
    error: str | None = None


def validate_project_id(value: str) -> str:
    """Validates a GCP project ID."""
    if not isinstance(value, str) or not value or len(value) > 128:
        raise ValueError(f"Invalid GCP project ID: {value!r}")
    if not _GCP_PROJECT_ID_RE.match(value):
        raise ValueError(
            f"Invalid GCP project ID {value!r}: must match BigQuery project rules"
        )
    return value


def validate_dataset_id(value: str, *, label: str = "dataset") -> str:
    """Validates a BigQuery dataset ID."""
    if not isinstance(value, str) or not value or not _BQ_DATASET_ID_RE.match(value):
        raise ValueError(
            f"Invalid BigQuery {label} ID {value!r}: expected letters, digits, and underscores"
        )
    return value


def validate_table_id(value: str) -> str:
    """Validates a BigQuery table ID."""
    if not isinstance(value, str) or not value or not _BQ_TABLE_ID_RE.match(value):
        raise ValueError(
            f"Invalid BigQuery table ID {value!r}: expected letters, digits, underscores, or hyphens"
        )
    return value


def validate_location(value: str) -> str:
    """Validates a BigQuery location/region identifier (e.g. ``US``, ``us-central1``)."""
    if (
        not isinstance(value, str)
        or not value
        or "--" in value
        or not _BQ_LOCATION_RE.match(value)
    ):
        raise ValueError(
            f"Invalid BigQuery location {value!r}: expected region/multi-region name such as US or us-central1"
        )
    return value


def _parse_utc_timestamp(value: str, *, label: str = "timestamp") -> datetime.datetime:
    """Parses an RFC3339 / ISO-8601 timestamp with timezone into UTC (Python 3.9+ safe)."""
    if not isinstance(value, str) or not value or any(c.isspace() for c in value):
        raise ValueError(f"Invalid {label} {value!r}: expected RFC3339 UTC timestamp")
    match = _ISO_TS_RE.match(value)
    if not match:
        raise ValueError(
            f"Invalid {label} {value!r}: expected ISO-8601 timestamp with timezone "
            f"(e.g. 2026-01-01T00:00:00Z)"
        )
    date_part, time_part, frac_part, tz_part = match.groups()
    # Python 3.9 datetime.fromisoformat only accepts 0, 3, or 6 fractional digits.
    frac_norm = f".{frac_part.ljust(6, '0')}" if frac_part else ""
    tz_norm = "+00:00" if tz_part in ("Z", "z") else tz_part
    try:
        parsed = datetime.datetime.fromisoformat(f"{date_part}T{time_part}{frac_norm}{tz_norm}")
    except ValueError as exc:
        raise ValueError(
            f"Invalid {label} {value!r}: calendar or time value out of range"
        ) from exc
    return parsed.astimezone(datetime.timezone.utc)


def validate_iso_timestamp(value: str, *, label: str = "timestamp") -> str:
    """Validates an RFC3339 / ISO-8601 timestamp, preserving fractional seconds."""
    utc_dt = _parse_utc_timestamp(value, label=label)
    if utc_dt.microsecond:
        return utc_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_trace_id(value: str) -> str:
    """Validates a ``@trace_id`` query parameter value."""
    if not isinstance(value, str) or not _TRACE_ID_RE.match(value):
        raise ValueError(
            f"Invalid trace_id {value!r}: expected 1-128 ASCII letters, digits, '_' or '-'"
        )
    return value


def default_sql_dir() -> Path:
    """Returns the default ``plugins/antigravity/sql`` directory."""
    return Path(__file__).resolve().parent.parent / "sql"


def discover_sql_files(sql_dir: Path) -> list[SqlAsset]:
    """Discovers every ``*.sql`` template under ``sql_dir`` in dependency order.

    Rejects symlinked SQL files/subdirectories and raises on directory traversal
    errors instead of silently skipping unreadable subdirectories.
    """
    resolved_dir = sql_dir.resolve()
    if sql_dir.is_symlink() or not resolved_dir.is_dir():
        raise ValueError(f"SQL directory does not exist or is a symlink: {sql_dir}")

    def _raise_walk_error(exc: OSError) -> None:
        raise exc

    discovered: dict[str, Path] = {}
    for dirpath, dirnames, filenames in os.walk(
        resolved_dir, followlinks=False, onerror=_raise_walk_error
    ):
        current = Path(dirpath)
        for dname in sorted(dirnames):
            candidate_dir = current / dname
            if candidate_dir.is_symlink():
                raise ValueError(f"Refusing symlinked directory under sql/: {candidate_dir}")
        for fname in sorted(filenames):
            if not fname.lower().endswith(".sql"):
                continue
            fpath = current / fname
            if fpath.is_symlink():
                raise ValueError(f"Refusing symlinked SQL file: {fpath}")
            rel_posix = fpath.relative_to(resolved_dir).as_posix()
            discovered[rel_posix] = fpath

    # Fail closed if any required canonical Antigravity SQL file is absent.
    missing_canonical = [
        rel for rel, _, _ in CANONICAL_SQL_ORDER if rel not in discovered
    ]
    if missing_canonical:
        raise ValueError(
            f"Missing required canonical SQL file(s) under {sql_dir}: {missing_canonical}"
        )

    ordered: list[SqlAsset] = []
    seen: set[str] = set()

    # 1. Canonical dependency-ordered assets.
    canonical_map = {rel: (phase, raw_flag) for rel, phase, raw_flag in CANONICAL_SQL_ORDER}
    # Insert canonical views first, then any extra views/*.sql before pricing/queries.
    for rel, phase, uses_raw in CANONICAL_SQL_ORDER:
        ordered.append(SqlAsset(rel, discovered[rel], phase, uses_raw))
        seen.add(rel)
        if rel == "views/v_antigravity_tool_health.sql":
            extra_views = sorted(
                p for p in discovered if p.startswith("views/") and p not in canonical_map
            )
            for extra in extra_views:
                ordered.append(SqlAsset(extra, discovered[extra], "view", False))
                seen.add(extra)

    # 2. Any additional SQL files discovered elsewhere under sql/.
    for extra in sorted(p for p in discovered if p not in seen):
        phase = "view" if extra.startswith("views/") else "query"
        ordered.append(SqlAsset(extra, discovered[extra], phase, False))
        seen.add(extra)

    if not ordered:
        raise ValueError(f"No .sql files found under {sql_dir}")
    return ordered


def _advance_line_comment(sql: str, i: int, n: int) -> tuple[int, bool]:
    """Advances past a ``--`` or ``#`` comment stopping at ``\\r``, ``\\n``, or ``\\r\\n``."""
    while i < n and sql[i] not in ("\n", "\r"):
        i += 1
    if i >= n:
        return i, False
    if sql[i] == "\r" and i + 1 < n and sql[i + 1] == "\n":
        return i + 2, True
    return i + 1, True


def _scan_sql_code_only(sql: str) -> str:
    """Returns SQL with comments and string/backtick literals replaced by placeholders."""
    out: list[str] = []
    n = len(sql)
    i = 0
    while i < n:
        ch = sql[i]
        # Line comments (-- ... or # ...); BigQuery ends line comments on \r, \n, or \r\n.
        if (ch == "-" and i + 1 < n and sql[i + 1] == "-") or ch == "#":
            i, _ = _advance_line_comment(sql, i + (2 if ch == "-" else 1), n)
            out.append(" ")
            continue
        # Block comments (/* ... */).
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            i = n if end == -1 else end + 2
            out.append(" ")
            continue
        # Triple-quoted strings ('''...''' or """...""").
        if ch in ("'", '"') and i + 2 < n and sql[i : i + 3] == ch * 3:
            delim = ch * 3
            i += 3
            while i < n:
                if sql[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if sql[i : i + 3] == delim:
                    i += 3
                    break
                i += 1
            out.append("''")
            continue
        # Single-quoted, double-quoted, or backtick-quoted spans.
        # BigQuery GoogleSQL uses backslash escapes (`\'`, `\"`), not SQL-92 doubled
        # quotes, and forbids raw CR/LF inside single-line quoted literals.
        if ch in ("'", '"', "`"):
            quote = ch
            i += 1
            while i < n:
                if sql[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if sql[i] in ("\n", "\r"):
                    break
                if sql[i] == quote:
                    i += 1
                    break
                i += 1
            out.append("''" if quote != "`" else "``")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_comments_and_quotes_keep_backticks(sql: str) -> str:
    """Strips comments and string literals while preserving backtick identifiers verbatim."""
    out: list[str] = []
    n = len(sql)
    i = 0
    while i < n:
        ch = sql[i]
        # Line comments (-- ... or # ...); BigQuery ends line comments on \r, \n, or \r\n.
        if (ch == "-" and i + 1 < n and sql[i + 1] == "-") or ch == "#":
            i, _ = _advance_line_comment(sql, i + (2 if ch == "-" else 1), n)
            out.append(" ")
            continue
        # Block comments (/* ... */).
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            i = n if end == -1 else end + 2
            out.append(" ")
            continue
        # Backtick identifiers: preserve verbatim without triggering comment/quote scanning.
        if ch == "`":
            out.append("`")
            i += 1
            while i < n:
                if sql[i] == "\\" and i + 1 < n:
                    out.append(sql[i : i + 2])
                    i += 2
                    continue
                if sql[i] in ("\n", "\r"):
                    break
                out.append(sql[i])
                if sql[i] == "`":
                    i += 1
                    break
                i += 1
            continue
        # Triple-quoted strings.
        if ch in ("'", '"') and i + 2 < n and sql[i : i + 3] == ch * 3:
            delim = ch * 3
            i += 3
            while i < n:
                if sql[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if sql[i : i + 3] == delim:
                    i += 3
                    break
                i += 1
            out.append("''")
            continue
        # Single-quoted or double-quoted strings (GoogleSQL backslash escapes; no raw CR/LF).
        if ch in ("'", '"'):
            quote = ch
            i += 1
            while i < n:
                if sql[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if sql[i] in ("\n", "\r"):
                    break
                if sql[i] == quote:
                    i += 1
                    break
                i += 1
            out.append("''")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def split_sql_statements(sql: str) -> list[str]:
    """Splits a BigQuery SQL file into non-empty statements (quote/comment-aware)."""
    statements: list[str] = []
    buf: list[str] = []
    n = len(sql)
    i = 0

    while i < n:
        ch = sql[i]
        # Line comment (-- ... or # ...); BigQuery ends line comments on \r, \n, or \r\n.
        if (ch == "-" and i + 1 < n and sql[i + 1] == "-") or ch == "#":
            i, had_eol = _advance_line_comment(sql, i + (2 if ch == "-" else 1), n)
            buf.append("\n" if had_eol else " ")
            continue
        # Block comment (/* ... */).
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            if end == -1:
                raise ValueError("Unterminated block comment (/* ... */) in SQL")
            i = end + 2
            buf.append(" ")
            continue
        # Triple-quoted string literal.
        if ch in ("'", '"') and i + 2 < n and sql[i : i + 3] == ch * 3:
            delim = ch * 3
            buf.append(delim)
            i += 3
            closed = False
            while i < n:
                if sql[i] == "\\" and i + 1 < n:
                    buf.append(sql[i : i + 2])
                    i += 2
                    continue
                if sql[i : i + 3] == delim:
                    buf.append(delim)
                    i += 3
                    closed = True
                    break
                buf.append(sql[i])
                i += 1
            if not closed:
                raise ValueError(f"Unterminated {delim} string literal in SQL")
            continue
        # Quoted string or backtick identifier (GoogleSQL backslash escapes; no raw CR/LF).
        if ch in ("'", '"', "`"):
            quote = ch
            buf.append(quote)
            i += 1
            closed = False
            while i < n:
                if sql[i] == "\\" and i + 1 < n:
                    buf.append(sql[i : i + 2])
                    i += 2
                    continue
                if sql[i] in ("\n", "\r"):
                    raise ValueError(
                        f"Unterminated {quote} literal before newline in SQL"
                    )
                buf.append(sql[i])
                if sql[i] == quote:
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                raise ValueError(f"Unterminated {quote} literal in SQL")
            continue
        # Statement terminator.
        if ch == ";":
            stmt = "".join(buf).strip()
            if stmt:
                statements.append(stmt)
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        statements.append(tail)
    return statements


def render_sql_statement(
    stmt: str,
    *,
    project: str,
    raw_dataset: str,
    dataset: str,
    table: str,
    uses_raw_as_dataset: bool,
    strict_all_placeholders: bool = False,
) -> str:
    """Renders ``{PROJECT}``, ``{RAW_DATASET}``, ``{DATASET}``, and ``{TABLE}``.

    Uses single-pass regex replacement so substituted values are never re-scanned,
    then verifies that no unresolved ``{PLACEHOLDER}`` remains in executable SQL
    or backtick-quoted identifiers. When ``strict_all_placeholders`` is True
    (used for ``views/*.sql`` to match ``bigquery_rest.render_canonical_views``),
    any ``{IDENT}`` anywhere in the rendered view SQL is rejected.
    """
    mapping = {
        "PROJECT": project,
        "RAW_DATASET": raw_dataset,
        "DATASET": raw_dataset if uses_raw_as_dataset else dataset,
        "TABLE": table,
    }
    rendered = _SQL_PLACEHOLDER_RE.sub(lambda m: mapping[m.group(1)], stmt)
    scan_target = rendered if strict_all_placeholders else _strip_comments_and_quotes_keep_backticks(rendered)
    leftover = sorted(set(_UNRESOLVED_PLACEHOLDER_RE.findall(scan_target)))
    if leftover:
        raise ValueError(f"Unresolved SQL placeholder(s) after rendering: {leftover}")
    return rendered


def _parse_leading_qualified_target(rest: str) -> tuple[str, str, str]:
    """Parses a 3-part BigQuery object identifier at the start of ``rest``.

    Supports `` `project.dataset.object` `` (including domain-scoped projects
    like `` `example.com:project.dataset.object` ``), component-quoted
    `` `project`.`dataset`.`object` ``, and unquoted ``project.dataset.object``.
    """
    s = rest.lstrip()
    if not s:
        raise ValueError("Missing target object identifier in bootstrap statement")

    parts: list[tuple[str, bool]] = []
    i = 0
    n = len(s)

    while True:
        if i >= n:
            break
        if s[i] == "`":
            end = s.find("`", i + 1)
            if end == -1:
                raise ValueError("Unterminated backtick identifier in bootstrap target")
            parts.append((s[i + 1 : end], True))
            i = end + 1
        else:
            start = i
            while i < n and not s[i].isspace() and s[i] not in (".", "(", ";", ",", "`"):
                i += 1
            if i == start:
                raise ValueError(f"Malformed target identifier near {s[i : i + 24]!r}")
            parts.append((s[start:i], False))
        # Allow optional whitespace around dot separator.
        j = i
        while j < n and s[j].isspace():
            j += 1
        if j < n and s[j] == ".":
            j += 1
            while j < n and s[j].isspace():
                j += 1
            i = j
            continue
        break

    # Ensure the parsed target is cleanly terminated by whitespace, `(`, `;`, or EOF.
    if i < n and not s[i].isspace() and s[i] not in ("(", ";"):
        raise ValueError(f"Unexpected trailing token after bootstrap target: {s[i : i + 24]!r}")

    if len(parts) == 1:
        raw_ident, was_quoted = parts[0]
        if not was_quoted:
            raise ValueError(
                f"Bootstrap target {raw_ident!r} must be fully qualified as project.dataset.object"
            )
        split_parts = raw_ident.rsplit(".", 2)
        if len(split_parts) != 3:
            raise ValueError(
                f"Bootstrap target `{raw_ident}` must be fully qualified as project.dataset.object"
            )
        target_project, target_dataset, target_object = split_parts
    elif len(parts) == 3:
        target_project, target_dataset, target_object = (
            parts[0][0],
            parts[1][0],
            parts[2][0],
        )
    elif len(parts) > 3:
        # Handle unquoted domain-scoped project (e.g. example.com:proj.ds.tbl).
        target_project = ".".join(p[0] for p in parts[:-2])
        target_dataset = parts[-2][0]
        target_object = parts[-1][0]
    else:
        joined = ".".join(p[0] for p in parts)
        raise ValueError(
            f"Bootstrap target {joined!r} must be fully qualified as project.dataset.object"
        )

    validate_project_id(target_project)
    validate_dataset_id(target_dataset, label="bootstrap target dataset")
    validate_table_id(target_object)
    return target_project, target_dataset, target_object


def validate_bootstrap_statement_target(
    stmt: str,
    *,
    expected_project: str,
    expected_dataset: str,
    rel_path: str = "<sql>",
    statement_index: int = 1,
) -> tuple[str, str, str]:
    """Ensures a non-dry-run bootstrap statement writes ONLY to the ephemeral dataset.

    Rejects multi-statement strings (stray ``;``), unsupported SQL operations
    (e.g. DROP, DELETE, EXECUTE IMMEDIATE), and any hardcoded or mismatched
    project/dataset target so ``--bootstrap-ephemeral`` can never mutate a
    persistent dataset.
    """
    split_stmts = split_sql_statements(stmt)
    if len(split_stmts) != 1:
        raise ValueError(
            f"Refusing bootstrap execution of {rel_path}#{statement_index}: "
            f"expected exactly 1 statement, got {len(split_stmts)}"
        )
    code_only = _scan_sql_code_only(split_stmts[0])
    if ";" in code_only.rstrip().rstrip(";"):
        raise ValueError(
            f"Refusing bootstrap execution of {rel_path}#{statement_index}: "
            f"multiple statements separated by ';' are not allowed in a single bootstrap statement"
        )
    if _FORBIDDEN_BOOTSTRAP_SQL_RE.search(code_only):
        raise ValueError(
            f"Refusing bootstrap execution of {rel_path}#{statement_index}: "
            f"dynamic SQL (EXECUTE IMMEDIATE) is not allowed in ephemeral bootstrap mode"
        )
    cleaned = _strip_comments_and_quotes_keep_backticks(stmt)
    header_match = _BOOTSTRAP_HEADER_RE.match(cleaned)
    if not header_match:
        snippet = " ".join(cleaned.split())[:60]
        raise ValueError(
            f"Refusing bootstrap execution of {rel_path}#{statement_index}: "
            f"unsupported bootstrap statement {snippet!r} "
            f"(only CREATE/ALTER TABLE, CREATE VIEW, and MERGE into ephemeral datasets are allowed)"
        )
    rest = cleaned[header_match.end() :]
    target_project, target_dataset, target_object = _parse_leading_qualified_target(rest)
    if target_project != expected_project or target_dataset != expected_dataset:
        raise ValueError(
            f"Refusing bootstrap execution of {rel_path}#{statement_index}: "
            f"target `{target_project}.{target_dataset}.{target_object}` does not match "
            f"ephemeral destination `{expected_project}.{expected_dataset}.*`"
        )
    return target_project, target_dataset, target_object


def detect_query_parameters(stmt: str) -> tuple[str, ...]:
    """Returns sorted unique ``@param`` names referenced in executable SQL."""
    code_only = _scan_sql_code_only(stmt)
    return tuple(sorted(set(_QUERY_PARAM_RE.findall(code_only))))


def build_parameter_flags(
    param_names: Sequence[str],
    *,
    start_ts: str,
    end_ts: str,
    trace_id: str,
) -> list[str]:
    """Builds ``--parameter=name:TYPE:value`` flags for ``bq query``."""
    known: dict[str, str] = {
        "start": f"start:TIMESTAMP:{start_ts}",
        "end": f"end:TIMESTAMP:{end_ts}",
        "trace_id": f"trace_id:STRING:{trace_id}",
    }
    flags: list[str] = []
    unknown = [p for p in param_names if p not in known]
    if unknown:
        raise ValueError(
            f"Unsupported BigQuery query parameter(s) {unknown!r}; "
            f"supported parameters are {sorted(known)}"
        )
    for name in param_names:
        flags.append(f"--parameter={known[name]}")
    return flags


def load_and_render_plan(
    sql_dir: Path,
    *,
    project: str,
    raw_dataset: str,
    dataset: str,
    table: str,
    start_ts: str,
    end_ts: str,
    trace_id: str,
    bootstrap_ephemeral: bool = False,
) -> tuple[list[SqlAsset], list[RenderedStatement]]:
    """Discovers, splits, renders, and parameter-/target-checks all Antigravity SQL."""
    assets = discover_sql_files(sql_dir)
    plan: list[RenderedStatement] = []
    for asset in assets:
        raw_bytes = asset.abs_path.read_bytes()
        if len(raw_bytes) > _MAX_SQL_FILE_BYTES:
            raise ValueError(
                f"SQL file {asset.rel_path} exceeds {_MAX_SQL_FILE_BYTES} bytes"
            )
        # Strip leading UTF-8 BOM to match bigquery_rest.render_canonical_views.
        text = raw_bytes.decode("utf-8-sig")
        if asset.phase == "view":
            # Check view placeholders across the entire raw template file BEFORE
            # split_sql_statements strips comments (including leading preamble
            # and trailing comments — intentionally stricter than
            # bigquery_rest.render_canonical_views, which discards comments
            # outside OPTIONS(description=...) and the AS <query> body).
            try:
                render_sql_statement(
                    text,
                    project=project,
                    raw_dataset=raw_dataset,
                    dataset=dataset,
                    table=table,
                    uses_raw_as_dataset=asset.uses_raw_as_dataset,
                    strict_all_placeholders=True,
                )
            except ValueError as exc:
                raise ValueError(f"{asset.rel_path}: {exc}") from exc
        stmts = split_sql_statements(text)
        if not stmts:
            raise ValueError(f"SQL file {asset.rel_path} contains no statements")
        assigned_dataset = raw_dataset if asset.uses_raw_as_dataset else dataset
        will_bootstrap = bootstrap_ephemeral and asset.phase in _BOOTSTRAP_PHASES
        for idx, stmt in enumerate(stmts, start=1):
            try:
                rendered = render_sql_statement(
                    stmt,
                    project=project,
                    raw_dataset=raw_dataset,
                    dataset=dataset,
                    table=table,
                    uses_raw_as_dataset=asset.uses_raw_as_dataset,
                    strict_all_placeholders=(asset.phase == "view"),
                )
            except ValueError as exc:
                raise ValueError(f"{asset.rel_path}#{idx}: {exc}") from exc
            if will_bootstrap:
                validate_bootstrap_statement_target(
                    rendered,
                    expected_project=project,
                    expected_dataset=assigned_dataset,
                    rel_path=asset.rel_path,
                    statement_index=idx,
                )
            params = detect_query_parameters(rendered)
            # Validate parameter bindings upfront even in --offline mode.
            build_parameter_flags(
                params, start_ts=start_ts, end_ts=end_ts, trace_id=trace_id
            )
            plan.append(
                RenderedStatement(
                    rel_path=asset.rel_path,
                    statement_index=idx,
                    phase=asset.phase,
                    sql=rendered,
                    parameters=params,
                    bootstrap_execute=will_bootstrap,
                    target_dataset=assigned_dataset,
                )
            )
    return assets, plan


def generate_ephemeral_dataset_names(
    *, split_datasets: bool, prefix: str = "bqaa_sql_dry_run"
) -> tuple[str, str]:
    """Generates unique ephemeral dataset name(s) safe for BigQuery."""
    validate_dataset_id(prefix, label="ephemeral prefix")
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d_%H%M%S")
    suffix = secrets.token_hex(4)
    base = f"{prefix}_{stamp}_{suffix}"
    if split_datasets:
        raw_ds = f"{base}_raw"
        reporting_ds = f"{base}_reporting"
        validate_dataset_id(raw_ds, label="ephemeral raw dataset")
        validate_dataset_id(reporting_ds, label="ephemeral reporting dataset")
        return raw_ds, reporting_ds
    validate_dataset_id(base, label="ephemeral dataset")
    return base, base


def _default_window_bounds() -> tuple[str, str]:
    """Returns UTC day-aligned ``[start, end)`` covering the last 28 UTC days."""
    today_utc = datetime.datetime.now(datetime.timezone.utc).replace(
        hour=0, minute=0, second=0, microsecond=0
    )
    end_utc = today_utc + datetime.timedelta(days=1)
    start_utc = today_utc - datetime.timedelta(days=27)
    return (
        start_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        end_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
    )


def build_bq_query_cmd(
    *,
    bq_bin: str,
    project: str,
    location: str | None,
    dry_run: bool,
    param_flags: Sequence[str],
    maximum_bytes_billed: int | None = None,
) -> list[str]:
    """Constructs the ``bq query`` argument vector (never uses shell=True)."""
    cmd = [bq_bin, f"--project_id={project}"]
    if location:
        cmd.append(f"--location={location}")
    cmd.extend([
        "--headless",
        "--quiet",
        "--synchronous_mode=true",
        "--format=json",
        "query",
    ])
    cmd.extend(["--use_legacy_sql=false", "--nouse_cache"])
    if dry_run:
        cmd.append("--dry_run")
    elif maximum_bytes_billed is not None and maximum_bytes_billed > 0:
        cmd.append(f"--maximum_bytes_billed={maximum_bytes_billed}")
    cmd.extend(param_flags)
    return cmd


def build_bq_mk_dataset_cmd(
    *,
    bq_bin: str,
    project: str,
    dataset: str,
    location: str | None,
    run_id: str | None = None,
) -> list[str]:
    """Constructs ``bq mk --dataset`` for ephemeral CI datasets."""
    cmd = [bq_bin, f"--project_id={project}"]
    if location:
        cmd.append(f"--location={location}")
    cmd.extend([
        "--headless",
        "--quiet",
        "mk",
        "--dataset",
        f"--default_table_expiration={_EPHEMERAL_TABLE_EXPIRATION_S}",
        f"--label=managed_by:{_EPHEMERAL_MANAGED_BY}",
    ])
    if run_id:
        cmd.append(f"--label=bqaa_run_id:{run_id}")
    cmd.extend([
        "--description=Ephemeral CI dataset for Antigravity SQL dry-run validation",
        f"{project}:{dataset}",
    ])
    return cmd


def build_bq_show_dataset_cmd(
    *, bq_bin: str, project: str, dataset: str
) -> list[str]:
    """Constructs ``bq show --dataset`` to reconcile uncertain ephemeral creates."""
    return [
        bq_bin,
        f"--project_id={project}",
        "--headless",
        "--quiet",
        "--format=json",
        "show",
        "--dataset",
        f"{project}:{dataset}",
    ]


def build_bq_rm_dataset_cmd(
    *, bq_bin: str, project: str, dataset: str
) -> list[str]:
    """Constructs ``bq rm --recursive --force --dataset`` for ephemeral cleanup."""
    return [
        bq_bin,
        f"--project_id={project}",
        "--headless",
        "--quiet",
        "rm",
        "--recursive",
        "--force",
        "--dataset",
        f"{project}:{dataset}",
    ]


def _parse_dataset_labels(stdout: str) -> dict[str, str] | None:
    """Parses ``labels`` from ``bq --format=json show --dataset`` output."""
    text = stdout.strip()
    if not text:
        return None
    try:
        payload = json.loads(text)
    except ValueError:
        return None
    if not isinstance(payload, dict):
        return None
    raw_labels = payload.get("labels")
    if raw_labels is None:
        return {}
    if not isinstance(raw_labels, dict):
        return None
    return {str(k): str(v) for k, v in raw_labels.items()}


def _is_not_found_error(proc: subprocess.CompletedProcess[str]) -> bool:
    """Returns True when ``bq show`` indicates the BigQuery dataset does not exist."""
    combined = f"{proc.stdout or ''}\n{proc.stderr or ''}"
    return _DATASET_NOT_FOUND_RE.search(combined) is not None


def _parse_bq_dry_run_output(stdout: str) -> tuple[int | None, str | None]:
    """Extracts ``totalBytesProcessed`` and ``statementType`` from ``bq --format=json``."""
    text = stdout.strip()
    if not text:
        return None, None
    try:
        payload = json.loads(text)
    except ValueError:
        return None, None
    if not isinstance(payload, dict):
        return None, None
    stats = payload.get("statistics")
    if not isinstance(stats, dict):
        return None, None
    raw_bytes = stats.get("totalBytesProcessed")
    if raw_bytes is None:
        q_stats = stats.get("query")
        if isinstance(q_stats, dict):
            raw_bytes = q_stats.get("totalBytesProcessed")
    bytes_val: int | None = None
    if raw_bytes is not None:
        try:
            bytes_val = int(str(raw_bytes))
        except ValueError:
            bytes_val = None
    stmt_type: str | None = None
    q_stats = stats.get("query")
    if isinstance(q_stats, dict) and isinstance(q_stats.get("statementType"), str):
        stmt_type = q_stats["statementType"]
    return bytes_val, stmt_type


def _compact_error(proc: subprocess.CompletedProcess[str]) -> str:
    """Produces a bounded error diagnostic preserving both stdout and stderr.

    BigQuery CLI frequently prints ``BigQuery error in query operation: ...`` on
    ``stdout`` while emitting Python/Cloud SDK warnings on ``stderr``. Prioritize
    lines matching BigQuery error markers while preserving context from both streams.
    """
    stdout_lines = [line.strip() for line in (proc.stdout or "").splitlines() if line.strip()]
    stderr_lines = [line.strip() for line in (proc.stderr or "").splitlines() if line.strip()]
    if not stdout_lines and not stderr_lines:
        return f"bq exited with code {proc.returncode}"
    prioritized: list[str] = []
    secondary: list[str] = []
    seen: set[str] = set()
    for line in (*stdout_lines, *stderr_lines):
        if line in seen:
            continue
        seen.add(line)
        if _BQ_ERROR_HINT_RE.search(line):
            prioritized.append(line)
        else:
            secondary.append(line)
    ordered = prioritized + secondary
    msg = " | ".join(ordered[:6])
    return msg[:600]


def _default_runner(
    cmd: Sequence[str],
    *,
    input_text: str | None = None,
    timeout: float = _DEFAULT_TIMEOUT_S,
) -> subprocess.CompletedProcess[str]:
    kwargs: dict[str, Any] = {
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "capture_output": True,
        "timeout": timeout,
        "check": False,
    }
    if input_text is not None:
        kwargs["input"] = input_text
    else:
        kwargs["stdin"] = subprocess.DEVNULL
    return subprocess.run(list(cmd), **kwargs)


def run_validation(
    *,
    sql_dir: Path,
    project: str,
    raw_dataset: str,
    dataset: str,
    table: str,
    location: str | None,
    start_ts: str,
    end_ts: str,
    trace_id: str,
    offline: bool,
    bootstrap_ephemeral: bool,
    split_datasets: bool,
    queries_only: bool = False,
    bq_bin: str | None = None,
    timeout_s: float = _DEFAULT_TIMEOUT_S,
    max_duration_s: float = _DEFAULT_MAX_DURATION_S,
    bootstrap_max_bytes_billed: int = _DEFAULT_BOOTSTRAP_MAX_BYTES_BILLED,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> dict[str, Any]:
    """Executes offline or live ``bq query --dry_run`` validation across all SQL."""
    # Late-bind default runner so callers/tests patching `_default_runner` take effect.
    active_runner = _default_runner if runner is None else runner

    if offline and bootstrap_ephemeral:
        raise ValueError("offline and bootstrap_ephemeral cannot be combined")
    if offline and queries_only:
        raise ValueError("offline and queries_only cannot be combined")
    if queries_only and bootstrap_ephemeral:
        raise ValueError("queries_only and bootstrap_ephemeral cannot be combined")
    if split_datasets and not bootstrap_ephemeral:
        raise ValueError("split_datasets requires bootstrap_ephemeral")
    validate_project_id(project)
    validate_table_id(table)
    if location is not None:
        validate_location(location)
    start_dt = _parse_utc_timestamp(start_ts, label="start")
    end_dt = _parse_utc_timestamp(end_ts, label="end")
    if start_dt >= end_dt:
        raise ValueError(
            f"Invalid time window: --start ({start_ts}) must be earlier than --end ({end_ts})"
        )
    start_ts = validate_iso_timestamp(start_ts, label="start")
    end_ts = validate_iso_timestamp(end_ts, label="end")
    validate_trace_id(trace_id)
    if not math.isfinite(timeout_s) or timeout_s <= 0:
        raise ValueError(f"Invalid timeout_s: {timeout_s!r}")
    if not math.isfinite(max_duration_s) or max_duration_s <= 0:
        raise ValueError(f"Invalid max_duration_s: {max_duration_s!r}")
    if bootstrap_max_bytes_billed < 0:
        raise ValueError(
            f"Invalid bootstrap_max_bytes_billed: {bootstrap_max_bytes_billed!r}"
        )

    ephemeral_targets: list[str] = []
    run_id: str | None = None
    if bootstrap_ephemeral:
        run_id = secrets.token_hex(6)
        raw_dataset, dataset = generate_ephemeral_dataset_names(
            split_datasets=split_datasets
        )
        ephemeral_targets = (
            [raw_dataset] if raw_dataset == dataset else [raw_dataset, dataset]
        )
    else:
        validate_dataset_id(raw_dataset, label="raw_dataset")
        validate_dataset_id(dataset, label="dataset")

    assets, plan = load_and_render_plan(
        sql_dir,
        project=project,
        raw_dataset=raw_dataset,
        dataset=dataset,
        table=table,
        start_ts=start_ts,
        end_ts=end_ts,
        trace_id=trace_id,
        bootstrap_ephemeral=bootstrap_ephemeral,
    )

    if offline:
        results = [
            StatementResult(
                rel_path=item.rel_path,
                statement_index=item.statement_index,
                phase=item.phase,
                parameters=list(item.parameters),
                ok=True,
            )
            for item in plan
        ]
        return {
            "ok": True,
            "mode": "offline",
            "project": project,
            "raw_dataset": raw_dataset,
            "dataset": dataset,
            "table": table,
            "location": location,
            "start": start_ts,
            "end": end_ts,
            "files_checked": len(assets),
            "statements_total": len(plan),
            "statements_checked": len(results),
            "statements_passed": len(results),
            "statements_failed": 0,
            "statements_skipped": 0,
            "total_bytes_processed": None,
            "bytes_processed_unknown_count": 0,
            "ephemeral_datasets_created": [],
            "ephemeral_datasets_deleted": [],
            "teardown_errors": [],
            "results": [dataclasses.asdict(r) for r in results],
        }

    resolved_bq = bq_bin or shutil.which("bq")
    if not resolved_bq:
        raise RuntimeError(
            "BigQuery CLI 'bq' not found on PATH. Install Google Cloud SDK or pass --bq-bin."
        )

    created_ephemeral: list[str] = []
    uncertain_ephemeral: list[str] = []
    deleted_ephemeral: list[str] = []
    teardown_errors: list[str] = []
    results: list[StatementResult] = []
    bootstrap_error: str | None = None
    budget_error: str | None = None
    interrupted_signal: int | None = None
    deferred_signal: int | None = None
    cleanup_in_progress = False
    deadline = time.monotonic() + max_duration_s

    def _handle_signal(signum: int, _frame: Any) -> None:
        nonlocal interrupted_signal, deferred_signal
        if cleanup_in_progress:
            if deferred_signal is None:
                deferred_signal = signum
            return
        if interrupted_signal is None:
            interrupted_signal = signum
        raise _ValidationInterrupted(signum)

    def _record_interruption(exc: BaseException) -> int:
        nonlocal interrupted_signal
        if isinstance(exc, _ValidationInterrupted):
            sig_num = exc.signum
        elif isinstance(exc, KeyboardInterrupt):
            sig_num = int(getattr(signal, "SIGINT", 2))
        elif isinstance(exc, SystemExit) and isinstance(exc.code, int) and exc.code > 128:
            sig_num = exc.code - 128
        else:
            sig_num = int(getattr(signal, "SIGTERM", 15))
        if interrupted_signal is None:
            interrupted_signal = sig_num
        return sig_num

    prev_handlers: list[tuple[int, Any]] = []
    # Outer try/finally unconditionally restores signal handlers even if cleanup raises.
    try:
        try:
            if bootstrap_ephemeral and threading.current_thread() is threading.main_thread():
                for sig_name in ("SIGTERM", "SIGINT"):
                    sig = getattr(signal, sig_name, None)
                    if sig is None:
                        continue
                    try:
                        prev = signal.signal(sig, _handle_signal)
                        prev_handlers.append((sig, prev))
                    except (OSError, ValueError):
                        pass

            if bootstrap_ephemeral:
                for ds in ephemeral_targets:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        budget_error = (
                            f"Wall-clock budget ({max_duration_s:.0f}s) exhausted before creating {ds}"
                        )
                        break
                    mk_cmd = build_bq_mk_dataset_cmd(
                        bq_bin=resolved_bq,
                        project=project,
                        dataset=ds,
                        location=location,
                        run_id=run_id,
                    )
                    try:
                        proc = active_runner(
                            mk_cmd, input_text=None, timeout=min(timeout_s, remaining)
                        )
                    except subprocess.TimeoutExpired as exc:
                        # Creation may have succeeded server-side; reconcile by run_id label.
                        uncertain_ephemeral.append(ds)
                        bootstrap_error = f"Timed out creating ephemeral dataset {ds}: {exc}"
                        break
                    except OSError as exc:
                        bootstrap_error = f"Failed to execute bq mk for ephemeral dataset {ds}: {exc}"
                        break
                    except (_ValidationInterrupted, KeyboardInterrupt, SystemExit) as exc:
                        uncertain_ephemeral.append(ds)
                        sig_num = _record_interruption(exc)
                        bootstrap_error = (
                            f"Interrupted by signal {sig_num} while creating ephemeral dataset {ds}"
                        )
                        break
                    if proc.returncode != 0:
                        # Nonzero `bq mk` may still have created the dataset server-side
                        # (for example a dropped response followed by an internal CLI retry
                        # hitting 409 Already Exists). Reconcile via read-only `bq show`
                        # and delete ONLY if both managed_by and bqaa_run_id match this run.
                        uncertain_ephemeral.append(ds)
                        bootstrap_error = (
                            f"Failed to create ephemeral dataset {ds}: {_compact_error(proc)}"
                        )
                        break
                    created_ephemeral.append(ds)

            if bootstrap_error is None and budget_error is None:
                for item in plan:
                    if queries_only:
                        stripped_sql = _strip_comments_and_quotes_keep_backticks(item.sql)
                        is_readonly_query = (
                            item.phase not in _BOOTSTRAP_PHASES
                            and _READONLY_QUERY_HEADER_RE.match(stripped_sql) is not None
                        )
                        if not is_readonly_query:
                            if item.rel_path in _CANONICAL_QUERY_FILES:
                                results.append(
                                    StatementResult(
                                        rel_path=item.rel_path,
                                        statement_index=item.statement_index,
                                        phase=item.phase,
                                        parameters=list(item.parameters),
                                        ok=False,
                                        error=(
                                            f"Refusing non-SELECT/WITH statement in canonical "
                                            f"query file {item.rel_path}#{item.statement_index} "
                                            f"in --queries-only mode"
                                        ),
                                    )
                                )
                                continue
                            is_bootstrap_stmt = (
                                item.phase in _BOOTSTRAP_PHASES
                                or _BOOTSTRAP_HEADER_RE.match(stripped_sql) is not None
                            )
                            skip_reason = (
                                "Requires --bootstrap-ephemeral (or dataset editor IAM) "
                                "for DDL/view/pricing dry-run"
                                if is_bootstrap_stmt
                                else (
                                    "Skipped non-SELECT/WITH statement in --queries-only mode "
                                    "(reader mode allowlists SELECT/WITH queries only)"
                                )
                            )
                            results.append(
                                StatementResult(
                                    rel_path=item.rel_path,
                                    statement_index=item.statement_index,
                                    phase=item.phase,
                                    parameters=list(item.parameters),
                                    ok=True,
                                    skipped=True,
                                    skip_reason=skip_reason,
                                )
                            )
                            continue
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        budget_error = (
                            f"Wall-clock budget ({max_duration_s:.0f}s) exhausted before "
                            f"{item.rel_path}#{item.statement_index}; stopping to preserve teardown margin"
                        )
                        break
                    cmd_timeout = min(timeout_s, remaining)
                    param_flags = build_parameter_flags(
                        item.parameters,
                        start_ts=start_ts,
                        end_ts=end_ts,
                        trace_id=trace_id,
                    )
                    dry_cmd = build_bq_query_cmd(
                        bq_bin=resolved_bq,
                        project=project,
                        location=location,
                        dry_run=True,
                        param_flags=param_flags,
                    )
                    try:
                        dry_proc = active_runner(
                            dry_cmd, input_text=item.sql, timeout=cmd_timeout
                        )
                    except subprocess.TimeoutExpired as exc:
                        results.append(
                            StatementResult(
                                rel_path=item.rel_path,
                                statement_index=item.statement_index,
                                phase=item.phase,
                                parameters=list(item.parameters),
                                ok=False,
                                error=f"Dry-run timed out after {cmd_timeout:.1f}s: {exc}",
                            )
                        )
                        if bootstrap_ephemeral:
                            # Stop on first timeout in ephemeral mode to preserve CI teardown margin.
                            break
                        continue
                    except OSError as exc:
                        results.append(
                            StatementResult(
                                rel_path=item.rel_path,
                                statement_index=item.statement_index,
                                phase=item.phase,
                                parameters=list(item.parameters),
                                ok=False,
                                error=f"Failed to execute bq dry-run: {exc}",
                            )
                        )
                        break

                    if dry_proc.returncode != 0:
                        results.append(
                            StatementResult(
                                rel_path=item.rel_path,
                                statement_index=item.statement_index,
                                phase=item.phase,
                                parameters=list(item.parameters),
                                ok=False,
                                error=_compact_error(dry_proc),
                            )
                        )
                        if item.bootstrap_execute:
                            # Downstream views/queries depend on this schema object.
                            break
                        continue

                    bytes_val, stmt_type = _parse_bq_dry_run_output(dry_proc.stdout)
                    bootstrapped = False

                    if queries_only and stmt_type is not None and stmt_type.upper() != "SELECT":
                        results.append(
                            StatementResult(
                                rel_path=item.rel_path,
                                statement_index=item.statement_index,
                                phase=item.phase,
                                parameters=list(item.parameters),
                                ok=False,
                                bytes_processed=bytes_val,
                                statement_type=stmt_type,
                                dry_run_ok=True,
                                error=(
                                    f"Unexpected non-SELECT statementType {stmt_type!r} "
                                    f"returned in --queries-only mode"
                                ),
                            )
                        )
                        continue

                    if item.bootstrap_execute:
                        # Defense in depth: re-verify ephemeral destination immediately before execution.
                        validate_bootstrap_statement_target(
                            item.sql,
                            expected_project=project,
                            expected_dataset=item.target_dataset,
                            rel_path=item.rel_path,
                            statement_index=item.statement_index,
                        )
                        exec_remaining = deadline - time.monotonic()
                        if exec_remaining <= 0:
                            budget_error = (
                                f"Wall-clock budget ({max_duration_s:.0f}s) exhausted before "
                                f"bootstrapping {item.rel_path}#{item.statement_index}"
                            )
                            results.append(
                                StatementResult(
                                    rel_path=item.rel_path,
                                    statement_index=item.statement_index,
                                    phase=item.phase,
                                    parameters=list(item.parameters),
                                    ok=False,
                                    bytes_processed=bytes_val,
                                    statement_type=stmt_type,
                                    dry_run_ok=True,
                                    error=budget_error,
                                )
                            )
                            break
                        exec_timeout = min(timeout_s, exec_remaining)
                        exec_cmd = build_bq_query_cmd(
                            bq_bin=resolved_bq,
                            project=project,
                            location=location,
                            dry_run=False,
                            param_flags=param_flags,
                            maximum_bytes_billed=bootstrap_max_bytes_billed,
                        )
                        try:
                            exec_proc = active_runner(
                                exec_cmd, input_text=item.sql, timeout=exec_timeout
                            )
                        except subprocess.TimeoutExpired as exc:
                            results.append(
                                StatementResult(
                                    rel_path=item.rel_path,
                                    statement_index=item.statement_index,
                                    phase=item.phase,
                                    parameters=list(item.parameters),
                                    ok=False,
                                    bytes_processed=bytes_val,
                                    statement_type=stmt_type,
                                    dry_run_ok=True,
                                    error=f"Bootstrap execution timed out after {exec_timeout:.1f}s: {exc}",
                                )
                            )
                            break
                        except OSError as exc:
                            results.append(
                                StatementResult(
                                    rel_path=item.rel_path,
                                    statement_index=item.statement_index,
                                    phase=item.phase,
                                    parameters=list(item.parameters),
                                    ok=False,
                                    bytes_processed=bytes_val,
                                    statement_type=stmt_type,
                                    dry_run_ok=True,
                                    error=f"Failed to execute bq bootstrap statement: {exc}",
                                )
                            )
                            break
                        except (_ValidationInterrupted, KeyboardInterrupt, SystemExit) as exc:
                            sig_num = _record_interruption(exc)
                            results.append(
                                StatementResult(
                                    rel_path=item.rel_path,
                                    statement_index=item.statement_index,
                                    phase=item.phase,
                                    parameters=list(item.parameters),
                                    ok=False,
                                    bytes_processed=bytes_val,
                                    statement_type=stmt_type,
                                    dry_run_ok=True,
                                    error=f"Interrupted by signal {sig_num} during bootstrap execution",
                                )
                            )
                            raise
                        if exec_proc.returncode != 0:
                            results.append(
                                StatementResult(
                                    rel_path=item.rel_path,
                                    statement_index=item.statement_index,
                                    phase=item.phase,
                                    parameters=list(item.parameters),
                                    ok=False,
                                    bytes_processed=bytes_val,
                                    statement_type=stmt_type,
                                    dry_run_ok=True,
                                    error=f"Bootstrap execution failed: {_compact_error(exec_proc)}",
                                )
                            )
                            break
                        bootstrapped = True

                    results.append(
                        StatementResult(
                            rel_path=item.rel_path,
                            statement_index=item.statement_index,
                            phase=item.phase,
                            parameters=list(item.parameters),
                            ok=True,
                            bytes_processed=bytes_val,
                            statement_type=stmt_type,
                            dry_run_ok=True,
                            bootstrapped=bootstrapped,
                        )
                    )
        except (_ValidationInterrupted, KeyboardInterrupt, SystemExit) as exc:
            _record_interruption(exc)
        finally:
            # Defer repeat SIGTERM/SIGINT while running bounded cleanup so split-dataset
            # deletion finishes deleting both datasets before exiting.
            cleanup_in_progress = True
            teardown_timeout = min(timeout_s, _MAX_TEARDOWN_TIMEOUT_S)

            reconciled_to_delete: list[str] = []
            for ds in reversed(uncertain_ephemeral):
                show_cmd = build_bq_show_dataset_cmd(
                    bq_bin=resolved_bq, project=project, dataset=ds
                )
                try:
                    show_proc = active_runner(
                        show_cmd, input_text=None, timeout=teardown_timeout
                    )
                except Exception as exc:  # noqa: BLE001
                    teardown_errors.append(f"{ds} (reconcile show failed): {exc}")
                    continue
                if show_proc.returncode != 0:
                    if _is_not_found_error(show_proc):
                        continue
                    teardown_errors.append(
                        f"{ds} (reconcile show failed): {_compact_error(show_proc)}"
                    )
                    continue
                labels = _parse_dataset_labels(show_proc.stdout)
                if (
                    labels is not None
                    and labels.get("managed_by") == _EPHEMERAL_MANAGED_BY
                    and run_id is not None
                    and labels.get("bqaa_run_id") == run_id
                ):
                    reconciled_to_delete.append(ds)
                else:
                    teardown_errors.append(
                        f"{ds}: refusing to delete uncertain dataset without matching "
                        f"bqaa_run_id={run_id} label"
                    )

            delete_order: list[str] = []
            for ds in (*reconciled_to_delete, *reversed(created_ephemeral)):
                if ds not in delete_order:
                    delete_order.append(ds)

            for ds in delete_order:
                rm_cmd = build_bq_rm_dataset_cmd(
                    bq_bin=resolved_bq, project=project, dataset=ds
                )
                try:
                    rm_proc = active_runner(
                        rm_cmd, input_text=None, timeout=teardown_timeout
                    )
                except Exception as exc:  # noqa: BLE001
                    teardown_errors.append(f"{ds}: {exc}")
                    continue
                if rm_proc.returncode == 0:
                    deleted_ephemeral.append(ds)
                else:
                    teardown_errors.append(f"{ds}: {_compact_error(rm_proc)}")
    finally:
        for sig, prev in prev_handlers:
            try:
                signal.signal(sig, prev)
            except (OSError, ValueError):
                pass

    skipped = sum(1 for r in results if r.skipped)
    checked = len(results) - skipped
    passed = sum(1 for r in results if r.ok and not r.skipped)
    failed = sum(1 for r in results if not r.ok)
    dry_rows = [r for r in results if r.dry_run_ok]
    unknown_bytes = sum(1 for r in dry_rows if r.bytes_processed is None)
    total_bytes: int | None
    if not dry_rows or unknown_bytes > 0:
        total_bytes = None
    else:
        total_bytes = sum(
            r.bytes_processed for r in dry_rows if r.bytes_processed is not None
        )
    all_accounted = len(results) == len(plan)
    effective_signal = interrupted_signal if interrupted_signal is not None else deferred_signal
    ok = (
        bootstrap_error is None
        and budget_error is None
        and effective_signal is None
        and all_accounted
        and failed == 0
        and (not queries_only or checked > 0)
        and not teardown_errors
    )

    if bootstrap_ephemeral:
        mode = "bootstrap-ephemeral"
    elif queries_only:
        mode = "dry-run-queries-only"
    else:
        mode = "dry-run-readonly"

    report: dict[str, Any] = {
        "ok": ok,
        "mode": mode,
        "project": project,
        "raw_dataset": raw_dataset,
        "dataset": dataset,
        "table": table,
        "location": location,
        "start": start_ts,
        "end": end_ts,
        "files_checked": len(assets),
        "statements_total": len(plan),
        "statements_checked": checked,
        "statements_passed": passed,
        "statements_failed": failed,
        "statements_skipped": skipped,
        "total_bytes_processed": total_bytes,
        "bytes_processed_unknown_count": unknown_bytes,
        "ephemeral_datasets_created": created_ephemeral,
        "ephemeral_datasets_deleted": deleted_ephemeral,
        "teardown_errors": teardown_errors,
        "results": [dataclasses.asdict(r) for r in results],
    }
    if run_id is not None:
        report["run_id"] = run_id
    if uncertain_ephemeral:
        report["ephemeral_datasets_uncertain"] = uncertain_ephemeral
    if bootstrap_error is not None:
        report["bootstrap_error"] = bootstrap_error
    if budget_error is not None:
        report["budget_error"] = budget_error
    if effective_signal is not None:
        report["interrupted_signal"] = effective_signal
    return report


def _md_inline_code(value: str) -> str:
    """Formats ``value`` safely as a Markdown inline code span without breaking backticks."""
    cleaned = " ".join(
        value.replace("\r\n", " ").replace("\r", " ").replace("\n", " ").split()
    )
    if not cleaned:
        return "(empty)"
    longest = max((len(m.group(0)) for m in re.finditer(r"`+", cleaned)), default=0)
    fence = "`" * (longest + 1)
    if cleaned.startswith("`") or cleaned.endswith("`"):
        return f"{fence} {cleaned} {fence}"
    return f"{fence}{cleaned}{fence}"


def format_markdown_summary(report: Mapping[str, Any]) -> str:
    """Formats a Markdown table suitable for ``$GITHUB_STEP_SUMMARY``."""
    status_badge = "PASS" if report.get("ok") else "FAIL"
    is_offline = report.get("mode") == "offline"
    passed = report.get("statements_passed", 0)
    checked = report.get("statements_checked", 0)
    skipped = report.get("statements_skipped", 0)
    total = report.get("statements_total", checked + skipped)
    files_checked = report.get("files_checked", 0)
    skipped_rows = [r for r in report.get("results", []) if r.get("skipped")]
    has_non_bootstrap_skip = any(
        "DDL/view/pricing" not in str(r.get("skip_reason") or "")
        for r in skipped_rows
    )
    skip_label = (
        "non-SELECT/DDL/view/pricing" if has_non_bootstrap_skip else "DDL/view/pricing"
    )
    if skipped:
        if has_non_bootstrap_skip:
            stmt_summary = (
                f"`{passed}/{checked}` live passed (`{skipped}` {skip_label} skipped "
                f"in `--queries-only` mode; `{total}` total across `{files_checked}` SQL files)"
            )
        else:
            stmt_summary = (
                f"`{passed}/{checked}` live passed (`{skipped}` {skip_label} skipped — "
                f"require `--bootstrap-ephemeral`; `{total}` total across `{files_checked}` SQL files)"
            )
    else:
        stmt_summary = (
            f"`{passed}/{total}` passed (`{checked}` checked across `{files_checked}` SQL files)"
        )
    lines = [
        f"### Antigravity SQL Dry-Run Validation — {status_badge}",
        "",
        f"- **Mode:** `{report.get('mode')}`",
        f"- **Project:** `{report.get('project')}`",
        f"- **Raw dataset:** `{report.get('raw_dataset')}` | **Reporting dataset:** `{report.get('dataset')}` | **Table:** `{report.get('table')}`",
        f"- **Statements:** {stmt_summary}",
    ]
    total_bytes = report.get("total_bytes_processed")
    unknown_bytes = int(report.get("bytes_processed_unknown_count") or 0)
    if not is_offline:
        if total_bytes is not None:
            lines.append(f"- **Total bytes (dry-run):** `{total_bytes}`")
        elif unknown_bytes > 0:
            lines.append(
                f"- **Total bytes (dry-run):** unknown "
                f"(`{unknown_bytes}` dry-run(s) missing `totalBytesProcessed`)"
            )
    lines.extend([
        "",
        "| SQL File | Stmt | Phase | Status | Bytes (Dry-Run) | Notes |",
        "| --- | ---: | --- | --- | ---: | --- |",
    ])
    for row in report.get("results", []):
        if row.get("skipped"):
            st = "SKIP"
        else:
            st = "PASS" if row.get("ok") else "FAIL"
        bval = row.get("bytes_processed")
        dry_ok = row.get("dry_run_ok")
        if bval is not None:
            bstr = str(bval)
        elif not is_offline and not row.get("skipped") and (
            dry_ok is True or (dry_ok is None and row.get("ok"))
        ):
            bstr = "unknown"
        else:
            bstr = "-"
        note = ""
        if row.get("error"):
            note = (
                " ".join(
                    str(row["error"])
                    .replace("\r\n", " ")
                    .replace("\r", " ")
                    .replace("\n", " ")
                    .split()
                )[:180]
                .replace("|", "\\|")
            )
        elif row.get("skipped"):
            note = (
                " ".join(
                    str(row.get("skip_reason") or "requires --bootstrap-ephemeral").split()
                )[:180]
                .replace("|", "\\|")
            )
        elif row.get("bootstrapped"):
            note = "dry-run + ephemeral bootstrap"
        lines.append(
            f"| `{row['rel_path']}` | {row['statement_index']} | `{row['phase']}` "
            f"| {st} | {bstr} | {note} |"
        )
    if skipped:
        lines.extend([
            "",
            f"> **Note:** `{skipped}` {skip_label} statements were offline-validated "
            f"and skipped from live BigQuery dry-run because `--queries-only` allowlists "
            f"read-only `SELECT`/`WITH` queries (BigQuery enforces "
            f"`bigquery.tables.create`/`update` IAM on DDL dry-runs). Re-run with "
            f"`bootstrap_ephemeral=true` (or dataset editor permissions) to dry-run all `{total}` statements.",
        ])
    if report.get("bootstrap_error"):
        lines.extend(["", f"**Bootstrap error:** {_md_inline_code(str(report['bootstrap_error']))}"])
    if report.get("budget_error"):
        lines.extend(["", f"**Budget error:** {_md_inline_code(str(report['budget_error']))}"])
    if report.get("interrupted_signal") is not None:
        lines.extend([
            "",
            f"**Interrupted by signal:** {_md_inline_code(str(report['interrupted_signal']))}",
        ])
    if report.get("teardown_errors"):
        joined = "; ".join(str(e) for e in report["teardown_errors"])
        lines.extend(["", f"**Teardown errors:** {_md_inline_code(joined)}"])
    lines.append("")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sql_dry_run.py",
        description=(
            "Validate plugins/antigravity/sql/*.sql and sql/views/*.sql offline "
            "or with BigQuery `bq query --dry_run`."
        ),
    )
    parser.add_argument(
        "--sql-dir",
        type=Path,
        default=default_sql_dir(),
        help="Path to plugins/antigravity/sql/ (defaults to sibling sql/ directory).",
    )
    parser.add_argument(
        "--project",
        required=True,
        help="GCP project ID for BigQuery dry-run execution and SQL rendering.",
    )
    parser.add_argument(
        "--dataset",
        default="agent_analytics",
        help="Reporting dataset ID (ignored when --bootstrap-ephemeral is set).",
    )
    parser.add_argument(
        "--raw-dataset",
        default=None,
        help=(
            "Optional separate raw dataset ID for Recipe C Authorized Views "
            "(ignored when --bootstrap-ephemeral is set; defaults to --dataset)."
        ),
    )
    parser.add_argument(
        "--table",
        default="agent_events",
        help="Base events table name (default: agent_events).",
    )
    parser.add_argument(
        "--location",
        default=None,
        help="Optional BigQuery location/region (e.g. US, EU, us-central1).",
    )
    parser.add_argument(
        "--start",
        default=None,
        help="RFC3339 UTC start timestamp for @start parameter (default: 28 days ago UTC).",
    )
    parser.add_argument(
        "--end",
        default=None,
        help="RFC3339 UTC end timestamp for @end parameter (default: tomorrow 00:00Z).",
    )
    parser.add_argument(
        "--trace-id",
        default=_DEFAULT_TRACE_ID,
        help="Sample @trace_id string parameter value for query 6.",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Validate SQL discovery, splitting, rendering, and parameters without calling bq.",
    )
    parser.add_argument(
        "--queries-only",
        action="store_true",
        help=(
            "Reader-compatible live mode for existing datasets: offline-validates all "
            "SQL files, dry-runs only analytical SELECT/WITH queries (cross-checking "
            "BigQuery's returned statementType when present; requiring only "
            "bigquery.jobUser + bigquery.dataViewer), and reports skipped DDL/view/pricing "
            "checks that require --bootstrap-ephemeral or dataset editor IAM."
        ),
    )
    parser.add_argument(
        "--bootstrap-ephemeral",
        action="store_true",
        help=(
            "Create temporary BigQuery dataset(s), deploy DDL/views/pricing inside "
            "them, dry-run all queries, and delete the temporary dataset(s) on exit."
        ),
    )
    parser.add_argument(
        "--split-datasets",
        action="store_true",
        help=(
            "With --bootstrap-ephemeral, create separate _raw and _reporting "
            "ephemeral datasets to validate Recipe C cross-dataset SQL."
        ),
    )
    parser.add_argument(
        "--bq-bin",
        default=None,
        help="Optional explicit path to the `bq` executable.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=_DEFAULT_TIMEOUT_S,
        help=f"Per-command timeout in seconds (default: {_DEFAULT_TIMEOUT_S:.0f}).",
    )
    parser.add_argument(
        "--max-duration",
        type=float,
        default=_DEFAULT_MAX_DURATION_S,
        help=(
            f"Total wall-clock budget in seconds before stopping to reserve "
            f"ephemeral teardown time (default: {_DEFAULT_MAX_DURATION_S:.0f})."
        ),
    )
    parser.add_argument(
        "--bootstrap-max-bytes-billed",
        type=int,
        default=_DEFAULT_BOOTSTRAP_MAX_BYTES_BILLED,
        help=(
            f"Upper bytes-billed cap for non-dry-run bootstrap statements "
            f"(default: {_DEFAULT_BOOTSTRAP_MAX_BYTES_BILLED}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit structured JSON report to stdout.",
    )
    parser.add_argument(
        "--step-summary",
        type=str,
        default=None,
        help=(
            "Optional file path (e.g. $GITHUB_STEP_SUMMARY) to append a Markdown "
            "summary. Empty/whitespace values are ignored."
        ),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.offline and args.bootstrap_ephemeral:
        parser.error("--offline and --bootstrap-ephemeral cannot be combined")
    if args.offline and args.queries_only:
        parser.error("--offline and --queries-only cannot be combined")
    if args.queries_only and args.bootstrap_ephemeral:
        parser.error("--queries-only and --bootstrap-ephemeral cannot be combined")
    if args.split_datasets and not args.bootstrap_ephemeral:
        parser.error("--split-datasets requires --bootstrap-ephemeral")
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be a finite positive number")
    if not math.isfinite(args.max_duration) or args.max_duration <= 0:
        parser.error("--max-duration must be a finite positive number")
    if args.bootstrap_max_bytes_billed < 0:
        parser.error("--bootstrap-max-bytes-billed must be >= 0")

    default_start, default_end = _default_window_bounds()
    start_ts = args.start or default_start
    end_ts = args.end or default_end
    raw_dataset = args.raw_dataset or args.dataset
    step_summary_raw = (args.step_summary or "").strip()
    step_summary_path = Path(step_summary_raw) if step_summary_raw else None

    try:
        report = run_validation(
            sql_dir=args.sql_dir,
            project=args.project,
            raw_dataset=raw_dataset,
            dataset=args.dataset,
            table=args.table,
            location=args.location,
            start_ts=start_ts,
            end_ts=end_ts,
            trace_id=args.trace_id,
            offline=args.offline,
            bootstrap_ephemeral=args.bootstrap_ephemeral,
            split_datasets=args.split_datasets,
            queries_only=args.queries_only,
            bq_bin=args.bq_bin,
            timeout_s=args.timeout,
            max_duration_s=args.max_duration,
            bootstrap_max_bytes_billed=args.bootstrap_max_bytes_billed,
        )
    except Exception as exc:  # noqa: BLE001
        if args.as_json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2 if isinstance(exc, ValueError) else 1

    # Always emit primary report (including teardown metadata) before summary append.
    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        status = "OK" if report["ok"] else "FAILED"
        skipped = report.get("statements_skipped", 0)
        if skipped:
            skipped_rows = [r for r in report.get("results", []) if r.get("skipped")]
            has_non_bootstrap_skip = any(
                "DDL/view/pricing" not in str(r.get("skip_reason") or "")
                for r in skipped_rows
            )
            skip_label = (
                "non-SELECT/DDL/view/pricing"
                if has_non_bootstrap_skip
                else "DDL/view/pricing"
            )
            if has_non_bootstrap_skip:
                print(
                    f"Antigravity SQL dry-run [{report['mode']}]: {status} "
                    f"({report['statements_passed']}/{report['statements_checked']} live passed, "
                    f"{skipped} {skip_label} skipped [in --queries-only mode], "
                    f"{report['statements_total']} total across {report['files_checked']} files)"
                )
            else:
                print(
                    f"Antigravity SQL dry-run [{report['mode']}]: {status} "
                    f"({report['statements_passed']}/{report['statements_checked']} live passed, "
                    f"{skipped} {skip_label} skipped [require --bootstrap-ephemeral], "
                    f"{report['statements_total']} total across {report['files_checked']} files)"
                )
        else:
            print(
                f"Antigravity SQL dry-run [{report['mode']}]: {status} "
                f"({report['statements_passed']}/{report['statements_total']} statements "
                f"passed, {report['statements_checked']} checked across {report['files_checked']} files)"
            )
        if report.get("bootstrap_error"):
            print(f"  bootstrap error: {report['bootstrap_error']}", file=sys.stderr)
        if report.get("budget_error"):
            print(f"  budget error: {report['budget_error']}", file=sys.stderr)
        if report.get("interrupted_signal") is not None:
            print(
                f"  interrupted by signal: {report['interrupted_signal']}",
                file=sys.stderr,
            )
        for row in report["results"]:
            if not row["ok"]:
                print(
                    f"  FAIL {row['rel_path']}#{row['statement_index']}: {row['error']}",
                    file=sys.stderr,
                )
        for err in report.get("teardown_errors", []):
            print(f"  teardown error: {err}", file=sys.stderr)

    if step_summary_path is not None:
        try:
            summary_md = format_markdown_summary(report)
            with step_summary_path.open("a", encoding="utf-8") as fh:
                fh.write(summary_md)
        except OSError as exc:
            print(
                f"error: failed writing --step-summary {step_summary_path}: {exc}",
                file=sys.stderr,
            )
            return 1

    if report.get("interrupted_signal") is not None:
        return 128 + int(report["interrupted_signal"])
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
