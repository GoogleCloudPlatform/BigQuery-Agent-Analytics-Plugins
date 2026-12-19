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
  - ``--offline``: Zero Google Cloud calls. Discovers all ``*.sql`` files,
    splits statements with a quote/comment-aware lexer, renders validated
    BigQuery identifiers, verifies zero unresolved placeholders remain, and
    checks all ``@param`` bindings.
  - Default (live read-only): Runs ``bq query --use_legacy_sql=false --dry_run``
    against an existing dataset without creating or modifying any resources.
  - ``--bootstrap-ephemeral``: Creates temporary BigQuery dataset(s) with a
    1-hour default table expiration safety net, dry-runs and deploys DDL/views/
    pricing inside the temporary dataset(s), dry-runs all analytical queries
    against the real BigQuery schemas, and unconditionally removes the
    temporary dataset(s) in a ``finally`` block.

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
import subprocess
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

_SQL_PLACEHOLDER_RE = re.compile(r"\{(PROJECT|RAW_DATASET|DATASET|TABLE)\}")
_UNRESOLVED_PLACEHOLDER_RE = re.compile(r"\{[A-Za-z_][A-Za-z0-9_]*\}")
_QUERY_PARAM_RE = re.compile(r"(?<![A-Za-z0-9_])@([A-Za-z_][A-Za-z0-9_]*)")

_MAX_SQL_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB per SQL template safety cap
_DEFAULT_TIMEOUT_S = 120.0
_EPHEMERAL_TABLE_EXPIRATION_S = 3600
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
    bootstrapped: bool = False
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


def validate_iso_timestamp(value: str, *, label: str = "timestamp") -> str:
    """Validates an RFC3339 / ISO-8601 UTC timestamp string for TIMESTAMP params."""
    if not isinstance(value, str) or not value or any(c.isspace() for c in value):
        raise ValueError(f"Invalid {label} {value!r}: expected RFC3339 UTC timestamp")
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError(
            f"Invalid {label} {value!r}: expected ISO-8601 timestamp (e.g. 2026-01-01T00:00:00Z)"
        ) from exc
    if parsed.tzinfo is None:
        raise ValueError(
            f"Invalid {label} {value!r}: timestamp must include timezone offset or trailing 'Z'"
        )
    utc_dt = parsed.astimezone(datetime.timezone.utc)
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

    Rejects symlinked SQL files or subdirectories to match plugin hygiene rules.
    """
    resolved_dir = sql_dir.resolve()
    if sql_dir.is_symlink() or not resolved_dir.is_dir():
        raise ValueError(f"SQL directory does not exist or is a symlink: {sql_dir}")

    discovered: dict[str, Path] = {}
    for dirpath, dirnames, filenames in os.walk(resolved_dir, followlinks=False):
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

    ordered: list[SqlAsset] = []
    seen: set[str] = set()

    # 1. Canonical dependency-ordered assets that exist.
    canonical_map = {rel: (phase, raw_flag) for rel, phase, raw_flag in CANONICAL_SQL_ORDER}
    # Insert canonical views first, then any extra views/*.sql before pricing/queries.
    for rel, phase, uses_raw in CANONICAL_SQL_ORDER:
        if rel in discovered:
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


def _scan_sql_code_only(sql: str) -> str:
    """Returns SQL with comments and string/backtick literals replaced by spaces.

    Preserves structure outside literals so placeholder and ``@param`` checks do
    not match comments or string contents.
    """
    out: list[str] = []
    n = len(sql)
    i = 0
    while i < n:
        ch = sql[i]
        # Line comments (-- ... or # ...).
        if (ch == "-" and i + 1 < n and sql[i + 1] == "-") or ch == "#":
            i += 2 if ch == "-" else 1
            while i < n and sql[i] != "\n":
                i += 1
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
        if ch in ("'", '"', "`"):
            quote = ch
            i += 1
            while i < n:
                if sql[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if quote != "`" and sql[i] == quote and i + 1 < n and sql[i + 1] == quote:
                    i += 2
                    continue
                if sql[i] == quote:
                    i += 1
                    break
                i += 1
            out.append("''" if quote != "`" else "``")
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
        # Line comment (-- ... or # ...).
        if (ch == "-" and i + 1 < n and sql[i + 1] == "-") or ch == "#":
            i += 2 if ch == "-" else 1
            while i < n and sql[i] != "\n":
                i += 1
            buf.append("\n" if i < n else " ")
            if i < n:
                i += 1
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
        # Quoted string or backtick identifier.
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
                if quote != "`" and sql[i] == quote and i + 1 < n and sql[i + 1] == quote:
                    buf.append(sql[i : i + 2])
                    i += 2
                    continue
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
) -> str:
    """Renders ``{PROJECT}``, ``{RAW_DATASET}``, ``{DATASET}``, and ``{TABLE}``.

    Uses single-pass regex replacement so substituted values are never re-scanned,
    then verifies that no unresolved ``{PLACEHOLDER}`` remains in executable SQL.
    """
    mapping = {
        "PROJECT": project,
        "RAW_DATASET": raw_dataset,
        "DATASET": raw_dataset if uses_raw_as_dataset else dataset,
        "TABLE": table,
    }
    rendered = _SQL_PLACEHOLDER_RE.sub(lambda m: mapping[m.group(1)], stmt)
    # Check both raw executable code (excluding string literals) and backtick
    # table identifiers (where `{PROJECT}.{DATASET}.{TABLE}` lives).
    code_and_idents = _strip_comments_and_quotes_keep_backticks(rendered)
    leftover = sorted(set(_UNRESOLVED_PLACEHOLDER_RE.findall(code_and_idents)))
    if leftover:
        raise ValueError(f"Unresolved SQL placeholder(s) after rendering: {leftover}")
    return rendered


def _strip_comments_and_quotes_keep_backticks(sql: str) -> str:
    """Strips comments and single/double-quoted strings while keeping backticks."""
    out: list[str] = []
    n = len(sql)
    i = 0
    while i < n:
        ch = sql[i]
        if (ch == "-" and i + 1 < n and sql[i + 1] == "-") or ch == "#":
            i += 2 if ch == "-" else 1
            while i < n and sql[i] != "\n":
                i += 1
            out.append(" ")
            continue
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            i = n if end == -1 else end + 2
            out.append(" ")
            continue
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
        if ch in ("'", '"'):
            quote = ch
            i += 1
            while i < n:
                if sql[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if sql[i] == quote and i + 1 < n and sql[i + 1] == quote:
                    i += 2
                    continue
                if sql[i] == quote:
                    i += 1
                    break
                i += 1
            out.append("''")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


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
    """Discovers, splits, renders, and parameter-checks all Antigravity SQL."""
    assets = discover_sql_files(sql_dir)
    plan: list[RenderedStatement] = []
    for asset in assets:
        raw_bytes = asset.abs_path.read_bytes()
        if len(raw_bytes) > _MAX_SQL_FILE_BYTES:
            raise ValueError(
                f"SQL file {asset.rel_path} exceeds {_MAX_SQL_FILE_BYTES} bytes"
            )
        text = raw_bytes.decode("utf-8")
        stmts = split_sql_statements(text)
        if not stmts:
            raise ValueError(f"SQL file {asset.rel_path} contains no statements")
        for idx, stmt in enumerate(stmts, start=1):
            rendered = render_sql_statement(
                stmt,
                project=project,
                raw_dataset=raw_dataset,
                dataset=dataset,
                table=table,
                uses_raw_as_dataset=asset.uses_raw_as_dataset,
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
                    bootstrap_execute=bootstrap_ephemeral
                    and asset.phase in _BOOTSTRAP_PHASES,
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
) -> list[str]:
    """Constructs the ``bq query`` argument vector (never uses shell=True)."""
    cmd = [bq_bin, f"--project_id={project}"]
    if location:
        cmd.append(f"--location={location}")
    cmd.extend(["--headless", "--quiet", "--format=json", "query"])
    cmd.extend(["--use_legacy_sql=false", "--nouse_cache"])
    if dry_run:
        cmd.append("--dry_run")
    cmd.extend(param_flags)
    return cmd


def build_bq_mk_dataset_cmd(
    *, bq_bin: str, project: str, dataset: str, location: str | None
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
        "--description=Ephemeral CI dataset for Antigravity SQL dry-run validation",
        f"{project}:{dataset}",
    ])
    return cmd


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
    """Produces a single-line bounded error diagnostic from a failed ``bq`` run."""
    combined = (proc.stderr or "").strip() or (proc.stdout or "").strip()
    if not combined:
        return f"bq exited with code {proc.returncode}"
    lines = [line.strip() for line in combined.splitlines() if line.strip()]
    msg = " | ".join(lines[:4])
    return msg[:600]


def _default_runner(
    cmd: Sequence[str], *, input_text: str | None = None, timeout: float = _DEFAULT_TIMEOUT_S
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(cmd),
        input=input_text,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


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
    bq_bin: str | None = None,
    timeout_s: float = _DEFAULT_TIMEOUT_S,
    runner: Callable[..., subprocess.CompletedProcess[str]] = _default_runner,
) -> dict[str, Any]:
    """Executes offline or live ``bq query --dry_run`` validation across all SQL."""
    validate_project_id(project)
    validate_table_id(table)
    if location is not None:
        validate_location(location)
    start_ts = validate_iso_timestamp(start_ts, label="start")
    end_ts = validate_iso_timestamp(end_ts, label="end")
    if start_ts >= end_ts:
        raise ValueError(
            f"Invalid time window: --start ({start_ts}) must be earlier than --end ({end_ts})"
        )
    validate_trace_id(trace_id)

    ephemeral_targets: list[str] = []
    if bootstrap_ephemeral:
        raw_dataset, dataset = generate_ephemeral_dataset_names(
            split_datasets=split_datasets
        )
        ephemeral_targets = [raw_dataset] if raw_dataset == dataset else [raw_dataset, dataset]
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
            "total_bytes_processed": 0,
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
    deleted_ephemeral: list[str] = []
    teardown_errors: list[str] = []
    results: list[StatementResult] = []
    bootstrap_error: str | None = None

    try:
        if bootstrap_ephemeral:
            for ds in ephemeral_targets:
                mk_cmd = build_bq_mk_dataset_cmd(
                    bq_bin=resolved_bq, project=project, dataset=ds, location=location
                )
                try:
                    proc = runner(mk_cmd, input_text=None, timeout=timeout_s)
                except subprocess.TimeoutExpired as exc:
                    # Dataset creation may have completed server-side; attempt cleanup.
                    created_ephemeral.append(ds)
                    bootstrap_error = f"Timed out creating ephemeral dataset {ds}: {exc}"
                    break
                if proc.returncode != 0:
                    bootstrap_error = (
                        f"Failed to create ephemeral dataset {ds}: {_compact_error(proc)}"
                    )
                    break
                created_ephemeral.append(ds)

        if bootstrap_error is None:
            for item in plan:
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
                    dry_proc = runner(dry_cmd, input_text=item.sql, timeout=timeout_s)
                except subprocess.TimeoutExpired as exc:
                    results.append(
                        StatementResult(
                            rel_path=item.rel_path,
                            statement_index=item.statement_index,
                            phase=item.phase,
                            parameters=list(item.parameters),
                            ok=False,
                            error=f"Dry-run timed out after {timeout_s}s: {exc}",
                        )
                    )
                    if item.bootstrap_execute:
                        break
                    continue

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

                if item.bootstrap_execute:
                    exec_cmd = build_bq_query_cmd(
                        bq_bin=resolved_bq,
                        project=project,
                        location=location,
                        dry_run=False,
                        param_flags=param_flags,
                    )
                    try:
                        exec_proc = runner(exec_cmd, input_text=item.sql, timeout=timeout_s)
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
                                error=f"Bootstrap execution timed out after {timeout_s}s: {exc}",
                            )
                        )
                        break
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
                        bootstrapped=bootstrapped,
                    )
                )
    finally:
        # Delete in reverse creation order (reporting before raw) unconditionally.
        for ds in reversed(created_ephemeral):
            rm_cmd = build_bq_rm_dataset_cmd(
                bq_bin=resolved_bq, project=project, dataset=ds
            )
            try:
                rm_proc = runner(rm_cmd, input_text=None, timeout=timeout_s)
            except Exception as exc:  # noqa: BLE001
                teardown_errors.append(f"{ds}: {exc}")
                continue
            if rm_proc.returncode == 0:
                deleted_ephemeral.append(ds)
            else:
                teardown_errors.append(f"{ds}: {_compact_error(rm_proc)}")

    passed = sum(1 for r in results if r.ok)
    failed = sum(1 for r in results if not r.ok)
    total_bytes = sum(r.bytes_processed or 0 for r in results)
    all_checked = len(results) == len(plan)
    ok = (
        bootstrap_error is None
        and all_checked
        and failed == 0
        and not teardown_errors
    )

    report: dict[str, Any] = {
        "ok": ok,
        "mode": "bootstrap-ephemeral" if bootstrap_ephemeral else "dry-run-readonly",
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
        "statements_passed": passed,
        "statements_failed": failed,
        "total_bytes_processed": total_bytes,
        "ephemeral_datasets_created": created_ephemeral,
        "ephemeral_datasets_deleted": deleted_ephemeral,
        "teardown_errors": teardown_errors,
        "results": [dataclasses.asdict(r) for r in results],
    }
    if bootstrap_error is not None:
        report["bootstrap_error"] = bootstrap_error
    return report


def format_markdown_summary(report: Mapping[str, Any]) -> str:
    """Formats a Markdown table suitable for ``$GITHUB_STEP_SUMMARY``."""
    status_badge = "PASS" if report.get("ok") else "FAIL"
    lines = [
        f"### Antigravity SQL Dry-Run Validation — {status_badge}",
        "",
        f"- **Mode:** `{report.get('mode')}`",
        f"- **Project:** `{report.get('project')}`",
        f"- **Raw dataset:** `{report.get('raw_dataset')}` | **Reporting dataset:** `{report.get('dataset')}` | **Table:** `{report.get('table')}`",
        f"- **Statements:** `{report.get('statements_passed')}/{report.get('statements_checked')}` passed (`{report.get('files_checked')}` SQL files)",
        "",
        "| SQL File | Stmt | Phase | Status | Bytes (Dry-Run) | Notes |",
        "| --- | ---: | --- | --- | ---: | --- |",
    ]
    for row in report.get("results", []):
        st = "PASS" if row.get("ok") else "FAIL"
        bval = row.get("bytes_processed")
        bstr = "-" if bval is None else str(bval)
        note = ""
        if row.get("error"):
            note = str(row["error"]).replace("|", "\\|").replace("\n", " ")[:180]
        elif row.get("bootstrapped"):
            note = "dry-run + ephemeral bootstrap"
        lines.append(
            f"| `{row['rel_path']}` | {row['statement_index']} | `{row['phase']}` "
            f"| {st} | {bstr} | {note} |"
        )
    if report.get("bootstrap_error"):
        lines.extend(["", f"**Bootstrap error:** `{report['bootstrap_error']}`"])
    if report.get("teardown_errors"):
        lines.extend(["", f"**Teardown errors:** `{'; '.join(report['teardown_errors'])}`"])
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
            "(defaults to --dataset)."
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
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit structured JSON report to stdout.",
    )
    parser.add_argument(
        "--step-summary",
        type=Path,
        default=None,
        help="Optional path (e.g. $GITHUB_STEP_SUMMARY) to append a Markdown summary.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.offline and args.bootstrap_ephemeral:
        parser.error("--offline and --bootstrap-ephemeral cannot be combined")
    if args.split_datasets and not args.bootstrap_ephemeral:
        parser.error("--split-datasets requires --bootstrap-ephemeral")
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be a finite positive number")

    default_start, default_end = _default_window_bounds()
    start_ts = args.start or default_start
    end_ts = args.end or default_end
    raw_dataset = args.raw_dataset or args.dataset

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
            bq_bin=args.bq_bin,
            timeout_s=args.timeout,
        )
    except (ValueError, RuntimeError, OSError) as exc:
        if args.as_json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2 if isinstance(exc, ValueError) else 1

    if args.step_summary is not None:
        summary_md = format_markdown_summary(report)
        with args.step_summary.open("a", encoding="utf-8") as fh:
            fh.write(summary_md)

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        status = "OK" if report["ok"] else "FAILED"
        print(
            f"Antigravity SQL dry-run [{report['mode']}]: {status} "
            f"({report['statements_passed']}/{report['statements_checked']} statements "
            f"across {report['files_checked']} files)"
        )
        if report.get("bootstrap_error"):
            print(f"  bootstrap error: {report['bootstrap_error']}", file=sys.stderr)
        for row in report["results"]:
            if not row["ok"]:
                print(
                    f"  FAIL {row['rel_path']}#{row['statement_index']}: {row['error']}",
                    file=sys.stderr,
                )
        for err in report.get("teardown_errors", []):
            print(f"  teardown error: {err}", file=sys.stderr)

    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
